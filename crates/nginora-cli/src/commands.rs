//! Implementation of Nginx-compatible CLI flags (`-t`, `-T`, `-s`, `-v`, `-V`) and extended
//! Nginora subcommands (`fmt`, `lint`, `audit`, `diff`, `dump`, `reload`, `upgrade`, `acme`,
//! `explain-route`, `api`).

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use nginora_ast::FileId;
use nginora_config::{ConfigDiff, Diagnostic, DiagnosticCode, NginoraConfig, ReloadTier};
use nginora_router::HttpRouter;
use serde::Serialize;
use thiserror::Error;

use crate::admin_client::{AdminClient, AdminClientError, AdminEndpoint};
use crate::args::{
    AcmeAction, AcmeArgs, ApiAction, ApiArgs, AuditArgs, Cli, DEFAULT_PID_PATH, DiffArgs, DumpArgs,
    DumpFormat, ExplainRouteArgs, FmtArgs, OutputFormat, ReloadArgs, SignalAction, UpgradeArgs,
    format_version_short, format_version_verbose,
};
use crate::diagnostics::{
    apply_strict_mode, collect_audit_diagnostics, has_fatal_diagnostics,
    render_diagnostics_graphical,
};
use crate::lifecycle::{LifecycleError, read_pid_file, resolve_prefix_path, send_posix_signal};
use crate::signal::{ReloadError, load_and_validate_blocking, load_and_validate_report_blocking};

/// Top-level error returned by CLI command execution (maps cleanly to non-zero `ExitCode::FAILURE`).
#[derive(Debug, Error)]
pub enum CliError {
    /// Configuration validation or lint check failed.
    #[error("{0}")]
    Validation(String),

    /// File or formatting check failed.
    #[error("{0}")]
    Formatting(String),

    /// Lifecycle / PID / signal delivery error.
    #[error(transparent)]
    Lifecycle(#[from] LifecycleError),

    /// Admin API socket communication or non-2xx HTTP status error.
    #[error("{0}")]
    AdminApi(String),

    /// Serialization or I/O failure.
    #[error("{0}")]
    Io(String),
}

impl From<ReloadError> for CliError {
    fn from(err: ReloadError) -> Self {
        match err {
            ReloadError::ValidationFailed { rendered, .. } => Self::Validation(rendered),
            other => Self::Validation(other.to_string()),
        }
    }
}

impl From<AdminClientError> for CliError {
    fn from(err: AdminClientError) -> Self {
        Self::AdminApi(err.to_string())
    }
}

/// Executes `-v` or `-V` version output to `out`.
pub fn execute_version<W: Write>(cli: &Cli, out: &mut W) -> Result<(), CliError> {
    if cli.show_build_info {
        writeln!(out, "{}", format_version_verbose()).map_err(|e| CliError::Io(e.to_string()))?;
    } else {
        writeln!(out, "{}", format_version_short()).map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

/// Executes `nginora -t` and `nginora -T` configuration validation (and optional expanded
/// redacted `.conf` dump).
pub fn execute_test_config<WOut: Write, WErr: Write>(
    cli: &Cli,
    include_dump: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let report = load_and_validate_report_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        cli.strict,
    )?;

    if !cli.quiet && !report.output.diagnostics.is_empty() {
        let rendered = report.render_warnings();
        let _ = write!(stderr, "{rendered}");
    }

    if !cli.quiet {
        writeln!(
            stderr,
            "nginora: the configuration file {} syntax is ok\nnginora: configuration file {} test is successful",
            conf_path.display(),
            conf_path.display()
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }

    if include_dump {
        write!(stdout, "{}", report.expanded_conf).map_err(|e| CliError::Io(e.to_string()))?;
    }

    Ok(())
}

/// Executes `nginora fmt [<files...>] [--check] [--write]`.
pub fn execute_fmt<W: Write>(cli: &Cli, args: &FmtArgs, stdout: &mut W) -> Result<(), CliError> {
    let targets: Vec<PathBuf> = if args.files.is_empty() {
        vec![cli.resolved_config_path()]
    } else {
        args.files.clone()
    };

    let mut unformatted_files = Vec::new();

    for (idx, path) in targets.iter().enumerate() {
        let raw = fs::read_to_string(path)
            .map_err(|e| CliError::Io(format!("failed to read '{}': {e}", path.display())))?;
        let file_id = FileId(u32::try_from(idx).unwrap_or(0));

        let ast = nginora_ast::parse_str(file_id, &raw).map_err(|parse_err| {
            let diag = Diagnostic::error(
                DiagnosticCode::E0002,
                parse_err.to_string(),
                Some(parse_err.span()),
                None,
            );
            let rendered =
                render_diagnostics_graphical(&path.to_string_lossy(), Some(&raw), &[diag]);
            CliError::Validation(rendered)
        })?;

        let formatted = nginora_ast::format_config(&ast);
        if args.check {
            if formatted != raw {
                unformatted_files.push(path.display().to_string());
            }
        } else if args.write {
            if formatted != raw {
                fs::write(path, formatted.as_bytes()).map_err(|e| {
                    CliError::Io(format!("failed to write '{}': {e}", path.display()))
                })?;
            }
        } else {
            write!(stdout, "{formatted}").map_err(|e| CliError::Io(e.to_string()))?;
        }
    }

    if !unformatted_files.is_empty() {
        return Err(CliError::Formatting(format!(
            "would reformat {} file(s): {}",
            unformatted_files.len(),
            unformatted_files.join(", ")
        )));
    }

    Ok(())
}

#[derive(Debug, Serialize)]
struct AuditJsonReport<'a> {
    valid: bool,
    file: String,
    diagnostics: &'a [Diagnostic],
}

/// Executes `nginora lint` or `nginora audit`.
pub fn execute_audit<WOut: Write, WErr: Write>(
    cli: &Cli,
    args: &AuditArgs,
    run_security_audit: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let source_text = fs::read_to_string(&conf_path).ok();
    let source_name = conf_path.to_string_lossy().into_owned();

    // Compile first without `--strict` so we can collect all compatibility/security lints before
    // applying `--strict` promotion uniformly across bothtext and JSON output modes.
    match load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        false,
    ) {
        Ok(output) => {
            let mut diags = if run_security_audit {
                collect_audit_diagnostics(&output)
            } else {
                output.diagnostics
            };
            apply_strict_mode(&mut diags, cli.strict);
            let fatal = has_fatal_diagnostics(&diags, cli.strict);

            match args.format {
                OutputFormat::Json => {
                    let report = AuditJsonReport {
                        valid: !fatal,
                        file: source_name.clone(),
                        diagnostics: &diags,
                    };
                    let json = serde_json::to_string_pretty(&report)
                        .map_err(|e| CliError::Io(e.to_string()))?;
                    writeln!(stdout, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
                }
                OutputFormat::Text => {
                    if !diags.is_empty() {
                        let rendered = render_diagnostics_graphical(
                            &source_name,
                            source_text.as_deref(),
                            &diags,
                        );
                        write!(stderr, "{rendered}").map_err(|e| CliError::Io(e.to_string()))?;
                    } else if !cli.quiet {
                        writeln!(
                            stdout,
                            "nginora: audit passed with 0 warnings ({source_name})"
                        )
                        .map_err(|e| CliError::Io(e.to_string()))?;
                    }
                }
            }

            if fatal {
                return Err(CliError::Validation(format!(
                    "audit failed under --strict for '{source_name}'"
                )));
            }
            Ok(())
        }
        Err(ReloadError::ValidationFailed {
            mut diagnostics, ..
        }) => {
            apply_strict_mode(&mut diagnostics, cli.strict);
            match args.format {
                OutputFormat::Json => {
                    let report = AuditJsonReport {
                        valid: false,
                        file: source_name.clone(),
                        diagnostics: &diagnostics,
                    };
                    let json = serde_json::to_string_pretty(&report)
                        .map_err(|e| CliError::Io(e.to_string()))?;
                    writeln!(stdout, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
                    Err(CliError::Validation(format!(
                        "configuration validation failed for '{source_name}'"
                    )))
                }
                OutputFormat::Text => {
                    let rendered = render_diagnostics_graphical(
                        &source_name,
                        source_text.as_deref(),
                        &diagnostics,
                    );
                    Err(CliError::Validation(rendered))
                }
            }
        }
        Err(other) => Err(CliError::from(other)),
    }
}

/// Executes `nginora diff <old_conf> <new_conf> [--format text|json]`.
pub fn execute_diff<W: Write>(cli: &Cli, args: &DiffArgs, stdout: &mut W) -> Result<(), CliError> {
    let old_out = load_and_validate_blocking(&args.old_config, &cli.prefix, None, cli.strict)?;
    let new_out = load_and_validate_blocking(&args.new_config, &cli.prefix, None, cli.strict)?;
    let diff = ConfigDiff::classify(&old_out.config, &new_out.config);

    match args.format {
        OutputFormat::Json => {
            let json =
                serde_json::to_string_pretty(&diff).map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(stdout, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
        }
        OutputFormat::Text => {
            let tier_str = match diff.tier {
                ReloadTier::Tier1Soft => "tier1_soft (atomic ArcSwap, zero process respawn)",
                ReloadTier::Tier2Upgrade => "tier2_upgrade (requires graceful socket handoff)",
            };
            writeln!(stdout, "Reload Tier: {tier_str}").map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(stdout, "Listeners Changed: {}", diff.listeners_changed)
                .map_err(|e| CliError::Io(e.to_string()))?;
            if !diff.tier2_reasons.is_empty() {
                writeln!(stdout, "Tier-2 Reasons: {}", diff.tier2_reasons.join(", "))
                    .map_err(|e| CliError::Io(e.to_string()))?;
            }
            writeln!(
                stdout,
                "Changed Upstreams ({}): {}",
                diff.changed_upstreams.len(),
                if diff.changed_upstreams.is_empty() {
                    "none".to_owned()
                } else {
                    diff.changed_upstreams.join(", ")
                }
            )
            .map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(
                stdout,
                "Reused Warm Upstreams ({}): {}",
                diff.unchanged_upstreams.len(),
                if diff.unchanged_upstreams.is_empty() {
                    "none".to_owned()
                } else {
                    diff.unchanged_upstreams.join(", ")
                }
            )
            .map_err(|e| CliError::Io(e.to_string()))?;
        }
    }
    Ok(())
}

/// Executes `nginora dump [--format json|yaml|conf]`, always redacting [`SecretString`] fields.
pub fn execute_dump<W: Write>(cli: &Cli, args: &DumpArgs, stdout: &mut W) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let report = load_and_validate_report_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        cli.strict,
    )?;

    match args.format {
        DumpFormat::Json => {
            let json = serde_json::to_string_pretty(&report.output.config)
                .map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(stdout, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
        }
        DumpFormat::Yaml => {
            let yaml = serde_yaml::to_string(&report.output.config)
                .map_err(|e| CliError::Io(e.to_string()))?;
            write!(stdout, "{yaml}").map_err(|e| CliError::Io(e.to_string()))?;
        }
        DumpFormat::Conf => {
            write!(stdout, "{}", report.expanded_conf).map_err(|e| CliError::Io(e.to_string()))?;
        }
    }
    Ok(())
}

/// Executes `nginora -s <signal>` (`reload`, `stop`, `quit`, `reopen`, `upgrade`).
pub async fn execute_signal_action<WOut: Write, WErr: Write>(
    cli: &Cli,
    action: SignalAction,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<(), CliError> {
    match action {
        SignalAction::Reload => {
            let args = ReloadArgs {
                reset_overlay: false,
                format: OutputFormat::Text,
            };
            execute_reload(cli, &args, stdout, stderr).await
        }
        SignalAction::Upgrade => {
            let args = UpgradeArgs { skip_test: false };
            execute_upgrade(cli, &args, stdout, stderr)
        }
        SignalAction::Stop | SignalAction::Quit | SignalAction::Reopen => {
            let pid_path = resolve_effective_pid_path(cli);
            let pid = read_pid_file(&pid_path)?;
            send_posix_signal(pid, action)?;
            if !cli.quiet {
                writeln!(
                    stderr,
                    "nginora: sent '{action}' signal to PID {pid} ({})",
                    pid_path.display()
                )
                .map_err(|e| CliError::Io(e.to_string()))?;
            }
            Ok(())
        }
    }
}

/// Executes `nginora reload` / `nginora -s reload`.
///
/// Prefers synchronous `POST /v1/config/reload` over the Admin API UDS socket; falls back to
/// local `-t` validation + `SIGHUP` when `admin_api` is disabled or its socket is absent
/// (`docs/HOT_RELOAD_AND_LIFECYCLE.md` §4.1).
pub async fn execute_reload<WOut: Write, WErr: Write>(
    cli: &Cli,
    args: &ReloadArgs,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let best_effort_cfg = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        cli.strict,
    );

    if let Some(endpoint) = AdminEndpoint::from_config_or_override(
        cli.admin_endpoint.as_deref(),
        best_effort_cfg.as_ref().ok().map(|o| &o.config),
        &cli.prefix,
    ) {
        let endpoint_ready = match &endpoint {
            AdminEndpoint::Unix(sock) => std::fs::symlink_metadata(sock).is_ok(),
            AdminEndpoint::Tcp(_) | AdminEndpoint::Https(_) => true,
        };

        if endpoint_ready {
            let client = AdminClient::new(endpoint);
            let path = if args.reset_overlay {
                "/v1/config/reload?reset_overlay=true"
            } else {
                "/v1/config/reload"
            };
            match client.post_json(path, Some("{}")).await {
                Ok(resp) if resp.is_success() => {
                    writeln!(stdout, "{}", resp.body.trim())
                        .map_err(|e| CliError::Io(e.to_string()))?;
                    return Ok(());
                }
                Ok(resp) => {
                    return Err(CliError::AdminApi(format!(
                        "daemon rejected reload (HTTP {}): {}",
                        resp.status,
                        resp.body.trim()
                    )));
                }
                Err(err) if cli.admin_endpoint.is_some() => {
                    return Err(CliError::AdminApi(err.to_string()));
                }
                Err(_) => {
                    // Fall back to local `-t` + SIGHUP when configured socket isn't listening.
                }
            }
        }
    }

    // Fallback: local `-t` validation first, then `SIGHUP` via PID file!
    let validated = best_effort_cfg?;
    let pid_path = resolve_prefix_path(&cli.prefix, &validated.config.main.pid);
    let pid = read_pid_file(&pid_path)?;
    send_posix_signal(pid, SignalAction::Reload)?;

    match args.format {
        OutputFormat::Json => {
            writeln!(
                stdout,
                "{{\"status\":\"signaled\",\"signal\":\"SIGHUP\",\"pid\":{pid}}}"
            )
            .map_err(|e| CliError::Io(e.to_string()))?;
        }
        OutputFormat::Text => {
            if !cli.quiet {
                writeln!(
                    stderr,
                    "nginora: configuration pre-validated; sent SIGHUP reload to PID {pid}"
                )
                .map_err(|e| CliError::Io(e.to_string()))?;
            }
        }
    }
    Ok(())
}

/// Executes `nginora upgrade` / `nginora -s upgrade` (pre-flight `-t` validation + `SIGUSR2`).
pub fn execute_upgrade<WOut: Write, WErr: Write>(
    cli: &Cli,
    args: &UpgradeArgs,
    _stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<(), CliError> {
    let pid_path = if args.skip_test {
        resolve_effective_pid_path(cli)
    } else {
        let conf_path = cli.resolved_config_path();
        let validated = load_and_validate_blocking(
            &conf_path,
            &cli.prefix,
            cli.global_directives.as_deref(),
            cli.strict,
        )?;
        resolve_prefix_path(&cli.prefix, &validated.config.main.pid)
    };

    let pid = read_pid_file(&pid_path)?;
    send_posix_signal(pid, SignalAction::Upgrade)?;
    if !cli.quiet {
        writeln!(
            stderr,
            "nginora: triggered Tier-2 graceful upgrade (SIGUSR2) on PID {pid}"
        )
        .map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

/// Executes `nginora acme status|renew`.
pub async fn execute_acme<W: Write>(
    cli: &Cli,
    args: &AcmeArgs,
    stdout: &mut W,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let cfg_opt = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        false,
    )
    .ok()
    .map(|o| o.config);

    let endpoint = require_admin_endpoint(cli, cfg_opt.as_ref())?;
    let client = AdminClient::new(endpoint);

    match &args.action {
        AcmeAction::Status { format } => {
            let resp = client.get("/v1/certs").await?;
            if !resp.is_success() {
                return Err(CliError::AdminApi(format!(
                    "GET /v1/certs failed (HTTP {}): {}",
                    resp.status,
                    resp.body.trim()
                )));
            }
            match format {
                OutputFormat::Json | OutputFormat::Text => {
                    writeln!(stdout, "{}", resp.body.trim())
                        .map_err(|e| CliError::Io(e.to_string()))?;
                }
            }
        }
        AcmeAction::Renew { domain, format } => {
            let domains: Vec<String> = if let Some(d) = domain {
                vec![d.clone()]
            } else if let Some(cfg) = &cfg_opt {
                collect_acme_domains(cfg)
            } else {
                Vec::new()
            };

            if domains.is_empty() {
                return Err(CliError::Validation(
                    "no ACME domain specified (--domain) and no 'acme on;' virtual hosts found"
                        .to_owned(),
                ));
            }

            let mut results = Vec::with_capacity(domains.len());
            for dom in &domains {
                validate_cli_acme_domain(dom)?;
                let path = format!("/v1/certs/{dom}/renew");
                let resp = client.post_json(&path, Some("{}")).await?;
                if !resp.is_success() {
                    return Err(CliError::AdminApi(format!(
                        "ACME renewal failed for '{dom}' (HTTP {}): {}",
                        resp.status,
                        resp.body.trim()
                    )));
                }
                results.push(resp.body.trim().to_owned());
            }

            match format {
                OutputFormat::Json => {
                    if results.len() == 1
                        && let Some(single) = results.first()
                    {
                        writeln!(stdout, "{single}").map_err(|e| CliError::Io(e.to_string()))?;
                    } else {
                        writeln!(stdout, "[{}]", results.join(","))
                            .map_err(|e| CliError::Io(e.to_string()))?;
                    }
                }
                OutputFormat::Text => {
                    for line in results {
                        writeln!(stdout, "{line}").map_err(|e| CliError::Io(e.to_string()))?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn collect_acme_domains(cfg: &NginoraConfig) -> Vec<String> {
    let mut domains = Vec::new();
    for srv in &cfg.http.servers {
        if srv.acme_enabled {
            for name in &srv.server_names {
                if name != "_" && !name.is_empty() && !domains.contains(name) {
                    domains.push(name.clone());
                }
            }
        }
    }
    domains
}

/// Validates an ACME domain argument before interpolating it into `/v1/certs/{domain}/renew`
/// (`NGN-SEC-051` request-target & CRLF injection defense).
fn validate_cli_acme_domain(domain: &str) -> Result<(), CliError> {
    if domain.is_empty() || domain.len() > 253 || domain.contains("..") {
        return Err(CliError::Validation(format!(
            "invalid ACME domain '{domain}'"
        )));
    }
    let body = domain.strip_prefix("*.").unwrap_or(domain);
    if body.is_empty()
        || body.starts_with('.')
        || body.ends_with('.')
        || !body.contains('.')
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(CliError::Validation(format!(
            "invalid ACME domain '{domain}' (expected RFC 1123 hostname)"
        )));
    }
    Ok(())
}

/// Executes `nginora api <health|status|reload|rollback|upstreams|bans|certs|metrics>`.
pub async fn execute_api<W: Write>(
    cli: &Cli,
    args: &ApiArgs,
    stdout: &mut W,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let cfg_opt = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        false,
    )
    .ok()
    .map(|o| o.config);

    let endpoint = require_admin_endpoint(cli, cfg_opt.as_ref())?;
    let client = AdminClient::new(endpoint);

    let resp = match &args.action {
        ApiAction::Health => client.get("/v1/health").await?,
        ApiAction::Status => client.get("/v1/status").await?,
        ApiAction::Reload { reset_overlay } => {
            let path = if *reset_overlay {
                "/v1/config/reload?reset_overlay=true"
            } else {
                "/v1/config/reload"
            };
            client.post_json(path, Some("{}")).await?
        }
        ApiAction::Rollback { target_epoch } => {
            let payload = match target_epoch {
                Some(ep) => format!("{{\"target_epoch\":{ep}}}"),
                None => "{}".to_owned(),
            };
            client
                .post_json("/v1/config/rollback", Some(&payload))
                .await?
        }
        ApiAction::Upstreams => client.get("/v1/upstreams").await?,
        ApiAction::Bans => client.get("/v1/waf/bans").await?,
        ApiAction::Certs => client.get("/v1/certs").await?,
        ApiAction::Metrics => client.get("/v1/metrics").await?,
    };

    if !resp.is_success() {
        return Err(CliError::AdminApi(format!(
            "Admin API returned HTTP {}: {}",
            resp.status,
            resp.body.trim()
        )));
    }

    writeln!(stdout, "{}", resp.body.trim()).map_err(|e| CliError::Io(e.to_string()))?;
    Ok(())
}

// ============================================================================
// Offline Route Resolution Simulator (`nginora explain-route`)
// ============================================================================

/// Executes `nginora explain-route` offline using `nginora_router::HttpRouter::explain_route`.
pub fn execute_explain_route<W: Write>(
    cli: &Cli,
    args: &ExplainRouteArgs,
    stdout: &mut W,
) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let output = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        cli.strict,
    )?;

    let port = args
        .port
        .unwrap_or(if args.scheme.eq_ignore_ascii_case("http") {
            80
        } else {
            443
        });
    let listener = format!("0.0.0.0:{port}");

    let router = HttpRouter::compile(&output.config.http)
        .map_err(|e| CliError::Validation(format!("router compilation failed: {e}")))?;
    let explanation = router
        .explain_route(&listener, &args.host, &args.path, &args.method)
        .map_err(|e| CliError::Validation(format!("route evaluation failed: {e}")))?;

    match args.format {
        OutputFormat::Json => {
            let json = serde_json::to_string_pretty(&explanation)
                .map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(stdout, "{json}").map_err(|e| CliError::Io(e.to_string()))?;
        }
        OutputFormat::Text => {
            writeln!(
                stdout,
                "Listener: {}\nHost: {} -> server={:?} (tier={:?}, pattern={})\nURI: {} (args={}) -> location={:?} (tier={:?}, pattern={}, internal_redirects={})",
                explanation.listener,
                explanation.normalized_host,
                explanation.server_id,
                explanation.host_tier,
                explanation.matched_server_name.as_deref().unwrap_or("<none>"),
                explanation.normalized_uri,
                explanation.args,
                explanation.location_id,
                explanation.location_tier,
                explanation.matched_location_pattern.as_deref().unwrap_or("<none>"),
                explanation.internal_redirects,
            )
            .map_err(|e| CliError::Io(e.to_string()))?;
            if let Some(status) = explanation.short_circuit_status {
                writeln!(
                    stdout,
                    "Short-Circuit: HTTP {status} {}",
                    explanation.redirect_location.as_deref().unwrap_or("")
                )
                .map_err(|e| CliError::Io(e.to_string()))?;
            }
            if let (Some(auth), Some(up_uri)) =
                (&explanation.upstream_authority, &explanation.upstream_uri)
            {
                writeln!(stdout, "Upstream Target: {auth}{up_uri}")
                    .map_err(|e| CliError::Io(e.to_string()))?;
            }
            for (idx, step) in explanation.steps.iter().enumerate() {
                writeln!(stdout, "  {}. {step}", idx.saturating_add(1))
                    .map_err(|e| CliError::Io(e.to_string()))?;
            }
        }
    }
    Ok(())
}

fn resolve_effective_pid_path(cli: &Cli) -> PathBuf {
    let conf_path = cli.resolved_config_path();
    if let Ok(out) = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        false,
    ) {
        return resolve_prefix_path(&cli.prefix, &out.config.main.pid);
    }
    if let Some(globals) = &cli.global_directives {
        let mut fallback_cfg = NginoraConfig::default();
        if crate::lifecycle::apply_global_directives(&mut fallback_cfg, globals).is_ok() {
            return resolve_prefix_path(&cli.prefix, &fallback_cfg.main.pid);
        }
    }
    resolve_prefix_path(&cli.prefix, DEFAULT_PID_PATH)
}

fn require_admin_endpoint(
    cli: &Cli,
    cfg: Option<&NginoraConfig>,
) -> Result<AdminEndpoint, CliError> {
    AdminEndpoint::from_config_or_override(cli.admin_endpoint.as_deref(), cfg, &cli.prefix)
        .ok_or_else(|| {
            CliError::AdminApi(
                "Admin API is not configured (`admin_api {}`) and no --admin-endpoint override was provided".to_owned(),
            )
        })
}

/// Top-level synchronous dispatcher driving CLI flags, subcommands, or daemon server startup.
///
/// Note: intentionally uses unlocked [`io::Stdout`] / [`io::Stderr`] writers for one-shot CLI
/// commands and holds zero stdio locks when entering [`crate::runtime::run_server_process`],
/// ensuring multi-threaded Pingora worker and background `tracing_subscriber` writes to `stderr`
/// never block on a main-thread `StderrLock`.
pub fn dispatch_cli(cli: Cli) -> Result<(), CliError> {
    if cli.show_version || cli.show_build_info {
        let mut stdout = io::stdout();
        return execute_version(&cli, &mut stdout);
    }

    if cli.test_and_dump {
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        return execute_test_config(&cli, true, &mut stdout, &mut stderr);
    }

    if cli.test_config {
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        return execute_test_config(&cli, false, &mut stdout, &mut stderr);
    }

    if let Some(sig_action) = cli.signal {
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        let rt = build_cli_control_runtime()?;
        return rt.block_on(execute_signal_action(
            &cli,
            sig_action,
            &mut stdout,
            &mut stderr,
        ));
    }

    if let Some(cmd) = &cli.command {
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        return match cmd {
            crate::args::Command::Fmt(args) => execute_fmt(&cli, args, &mut stdout),
            crate::args::Command::Lint(args) => {
                execute_audit(&cli, args, false, &mut stdout, &mut stderr)
            }
            crate::args::Command::Audit(args) => {
                execute_audit(&cli, args, true, &mut stdout, &mut stderr)
            }
            crate::args::Command::Diff(args) => execute_diff(&cli, args, &mut stdout),
            crate::args::Command::Dump(args) => execute_dump(&cli, args, &mut stdout),
            crate::args::Command::Reload(args) => {
                let rt = build_cli_control_runtime()?;
                rt.block_on(execute_reload(&cli, args, &mut stdout, &mut stderr))
            }
            crate::args::Command::Upgrade(args) => {
                execute_upgrade(&cli, args, &mut stdout, &mut stderr)
            }
            crate::args::Command::Acme(args) => {
                let rt = build_cli_control_runtime()?;
                rt.block_on(execute_acme(&cli, args, &mut stdout))
            }
            crate::args::Command::ExplainRoute(args) => {
                execute_explain_route(&cli, args, &mut stdout)
            }
            crate::args::Command::Api(args) => {
                let rt = build_cli_control_runtime()?;
                rt.block_on(execute_api(&cli, args, &mut stdout))
            }
        };
    }

    // No one-shot flag or subcommand: start the Pingora server process with zero stdio locks held!
    crate::runtime::run_server_process(&cli)
}

fn build_cli_control_runtime() -> Result<tokio::runtime::Runtime, CliError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Io(format!("failed to initialize CLI Tokio runtime: {e}")))
}
