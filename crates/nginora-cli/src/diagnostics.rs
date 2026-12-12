//! Source-spanned `miette` graphical diagnostics, `--strict` lint evaluation, security/compat
//! supplementary audit checks, AST `.conf` formatting, and secret redaction for `-T` / `dump`.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use miette::{GraphicalReportHandler, GraphicalTheme, LabeledSpan, NamedSource};
use nginora_ast::{ArgKind, ConfigFile, QuoteStyle, Statement};
use nginora_config::{
    CompileOutput, Diagnostic, DiagnosticCode, HeaderDirective, LocationModifier, NginoraConfig,
    Severity,
};

/// Wrapper adapting [`nginora_config::Diagnostic`] into a graphical [`miette::Diagnostic`] with
/// source snippet highlighting and actionable remediation hints.
#[derive(Debug)]
pub struct RichDiagnostic {
    /// Underlying structured diagnostic.
    pub inner: Diagnostic,
    /// Named source buffer for caret snippet rendering when source text is available.
    pub source: Option<NamedSource<String>>,
}

impl fmt::Display for RichDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.inner.message)
    }
}

impl std::error::Error for RichDiagnostic {}

impl miette::Diagnostic for RichDiagnostic {
    fn code<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        Some(Box::new(self.inner.code))
    }

    fn severity(&self) -> Option<miette::Severity> {
        Some(match self.inner.severity {
            Severity::Error => miette::Severity::Error,
            Severity::Warning => miette::Severity::Warning,
            Severity::Info => miette::Severity::Advice,
        })
    }

    fn help<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        self.inner
            .help
            .as_ref()
            .map(|h| Box::new(h.as_str()) as Box<dyn fmt::Display>)
    }

    fn source_code(&self) -> Option<&dyn miette::SourceCode> {
        self.source.as_ref().map(|s| s as &dyn miette::SourceCode)
    }

    fn labels(&self) -> Option<Box<dyn Iterator<Item = LabeledSpan> + '_>> {
        let span = self.inner.span?;
        self.source.as_ref()?;
        let label = LabeledSpan::at(span.to_miette_span(), self.inner.code.as_str());
        Some(Box::new(std::iter::once(label)))
    }
}

/// Renders a slice of [`Diagnostic`]s using `miette`'s graphical report handler (unicode carets,
/// code, severity, and help hints).
#[must_use]
pub fn render_diagnostics_graphical(
    source_name: &str,
    source_text: Option<&str>,
    diagnostics: &[Diagnostic],
) -> String {
    let handler = GraphicalReportHandler::new_themed(GraphicalTheme::unicode_nocolor());
    let mut out = String::new();

    for diag in diagnostics {
        let named_source = source_text.and_then(|src| {
            // Only attach the root file buffer when file_id == 0 and the span fits within `src`.
            let fits = diag.span.is_some_and(|sp| {
                sp.file_id.0 == 0 && sp.offset.saturating_add(sp.len) <= src.len()
            });
            if fits {
                Some(NamedSource::new(source_name, src.to_owned()))
            } else {
                None
            }
        });

        let rich = RichDiagnostic {
            inner: diag.clone(),
            source: named_source,
        };
        let mut buf = String::new();
        if handler.render_report(&mut buf, &rich).is_ok() {
            out.push_str(&buf);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        } else {
            out.push_str(&format!("[{}] {}\n", diag.code, diag.message));
            if let Some(help) = &diag.help {
                out.push_str(&format!("  help: {help}\n"));
            }
        }
    }

    out
}

/// Evaluates whether a list of diagnostics contains any fatal failure, taking `--strict` into
/// account (which promotes [`Severity::Warning`] to fatal).
#[must_use]
pub fn has_fatal_diagnostics(diagnostics: &[Diagnostic], strict: bool) -> bool {
    diagnostics.iter().any(|d| match d.severity {
        Severity::Error => true,
        Severity::Warning => strict,
        Severity::Info => false,
    })
}

/// Promotes warning diagnostics to errors in-place when `strict` is enabled.
pub fn apply_strict_mode(diagnostics: &mut [Diagnostic], strict: bool) {
    if !strict {
        return;
    }
    for diag in diagnostics {
        if diag.severity == Severity::Warning {
            diag.severity = Severity::Error;
        }
    }
}

/// Runs supplementary Nginx compatibility & security lint checks on a compiled [`NginoraConfig`],
/// merging any findings without duplicating diagnostics already emitted by `nginora-config`.
pub fn collect_audit_diagnostics(output: &CompileOutput) -> Vec<Diagnostic> {
    let mut all = output.diagnostics.clone();
    let mut seen: BTreeSet<(DiagnosticCode, String)> =
        all.iter().map(|d| (d.code, d.message.clone())).collect();

    let cfg = &output.config;
    let http_has_add_headers = !cfg.http.add_headers.is_empty();
    let http_has_proxy_headers = !cfg.http.proxy_set_headers.is_empty();

    for (srv_idx, server) in cfg.http.servers.iter().enumerate() {
        let srv_label = server
            .server_names
            .first()
            .cloned()
            .unwrap_or_else(|| format!("server#{srv_idx}"));

        // Weak TLS protocol check (`NGN-W0210`)
        for proto in &server.ssl.protocols {
            if matches!(
                proto.as_str(),
                "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.0" | "TLSv1.1"
            ) {
                push_unique(
                    &mut all,
                    &mut seen,
                    Diagnostic::warning(
                        DiagnosticCode::W0210,
                        format!(
                            "server '{srv_label}' enables deprecated protocol '{proto}' in ssl_protocols"
                        ),
                        None,
                        Some("restrict ssl_protocols to 'TLSv1.2 TLSv1.3'".to_owned()),
                    ),
                );
            }
        }

        if http_has_add_headers && wipes_parent_headers(&server.add_headers) {
            push_unique(
                &mut all,
                &mut seen,
                Diagnostic::warning(
                    DiagnosticCode::W0201,
                    format!(
                        "server '{srv_label}' defines add_header without 'inherit', wiping http-level headers"
                    ),
                    None,
                    Some("append 'inherit' to child add_header directives to retain parent security headers".to_owned()),
                ),
            );
        }

        let parent_has_add = http_has_add_headers || !server.add_headers.is_empty();
        let parent_has_proxy = http_has_proxy_headers || !server.proxy_set_headers.is_empty();

        // Check shadowed regex locations & location-level traps
        let mut preferential_prefixes: Vec<&str> = Vec::new();
        for loc in &server.locations {
            if loc.modifier == LocationModifier::PreferentialPrefix {
                preferential_prefixes.push(loc.pattern.as_str());
            }
        }

        for loc in &server.locations {
            if parent_has_add && wipes_parent_headers(&loc.add_headers) {
                push_unique(
                    &mut all,
                    &mut seen,
                    Diagnostic::warning(
                        DiagnosticCode::W0201,
                        format!(
                            "location '{}' in server '{srv_label}' defines add_header without 'inherit', wiping parent headers",
                            loc.pattern
                        ),
                        None,
                        Some(
                            "append 'inherit' to add_header or repeat parent security headers"
                                .to_owned(),
                        ),
                    ),
                );
            }

            if parent_has_proxy && wipes_parent_headers(&loc.proxy_set_headers) {
                push_unique(
                    &mut all,
                    &mut seen,
                    Diagnostic::warning(
                        DiagnosticCode::W0202,
                        format!(
                            "location '{}' in server '{srv_label}' defines proxy_set_header, replacing inherited parent proxy_set_header directives",
                            loc.pattern
                        ),
                        None,
                        Some(
                            "ensure Host/X-Forwarded-* headers are explicitly set or use 'inherit'"
                                .to_owned(),
                        ),
                    ),
                );
            }

            // `proxy_pass` trailing-slash mismatch (`NGN-W0205`)
            if matches!(
                loc.modifier,
                LocationModifier::Prefix | LocationModifier::PreferentialPrefix
            ) && loc.pattern != "/"
                && let Some(pp) = &loc.proxy_pass
                && has_proxy_pass_uri_component(pp)
            {
                let loc_trailing = loc.pattern.ends_with('/');
                let pp_trailing = pp.ends_with('/');
                if loc_trailing != pp_trailing {
                    push_unique(
                        &mut all,
                        &mut seen,
                        Diagnostic::warning(
                            DiagnosticCode::W0205,
                            format!(
                                "location '{}' and proxy_pass '{pp}' have mismatched trailing slashes",
                                loc.pattern
                            ),
                            None,
                            Some("align trailing '/' on both location prefix and proxy_pass URI to avoid path concatenation bugs".to_owned()),
                        ),
                    );
                }
            }

            // Shadowed regex location check (`NGN-W0215`)
            if matches!(
                loc.modifier,
                LocationModifier::RegexCaseSensitive | LocationModifier::RegexCaseInsensitive
            ) {
                if let Some(lit_prefix) = literal_regex_prefix(&loc.pattern) {
                    for pref in &preferential_prefixes {
                        if lit_prefix.starts_with(pref) {
                            push_unique(
                                &mut all,
                                &mut seen,
                                Diagnostic::warning(
                                    DiagnosticCode::W0215,
                                    format!(
                                        "regex location '{}' in server '{srv_label}' is shadowed by preferential prefix 'location ^~ {pref}'",
                                        loc.pattern
                                    ),
                                    None,
                                    Some("remove '^~' on the prefix location or move logic into a nested location".to_owned()),
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    all
}

fn push_unique(
    out: &mut Vec<Diagnostic>,
    seen: &mut BTreeSet<(DiagnosticCode, String)>,
    diag: Diagnostic,
) {
    let key = (diag.code, diag.message.clone());
    if seen.insert(key) {
        out.push(diag);
    }
}

fn wipes_parent_headers(headers: &[HeaderDirective]) -> bool {
    !headers.is_empty() && headers.iter().any(|h| !h.inherit)
}

fn has_proxy_pass_uri_component(proxy_pass: &str) -> bool {
    let stripped = proxy_pass
        .strip_prefix("http://")
        .or_else(|| proxy_pass.strip_prefix("https://"))
        .unwrap_or(proxy_pass);
    stripped.contains('/')
}

fn literal_regex_prefix(pattern: &str) -> Option<&str> {
    let rest = pattern.strip_prefix('^')?;
    let end = rest
        .find([
            '.', '*', '+', '?', '(', ')', '[', ']', '{', '}', '|', '\\', '$',
        ])
        .unwrap_or(rest.len());
    let prefix = rest.get(..end)?;
    if prefix.starts_with('/') && prefix.len() > 1 {
        Some(prefix)
    } else {
        None
    }
}

/// Checks certificate readability on disk for any explicitly configured `ssl_certificate` /
/// `ssl_certificate_key` files when running `nginora -t`.
///
/// Relative certificate paths are resolved against `prefix`. If a path does not exist, an
/// `NGN-E0103` error diagnostic is returned so operators catch unreadable certs before reload!
pub fn verify_configured_cert_files(cfg: &NginoraConfig, prefix: &Path) -> Vec<Diagnostic> {
    let mut errs = Vec::new();
    for (idx, server) in cfg.http.servers.iter().enumerate() {
        let label = server
            .server_names
            .first()
            .map_or("default", String::as_str);
        if let Some(cert_path) = &server.ssl.certificate {
            let resolved = resolve_against_prefix(prefix, cert_path);
            if let Err(err) = std::fs::metadata(&resolved) {
                errs.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "cannot read ssl_certificate '{}' for server '{label}' (#{idx}): {err}",
                        resolved.display()
                    ),
                    None,
                    Some("verify certificate path and read permissions".to_owned()),
                ));
            }
        }
        if let Some(key_secret) = &server.ssl.certificate_key {
            let key_path = key_secret.expose();
            if !key_path.is_empty() {
                let resolved = resolve_against_prefix(prefix, key_path);
                if let Err(err) = std::fs::metadata(&resolved) {
                    errs.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!(
                            "cannot read ssl_certificate_key '{}' for server '{label}' (#{idx}): {err}",
                            resolved.display()
                        ),
                        None,
                        Some("verify private key path and read permissions".to_owned()),
                    ));
                }
            }
        }
    }
    errs
}

fn resolve_against_prefix(prefix: &Path, raw: &str) -> std::path::PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        prefix.join(p)
    }
}

// ============================================================================
// Canonical `.conf` Formatter & Expanded Redacted Config Dumper (`fmt`, `-T`, `dump`)
// ============================================================================

/// Sensitive directive names whose argument values MUST be redacted in `nginora -T` and
/// `nginora dump --format conf`.
const SENSITIVE_DIRECTIVES: &[&str] = &[
    "ssl_certificate_key",
    "proxy_ssl_certificate_key",
    "bearer_token",
    "dns_token",
    "secret",
    "rate_limit_backend",
];

/// Formats a parsed [`ConfigFile`] AST into canonical 4-space-indented Nginx `.conf` text,
/// optionally redacting sensitive secret arguments.
#[must_use]
pub fn format_ast(ast: &ConfigFile, redact_secrets: bool) -> String {
    let mut out = String::new();
    format_statements(&ast.statements, 0, redact_secrets, &mut out);
    out
}

fn format_statements(
    statements: &[Statement],
    indent_level: usize,
    redact_secrets: bool,
    out: &mut String,
) {
    let indent = "    ".repeat(indent_level);
    for (idx, stmt) in statements.iter().enumerate() {
        if idx > 0 && stmt.is_block() && indent_level <= 1 {
            out.push('\n');
        }
        out.push_str(&indent);
        out.push_str(&format_argument(&stmt.head, false));

        let is_sensitive = redact_secrets
            && SENSITIVE_DIRECTIVES
                .iter()
                .any(|&name| name.eq_ignore_ascii_case(stmt.name()));

        for (arg_idx, arg) in stmt.args.iter().enumerate() {
            out.push(' ');
            if is_sensitive && should_redact_arg(stmt.name(), arg_idx, arg.as_str()) {
                out.push_str("\"[REDACTED]\"");
            } else {
                out.push_str(&format_argument(arg, false));
            }
        }

        if let Some(children) = &stmt.block {
            out.push_str(" {\n");
            format_statements(
                children,
                indent_level.saturating_add(1),
                redact_secrets,
                out,
            );
            out.push_str(&indent);
            out.push_str("}\n");
        } else {
            out.push_str(";\n");
        }
    }
}

fn should_redact_arg(directive: &str, arg_idx: usize, val: &str) -> bool {
    if directive.eq_ignore_ascii_case("rate_limit_backend") {
        return arg_idx == 0 || val.contains("://");
    }
    true
}

fn format_argument(arg: &nginora_ast::Argument, force_quote: bool) -> String {
    match &arg.kind {
        ArgKind::DoubleQuoted => format!("\"{}\"", escape_double_quoted(&arg.value)),
        ArgKind::SingleQuoted => format!("'{}'", arg.value),
        ArgKind::KvQuoted { key, quote } => match quote {
            QuoteStyle::Double => format!("{key}=\"{}\"", escape_double_quoted(&arg.value)),
            QuoteStyle::Single => format!("{key}='{}'", arg.value),
        },
        ArgKind::Unquoted => {
            if force_quote
                || arg.value.is_empty()
                || arg.value.contains(char::is_whitespace)
                || arg.value.contains(';')
            {
                format!("\"{}\"", escape_double_quoted(&arg.value))
            } else if !arg.raw.is_empty() {
                arg.raw.clone()
            } else {
                arg.value.clone()
            }
        }
    }
}

fn escape_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

/// Expands `include` directives recursively (up to depth 16, cycle-checked, lexicographically
/// sorted globs) and redacts secret directives for `nginora -T`.
pub fn expand_and_redact_conf_file(
    root_path: &Path,
    prefix: &Path,
) -> Result<String, Vec<Diagnostic>> {
    let mut visited = BTreeSet::new();
    expand_conf_recursive(root_path, prefix, 0, &mut visited)
}

fn expand_conf_recursive(
    path: &Path,
    prefix: &Path,
    depth: usize,
    visited: &mut BTreeSet<std::path::PathBuf>,
) -> Result<String, Vec<Diagnostic>> {
    if depth > 16 {
        return Err(vec![Diagnostic::error(
            DiagnosticCode::E0006,
            format!(
                "include nesting depth exceeds maximum limit (16) at '{}'",
                path.display()
            ),
            None,
            Some("flatten nested include chains".to_owned()),
        )]);
    }

    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canonical.clone()) {
        return Err(vec![Diagnostic::error(
            DiagnosticCode::E0005,
            format!("circular include detected for '{}'", path.display()),
            None,
            Some("remove recursive include cycle".to_owned()),
        )]);
    }

    let raw = std::fs::read_to_string(path).map_err(|err| {
        vec![Diagnostic::error(
            DiagnosticCode::E0004,
            format!("failed to read '{}': {err}", path.display()),
            None,
            Some("verify file path and read permissions".to_owned()),
        )]
    })?;

    let mut out = format!("# configuration file {}:\n", path.display());
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(include_arg) = parse_simple_include_directive(trimmed) {
            let base_dir = path.parent().unwrap_or(prefix);
            let pattern_path = if Path::new(&include_arg).is_absolute() {
                std::path::PathBuf::from(&include_arg)
            } else {
                base_dir.join(&include_arg)
            };
            let pattern_str = pattern_path.to_string_lossy();
            if pattern_str.contains('*') || pattern_str.contains('?') || pattern_str.contains('[') {
                let mut matched_paths = Vec::new();
                if let Ok(entries) = glob_literal_or_dir(&pattern_path) {
                    matched_paths = entries;
                }
                matched_paths.sort();
                for inc_path in matched_paths {
                    let expanded =
                        expand_conf_recursive(&inc_path, prefix, depth.saturating_add(1), visited)?;
                    out.push_str(&expanded);
                }
            } else {
                let expanded =
                    expand_conf_recursive(&pattern_path, prefix, depth.saturating_add(1), visited)?;
                out.push_str(&expanded);
            }
        } else {
            out.push_str(&redact_conf_line(line));
            out.push('\n');
        }
    }

    visited.remove(&canonical);
    Ok(out)
}

fn parse_simple_include_directive(trimmed: &str) -> Option<String> {
    if trimmed.starts_with('#') {
        return None;
    }
    let rest = trimmed.strip_prefix("include")?;
    let first = rest.chars().next()?;
    if !first.is_whitespace() {
        return None;
    }
    let without_comment = rest.split('#').next().unwrap_or(rest).trim();
    let arg = without_comment.strip_suffix(';')?.trim();
    let unquoted = arg
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| arg.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(arg);
    if unquoted.is_empty() {
        None
    } else {
        Some(unquoted.to_owned())
    }
}

/// Lightweight directory wildcard matcher for `dir/*.conf` patterns so `nginora-cli` needs no
/// direct `glob` dependency.
fn glob_literal_or_dir(pattern_path: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    let Some(parent) = pattern_path.parent() else {
        return Ok(Vec::new());
    };
    let Some(file_pat) = pattern_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(Vec::new());
    };
    if !parent.exists() {
        return Ok(Vec::new());
    }
    let mut results = Vec::new();
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && wildcard_match(file_pat, name)
            && path.is_file()
        {
            results.push(path);
        }
    }
    Ok(results)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some((prefix, suffix)) = pattern.split_once('*')
        && !suffix.contains('*')
    {
        return text.starts_with(prefix)
            && text.ends_with(suffix)
            && text.len() >= prefix.len().saturating_add(suffix.len());
    }
    pattern == text
}

/// Redacts inline sensitive directives on a raw `.conf` line while preserving indentation.
#[must_use]
pub fn redact_conf_line(line: &str) -> String {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') || trimmed.is_empty() {
        return line.to_owned();
    }
    let leading_ws_len = line.len().saturating_sub(trimmed.len());
    let leading_ws = line.get(..leading_ws_len).unwrap_or("");

    for &directive in SENSITIVE_DIRECTIVES {
        if let Some(rest) = trimmed.strip_prefix(directive)
            && rest.chars().next().is_some_and(char::is_whitespace)
            && trimmed.trim_end().ends_with(';')
        {
            if directive == "rate_limit_backend" {
                // Keep non-URL parameters after the redacted URL
                let args_part = rest.trim().strip_suffix(';').unwrap_or(rest.trim());
                let mut tokens = args_part.split_whitespace();
                let _url = tokens.next();
                let remaining: Vec<&str> = tokens.collect();
                if remaining.is_empty() {
                    return format!("{leading_ws}{directive} \"[REDACTED]\";");
                }
                return format!(
                    "{leading_ws}{directive} \"[REDACTED]\" {};",
                    remaining.join(" ")
                );
            }
            return format!("{leading_ws}{directive} \"[REDACTED]\";");
        }
    }
    line.to_owned()
}
