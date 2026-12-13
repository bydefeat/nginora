//! AST-to-IR lowering, directive context/arity/type validation, and Nginx inheritance
//! (`main` -> `http` -> `server` -> `location` -> `nested_location`).

use std::path::PathBuf;

use ipnet::IpNet;
use nginora_ast::{ArgKind, Argument, SourceSpan, Statement};

use crate::include::MAX_MERGED_BLOCK_DEPTH;
use crate::units::{
    arg_full_text, extract_kv, normalize_listen_addr, parse_cidr_or_ip, parse_octal_mode,
    parse_on_off, validate_upstream_peer_addr,
};
use crate::{
    AccessLogConfig, AccessRule, AcmeChallenge, AcmeConfig, AdminApiConfig, AuthRequestConfig,
    CacheZoneConfig, CompressionConfig, Diagnostic, DiagnosticCode, DisableSymlinks,
    DnsResolverConfig, DurationSpec, ErrorLogConfig, ErrorPageDirective, EventsConfig,
    FastCgiConfig, GeoConfig, HeaderDirective, HealthCheckConfig, HealthCheckType, HttpConfig,
    IfBlockConfig, IfCondition, JsChallengeConfig, LargeClientHeaderBuffers, LbAlgorithm,
    LimitConnDirective, LimitConnZoneConfig, LimitExceptConfig, LimitReqDirective,
    LimitReqZoneConfig, ListenConfig, LocationConfig, LocationModifier, MapConfig, MetricsConfig,
    MirrorConfig, NginoraConfig, OnBodyLimit, ProxySslConfig, RateLimitBackendConfig, RateSpec,
    ReturnDirective, RewriteFlag, RewriteRule, SecretString, ServerConfig, ShutdownSignalMode,
    SizeBytes, SplitClientsConfig, SslConfig, TracingConfig, UpstreamConfig, UpstreamServerConfig,
    WafConfig, WafMode, WafRuleset, WorkerProcesses,
};

/// Options controlling configuration compilation, strictness, and CLI overrides.
#[derive(Debug, Clone)]
pub struct CompileOptions {
    /// Promote `NGN-Wxxxx` warnings to fatal errors (`--strict`).
    pub strict: bool,
    /// Downgrade unknown directives (`NGN-E0104`) to warnings (`--ignore-unknown-directives`).
    pub ignore_unknown_directives: bool,
    /// Permit `include` directives (`true` for disk configs, `false` for untrusted API pushes).
    pub allow_includes: bool,
    /// Optional Nginx `-p` prefix directory for relative paths.
    pub prefix_dir: Option<PathBuf>,
    /// Optional Nginx `-g "<directives>"` global directive injection.
    pub global_directives: Option<String>,
    /// Optional base directory when compiling from an in-memory string.
    pub base_dir: Option<PathBuf>,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            strict: false,
            ignore_unknown_directives: false,
            allow_includes: true,
            prefix_dir: None,
            global_directives: None,
            base_dir: None,
        }
    }
}

impl CompileOptions {
    /// Hardened options for untrusted or Admin-API-pushed in-memory `.conf` bodies
    /// (`allow_includes = false`, `NGN-SEC-048`).
    #[must_use]
    pub fn for_api_push() -> Self {
        Self {
            allow_includes: false,
            ..Self::default()
        }
    }
}

/// Spanned metadata captured during AST lowering for cross-cutting validation and linting.
#[derive(Debug, Default)]
pub(crate) struct ValidationMeta {
    pub default_server_spans: Vec<(String, SourceSpan)>,
    pub admin_api_span: Option<SourceSpan>,
    pub acme_span: Option<SourceSpan>,
    pub rate_limit_backend_span: Option<SourceSpan>,
    pub server_acme_spans: Vec<SourceSpan>,
    pub map_spans: Vec<SourceSpan>,
    pub geo_spans: Vec<SourceSpan>,
    pub split_clients_spans: Vec<SourceSpan>,
    pub limit_req_refs: Vec<(String, SourceSpan)>,
    pub limit_conn_refs: Vec<(String, SourceSpan)>,
    pub proxy_cache_refs: Vec<(String, SourceSpan)>,
    pub ssl_protocol_tokens: Vec<(String, SourceSpan)>,
    pub location_checks: Vec<LocationCheckMeta>,
    pub sibling_location_groups: Vec<Vec<(LocationModifier, String, SourceSpan)>>,
}

#[derive(Debug)]
pub(crate) struct LocationCheckMeta {
    pub modifier: LocationModifier,
    pub pattern: String,
    pub proxy_pass: Option<(String, SourceSpan)>,
}

/// Inheritable directives flowing down `http` -> `server` -> `location` -> `nested_location`.
#[derive(Debug, Clone, Default)]
struct InheritedProps {
    client_max_body_size: Option<SizeBytes>,
    underscores_in_headers: bool,
    add_headers: Vec<HeaderDirective>,
    proxy_set_headers: Vec<HeaderDirective>,
    waf: Option<WafConfig>,
    waf_allow_compressed_explicit: bool,
    ssl: SslConfig,
    http2: bool,
    static_root: Option<String>,
    static_index: Vec<String>,
    static_autoindex: bool,
    static_etag: Option<bool>,
    static_disable_symlinks: DisableSymlinks,
    error_pages: Vec<ErrorPageDirective>,
    limit_reqs: Vec<LimitReqDirective>,
    limit_conns: Vec<LimitConnDirective>,
    limit_req_dry_run: bool,
    proxy_http_version: Option<String>,
    proxy_connect_timeout: Option<DurationSpec>,
    proxy_read_timeout: Option<DurationSpec>,
    proxy_send_timeout: Option<DurationSpec>,
    proxy_buffering: Option<bool>,
    proxy_intercept_errors: bool,
    proxy_next_upstream: Vec<String>,
    proxy_next_upstream_tries: Option<u32>,
    proxy_next_upstream_timeout: Option<DurationSpec>,
    proxy_hide_headers: Vec<String>,
    proxy_pass_headers: Vec<String>,
    proxy_redirects: Vec<(String, String)>,
    proxy_ssl: ProxySslConfig,
    proxy_cache: Option<String>,
    proxy_cache_key: Option<String>,
    proxy_cache_valid: Vec<(Vec<u16>, DurationSpec)>,
    proxy_cache_bypass: Vec<String>,
    proxy_no_cache: Vec<String>,
    expires: Option<String>,
    fastcgi_params: Vec<(String, String)>,
    fastcgi_index: Option<String>,
    fastcgi_read_timeout: Option<DurationSpec>,
    fastcgi_send_timeout: Option<DurationSpec>,
    fastcgi_keep_conn: bool,
    auth_request: Option<AuthRequestConfig>,
    mirror: Option<MirrorConfig>,
}

#[derive(Debug, Default)]
struct PartialWaf {
    mode: Option<WafMode>,
    ruleset: Option<WafRuleset>,
    anomaly_threshold: Option<u32>,
    inspect_body_limit: Option<SizeBytes>,
    on_body_limit: Option<OnBodyLimit>,
    allow_compressed_request_body: Option<bool>,
    exclude_rules: Vec<u32>,
    js_challenge: Option<JsChallengeConfig>,
}

impl PartialWaf {
    fn merge_over(
        self,
        parent: Option<&WafConfig>,
        allow_compressed_explicit: &mut bool,
        mode_explicit_in_scope: &mut bool,
    ) -> WafConfig {
        let mut base = parent.cloned().unwrap_or_default();
        if let Some(m) = self.mode {
            base.mode = m;
            *mode_explicit_in_scope = true;
        }
        base.mode_explicit = *mode_explicit_in_scope;
        if let Some(r) = self.ruleset {
            base.ruleset = r;
        }
        if let Some(t) = self.anomaly_threshold {
            base.anomaly_threshold = t;
        }
        if let Some(lim) = self.inspect_body_limit {
            base.inspect_body_limit = lim;
        }
        if let Some(on_lim) = self.on_body_limit {
            base.on_body_limit = on_lim;
        }
        if let Some(allow_comp) = self.allow_compressed_request_body {
            base.allow_compressed_request_body = allow_comp;
            *allow_compressed_explicit = true;
        } else if !*allow_compressed_explicit {
            base.allow_compressed_request_body = !matches!(base.ruleset, WafRuleset::CrsStrict);
        }
        for rule_id in self.exclude_rules {
            if !base.exclude_rules.contains(&rule_id) {
                base.exclude_rules.push(rule_id);
            }
        }
        if let Some(jsc) = self.js_challenge {
            base.js_challenge = Some(jsc);
        }
        base
    }
}

pub(crate) struct LoweringEngine<'a> {
    opts: &'a CompileOptions,
    pub config: NginoraConfig,
    pub diagnostics: Vec<Diagnostic>,
    pub meta: ValidationMeta,
}

impl<'a> LoweringEngine<'a> {
    pub fn new(opts: &'a CompileOptions) -> Self {
        Self {
            opts,
            config: NginoraConfig::default(),
            diagnostics: Vec::new(),
            meta: ValidationMeta::default(),
        }
    }

    pub fn lower_root(&mut self, statements: &[Statement]) {
        for stmt in statements {
            if !self.check_identifier_head(stmt, "main") {
                continue;
            }
            self.lower_main_stmt(stmt);
        }
    }

    fn check_identifier_head(&mut self, stmt: &Statement, ctx_name: &str) -> bool {
        let name = stmt.name();
        let valid = !name.is_empty()
            && stmt.head.kind == ArgKind::Unquoted
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0104,
                format!("invalid directive identifier '{name}' in '{ctx_name}' context"),
                Some(stmt.head.span),
                Some("directive names in this context must be bare identifiers".to_owned()),
            ));
        }
        valid
    }

    fn emit_unknown_or_misplaced(&mut self, stmt: &Statement, ctx_name: &str) {
        let name = stmt.name();
        if let Some(hint) = unsupported_directive_hint(name) {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0199,
                format!("unsupported Nginx directive '{name}' in '{ctx_name}' context"),
                Some(stmt.head.span),
                Some(hint.to_owned()),
            ));
            return;
        }

        if let Some(allowed_contexts) = known_directive_contexts(name) {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0101,
                format!(
                    "directive '{name}' is not allowed in '{ctx_name}' context (allowed in: {allowed_contexts})"
                ),
                Some(stmt.head.span),
                Some(format!("move '{name}' into a {allowed_contexts} block")),
            ));
            return;
        }

        if self.opts.ignore_unknown_directives {
            self.diagnostics.push(Diagnostic::warning(
                DiagnosticCode::E0104,
                format!(
                    "unknown directive '{name}' in '{ctx_name}' context (ignored via --ignore-unknown-directives)"
                ),
                Some(stmt.head.span),
                None,
            ));
        } else {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0104,
                format!("unknown directive '{name}' in '{ctx_name}' context"),
                Some(stmt.head.span),
                Some(
                    "check directive spelling or consult docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md"
                        .to_owned(),
                ),
            ));
        }
    }

    fn emit_tier3_noop(&mut self, stmt: &Statement, note: &str) {
        self.diagnostics.push(Diagnostic::info(
            DiagnosticCode::I0301,
            format!(
                "directive '{}' accepted as Pingora-managed compatibility no-op ({note})",
                stmt.name()
            ),
            Some(stmt.head.span),
            None,
        ));
    }

    fn require_simple(
        &mut self,
        stmt: &Statement,
        min_args: usize,
        max_args: Option<usize>,
    ) -> bool {
        if stmt.is_block() {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0102,
                format!(
                    "directive '{}' is a simple directive and cannot have a '{{ ... }}' block",
                    stmt.name()
                ),
                Some(stmt.span),
                Some("terminate this directive with ';'".to_owned()),
            ));
            return false;
        }
        let n = stmt.args.len();
        let too_many = max_args.is_some_and(|max| n > max);
        if n < min_args || too_many {
            let expected = match max_args {
                Some(max) if max == min_args => format!("exactly {min_args}"),
                Some(max) => format!("{min_args}..={max}"),
                None => format!("at least {min_args}"),
            };
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0102,
                format!(
                    "directive '{}' expects {expected} argument(s), got {n}",
                    stmt.name()
                ),
                Some(stmt.span),
                None,
            ));
            return false;
        }
        true
    }

    fn require_block<'s>(
        &mut self,
        stmt: &'s Statement,
        min_args: usize,
        max_args: Option<usize>,
    ) -> Option<&'s [Statement]> {
        let Some(children) = stmt.block.as_deref() else {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0102,
                format!(
                    "directive '{}' requires a '{{ ... }}' block body",
                    stmt.name()
                ),
                Some(stmt.span),
                Some(format!("open a block: '{} ... {{ ... }}'", stmt.name())),
            ));
            return None;
        };
        let n = stmt.args.len();
        let too_many = max_args.is_some_and(|max| n > max);
        if n < min_args || too_many {
            let expected = match max_args {
                Some(max) if max == min_args => format!("exactly {min_args}"),
                Some(max) => format!("{min_args}..={max}"),
                None => format!("at least {min_args}"),
            };
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0102,
                format!(
                    "block directive '{}' expects {expected} argument(s), got {n}",
                    stmt.name()
                ),
                Some(stmt.span),
                None,
            ));
            return None;
        }
        Some(children)
    }

    // ========================================================================
    // `main` Context
    // ========================================================================

    fn lower_main_stmt(&mut self, stmt: &Statement) {
        match stmt.name() {
            "worker_processes" => {
                if !self.require_simple(stmt, 1, Some(1)) {
                    return;
                }
                if let Some(arg) = stmt.args.first() {
                    if arg.as_str() == "auto" {
                        self.config.main.worker_processes = WorkerProcesses::Auto;
                    } else {
                        match arg.as_str().parse::<usize>() {
                            Ok(n) if n >= 1 => {
                                self.config.main.worker_processes = WorkerProcesses::Count(n);
                            }
                            _ => self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!(
                                    "invalid worker_processes '{}': expected 'auto' or positive integer",
                                    arg.as_str()
                                ),
                                Some(arg.span),
                                None,
                            )),
                        }
                    }
                }
            }
            "user" => {
                if !self.require_simple(stmt, 1, Some(2)) {
                    return;
                }
                if let Some(u) = stmt.args.first() {
                    self.config.main.user = Some(u.as_str().to_owned());
                }
                self.config.main.group = stmt.args.get(1).map(|g| g.as_str().to_owned());
            }
            "pid" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        self.config.main.pid = arg.as_str().to_owned();
                    }
                }
            }
            "daemon" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        match parse_on_off(arg.as_str()) {
                            Ok(v) => self.config.main.daemon = v,
                            Err(msg) => self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                msg,
                                Some(arg.span),
                                None,
                            )),
                        }
                    }
                }
            }
            "error_log" => {
                if let Some(cfg) = self.parse_error_log(stmt) {
                    self.config.main.error_log = cfg;
                }
            }
            "upgrade_sock" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        self.config.main.upgrade_sock = arg.as_str().to_owned();
                    }
                }
            }
            "grace_period_seconds" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        if let Some(secs) = self.parse_seconds_or_duration(arg) {
                            self.config.main.grace_period_seconds = secs;
                        }
                    }
                }
            }
            "graceful_shutdown_timeout_seconds" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        if let Some(secs) = self.parse_seconds_or_duration(arg) {
                            self.config.main.graceful_shutdown_timeout_seconds = secs;
                        }
                    }
                }
            }
            "auto_upgrade_on_listener_change" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        match parse_on_off(arg.as_str()) {
                            Ok(v) => self.config.main.auto_upgrade_on_listener_change = v,
                            Err(msg) => self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                msg,
                                Some(arg.span),
                                None,
                            )),
                        }
                    }
                }
            }
            "shutdown_on_sigterm" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        match arg.as_str() {
                            "fast" => {
                                self.config.main.shutdown_on_sigterm = ShutdownSignalMode::Fast;
                            }
                            "graceful" => {
                                self.config.main.shutdown_on_sigterm = ShutdownSignalMode::Graceful;
                            }
                            other => self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!(
                                    "invalid shutdown_on_sigterm '{other}': expected 'fast' or 'graceful'"
                                ),
                                Some(arg.span),
                                None,
                            )),
                        }
                    }
                }
            }
            "worker_rlimit_nofile"
            | "pcre_jit"
            | "timer_resolution"
            | "working_directory"
            | "env"
            | "thread_pool"
            | "lock_file"
            | "master_process"
            | "worker_priority"
            | "worker_cpu_affinity"
            | "worker_shutdown_timeout"
            | "ssl_engine" => {
                if self.require_simple(stmt, 1, None) {
                    self.emit_tier3_noop(
                        stmt,
                        "Tokio/Pingora runtime manages OS resources natively",
                    );
                }
            }
            "events" => {
                if let Some(children) = self.require_block(stmt, 0, Some(0)) {
                    self.lower_events_block(children);
                }
            }
            "admin_api" => {
                if let Some(children) = self.require_block(stmt, 0, Some(0)) {
                    self.meta.admin_api_span = Some(stmt.span);
                    let cfg = self.lower_admin_api_block(children);
                    self.config.admin_api = Some(cfg);
                }
            }
            "acme" => {
                if let Some(children) = self.require_block(stmt, 0, Some(0)) {
                    self.meta.acme_span = Some(stmt.span);
                    let cfg = self.lower_acme_block(children);
                    self.config.acme = Some(cfg);
                }
            }
            "metrics" => {
                if let Some(children) = self.require_block(stmt, 0, Some(0)) {
                    let cfg = self.lower_metrics_block(children);
                    self.config.metrics = Some(cfg);
                }
            }
            "tracing" => {
                if let Some(children) = self.require_block(stmt, 0, Some(0)) {
                    let cfg = self.lower_tracing_block(children);
                    self.config.tracing = Some(cfg);
                }
            }
            "http" => {
                if let Some(children) = self.require_block(stmt, 0, Some(0)) {
                    self.lower_http_block(children);
                }
            }
            _ => self.emit_unknown_or_misplaced(stmt, "main"),
        }
    }

    fn parse_seconds_or_duration(&mut self, arg: &Argument) -> Option<u64> {
        if let Ok(secs) = arg.as_str().parse::<u64>() {
            return Some(secs);
        }
        match DurationSpec::parse(arg.as_str()) {
            Ok(d) => Some(d.millis / 1_000),
            Err(msg) => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    msg,
                    Some(arg.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_error_log(&mut self, stmt: &Statement) -> Option<ErrorLogConfig> {
        if !self.require_simple(stmt, 1, Some(2)) {
            return None;
        }
        let target = stmt.args.first()?.as_str().to_owned();
        let level = if let Some(lvl_arg) = stmt.args.get(1) {
            let lvl = lvl_arg.as_str();
            if !matches!(
                lvl,
                "debug" | "info" | "notice" | "warn" | "error" | "crit" | "alert" | "emerg"
            ) {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "invalid error_log level '{lvl}': expected debug|info|notice|warn|error|crit|alert|emerg"
                    ),
                    Some(lvl_arg.span),
                    None,
                ));
                return None;
            }
            lvl.to_owned()
        } else {
            "error".to_owned()
        };
        Some(ErrorLogConfig { target, level })
    }

    // ========================================================================
    // `events {}`, `admin_api {}`, `acme {}`, `metrics {}`, `tracing {}`
    // ========================================================================

    fn lower_events_block(&mut self, children: &[Statement]) {
        let mut cfg = EventsConfig::default();
        for stmt in children {
            if !self.check_identifier_head(stmt, "events") {
                continue;
            }
            match stmt.name() {
                "worker_connections" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            match arg.as_str().parse::<usize>() {
                                Ok(n) if n >= 1 => cfg.worker_connections = n,
                                _ => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!(
                                        "invalid worker_connections '{}': expected positive integer",
                                        arg.as_str()
                                    ),
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                "use"
                | "multi_accept"
                | "accept_mutex"
                | "accept_mutex_delay"
                | "worker_aio_requests"
                | "debug_connection" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        self.emit_tier3_noop(stmt, "Tokio epoll/kqueue event loop manages I/O");
                    }
                }
                _ => self.emit_unknown_or_misplaced(stmt, "events"),
            }
        }
        self.config.events = cfg;
    }

    fn lower_admin_api_block(&mut self, children: &[Statement]) -> AdminApiConfig {
        let mut cfg = AdminApiConfig::default();
        for stmt in children {
            if !self.check_identifier_head(stmt, "admin_api") {
                continue;
            }
            match stmt.name() {
                "listen" => {
                    if !self.require_simple(stmt, 1, None) {
                        continue;
                    }
                    if let Some(addr_arg) = stmt.args.first() {
                        match normalize_listen_addr(addr_arg.as_str()) {
                            Ok(norm) => {
                                if !norm.starts_with("unix:") {
                                    cfg.mode = None;
                                }
                                cfg.listen = norm;
                            }
                            Err(msg) => self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                msg,
                                Some(addr_arg.span),
                                None,
                            )),
                        }
                    }
                    for opt_arg in stmt.args.iter().skip(1) {
                        if opt_arg.as_str() == "ssl" {
                            cfg.ssl = true;
                        } else if let Some((k, v)) = extract_kv(opt_arg) {
                            match k {
                                "mode" => match parse_octal_mode(v) {
                                    Ok(m) => cfg.mode = Some(m),
                                    Err(msg) => self.diagnostics.push(Diagnostic::error(
                                        DiagnosticCode::E0103,
                                        msg,
                                        Some(opt_arg.span),
                                        None,
                                    )),
                                },
                                "group" => cfg.group = Some(v.to_owned()),
                                _ => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!("unknown admin_api listen parameter '{k}'"),
                                    Some(opt_arg.span),
                                    None,
                                )),
                            }
                        } else {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!("unknown admin_api listen option '{}'", opt_arg.as_str()),
                                Some(opt_arg.span),
                                None,
                            ));
                        }
                    }
                }
                "ssl_certificate" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        cfg.ssl_certificate = stmt.args.first().map(|a| a.as_str().to_owned());
                    }
                }
                "ssl_certificate_key" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        cfg.ssl_certificate_key =
                            stmt.args.first().map(|a| SecretString::new(a.as_str()));
                    }
                }
                "ssl_client_certificate" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        cfg.ssl_client_certificate =
                            stmt.args.first().map(|a| a.as_str().to_owned());
                    }
                }
                "ssl_verify_client" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            match parse_on_off(arg.as_str()) {
                                Ok(v) => cfg.ssl_verify_client = v,
                                Err(msg) => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    msg,
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                "bearer_token" => {
                    if self.require_simple(stmt, 1, None) {
                        for arg in &stmt.args {
                            if arg.as_str().trim().is_empty()
                                || arg
                                    .as_str()
                                    .chars()
                                    .any(|c| c.is_control() || c.is_whitespace())
                            {
                                self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    "admin_api 'bearer_token' cannot be empty or contain whitespace/control characters",
                                    Some(arg.span),
                                    None,
                                ));
                            } else {
                                cfg.bearer_tokens.push(SecretString::new(arg.as_str()));
                            }
                        }
                    }
                }
                "allow_api_config_push" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            match parse_on_off(arg.as_str()) {
                                Ok(v) => cfg.allow_api_config_push = v,
                                Err(msg) => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    msg,
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                "overlay_state_file" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        cfg.overlay_state_file = stmt.args.first().map(|a| a.as_str().to_owned());
                    }
                }
                "audit_log" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        cfg.audit_log = stmt.args.first().map(|a| a.as_str().to_owned());
                    }
                }
                "rollback_history_size" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            match arg.as_str().parse::<usize>() {
                                Ok(n) if n >= 1 => cfg.rollback_history_size = n,
                                _ => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!(
                                        "invalid rollback_history_size '{}': expected positive integer",
                                        arg.as_str()
                                    ),
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                _ => self.emit_unknown_or_misplaced(stmt, "admin_api"),
            }
        }
        cfg
    }

    fn lower_acme_block(&mut self, children: &[Statement]) -> AcmeConfig {
        let mut cfg = AcmeConfig::default();
        for stmt in children {
            if !self.check_identifier_head(stmt, "acme") {
                continue;
            }
            match stmt.name() {
                "email" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            cfg.email = arg.as_str().to_owned();
                        }
                    }
                }
                "directory" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            let url = arg.as_str();
                            if !url.starts_with("https://") && !url.starts_with("http://") {
                                self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!("invalid ACME directory URL '{url}'"),
                                    Some(arg.span),
                                    Some(
                                        "use an https:// (or local Pebble http://) directory URL"
                                            .to_owned(),
                                    ),
                                ));
                            } else {
                                cfg.directory = url.to_owned();
                            }
                        }
                    }
                }
                "storage" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            cfg.storage = arg.as_str().to_owned();
                        }
                    }
                }
                "challenge" => {
                    if self.require_simple(stmt, 1, Some(2)) {
                        if let Some(arg) = stmt.args.first() {
                            match arg.as_str() {
                                "http-01" => cfg.challenge = AcmeChallenge::Http01,
                                "tls-alpn-01" => cfg.challenge = AcmeChallenge::TlsAlpn01,
                                "dns-01" => {
                                    let provider = stmt
                                        .args
                                        .get(1)
                                        .map(|p| {
                                            extract_kv(p)
                                                .filter(|(k, _)| *k == "provider")
                                                .map_or_else(|| p.as_str().to_owned(), |(_, v)| v.to_owned())
                                        })
                                        .unwrap_or_else(|| "webhook".to_owned());
                                    cfg.challenge = AcmeChallenge::Dns01 { provider };
                                }
                                other => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!(
                                        "unknown ACME challenge '{other}': expected http-01, tls-alpn-01, or dns-01"
                                    ),
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                "renew_before" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            match DurationSpec::parse(arg.as_str()) {
                                Ok(d) => cfg.renew_before = d,
                                Err(msg) => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    msg,
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                "key_type" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            let kt = arg.as_str();
                            if matches!(kt, "ecdsa-p256" | "ecdsa-p384" | "rsa-2048" | "rsa-4096") {
                                cfg.key_type = kt.to_owned();
                            } else {
                                self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!(
                                        "invalid ACME key_type '{kt}': expected ecdsa-p256, ecdsa-p384, rsa-2048, or rsa-4096"
                                    ),
                                    Some(arg.span),
                                    None,
                                ));
                            }
                        }
                    }
                }
                "dns_token" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        cfg.dns_token = stmt.args.first().map(|a| SecretString::new(a.as_str()));
                    }
                }
                _ => self.emit_unknown_or_misplaced(stmt, "acme"),
            }
        }
        cfg
    }

    fn lower_metrics_block(&mut self, children: &[Statement]) -> MetricsConfig {
        let mut cfg = MetricsConfig::default();
        for stmt in children {
            if !self.check_identifier_head(stmt, "metrics") {
                continue;
            }
            match stmt.name() {
                "listen" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            match normalize_listen_addr(arg.as_str()) {
                                Ok(norm) => cfg.listen = norm,
                                Err(msg) => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    msg,
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                "path" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            if arg.as_str().starts_with('/') {
                                cfg.path = arg.as_str().to_owned();
                            } else {
                                self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!("metrics path '{}' must start with '/'", arg.as_str()),
                                    Some(arg.span),
                                    None,
                                ));
                            }
                        }
                    }
                }
                _ => self.emit_unknown_or_misplaced(stmt, "metrics"),
            }
        }
        cfg
    }

    fn lower_tracing_block(&mut self, children: &[Statement]) -> TracingConfig {
        let mut cfg = TracingConfig::default();
        for stmt in children {
            if !self.check_identifier_head(stmt, "tracing") {
                continue;
            }
            match stmt.name() {
                "otlp_endpoint" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            let url = arg.as_str();
                            if url.starts_with("http://") || url.starts_with("https://") {
                                cfg.otlp_endpoint = url.to_owned();
                            } else {
                                self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!("invalid otlp_endpoint '{url}': expected http:// or https://"),
                                    Some(arg.span),
                                    None,
                                ));
                            }
                        }
                    }
                }
                "service_name" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            cfg.service_name = arg.as_str().to_owned();
                        }
                    }
                }
                "sample_ratio" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            match arg.as_str().parse::<f64>() {
                                Ok(r) if r.is_finite() && (0.0..=1.0).contains(&r) => {
                                    cfg.sample_ratio = r;
                                }
                                _ => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!(
                                        "invalid sample_ratio '{}': expected float between 0.0 and 1.0",
                                        arg.as_str()
                                    ),
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                _ => self.emit_unknown_or_misplaced(stmt, "tracing"),
            }
        }
        cfg
    }

    // ========================================================================
    // `waf {}` & `js_challenge {}`
    // ========================================================================

    fn lower_waf_block(&mut self, children: &[Statement]) -> PartialWaf {
        let mut partial = PartialWaf::default();
        for stmt in children {
            if !self.check_identifier_head(stmt, "waf") {
                continue;
            }
            match stmt.name() {
                "mode" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            if let Some(m) = self.parse_waf_mode(arg) {
                                partial.mode = Some(m);
                            }
                        }
                    }
                }
                "ruleset" => {
                    if self.require_simple(stmt, 1, Some(2)) {
                        if let Some(arg) = stmt.args.first() {
                            partial.ruleset = match arg.as_str() {
                                "crs_core" => Some(WafRuleset::CrsCore),
                                "crs_strict" => Some(WafRuleset::CrsStrict),
                                "custom" => {
                                    let id = stmt.args.get(1).map_or_else(
                                        || "custom".to_owned(),
                                        |a| a.as_str().to_owned(),
                                    );
                                    Some(WafRuleset::Custom(id))
                                }
                                other => Some(WafRuleset::Custom(other.to_owned())),
                            };
                        }
                    }
                }
                "anomaly_threshold" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            match arg.as_str().parse::<u32>() {
                                Ok(n) if n >= 1 => partial.anomaly_threshold = Some(n),
                                _ => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!(
                                        "invalid anomaly_threshold '{}': expected positive integer",
                                        arg.as_str()
                                    ),
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                "inspect_body_limit" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            if let Some(sz) = self.parse_size(arg) {
                                partial.inspect_body_limit = Some(sz);
                            }
                        }
                    }
                }
                "on_body_limit" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            match arg.as_str() {
                                "inspect_prefix" => {
                                    partial.on_body_limit = Some(OnBodyLimit::InspectPrefix);
                                }
                                "reject_413" => {
                                    partial.on_body_limit = Some(OnBodyLimit::Reject413);
                                }
                                other => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!(
                                        "invalid on_body_limit '{other}': expected inspect_prefix or reject_413"
                                    ),
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                "allow_compressed_request_body" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            match parse_on_off(arg.as_str()) {
                                Ok(v) => partial.allow_compressed_request_body = Some(v),
                                Err(msg) => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    msg,
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                "exclude_rule" => {
                    if self.require_simple(stmt, 1, None) {
                        for arg in &stmt.args {
                            match arg.as_str().parse::<u32>() {
                                Ok(id) => partial.exclude_rules.push(id),
                                Err(_) => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!(
                                        "invalid WAF rule ID '{}': expected integer",
                                        arg.as_str()
                                    ),
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                "js_challenge" => {
                    if let Some(jsc_children) = self.require_block(stmt, 0, Some(0)) {
                        partial.js_challenge = Some(self.lower_js_challenge_block(jsc_children));
                    }
                }
                _ => self.emit_unknown_or_misplaced(stmt, "waf"),
            }
        }
        partial
    }

    fn lower_js_challenge_block(&mut self, children: &[Statement]) -> JsChallengeConfig {
        let mut cfg = JsChallengeConfig::default();
        for stmt in children {
            if !self.check_identifier_head(stmt, "js_challenge") {
                continue;
            }
            match stmt.name() {
                "difficulty" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            match arg.as_str().parse::<u8>() {
                                Ok(d) if d <= 32 => cfg.difficulty = d,
                                _ => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!(
                                        "invalid js_challenge difficulty '{}': expected 0..=32",
                                        arg.as_str()
                                    ),
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        }
                    }
                }
                "cookie_ttl" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            if let Some(d) = self.parse_duration(arg) {
                                cfg.cookie_ttl = d;
                            }
                        }
                    }
                }
                "secret_file" => {
                    if self.require_simple(stmt, 1, Some(1))
                        && let Some(arg) = stmt.args.first()
                    {
                        if arg.as_str().trim().is_empty() {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                "js_challenge 'secret_file' path cannot be empty",
                                Some(arg.span),
                                None,
                            ));
                        } else {
                            cfg.secret_file = Some(SecretString::new(arg.as_str()));
                        }
                    }
                }
                "secret" => {
                    if self.require_simple(stmt, 1, Some(1))
                        && let Some(arg) = stmt.args.first()
                    {
                        if arg.as_str().is_empty() {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                "js_challenge 'secret' cannot be empty",
                                Some(arg.span),
                                None,
                            ));
                        } else {
                            cfg.secret = Some(SecretString::new(arg.as_str()));
                        }
                    }
                }
                _ => self.emit_unknown_or_misplaced(stmt, "js_challenge"),
            }
        }
        cfg
    }

    fn parse_waf_mode(&mut self, arg: &Argument) -> Option<WafMode> {
        match arg.as_str() {
            "off" => Some(WafMode::Off),
            "detect_only" => Some(WafMode::DetectOnly),
            "block" => Some(WafMode::Block),
            "challenge" => Some(WafMode::Challenge),
            other => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "invalid WAF mode '{other}': expected off, detect_only, block, or challenge"
                    ),
                    Some(arg.span),
                    None,
                ));
                None
            }
        }
    }

    // ========================================================================
    // `http {}` Context
    // ========================================================================

    fn lower_http_block(&mut self, children: &[Statement]) {
        let mut http = HttpConfig::default();
        let mut inherited = InheritedProps::default();
        let mut raw_server_stmts: Vec<&Statement> = Vec::new();
        let mut own_upstream_deny_cidrs = false;
        let mut waf_allow_compressed_explicit = false;
        let mut waf_mode_explicit = false;

        for stmt in children {
            if !self.check_identifier_head(stmt, "http") {
                continue;
            }
            match stmt.name() {
                "server" => {
                    if self.require_block(stmt, 0, Some(0)).is_some() {
                        raw_server_stmts.push(stmt);
                    }
                }
                "types" => {
                    if let Some(type_stmts) = self.require_block(stmt, 0, Some(0)) {
                        self.lower_types_block(type_stmts, &mut http);
                    }
                }
                "map" => {
                    if let Some(map_stmts) = self.require_block(stmt, 2, Some(2)) {
                        if let Some(m) = self.lower_map_block(stmt, map_stmts) {
                            self.meta.map_spans.push(stmt.span);
                            http.maps.push(m);
                        }
                    }
                }
                "geo" => {
                    if let Some(geo_stmts) = self.require_block(stmt, 1, Some(2)) {
                        if let Some(g) = self.lower_geo_block(stmt, geo_stmts) {
                            self.meta.geo_spans.push(stmt.span);
                            http.geos.push(g);
                        }
                    }
                }
                "split_clients" => {
                    if let Some(sc_stmts) = self.require_block(stmt, 2, Some(2)) {
                        if let Some(sc) = self.lower_split_clients_block(stmt, sc_stmts) {
                            self.meta.split_clients_spans.push(stmt.span);
                            http.split_clients.push(sc);
                        }
                    }
                }
                "upstream" => {
                    if let Some(up_stmts) = self.require_block(stmt, 1, Some(1)) {
                        if let Some(up) = self.lower_upstream_block(stmt, up_stmts) {
                            http.upstreams.insert(up.name.clone(), up);
                        }
                    }
                }
                "cache_zone" => {
                    if let Some(cz_stmts) = self.require_block(stmt, 1, Some(1)) {
                        if let Some(cz) = self.lower_cache_zone_block(stmt, cz_stmts) {
                            http.cache_zones.insert(cz.name.clone(), cz);
                        }
                    }
                }
                "proxy_cache_path" => {
                    if let Some(cz) = self.parse_proxy_cache_path(stmt) {
                        http.cache_zones.insert(cz.name.clone(), cz);
                    }
                }
                "limit_req_zone" => {
                    if let Some(z) = self.parse_limit_req_zone(stmt) {
                        http.limit_req_zones.insert(z.name.clone(), z);
                    }
                }
                "limit_conn_zone" => {
                    if let Some(z) = self.parse_limit_conn_zone(stmt) {
                        http.limit_conn_zones.insert(z.name.clone(), z);
                    }
                }
                "limit_req_status" => {
                    if let Some(code) = self.parse_http_status_directive(stmt, 300, 599) {
                        http.limit_req_status = code;
                    }
                }
                "limit_conn_status" => {
                    if let Some(code) = self.parse_http_status_directive(stmt, 300, 599) {
                        http.limit_conn_status = code;
                    }
                }
                "rate_limit_backend" => {
                    if let Some(rlb) = self.parse_rate_limit_backend(stmt) {
                        self.meta.rate_limit_backend_span = Some(stmt.span);
                        http.rate_limit_backend = Some(rlb);
                    }
                }
                "upstream_deny_cidrs" => {
                    if self.require_simple(stmt, 1, None) {
                        if !own_upstream_deny_cidrs {
                            http.upstream_deny_cidrs.clear();
                            own_upstream_deny_cidrs = true;
                        }
                        if stmt.args.len() == 1
                            && stmt.args.first().is_some_and(|a| a.as_str() == "off")
                        {
                            http.upstream_deny_cidrs.clear();
                        } else if stmt.args.iter().any(|a| a.as_str() == "off") {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                "'upstream_deny_cidrs off;' cannot be combined with CIDR arguments",
                                Some(stmt.span),
                                Some(
                                    "use either 'upstream_deny_cidrs off;' alone or specify CIDR blocks"
                                        .to_owned(),
                                ),
                            ));
                        } else {
                            for arg in &stmt.args {
                                if let Some(net) = self.parse_ipnet(arg) {
                                    http.upstream_deny_cidrs.push(net);
                                }
                            }
                        }
                    }
                }
                "default_type" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            http.default_type = arg.as_str().to_owned();
                        }
                    }
                }
                "charset" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            http.charset = if arg.as_str() == "off" {
                                None
                            } else {
                                Some(arg.as_str().to_owned())
                            };
                        }
                    }
                }
                "server_tokens" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        http.server_tokens = v;
                    }
                }
                "log_format" => {
                    if self.require_simple(stmt, 2, None) {
                        if let Some(name_arg) = stmt.args.first() {
                            let mut rest = stmt.args.iter().skip(1).peekable();
                            if let Some(second) = rest.peek() {
                                if second.as_str().starts_with("escape=") {
                                    let _ = rest.next();
                                }
                            }
                            let template: String = rest.map(Argument::as_str).collect();
                            http.log_formats
                                .insert(name_arg.as_str().to_owned(), template);
                        }
                    }
                }
                "access_log" => {
                    if let Some(al) = self.parse_access_log(stmt) {
                        if al.off {
                            http.access_logs.clear();
                        }
                        http.access_logs.push(al);
                    }
                }
                "error_log" => {
                    let _ = self.parse_error_log(stmt);
                }
                "keepalive_timeout" => {
                    if self.require_simple(stmt, 1, Some(2)) {
                        if let Some(arg) = stmt.args.first() {
                            if let Some(d) = self.parse_duration(arg) {
                                http.keepalive_timeout = d;
                            }
                        }
                    }
                }
                "keepalive_requests" => {
                    if let Some(n) = self.parse_usize_directive(stmt) {
                        http.keepalive_requests = n;
                    }
                }
                "client_header_timeout" => {
                    if let Some(d) = self.parse_duration_directive(stmt) {
                        http.client_header_timeout = d;
                    }
                }
                "client_body_timeout" => {
                    if let Some(d) = self.parse_duration_directive(stmt) {
                        http.client_body_timeout = d;
                    }
                }
                "client_max_body_size" => {
                    if let Some(sz) = self.parse_size_directive(stmt) {
                        http.client_max_body_size = sz;
                    }
                }
                "large_client_header_buffers" => {
                    if let Some(bufs) = self.parse_large_client_header_buffers(stmt) {
                        http.large_client_header_buffers = bufs;
                    }
                }
                "http2_max_concurrent_streams" => {
                    if let Some(n) = self.parse_http2_max_concurrent_streams(stmt) {
                        http.http2_max_concurrent_streams = n;
                    }
                }
                "underscores_in_headers" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        http.underscores_in_headers = v;
                    }
                }
                "merge_slashes" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        http.merge_slashes = v;
                    }
                }
                "set_real_ip_from" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            if arg.as_str() == "unix:" || self.parse_ipnet(arg).is_some() {
                                http.set_real_ip_from.push(arg.as_str().to_owned());
                            }
                        }
                    }
                }
                "real_ip_header" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        http.real_ip_header = stmt.args.first().map(|a| a.as_str().to_owned());
                    }
                }
                "real_ip_recursive" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        http.real_ip_recursive = v;
                    }
                }
                "resolver" | "dns_resolver" => {
                    self.apply_resolver_directive(stmt, &mut http.dns_resolver);
                }
                "resolver_timeout" => {
                    if let Some(d) = self.parse_duration_directive(stmt) {
                        http.dns_resolver
                            .get_or_insert_with(DnsResolverConfig::default)
                            .timeout = d;
                    }
                }
                "gzip" | "gzip_min_length" | "gzip_comp_level" | "gzip_vary" | "gzip_types"
                | "brotli" | "zstd" => {
                    self.apply_compression_directive(stmt, &mut http.compression);
                }
                "add_header" => {
                    if let Some(h) = self.parse_add_header(stmt) {
                        http.add_headers.push(h);
                    }
                }
                "proxy_set_header" => {
                    if let Some(h) = self.parse_proxy_set_header(stmt) {
                        http.proxy_set_headers.push(h);
                    }
                }
                "allow" | "deny" => {
                    if let Some(rule) = self.parse_access_rule(stmt) {
                        http.access_rules.push(rule);
                    }
                }
                "waf" => {
                    if let Some(waf_children) = self.require_block(stmt, 0, Some(0)) {
                        let partial = self.lower_waf_block(waf_children);
                        http.waf = Some(partial.merge_over(
                            http.waf.as_ref(),
                            &mut waf_allow_compressed_explicit,
                            &mut waf_mode_explicit,
                        ));
                    }
                }
                "waf_mode" => {
                    if self.require_simple(stmt, 1, Some(1))
                        && let Some(arg) = stmt.args.first()
                        && let Some(mode) = self.parse_waf_mode(arg)
                    {
                        waf_mode_explicit = true;
                        let waf = http.waf.get_or_insert_with(WafConfig::default);
                        waf.mode = mode;
                        waf.mode_explicit = true;
                    }
                }
                "http2" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        inherited.http2 = v;
                    }
                }
                name if is_ssl_directive(name) => {
                    self.apply_ssl_directive(stmt, &mut inherited.ssl);
                }
                name if is_inheritable_location_directive(name) => {
                    self.apply_inheritable_prop(stmt, &mut inherited);
                }
                name if is_http_tier3_directive(name) => {
                    if self.require_simple(stmt, 1, None) {
                        self.emit_tier3_noop(stmt, "managed automatically by Pingora data plane");
                    }
                }
                _ => self.emit_unknown_or_misplaced(stmt, "http"),
            }
        }

        // Seed `inherited` from finalized `http` settings before lowering all `server` blocks!
        inherited.client_max_body_size = Some(http.client_max_body_size);
        inherited.underscores_in_headers = http.underscores_in_headers;
        inherited.add_headers.clone_from(&http.add_headers);
        inherited
            .proxy_set_headers
            .clone_from(&http.proxy_set_headers);
        inherited.waf.clone_from(&http.waf);
        inherited.waf_allow_compressed_explicit = waf_allow_compressed_explicit;

        for server_stmt in raw_server_stmts {
            if let Some(server_children) = &server_stmt.block {
                let srv = self.lower_server_block(server_children, &inherited);
                http.servers.push(srv);
            }
        }

        self.config.http = http;
    }

    // ========================================================================
    // `server {}` Context
    // ========================================================================

    fn lower_server_block(
        &mut self,
        children: &[Statement],
        parent: &InheritedProps,
    ) -> ServerConfig {
        let mut srv = ServerConfig {
            http2: parent.http2,
            ssl: parent.ssl.clone(),
            underscores_in_headers: parent.underscores_in_headers,
            ..ServerConfig::default()
        };
        let mut local_inherited = parent.clone();
        // Reset per-scope vectors so we know whether `server` explicitly overrode them
        local_inherited.limit_reqs.clear();
        local_inherited.limit_conns.clear();
        local_inherited.error_pages.clear();

        let mut own_add_headers: Vec<(HeaderDirective, SourceSpan)> = Vec::new();
        let mut own_proxy_set_headers: Vec<(HeaderDirective, SourceSpan)> = Vec::new();
        let mut own_waf: Option<WafConfig> = parent.waf.clone().map(|mut w| {
            w.mode_explicit = false;
            w
        });
        let mut waf_allow_compressed_explicit = parent.waf_allow_compressed_explicit;
        let mut waf_mode_explicit = false;
        let mut own_disable_symlinks: Option<DisableSymlinks> = None;
        let mut own_proxy_cache_bypass = false;
        let mut own_proxy_no_cache = false;
        let mut raw_location_stmts: Vec<&Statement> = Vec::new();

        for stmt in children {
            if !self.check_identifier_head(stmt, "server") {
                continue;
            }
            match stmt.name() {
                "location" => {
                    if self.require_block(stmt, 1, Some(2)).is_some() {
                        raw_location_stmts.push(stmt);
                    }
                }
                "listen" => {
                    if let Some(listen) = self.parse_listen(stmt) {
                        if listen.default_server {
                            self.meta
                                .default_server_spans
                                .push((listen.addr.clone(), stmt.span));
                        }
                        srv.listens.push(listen);
                    }
                }
                "server_name" => {
                    if self.require_simple(stmt, 1, None) {
                        for arg in &stmt.args {
                            let s = arg.as_str();
                            if let Some(pat) = s.strip_prefix('~') {
                                self.validate_regex_syntax(pat, false, arg.span, "server_name");
                            }
                            srv.server_names.push(s.to_owned());
                        }
                    }
                }
                "http2" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        srv.http2 = v;
                    }
                }
                "acme" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        srv.acme_enabled = v;
                        if v {
                            self.meta.server_acme_spans.push(stmt.span);
                        }
                    }
                }
                name if is_ssl_directive(name) => {
                    self.apply_ssl_directive(stmt, &mut srv.ssl);
                }
                "client_max_body_size" => {
                    if let Some(sz) = self.parse_size_directive(stmt) {
                        srv.client_max_body_size = Some(sz);
                        local_inherited.client_max_body_size = Some(sz);
                    }
                }
                "add_header" => {
                    if let Some(h) = self.parse_add_header(stmt) {
                        own_add_headers.push((h, stmt.span));
                    }
                }
                "proxy_set_header" => {
                    if let Some(h) = self.parse_proxy_set_header(stmt) {
                        own_proxy_set_headers.push((h, stmt.span));
                    }
                }
                "allow" | "deny" => {
                    if let Some(rule) = self.parse_access_rule(stmt) {
                        srv.access_rules.push(rule);
                    }
                }
                "limit_req" => {
                    if let Some(lr) = self.parse_limit_req(stmt, local_inherited.limit_req_dry_run)
                    {
                        self.meta.limit_req_refs.push((lr.zone.clone(), stmt.span));
                        srv.limit_reqs.push(lr);
                    }
                }
                "limit_conn" => {
                    if let Some(lc) = self.parse_limit_conn(stmt) {
                        self.meta.limit_conn_refs.push((lc.zone.clone(), stmt.span));
                        srv.limit_conns.push(lc);
                    }
                }
                "set" => {
                    if let Some(pair) = self.parse_set_directive(stmt) {
                        srv.set_vars.push(pair);
                    }
                }
                "rewrite" => {
                    if let Some(rw) = self.parse_rewrite(stmt) {
                        srv.rewrites.push(rw);
                    }
                }
                "if" => {
                    if let Some(if_cfg) = self.lower_if_block(stmt) {
                        srv.if_blocks.push(if_cfg);
                    }
                }
                "return" => {
                    if let Some(ret) = self.parse_return(stmt) {
                        srv.return_directive = Some(ret);
                    }
                }
                "error_page" => {
                    if let Some(ep) = self.parse_error_page(stmt) {
                        srv.error_pages.push(ep);
                    }
                }
                "root" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            srv.static_files.root = Some(arg.as_str().to_owned());
                            local_inherited.static_root = Some(arg.as_str().to_owned());
                        }
                    }
                }
                "index" => {
                    if self.require_simple(stmt, 1, None) {
                        let list: Vec<String> =
                            stmt.args.iter().map(|a| a.as_str().to_owned()).collect();
                        srv.static_files.index.clone_from(&list);
                        local_inherited.static_index = list;
                    }
                }
                "autoindex" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        srv.static_files.autoindex = v;
                        local_inherited.static_autoindex = v;
                    }
                }
                "etag" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        srv.static_files.etag = Some(v);
                        local_inherited.static_etag = Some(v);
                    }
                }
                "try_files" => {
                    if self.require_simple(stmt, 2, None) {
                        srv.static_files.try_files =
                            stmt.args.iter().map(|a| a.as_str().to_owned()).collect();
                    }
                }
                "disable_symlinks" => {
                    if let Some(ds) = self.parse_disable_symlinks(stmt) {
                        own_disable_symlinks = Some(ds);
                    }
                }
                "proxy_cache_bypass" => {
                    if self.require_simple(stmt, 1, None) {
                        if !own_proxy_cache_bypass {
                            local_inherited.proxy_cache_bypass.clear();
                            own_proxy_cache_bypass = true;
                        }
                        local_inherited
                            .proxy_cache_bypass
                            .extend(stmt.args.iter().map(|a| a.as_str().to_owned()));
                    }
                }
                "proxy_no_cache" => {
                    if self.require_simple(stmt, 1, None) {
                        if !own_proxy_no_cache {
                            local_inherited.proxy_no_cache.clear();
                            own_proxy_no_cache = true;
                        }
                        local_inherited
                            .proxy_no_cache
                            .extend(stmt.args.iter().map(|a| a.as_str().to_owned()));
                    }
                }
                "waf" => {
                    if let Some(waf_children) = self.require_block(stmt, 0, Some(0)) {
                        let partial = self.lower_waf_block(waf_children);
                        own_waf = Some(partial.merge_over(
                            own_waf.as_ref(),
                            &mut waf_allow_compressed_explicit,
                            &mut waf_mode_explicit,
                        ));
                    }
                }
                "waf_mode" => {
                    if self.require_simple(stmt, 1, Some(1))
                        && let Some(arg) = stmt.args.first()
                        && let Some(mode) = self.parse_waf_mode(arg)
                    {
                        waf_mode_explicit = true;
                        let waf = own_waf.get_or_insert_with(WafConfig::default);
                        waf.mode = mode;
                        waf.mode_explicit = true;
                    }
                }
                "access_log" => {
                    if let Some(al) = self.parse_access_log(stmt) {
                        if al.off {
                            srv.access_logs.clear();
                        }
                        srv.access_logs.push(al);
                    }
                }
                "error_log" => {
                    let _ = self.parse_error_log(stmt);
                }
                "underscores_in_headers" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        srv.underscores_in_headers = v;
                        local_inherited.underscores_in_headers = v;
                    }
                }
                "merge_slashes" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        srv.merge_slashes = Some(v);
                    }
                }
                "server_tokens" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        srv.server_tokens = Some(v);
                    }
                }
                "large_client_header_buffers" => {
                    if let Some(bufs) = self.parse_large_client_header_buffers(stmt) {
                        srv.large_client_header_buffers = Some(bufs);
                    }
                }
                "http2_max_concurrent_streams" => {
                    if let Some(n) = self.parse_http2_max_concurrent_streams(stmt) {
                        srv.http2_max_concurrent_streams = Some(n);
                    }
                }
                name if is_inheritable_location_directive(name) => {
                    self.apply_inheritable_prop(stmt, &mut local_inherited);
                }
                name if is_http_tier3_directive(name) => {
                    if self.require_simple(stmt, 1, None) {
                        self.emit_tier3_noop(stmt, "managed automatically by Pingora data plane");
                    }
                }
                _ => self.emit_unknown_or_misplaced(stmt, "server"),
            }
        }

        if srv.listens.is_empty() {
            srv.listens.push(ListenConfig::default());
        }
        if srv.client_max_body_size.is_none() {
            srv.client_max_body_size = parent.client_max_body_size;
        }
        if srv.static_files.root.is_none() {
            srv.static_files.root.clone_from(&parent.static_root);
        }
        if srv.static_files.index.is_empty() {
            srv.static_files.index.clone_from(&parent.static_index);
        }
        if !srv.static_files.autoindex {
            srv.static_files.autoindex = parent.static_autoindex;
        }
        if srv.static_files.etag.is_none() {
            srv.static_files.etag = parent.static_etag;
        }
        if let Some(ds) = own_disable_symlinks {
            srv.static_files.disable_symlinks = ds.clone();
            srv.static_files.disable_symlinks_explicit = true;
            local_inherited.static_disable_symlinks = ds;
        } else {
            srv.static_files
                .disable_symlinks
                .clone_from(&parent.static_disable_symlinks);
        }
        if srv.error_pages.is_empty() {
            srv.error_pages.clone_from(&parent.error_pages);
        }
        if srv.limit_reqs.is_empty() {
            srv.limit_reqs.clone_from(&parent.limit_reqs);
        }
        if srv.limit_conns.is_empty() {
            srv.limit_conns.clone_from(&parent.limit_conns);
        }

        srv.add_headers = self.resolve_inherited_headers(
            &parent.add_headers,
            own_add_headers,
            DiagnosticCode::W0201,
            "add_header",
            true,
        );
        srv.proxy_set_headers = self.resolve_inherited_headers(
            &parent.proxy_set_headers,
            own_proxy_set_headers,
            DiagnosticCode::W0202,
            "proxy_set_header",
            false,
        );
        srv.waf = own_waf;

        local_inherited.add_headers.clone_from(&srv.add_headers);
        local_inherited
            .proxy_set_headers
            .clone_from(&srv.proxy_set_headers);
        local_inherited.waf.clone_from(&srv.waf);
        local_inherited.waf_allow_compressed_explicit = waf_allow_compressed_explicit;
        local_inherited.error_pages.clone_from(&srv.error_pages);

        let mut sibling_group = Vec::new();
        for loc_stmt in raw_location_stmts {
            if let Some(loc) = self.lower_location_block(loc_stmt, &local_inherited, false, 0) {
                sibling_group.push((loc.modifier, loc.pattern.clone(), loc_stmt.span));
                srv.locations.push(loc);
            }
        }
        if !sibling_group.is_empty() {
            self.meta.sibling_location_groups.push(sibling_group);
        }

        srv
    }

    // ========================================================================
    // `location {}` Context (including nested locations)
    // ========================================================================

    fn lower_location_block(
        &mut self,
        loc_stmt: &Statement,
        parent: &InheritedProps,
        is_nested: bool,
        depth: usize,
    ) -> Option<LocationConfig> {
        if depth >= MAX_MERGED_BLOCK_DEPTH {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0006,
                format!(
                    "nested location depth ({}) exceeds maximum limit of {MAX_MERGED_BLOCK_DEPTH}",
                    depth.saturating_add(1)
                ),
                Some(loc_stmt.span),
                None,
            ));
            return None;
        }
        let children = loc_stmt.block.as_deref()?;
        let (modifier, pattern, pattern_span) = self.parse_location_header(loc_stmt, is_nested)?;

        if matches!(
            modifier,
            LocationModifier::RegexCaseSensitive | LocationModifier::RegexCaseInsensitive
        ) {
            let ci = modifier == LocationModifier::RegexCaseInsensitive;
            self.validate_regex_syntax(&pattern, ci, pattern_span, "location");
        }

        let mut loc = LocationConfig {
            modifier,
            pattern: pattern.clone(),
            proxy_http_version: parent.proxy_http_version.clone(),
            proxy_connect_timeout: parent.proxy_connect_timeout,
            proxy_read_timeout: parent.proxy_read_timeout,
            proxy_send_timeout: parent.proxy_send_timeout,
            proxy_buffering: parent.proxy_buffering,
            proxy_intercept_errors: parent.proxy_intercept_errors,
            proxy_next_upstream: parent.proxy_next_upstream.clone(),
            proxy_next_upstream_tries: parent.proxy_next_upstream_tries,
            proxy_next_upstream_timeout: parent.proxy_next_upstream_timeout,
            proxy_hide_headers: parent.proxy_hide_headers.clone(),
            proxy_pass_headers: parent.proxy_pass_headers.clone(),
            proxy_redirects: parent.proxy_redirects.clone(),
            proxy_ssl: parent.proxy_ssl.clone(),
            proxy_cache: parent.proxy_cache.clone(),
            proxy_cache_key: parent.proxy_cache_key.clone(),
            proxy_cache_valid: parent.proxy_cache_valid.clone(),
            proxy_cache_bypass: parent.proxy_cache_bypass.clone(),
            proxy_no_cache: parent.proxy_no_cache.clone(),
            expires: parent.expires.clone(),
            client_max_body_size: parent.client_max_body_size,
            auth_request: parent.auth_request.clone(),
            mirror: parent.mirror.clone(),
            ..LocationConfig::default()
        };
        loc.static_files
            .disable_symlinks
            .clone_from(&parent.static_disable_symlinks);

        let mut local_inherited = parent.clone();
        let mut own_add_headers: Vec<(HeaderDirective, SourceSpan)> = Vec::new();
        let mut own_proxy_set_headers: Vec<(HeaderDirective, SourceSpan)> = Vec::new();
        let mut own_waf: Option<WafConfig> = parent.waf.clone().map(|mut w| {
            w.mode_explicit = false;
            w
        });
        let mut waf_allow_compressed_explicit = parent.waf_allow_compressed_explicit;
        let mut waf_mode_explicit = false;
        let mut own_root_set = false;
        let mut own_proxy_hide = false;
        let mut own_proxy_pass_hdr = false;
        let mut own_proxy_redirects = false;
        let mut own_proxy_cache_valid = false;
        let mut own_proxy_cache_bypass = false;
        let mut own_proxy_no_cache = false;
        let mut proxy_pass_span: Option<SourceSpan> = None;

        // FastCGI builder (materialized onto `loc.fastcgi` if `fastcgi_pass` is configured)
        let mut fcgi_pass: Option<String> = None;
        let mut fcgi_params: Vec<(String, String)> = Vec::new();
        let mut fcgi_index: Option<String> = parent.fastcgi_index.clone();
        let mut fcgi_split: Option<String> = None;
        let mut fcgi_read_timeout: Option<DurationSpec> = parent.fastcgi_read_timeout;
        let mut fcgi_send_timeout: Option<DurationSpec> = parent.fastcgi_send_timeout;
        let mut fcgi_keep_conn: bool = parent.fastcgi_keep_conn;

        let mut raw_nested_locs: Vec<&Statement> = Vec::new();

        for stmt in children {
            if !self.check_identifier_head(stmt, "location") {
                continue;
            }
            match stmt.name() {
                "location" => {
                    if modifier == LocationModifier::Named {
                        self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0101,
                            "nested 'location' blocks are not allowed inside a named '@location'",
                            Some(stmt.span),
                            None,
                        ));
                    } else if self.require_block(stmt, 1, Some(2)).is_some() {
                        raw_nested_locs.push(stmt);
                    }
                }
                "internal" => {
                    if self.require_simple(stmt, 0, Some(0)) {
                        loc.internal = true;
                    }
                }
                "proxy_pass" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            loc.proxy_pass = Some(arg.as_str().to_owned());
                            proxy_pass_span = Some(arg.span);
                        }
                    }
                }
                "grpc_pass" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            let target = arg.as_str();
                            if target.starts_with("grpc://") || target.starts_with("grpcs://") {
                                loc.grpc_pass = Some(target.to_owned());
                            } else {
                                self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!(
                                        "invalid grpc_pass target '{target}': must start with 'grpc://' or 'grpcs://'"
                                    ),
                                    Some(arg.span),
                                    None,
                                ));
                            }
                        }
                    }
                }
                "fastcgi_pass" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            fcgi_pass = Some(arg.as_str().to_owned());
                        }
                    }
                }
                "fastcgi_param" => {
                    if self.require_simple(stmt, 2, Some(3)) {
                        if let (Some(k), Some(v)) = (stmt.args.first(), stmt.args.get(1)) {
                            fcgi_params.push((k.as_str().to_owned(), v.as_str().to_owned()));
                        }
                    }
                }
                "fastcgi_index" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        fcgi_index = stmt.args.first().map(|a| a.as_str().to_owned());
                    }
                }
                "fastcgi_split_path_info" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            self.validate_regex_syntax(
                                arg.as_str(),
                                false,
                                arg.span,
                                "fastcgi_split_path_info",
                            );
                            fcgi_split = Some(arg.as_str().to_owned());
                        }
                    }
                }
                "fastcgi_read_timeout" => {
                    if let Some(d) = self.parse_duration_directive(stmt) {
                        fcgi_read_timeout = Some(d);
                    }
                }
                "fastcgi_send_timeout" => {
                    if let Some(d) = self.parse_duration_directive(stmt) {
                        fcgi_send_timeout = Some(d);
                    }
                }
                "fastcgi_keep_conn" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        fcgi_keep_conn = v;
                    }
                }
                "proxy_http_version" => {
                    if let Some(ver) = self.parse_proxy_http_version(stmt) {
                        loc.proxy_http_version = Some(ver.clone());
                        local_inherited.proxy_http_version = Some(ver);
                    }
                }
                "proxy_connect_timeout" => {
                    if let Some(d) = self.parse_duration_directive(stmt) {
                        loc.proxy_connect_timeout = Some(d);
                        local_inherited.proxy_connect_timeout = Some(d);
                    }
                }
                "proxy_read_timeout" | "grpc_read_timeout" => {
                    if let Some(d) = self.parse_duration_directive(stmt) {
                        loc.proxy_read_timeout = Some(d);
                        local_inherited.proxy_read_timeout = Some(d);
                    }
                }
                "proxy_send_timeout" | "grpc_send_timeout" => {
                    if let Some(d) = self.parse_duration_directive(stmt) {
                        loc.proxy_send_timeout = Some(d);
                        local_inherited.proxy_send_timeout = Some(d);
                    }
                }
                "proxy_buffering" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        loc.proxy_buffering = Some(v);
                        local_inherited.proxy_buffering = Some(v);
                    }
                }
                "proxy_intercept_errors" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        loc.proxy_intercept_errors = v;
                        local_inherited.proxy_intercept_errors = v;
                    }
                }
                "proxy_next_upstream" => {
                    if let Some(conds) = self.parse_proxy_next_upstream(stmt) {
                        loc.proxy_next_upstream.clone_from(&conds);
                        local_inherited.proxy_next_upstream = conds;
                    }
                }
                "proxy_next_upstream_tries" => {
                    if let Some(n) = self.parse_u32_directive(stmt) {
                        loc.proxy_next_upstream_tries = Some(n);
                        local_inherited.proxy_next_upstream_tries = Some(n);
                    }
                }
                "proxy_next_upstream_timeout" => {
                    if let Some(d) = self.parse_duration_directive(stmt) {
                        loc.proxy_next_upstream_timeout = Some(d);
                        local_inherited.proxy_next_upstream_timeout = Some(d);
                    }
                }
                "proxy_hide_header" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if !own_proxy_hide {
                            loc.proxy_hide_headers.clear();
                            own_proxy_hide = true;
                        }
                        if let Some(arg) = stmt.args.first() {
                            loc.proxy_hide_headers.push(arg.as_str().to_owned());
                        }
                    }
                }
                "proxy_pass_header" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if !own_proxy_pass_hdr {
                            loc.proxy_pass_headers.clear();
                            own_proxy_pass_hdr = true;
                        }
                        if let Some(arg) = stmt.args.first() {
                            loc.proxy_pass_headers.push(arg.as_str().to_owned());
                        }
                    }
                }
                "proxy_redirect" => {
                    if let Some(pair) = self.parse_proxy_redirect(stmt) {
                        if !own_proxy_redirects {
                            loc.proxy_redirects.clear();
                            own_proxy_redirects = true;
                        }
                        if let Some(p) = pair {
                            loc.proxy_redirects.push(p);
                        }
                    }
                }
                name if is_proxy_ssl_directive(name) => {
                    self.apply_proxy_ssl_directive(stmt, &mut loc.proxy_ssl);
                }
                "proxy_cache" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            if arg.as_str() == "off" {
                                loc.proxy_cache = None;
                            } else {
                                self.meta
                                    .proxy_cache_refs
                                    .push((arg.as_str().to_owned(), arg.span));
                                loc.proxy_cache = Some(arg.as_str().to_owned());
                            }
                        }
                    }
                }
                "proxy_cache_key" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        loc.proxy_cache_key = stmt.args.first().map(|a| a.as_str().to_owned());
                    }
                }
                "proxy_cache_valid" => {
                    if let Some(entry) = self.parse_proxy_cache_valid(stmt) {
                        if !own_proxy_cache_valid {
                            loc.proxy_cache_valid.clear();
                            own_proxy_cache_valid = true;
                        }
                        loc.proxy_cache_valid.push(entry);
                    }
                }
                "proxy_cache_bypass" => {
                    if self.require_simple(stmt, 1, None) {
                        if !own_proxy_cache_bypass {
                            loc.proxy_cache_bypass.clear();
                            own_proxy_cache_bypass = true;
                        }
                        loc.proxy_cache_bypass
                            .extend(stmt.args.iter().map(|a| a.as_str().to_owned()));
                    }
                }
                "proxy_no_cache" => {
                    if self.require_simple(stmt, 1, None) {
                        if !own_proxy_no_cache {
                            loc.proxy_no_cache.clear();
                            own_proxy_no_cache = true;
                        }
                        loc.proxy_no_cache
                            .extend(stmt.args.iter().map(|a| a.as_str().to_owned()));
                    }
                }
                "proxy_set_header" | "grpc_set_header" => {
                    if let Some(h) = self.parse_proxy_set_header(stmt) {
                        own_proxy_set_headers.push((h, stmt.span));
                    }
                }
                "add_header" => {
                    if let Some(h) = self.parse_add_header(stmt) {
                        own_add_headers.push((h, stmt.span));
                    }
                }
                "expires" => {
                    if self.require_simple(stmt, 1, Some(2)) {
                        let joined = stmt
                            .args
                            .iter()
                            .map(Argument::as_str)
                            .collect::<Vec<_>>()
                            .join(" ");
                        loc.expires = Some(joined);
                    }
                }
                "client_max_body_size" => {
                    if let Some(sz) = self.parse_size_directive(stmt) {
                        loc.client_max_body_size = Some(sz);
                        local_inherited.client_max_body_size = Some(sz);
                    }
                }
                "allow" | "deny" => {
                    if let Some(rule) = self.parse_access_rule(stmt) {
                        loc.access_rules.push(rule);
                    }
                }
                "limit_except" => {
                    if let Some(le_children) = self.require_block(stmt, 1, None) {
                        self.lower_limit_except_block(stmt, le_children, &mut loc);
                    }
                }
                "limit_req" => {
                    if let Some(lr) = self.parse_limit_req(stmt, local_inherited.limit_req_dry_run)
                    {
                        self.meta.limit_req_refs.push((lr.zone.clone(), stmt.span));
                        loc.limit_reqs.push(lr);
                    }
                }
                "limit_req_dry_run" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        local_inherited.limit_req_dry_run = v;
                        for lr in &mut loc.limit_reqs {
                            lr.dry_run = v;
                        }
                    }
                }
                "limit_conn" => {
                    if let Some(lc) = self.parse_limit_conn(stmt) {
                        self.meta.limit_conn_refs.push((lc.zone.clone(), stmt.span));
                        loc.limit_conns.push(lc);
                    }
                }
                "set" => {
                    if let Some(pair) = self.parse_set_directive(stmt) {
                        loc.set_vars.push(pair);
                    }
                }
                "rewrite" => {
                    if let Some(rw) = self.parse_rewrite(stmt) {
                        loc.rewrites.push(rw);
                    }
                }
                "if" => {
                    if let Some(if_cfg) = self.lower_if_block(stmt) {
                        loc.if_blocks.push(if_cfg);
                    }
                }
                "return" => {
                    if let Some(ret) = self.parse_return(stmt) {
                        loc.return_directive = Some(ret);
                    }
                }
                "error_page" => {
                    if let Some(ep) = self.parse_error_page(stmt) {
                        loc.error_pages.push(ep);
                    }
                }
                "root" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if loc.static_files.alias.is_some() {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                "directive 'root' is duplicate; 'alias' was already specified in this location",
                                Some(stmt.span),
                                Some("use either 'root' or 'alias' in a location, not both".to_owned()),
                            ));
                        } else if let Some(arg) = stmt.args.first() {
                            own_root_set = true;
                            loc.static_files.root = Some(arg.as_str().to_owned());
                            local_inherited.static_root = Some(arg.as_str().to_owned());
                        }
                    }
                }
                "alias" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if own_root_set {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                "directive 'alias' is duplicate; 'root' was already specified in this location",
                                Some(stmt.span),
                                Some("use either 'root' or 'alias' in a location, not both".to_owned()),
                            ));
                        } else if modifier == LocationModifier::Named {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0101,
                                "directive 'alias' cannot be used inside a named '@location'",
                                Some(stmt.span),
                                None,
                            ));
                        } else if let Some(arg) = stmt.args.first() {
                            loc.static_files.alias = Some(arg.as_str().to_owned());
                        }
                    }
                }
                "index" => {
                    if self.require_simple(stmt, 1, None) {
                        loc.static_files.index =
                            stmt.args.iter().map(|a| a.as_str().to_owned()).collect();
                    }
                }
                "autoindex" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        loc.static_files.autoindex = v;
                    }
                }
                "etag" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        loc.static_files.etag = Some(v);
                    }
                }
                "try_files" => {
                    if self.require_simple(stmt, 2, None) {
                        loc.static_files.try_files =
                            stmt.args.iter().map(|a| a.as_str().to_owned()).collect();
                    }
                }
                "disable_symlinks" => {
                    if let Some(ds) = self.parse_disable_symlinks(stmt) {
                        loc.static_files.disable_symlinks = ds;
                        loc.static_files.disable_symlinks_explicit = true;
                    }
                }
                "auth_request" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            if arg.as_str() == "off" {
                                loc.auth_request = None;
                            } else {
                                loc.auth_request
                                    .get_or_insert_with(AuthRequestConfig::default)
                                    .uri = Some(arg.as_str().to_owned());
                            }
                        }
                    }
                }
                "auth_request_set" => {
                    if let Some((var, val)) = self.parse_set_directive(stmt) {
                        loc.auth_request
                            .get_or_insert_with(AuthRequestConfig::default)
                            .set_vars
                            .push((var, val));
                    }
                }
                "mirror" => {
                    if self.require_simple(stmt, 1, Some(1)) {
                        if let Some(arg) = stmt.args.first() {
                            if arg.as_str() == "off" {
                                loc.mirror = None;
                            } else {
                                loc.mirror
                                    .get_or_insert_with(MirrorConfig::default)
                                    .uris
                                    .push(arg.as_str().to_owned());
                            }
                        }
                    }
                }
                "mirror_request_body" => {
                    if let Some(v) = self.parse_bool_directive(stmt) {
                        loc.mirror
                            .get_or_insert_with(MirrorConfig::default)
                            .mirror_request_body = v;
                    }
                }
                "waf" => {
                    if let Some(waf_children) = self.require_block(stmt, 0, Some(0)) {
                        let partial = self.lower_waf_block(waf_children);
                        own_waf = Some(partial.merge_over(
                            own_waf.as_ref(),
                            &mut waf_allow_compressed_explicit,
                            &mut waf_mode_explicit,
                        ));
                    }
                }
                "waf_mode" => {
                    if self.require_simple(stmt, 1, Some(1))
                        && let Some(arg) = stmt.args.first()
                        && let Some(mode) = self.parse_waf_mode(arg)
                    {
                        waf_mode_explicit = true;
                        let waf = own_waf.get_or_insert_with(WafConfig::default);
                        waf.mode = mode;
                        waf.mode_explicit = true;
                    }
                }
                "access_log" => {
                    if let Some(al) = self.parse_access_log(stmt) {
                        if al.off {
                            loc.access_logs.clear();
                        }
                        loc.access_logs.push(al);
                    }
                }
                "error_log" => {
                    let _ = self.parse_error_log(stmt);
                }
                name if is_http_tier3_directive(name) => {
                    if self.require_simple(stmt, 1, None) {
                        self.emit_tier3_noop(stmt, "managed automatically by Pingora data plane");
                    }
                }
                _ => self.emit_unknown_or_misplaced(stmt, "location"),
            }
        }

        // Materialize `FastCgiConfig` if `fastcgi_pass` was declared
        if let Some(pass) = fcgi_pass {
            let effective_params = if fcgi_params.is_empty() {
                parent.fastcgi_params.clone()
            } else {
                fcgi_params.clone()
            };
            loc.fastcgi = Some(FastCgiConfig {
                pass,
                params: effective_params,
                index: fcgi_index.clone(),
                split_path_info: fcgi_split,
                read_timeout: fcgi_read_timeout,
                send_timeout: fcgi_send_timeout,
                keep_conn: fcgi_keep_conn,
            });
        }

        // Apply static file inheritance when not locally overridden
        if loc.static_files.root.is_none() && loc.static_files.alias.is_none() {
            loc.static_files.root.clone_from(&parent.static_root);
        }
        if loc.static_files.index.is_empty() {
            loc.static_files.index.clone_from(&parent.static_index);
        }
        if !loc.static_files.autoindex {
            loc.static_files.autoindex = parent.static_autoindex;
        }
        if loc.static_files.etag.is_none() {
            loc.static_files.etag = parent.static_etag;
        }
        if loc.error_pages.is_empty() {
            loc.error_pages.clone_from(&parent.error_pages);
        }

        loc.add_headers = self.resolve_inherited_headers(
            &parent.add_headers,
            own_add_headers,
            DiagnosticCode::W0201,
            "add_header",
            true,
        );
        loc.proxy_set_headers = self.resolve_inherited_headers(
            &parent.proxy_set_headers,
            own_proxy_set_headers,
            DiagnosticCode::W0202,
            "proxy_set_header",
            false,
        );
        loc.waf = own_waf;

        self.meta.location_checks.push(LocationCheckMeta {
            modifier,
            pattern,
            proxy_pass: loc
                .proxy_pass
                .as_ref()
                .zip(proxy_pass_span)
                .map(|(p, sp)| (p.clone(), sp)),
        });

        // Prepare inherited properties for any nested child `location` blocks
        local_inherited.add_headers.clone_from(&loc.add_headers);
        local_inherited
            .proxy_set_headers
            .clone_from(&loc.proxy_set_headers);
        local_inherited.waf.clone_from(&loc.waf);
        local_inherited.waf_allow_compressed_explicit = waf_allow_compressed_explicit;
        local_inherited
            .static_disable_symlinks
            .clone_from(&loc.static_files.disable_symlinks);
        local_inherited.error_pages.clone_from(&loc.error_pages);
        local_inherited.proxy_ssl.clone_from(&loc.proxy_ssl);
        local_inherited.proxy_cache.clone_from(&loc.proxy_cache);
        local_inherited
            .proxy_cache_key
            .clone_from(&loc.proxy_cache_key);
        local_inherited
            .proxy_cache_valid
            .clone_from(&loc.proxy_cache_valid);
        local_inherited
            .proxy_cache_bypass
            .clone_from(&loc.proxy_cache_bypass);
        local_inherited
            .proxy_no_cache
            .clone_from(&loc.proxy_no_cache);
        local_inherited
            .proxy_hide_headers
            .clone_from(&loc.proxy_hide_headers);
        local_inherited
            .proxy_pass_headers
            .clone_from(&loc.proxy_pass_headers);
        local_inherited
            .proxy_redirects
            .clone_from(&loc.proxy_redirects);
        local_inherited.expires.clone_from(&loc.expires);
        local_inherited.auth_request.clone_from(&loc.auth_request);
        local_inherited.mirror.clone_from(&loc.mirror);
        if !fcgi_params.is_empty() {
            local_inherited.fastcgi_params = fcgi_params;
        }
        local_inherited.fastcgi_index = fcgi_index;
        local_inherited.fastcgi_read_timeout = fcgi_read_timeout;
        local_inherited.fastcgi_send_timeout = fcgi_send_timeout;
        local_inherited.fastcgi_keep_conn = fcgi_keep_conn;

        let mut nested_group = Vec::new();
        for nested_stmt in raw_nested_locs {
            if let Some(nested_loc) = self.lower_location_block(
                nested_stmt,
                &local_inherited,
                true,
                depth.saturating_add(1),
            ) {
                nested_group.push((
                    nested_loc.modifier,
                    nested_loc.pattern.clone(),
                    nested_stmt.span,
                ));
                loc.nested_locations.push(nested_loc);
            }
        }
        if !nested_group.is_empty() {
            self.meta.sibling_location_groups.push(nested_group);
        }

        Some(loc)
    }

    fn parse_location_header(
        &mut self,
        stmt: &Statement,
        is_nested: bool,
    ) -> Option<(LocationModifier, String, SourceSpan)> {
        if stmt.args.len() == 1 {
            let arg = stmt.args.first()?;
            let pat = arg.as_str();
            if pat.starts_with('@') {
                if is_nested {
                    self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0101,
                        format!(
                            "named location '{pat}' must be declared at 'server' level, not nested"
                        ),
                        Some(arg.span),
                        None,
                    ));
                    return None;
                }
                if pat.len() < 2 {
                    self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        "named location '@' requires a non-empty name",
                        Some(arg.span),
                        None,
                    ));
                    return None;
                }
                return Some((LocationModifier::Named, pat.to_owned(), arg.span));
            }
            return Some((LocationModifier::Prefix, pat.to_owned(), arg.span));
        }

        let mod_arg = stmt.args.first()?;
        let pat_arg = stmt.args.get(1)?;
        let modifier = match mod_arg.as_str() {
            "=" => LocationModifier::Exact,
            "^~" => LocationModifier::PreferentialPrefix,
            "~" => LocationModifier::RegexCaseSensitive,
            "~*" => LocationModifier::RegexCaseInsensitive,
            "~matchit" => LocationModifier::Matchit,
            other => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "invalid location modifier '{other}': expected '=', '^~', '~', '~*', or '~matchit'"
                    ),
                    Some(mod_arg.span),
                    None,
                ));
                return None;
            }
        };

        if modifier == LocationModifier::Matchit && !pat_arg.as_str().starts_with('/') {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "matchit route pattern '{}' must start with '/'",
                    pat_arg.as_str()
                ),
                Some(pat_arg.span),
                None,
            ));
            return None;
        }

        Some((modifier, pat_arg.as_str().to_owned(), pat_arg.span))
    }

    fn lower_limit_except_block(
        &mut self,
        stmt: &Statement,
        children: &[Statement],
        loc: &mut LocationConfig,
    ) {
        if loc.limit_except.is_some() {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "duplicate 'limit_except' block in the same location",
                Some(stmt.span),
                Some(
                    "combine all exempted HTTP methods into a single 'limit_except' block"
                        .to_owned(),
                ),
            ));
            return;
        }

        let mut methods: Vec<String> = Vec::with_capacity(stmt.args.len().saturating_add(1));
        for m_arg in &stmt.args {
            let m = m_arg.as_str();
            if matches!(
                m,
                "GET"
                    | "HEAD"
                    | "POST"
                    | "PUT"
                    | "DELETE"
                    | "MKCOL"
                    | "COPY"
                    | "MOVE"
                    | "OPTIONS"
                    | "PROPFIND"
                    | "PROPPATCH"
                    | "LOCK"
                    | "UNLOCK"
                    | "PATCH"
            ) {
                if !methods.iter().any(|existing| existing == m) {
                    methods.push(m.to_owned());
                }
            } else {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("unknown HTTP method '{m}' in limit_except"),
                    Some(m_arg.span),
                    None,
                ));
            }
        }
        if methods.iter().any(|m| m == "GET") && !methods.iter().any(|m| m == "HEAD") {
            methods.push("HEAD".to_owned());
        }

        let mut access_rules = Vec::new();
        let mut le_proxy_pass: Option<String> = None;
        let mut le_proxy_pass_span: Option<SourceSpan> = None;

        for child in children {
            if !self.check_identifier_head(child, "limit_except") {
                continue;
            }
            match child.name() {
                "allow" | "deny" => {
                    if let Some(rule) = self.parse_access_rule(child) {
                        access_rules.push(rule);
                    }
                }
                "proxy_pass" => {
                    if self.require_simple(child, 1, Some(1))
                        && let Some(arg) = child.args.first()
                    {
                        le_proxy_pass = Some(arg.as_str().to_owned());
                        le_proxy_pass_span = Some(arg.span);
                    }
                }
                _ => self.emit_unknown_or_misplaced(child, "limit_except"),
            }
        }

        if let (Some(target), Some(sp)) = (&le_proxy_pass, le_proxy_pass_span) {
            self.meta.location_checks.push(LocationCheckMeta {
                modifier: loc.modifier,
                pattern: loc.pattern.clone(),
                proxy_pass: Some((target.clone(), sp)),
            });
        }

        loc.limit_except = Some(LimitExceptConfig {
            methods,
            access_rules,
            proxy_pass: le_proxy_pass,
        });
    }

    // ========================================================================
    // `add_header` / `proxy_set_header` Inheritance & W0201 / W0202 Linting
    // ========================================================================

    fn resolve_inherited_headers(
        &mut self,
        parent_headers: &[HeaderDirective],
        own_headers: Vec<(HeaderDirective, SourceSpan)>,
        warn_code: DiagnosticCode,
        directive_name: &str,
        allow_multi_set_cookie: bool,
    ) -> Vec<HeaderDirective> {
        if own_headers.is_empty() {
            return parent_headers.to_vec();
        }

        let any_inherit = own_headers.iter().any(|(h, _)| h.inherit);
        if any_inherit {
            let mut merged: Vec<HeaderDirective> = parent_headers
                .iter()
                .filter(|ph| {
                    if allow_multi_set_cookie && ph.name.eq_ignore_ascii_case("set-cookie") {
                        return true;
                    }
                    !own_headers
                        .iter()
                        .any(|(ch, _)| ch.name.eq_ignore_ascii_case(&ph.name))
                })
                .cloned()
                .collect();
            merged.extend(own_headers.into_iter().map(|(h, _)| h));
            return merged;
        }

        if !parent_headers.is_empty() {
            let first_span = own_headers.first().map(|(_, sp)| *sp);
            let example = if directive_name == "add_header" {
                "add_header X-Example value always inherit;"
            } else {
                "proxy_set_header X-Example value inherit;"
            };
            self.diagnostics.push(Diagnostic::warning(
                warn_code,
                format!(
                    "child '{directive_name}' replaces {} inherited parent '{directive_name}' directive(s) (standard Nginx behavior)",
                    parent_headers.len()
                ),
                first_span,
                Some(format!(
                    "append 'inherit' (e.g. '{example}') to merge with parent headers instead of wiping them"
                )),
            ));
        }

        own_headers.into_iter().map(|(h, _)| h).collect()
    }

    // ========================================================================
    // Safe `if (...) { ... }` Lowering (`NGN-E0130` enforcement)
    // ========================================================================

    fn lower_if_block(&mut self, stmt: &Statement) -> Option<IfBlockConfig> {
        let children = self.require_block(stmt, 1, None)?;
        let condition = self.parse_if_condition(stmt)?;

        let mut cfg = IfBlockConfig {
            condition,
            return_directive: None,
            rewrites: Vec::new(),
            set_vars: Vec::new(),
            add_headers: Vec::new(),
            proxy_set_headers: Vec::new(),
            waf_mode: None,
        };

        for child in children {
            if !self.check_identifier_head(child, "if") {
                continue;
            }
            match child.name() {
                "return" => {
                    if let Some(ret) = self.parse_return(child) {
                        cfg.return_directive = Some(ret);
                    }
                }
                "rewrite" => {
                    if let Some(rw) = self.parse_rewrite(child) {
                        cfg.rewrites.push(rw);
                    }
                }
                "set" => {
                    if let Some(pair) = self.parse_set_directive(child) {
                        cfg.set_vars.push(pair);
                    }
                }
                "add_header" => {
                    if let Some(h) = self.parse_add_header(child) {
                        cfg.add_headers.push(h);
                    }
                }
                "proxy_set_header" => {
                    if let Some(h) = self.parse_proxy_set_header(child) {
                        cfg.proxy_set_headers.push(h);
                    }
                }
                "waf_mode" => {
                    if self.require_simple(child, 1, Some(1)) {
                        if let Some(arg) = child.args.first() {
                            cfg.waf_mode = self.parse_waf_mode(arg);
                        }
                    }
                }
                other => {
                    self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0130,
                        format!(
                            "directive '{other}' is not allowed inside 'if' (safe 'if' permits only return, rewrite, set, add_header, proxy_set_header, waf_mode)"
                        ),
                        Some(child.head.span),
                        Some(
                            "use a 'map' block + variable upstream or a dedicated 'location' block instead of side-effecting directives inside 'if'"
                                .to_owned(),
                        ),
                    ));
                }
            }
        }

        Some(cfg)
    }

    fn parse_if_condition(&mut self, stmt: &Statement) -> Option<IfCondition> {
        let first_arg = stmt.args.first()?;
        let last_arg = stmt.args.last()?;
        let starts_paren = first_arg.raw.starts_with('(') || first_arg.value.starts_with('(');
        let ends_paren = last_arg.raw.ends_with(')') || last_arg.value.ends_with(')');

        if !starts_paren || !ends_paren {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "invalid 'if' condition: condition must be enclosed in parentheses '(...)'",
                Some(stmt.span),
                Some("example: 'if ($host = www.example.com) { ... }'".to_owned()),
            ));
            return None;
        }

        let mut tokens: Vec<(String, SourceSpan)> = Vec::new();
        let total = stmt.args.len();
        for (idx, arg) in stmt.args.iter().enumerate() {
            let mut val = arg.value.as_str();
            let mut strip_open = false;
            let mut strip_close = false;
            if idx == 0 && arg.kind == ArgKind::Unquoted {
                if let Some(rest) = val.strip_prefix('(') {
                    val = rest;
                    strip_open = true;
                }
            }
            if idx + 1 == total && arg.kind == ArgKind::Unquoted {
                if let Some(rest) = val.strip_suffix(')') {
                    val = rest;
                    strip_close = true;
                }
            }
            // Keep explicit empty quoted rhs like `if ($arg_x = "")` while dropping empty `(` or `)` delimiters
            if val.is_empty() && (strip_open || strip_close) && arg.kind == ArgKind::Unquoted {
                continue;
            }
            tokens.push((val.to_owned(), arg.span));
        }

        // Handle case where single unquoted token held inner whitespace (if ever produced)
        if tokens.len() == 1 {
            if let Some((only, sp)) = tokens.first() {
                if only.contains(char::is_whitespace) {
                    tokens = only
                        .split_whitespace()
                        .map(|part| (part.to_owned(), *sp))
                        .collect();
                }
            }
        }

        if tokens.len() == 1 {
            let (var, sp) = tokens.first()?;
            if !var.starts_with('$') || var.len() < 2 {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("invalid 'if' truthiness variable '{var}': must start with '$'"),
                    Some(*sp),
                    None,
                ));
                return None;
            }
            return Some(IfCondition::Truthy { var: var.clone() });
        }

        if tokens.len() == 3 {
            let (var, var_sp) = tokens.first()?;
            let (op, op_sp) = tokens.get(1)?;
            let (rhs, rhs_sp) = tokens.get(2)?;

            if !var.starts_with('$') || var.len() < 2 {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("invalid left-hand side '{var}' in 'if': expected '$variable'"),
                    Some(*var_sp),
                    None,
                ));
                return None;
            }

            return match op.as_str() {
                "=" => Some(IfCondition::Equals {
                    var: var.clone(),
                    value: rhs.clone(),
                }),
                "!=" => Some(IfCondition::NotEquals {
                    var: var.clone(),
                    value: rhs.clone(),
                }),
                "~" => {
                    self.validate_regex_syntax(rhs, false, *rhs_sp, "if");
                    Some(IfCondition::RegexMatch {
                        var: var.clone(),
                        pattern: rhs.clone(),
                        case_insensitive: false,
                        negated: false,
                    })
                }
                "~*" => {
                    self.validate_regex_syntax(rhs, true, *rhs_sp, "if");
                    Some(IfCondition::RegexMatch {
                        var: var.clone(),
                        pattern: rhs.clone(),
                        case_insensitive: true,
                        negated: false,
                    })
                }
                "!~" => {
                    self.validate_regex_syntax(rhs, false, *rhs_sp, "if");
                    Some(IfCondition::RegexMatch {
                        var: var.clone(),
                        pattern: rhs.clone(),
                        case_insensitive: false,
                        negated: true,
                    })
                }
                "!~*" => {
                    self.validate_regex_syntax(rhs, true, *rhs_sp, "if");
                    Some(IfCondition::RegexMatch {
                        var: var.clone(),
                        pattern: rhs.clone(),
                        case_insensitive: true,
                        negated: true,
                    })
                }
                other => {
                    self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!(
                            "unsupported 'if' operator '{other}': expected '=', '!=', '~', '~*', '!~', or '!~*'"
                        ),
                        Some(*op_sp),
                        None,
                    ));
                    None
                }
            };
        }

        self.diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            "invalid 'if' condition syntax: expected '($var)' or '($var <op> <value>)'",
            Some(stmt.span),
            None,
        ));
        None
    }

    // ========================================================================
    // Sub-block Parsers (`types`, `map`, `geo`, `split_clients`, `upstream`, `cache_zone`)
    // ========================================================================

    fn lower_types_block(&mut self, stmts: &[Statement], http: &mut HttpConfig) {
        for stmt in stmts {
            if stmt.is_block() || stmt.args.is_empty() {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0102,
                    "entries inside 'types {}' must be '<mime/type> <ext1> [ext2 ...];'",
                    Some(stmt.span),
                    None,
                ));
                continue;
            }
            let mime = stmt.name().to_owned();
            for ext_arg in &stmt.args {
                http.mime_types
                    .insert(ext_arg.as_str().to_ascii_lowercase(), mime.clone());
            }
        }
    }

    fn lower_map_block(&mut self, stmt: &Statement, children: &[Statement]) -> Option<MapConfig> {
        let src_arg = stmt.args.first()?;
        let tgt_arg = stmt.args.get(1)?;
        let target = self.parse_target_var_name(tgt_arg, "map")?;

        let mut cfg = MapConfig {
            source: src_arg.as_str().to_owned(),
            target,
            default_value: None,
            hostnames: false,
            entries: Vec::new(),
        };

        for entry in children {
            if entry.is_block() {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0102,
                    "blocks are not permitted inside 'map {}'",
                    Some(entry.span),
                    None,
                ));
                continue;
            }
            let key = entry.name();
            if entry.head.kind == ArgKind::Unquoted && key == "hostnames" && entry.args.is_empty() {
                cfg.hostnames = true;
                continue;
            }
            if entry.head.kind == ArgKind::Unquoted && key == "volatile" && entry.args.is_empty() {
                continue;
            }
            if entry.args.len() != 1 {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0102,
                    format!(
                        "map entry '{key}' expects exactly 1 mapped value, got {}",
                        entry.args.len()
                    ),
                    Some(entry.span),
                    None,
                ));
                continue;
            }
            let Some(val_arg) = entry.args.first() else {
                continue;
            };
            if entry.head.kind == ArgKind::Unquoted && key == "default" {
                cfg.default_value = Some(val_arg.as_str().to_owned());
                continue;
            }

            if let Some(pat) = key.strip_prefix("~*") {
                self.validate_regex_syntax(pat, true, entry.head.span, "map");
            } else if let Some(pat) = key.strip_prefix('~') {
                self.validate_regex_syntax(pat, false, entry.head.span, "map");
            }
            let clean_key = key.strip_prefix('\\').unwrap_or(key).to_owned();
            cfg.entries.push((clean_key, val_arg.as_str().to_owned()));
        }

        Some(cfg)
    }

    fn lower_geo_block(&mut self, stmt: &Statement, children: &[Statement]) -> Option<GeoConfig> {
        let (source, tgt_arg) = if stmt.args.len() == 1 {
            (None, stmt.args.first()?)
        } else {
            let src = stmt.args.first()?.as_str().to_owned();
            (Some(src), stmt.args.get(1)?)
        };
        let target = self.parse_target_var_name(tgt_arg, "geo")?;

        let mut cfg = GeoConfig {
            source,
            target,
            default_value: None,
            entries: Vec::new(),
        };

        for entry in children {
            if entry.is_block() {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0102,
                    "blocks are not permitted inside 'geo {}'",
                    Some(entry.span),
                    None,
                ));
                continue;
            }
            let key = entry.name();
            if entry.head.kind == ArgKind::Unquoted
                && matches!(key, "ranges" | "proxy_recursive" | "delete" | "proxy")
            {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0199,
                    format!("unsupported geo sub-directive '{key}'"),
                    Some(entry.head.span),
                    Some(
                        "Nginora 'geo' blocks support CIDR/IP entries and 'default'; configure trusted proxy stripping via 'set_real_ip_from' and 'real_ip_header' in 'http'"
                            .to_owned(),
                    ),
                ));
                continue;
            }
            if entry.args.len() != 1 {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0102,
                    format!(
                        "geo entry '{key}' expects 1 argument, got {}",
                        entry.args.len()
                    ),
                    Some(entry.span),
                    None,
                ));
                continue;
            }
            let Some(val_arg) = entry.args.first() else {
                continue;
            };
            if entry.head.kind == ArgKind::Unquoted && key == "default" {
                cfg.default_value = Some(val_arg.as_str().to_owned());
                continue;
            }
            if self.parse_ipnet(&entry.head).is_some() {
                cfg.entries
                    .push((key.to_owned(), val_arg.as_str().to_owned()));
            }
        }

        Some(cfg)
    }

    fn lower_split_clients_block(
        &mut self,
        stmt: &Statement,
        children: &[Statement],
    ) -> Option<SplitClientsConfig> {
        let key_arg = stmt.args.first()?;
        let tgt_arg = stmt.args.get(1)?;
        let target = self.parse_target_var_name(tgt_arg, "split_clients")?;

        let mut buckets = Vec::new();
        let mut total_pct = 0.0_f64;

        for entry in children {
            if entry.is_block() || entry.args.len() != 1 {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0102,
                    "split_clients entry must be '<percent%|*> <value>;'",
                    Some(entry.span),
                    None,
                ));
                continue;
            }
            let Some(val_arg) = entry.args.first() else {
                continue;
            };
            let head = entry.name();
            if head == "*" {
                buckets.push((None, val_arg.as_str().to_owned()));
            } else if let Some(num_str) = head.strip_suffix('%') {
                match num_str.parse::<f64>() {
                    Ok(pct) if pct.is_finite() && pct > 0.0 && pct <= 100.0 => {
                        total_pct += pct;
                        buckets.push((Some(pct), val_arg.as_str().to_owned()));
                    }
                    _ => self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!("invalid split_clients percentage '{head}': expected (0, 100]%"),
                        Some(entry.head.span),
                        None,
                    )),
                }
            } else {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("invalid split_clients bucket '{head}': expected '<N>%' or '*'"),
                    Some(entry.head.span),
                    None,
                ));
            }
        }

        if total_pct > 100.000_001 {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("split_clients percentages sum to {total_pct:.2}%, exceeding 100%"),
                Some(stmt.span),
                None,
            ));
        }

        Some(SplitClientsConfig {
            key: key_arg.as_str().to_owned(),
            target,
            buckets,
        })
    }

    fn lower_upstream_block(
        &mut self,
        stmt: &Statement,
        children: &[Statement],
    ) -> Option<UpstreamConfig> {
        let name_arg = stmt.args.first()?;
        let mut up = UpstreamConfig {
            name: name_arg.as_str().to_owned(),
            ..UpstreamConfig::default()
        };

        for child in children {
            if !self.check_identifier_head(child, "upstream") {
                continue;
            }
            match child.name() {
                "server" => {
                    if let Some(srv) = self.parse_upstream_server(child) {
                        up.servers.push(srv);
                    }
                }
                "least_conn" => {
                    if self.require_simple(child, 0, Some(0)) {
                        up.lb = LbAlgorithm::LeastConn;
                    }
                }
                "ip_hash" => {
                    if self.require_simple(child, 0, Some(0)) {
                        up.lb = LbAlgorithm::IpHash;
                    }
                }
                "hash" => {
                    if self.require_simple(child, 1, Some(2)) {
                        if let Some(key_arg) = child.args.first() {
                            let mut consistent = false;
                            if let Some(flag_arg) = child.args.get(1) {
                                if flag_arg.as_str() == "consistent" {
                                    consistent = true;
                                } else {
                                    self.diagnostics.push(Diagnostic::error(
                                        DiagnosticCode::E0103,
                                        format!(
                                            "unknown hash option '{}': expected 'consistent'",
                                            flag_arg.as_str()
                                        ),
                                        Some(flag_arg.span),
                                        None,
                                    ));
                                }
                            }
                            up.lb = LbAlgorithm::Hash {
                                key: key_arg.as_str().to_owned(),
                                consistent,
                            };
                        }
                    }
                }
                "random" => {
                    if self.require_simple(child, 0, Some(2)) {
                        let mut two = false;
                        let mut least_conn = false;
                        if let Some(a0) = child.args.first() {
                            if a0.as_str() == "two" {
                                two = true;
                            } else {
                                self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!(
                                        "invalid random option '{}': expected 'two'",
                                        a0.as_str()
                                    ),
                                    Some(a0.span),
                                    None,
                                ));
                            }
                        }
                        if let Some(a1) = child.args.get(1) {
                            if a1.as_str() == "least_conn" {
                                least_conn = true;
                            } else {
                                self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!(
                                        "invalid random two option '{}': expected 'least_conn'",
                                        a1.as_str()
                                    ),
                                    Some(a1.span),
                                    None,
                                ));
                            }
                        }
                        up.lb = LbAlgorithm::Random { two, least_conn };
                    }
                }
                "keepalive" => {
                    if let Some(n) = self.parse_usize_directive(child) {
                        up.keepalive = Some(n);
                    }
                }
                "keepalive_timeout" => {
                    if let Some(d) = self.parse_duration_directive(child) {
                        up.keepalive_timeout = Some(d);
                    }
                }
                "keepalive_requests" => {
                    if let Some(n) = self.parse_usize_directive(child) {
                        up.keepalive_requests = Some(n);
                    }
                }
                "health_check" => {
                    if let Some(hc) = self.parse_health_check(child) {
                        up.health_check = Some(hc);
                    }
                }
                "zone" => {
                    if self.require_simple(child, 1, Some(2)) {
                        self.emit_tier3_noop(
                            child,
                            "Pingora shares upstream pools across all worker threads automatically",
                        );
                    }
                }
                _ => self.emit_unknown_or_misplaced(child, "upstream"),
            }
        }

        if up.servers.is_empty() {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("upstream '{}' must declare at least one 'server'", up.name),
                Some(stmt.span),
                None,
            ));
        }

        Some(up)
    }

    fn parse_upstream_server(&mut self, stmt: &Statement) -> Option<UpstreamServerConfig> {
        if !self.require_simple(stmt, 1, None) {
            return None;
        }
        let addr_arg = stmt.args.first()?;
        if let Err(msg) = validate_upstream_peer_addr(addr_arg.as_str()) {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                msg,
                Some(addr_arg.span),
                None,
            ));
            return None;
        }
        let mut srv = UpstreamServerConfig {
            addr: addr_arg.as_str().to_owned(),
            ..UpstreamServerConfig::default()
        };

        for opt in stmt.args.iter().skip(1) {
            match opt.as_str() {
                "backup" => srv.backup = true,
                "down" => srv.down = true,
                "resolve" => srv.resolve = true,
                _ => {
                    if let Some((k, v)) = extract_kv(opt) {
                        match k {
                            "weight" => match v.parse::<u32>() {
                                Ok(w) if w >= 1 => srv.weight = w,
                                _ => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!("invalid upstream weight '{v}': expected >= 1"),
                                    Some(opt.span),
                                    None,
                                )),
                            },
                            "max_fails" => match v.parse::<u32>() {
                                Ok(mf) => srv.max_fails = mf,
                                Err(_) => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!("invalid max_fails '{v}'"),
                                    Some(opt.span),
                                    None,
                                )),
                            },
                            "fail_timeout" => match DurationSpec::parse(v) {
                                Ok(d) => srv.fail_timeout = d,
                                Err(msg) => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    msg,
                                    Some(opt.span),
                                    None,
                                )),
                            },
                            "max_conns" => match v.parse::<u32>() {
                                Ok(mc) => srv.max_conns = Some(mc),
                                Err(_) => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!("invalid max_conns '{v}'"),
                                    Some(opt.span),
                                    None,
                                )),
                            },
                            "slow_start" => match DurationSpec::parse(v) {
                                Ok(d) => srv.slow_start = Some(d),
                                Err(msg) => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    msg,
                                    Some(opt.span),
                                    None,
                                )),
                            },
                            _ => self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!("unknown upstream server parameter '{k}'"),
                                Some(opt.span),
                                None,
                            )),
                        }
                    } else {
                        self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0103,
                            format!("unknown upstream server flag '{}'", opt.as_str()),
                            Some(opt.span),
                            None,
                        ));
                    }
                }
            }
        }

        Some(srv)
    }

    fn parse_health_check(&mut self, stmt: &Statement) -> Option<HealthCheckConfig> {
        if !self.require_simple(stmt, 0, None) {
            return None;
        }
        let mut hc = HealthCheckConfig::default();
        for arg in &stmt.args {
            let Some((k, v)) = extract_kv(arg) else {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "invalid health_check parameter '{}': expected key=value",
                        arg_full_text(arg)
                    ),
                    Some(arg.span),
                    None,
                ));
                continue;
            };
            match k {
                "interval" => match DurationSpec::parse(v) {
                    Ok(d) => hc.interval = d,
                    Err(msg) => self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        msg,
                        Some(arg.span),
                        None,
                    )),
                },
                "timeout" => match DurationSpec::parse(v) {
                    Ok(d) => hc.timeout = d,
                    Err(msg) => self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        msg,
                        Some(arg.span),
                        None,
                    )),
                },
                "rise" => match v.parse::<u32>() {
                    Ok(n) if n >= 1 => hc.rise = n,
                    _ => self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!("invalid health_check rise '{v}': expected >= 1"),
                        Some(arg.span),
                        None,
                    )),
                },
                "fall" => match v.parse::<u32>() {
                    Ok(n) if n >= 1 => hc.fall = n,
                    _ => self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!("invalid health_check fall '{v}': expected >= 1"),
                        Some(arg.span),
                        None,
                    )),
                },
                "type" => match v {
                    "tcp" => hc.check_type = HealthCheckType::Tcp,
                    "http" => hc.check_type = HealthCheckType::Http,
                    "https" => hc.check_type = HealthCheckType::Https,
                    "grpc" => hc.check_type = HealthCheckType::Grpc,
                    _ => self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!(
                            "invalid health_check type '{v}': expected tcp, http, https, or grpc"
                        ),
                        Some(arg.span),
                        None,
                    )),
                },
                "uri" => hc.uri = Some(v.to_owned()),
                "expect_status" => {
                    if let Some((lo_s, hi_s)) = v.split_once('-') {
                        match (lo_s.parse::<u16>(), hi_s.parse::<u16>()) {
                            (Ok(lo), Ok(hi))
                                if (100..=599).contains(&lo) && lo <= hi && hi <= 599 =>
                            {
                                hc.expect_status = Some((lo, hi));
                            }
                            _ => self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!("invalid expect_status range '{v}'"),
                                Some(arg.span),
                                None,
                            )),
                        }
                    } else {
                        match v.parse::<u16>() {
                            Ok(code) if (100..=599).contains(&code) => {
                                hc.expect_status = Some((code, code));
                            }
                            _ => self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!("invalid expect_status '{v}'"),
                                Some(arg.span),
                                None,
                            )),
                        }
                    }
                }
                "expect_body" => hc.expect_body = Some(v.to_owned()),
                _ => self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("unknown health_check parameter '{k}'"),
                    Some(arg.span),
                    None,
                )),
            }
        }
        Some(hc)
    }

    fn lower_cache_zone_block(
        &mut self,
        stmt: &Statement,
        children: &[Statement],
    ) -> Option<CacheZoneConfig> {
        let name_arg = stmt.args.first()?;
        let mut cz = CacheZoneConfig {
            name: name_arg.as_str().to_owned(),
            ..CacheZoneConfig::default()
        };
        for child in children {
            if !self.check_identifier_head(child, "cache_zone") {
                continue;
            }
            match child.name() {
                "memory_size" => {
                    if let Some(sz) = self.parse_size_directive(child) {
                        cz.memory_size = sz;
                    }
                }
                "path" => {
                    if self.require_simple(child, 1, Some(1)) {
                        cz.path = child.args.first().map(|a| a.as_str().to_owned());
                    }
                }
                "max_disk_size" => {
                    if let Some(sz) = self.parse_size_directive(child) {
                        cz.max_disk_size = Some(sz);
                    }
                }
                "lock" => {
                    if let Some(v) = self.parse_bool_directive(child) {
                        cz.lock = v;
                    }
                }
                "use_stale" => {
                    if self.require_simple(child, 1, None) {
                        cz.use_stale = child.args.iter().map(|a| a.as_str().to_owned()).collect();
                    }
                }
                _ => self.emit_unknown_or_misplaced(child, "cache_zone"),
            }
        }
        Some(cz)
    }

    fn parse_proxy_cache_path(&mut self, stmt: &Statement) -> Option<CacheZoneConfig> {
        if !self.require_simple(stmt, 2, None) {
            return None;
        }
        let path = stmt.args.first()?.as_str().to_owned();
        let mut name: Option<String> = None;
        let mut memory_size = SizeBytes(64 * 1024 * 1024);
        let mut max_disk_size = None;

        for arg in stmt.args.iter().skip(1) {
            if let Some((k, v)) = extract_kv(arg) {
                match k {
                    "keys_zone" => {
                        if let Some((zname, zsize)) = v.split_once(':') {
                            name = Some(zname.to_owned());
                            match SizeBytes::parse(zsize) {
                                Ok(sz) => memory_size = sz,
                                Err(msg) => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    msg,
                                    Some(arg.span),
                                    None,
                                )),
                            }
                        } else {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!("invalid keys_zone '{v}': expected '<name>:<size>'"),
                                Some(arg.span),
                                None,
                            ));
                        }
                    }
                    "max_size" => match SizeBytes::parse(v) {
                        Ok(sz) => max_disk_size = Some(sz),
                        Err(msg) => self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0103,
                            msg,
                            Some(arg.span),
                            None,
                        )),
                    },
                    _ => {}
                }
            }
        }

        let Some(zone_name) = name else {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "proxy_cache_path requires a 'keys_zone=<name>:<size>' parameter",
                Some(stmt.span),
                None,
            ));
            return None;
        };

        Some(CacheZoneConfig {
            name: zone_name,
            path: Some(path),
            memory_size,
            max_disk_size,
            lock: true,
            use_stale: Vec::new(),
        })
    }

    // ========================================================================
    // Shared Individual Directive Parsers
    // ========================================================================

    fn apply_inheritable_prop(&mut self, stmt: &Statement, props: &mut InheritedProps) {
        match stmt.name() {
            "proxy_http_version" => {
                if let Some(ver) = self.parse_proxy_http_version(stmt) {
                    props.proxy_http_version = Some(ver);
                }
            }
            "proxy_connect_timeout" => {
                if let Some(d) = self.parse_duration_directive(stmt) {
                    props.proxy_connect_timeout = Some(d);
                }
            }
            "proxy_read_timeout" | "grpc_read_timeout" => {
                if let Some(d) = self.parse_duration_directive(stmt) {
                    props.proxy_read_timeout = Some(d);
                }
            }
            "proxy_send_timeout" | "grpc_send_timeout" => {
                if let Some(d) = self.parse_duration_directive(stmt) {
                    props.proxy_send_timeout = Some(d);
                }
            }
            "proxy_buffering" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    props.proxy_buffering = Some(v);
                }
            }
            "proxy_intercept_errors" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    props.proxy_intercept_errors = v;
                }
            }
            "proxy_next_upstream" => {
                if let Some(conds) = self.parse_proxy_next_upstream(stmt) {
                    props.proxy_next_upstream = conds;
                }
            }
            "proxy_next_upstream_tries" => {
                if let Some(n) = self.parse_u32_directive(stmt) {
                    props.proxy_next_upstream_tries = Some(n);
                }
            }
            "proxy_next_upstream_timeout" => {
                if let Some(d) = self.parse_duration_directive(stmt) {
                    props.proxy_next_upstream_timeout = Some(d);
                }
            }
            "proxy_hide_header" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        props.proxy_hide_headers.push(arg.as_str().to_owned());
                    }
                }
            }
            "proxy_pass_header" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        props.proxy_pass_headers.push(arg.as_str().to_owned());
                    }
                }
            }
            "proxy_redirect" => {
                if let Some(opt_pair) = self.parse_proxy_redirect(stmt) {
                    match opt_pair {
                        Some(pair) => props.proxy_redirects.push(pair),
                        None => props.proxy_redirects.clear(),
                    }
                }
            }
            name if is_proxy_ssl_directive(name) => {
                self.apply_proxy_ssl_directive(stmt, &mut props.proxy_ssl);
            }
            "proxy_cache" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        if arg.as_str() == "off" {
                            props.proxy_cache = None;
                        } else {
                            self.meta
                                .proxy_cache_refs
                                .push((arg.as_str().to_owned(), arg.span));
                            props.proxy_cache = Some(arg.as_str().to_owned());
                        }
                    }
                }
            }
            "proxy_cache_key" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    props.proxy_cache_key = stmt.args.first().map(|a| a.as_str().to_owned());
                }
            }
            "proxy_cache_valid" => {
                if let Some(entry) = self.parse_proxy_cache_valid(stmt) {
                    props.proxy_cache_valid.push(entry);
                }
            }
            "proxy_cache_bypass" => {
                if self.require_simple(stmt, 1, None) {
                    props
                        .proxy_cache_bypass
                        .extend(stmt.args.iter().map(|a| a.as_str().to_owned()));
                }
            }
            "proxy_no_cache" => {
                if self.require_simple(stmt, 1, None) {
                    props
                        .proxy_no_cache
                        .extend(stmt.args.iter().map(|a| a.as_str().to_owned()));
                }
            }
            "expires" => {
                if self.require_simple(stmt, 1, Some(2)) {
                    props.expires = Some(
                        stmt.args
                            .iter()
                            .map(Argument::as_str)
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                }
            }
            "root" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    props.static_root = stmt.args.first().map(|a| a.as_str().to_owned());
                }
            }
            "index" => {
                if self.require_simple(stmt, 1, None) {
                    props.static_index = stmt.args.iter().map(|a| a.as_str().to_owned()).collect();
                }
            }
            "autoindex" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    props.static_autoindex = v;
                }
            }
            "etag" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    props.static_etag = Some(v);
                }
            }
            "disable_symlinks" => {
                if let Some(ds) = self.parse_disable_symlinks(stmt) {
                    props.static_disable_symlinks = ds;
                }
            }
            "error_page" => {
                if let Some(ep) = self.parse_error_page(stmt) {
                    props.error_pages.push(ep);
                }
            }
            "limit_req" => {
                if let Some(lr) = self.parse_limit_req(stmt, props.limit_req_dry_run) {
                    self.meta.limit_req_refs.push((lr.zone.clone(), stmt.span));
                    props.limit_reqs.push(lr);
                }
            }
            "limit_req_dry_run" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    props.limit_req_dry_run = v;
                    for lr in &mut props.limit_reqs {
                        lr.dry_run = v;
                    }
                }
            }
            "limit_conn" => {
                if let Some(lc) = self.parse_limit_conn(stmt) {
                    self.meta.limit_conn_refs.push((lc.zone.clone(), stmt.span));
                    props.limit_conns.push(lc);
                }
            }
            "fastcgi_param" => {
                if self.require_simple(stmt, 2, Some(3)) {
                    if let (Some(k), Some(v)) = (stmt.args.first(), stmt.args.get(1)) {
                        props
                            .fastcgi_params
                            .push((k.as_str().to_owned(), v.as_str().to_owned()));
                    }
                }
            }
            "fastcgi_index" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    props.fastcgi_index = stmt.args.first().map(|a| a.as_str().to_owned());
                }
            }
            "fastcgi_read_timeout" => {
                if let Some(d) = self.parse_duration_directive(stmt) {
                    props.fastcgi_read_timeout = Some(d);
                }
            }
            "fastcgi_send_timeout" => {
                if let Some(d) = self.parse_duration_directive(stmt) {
                    props.fastcgi_send_timeout = Some(d);
                }
            }
            "fastcgi_keep_conn" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    props.fastcgi_keep_conn = v;
                }
            }
            "auth_request" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        if arg.as_str() == "off" {
                            props.auth_request = None;
                        } else {
                            props
                                .auth_request
                                .get_or_insert_with(AuthRequestConfig::default)
                                .uri = Some(arg.as_str().to_owned());
                        }
                    }
                }
            }
            "auth_request_set" => {
                if let Some((var, val)) = self.parse_set_directive(stmt) {
                    props
                        .auth_request
                        .get_or_insert_with(AuthRequestConfig::default)
                        .set_vars
                        .push((var, val));
                }
            }
            "mirror" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        if arg.as_str() == "off" {
                            props.mirror = None;
                        } else {
                            props
                                .mirror
                                .get_or_insert_with(MirrorConfig::default)
                                .uris
                                .push(arg.as_str().to_owned());
                        }
                    }
                }
            }
            "mirror_request_body" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    props
                        .mirror
                        .get_or_insert_with(MirrorConfig::default)
                        .mirror_request_body = v;
                }
            }
            "grpc_set_header" => {
                if let Some(h) = self.parse_proxy_set_header(stmt) {
                    props.proxy_set_headers.push(h);
                }
            }
            _ => {}
        }
    }

    fn apply_ssl_directive(&mut self, stmt: &Statement, ssl: &mut SslConfig) {
        match stmt.name() {
            "ssl_certificate" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    ssl.certificate = stmt.args.first().map(|a| a.as_str().to_owned());
                }
            }
            "ssl_certificate_key" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    ssl.certificate_key = stmt.args.first().map(|a| SecretString::new(a.as_str()));
                }
            }
            "ssl_protocols" => {
                if self.require_simple(stmt, 1, None) {
                    ssl.protocols.clear();
                    for arg in &stmt.args {
                        let p = arg.as_str();
                        if matches!(
                            p,
                            "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.1" | "TLSv1.2" | "TLSv1.3"
                        ) {
                            self.meta.ssl_protocol_tokens.push((p.to_owned(), arg.span));
                            ssl.protocols.push(p.to_owned());
                        } else {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!("unknown TLS protocol '{p}' in ssl_protocols"),
                                Some(arg.span),
                                None,
                            ));
                        }
                    }
                }
            }
            "ssl_ciphers" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    ssl.ciphers = stmt.args.first().map(|a| a.as_str().to_owned());
                }
            }
            "ssl_prefer_server_ciphers" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    ssl.prefer_server_ciphers = v;
                }
            }
            "ssl_client_certificate" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    ssl.client_certificate = stmt.args.first().map(|a| a.as_str().to_owned());
                }
            }
            "ssl_verify_client" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        let v = arg.as_str();
                        if matches!(v, "on" | "off" | "optional" | "optional_no_ca") {
                            ssl.verify_client = Some(v.to_owned());
                        } else {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!(
                                    "invalid ssl_verify_client '{v}': expected on, off, optional, or optional_no_ca"
                                ),
                                Some(arg.span),
                                None,
                            ));
                        }
                    }
                }
            }
            "ssl_verify_depth" => {
                if let Some(d) = self.parse_u32_directive(stmt) {
                    ssl.verify_depth = Some(d);
                }
            }
            "ssl_stapling" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    ssl.stapling = v;
                }
            }
            "ssl_reject_handshake" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    ssl.reject_handshake = v;
                }
            }
            _ => {}
        }
    }

    fn apply_proxy_ssl_directive(&mut self, stmt: &Statement, pssl: &mut ProxySslConfig) {
        match stmt.name() {
            "proxy_ssl_verify" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    pssl.verify = v;
                }
            }
            "proxy_ssl_trusted_certificate" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    pssl.trusted_certificate = stmt.args.first().map(|a| a.as_str().to_owned());
                }
            }
            "proxy_ssl_server_name" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    pssl.server_name = v;
                }
            }
            "proxy_ssl_name" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    pssl.name = stmt.args.first().map(|a| a.as_str().to_owned());
                }
            }
            "proxy_ssl_certificate" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    pssl.certificate = stmt.args.first().map(|a| a.as_str().to_owned());
                }
            }
            "proxy_ssl_certificate_key" if self.require_simple(stmt, 1, Some(1)) => {
                pssl.certificate_key = stmt.args.first().map(|a| SecretString::new(a.as_str()));
            }
            _ => {}
        }
    }

    fn apply_compression_directive(&mut self, stmt: &Statement, comp: &mut CompressionConfig) {
        match stmt.name() {
            "gzip" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    comp.gzip = v;
                }
            }
            "gzip_min_length" => {
                if let Some(n) = self.parse_usize_directive(stmt) {
                    comp.gzip_min_length = n;
                }
            }
            "gzip_comp_level" => {
                if self.require_simple(stmt, 1, Some(1)) {
                    if let Some(arg) = stmt.args.first() {
                        match arg.as_str().parse::<u32>() {
                            Ok(lvl) if (1..=9).contains(&lvl) => comp.gzip_comp_level = lvl,
                            _ => self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!(
                                    "invalid gzip_comp_level '{}': expected 1..=9",
                                    arg.as_str()
                                ),
                                Some(arg.span),
                                None,
                            )),
                        }
                    }
                }
            }
            "gzip_vary" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    comp.gzip_vary = v;
                }
            }
            "gzip_types" => {
                if self.require_simple(stmt, 1, None) {
                    comp.gzip_types = stmt.args.iter().map(|a| a.as_str().to_owned()).collect();
                }
            }
            "brotli" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    comp.brotli = v;
                }
            }
            "zstd" => {
                if let Some(v) = self.parse_bool_directive(stmt) {
                    comp.zstd = v;
                }
            }
            _ => {}
        }
    }

    fn apply_resolver_directive(&mut self, stmt: &Statement, slot: &mut Option<DnsResolverConfig>) {
        if !self.require_simple(stmt, 1, None) {
            return;
        }
        let cfg = slot.get_or_insert_with(DnsResolverConfig::default);
        cfg.servers.clear();
        for arg in &stmt.args {
            if let Some((k, v)) = extract_kv(arg) {
                match k {
                    "valid" => match DurationSpec::parse(v) {
                        Ok(d) => cfg.valid = Some(d),
                        Err(msg) => self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0103,
                            msg,
                            Some(arg.span),
                            None,
                        )),
                    },
                    "ipv6" | "ipv4" => {
                        if parse_on_off(v).is_err() {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!("invalid {k} value '{v}' in resolver"),
                                Some(arg.span),
                                None,
                            ));
                        }
                    }
                    _ => self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!("unknown resolver parameter '{k}'"),
                        Some(arg.span),
                        None,
                    )),
                }
            } else {
                cfg.servers.push(arg.as_str().to_owned());
            }
        }
        if cfg.servers.is_empty() {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "resolver requires at least one DNS server address",
                Some(stmt.span),
                None,
            ));
        }
    }

    fn parse_listen(&mut self, stmt: &Statement) -> Option<ListenConfig> {
        if !self.require_simple(stmt, 1, None) {
            return None;
        }
        let addr_arg = stmt.args.first()?;
        let addr = match normalize_listen_addr(addr_arg.as_str()) {
            Ok(a) => a,
            Err(msg) => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    msg,
                    Some(addr_arg.span),
                    None,
                ));
                return None;
            }
        };

        let mut cfg = ListenConfig {
            addr,
            ..ListenConfig::default()
        };

        for opt in stmt.args.iter().skip(1) {
            match opt.as_str() {
                "ssl" => cfg.ssl = true,
                "http2" => cfg.http2 = true,
                "default_server" | "default" => cfg.default_server = true,
                "proxy_protocol" => cfg.proxy_protocol = true,
                "reuseport" => cfg.reuseport = true,
                "deferred" | "bind" => {}
                _ => {
                    if let Some((k, v)) = extract_kv(opt) {
                        match k {
                            "backlog" => match v.parse::<i32>() {
                                Ok(b) if b > 0 => cfg.backlog = Some(b),
                                _ => self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    format!("invalid listen backlog '{v}'"),
                                    Some(opt.span),
                                    None,
                                )),
                            },
                            "ipv6only" | "so_keepalive" | "rcvbuf" | "sndbuf" | "fastopen" => {}
                            _ => self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!("unknown listen parameter '{k}'"),
                                Some(opt.span),
                                None,
                            )),
                        }
                    } else {
                        self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0103,
                            format!("unknown listen option '{}'", opt.as_str()),
                            Some(opt.span),
                            None,
                        ));
                    }
                }
            }
        }
        Some(cfg)
    }

    fn parse_access_log(&mut self, stmt: &Statement) -> Option<AccessLogConfig> {
        if !self.require_simple(stmt, 1, None) {
            return None;
        }
        let target_arg = stmt.args.first()?;
        if target_arg.as_str() == "off" {
            if stmt.args.len() > 1 {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0102,
                    "'access_log off;' takes no additional arguments",
                    Some(stmt.span),
                    None,
                ));
                return None;
            }
            return Some(AccessLogConfig {
                target: "off".to_owned(),
                format: "combined".to_owned(),
                buffer: None,
                flush: None,
                off: true,
            });
        }

        let mut cfg = AccessLogConfig {
            target: target_arg.as_str().to_owned(),
            format: "combined".to_owned(),
            buffer: None,
            flush: None,
            off: false,
        };

        for (idx, opt) in stmt.args.iter().skip(1).enumerate() {
            if let Some((k, v)) = extract_kv(opt) {
                match k {
                    "format" => cfg.format = v.to_owned(),
                    "buffer" => match SizeBytes::parse(v) {
                        Ok(sz) => cfg.buffer = Some(sz),
                        Err(msg) => self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0103,
                            msg,
                            Some(opt.span),
                            None,
                        )),
                    },
                    "flush" => match DurationSpec::parse(v) {
                        Ok(d) => cfg.flush = Some(d),
                        Err(msg) => self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0103,
                            msg,
                            Some(opt.span),
                            None,
                        )),
                    },
                    "gzip" | "if" => {}
                    _ => self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!("unknown access_log parameter '{k}'"),
                        Some(opt.span),
                        None,
                    )),
                }
            } else if idx == 0 {
                cfg.format = opt.as_str().to_owned();
            } else {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("unexpected access_log argument '{}'", opt.as_str()),
                    Some(opt.span),
                    None,
                ));
            }
        }
        Some(cfg)
    }

    fn parse_add_header(&mut self, stmt: &Statement) -> Option<HeaderDirective> {
        if !self.require_simple(stmt, 2, Some(4)) {
            return None;
        }
        let name = stmt.args.first()?.as_str().to_owned();
        let value = stmt.args.get(1)?.as_str().to_owned();
        let mut always = false;
        let mut inherit = false;
        for flag in stmt.args.iter().skip(2) {
            match flag.as_str() {
                "always" => always = true,
                "inherit" => inherit = true,
                other => {
                    self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!(
                            "unknown add_header modifier '{other}': expected 'always' or 'inherit'"
                        ),
                        Some(flag.span),
                        None,
                    ));
                    return None;
                }
            }
        }
        Some(HeaderDirective {
            name,
            value,
            always,
            inherit,
        })
    }

    fn parse_proxy_set_header(&mut self, stmt: &Statement) -> Option<HeaderDirective> {
        if !self.require_simple(stmt, 2, Some(3)) {
            return None;
        }
        let name = stmt.args.first()?.as_str().to_owned();
        let value = stmt.args.get(1)?.as_str().to_owned();
        let mut inherit = false;
        if let Some(flag) = stmt.args.get(2) {
            if flag.as_str() == "inherit" {
                inherit = true;
            } else {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "unknown {} modifier '{}': expected 'inherit'",
                        stmt.name(),
                        flag.as_str()
                    ),
                    Some(flag.span),
                    None,
                ));
                return None;
            }
        }
        Some(HeaderDirective {
            name,
            value,
            always: false,
            inherit,
        })
    }

    fn parse_access_rule(&mut self, stmt: &Statement) -> Option<AccessRule> {
        if !self.require_simple(stmt, 1, Some(1)) {
            return None;
        }
        let arg = stmt.args.first()?;
        let val = arg.as_str();
        if val != "all" && val != "unix:" && self.parse_ipnet(arg).is_none() {
            return None;
        }
        if stmt.name() == "allow" {
            Some(AccessRule::Allow(val.to_owned()))
        } else {
            Some(AccessRule::Deny(val.to_owned()))
        }
    }

    fn parse_limit_req_zone(&mut self, stmt: &Statement) -> Option<LimitReqZoneConfig> {
        if !self.require_simple(stmt, 3, Some(4)) {
            return None;
        }
        let key = stmt.args.first()?.as_str().to_owned();
        let mut zone_name = None;
        let mut memory_size = None;
        let mut rate = None;

        for arg in stmt.args.iter().skip(1) {
            if arg.as_str() == "sync" {
                continue;
            }
            if let Some((k, v)) = extract_kv(arg) {
                match k {
                    "zone" => {
                        if let Some((zname, zsize)) = v.split_once(':') {
                            if zname.is_empty() {
                                self.diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::E0103,
                                    "limit_req_zone name cannot be empty",
                                    Some(arg.span),
                                    None,
                                ));
                                return None;
                            }
                            zone_name = Some(zname.to_owned());
                            match SizeBytes::parse(zsize) {
                                Ok(sz) if sz.as_u64() > 0 => memory_size = Some(sz),
                                _ => {
                                    self.diagnostics.push(Diagnostic::error(
                                        DiagnosticCode::E0103,
                                        format!("invalid limit_req_zone size '{zsize}'"),
                                        Some(arg.span),
                                        None,
                                    ));
                                    return None;
                                }
                            }
                        } else {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!("invalid zone='{v}': expected zone=<name>:<size>"),
                                Some(arg.span),
                                None,
                            ));
                            return None;
                        }
                    }
                    "rate" => match RateSpec::parse(v) {
                        Ok(r) => rate = Some(r),
                        Err(msg) => {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                msg,
                                Some(arg.span),
                                None,
                            ));
                            return None;
                        }
                    },
                    _ => {
                        self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0103,
                            format!("unknown limit_req_zone parameter '{k}'"),
                            Some(arg.span),
                            None,
                        ));
                        return None;
                    }
                }
            }
        }

        match (zone_name, memory_size, rate) {
            (Some(name), Some(memory_size), Some(rate)) => Some(LimitReqZoneConfig {
                name,
                key,
                memory_size,
                rate,
            }),
            _ => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    "limit_req_zone requires both 'zone=<name>:<size>' and 'rate=<N>r/s|m'",
                    Some(stmt.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_limit_conn_zone(&mut self, stmt: &Statement) -> Option<LimitConnZoneConfig> {
        if !self.require_simple(stmt, 2, Some(3)) {
            return None;
        }
        let key = stmt.args.first()?.as_str().to_owned();
        let zone_arg = stmt.args.get(1)?;
        if let Some(("zone", v)) = extract_kv(zone_arg) {
            if let Some((zname, zsize)) = v.split_once(':') {
                if !zname.is_empty() {
                    if let Ok(sz) = SizeBytes::parse(zsize) {
                        if sz.as_u64() > 0 {
                            return Some(LimitConnZoneConfig {
                                name: zname.to_owned(),
                                key,
                                memory_size: sz,
                            });
                        }
                    }
                }
            }
        }
        self.diagnostics.push(Diagnostic::error(
            DiagnosticCode::E0103,
            format!(
                "invalid limit_conn_zone argument '{}': expected 'zone=<name>:<size>'",
                zone_arg.as_str()
            ),
            Some(zone_arg.span),
            None,
        ));
        None
    }

    fn parse_rate_limit_backend(&mut self, stmt: &Statement) -> Option<RateLimitBackendConfig> {
        if !self.require_simple(stmt, 1, None) {
            return None;
        }
        let url_arg = stmt.args.first()?;
        let raw_url = url_arg.as_str();
        if !raw_url.starts_with("redis://")
            && !raw_url.starts_with("rediss://")
            && !raw_url.starts_with("unix:")
        {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "invalid rate_limit_backend URL scheme: expected 'redis://', 'rediss://', or 'unix:'",
                Some(url_arg.span),
                None,
            ));
            return None;
        }

        let mut cfg = RateLimitBackendConfig {
            url: SecretString::new(raw_url),
            prefix: "nginora:rl:".to_owned(),
            timeout: DurationSpec::from_millis(50),
            fail_open: true,
        };

        for arg in stmt.args.iter().skip(1) {
            if let Some((k, v)) = extract_kv(arg) {
                match k {
                    "prefix" => cfg.prefix = v.to_owned(),
                    "timeout" => match DurationSpec::parse(v) {
                        Ok(d) => cfg.timeout = d,
                        Err(msg) => self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0103,
                            msg,
                            Some(arg.span),
                            None,
                        )),
                    },
                    "on_error" => match v {
                        "fail_open" => cfg.fail_open = true,
                        "fail_closed" => cfg.fail_open = false,
                        _ => self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0103,
                            format!(
                                "invalid on_error '{v}': expected 'fail_open' or 'fail_closed'"
                            ),
                            Some(arg.span),
                            None,
                        )),
                    },
                    _ => self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!("unknown rate_limit_backend parameter '{k}'"),
                        Some(arg.span),
                        None,
                    )),
                }
            } else {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("invalid rate_limit_backend option '{}'", arg.as_str()),
                    Some(arg.span),
                    None,
                ));
            }
        }
        Some(cfg)
    }

    fn parse_limit_req(&mut self, stmt: &Statement, dry_run: bool) -> Option<LimitReqDirective> {
        if !self.require_simple(stmt, 1, Some(3)) {
            return None;
        }
        let mut zone: Option<String> = None;
        let mut burst = 0_u32;
        let mut nodelay = false;
        let mut delay = None;

        for arg in &stmt.args {
            if arg.as_str() == "nodelay" {
                nodelay = true;
            } else if let Some((k, v)) = extract_kv(arg) {
                match k {
                    "zone" if !v.is_empty() => zone = Some(v.to_owned()),
                    "burst" => match v.parse::<u32>() {
                        Ok(b) => burst = b,
                        Err(_) => self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0103,
                            format!("invalid burst '{v}' in limit_req"),
                            Some(arg.span),
                            None,
                        )),
                    },
                    "delay" => match v.parse::<u32>() {
                        Ok(d) => delay = Some(d),
                        Err(_) => self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0103,
                            format!("invalid delay '{v}' in limit_req"),
                            Some(arg.span),
                            None,
                        )),
                    },
                    _ => self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!("invalid limit_req parameter '{}'", arg.as_str()),
                        Some(arg.span),
                        None,
                    )),
                }
            } else {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("invalid limit_req argument '{}'", arg.as_str()),
                    Some(arg.span),
                    None,
                ));
            }
        }

        let Some(zone) = zone else {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "limit_req requires 'zone=<name>'",
                Some(stmt.span),
                None,
            ));
            return None;
        };

        Some(LimitReqDirective {
            zone,
            burst,
            nodelay,
            delay,
            dry_run,
        })
    }

    fn parse_limit_conn(&mut self, stmt: &Statement) -> Option<LimitConnDirective> {
        if !self.require_simple(stmt, 2, Some(2)) {
            return None;
        }
        let zone = stmt.args.first()?.as_str().to_owned();
        let num_arg = stmt.args.get(1)?;
        match num_arg.as_str().parse::<u32>() {
            Ok(number) if number >= 1 => Some(LimitConnDirective { zone, number }),
            _ => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "invalid limit_conn connection count '{}': expected positive integer",
                        num_arg.as_str()
                    ),
                    Some(num_arg.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_set_directive(&mut self, stmt: &Statement) -> Option<(String, String)> {
        if !self.require_simple(stmt, 2, Some(2)) {
            return None;
        }
        let var_arg = stmt.args.first()?;
        let val_arg = stmt.args.get(1)?;
        let name = self.parse_target_var_name(var_arg, stmt.name())?;
        Some((name, val_arg.as_str().to_owned()))
    }

    fn parse_target_var_name(&mut self, arg: &Argument, directive: &str) -> Option<String> {
        let Some(stripped) = arg.as_str().strip_prefix('$') else {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "target variable '{}' in '{directive}' must start with '$'",
                    arg.as_str()
                ),
                Some(arg.span),
                None,
            ));
            return None;
        };
        if stripped.is_empty()
            || !stripped
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid variable name '{}' in '{directive}'", arg.as_str()),
                Some(arg.span),
                None,
            ));
            return None;
        }
        Some(stripped.to_owned())
    }

    fn parse_rewrite(&mut self, stmt: &Statement) -> Option<RewriteRule> {
        if !self.require_simple(stmt, 2, Some(3)) {
            return None;
        }
        let pat_arg = stmt.args.first()?;
        let rep_arg = stmt.args.get(1)?;
        self.validate_regex_syntax(pat_arg.as_str(), false, pat_arg.span, "rewrite");

        let flag = if let Some(flag_arg) = stmt.args.get(2) {
            match flag_arg.as_str() {
                "last" => RewriteFlag::Last,
                "break" => RewriteFlag::Break,
                "redirect" => RewriteFlag::Redirect,
                "permanent" => RewriteFlag::Permanent,
                other => {
                    self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!(
                            "invalid rewrite flag '{other}': expected last, break, redirect, or permanent"
                        ),
                        Some(flag_arg.span),
                        None,
                    ));
                    return None;
                }
            }
        } else {
            RewriteFlag::None
        };

        Some(RewriteRule {
            pattern: pat_arg.as_str().to_owned(),
            replacement: rep_arg.as_str().to_owned(),
            flag,
        })
    }

    fn parse_return(&mut self, stmt: &Statement) -> Option<ReturnDirective> {
        if !self.require_simple(stmt, 1, Some(2)) {
            return None;
        }
        let first = stmt.args.first()?;
        if stmt.args.len() == 1
            && (first.as_str().starts_with("http://") || first.as_str().starts_with("https://"))
        {
            return Some(ReturnDirective {
                status: 302,
                body_or_url: Some(first.as_str().to_owned()),
            });
        }
        match first.as_str().parse::<u16>() {
            Ok(code) if code <= 999 => Some(ReturnDirective {
                status: code,
                body_or_url: stmt.args.get(1).map(|a| a.as_str().to_owned()),
            }),
            _ => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "invalid HTTP return status code '{}': expected 0..=999",
                        first.as_str()
                    ),
                    Some(first.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_error_page(&mut self, stmt: &Statement) -> Option<ErrorPageDirective> {
        if !self.require_simple(stmt, 2, None) {
            return None;
        }
        let target = stmt.args.last()?.as_str().to_owned();
        let preceding_count = stmt.args.len().saturating_sub(1);
        let mut codes = Vec::new();
        let mut response_code = None;

        for arg in stmt.args.iter().take(preceding_count) {
            if let Some(eq_rest) = arg.as_str().strip_prefix('=') {
                if !eq_rest.is_empty() {
                    match eq_rest.parse::<u16>() {
                        Ok(rc) if (100..=599).contains(&rc) => response_code = Some(rc),
                        _ => {
                            self.diagnostics.push(Diagnostic::error(
                                DiagnosticCode::E0103,
                                format!("invalid error_page response override '{}'", arg.as_str()),
                                Some(arg.span),
                                None,
                            ));
                            return None;
                        }
                    }
                }
            } else {
                match arg.as_str().parse::<u16>() {
                    Ok(c) if (300..=599).contains(&c) => codes.push(c),
                    _ => {
                        self.diagnostics.push(Diagnostic::error(
                            DiagnosticCode::E0103,
                            format!(
                                "invalid error_page status code '{}': expected 300..=599",
                                arg.as_str()
                            ),
                            Some(arg.span),
                            None,
                        ));
                        return None;
                    }
                }
            }
        }

        if codes.is_empty() {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "error_page requires at least one status code (300..=599)",
                Some(stmt.span),
                None,
            ));
            return None;
        }

        Some(ErrorPageDirective {
            codes,
            response_code,
            target,
        })
    }

    fn parse_proxy_http_version(&mut self, stmt: &Statement) -> Option<String> {
        if !self.require_simple(stmt, 1, Some(1)) {
            return None;
        }
        let arg = stmt.args.first()?;
        match arg.as_str() {
            "1.0" | "1.1" | "2" => Some(arg.as_str().to_owned()),
            other => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("invalid proxy_http_version '{other}': expected '1.0', '1.1', or '2'"),
                    Some(arg.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_proxy_next_upstream(&mut self, stmt: &Statement) -> Option<Vec<String>> {
        if !self.require_simple(stmt, 1, None) {
            return None;
        }
        let mut out = Vec::with_capacity(stmt.args.len());
        for arg in &stmt.args {
            let v = arg.as_str();
            if matches!(
                v,
                "error"
                    | "timeout"
                    | "invalid_header"
                    | "http_500"
                    | "http_502"
                    | "http_503"
                    | "http_504"
                    | "http_403"
                    | "http_404"
                    | "http_429"
                    | "non_idempotent"
                    | "off"
            ) {
                out.push(v.to_owned());
            } else {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("invalid proxy_next_upstream condition '{v}'"),
                    Some(arg.span),
                    None,
                ));
                return None;
            }
        }
        Some(out)
    }

    fn parse_proxy_redirect(&mut self, stmt: &Statement) -> Option<Option<(String, String)>> {
        if !self.require_simple(stmt, 1, Some(2)) {
            return None;
        }
        let first = stmt.args.first()?;
        if stmt.args.len() == 1 {
            return match first.as_str() {
                "off" => Some(None),
                "default" => Some(Some(("default".to_owned(), "default".to_owned()))),
                other => {
                    self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0102,
                        format!(
                            "proxy_redirect with 1 argument must be 'off' or 'default', found '{other}'"
                        ),
                        Some(first.span),
                        None,
                    ));
                    None
                }
            };
        }
        let second = stmt.args.get(1)?;
        Some(Some((
            first.as_str().to_owned(),
            second.as_str().to_owned(),
        )))
    }

    fn parse_proxy_cache_valid(&mut self, stmt: &Statement) -> Option<(Vec<u16>, DurationSpec)> {
        if !self.require_simple(stmt, 1, None) {
            return None;
        }
        let dur_arg = stmt.args.last()?;
        let dur = self.parse_duration(dur_arg)?;
        if stmt.args.len() == 1 {
            return Some((vec![200, 301, 302], dur));
        }
        let mut codes = Vec::new();
        for arg in stmt.args.iter().take(stmt.args.len().saturating_sub(1)) {
            if arg.as_str() == "any" {
                continue;
            }
            match arg.as_str().parse::<u16>() {
                Ok(c) if (100..=599).contains(&c) => codes.push(c),
                _ => {
                    self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!(
                            "invalid status code '{}' in proxy_cache_valid",
                            arg.as_str()
                        ),
                        Some(arg.span),
                        None,
                    ));
                    return None;
                }
            }
        }
        Some((codes, dur))
    }

    // ========================================================================
    // Primitive Typed Directive Helpers
    // ========================================================================

    fn parse_bool_directive(&mut self, stmt: &Statement) -> Option<bool> {
        if !self.require_simple(stmt, 1, Some(1)) {
            return None;
        }
        let arg = stmt.args.first()?;
        match parse_on_off(arg.as_str()) {
            Ok(v) => Some(v),
            Err(msg) => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    msg,
                    Some(arg.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_size(&mut self, arg: &Argument) -> Option<SizeBytes> {
        match SizeBytes::parse(arg.as_str()) {
            Ok(sz) => Some(sz),
            Err(msg) => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    msg,
                    Some(arg.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_size_directive(&mut self, stmt: &Statement) -> Option<SizeBytes> {
        if !self.require_simple(stmt, 1, Some(1)) {
            return None;
        }
        self.parse_size(stmt.args.first()?)
    }

    fn parse_duration(&mut self, arg: &Argument) -> Option<DurationSpec> {
        match DurationSpec::parse(arg.as_str()) {
            Ok(d) => Some(d),
            Err(msg) => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    msg,
                    Some(arg.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_duration_directive(&mut self, stmt: &Statement) -> Option<DurationSpec> {
        if !self.require_simple(stmt, 1, Some(1)) {
            return None;
        }
        self.parse_duration(stmt.args.first()?)
    }

    fn parse_usize_directive(&mut self, stmt: &Statement) -> Option<usize> {
        if !self.require_simple(stmt, 1, Some(1)) {
            return None;
        }
        let arg = stmt.args.first()?;
        match arg.as_str().parse::<usize>() {
            Ok(n) => Some(n),
            Err(_) => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("invalid integer '{}' for '{}'", arg.as_str(), stmt.name()),
                    Some(arg.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_u32_directive(&mut self, stmt: &Statement) -> Option<u32> {
        if !self.require_simple(stmt, 1, Some(1)) {
            return None;
        }
        let arg = stmt.args.first()?;
        match arg.as_str().parse::<u32>() {
            Ok(n) => Some(n),
            Err(_) => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!("invalid integer '{}' for '{}'", arg.as_str(), stmt.name()),
                    Some(arg.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_http_status_directive(&mut self, stmt: &Statement, min: u16, max: u16) -> Option<u16> {
        if !self.require_simple(stmt, 1, Some(1)) {
            return None;
        }
        let arg = stmt.args.first()?;
        match arg.as_str().parse::<u16>() {
            Ok(code) if (min..=max).contains(&code) => Some(code),
            _ => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "invalid status code '{}' for '{}': expected {min}..={max}",
                        arg.as_str(),
                        stmt.name()
                    ),
                    Some(arg.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_ipnet(&mut self, arg: &Argument) -> Option<IpNet> {
        match parse_cidr_or_ip(arg.as_str()) {
            Ok(net) => Some(net),
            Err(msg) => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    msg,
                    Some(arg.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_disable_symlinks(&mut self, stmt: &Statement) -> Option<DisableSymlinks> {
        if !self.require_simple(stmt, 1, Some(2)) {
            return None;
        }
        let mode_arg = stmt.args.first()?;
        let parse_from = |engine: &mut Self| -> Result<Option<String>, ()> {
            let Some(second) = stmt.args.get(1) else {
                return Ok(None);
            };
            if let Some(("from", v)) = extract_kv(second)
                && !v.trim().is_empty()
            {
                return Ok(Some(v.to_owned()));
            }
            engine.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "invalid disable_symlinks parameter '{}': expected 'from=<path>'",
                    arg_full_text(second)
                ),
                Some(second.span),
                None,
            ));
            Err(())
        };

        match mode_arg.as_str() {
            "off" => {
                if let Some(second) = stmt.args.get(1) {
                    self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::E0102,
                        "'disable_symlinks off;' does not accept a 'from=' parameter",
                        Some(second.span),
                        None,
                    ));
                    return None;
                }
                Some(DisableSymlinks::Off)
            }
            "on" => parse_from(self)
                .ok()
                .map(|from| DisableSymlinks::On { from }),
            "if_not_owner" => parse_from(self)
                .ok()
                .map(|from| DisableSymlinks::IfNotOwner { from }),
            other => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "invalid disable_symlinks value '{other}': expected 'off', 'on', or 'if_not_owner'"
                    ),
                    Some(mode_arg.span),
                    None,
                ));
                None
            }
        }
    }

    fn parse_large_client_header_buffers(
        &mut self,
        stmt: &Statement,
    ) -> Option<LargeClientHeaderBuffers> {
        if !self.require_simple(stmt, 2, Some(2)) {
            return None;
        }
        let count_arg = stmt.args.first()?;
        let size_arg = stmt.args.get(1)?;
        let count = match count_arg.as_str().parse::<usize>() {
            Ok(c) if c >= 1 => c,
            _ => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "invalid buffer count '{}' in large_client_header_buffers: expected integer >= 1",
                        count_arg.as_str()
                    ),
                    Some(count_arg.span),
                    None,
                ));
                return None;
            }
        };
        let size = self.parse_size(size_arg)?;
        if size.as_u64() < 1024 {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!(
                    "invalid buffer size '{}' in large_client_header_buffers: must be at least 1024 bytes (1k)",
                    size_arg.as_str()
                ),
                Some(size_arg.span),
                None,
            ));
            return None;
        }
        Some(LargeClientHeaderBuffers { count, size })
    }

    fn parse_http2_max_concurrent_streams(&mut self, stmt: &Statement) -> Option<u32> {
        if !self.require_simple(stmt, 1, Some(1)) {
            return None;
        }
        let arg = stmt.args.first()?;
        match arg.as_str().parse::<u32>() {
            Ok(n) if n >= 1 => Some(n),
            _ => {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "invalid http2_max_concurrent_streams '{}': expected integer >= 1",
                        arg.as_str()
                    ),
                    Some(arg.span),
                    None,
                ));
                None
            }
        }
    }

    fn validate_regex_syntax(
        &mut self,
        pattern: &str,
        case_insensitive: bool,
        span: SourceSpan,
        directive: &str,
    ) {
        if let Err(err) = regex::RegexBuilder::new(pattern)
            .case_insensitive(case_insensitive)
            .build()
        {
            self.diagnostics.push(Diagnostic::error(
                DiagnosticCode::E0103,
                format!("invalid regular expression '{pattern}' in '{directive}': {err}"),
                Some(span),
                Some("Nginora uses linear-time Rust regex syntax (ReDoS-free NFA/DFA)".to_owned()),
            ));
        }
    }
}

#[must_use]
fn is_ssl_directive(name: &str) -> bool {
    matches!(
        name,
        "ssl_certificate"
            | "ssl_certificate_key"
            | "ssl_protocols"
            | "ssl_ciphers"
            | "ssl_prefer_server_ciphers"
            | "ssl_client_certificate"
            | "ssl_verify_client"
            | "ssl_verify_depth"
            | "ssl_stapling"
            | "ssl_reject_handshake"
    )
}

#[must_use]
fn is_proxy_ssl_directive(name: &str) -> bool {
    matches!(
        name,
        "proxy_ssl_verify"
            | "proxy_ssl_trusted_certificate"
            | "proxy_ssl_server_name"
            | "proxy_ssl_name"
            | "proxy_ssl_certificate"
            | "proxy_ssl_certificate_key"
    )
}

#[must_use]
fn is_inheritable_location_directive(name: &str) -> bool {
    is_proxy_ssl_directive(name)
        || matches!(
            name,
            "proxy_http_version"
                | "proxy_connect_timeout"
                | "proxy_read_timeout"
                | "proxy_send_timeout"
                | "proxy_buffering"
                | "proxy_intercept_errors"
                | "proxy_next_upstream"
                | "proxy_next_upstream_tries"
                | "proxy_next_upstream_timeout"
                | "proxy_hide_header"
                | "proxy_pass_header"
                | "proxy_redirect"
                | "proxy_cache"
                | "proxy_cache_key"
                | "proxy_cache_valid"
                | "proxy_cache_bypass"
                | "proxy_no_cache"
                | "grpc_set_header"
                | "grpc_read_timeout"
                | "grpc_send_timeout"
                | "fastcgi_param"
                | "fastcgi_index"
                | "fastcgi_read_timeout"
                | "fastcgi_send_timeout"
                | "fastcgi_keep_conn"
                | "expires"
                | "root"
                | "index"
                | "autoindex"
                | "etag"
                | "disable_symlinks"
                | "error_page"
                | "limit_req"
                | "limit_req_dry_run"
                | "limit_conn"
                | "auth_request"
                | "auth_request_set"
                | "mirror"
                | "mirror_request_body"
        )
}

#[must_use]
fn is_http_tier3_directive(name: &str) -> bool {
    matches!(
        name,
        "sendfile"
            | "sendfile_max_chunk"
            | "tcp_nopush"
            | "tcp_nodelay"
            | "types_hash_max_size"
            | "types_hash_bucket_size"
            | "server_names_hash_bucket_size"
            | "server_names_hash_max_size"
            | "variables_hash_max_size"
            | "variables_hash_bucket_size"
            | "proxy_buffers"
            | "proxy_buffer_size"
            | "proxy_busy_buffers_size"
            | "proxy_temp_file_write_size"
            | "proxy_max_temp_file_size"
            | "proxy_temp_path"
            | "fastcgi_temp_path"
            | "uwsgi_temp_path"
            | "scgi_temp_path"
            | "proxy_headers_hash_max_size"
            | "proxy_headers_hash_bucket_size"
            | "proxy_ignore_client_abort"
            | "proxy_pass_request_body"
            | "proxy_pass_request_headers"
            | "proxy_cache_lock"
            | "proxy_cache_use_stale"
            | "open_file_cache"
            | "open_file_cache_valid"
            | "open_file_cache_min_uses"
            | "open_file_cache_errors"
            | "reset_timedout_connection"
            | "keepalive_disable"
            | "msie_padding"
            | "lingering_close"
            | "lingering_time"
            | "lingering_timeout"
            | "aio"
            | "directio"
            | "output_buffers"
            | "postpone_output"
            | "client_header_buffer_size"
            | "client_body_buffer_size"
            | "client_body_temp_path"
            | "absolute_redirect"
            | "port_in_redirect"
            | "server_name_in_redirect"
            | "gzip_proxied"
            | "gzip_http_version"
            | "gzip_buffers"
            | "gzip_disable"
            | "ssl_session_cache"
            | "ssl_session_timeout"
            | "ssl_session_tickets"
            | "ssl_dhparam"
            | "ssl_ecdh_curve"
            | "ssl_stapling_verify"
            | "ssl_trusted_certificate"
            | "ssl_buffer_size"
            | "fastcgi_buffers"
            | "fastcgi_buffer_size"
            | "fastcgi_busy_buffers_size"
            | "fastcgi_intercept_errors"
    )
}

#[must_use]
fn unsupported_directive_hint(name: &str) -> Option<&'static str> {
    match name {
        "auth_basic" | "auth_basic_user_file" => Some(
            "HTTP Basic authentication ('auth_basic') is not natively enforced in v1.0; use 'auth_request /_auth;' to delegate authentication or reject access explicitly rather than leaving routes unauthenticated",
        ),
        "load_module" => Some(
            "binary C '.so' modules are unsupported for memory safety; use native Nginora blocks (waf {}, acme {}, metrics {}, tracing {}, fastcgi_pass)",
        ),
        "uwsgi_pass" | "scgi_pass" => Some(
            "uWSGI/SCGI legacy protocols are deferred post-v1.0; run your application over HTTP/1.1 or HTTP/2 and use 'proxy_pass'",
        ),
        "mail" => Some("'mail {}' proxy is out of scope for Nginora v1.0"),
        "stream" => Some("Phase-4 L4 'stream {}' proxying is not yet enabled in v1.0 IR"),
        "content_by_lua_block"
        | "access_by_lua_block"
        | "rewrite_by_lua_block"
        | "init_by_lua_block"
        | "content_by_lua_file"
        | "access_by_lua_file"
        | "rewrite_by_lua_file"
        | "lua_package_path" => Some(
            "embedded LuaJIT/OpenResty is unsupported in v1.0; use native 'waf {}', 'map', 'auth_request', or safe 'if'",
        ),
        "perl" | "perl_modules" | "perl_set" => {
            Some("embedded Perl is unsupported; use native 'map' or 'auth_request'")
        }
        _ => None,
    }
}

/// Maps known directives to their permitted context(s) so misplaced directives emit `NGN-E0101`
/// rather than `NGN-E0104` (unknown directive).
#[must_use]
fn known_directive_contexts(name: &str) -> Option<&'static str> {
    match name {
        "worker_processes"
        | "user"
        | "pid"
        | "daemon"
        | "upgrade_sock"
        | "grace_period_seconds"
        | "graceful_shutdown_timeout_seconds"
        | "auto_upgrade_on_listener_change"
        | "shutdown_on_sigterm"
        | "events"
        | "admin_api"
        | "metrics"
        | "tracing"
        | "http" => Some("main"),
        "worker_connections" | "use" | "multi_accept" | "accept_mutex" => Some("events"),
        "types"
        | "map"
        | "geo"
        | "split_clients"
        | "upstream"
        | "cache_zone"
        | "proxy_cache_path"
        | "limit_req_zone"
        | "limit_conn_zone"
        | "limit_req_status"
        | "limit_conn_status"
        | "rate_limit_backend"
        | "upstream_deny_cidrs"
        | "log_format"
        | "default_type"
        | "charset"
        | "client_header_timeout"
        | "client_body_timeout"
        | "set_real_ip_from"
        | "real_ip_header"
        | "real_ip_recursive"
        | "resolver"
        | "dns_resolver"
        | "resolver_timeout"
        | "gzip"
        | "gzip_min_length"
        | "gzip_comp_level"
        | "gzip_vary"
        | "gzip_types"
        | "brotli"
        | "zstd" => Some("http"),
        "keepalive_timeout" | "keepalive_requests" => Some("http or upstream"),
        "server" => Some("http or upstream"),
        "server_name" => Some("server"),
        "listen" => Some("server, admin_api, or metrics"),
        "acme" => Some("main (block) or server ('acme on;')"),
        "location" | "try_files" => Some("server or location"),
        "proxy_pass"
        | "grpc_pass"
        | "fastcgi_pass"
        | "fastcgi_split_path_info"
        | "alias"
        | "internal"
        | "limit_except" => Some("location"),
        "set" | "rewrite" | "return" | "if" => Some("server, location, or if"),
        "least_conn" | "ip_hash" | "hash" | "random" | "health_check" | "keepalive" => {
            Some("upstream")
        }
        "http2"
        | "server_tokens"
        | "merge_slashes"
        | "underscores_in_headers"
        | "large_client_header_buffers"
        | "http2_max_concurrent_streams" => Some("http or server"),
        "access_log"
        | "client_max_body_size"
        | "add_header"
        | "proxy_set_header"
        | "allow"
        | "deny"
        | "waf"
        | "waf_mode"
        | "root"
        | "index"
        | "autoindex"
        | "etag"
        | "disable_symlinks"
        | "error_page"
        | "limit_req"
        | "limit_conn" => Some("http, server, or location"),
        _ if is_ssl_directive(name) => Some("http or server"),
        _ if is_inheritable_location_directive(name) => Some("http, server, or location"),
        _ => None,
    }
}
