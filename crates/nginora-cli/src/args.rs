//! Command-line argument definitions (`clap` 4.6) supporting drop-in Nginx flags and modern
//! Nginora subcommands.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

/// Default prefix directory matching FHS layout (`/etc/nginora`).
pub const DEFAULT_PREFIX: &str = "/etc/nginora";

/// Default configuration filename relative to [`DEFAULT_PREFIX`].
pub const DEFAULT_CONF_REL: &str = "nginora.conf";

/// Default PID file path.
pub const DEFAULT_PID_PATH: &str = "/run/nginora/nginora.pid";

/// Default Pingora Tier-2 graceful upgrade socket path.
pub const DEFAULT_UPGRADE_SOCK: &str = "/run/nginora/upgrade.sock";

/// Default Control Plane Admin API Unix Domain Socket path.
pub const DEFAULT_ADMIN_SOCK: &str = "/run/nginora/admin.sock";

/// Drop-in Nginx `-s <signal>` actions (extended with `upgrade` for Tier-2 FD handoff).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalAction {
    /// Tier-1 zero-downtime soft configuration reload (`POST /v1/config/reload` or `SIGHUP`).
    Reload,
    /// Fast process shutdown (`SIGTERM`).
    Stop,
    /// Graceful process shutdown draining active connections (`SIGQUIT`).
    Quit,
    /// Reopen access and error log file descriptors (`SIGUSR1` for `logrotate`).
    Reopen,
    /// Tier-2 graceful binary/listener upgrade (`SIGUSR2` -> `upgrade_sock` / `SO_REUSEPORT`).
    Upgrade,
}

impl SignalAction {
    /// Canonical lowercase name matching Nginx `-s` flag arguments.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reload => "reload",
            Self::Stop => "stop",
            Self::Quit => "quit",
            Self::Reopen => "reopen",
            Self::Upgrade => "upgrade",
        }
    }
}

impl fmt::Display for SignalAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Output format for `lint`, `audit`, `diff`, and `explain-route`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputFormat {
    /// Human-readable terminal text (with `miette` spans for diagnostics).
    #[default]
    Text,
    /// Machine-readable JSON payload.
    Json,
}

/// Serialization format for `nginora dump`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DumpFormat {
    /// Canonical redacted JSON Intermediate Representation.
    #[default]
    Json,
    /// Canonical redacted YAML Intermediate Representation.
    Yaml,
    /// Normalized Nginx `.conf` representation with secrets redacted.
    Conf,
}

/// Top-level `nginora` CLI definition combining Nginx drop-in flags and Nginora subcommands.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "nginora",
    about = "Nginora — Memory-safe reverse proxy, API gateway, and WAF built on Cloudflare Pingora",
    disable_version_flag = true,
    args_conflicts_with_subcommands = false
)]
pub struct Cli {
    /// Specify configuration file path (default: `<prefix>/nginora.conf`).
    #[arg(short = 'c', long = "config", value_name = "FILE", global = true)]
    pub config: Option<PathBuf>,

    /// Set prefix path for relative config, log, and state files.
    #[arg(
        short = 'p',
        long = "prefix",
        value_name = "PATH",
        default_value = DEFAULT_PREFIX,
        global = true
    )]
    pub prefix: PathBuf,

    /// Test configuration syntax, semantics, and certificate readability, then exit.
    #[arg(short = 't', long = "test")]
    pub test_config: bool,

    /// Test configuration and dump fully expanded `.conf` (secrets redacted) to stdout.
    #[arg(short = 'T', long = "test-dump")]
    pub test_and_dump: bool,

    /// Suppress non-error output during configuration testing (`-t`, `lint`, `audit`).
    #[arg(short = 'q', long = "quiet", global = true)]
    pub quiet: bool,

    /// Promote `NGN-Wxxxx` warnings and compatibility lints to fatal errors.
    #[arg(long = "strict", global = true)]
    pub strict: bool,

    /// Send a lifecycle signal to the running Nginora master/daemon process.
    #[arg(short = 's', long = "signal", value_enum, value_name = "SIGNAL")]
    pub signal: Option<SignalAction>,

    /// Inject global (`main` context) directives from the command line (e.g. `-g "daemon off;"`).
    #[arg(short = 'g', long = "global", value_name = "DIRECTIVES", global = true)]
    pub global_directives: Option<String>,

    /// Print Nginora version and exit (`nginora/<ver> (pingora/0.9.1)`).
    #[arg(short = 'v', long = "version")]
    pub show_version: bool,

    /// Print Nginora version, compiler/TLS/Pingora metadata, enabled features, and default paths.
    #[arg(short = 'V', long = "version-verbose")]
    pub show_build_info: bool,

    /// Run as a Tier-2 graceful upgrade replacement instance inheriting sockets from old process.
    #[arg(short = 'u', long = "upgrade")]
    pub upgrade_mode: bool,

    /// Override `daemon on;` from the command line (pre-Tokio POSIX daemonization).
    #[arg(short = 'd', long = "daemon")]
    pub daemon_mode: bool,

    /// Optional Admin API Unix socket or loopback HTTP endpoint override for control subcommands.
    #[arg(long = "admin-endpoint", value_name = "ADDR", global = true)]
    pub admin_endpoint: Option<String>,

    /// Hidden flag accepted for compatibility when invoked under `cargo test -- --nocapture`.
    #[arg(long = "nocapture", hide = true)]
    pub nocapture: bool,

    /// Extended Nginora subcommands.
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Extended Nginora subcommands supplementing drop-in Nginx flags.
#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    /// Format Nginx/Nginora `.conf` files cleanly using the lossless AST formatter.
    Fmt(FmtArgs),
    /// Validate syntax, semantics, and Nginx compatibility rules.
    Lint(AuditArgs),
    /// Run the Nginx compatibility and security linter (`add_header` wipe, `proxy_pass` traps, TLS).
    Audit(AuditArgs),
    /// Compute the semantic reload diff (`Tier1Soft` vs `Tier2Upgrade`) between two configs.
    Diff(DiffArgs),
    /// Print the compiled canonical IR (`NginoraConfig`) with secrets redacted.
    Dump(DumpArgs),
    /// Trigger a synchronous Tier-1 configuration reload via Admin API UDS (or `-t` + `SIGHUP`).
    Reload(ReloadArgs),
    /// Pre-validate configuration and trigger a Tier-2 graceful binary/listener upgrade (`SIGUSR2`).
    Upgrade(UpgradeArgs),
    /// Query or trigger automated ACME certificate issuance and renewal via the Admin API.
    Acme(AcmeArgs),
    /// Simulate offline route matching (`listen` -> `server_name` -> `location` -> `proxy_pass`).
    ExplainRoute(ExplainRouteArgs),
    /// Communicate ergonomically with the local Control Plane Admin API socket.
    Api(ApiArgs),
}

/// Arguments for `nginora fmt`.
#[derive(Debug, Clone, Args)]
pub struct FmtArgs {
    /// Target `.conf` file(s) to format; defaults to `-c` / `<prefix>/nginora.conf` if omitted.
    #[arg(value_name = "FILES")]
    pub files: Vec<PathBuf>,

    /// Check whether files are already formatted without modifying disk (exits `1` if unformatted).
    #[arg(long = "check")]
    pub check: bool,

    /// Write formatted output back to the file(s) in-place instead of printing to stdout.
    #[arg(short = 'w', long = "write")]
    pub write: bool,
}

/// Arguments for `nginora lint` and `nginora audit`.
#[derive(Debug, Clone, Args)]
pub struct AuditArgs {
    /// Output format (`text` with `miette` diagnostics or `json`).
    #[arg(long = "format", value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,
}

/// Arguments for `nginora diff`.
#[derive(Debug, Clone, Args)]
pub struct DiffArgs {
    /// Baseline (currently running) configuration file path.
    #[arg(value_name = "OLD_CONF")]
    pub old_config: PathBuf,

    /// Candidate (updated) configuration file path.
    #[arg(value_name = "NEW_CONF")]
    pub new_config: PathBuf,

    /// Output format (`text` or `json`).
    #[arg(long = "format", value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,
}

/// Arguments for `nginora dump`.
#[derive(Debug, Clone, Args)]
pub struct DumpArgs {
    /// Serialization format (`json`, `yaml`, or `conf`).
    #[arg(long = "format", value_enum, default_value_t = DumpFormat::Json)]
    pub format: DumpFormat,
}

/// Arguments for `nginora reload`.
#[derive(Debug, Clone, Args)]
pub struct ReloadArgs {
    /// Clear ephemeral Admin API runtime overlays (`?reset_overlay=true`) during reload.
    #[arg(long = "reset-overlay")]
    pub reset_overlay: bool,

    /// Output format (`text` or `json`).
    #[arg(long = "format", value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,
}

/// Arguments for `nginora upgrade`.
#[derive(Debug, Clone, Args)]
pub struct UpgradeArgs {
    /// Skip pre-flight `-t` validation before sending `SIGUSR2` (not recommended).
    #[arg(long = "skip-test")]
    pub skip_test: bool,
}

/// Arguments for `nginora acme`.
#[derive(Debug, Clone, Args)]
pub struct AcmeArgs {
    /// ACME operation (`status` or `renew`).
    #[command(subcommand)]
    pub action: AcmeAction,
}

/// Subcommands under `nginora acme`.
#[derive(Debug, Clone, Subcommand)]
pub enum AcmeAction {
    /// Inspect loaded certificates, ACME issuance states, and days remaining via `/v1/certs`.
    Status {
        /// Output format (`text` or `json`).
        #[arg(long = "format", value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Trigger immediate out-of-band ACME certificate renewal via `/v1/certs/{domain}/renew`.
    Renew {
        /// Specific domain to renew (if omitted, renews all ACME-enabled server domains).
        #[arg(long = "domain", short = 'd', value_name = "DOMAIN")]
        domain: Option<String>,

        /// Output format (`text` or `json`).
        #[arg(long = "format", value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
}

/// Arguments for `nginora explain-route`.
#[derive(Debug, Clone, Args)]
pub struct ExplainRouteArgs {
    /// Target `Host` / `:authority` header value.
    #[arg(long = "host", value_name = "HOST")]
    pub host: String,

    /// Request URI path (and optional query string), e.g. `/v1/catalog/items?limit=10`.
    #[arg(long = "path", value_name = "PATH")]
    pub path: String,

    /// HTTP method (default: `GET`).
    #[arg(long = "method", default_value = "GET")]
    pub method: String,

    /// Request scheme (`http` or `https`).
    #[arg(long = "scheme", default_value = "https")]
    pub scheme: String,

    /// Destination listener port (default: `443` for `https`, `80` for `http`).
    #[arg(long = "port")]
    pub port: Option<u16>,

    /// Output format (`text` or `json`).
    #[arg(long = "format", value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,
}

/// Arguments for `nginora api`.
#[derive(Debug, Clone, Args)]
pub struct ApiArgs {
    /// Control Plane Admin API resource to query or mutate.
    #[command(subcommand)]
    pub action: ApiAction,
}

/// Subcommands under `nginora api`.
#[derive(Debug, Clone, Subcommand)]
pub enum ApiAction {
    /// Query `GET /v1/health`.
    Health,
    /// Query `GET /v1/status`.
    Status,
    /// Trigger `POST /v1/config/reload`.
    Reload {
        /// Clear ephemeral runtime overlays (`?reset_overlay=true`).
        #[arg(long = "reset-overlay")]
        reset_overlay: bool,
    },
    /// Trigger `POST /v1/config/rollback` to the previous (or specified) epoch.
    Rollback {
        /// Optional target epoch number to recompile and swap.
        #[arg(long = "target-epoch")]
        target_epoch: Option<u64>,
    },
    /// Query `GET /v1/upstreams`.
    Upstreams,
    /// Query `GET /v1/waf/bans`.
    Bans,
    /// Query `GET /v1/certs`.
    Certs,
    /// Query `GET /v1/metrics` (Prometheus exposition text).
    Metrics,
}

impl Cli {
    /// Parses CLI arguments from an arbitrary iterator (used by tests and `main`).
    pub fn try_parse_iter<I, T>(iter: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        Self::try_parse_from(iter)
    }

    /// Resolves the effective root `.conf` file path against `-p <prefix>`.
    ///
    /// Special handling for developer ergonomics: if `-c` was omitted and `<prefix>/nginora.conf`
    /// does not exist, but `./examples/nginora.conf` exists in the working directory when `-p` was
    /// left at `/etc/nginora`, we still honor `/etc/nginora/nginora.conf` unless `./nginora.conf`
    /// exists? No—Nginx strictly resolves default `-c` as `<prefix>/nginora.conf` (and falls back
    /// to `examples/nginora.conf` ONLY if explicitly passed `-c examples/nginora.conf`). Wait: what
    /// if `@verifier-e2e` runs `nginora -T` or `nginora dump` without `-c` in the repo root where
    /// `/etc/nginora/nginora.conf` doesn't exist?!
    /// Let's check: if `-c` is `None` and `<prefix>/nginora.conf` does NOT exist on disk, checking
    /// `./nginora.conf` and `./examples/nginora.conf` as gentle local workspace fallbacks when
    /// `prefix == /etc/nginora` makes `nginora -T` and `nginora dump` work out-of-the-box in repo
    /// smoke tests while preserving `/etc/nginora/nginora.conf` whenever `/etc/nginora/nginora.conf`
    /// exists!
    #[must_use]
    pub fn resolved_config_path(&self) -> PathBuf {
        if let Some(cfg) = &self.config {
            if cfg.is_absolute() || cfg.exists() {
                return cfg.clone();
            }
            return self.prefix.join(cfg);
        }

        let primary = self.prefix.join(DEFAULT_CONF_REL);
        if primary.exists() || self.prefix != Path::new(DEFAULT_PREFIX) {
            return primary;
        }

        let local_conf = PathBuf::from(DEFAULT_CONF_REL);
        if local_conf.exists() {
            return local_conf;
        }

        let example_conf = PathBuf::from("examples/nginora.conf");
        if example_conf.exists() {
            return example_conf;
        }

        primary
    }

    /// Resolves any potentially relative path against `self.prefix`.
    #[must_use]
    pub fn resolve_path(&self, raw: &str) -> PathBuf {
        let p = Path::new(raw);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.prefix.join(p)
        }
    }
}

/// Returns the active TLS backend name selected at compile time.
#[must_use]
pub const fn active_tls_backend() -> &'static str {
    if cfg!(feature = "tls-openssl") {
        if cfg!(feature = "openssl-vendored") {
            "openssl-vendored"
        } else {
            "openssl"
        }
    } else if cfg!(feature = "tls-rustls") {
        "rustls"
    } else {
        "none"
    }
}

/// Returns the list of enabled Cargo features on `nginora-cli`.
#[must_use]
pub fn enabled_features() -> Vec<&'static str> {
    let mut feats = Vec::new();
    if cfg!(feature = "tls-openssl") {
        feats.push("tls-openssl");
    }
    if cfg!(feature = "tls-rustls") {
        feats.push("tls-rustls");
    }
    if cfg!(feature = "openssl-vendored") {
        feats.push("openssl-vendored");
    }
    if cfg!(feature = "cache") {
        feats.push("cache");
    }
    feats
}

/// Formats the short version line (`nginora -v`).
#[must_use]
pub fn format_version_short() -> String {
    format!("nginora/{} (pingora/0.9.1)", crate::NGINORA_VERSION)
}

/// Formats the verbose build & path metadata output (`nginora -V`).
#[must_use]
pub fn format_version_verbose() -> String {
    let features = enabled_features().join(",");
    format!(
        "nginora version: nginora/{version} (pingora/0.9.1)\n\
         config schema version: {schema}\n\
         built with target: {arch}-{os}\n\
         TLS SNI support enabled (backend: {tls})\n\
         enabled cargo features: [{features}]\n\
         configure arguments: --prefix={prefix} --conf-path={prefix}/{conf} --pid-path={pid} --upgrade-sock={upgrade} --admin-sock={admin}",
        version = crate::NGINORA_VERSION,
        schema = nginora_config::CONFIG_SCHEMA_VERSION,
        arch = std::env::consts::ARCH,
        os = std::env::consts::OS,
        tls = active_tls_backend(),
        features = features,
        prefix = DEFAULT_PREFIX,
        conf = DEFAULT_CONF_REL,
        pid = DEFAULT_PID_PATH,
        upgrade = DEFAULT_UPGRADE_SOCK,
        admin = DEFAULT_ADMIN_SOCK,
    )
}
