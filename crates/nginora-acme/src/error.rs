//! Error types for Automated TLS (`nginora-acme`).

use std::path::PathBuf;
use std::time::Duration;

use thiserror::Error;

/// Errors produced by the `nginora-acme` certificate lifecycle, storage, and challenge engines.
#[derive(Debug, Error)]
pub enum AcmeError {
    /// Invalid or incomplete ACME configuration.
    #[error("ACME configuration error: {0}")]
    Config(String),

    /// Unsupported or unavailable certificate private key algorithm.
    #[error("unsupported ACME key_type `{key_type}`: {reason}")]
    UnsupportedKeyType {
        /// Configured `key_type` string.
        key_type: String,
        /// Explanation of why generation failed.
        reason: String,
    },

    /// Invalid domain name (empty, path traversal characters, or malformed wildcard).
    #[error("invalid ACME domain `{domain}`: {reason}")]
    InvalidDomain {
        /// Offending domain string.
        domain: String,
        /// Validation failure detail.
        reason: String,
    },

    /// Wildcard domain requested without `dns-01` challenge.
    #[error("wildcard domain `{0}` requires `challenge dns-01`")]
    WildcardRequiresDns01(String),

    /// Out-of-band renewal requested for a domain not present in configured `acme on;` servers.
    #[error("domain `{domain}` is not configured in any `acme on;` server allowlist")]
    DomainNotManaged {
        /// Unconfigured domain rejected by `renew_domain_now`.
        domain: String,
    },

    /// Out-of-band renewal requested before the per-domain cooldown elapsed.
    #[error(
        "manual renewal cooldown active for `{domain}` (retry after {}s)",
        retry_after.as_secs()
    )]
    RenewalCooldown {
        /// Managed primary domain under cooldown.
        domain: String,
        /// Remaining cooldown duration.
        retry_after: Duration,
    },

    /// Upstream RFC 8555 ACME protocol error from `instant-acme`.
    #[error("ACME protocol error: {0}")]
    Protocol(#[from] instant_acme::Error),

    /// Certificate or CSR generation error from `rcgen`.
    #[error("X.509 certificate/CSR generation error: {0}")]
    CertGen(#[from] rcgen::Error),

    /// Malformed PEM or ASN.1 DER X.509 certificate data.
    #[error("X.509 certificate parse error: {0}")]
    CertParse(String),

    /// Filesystem I/O failure inside `CertPersistence`.
    #[error("ACME storage I/O error at `{path}`: {source}")]
    Io {
        /// Target filesystem path.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Symlink encountered inside ACME secret/certificate storage (`NGN-SEC-070`).
    #[error("refusing to follow symlink in ACME storage at `{path}`")]
    SymlinkRejected {
        /// Path of the rejected symbolic link.
        path: PathBuf,
    },

    /// Private key or account credentials file has group/world-accessible permissions (`mode & 0o077 != 0`).
    #[error(
        "insecure file permissions on secret file `{path}`: mode {mode:#o} (expected 0600 / no group or world access)"
    )]
    InsecurePermissions {
        /// Path to the insecure file.
        path: PathBuf,
        /// Observed Unix permission bits.
        mode: u32,
    },

    /// JSON serialization or deserialization error for account credentials or certificate metadata.
    #[error("ACME JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Requested ACME challenge type was not offered by the CA for an authorization.
    #[error("ACME CA did not offer `{challenge_type}` challenge for identifier `{identifier}`")]
    ChallengeNotOffered {
        /// Domain identifier being authorized.
        identifier: String,
        /// Requested challenge mechanism (`http-01`, `tls-alpn-01`, `dns-01`).
        challenge_type: String,
    },

    /// DNS-01 provider failed to present or clean up `_acme-challenge` TXT record.
    #[error("DNS-01 provider `{provider}` failed: {message}")]
    DnsProvider {
        /// DNS provider name (`cloudflare`, `route53`, `webhook`, etc.).
        provider: String,
        /// Redacted error details.
        message: String,
    },

    /// ACME order transitioned to `invalid` or failed to become `ready`/`valid`.
    #[error("ACME order failed for domains [{domains}]: {reason}")]
    OrderFailed {
        /// Comma-separated domain list.
        domains: String,
        /// Failure reason.
        reason: String,
    },

    /// Another replica currently holds the renewal lease lock for this domain.
    #[error("renewal lease for `{domain}` is currently held by another node")]
    LeaseBusy {
        /// Domain locked by another process.
        domain: String,
    },

    /// Background blocking task failed to complete on Tokio's blocking pool.
    #[error("background blocking task failed: {0}")]
    BlockingTask(String),

    /// Certificate store update sink rejected the newly issued certificate.
    #[error("certificate store update failed: {0}")]
    CertStoreUpdate(String),
}

impl AcmeError {
    /// Helper to attach a filesystem path to an [`std::io::Error`].
    #[must_use]
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
