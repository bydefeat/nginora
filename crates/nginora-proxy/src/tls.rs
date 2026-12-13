//! Dynamic TLS certificate store (`ArcSwap<CertStore>`), downstream mTLS & protocol/cipher
//! policy enforcement, and multi-domain SNI / RFC 8737 `acme-tls/1` handshake callbacks
//! (`NginoraTlsAccept`).
//!
//! Security invariants enforced here:
//! - `NGN-SEC-002`: Enforces per-vhost `ssl_verify_client` (`off`, `on`, `optional`, `optional_no_ca`),
//!   `ssl_client_certificate`, `ssl_verify_depth`, `ssl_protocols` (TLS 1.2+ floor), and `ssl_ciphers`,
//!   populating `$ssl_client_verify`, `$ssl_client_s_dn`, `$ssl_client_i_dn`, `$ssl_client_serial`,
//!   and `$ssl_session_reused`, plus native `pingora-rustls` `TlsSettings` support (never degrading
//!   `ssl` listeners to plaintext TCP).
//! - `NGN-SEC-008`: Strictly gates ephemeral `acme-tls/1` validation certificates on an exclusive
//!   ClientHello `acme-tls/1` ALPN offer so normal `h2`/`http/1.1` browsers receive the production
//!   certificate during active renewals.
//! - `NGN-SEC-036`: Per-listener SNI scoping and CA fingerprint tracking for `421 Misdirected Request`
//!   coalescing protection across HTTP/1.1 and HTTP/2.
//! - `NGN-SEC-037`: Cryptographic leaf-certificate / private-key public-key match verification and
//!   RFC 9525 SAN/CN domain coverage validation on uploaded certificates.
//! - `NGN-SEC-054`: Strict `0o077` private key permission & symlink rejection and `Zeroizing<Vec<u8>>`
//!   in-memory PEM key buffer scrubbing.

#[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
use std::any::Any;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ahash::AHashMap;
use arc_swap::ArcSwap;
#[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
use async_trait::async_trait;
use nginora_config::SslConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

/// Origin of a loaded TLS certificate in [`CertStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertSource {
    /// Loaded from `ssl_certificate` / `ssl_certificate_key` files on disk.
    File,
    /// Provisioned or renewed automatically by `nginora-acme`.
    Acme,
    /// Uploaded dynamically via `POST /v1/certs/upload`.
    Api,
}

/// Public summary of a loaded certificate returned by `GET /v1/certs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSummary {
    /// Subject Alternative Names (or Subject CN) covered by this certificate.
    pub domains: Vec<String>,
    /// Human-readable issuer summary.
    pub issuer: String,
    /// ISO-8601 / ASN.1 expiration timestamp string.
    pub not_after: String,
    /// Certificate origin (`file`, `acme`, or `api`).
    pub source: CertSource,
    /// Whole days remaining until expiration (negative if expired).
    pub days_remaining: i64,
}

/// Errors occurring during PEM certificate or downstream TLS policy compilation on the Control Plane.
#[derive(Debug, Error)]
pub enum TlsCertError {
    /// Failed to read certificate or key file from disk.
    #[error("failed to read TLS file '{path}': {message}")]
    Io {
        /// File path.
        path: String,
        /// OS error description.
        message: String,
    },
    /// PEM payload contained no X.509 certificates.
    #[error("certificate chain PEM contains no X.509 certificates")]
    EmptyChain,
    /// Invalid X.509 or private key PEM syntax.
    #[error("invalid TLS PEM material: {0}")]
    InvalidPem(String),
    /// Private key does not match the leaf X.509 certificate's SubjectPublicKeyInfo (`NGN-SEC-037`).
    #[error("TLS private key does not match leaf X.509 certificate public key")]
    KeyMismatch,
    /// Requested domain is not covered by the certificate's SANs or Subject CN (`NGN-SEC-037`).
    #[error("certificate SANs/CN do not cover domain '{0}'")]
    DomainMismatch(String),
    /// Private key file has group/world permissions (`mode & 0o077 != 0`) or is a symlink (`NGN-SEC-054`).
    #[error(
        "insecure permissions {mode:#o} on TLS private key '{path}' (symlinks and group/other bits 0o077 are forbidden)"
    )]
    InsecureKeyPermissions {
        /// File path.
        path: String,
        /// Observed Unix mode bits.
        mode: u32,
    },
    /// Invalid downstream mTLS / protocol / cipher policy (`NGN-SEC-002`).
    #[error("invalid TLS policy configuration: {0}")]
    InvalidSslPolicy(String),
    /// Blocking task join failure.
    #[error("TLS compilation blocking task failed: {0}")]
    Join(String),
}

/// Validates that a private key file on disk is a regular file (not a symlink) and on Unix has no
/// group or world permission bits set (`(mode & 0o077) == 0`, `NGN-SEC-054`).
pub fn verify_private_key_permissions(path: &Path) -> Result<(), TlsCertError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| TlsCertError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(TlsCertError::InsecureKeyPermissions {
            path: path.display().to_string(),
            mode: 0o777,
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(TlsCertError::InsecureKeyPermissions {
                path: path.display().to_string(),
                mode,
            });
        }
    }
    Ok(())
}

/// Validates file mode `0600`/`0400` (`(mode & 0o077) == 0`, non-symlink) and reads private key
/// bytes into a drop-scrubbed [`Zeroizing<Vec<u8>>`] buffer (`NGN-SEC-054`).
pub fn read_private_key_zeroizing(path: &Path) -> Result<Zeroizing<Vec<u8>>, TlsCertError> {
    verify_private_key_permissions(path)?;
    let raw = std::fs::read(path).map_err(|e| TlsCertError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    Ok(Zeroizing::new(raw))
}

/// Normalized Nginx `ssl_verify_client` enforcement mode (`NGN-SEC-002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DownstreamVerifyMode {
    /// `ssl_verify_client off;` (default).
    #[default]
    Off,
    /// `ssl_verify_client on;` (client certificate mandatory and must chain to `ssl_client_certificate`).
    On,
    /// `ssl_verify_client optional;` (client certificate optional; if presented, must chain to CA).
    Optional,
    /// `ssl_verify_client optional_no_ca;` (client certificate optional; handshake succeeds even if untrusted, result recorded in `$ssl_client_verify`).
    OptionalNoCa,
}

impl DownstreamVerifyMode {
    /// Parses an `ssl_verify_client` directive token.
    pub fn parse(raw: Option<&str>) -> Result<Self, TlsCertError> {
        match raw.unwrap_or("off").trim().to_ascii_lowercase().as_str() {
            "" | "off" => Ok(Self::Off),
            "on" => Ok(Self::On),
            "optional" => Ok(Self::Optional),
            "optional_no_ca" => Ok(Self::OptionalNoCa),
            other => Err(TlsCertError::InvalidSslPolicy(format!(
                "unsupported ssl_verify_client mode '{other}'"
            ))),
        }
    }

    /// Canonical lowercase policy token stored in [`TlsConnectionMeta::handshake_verify_client_policy`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Optional => "optional",
            Self::OptionalNoCa => "optional_no_ca",
        }
    }
}

/// Pre-compiled per-certificate downstream TLS protocol, cipher, and mTLS policy (`NGN-SEC-002`).
#[derive(Clone)]
pub struct CompiledDownstreamSslPolicy {
    /// Client certificate verification mode (`ssl_verify_client`).
    pub verify_mode: DownstreamVerifyMode,
    /// Maximum X.509 client certificate chain depth (`ssl_verify_depth`, default `1`).
    pub verify_depth: u32,
    /// SHA-256 fingerprint of the configured `ssl_client_certificate` bundle (prevents cross-CA connection coalescing).
    pub client_ca_fingerprint: Option<[u8; 32]>,
    /// Permit TLS 1.2 (`true` by default unless `ssl_protocols TLSv1.3;` only).
    pub allow_tls12: bool,
    /// Permit TLS 1.3 (`true` by default unless `ssl_protocols TLSv1.2;` only).
    pub allow_tls13: bool,
    /// Optional OpenSSL TLS 1.2 cipher list (`ssl_ciphers`).
    pub tls12_cipher_list: Option<String>,
    /// Optional OpenSSL TLS 1.3 ciphersuites (`TLS_*` tokens in `ssl_ciphers`).
    pub tls13_ciphersuites: Option<String>,
    #[cfg(feature = "tls-openssl")]
    pub(crate) client_ca_store: Option<Arc<openssl::x509::store::X509Store>>,
}

impl Default for CompiledDownstreamSslPolicy {
    fn default() -> Self {
        Self {
            verify_mode: DownstreamVerifyMode::Off,
            verify_depth: 1,
            client_ca_fingerprint: None,
            allow_tls12: true,
            allow_tls13: true,
            tls12_cipher_list: None,
            tls13_ciphersuites: None,
            #[cfg(feature = "tls-openssl")]
            client_ca_store: None,
        }
    }
}

impl std::fmt::Debug for CompiledDownstreamSslPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledDownstreamSslPolicy")
            .field("verify_mode", &self.verify_mode)
            .field("verify_depth", &self.verify_depth)
            .field("allow_tls12", &self.allow_tls12)
            .field("allow_tls13", &self.allow_tls13)
            .finish()
    }
}

impl CompiledDownstreamSslPolicy {
    /// Compiles a [`CompiledDownstreamSslPolicy`] from [`SslConfig`] and optional `ssl_client_certificate` PEM bytes.
    ///
    /// Fails closed if `ssl_verify_client` is `on` or `optional` without a valid CA bundle, or if
    /// `ssl_protocols` enables deprecated protocols below TLS 1.2.
    pub fn from_ssl_config(
        ssl_cfg: &SslConfig,
        client_ca_pem: Option<&[u8]>,
    ) -> Result<Self, TlsCertError> {
        let verify_mode = DownstreamVerifyMode::parse(ssl_cfg.verify_client.as_deref())?;
        let verify_depth = ssl_cfg.verify_depth.unwrap_or(1);

        let (allow_tls12, allow_tls13) = if ssl_cfg.protocols.is_empty() {
            (true, true)
        } else {
            let mut v12 = false;
            let mut v13 = false;
            for proto in &ssl_cfg.protocols {
                match proto.trim() {
                    "TLSv1.2" => v12 = true,
                    "TLSv1.3" => v13 = true,
                    other => {
                        return Err(TlsCertError::InvalidSslPolicy(format!(
                            "deprecated or unknown ssl_protocols token '{other}' (TLSv1.2 minimum floor required)"
                        )));
                    }
                }
            }
            if !v12 && !v13 {
                return Err(TlsCertError::InvalidSslPolicy(
                    "ssl_protocols must enable at least TLSv1.2 or TLSv1.3".to_owned(),
                ));
            }
            (v12, v13)
        };

        let (tls12_cipher_list, tls13_ciphersuites) =
            split_cipher_config(ssl_cfg.ciphers.as_deref());

        let mut client_ca_fingerprint = None;
        #[cfg(feature = "tls-openssl")]
        let mut client_ca_store = None;

        if let Some(ca_bytes) = client_ca_pem {
            let mut hasher = Sha256::new();
            hasher.update(ca_bytes);
            let digest: [u8; 32] = hasher.finalize().into();
            client_ca_fingerprint = Some(digest);

            #[cfg(feature = "tls-openssl")]
            {
                let certs = openssl::x509::X509::stack_from_pem(ca_bytes).map_err(|e| {
                    TlsCertError::InvalidPem(format!("invalid ssl_client_certificate PEM: {e}"))
                })?;
                if certs.is_empty() {
                    return Err(TlsCertError::InvalidSslPolicy(
                        "ssl_client_certificate contains zero X.509 CA certificates".to_owned(),
                    ));
                }
                let mut store_builder = openssl::x509::store::X509StoreBuilder::new()
                    .map_err(|e| TlsCertError::InvalidSslPolicy(e.to_string()))?;
                for ca in certs {
                    store_builder
                        .add_cert(ca)
                        .map_err(|e| TlsCertError::InvalidSslPolicy(e.to_string()))?;
                }
                client_ca_store = Some(Arc::new(store_builder.build()));
            }

            #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
            {
                let der_certs = parse_pem_blocks(ca_bytes, "CERTIFICATE")?;
                if der_certs.is_empty() {
                    return Err(TlsCertError::InvalidSslPolicy(
                        "ssl_client_certificate contains zero X.509 CA certificates".to_owned(),
                    ));
                }
            }
        } else if matches!(
            verify_mode,
            DownstreamVerifyMode::On | DownstreamVerifyMode::Optional
        ) {
            return Err(TlsCertError::InvalidSslPolicy(format!(
                "ssl_verify_client '{}' requires ssl_client_certificate to be configured",
                verify_mode.as_str()
            )));
        }

        #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
        if matches!(
            verify_mode,
            DownstreamVerifyMode::On
                | DownstreamVerifyMode::Optional
                | DownstreamVerifyMode::OptionalNoCa
        ) {
            // Dynamic per-SNI mTLS requires OpenSSL/BoringSSL `certificate_callback`; Rustls uses listener-wide verifiers.
            if client_ca_fingerprint.is_none() && verify_mode != DownstreamVerifyMode::OptionalNoCa
            {
                return Err(TlsCertError::InvalidSslPolicy(
                    "downstream mTLS requires ssl_client_certificate".to_owned(),
                ));
            }
        }

        Ok(Self {
            verify_mode,
            verify_depth,
            client_ca_fingerprint,
            allow_tls12,
            allow_tls13,
            tls12_cipher_list,
            tls13_ciphersuites,
            #[cfg(feature = "tls-openssl")]
            client_ca_store,
        })
    }
}

fn split_cipher_config(raw: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(ciphers) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, None);
    };
    let mut tls12_parts = Vec::new();
    let mut tls13_parts = Vec::new();
    for token in ciphers.split(':').map(str::trim).filter(|t| !t.is_empty()) {
        if token.starts_with("TLS_") {
            tls13_parts.push(token);
        } else {
            tls12_parts.push(token);
        }
    }
    let c12 = (!tls12_parts.is_empty()).then(|| tls12_parts.join(":"));
    let c13 = (!tls13_parts.is_empty()).then(|| tls13_parts.join(":"));
    (c12, c13)
}

/// Pre-compiled X.509 certificate chain and private key ready for lock-free TLS handshakes.
#[derive(Clone)]
pub struct CompiledCert {
    /// Covered DNS names (lowercase ASCII, e.g. `"api.example.com"`, `"*.example.com"`).
    pub domains: Vec<String>,
    /// Issuer common/organization summary.
    pub issuer: String,
    /// Formatted `not_after` timestamp.
    pub not_after: String,
    /// Expiration Unix epoch timestamp in seconds (if parseable).
    pub not_after_unix: Option<i64>,
    /// Origin of this certificate.
    pub source: CertSource,
    /// Configured downstream `ssl_verify_client` policy (`"off"`, `"on"`, `"optional"`, `"optional_no_ca"`).
    pub verify_client_policy: Option<String>,
    /// Pre-compiled downstream mTLS, TLS version, and cipher suite policy (`NGN-SEC-002`).
    pub ssl_policy: CompiledDownstreamSslPolicy,
    #[cfg(feature = "tls-openssl")]
    pub(crate) leaf: openssl::x509::X509,
    #[cfg(feature = "tls-openssl")]
    pub(crate) intermediates: Vec<openssl::x509::X509>,
    #[cfg(feature = "tls-openssl")]
    pub(crate) pkey: openssl::pkey::PKey<openssl::pkey::Private>,
    #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
    pub(crate) certified_key: Arc<pingora_rustls::sign::CertifiedKey>,
    /// Raw public certificate chain PEM bytes retained when compiled without OpenSSL.
    #[cfg(not(feature = "tls-openssl"))]
    pub fullchain_pem: Vec<u8>,
}

impl std::fmt::Debug for CompiledCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledCert")
            .field("domains", &self.domains)
            .field("issuer", &self.issuer)
            .field("not_after", &self.not_after)
            .field("source", &self.source)
            .field("verify_client_policy", &self.verify_client_policy)
            .field("pkey", &"[REDACTED]")
            .finish()
    }
}

impl CompiledCert {
    /// Attaches a pre-compiled [`CompiledDownstreamSslPolicy`] (`ssl_verify_client`, `ssl_client_certificate`,
    /// `ssl_protocols`, `ssl_ciphers`) to this certificate.
    #[must_use]
    pub fn with_ssl_policy(mut self, policy: CompiledDownstreamSslPolicy) -> Self {
        self.verify_client_policy = Some(policy.verify_mode.as_str().to_owned());
        self.ssl_policy = policy;
        self
    }

    /// Parses a PEM certificate chain and private key synchronously, verifying key-pair match and
    /// domain SAN/CN coverage (`NGN-SEC-037`).
    ///
    /// Callers on async runtimes MUST invoke [`CompiledCert::from_pem_async`] or run inside
    /// `tokio::task::spawn_blocking` so Tokio worker threads never block on ASN.1 parsing.
    pub fn from_pem_bytes(
        fullchain_pem: &[u8],
        privkey_pem: &[u8],
        source: CertSource,
        explicit_domains: &[String],
        verify_client_policy: Option<String>,
    ) -> Result<Self, TlsCertError> {
        let mode = DownstreamVerifyMode::parse(verify_client_policy.as_deref())?;
        let ssl_policy = CompiledDownstreamSslPolicy {
            verify_mode: mode,
            ..CompiledDownstreamSslPolicy::default()
        };

        #[cfg(feature = "tls-openssl")]
        {
            let stack = openssl::x509::X509::stack_from_pem(fullchain_pem)
                .map_err(|e| TlsCertError::InvalidPem(e.to_string()))?;
            let mut iter = stack.into_iter();
            let leaf = iter.next().ok_or(TlsCertError::EmptyChain)?;
            let intermediates: Vec<openssl::x509::X509> = iter.collect();
            let pkey = openssl::pkey::PKey::private_key_from_pem(privkey_pem)
                .map_err(|e| TlsCertError::InvalidPem(e.to_string()))?;

            // NGN-SEC-037: Verify leaf certificate public key matches private key!
            let leaf_pub = leaf.public_key().map_err(|e| {
                TlsCertError::InvalidPem(format!("failed to read leaf public key: {e}"))
            })?;
            if !leaf_pub.public_eq(&pkey) {
                return Err(TlsCertError::KeyMismatch);
            }

            let mut cert_domains: Vec<String> = Vec::new();
            if let Some(sans) = leaf.subject_alt_names() {
                for san in sans {
                    if let Some(dns) = san.dnsname() {
                        let lower = normalize_sni_host(dns);
                        if !lower.is_empty() && lower != "*" && !cert_domains.contains(&lower) {
                            cert_domains.push(lower);
                        }
                    }
                }
            }
            if cert_domains.is_empty() {
                for entry in leaf
                    .subject_name()
                    .entries_by_nid(openssl::nid::Nid::COMMONNAME)
                {
                    if let Ok(utf8) = entry.data().to_string() {
                        let lower = normalize_sni_host(&utf8);
                        if !lower.is_empty() && lower != "*" && !cert_domains.contains(&lower) {
                            cert_domains.push(lower);
                        }
                    }
                }
            }

            let domains = merge_and_verify_domains(&cert_domains, explicit_domains, source)?;

            let issuer = extract_x509_name_summary(leaf.issuer_name());
            let not_after = leaf.not_after().to_string();
            let not_after_unix = compute_not_after_unix(&leaf);

            Ok(Self {
                domains,
                issuer,
                not_after,
                not_after_unix,
                source,
                verify_client_policy,
                ssl_policy,
                leaf,
                intermediates,
                pkey,
            })
        }

        #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
        {
            pingora_rustls::install_default_crypto_provider();
            let cert_ders = parse_pem_blocks(fullchain_pem, "CERTIFICATE")?;
            if cert_ders.is_empty() {
                return Err(TlsCertError::EmptyChain);
            }
            let certs: Vec<pingora_rustls::CertificateDer<'static>> = cert_ders
                .into_iter()
                .map(pingora_rustls::CertificateDer::from)
                .collect();
            let privkey_der = parse_private_key_pem_der(privkey_pem)?;
            let provider = pingora_rustls::CryptoProvider::get_default().ok_or_else(|| {
                TlsCertError::InvalidPem("rustls CryptoProvider unavailable".to_owned())
            })?;
            let signing_key = provider
                .key_provider
                .load_private_key(privkey_der)
                .map_err(|e| TlsCertError::InvalidPem(e.to_string()))?;
            let certified_key = pingora_rustls::sign::CertifiedKey::new(certs, signing_key);
            certified_key
                .keys_match()
                .map_err(|_| TlsCertError::KeyMismatch)?;

            let mut domains = Vec::new();
            for raw in explicit_domains {
                let norm = normalize_sni_host(raw);
                if norm == "*" {
                    if source == CertSource::Api {
                        return Err(TlsCertError::DomainMismatch(raw.clone()));
                    }
                    continue;
                }
                if !norm.is_empty()
                    && norm != "_"
                    && !norm.starts_with('~')
                    && !domains.contains(&norm)
                {
                    domains.push(norm);
                }
            }

            Ok(Self {
                domains,
                issuer: "unknown".to_owned(),
                not_after: "unknown".to_owned(),
                not_after_unix: None,
                source,
                verify_client_policy,
                ssl_policy,
                certified_key: Arc::new(certified_key),
                fullchain_pem: fullchain_pem.to_vec(),
            })
        }

        #[cfg(not(any(feature = "tls-openssl", feature = "tls-rustls")))]
        {
            if !fullchain_pem.windows(11).any(|w| w == b"-----BEGIN ") {
                return Err(TlsCertError::EmptyChain);
            }
            if !privkey_pem.windows(11).any(|w| w == b"-----BEGIN ") {
                return Err(TlsCertError::InvalidPem(
                    "missing PEM private key header".to_owned(),
                ));
            }
            let domains = explicit_domains
                .iter()
                .map(|d| normalize_sni_host(d))
                .filter(|d| !d.is_empty() && d != "*" && d != "_")
                .collect();
            Ok(Self {
                domains,
                issuer: "unknown".to_owned(),
                not_after: "unknown".to_owned(),
                not_after_unix: None,
                source,
                verify_client_policy,
                ssl_policy,
                fullchain_pem: fullchain_pem.to_vec(),
            })
        }
    }

    /// Offloads PEM parsing to `tokio::task::spawn_blocking` (zeroizing `privkey_pem` on completion).
    pub async fn from_pem_async(
        fullchain_pem: Vec<u8>,
        privkey_pem: Vec<u8>,
        source: CertSource,
        explicit_domains: Vec<String>,
        verify_client_policy: Option<String>,
    ) -> Result<Self, TlsCertError> {
        let zeroizing_key = Zeroizing::new(privkey_pem);
        tokio::task::spawn_blocking(move || {
            Self::from_pem_bytes(
                &fullchain_pem,
                &zeroizing_key,
                source,
                &explicit_domains,
                verify_client_policy,
            )
        })
        .await
        .map_err(|e| TlsCertError::Join(e.to_string()))?
    }

    /// Synchronously reads certificate chain and private key files (enforcing `0o077` private key
    /// permissions and `Zeroizing` key buffer scrubbing) and compiles them.
    pub fn from_files_sync(
        cert_path: &Path,
        key_path: &Path,
        source: CertSource,
        explicit_domains: &[String],
        verify_client_policy: Option<String>,
    ) -> Result<Self, TlsCertError> {
        let cert_bytes = std::fs::read(cert_path).map_err(|e| TlsCertError::Io {
            path: cert_path.display().to_string(),
            message: e.to_string(),
        })?;
        let key_bytes = read_private_key_zeroizing(key_path)?;
        Self::from_pem_bytes(
            &cert_bytes,
            &key_bytes,
            source,
            explicit_domains,
            verify_client_policy,
        )
    }

    /// Reads certificate chain and private key files on a `spawn_blocking` thread (enforcing `0o077`
    /// private key permissions and `Zeroizing` key buffer scrubbing) and compiles them.
    pub async fn from_files_async(
        cert_path: PathBuf,
        key_path: PathBuf,
        source: CertSource,
        explicit_domains: Vec<String>,
        verify_client_policy: Option<String>,
    ) -> Result<Self, TlsCertError> {
        tokio::task::spawn_blocking(move || {
            Self::from_files_sync(
                &cert_path,
                &key_path,
                source,
                &explicit_domains,
                verify_client_policy,
            )
        })
        .await
        .map_err(|e| TlsCertError::Join(e.to_string()))?
    }

    /// Builds a [`CertSummary`] snapshot relative to `now_unix` seconds.
    #[must_use]
    pub fn summary(&self, now_unix: i64) -> CertSummary {
        let days_remaining = self
            .not_after_unix
            .map_or(0, |exp| exp.saturating_sub(now_unix) / 86_400);
        CertSummary {
            domains: self.domains.clone(),
            issuer: self.issuer.clone(),
            not_after: self.not_after.clone(),
            source: self.source,
            days_remaining,
        }
    }
}

/// Validates and merges explicit domain hints against leaf X.509 SANs / Subject CN (`NGN-SEC-037`).
#[cfg(feature = "tls-openssl")]
fn merge_and_verify_domains(
    cert_domains: &[String],
    explicit_domains: &[String],
    source: CertSource,
) -> Result<Vec<String>, TlsCertError> {
    if source == CertSource::Api {
        if explicit_domains.is_empty() {
            if cert_domains.is_empty() {
                return Err(TlsCertError::DomainMismatch("<empty>".to_owned()));
            }
            return Ok(cert_domains.to_vec());
        }
        let mut verified = cert_domains.to_vec();
        for extra in explicit_domains {
            let lower = normalize_sni_host(extra);
            if lower.is_empty() || lower == "*" || !cert_covers_domain(cert_domains, &lower) {
                return Err(TlsCertError::DomainMismatch(extra.clone()));
            }
            if !verified.contains(&lower) {
                verified.push(lower);
            }
        }
        return Ok(verified);
    }

    let mut out = cert_domains.to_vec();
    for extra in explicit_domains {
        let lower = normalize_sni_host(extra);
        // Never admit catch-all placeholders (`_`, `*`) or regex `~` patterns into SNI lookup tables.
        if lower.is_empty() || lower == "*" || lower == "_" || lower.starts_with('~') {
            continue;
        }
        if (cert_domains.is_empty() || cert_covers_domain(cert_domains, &lower))
            && !out.contains(&lower)
        {
            out.push(lower);
        }
    }
    Ok(out)
}

/// Returns `true` if `candidate` (either exact hostname or `*.parent` wildcard) is covered by at
/// least one SAN/CN pattern in `cert_domains` under RFC 9525 single-label wildcard semantics.
#[must_use]
pub fn cert_covers_domain(cert_domains: &[String], candidate: &str) -> bool {
    let cand = normalize_sni_host(candidate);
    if cand.is_empty() || cand == "*" {
        return false;
    }
    for pat in cert_domains {
        if pat == &cand {
            return true;
        }
        if let Some(parent) = pat.strip_prefix("*.")
            && parent.contains('.')
            && let Some((first_label, cand_parent)) = cand.split_once('.')
            && !first_label.is_empty()
            && first_label != "*"
            && !first_label.contains('.')
            && cand_parent == parent
        {
            return true;
        }
    }
    false
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
fn parse_pem_blocks(pem: &[u8], expected_label: &str) -> Result<Vec<Vec<u8>>, TlsCertError> {
    use base64::Engine as _;
    let text = std::str::from_utf8(pem)
        .map_err(|_| TlsCertError::InvalidPem("PEM contains non-UTF8 bytes".to_owned()))?;
    let begin_tag = format!("-----BEGIN {expected_label}-----");
    let end_tag = format!("-----END {expected_label}-----");
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start_idx) = rest.find(&begin_tag) {
        let after_begin = rest
            .get(start_idx + begin_tag.len()..)
            .ok_or_else(|| TlsCertError::InvalidPem("truncated PEM header".to_owned()))?;
        let end_idx = after_begin
            .find(&end_tag)
            .ok_or_else(|| TlsCertError::InvalidPem(format!("missing {end_tag}")))?;
        let b64_region = after_begin.get(..end_idx).unwrap_or("");
        let compact: String = b64_region.chars().filter(|c| !c.is_whitespace()).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .map_err(|e| TlsCertError::InvalidPem(format!("invalid PEM base64: {e}")))?;
        if !der.is_empty() {
            blocks.push(der);
        }
        rest = after_begin.get(end_idx + end_tag.len()..).unwrap_or("");
    }
    Ok(blocks)
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
fn parse_private_key_pem_der(
    pem: &[u8],
) -> Result<pingora_rustls::PrivateKeyDer<'static>, TlsCertError> {
    for (label, ctor) in [
        (
            "PRIVATE KEY",
            (|d: Vec<u8>| pingora_rustls::PrivateKeyDer::Pkcs8(d.into()))
                as fn(Vec<u8>) -> pingora_rustls::PrivateKeyDer<'static>,
        ),
        ("RSA PRIVATE KEY", |d: Vec<u8>| {
            pingora_rustls::PrivateKeyDer::Pkcs1(d.into())
        }),
        ("EC PRIVATE KEY", |d: Vec<u8>| {
            pingora_rustls::PrivateKeyDer::Sec1(d.into())
        }),
    ] {
        let mut found = parse_pem_blocks(pem, label)?;
        if let Some(first) = found.drain(..).next() {
            return Ok(ctor(first));
        }
    }
    Err(TlsCertError::InvalidPem(
        "no supported PEM private key block found".to_owned(),
    ))
}

#[cfg(feature = "tls-openssl")]
fn extract_x509_name_summary(name: &openssl::x509::X509NameRef) -> String {
    for nid in [
        openssl::nid::Nid::COMMONNAME,
        openssl::nid::Nid::ORGANIZATIONNAME,
    ] {
        if let Some(entry) = name.entries_by_nid(nid).next()
            && let Ok(utf8) = entry.data().to_string()
        {
            return utf8;
        }
    }
    "unknown".to_owned()
}

#[cfg(feature = "tls-openssl")]
fn format_x509_dn_rfc2253(name: &openssl::x509::X509NameRef) -> String {
    let mut parts = Vec::new();
    for entry in name.entries() {
        let short = entry.object().nid().short_name().unwrap_or("OID");
        if let Ok(val) = entry.data().to_string() {
            parts.push(format!("{short}={val}"));
        }
    }
    parts.reverse();
    parts.join(",")
}

#[cfg(feature = "tls-openssl")]
fn format_x509_serial_hex(cert: &openssl::x509::X509Ref) -> String {
    cert.serial_number()
        .to_bn()
        .ok()
        .and_then(|bn| bn.to_hex_str().ok().map(|s| s.to_string()))
        .unwrap_or_default()
}

#[cfg(feature = "tls-openssl")]
fn compute_not_after_unix(cert: &openssl::x509::X509Ref) -> Option<i64> {
    let epoch = openssl::asn1::Asn1Time::from_unix(0).ok()?;
    let diff = epoch.diff(cert.not_after()).ok()?;
    let secs = i64::from(diff.days)
        .saturating_mul(86_400)
        .saturating_add(i64::from(diff.secs));
    Some(secs)
}

/// Normalizes an SNI hostname: trims surrounding whitespace and trailing `.`, converts to ASCII lowercase.
#[must_use]
pub fn normalize_sni_host(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    trimmed.to_ascii_lowercase()
}

#[derive(Debug, Clone, Default)]
struct SniLookupTable {
    exact: AHashMap<String, Arc<CompiledCert>>,
    wildcards: AHashMap<String, Arc<CompiledCert>>,
    default_cert: Option<Arc<CompiledCert>>,
    reject_unknown_sni: bool,
}

impl SniLookupTable {
    fn insert(&mut self, cert: &Arc<CompiledCert>, is_default: bool) {
        for domain in &cert.domains {
            let norm = normalize_sni_host(domain);
            if let Some(parent) = norm.strip_prefix("*.") {
                if parent.contains('.') {
                    self.wildcards.insert(parent.to_owned(), Arc::clone(cert));
                }
            } else if !norm.is_empty() && norm != "*" {
                self.exact.insert(norm, Arc::clone(cert));
            }
        }
        if is_default || self.default_cert.is_none() {
            self.default_cert = Some(Arc::clone(cert));
        }
    }

    fn resolve_explicit_host(&self, sni: Option<&str>) -> Option<&Arc<CompiledCert>> {
        let raw_host = sni?;
        let host = normalize_sni_host(raw_host);
        if host.is_empty() {
            return None;
        }
        if let Some(exact) = self.exact.get(&host) {
            return Some(exact);
        }
        if let Some((first_label, parent)) = host.split_once('.')
            && !first_label.is_empty()
            && !first_label.contains('.')
            && parent.contains('.')
            && let Some(wildcard) = self.wildcards.get(parent)
        {
            return Some(wildcard);
        }
        None
    }

    fn resolve(&self, sni: Option<&str>) -> Option<&Arc<CompiledCert>> {
        if let Some(hit) = self.resolve_explicit_host(sni) {
            return Some(hit);
        }
        if self.reject_unknown_sni {
            None
        } else {
            self.default_cert.as_ref()
        }
    }
}

/// Immutable multi-domain SNI and ACME TLS-ALPN-01 certificate store swapped atomically via [`ArcSwap`].
#[derive(Debug, Clone, Default)]
pub struct CertStore {
    /// Global SNI table (all certificates + API/ACME dynamic certificates).
    global: SniLookupTable,
    /// Per-listener SNI tables isolating `default_server` and `ssl_reject_handshake` per socket (`NGN-SEC-036`).
    per_listener: AHashMap<String, SniLookupTable>,
    /// Ephemeral `acme-tls/1` validation certificates keyed by lowercase domain.
    alpn_challenges: AHashMap<String, Arc<CompiledCert>>,
    /// Deduplicated list of loaded certificates for inspection and metrics.
    certs: Vec<Arc<CompiledCert>>,
}

impl CertStore {
    /// Creates an empty [`CertStore`].
    #[must_use]
    pub fn new(reject_unknown_sni: bool) -> Self {
        Self {
            global: SniLookupTable {
                reject_unknown_sni,
                ..SniLookupTable::default()
            },
            per_listener: AHashMap::new(),
            alpn_challenges: AHashMap::new(),
            certs: Vec::new(),
        }
    }

    /// Wraps this [`CertStore`] in a shared lock-free [`ArcSwap`].
    #[must_use]
    pub fn into_shared(self) -> Arc<ArcSwap<Self>> {
        Arc::new(ArcSwap::from_pointee(self))
    }

    /// Inserts a compiled certificate globally (`exact` and `*.parent` wildcards).
    pub fn insert(&mut self, cert: Arc<CompiledCert>, is_default: bool) {
        self.global.insert(&cert, is_default);
        // Propagate dynamically uploaded API / ACME certs into existing listener scopes as exact/wildcard matches.
        if matches!(cert.source, CertSource::Api | CertSource::Acme) {
            for scope in self.per_listener.values_mut() {
                scope.insert(&cert, false);
            }
        }
        self.certs.push(cert);
    }

    /// Inserts a compiled certificate scoped to specific `listen` addresses (`NGN-SEC-036`).
    pub fn insert_for_listeners(
        &mut self,
        listeners: &[(String, bool)],
        cert: Arc<CompiledCert>,
        reject_unknown_sni: bool,
    ) {
        let any_default = listeners.iter().any(|(_, is_def)| *is_def);
        self.global.insert(&cert, any_default);
        for (addr, is_def) in listeners {
            let scope = self.per_listener.entry(addr.clone()).or_default();
            scope.reject_unknown_sni |= reject_unknown_sni;
            scope.insert(&cert, *is_def);
        }
        self.certs.push(cert);
    }

    /// Marks `listener_addr` as rejecting unknown SNI handshakes (`ssl_reject_handshake on;`),
    /// even when the default server block configures no static `ssl_certificate`.
    pub fn mark_listener_reject_unknown_sni(&mut self, listener_addr: &str) {
        let scope = self
            .per_listener
            .entry(listener_addr.to_owned())
            .or_default();
        scope.reject_unknown_sni = true;
    }

    /// Preserves all non-file (`CertSource::Api` and `CertSource::Acme`) certificates and active
    /// `acme-tls/1` challenges from `prev` across a `SIGHUP` file certificate reload (`NGN-SEC-037`).
    pub fn merge_dynamic_from(&mut self, prev: &Self) {
        for (domain, chal) in &prev.alpn_challenges {
            self.alpn_challenges
                .entry(domain.clone())
                .or_insert_with(|| Arc::clone(chal));
        }
        for cert in &prev.certs {
            if matches!(cert.source, CertSource::Api | CertSource::Acme) {
                self.insert(Arc::clone(cert), false);
            }
        }
    }

    /// Returns a cloned [`CertStore`] with an additional uploaded/renewed certificate merged in
    /// for atomic `ArcSwap::store` publication.
    #[must_use]
    pub fn with_upserted_cert(&self, cert: Arc<CompiledCert>, is_default: bool) -> Self {
        let mut next = self.clone();
        next.insert(cert, is_default);
        next
    }

    /// Returns a cloned [`CertStore`] with an ephemeral `acme-tls/1` validation certificate registered.
    #[must_use]
    pub fn with_alpn_challenge(&self, domain: &str, cert: Arc<CompiledCert>) -> Self {
        let mut next = self.clone();
        next.alpn_challenges
            .insert(normalize_sni_host(domain), cert);
        next
    }

    /// Returns a cloned [`CertStore`] with an `acme-tls/1` challenge removed.
    #[must_use]
    pub fn without_alpn_challenge(&self, domain: &str) -> Self {
        let mut next = self.clone();
        next.alpn_challenges.remove(&normalize_sni_host(domain));
        next
    }

    /// Resolves an `acme-tls/1` validation certificate for `sni`.
    #[must_use]
    pub fn resolve_alpn_challenge(&self, sni: &str) -> Option<&Arc<CompiledCert>> {
        let lower = normalize_sni_host(sni);
        self.alpn_challenges.get(&lower)
    }

    /// Resolves a server certificate for `sni` in $O(k)$ lock-free time following RFC 9525:
    /// 1. Exact SNI match (`api.example.com`).
    /// 2. Single-label wildcard (`*.example.com` matches `api.example.com`, NOT `a.b.example.com` or `example.com`).
    /// 3. Fallback `default_cert` unless `reject_unknown_sni` is enabled.
    #[must_use]
    pub fn resolve_sni(&self, sni: Option<&str>) -> Option<&Arc<CompiledCert>> {
        self.global.resolve(sni)
    }

    /// Resolves a server certificate scoped to `listener_key` if per-listener bindings exist,
    /// falling back to global lookup otherwise (`NGN-SEC-036`).
    #[must_use]
    pub fn resolve_sni_for_listener(
        &self,
        listener_key: Option<&str>,
        sni: Option<&str>,
    ) -> Option<&Arc<CompiledCert>> {
        if let Some(lk) = listener_key
            && let Some(scope) = self.per_listener.get(lk)
        {
            return scope.resolve(sni);
        }
        self.global.resolve(sni)
    }

    /// Total number of loaded server certificates (excluding ephemeral ALPN challenges).
    #[must_use]
    pub fn len(&self) -> usize {
        self.certs.len()
    }

    /// Returns `true` if no server certificates are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }

    /// Produces [`CertSummary`] records for `GET /v1/certs`.
    #[must_use]
    pub fn summaries(&self, now_unix: i64) -> Vec<CertSummary> {
        self.certs.iter().map(|c| c.summary(now_unix)).collect()
    }

    /// Returns all `(domain, expiry_unix_secs)` pairs for Prometheus `nginora_tls_cert_expiry_timestamp_seconds`.
    #[must_use]
    pub fn domain_expiries(&self) -> Vec<(String, i64)> {
        let mut out = Vec::new();
        for cert in &self.certs {
            if let Some(ts) = cert.not_after_unix {
                for domain in &cert.domains {
                    out.push((domain.clone(), ts));
                }
            }
        }
        out
    }
}

/// Per-connection TLS handshake metadata attached to Pingora's `SslDigest.extension`
/// for downstream variable resolution (`$ssl_*`) and `421 Misdirected Request` checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConnectionMeta {
    /// SNI hostname sent in `ClientHello`, normalized to lowercase ASCII.
    pub sni_host: Option<String>,
    /// Negotiated ALPN protocol (`"h2"`, `"http/1.1"`, `"acme-tls/1"`).
    pub alpn_protocol: Option<String>,
    /// Negotiated TLS protocol version (`"TLSv1.3"`, `"TLSv1.2"`).
    pub protocol_version: String,
    /// Negotiated cipher suite name.
    pub cipher: String,
    /// `ssl_verify_client` policy of the certificate/server matched during TLS handshake.
    pub handshake_verify_client_policy: String,
    /// SHA-256 fingerprint of the client CA bundle active during TLS handshake (`NGN-SEC-036`).
    pub handshake_ca_fingerprint: Option<[u8; 32]>,
    /// Whether the TLS session was resumed (`$ssl_session_reused`: `"r"` vs `"."`).
    pub session_reused: bool,
    /// `$ssl_client_verify` (`"SUCCESS"`, `"NONE"`, or `"FAILED:..."`, `NGN-SEC-002`).
    pub client_verify: String,
    /// `$ssl_client_s_dn` RFC 2253 Subject DN of verified/presented client certificate.
    pub client_s_dn: String,
    /// `$ssl_client_i_dn` RFC 2253 Issuer DN of client certificate.
    pub client_i_dn: String,
    /// `$ssl_client_serial` uppercase hex serial number of client certificate.
    pub client_serial: String,
}

impl Default for TlsConnectionMeta {
    fn default() -> Self {
        Self {
            sni_host: None,
            alpn_protocol: None,
            protocol_version: String::new(),
            cipher: String::new(),
            handshake_verify_client_policy: "off".to_owned(),
            handshake_ca_fingerprint: None,
            session_reused: false,
            client_verify: "NONE".to_owned(),
            client_s_dn: String::new(),
            client_i_dn: String::new(),
            client_serial: String::new(),
        }
    }
}

/// Dynamic lock-free Pingora `TlsAccept` handler reading from `Arc<ArcSwap<CertStore>>`.
#[derive(Clone)]
pub struct NginoraTlsAccept {
    /// Shared certificate store across listeners and ACME renewal tasks.
    pub cert_store: Arc<ArcSwap<CertStore>>,
    /// Optional listener address key (`"0.0.0.0:443"`) for per-listener SNI isolation (`NGN-SEC-036`).
    pub listener_key: Option<String>,
}

impl NginoraTlsAccept {
    /// Constructs a new [`NginoraTlsAccept`] backed by `cert_store`.
    #[must_use]
    pub fn new(cert_store: Arc<ArcSwap<CertStore>>) -> Self {
        Self {
            cert_store,
            listener_key: None,
        }
    }

    /// Constructs a per-listener [`NginoraTlsAccept`] scoped to `listener_key`.
    #[must_use]
    pub fn for_listener(
        cert_store: Arc<ArcSwap<CertStore>>,
        listener_key: impl Into<String>,
    ) -> Self {
        Self {
            cert_store,
            listener_key: Some(listener_key.into()),
        }
    }
}

#[cfg(feature = "tls-openssl")]
fn apply_openssl_cert_and_policy(
    ssl: &mut pingora_core::protocols::tls::TlsRef,
    cert: &CompiledCert,
    include_intermediates: bool,
) {
    use openssl::ssl::{SslVerifyMode, SslVersion};

    // Post-version-selection enforcement: reject if the negotiated TLS version is disallowed by
    // `cert.ssl_policy` (covers no-SNI handshakes and non-ACME TLS 1.2 attempts during active
    // `acme-tls/1` challenges; legitimate TLS 1.2 `acme-tls/1` validators attach `alpn_cert` in
    // `alpn_select_callback`).
    let negotiated = ssl.version_str();
    if (negotiated == "TLSv1.2" && !cert.ssl_policy.allow_tls12)
        || (negotiated == "TLSv1.3" && !cert.ssl_policy.allow_tls13)
        || !matches!(negotiated, "TLSv1.2" | "TLSv1.3")
    {
        return;
    }

    if let Err(err) = pingora_openssl::ext::ssl_use_certificate(ssl, &cert.leaf) {
        tracing::warn!(error = %err, "failed to attach leaf certificate in SNI callback");
        return;
    }
    if include_intermediates {
        for inter in &cert.intermediates {
            if let Err(err) = pingora_openssl::ext::ssl_add_chain_cert(ssl, inter) {
                tracing::warn!(error = %err, "failed to attach chain certificate in SNI callback");
            }
        }
    }
    if let Err(err) = pingora_openssl::ext::ssl_use_private_key(ssl, &cert.pkey) {
        tracing::warn!(error = %err, "failed to attach private key in SNI callback");
        return;
    }

    // Enforce per-server TLS protocol floor/ceiling (`NGN-SEC-002`)
    let min_ver = if cert.ssl_policy.allow_tls12 {
        SslVersion::TLS1_2
    } else {
        SslVersion::TLS1_3
    };
    let max_ver = if cert.ssl_policy.allow_tls13 {
        SslVersion::TLS1_3
    } else {
        SslVersion::TLS1_2
    };
    let _ = ssl.set_min_proto_version(Some(min_ver));
    let _ = ssl.set_max_proto_version(Some(max_ver));

    // Enforce per-server cipher lists (`NGN-SEC-002`)
    if let Some(ref c12) = cert.ssl_policy.tls12_cipher_list {
        let _ = ssl.set_cipher_list(c12);
    }
    if let Some(ref c13) = cert.ssl_policy.tls13_ciphersuites {
        let _ = ssl.set_ciphersuites(c13);
    }

    // Enforce per-server downstream mTLS (`ssl_verify_client`, `ssl_client_certificate`, `ssl_verify_depth`)
    ssl.param_mut()
        .set_depth(i32::try_from(cert.ssl_policy.verify_depth).unwrap_or(1));
    if let Some(ref ca_store) = cert.ssl_policy.client_ca_store {
        let _ = pingora_openssl::ext::ssl_set_verify_cert_store(ssl, ca_store);
    }
    match cert.ssl_policy.verify_mode {
        DownstreamVerifyMode::Off => {
            ssl.set_verify(SslVerifyMode::NONE);
        }
        DownstreamVerifyMode::On => {
            if cert.ssl_policy.client_ca_store.is_some() {
                ssl.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
            } else {
                // Fail closed if `verify_client_policy` was set to `"on"` without a CA store!
                ssl.set_verify_callback(
                    SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
                    |_, _| false,
                );
            }
        }
        DownstreamVerifyMode::Optional => {
            if cert.ssl_policy.client_ca_store.is_some() {
                ssl.set_verify(SslVerifyMode::PEER);
            } else {
                ssl.set_verify_callback(SslVerifyMode::PEER, |_, _| false);
            }
        }
        DownstreamVerifyMode::OptionalNoCa => {
            // Accept untrusted client certificates at the TLS layer while recording actual X509VerifyResult!
            ssl.set_verify_callback(SslVerifyMode::PEER, |_, _| true);
        }
    }
}

#[cfg(feature = "tls-openssl")]
#[async_trait]
impl pingora_core::listeners::TlsAccept for NginoraTlsAccept {
    async fn certificate_callback(&self, ssl: &mut pingora_core::protocols::tls::TlsRef) {
        // Lock-free guard held strictly synchronously (no `.await` inside this block).
        let store = self.cert_store.load();
        let sni = ssl
            .servername(openssl::ssl::NameType::HOST_NAME)
            .map(normalize_sni_host);

        // NGN-SEC-008: NEVER attach an ephemeral `acme-tls/1` challenge cert here unless ALPN was
        // already negotiated to `acme-tls/1`. In OpenSSL 3's standard handshake sequence,
        // `certificate_callback` fires BEFORE `alpn_select_callback`: we attach the production cert
        // here (deferring intermediates only while an active ALPN challenge exists for `sni` so
        // `alpn_select_callback` can cleanly swap in the single self-signed `acme-tls/1` cert ONLY
        // when the client exclusively offers `acme-tls/1`, or append `intermediates` for `h2`/`http/1.1`!).
        if ssl.selected_alpn_protocol() == Some(b"acme-tls/1") {
            if let Some(ref host) = sni
                && let Some(alpn_cert) = store.resolve_alpn_challenge(host)
            {
                let _ = pingora_openssl::ext::ssl_use_certificate(ssl, &alpn_cert.leaf);
                let _ = pingora_openssl::ext::ssl_use_private_key(ssl, &alpn_cert.pkey);
                ssl.set_verify(openssl::ssl::SslVerifyMode::NONE);
            }
            return;
        }

        let has_active_alpn_challenge = sni
            .as_deref()
            .is_some_and(|host| store.resolve_alpn_challenge(host).is_some());

        if let Some(cert) =
            store.resolve_sni_for_listener(self.listener_key.as_deref(), sni.as_deref())
        {
            apply_openssl_cert_and_policy(ssl, cert, !has_active_alpn_challenge);
        }
    }

    async fn handshake_complete_callback(
        &self,
        ssl: &pingora_core::protocols::tls::TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        let store = self.cert_store.load();
        let sni_host = ssl
            .servername(openssl::ssl::NameType::HOST_NAME)
            .map(normalize_sni_host);
        let alpn_protocol = ssl
            .selected_alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_owned);

        let (verify_policy, ca_fp) = if alpn_protocol.as_deref() == Some("acme-tls/1") {
            ("acme-tls/1".to_owned(), None)
        } else if let Some(cert) =
            store.resolve_sni_for_listener(self.listener_key.as_deref(), sni_host.as_deref())
        {
            let pol = cert
                .verify_client_policy
                .clone()
                .unwrap_or_else(|| cert.ssl_policy.verify_mode.as_str().to_owned());
            (pol, cert.ssl_policy.client_ca_fingerprint)
        } else {
            ("off".to_owned(), None)
        };

        let protocol_version = ssl.version_str().to_owned();
        let cipher = ssl
            .current_cipher()
            .map_or_else(|| "unknown".to_owned(), |c| c.name().to_owned());
        let session_reused = ssl.session_reused();

        let (client_verify, client_s_dn, client_i_dn, client_serial) =
            if let Some(peer_cert) = ssl.peer_certificate() {
                let verify_res = ssl.verify_result();
                let status = if verify_res == openssl::x509::X509VerifyResult::OK {
                    "SUCCESS".to_owned()
                } else {
                    format!("FAILED:{}", verify_res.error_string())
                };
                (
                    status,
                    format_x509_dn_rfc2253(peer_cert.subject_name()),
                    format_x509_dn_rfc2253(peer_cert.issuer_name()),
                    format_x509_serial_hex(&peer_cert),
                )
            } else {
                (
                    "NONE".to_owned(),
                    String::new(),
                    String::new(),
                    String::new(),
                )
            };

        Some(Arc::new(TlsConnectionMeta {
            sni_host,
            alpn_protocol,
            protocol_version,
            cipher,
            handshake_verify_client_policy: verify_policy,
            handshake_ca_fingerprint: ca_fp,
            session_reused,
            client_verify,
            client_s_dn,
            client_i_dn,
            client_serial,
        }))
    }
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
#[derive(Debug)]
struct RustlsDynamicCertResolver {
    cert_store: Arc<ArcSwap<CertStore>>,
    listener_key: Option<String>,
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
impl pingora_rustls::ResolvesServerCert for RustlsDynamicCertResolver {
    fn resolve(
        &self,
        client_hello: pingora_rustls::ClientHello<'_>,
    ) -> Option<Arc<pingora_rustls::sign::CertifiedKey>> {
        let store = self.cert_store.load();
        let sni = client_hello.server_name();
        let mut offered_count = 0_usize;
        let mut offered_acme = false;
        if let Some(alpn_iter) = client_hello.alpn() {
            for proto in alpn_iter {
                offered_count += 1;
                if proto == b"acme-tls/1" {
                    offered_acme = true;
                }
            }
        }
        if offered_acme {
            // RFC 8737 §3: Reject mixed ALPN offers alongside `acme-tls/1`.
            if offered_count != 1 {
                return None;
            }
            let host = sni?;
            return store
                .resolve_alpn_challenge(host)
                .map(|c| Arc::clone(&c.certified_key));
        }
        store
            .resolve_sni_for_listener(self.listener_key.as_deref(), sni)
            .map(|c| Arc::clone(&c.certified_key))
    }
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
#[async_trait]
impl pingora_core::listeners::TlsAccept for NginoraTlsAccept {
    async fn handshake_complete_callback(
        &self,
        ssl: &pingora_core::protocols::tls::TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        let store = self.cert_store.load();
        let sni_host = ssl.server_name().map(normalize_sni_host);
        let (verify_policy, ca_fp) = if let Some(cert) =
            store.resolve_sni_for_listener(self.listener_key.as_deref(), sni_host.as_deref())
        {
            let pol = cert
                .verify_client_policy
                .clone()
                .unwrap_or_else(|| cert.ssl_policy.verify_mode.as_str().to_owned());
            (pol, cert.ssl_policy.client_ca_fingerprint)
        } else {
            ("off".to_owned(), None)
        };
        Some(Arc::new(TlsConnectionMeta {
            sni_host,
            alpn_protocol: None,
            protocol_version: ssl.version().unwrap_or("TLSv1.3").to_owned(),
            cipher: ssl.current_cipher_name().unwrap_or("unknown").to_owned(),
            handshake_verify_client_policy: verify_policy,
            handshake_ca_fingerprint: ca_fp,
            session_reused: false,
            client_verify: if ssl.peer_certificate_der().is_some() {
                "SUCCESS".to_owned()
            } else {
                "NONE".to_owned()
            },
            client_s_dn: String::new(),
            client_i_dn: String::new(),
            client_serial: String::new(),
        }))
    }
}

/// Wires the hardened TLS 1.2+ floor and RFC 8737 `acme-tls/1`-gated ALPN selection callback onto
/// an OpenSSL [`openssl::ssl::SslAcceptorBuilder`] (`NGN-SEC-008`).
#[cfg(feature = "tls-openssl")]
pub fn configure_tls_acceptor_builder(
    builder: &mut openssl::ssl::SslAcceptorBuilder,
    cert_store: Arc<ArcSwap<CertStore>>,
    listener_key: Option<String>,
    enable_h2: bool,
) -> pingora_error::Result<()> {
    use openssl::ssl::{AlpnError, NameType, SniError, SslVerifyMode, SslVersion};
    use pingora_error::{ErrorType, OrErr};

    // Secure default: TLS 1.2 minimum floor (`docs/SECURITY.md` §3).
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .or_err(
            ErrorType::Custom("TLSConfigError"),
            "failed to set TLS 1.2 min version",
        )?;

    // NGN-SEC-002: OpenSSL 3 runs `servername_callback` inside `tls_early_post_process_client_hello`
    // *before* `ssl_choose_server_version` (whereas `SSL_CTX_set_cert_cb` runs *after* version
    // selection). Configure per-vhost `min_proto_version` / `max_proto_version` and cipher suites
    // here so `ssl_protocols TLSv1.3;` rejects TLS 1.2 clients during version negotiation!
    let sni_cert_store = Arc::clone(&cert_store);
    let sni_listener_key = listener_key.clone();
    builder.set_servername_callback(move |ssl, _alert| {
        let store = sni_cert_store.load();
        let sni = ssl.servername(NameType::HOST_NAME);
        let has_alpn_challenge = sni.is_some_and(|h| store.resolve_alpn_challenge(h).is_some());

        let Some(cert) = store.resolve_sni_for_listener(sni_listener_key.as_deref(), sni) else {
            return if has_alpn_challenge {
                Ok(())
            } else {
                Err(SniError::ALERT_FATAL)
            };
        };

        if has_alpn_challenge {
            // Keep TLS 1.2..=1.3 open until `alpn_select_callback` inspects whether the client
            // exclusively negotiated `acme-tls/1`; non-ACME connections re-verify `ssl_policy` below!
            let _ = ssl.set_min_proto_version(Some(SslVersion::TLS1_2));
            let _ = ssl.set_max_proto_version(Some(SslVersion::TLS1_3));
        } else {
            let min_ver = if cert.ssl_policy.allow_tls12 {
                SslVersion::TLS1_2
            } else {
                SslVersion::TLS1_3
            };
            let max_ver = if cert.ssl_policy.allow_tls13 {
                SslVersion::TLS1_3
            } else {
                SslVersion::TLS1_2
            };
            if ssl.set_min_proto_version(Some(min_ver)).is_err()
                || ssl.set_max_proto_version(Some(max_ver)).is_err()
            {
                return Err(SniError::ALERT_FATAL);
            }
        }

        if let Some(ref c12) = cert.ssl_policy.tls12_cipher_list
            && ssl.set_cipher_list(c12).is_err()
        {
            return Err(SniError::ALERT_FATAL);
        }
        if let Some(ref c13) = cert.ssl_policy.tls13_ciphersuites
            && ssl.set_ciphersuites(c13).is_err()
        {
            return Err(SniError::ALERT_FATAL);
        }

        Ok(())
    });

    builder.set_alpn_select_callback(move |ssl, client_wire| {
        let store = cert_store.load();
        let sni = ssl.servername(NameType::HOST_NAME);

        // NGN-SEC-008: If ClientHello offers `acme-tls/1`, enforce RFC 8737 §3 exclusive ALPN
        // negotiation and attach the ephemeral `acme-tls/1` certificate ONLY here!
        if let Some(acme_proto) = select_wire_alpn(client_wire, b"acme-tls/1") {
            if count_wire_alpn_protocols(client_wire) != 1 {
                return Err(AlpnError::ALERT_FATAL);
            }
            if let Some(host) = sni
                && let Some(alpn_cert) = store.resolve_alpn_challenge(host)
            {
                if pingora_openssl::ext::ssl_use_certificate(ssl, &alpn_cert.leaf).is_err()
                    || pingora_openssl::ext::ssl_use_private_key(ssl, &alpn_cert.pkey).is_err()
                {
                    return Err(AlpnError::ALERT_FATAL);
                }
                ssl.set_verify(SslVerifyMode::NONE);
                return Ok(acme_proto);
            }
            return Err(AlpnError::ALERT_FATAL);
        }

        // Non-ACME handshake: ensure a production certificate exists for this SNI, enforce its
        // `ssl_protocols` policy even if an `alpn_challenge` kept TLS 1.2 open during `servername_callback`
        // or if SNI was omitted, and attach any deferred intermediates!
        let Some(prod_cert) = store.resolve_sni_for_listener(listener_key.as_deref(), sni) else {
            return Err(AlpnError::ALERT_FATAL);
        };
        let negotiated_ver = ssl.version_str();
        if (negotiated_ver == "TLSv1.2" && !prod_cert.ssl_policy.allow_tls12)
            || (negotiated_ver == "TLSv1.3" && !prod_cert.ssl_policy.allow_tls13)
            || !matches!(negotiated_ver, "TLSv1.2" | "TLSv1.3")
        {
            return Err(AlpnError::ALERT_FATAL);
        }
        if sni.is_some_and(|h| store.resolve_alpn_challenge(h).is_some()) {
            for inter in &prod_cert.intermediates {
                let _ = pingora_openssl::ext::ssl_add_chain_cert(ssl, inter);
            }
        }

        if enable_h2 && let Some(h2) = select_wire_alpn(client_wire, b"h2") {
            return Ok(h2);
        }
        if let Some(h1) = select_wire_alpn(client_wire, b"http/1.1") {
            return Ok(h1);
        }
        Err(AlpnError::NOACK)
    });

    Ok(())
}

/// Builds Pingora [`pingora_core::listeners::tls::TlsSettings`] wired to [`NginoraTlsAccept`]
/// with TLS 1.2/1.3 floor, per-listener SNI scoping, and `acme-tls/1` ALPN gating.
#[cfg(feature = "tls-openssl")]
pub fn build_tls_settings_for_listener(
    cert_store: Arc<ArcSwap<CertStore>>,
    listener_key: Option<String>,
    enable_h2: bool,
) -> pingora_error::Result<pingora_core::listeners::tls::TlsSettings> {
    let accept = match &listener_key {
        Some(lk) => NginoraTlsAccept::for_listener(Arc::clone(&cert_store), lk.clone()),
        None => NginoraTlsAccept::new(Arc::clone(&cert_store)),
    };
    let callbacks: pingora_core::listeners::TlsAcceptCallbacks = Box::new(accept);
    let mut settings = pingora_core::listeners::tls::TlsSettings::with_callbacks(callbacks)?;
    configure_tls_acceptor_builder(&mut settings, cert_store, listener_key, enable_h2)?;
    Ok(settings)
}

/// Builds Pingora [`pingora_core::listeners::tls::TlsSettings`] wired to [`NginoraTlsAccept`]
/// (global listener scope).
#[cfg(feature = "tls-openssl")]
pub fn build_tls_settings(
    cert_store: Arc<ArcSwap<CertStore>>,
    enable_h2: bool,
) -> pingora_error::Result<pingora_core::listeners::tls::TlsSettings> {
    build_tls_settings_for_listener(cert_store, None, enable_h2)
}

/// Builds Pingora [`pingora_core::listeners::tls::TlsSettings`] under `tls-rustls` (`NGN-SEC-002`).
#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
pub fn build_tls_settings_for_listener(
    cert_store: Arc<ArcSwap<CertStore>>,
    listener_key: Option<String>,
    enable_h2: bool,
) -> pingora_error::Result<pingora_core::listeners::tls::TlsSettings> {
    let accept = match &listener_key {
        Some(lk) => NginoraTlsAccept::for_listener(Arc::clone(&cert_store), lk.clone()),
        None => NginoraTlsAccept::new(Arc::clone(&cert_store)),
    };
    let callbacks: pingora_core::listeners::TlsAcceptCallbacks = Box::new(accept);
    let mut settings = pingora_core::listeners::tls::TlsSettings::with_callbacks(callbacks)?;
    settings.set_cert_resolver(Arc::new(RustlsDynamicCertResolver {
        cert_store,
        listener_key,
    }));
    if enable_h2 {
        settings.enable_h2();
    } else {
        settings.set_alpn(pingora_core::protocols::ALPN::H1);
    }
    Ok(settings)
}

/// Builds Pingora [`pingora_core::listeners::tls::TlsSettings`] under `tls-rustls` (global scope).
#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
pub fn build_tls_settings(
    cert_store: Arc<ArcSwap<CertStore>>,
    enable_h2: bool,
) -> pingora_error::Result<pingora_core::listeners::tls::TlsSettings> {
    build_tls_settings_for_listener(cert_store, None, enable_h2)
}

/// Combined pre-TLS L4 connection metadata carried inside Pingora's `ProxyDigest::user_data`.
///
/// Sharing one wrapper ensures [`ClientHelloFingerprinter`] preserves any
/// [`crate::ProxyProtocolClientMeta`] (`NGN-SEC-020`) already attached before TLS.
#[derive(Debug, Clone)]
pub struct PreTlsConnectionMeta {
    /// Optional PROXY protocol client address captured before TLS.
    pub proxy_protocol: Option<crate::proxy::ProxyProtocolClientMeta>,
    /// Optional passive JA3/JA4 `ClientHello` fingerprint captured before TLS.
    pub tls_fingerprint: Option<Arc<nginora_waf::TlsFingerprint>>,
}

/// Pingora pre-TLS hook that reads the raw `ClientHello`, computes JA3/JA4
/// ([`nginora_waf::TlsFingerprint`]) and rewinds every byte it read, so the TLS backend sees
/// the untouched stream. Works for both `tls-openssl` and `tls-rustls`.
///
/// The fingerprint travels to the HTTP layer inside [`PreTlsConnectionMeta`] in the L4 stream's
/// `ProxyDigest::user_data` (Pingora forwards it through `SslStream`/`TlsStream` into the
/// session `Digest` for H1 and H2). Read it back with [`extract_tls_fingerprint`].
///
/// It never rejects a connection: non-TLS prefixes (plaintext, PROXY protocol), malformed or
/// oversized hellos and read errors simply yield no fingerprint. Slow clients are bounded by
/// Pingora's 60 s handshake timeout, which also covers this hook.
#[derive(Debug, Default, Clone, Copy)]
pub struct ClientHelloFingerprinter;

#[async_trait::async_trait]
impl pingora_core::listeners::PreTlsProcess for ClientHelloFingerprinter {
    async fn process(
        &self,
        stream: &mut pingora_core::protocols::l4::stream::Stream,
    ) -> pingora_error::Result<()> {
        use nginora_waf::tls_fingerprint::{
            ClientHelloScanRef, MAX_CLIENT_HELLO_BYTES, TlsFingerprint, parse_client_hello,
            scan_client_hello_cow,
        };
        use pingora_core::protocols::GetProxyDigest as _;
        use tokio::io::AsyncReadExt as _;

        let mut buf = Vec::with_capacity(2048);
        let fingerprint = loop {
            match scan_client_hello_cow(&buf) {
                ClientHelloScanRef::Complete(msg) => {
                    break parse_client_hello(&msg)
                        .ok()
                        .map(|hello| TlsFingerprint::compute(&hello, 't'));
                }
                ClientHelloScanRef::Invalid => break None,
                ClientHelloScanRef::NeedMore if buf.len() > MAX_CLIENT_HELLO_BYTES + 1024 => {
                    break None;
                }
                ClientHelloScanRef::NeedMore => {}
            }
            buf.reserve(4096);
            match stream.read_buf(&mut buf).await {
                Ok(0) | Err(_) => break None,
                Ok(_) => {}
            }
        };
        if !buf.is_empty() {
            stream.rewind(&buf);
        }

        if let Some(fp) = fingerprint
            && let Ok(placeholder) = pingora_http::ResponseHeader::build(200, Some(0))
        {
            let existing_pp = stream.get_proxy_digest().and_then(|pd| {
                let ud = pd.user_data.as_deref()?;
                ud.downcast_ref::<PreTlsConnectionMeta>()
                    .and_then(|meta| meta.proxy_protocol)
                    .or_else(|| {
                        ud.downcast_ref::<crate::proxy::ProxyProtocolClientMeta>()
                            .copied()
                    })
            });
            let combined = PreTlsConnectionMeta {
                proxy_protocol: existing_pp,
                tls_fingerprint: Some(Arc::new(fp)),
            };
            stream.set_proxy_digest(pingora_core::protocols::raw_connect::ProxyDigest::new(
                Box::new(placeholder),
                Some(Box::new(combined)),
            ));
        }
        Ok(())
    }
}

/// Returns the JA3/JA4 fingerprint captured by [`ClientHelloFingerprinter`] for this connection.
#[must_use]
pub fn extract_tls_fingerprint(
    digest: Option<&pingora_core::protocols::Digest>,
) -> Option<Arc<nginora_waf::TlsFingerprint>> {
    let ud = digest?.proxy_digest.as_ref()?.user_data.as_deref()?;
    if let Some(meta) = ud.downcast_ref::<PreTlsConnectionMeta>() {
        return meta.tls_fingerprint.clone();
    }
    ud.downcast_ref::<Arc<nginora_waf::TlsFingerprint>>()
        .cloned()
}

/// Safely scans an RFC 7301 length-prefixed ALPN wire buffer for `wanted` without unchecked indexing.
#[cfg(feature = "tls-openssl")]
fn select_wire_alpn<'a>(mut wire: &'a [u8], wanted: &[u8]) -> Option<&'a [u8]> {
    while let Some((&len_byte, rest)) = wire.split_first() {
        let len = usize::from(len_byte);
        let proto = rest.get(..len)?;
        if proto == wanted {
            return Some(proto);
        }
        wire = rest.get(len..)?;
    }
    None
}

/// Counts total protocol entries in an RFC 7301 length-prefixed ALPN wire buffer (returns `0` if malformed).
#[cfg(feature = "tls-openssl")]
fn count_wire_alpn_protocols(mut wire: &[u8]) -> usize {
    let mut count = 0_usize;
    while let Some((&len_byte, rest)) = wire.split_first() {
        let len = usize::from(len_byte);
        if len == 0 {
            return 0;
        }
        let Some(after) = rest.get(len..) else {
            return 0;
        };
        count = count.saturating_add(1);
        wire = after;
    }
    count
}
