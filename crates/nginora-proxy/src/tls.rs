//! Dynamic TLS certificate store (`ArcSwap<CertStore>`) and multi-domain SNI / ALPN-01
//! handshake callbacks (`NginoraTlsAccept`).
//!
//! Enforces RFC 9525 single-label wildcard matching for TLS SNI (`*.example.com` matches
//! `api.example.com`, never `a.b.example.com` or `example.com`) and records handshake
//! metadata into `SslDigest` for RFC 9113 HTTP/2 `421 Misdirected Request` coalescing checks.

#[cfg(feature = "tls-openssl")]
use std::any::Any;
use std::path::PathBuf;
use std::sync::Arc;

use ahash::AHashMap;
use arc_swap::ArcSwap;
#[cfg(feature = "tls-openssl")]
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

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

/// Errors occurring during PEM certificate compilation on the Control Plane.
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
    /// Blocking task join failure.
    #[error("TLS compilation blocking task failed: {0}")]
    Join(String),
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
    /// Configured downstream `ssl_verify_client` policy (`"off"`, `"on"`, `"optional"`).
    pub verify_client_policy: Option<String>,
    #[cfg(feature = "tls-openssl")]
    pub(crate) leaf: openssl::x509::X509,
    #[cfg(feature = "tls-openssl")]
    pub(crate) intermediates: Vec<openssl::x509::X509>,
    #[cfg(feature = "tls-openssl")]
    pub(crate) pkey: openssl::pkey::PKey<openssl::pkey::Private>,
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
            .field("pkey", &"[REDACTED]")
            .finish()
    }
}

impl CompiledCert {
    /// Parses a PEM certificate chain and private key synchronously.
    ///
    /// Callers on async runtimes MUST invoke [`CompiledCert::from_pem_async`] or run inside
    /// `tokio::task::spawn_blocking` so Tokio worker threads never block on OpenSSL ASN.1 parsing.
    pub fn from_pem_bytes(
        fullchain_pem: &[u8],
        privkey_pem: &[u8],
        source: CertSource,
        explicit_domains: &[String],
        verify_client_policy: Option<String>,
    ) -> Result<Self, TlsCertError> {
        #[cfg(feature = "tls-openssl")]
        {
            let stack = openssl::x509::X509::stack_from_pem(fullchain_pem)
                .map_err(|e| TlsCertError::InvalidPem(e.to_string()))?;
            let mut iter = stack.into_iter();
            let leaf = iter.next().ok_or(TlsCertError::EmptyChain)?;
            let intermediates: Vec<openssl::x509::X509> = iter.collect();
            let pkey = openssl::pkey::PKey::private_key_from_pem(privkey_pem)
                .map_err(|e| TlsCertError::InvalidPem(e.to_string()))?;

            let mut domains: Vec<String> = Vec::new();
            if let Some(sans) = leaf.subject_alt_names() {
                for san in sans {
                    if let Some(dns) = san.dnsname() {
                        let lower = normalize_sni_host(dns);
                        if !lower.is_empty() && !domains.contains(&lower) {
                            domains.push(lower);
                        }
                    }
                }
            }
            if domains.is_empty() {
                for entry in leaf
                    .subject_name()
                    .entries_by_nid(openssl::nid::Nid::COMMONNAME)
                {
                    if let Ok(utf8) = entry.data().to_string() {
                        let lower = normalize_sni_host(&utf8);
                        if !lower.is_empty() && !domains.contains(&lower) {
                            domains.push(lower);
                        }
                    }
                }
            }
            for extra in explicit_domains {
                let lower = normalize_sni_host(extra);
                if !lower.is_empty() && !domains.contains(&lower) {
                    domains.push(lower);
                }
            }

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
                leaf,
                intermediates,
                pkey,
            })
        }

        #[cfg(not(feature = "tls-openssl"))]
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
                .filter(|d| !d.is_empty())
                .collect();
            Ok(Self {
                domains,
                issuer: "unknown".to_owned(),
                not_after: "unknown".to_owned(),
                not_after_unix: None,
                source,
                verify_client_policy,
                fullchain_pem: fullchain_pem.to_vec(),
            })
        }
    }

    /// Offloads PEM parsing to `tokio::task::spawn_blocking` so Data Plane / Control Plane async
    /// tasks never block.
    pub async fn from_pem_async(
        fullchain_pem: Vec<u8>,
        privkey_pem: Vec<u8>,
        source: CertSource,
        explicit_domains: Vec<String>,
        verify_client_policy: Option<String>,
    ) -> Result<Self, TlsCertError> {
        tokio::task::spawn_blocking(move || {
            Self::from_pem_bytes(
                &fullchain_pem,
                &privkey_pem,
                source,
                &explicit_domains,
                verify_client_policy,
            )
        })
        .await
        .map_err(|e| TlsCertError::Join(e.to_string()))?
    }

    /// Reads certificate chain and private key files on a `spawn_blocking` thread and compiles them.
    pub async fn from_files_async(
        cert_path: PathBuf,
        key_path: PathBuf,
        source: CertSource,
        explicit_domains: Vec<String>,
        verify_client_policy: Option<String>,
    ) -> Result<Self, TlsCertError> {
        tokio::task::spawn_blocking(move || {
            let cert_bytes = std::fs::read(&cert_path).map_err(|e| TlsCertError::Io {
                path: cert_path.display().to_string(),
                message: e.to_string(),
            })?;
            let key_bytes = std::fs::read(&key_path).map_err(|e| TlsCertError::Io {
                path: key_path.display().to_string(),
                message: e.to_string(),
            })?;
            Self::from_pem_bytes(
                &cert_bytes,
                &key_bytes,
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

/// Immutable multi-domain SNI and ACME TLS-ALPN-01 certificate store swapped atomically via [`ArcSwap`].
#[derive(Debug, Clone, Default)]
pub struct CertStore {
    /// Exact lowercase ASCII SNI lookup (`"api.example.com"`).
    exact: AHashMap<String, Arc<CompiledCert>>,
    /// RFC 9525 single-label wildcard lookup keyed by parent domain (`"example.com"` for `"*.example.com"`).
    wildcards: AHashMap<String, Arc<CompiledCert>>,
    /// Ephemeral `acme-tls/1` validation certificates keyed by lowercase domain.
    alpn_challenges: AHashMap<String, Arc<CompiledCert>>,
    /// Default fallback certificate (`default_server`), if configured.
    default_cert: Option<Arc<CompiledCert>>,
    /// Reject handshakes when SNI does not match any configured certificate (`ssl_reject_handshake on;`).
    reject_unknown_sni: bool,
    /// Deduplicated list of loaded certificates for inspection and metrics.
    certs: Vec<Arc<CompiledCert>>,
}

impl CertStore {
    /// Creates an empty [`CertStore`].
    #[must_use]
    pub fn new(reject_unknown_sni: bool) -> Self {
        Self {
            exact: AHashMap::new(),
            wildcards: AHashMap::new(),
            alpn_challenges: AHashMap::new(),
            default_cert: None,
            reject_unknown_sni,
            certs: Vec::new(),
        }
    }

    /// Wraps this [`CertStore`] in a shared lock-free [`ArcSwap`].
    #[must_use]
    pub fn into_shared(self) -> Arc<ArcSwap<Self>> {
        Arc::new(ArcSwap::from_pointee(self))
    }

    /// Inserts a compiled certificate for all of its domains (`exact` and `*.parent` wildcards).
    pub fn insert(&mut self, cert: Arc<CompiledCert>, is_default: bool) {
        for domain in &cert.domains {
            let norm = normalize_sni_host(domain);
            if let Some(parent) = norm.strip_prefix("*.") {
                if parent.contains('.') {
                    self.wildcards.insert(parent.to_owned(), Arc::clone(&cert));
                }
            } else if !norm.is_empty() {
                self.exact.insert(norm, Arc::clone(&cert));
            }
        }
        if is_default || self.default_cert.is_none() {
            self.default_cert = Some(Arc::clone(&cert));
        }
        self.certs.push(cert);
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
        if let Some(raw_host) = sni {
            let host = normalize_sni_host(raw_host);
            if !host.is_empty() {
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
            }
        }
        if self.reject_unknown_sni {
            None
        } else {
            self.default_cert.as_ref()
        }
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
/// for downstream variable resolution (`$ssl_*`) and HTTP/2 `421 Misdirected Request` checks.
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
}

/// Dynamic lock-free Pingora `TlsAccept` handler reading from `Arc<ArcSwap<CertStore>>`.
#[derive(Clone)]
pub struct NginoraTlsAccept {
    /// Shared certificate store across listeners and ACME renewal tasks.
    pub cert_store: Arc<ArcSwap<CertStore>>,
}

impl NginoraTlsAccept {
    /// Constructs a new [`NginoraTlsAccept`] backed by `cert_store`.
    #[must_use]
    pub fn new(cert_store: Arc<ArcSwap<CertStore>>) -> Self {
        Self { cert_store }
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

        let selected = if let Some(ref host) = sni
            && let Some(alpn_cert) = store.resolve_alpn_challenge(host)
        {
            Some(alpn_cert)
        } else {
            store.resolve_sni(sni.as_deref())
        };

        if let Some(cert) = selected {
            if let Err(err) = pingora_openssl::ext::ssl_use_certificate(ssl, &cert.leaf) {
                tracing::warn!(error = %err, "failed to attach leaf certificate in SNI callback");
                return;
            }
            for inter in &cert.intermediates {
                if let Err(err) = pingora_openssl::ext::ssl_add_chain_cert(ssl, inter) {
                    tracing::warn!(error = %err, "failed to attach chain certificate in SNI callback");
                }
            }
            if let Err(err) = pingora_openssl::ext::ssl_use_private_key(ssl, &cert.pkey) {
                tracing::warn!(error = %err, "failed to attach private key in SNI callback");
            }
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
        let verify_policy = store
            .resolve_sni(sni_host.as_deref())
            .and_then(|c| c.verify_client_policy.clone())
            .unwrap_or_else(|| "off".to_owned());

        let alpn_protocol = ssl
            .selected_alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_owned);
        let protocol_version = ssl.version_str().to_owned();
        let cipher = ssl
            .current_cipher()
            .map_or_else(|| "unknown".to_owned(), |c| c.name().to_owned());

        Some(Arc::new(TlsConnectionMeta {
            sni_host,
            alpn_protocol,
            protocol_version,
            cipher,
            handshake_verify_client_policy: verify_policy,
        }))
    }
}

/// Builds Pingora [`pingora_core::listeners::tls::TlsSettings`] wired to [`NginoraTlsAccept`]
/// with TLS 1.2/1.3 floor and optional HTTP/2 + `acme-tls/1` ALPN negotiation.
#[cfg(feature = "tls-openssl")]
pub fn build_tls_settings(
    cert_store: Arc<ArcSwap<CertStore>>,
    enable_h2: bool,
) -> pingora_error::Result<pingora_core::listeners::tls::TlsSettings> {
    use openssl::ssl::{AlpnError, SslVersion};
    use pingora_error::{ErrorType, OrErr};

    let callbacks: pingora_core::listeners::TlsAcceptCallbacks =
        Box::new(NginoraTlsAccept::new(Arc::clone(&cert_store)));
    let mut settings = pingora_core::listeners::tls::TlsSettings::with_callbacks(callbacks)?;

    // Secure default: TLS 1.2 minimum floor (`docs/SECURITY.md` §3).
    settings
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .or_err(
            ErrorType::Custom("TLSConfigError"),
            "failed to set TLS 1.2 min version",
        )?;

    let store_for_alpn = cert_store;
    settings.set_alpn_select_callback(move |ssl, client_wire| {
        if let Some(sni) = ssl.servername(openssl::ssl::NameType::HOST_NAME)
            && store_for_alpn.load().resolve_alpn_challenge(sni).is_some()
            && let Some(acme_proto) = select_wire_alpn(client_wire, b"acme-tls/1")
        {
            return Ok(acme_proto);
        }
        if enable_h2 && let Some(h2) = select_wire_alpn(client_wire, b"h2") {
            return Ok(h2);
        }
        if let Some(h1) = select_wire_alpn(client_wire, b"http/1.1") {
            return Ok(h1);
        }
        Err(AlpnError::NOACK)
    });

    Ok(settings)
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
