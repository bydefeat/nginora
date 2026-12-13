//! Pluggable DNS-01 (`_acme-challenge.<domain>`) provider trait and built-in adapters
//! (`cloudflare`, `route53`, `webhook`, and `InMemoryDns01Provider`).
//!
//! Hardened against SSRF & plaintext token leakage (`NGN-SEC-040`: mandatory `https://`,
//! SSRF IP/host filtering, redirect-disabled transport) and XML/URL-path injection
//! (`NGN-SEC-062`: strict RFC 1123 DNS labels, base64url TXT validation, `[A-Za-z0-9_-]+`
//! provider IDs, and XML escaping).

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use nginora_config::{SecretString, default_upstream_deny_cidrs};
use serde::{Deserialize, Serialize};

use crate::challenge::normalize_sni_domain;
use crate::error::AcmeError;

/// Boxed `Send` future alias used by dyn-compatible async traits in `nginora-acme`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Maximum total length of a normalized DNS FQDN (without trailing dot) per RFC 1035.
const MAX_DNS_FQDN_LEN: usize = 253;

/// Maximum length of a single DNS label per RFC 1035.
const MAX_DNS_LABEL_LEN: usize = 63;

/// Maximum length of a DNS-01 TXT value or provider resource identifier.
const MAX_PROVIDER_ID_LEN: usize = 128;

/// Computes the canonical RFC 8555 §8.4 DNS-01 TXT record FQDN (`_acme-challenge.<base_domain>`).
///
/// Wildcard prefixes (`*.example.com`) are stripped per RFC 8555 §8.4 so both `*.example.com`
/// and `example.com` map to `_acme-challenge.example.com`. Enforces strict RFC 1123 label syntax
/// (`NGN-SEC-062`).
pub fn dns01_record_fqdn(domain: &str) -> Result<String, AcmeError> {
    let normalized = normalize_sni_domain(domain);
    let base = normalized.strip_prefix("*.").unwrap_or(&normalized);
    validate_strict_dns_hostname(base, domain)?;

    let fqdn = format!("_acme-challenge.{base}");
    if fqdn.len() > MAX_DNS_FQDN_LEN {
        return Err(AcmeError::InvalidDomain {
            domain: domain.to_owned(),
            reason: "resulting `_acme-challenge` FQDN exceeds 253 bytes".to_owned(),
        });
    }
    Ok(fqdn)
}

/// Validates that `base` is a strict multi-label RFC 1123 DNS hostname (`[a-z0-9-]`, non-numeric TLD).
fn validate_strict_dns_hostname(base: &str, raw_for_err: &str) -> Result<(), AcmeError> {
    if base.is_empty() || base.len() > MAX_DNS_FQDN_LEN || !base.contains('.') {
        return Err(AcmeError::InvalidDomain {
            domain: raw_for_err.to_owned(),
            reason: "DNS-01 identifier must be a valid multi-label fully-qualified DNS name"
                .to_owned(),
        });
    }

    let mut label_count = 0usize;
    let mut last_label = "";
    for label in base.split('.') {
        label_count = label_count.saturating_add(1);
        last_label = label;
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
            return Err(AcmeError::InvalidDomain {
                domain: raw_for_err.to_owned(),
                reason: "DNS label must be 1..=63 characters".to_owned(),
            });
        }
        let starts_or_ends_hyphen = label.starts_with('-') || label.ends_with('-');
        let valid_chars = label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if starts_or_ends_hyphen || !valid_chars {
            return Err(AcmeError::InvalidDomain {
                domain: raw_for_err.to_owned(),
                reason:
                    "DNS labels may contain only `[a-z0-9-]` and must not start or end with `-`"
                        .to_owned(),
            });
        }
    }

    if label_count < 2 || last_label.len() < 2 || last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AcmeError::InvalidDomain {
            domain: raw_for_err.to_owned(),
            reason: "DNS hostname must have a valid non-numeric TLD".to_owned(),
        });
    }

    Ok(())
}

/// Validates an `_acme-challenge.<domain>` TXT record FQDN passed directly to a [`Dns01Provider`]
/// (`NGN-SEC-062`).
pub fn validate_acme_record_fqdn(record_fqdn: &str) -> Result<String, AcmeError> {
    let norm = normalize_sni_domain(record_fqdn);
    if norm.is_empty() || norm.len() > MAX_DNS_FQDN_LEN {
        return Err(AcmeError::InvalidDomain {
            domain: record_fqdn.to_owned(),
            reason: "DNS-01 record FQDN must be 1..=253 bytes".to_owned(),
        });
    }
    let suffix = norm
        .strip_prefix("_acme-challenge.")
        .ok_or_else(|| AcmeError::InvalidDomain {
            domain: record_fqdn.to_owned(),
            reason: "DNS-01 record FQDN must start with `_acme-challenge.`".to_owned(),
        })?;
    validate_strict_dns_hostname(suffix, record_fqdn)?;
    Ok(norm)
}

/// Validates that a DNS-01 TXT value conforms strictly to RFC 8555 base64url `[A-Za-z0-9_-]+`
/// (`NGN-SEC-062`).
pub fn validate_dns01_txt_value(provider: &str, txt_value: &str) -> Result<(), AcmeError> {
    if txt_value.is_empty()
        || txt_value.len() > 255
        || !txt_value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AcmeError::DnsProvider {
            provider: provider.to_owned(),
            message: "DNS-01 TXT value must be non-empty base64url (`[A-Za-z0-9_-]+`)".to_owned(),
        });
    }
    Ok(())
}

/// Validates a provider URL path identifier (`zone_id`, `hosted_zone_id`, Cloudflare `record_id`)
/// strictly against `[A-Za-z0-9_-]+` to prevent URL path traversal or query injection (`NGN-SEC-062`).
pub fn validate_dns_provider_id(
    provider: &str,
    field_name: &str,
    value: &str,
) -> Result<(), AcmeError> {
    if value.is_empty()
        || value.len() > MAX_PROVIDER_ID_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AcmeError::DnsProvider {
            provider: provider.to_owned(),
            message: format!(
                "invalid `{field_name}`: expected 1..={MAX_PROVIDER_ID_LEN} characters in `[A-Za-z0-9_-]`"
            ),
        });
    }
    Ok(())
}

/// Validates a production DNS-01 HTTPS endpoint URL (`NGN-SEC-040`):
/// - Must use `https://` (rejecting `http://`, `unix:`, etc.)
/// - Must not contain control chars, whitespace, userinfo `@`, or fragments `#`
/// - Host must not resolve to `localhost`, cloud metadata, loopback, link-local, or RFC1918/private IPs.
pub fn validate_dns_provider_https_url(raw_url: &str) -> Result<String, AcmeError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AcmeError::Config(
            "DNS-01 endpoint URL must not be empty or contain whitespace/control characters"
                .to_owned(),
        ));
    }

    let rest = if let Some(after) = trimmed.strip_prefix("https://") {
        after
    } else if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        trimmed.get(8..).unwrap_or("")
    } else {
        return Err(AcmeError::Config(
            "DNS-01 provider endpoint must use `https://` transport".to_owned(),
        ));
    };

    if rest.contains('#') {
        return Err(AcmeError::Config(
            "DNS-01 provider endpoint URL must not contain a `#` fragment".to_owned(),
        ));
    }

    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = rest.get(..authority_end).unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(AcmeError::Config(
            "DNS-01 provider endpoint URL has missing authority or forbidden userinfo `@`"
                .to_owned(),
        ));
    }

    let host = extract_url_host(authority)?;
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if lower_host.is_empty()
        || lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
        || lower_host == "metadata.google.internal"
        || lower_host == "metadata"
    {
        return Err(AcmeError::Config(format!(
            "DNS-01 provider endpoint host `{lower_host}` is forbidden by SSRF policy"
        )));
    }

    if let Ok(ip) = lower_host.parse::<IpAddr>() {
        let canonical_ip = match ip {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
        };
        let deny_cidrs = default_upstream_deny_cidrs();
        let denied_by_cidr = deny_cidrs.iter().any(|net| net.contains(&canonical_ip));
        let denied_special = match canonical_ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
            }
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
        };
        if denied_by_cidr || denied_special {
            return Err(AcmeError::Config(format!(
                "DNS-01 provider endpoint IP `{ip}` is forbidden by SSRF policy"
            )));
        }
    } else {
        validate_strict_dns_hostname(&lower_host, raw_url).map_err(|e| {
            AcmeError::Config(format!("invalid DNS-01 provider endpoint host: {e}"))
        })?;
    }

    Ok(trimmed.to_owned())
}

fn extract_url_host(authority: &str) -> Result<&str, AcmeError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6_str, remainder) = after_open.split_once(']').ok_or_else(|| {
            AcmeError::Config("unclosed IPv6 bracket in DNS-01 endpoint URL".to_owned())
        })?;
        if let Some(port_str) = remainder.strip_prefix(':') {
            validate_port_str(port_str)?;
        } else if !remainder.is_empty() {
            return Err(AcmeError::Config(
                "invalid authority suffix after IPv6 literal in DNS-01 endpoint URL".to_owned(),
            ));
        }
        Ok(ipv6_str)
    } else if let Some((host_part, port_part)) = authority.rsplit_once(':') {
        if host_part.contains(':') {
            return Err(AcmeError::Config(
                "IPv6 literal in DNS-01 endpoint URL must be enclosed in `[...]`".to_owned(),
            ));
        }
        validate_port_str(port_part)?;
        Ok(host_part)
    } else {
        Ok(authority)
    }
}

fn validate_port_str(port_str: &str) -> Result<u16, AcmeError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| AcmeError::Config("invalid port in DNS-01 endpoint URL".to_owned()))?;
    if port == 0 {
        return Err(AcmeError::Config(
            "port 0 is forbidden in DNS-01 endpoint URL".to_owned(),
        ));
    }
    Ok(port)
}

/// Escapes XML special characters (`&`, `<`, `>`, `"`, `'`) for defense-in-depth inside XML bodies (`NGN-SEC-062`).
#[must_use]
pub fn escape_xml_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Pluggable DNS-01 TXT record provisioning trait (`docs/WAF_ACME_AND_ADMIN_API.md` §2.2).
pub trait Dns01Provider: Send + Sync + 'static {
    /// Human-readable provider identifier (`"cloudflare"`, `"route53"`, `"webhook"`, `"memory"`).
    fn provider_name(&self) -> &str;

    /// Creates or updates the TXT record at `record_fqdn` (e.g., `_acme-challenge.example.com`)
    /// with `txt_value` (`base64url(SHA256(key_authorization))`).
    fn present_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>>;

    /// Deletes the specific TXT record `(record_fqdn, txt_value)` after ACME validation completes.
    fn cleanup_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>>;

    /// Recommended wait duration before notifying the ACME CA (or between propagation checks).
    fn propagation_delay(&self) -> Duration {
        Duration::from_secs(5)
    }
}

/// Outbound HTTP request description used by [`DnsHttpTransport`] so built-in REST DNS-01
/// providers remain pure, deterministic, and decoupled from specific HTTP client crates.
#[derive(Clone)]
pub struct DnsHttpRequest {
    /// HTTP method (`"GET"`, `"POST"`, `"DELETE"`).
    pub method: String,
    /// Target HTTPS endpoint URL.
    pub url: String,
    /// Optional Bearer/API authorization header value (wrapped in [`SecretString`] for redaction).
    pub bearer_token: Option<SecretString>,
    /// Additional non-secret HTTP headers `(name, value)`.
    pub headers: Vec<(String, String)>,
    /// Optional serialized request body (JSON or XML).
    pub body: Option<String>,
    /// Must always be `false` on DNS-01 calls so `Authorization` tokens never follow HTTP redirects (`NGN-SEC-040`).
    pub follow_redirects: bool,
}

impl fmt::Debug for DnsHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsHttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("bearer_token", &self.bearer_token)
            .field("headers", &self.headers)
            .field("has_body", &self.body.is_some())
            .field("follow_redirects", &self.follow_redirects)
            .finish()
    }
}

/// HTTP response returned by a [`DnsHttpTransport`].
#[derive(Debug, Clone)]
pub struct DnsHttpResponse {
    /// HTTP status code (`200`, `201`, etc.).
    pub status: u16,
    /// UTF-8 response body.
    pub body: String,
}

impl DnsHttpResponse {
    /// Returns `true` if `status` is in `200..300`.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
    }
}

/// Abstract async HTTP transport injected into REST-based DNS-01 providers (`cloudflare`,
/// `route53`, `webhook`).
///
/// Production implementations MUST disable automatic HTTP redirects (`redirects_disabled() == true`)
/// and enforce TLS certificate verification (`NGN-SEC-040`).
pub trait DnsHttpTransport: Send + Sync + 'static {
    /// Sends `request` and returns the status + body without following HTTP redirects.
    fn execute(
        &self,
        request: DnsHttpRequest,
    ) -> BoxFuture<'static, Result<DnsHttpResponse, AcmeError>>;

    /// Reports whether automatic `3xx` redirect following is disabled on this client (`true` required).
    fn redirects_disabled(&self) -> bool {
        true
    }
}

fn verify_transport_policy(
    provider: &str,
    transport: &dyn DnsHttpTransport,
    url: &str,
) -> Result<(), AcmeError> {
    if !transport.redirects_disabled() {
        return Err(AcmeError::DnsProvider {
            provider: provider.to_owned(),
            message: "DNS-01 HTTPS transport MUST disable HTTP redirects".to_owned(),
        });
    }
    validate_dns_provider_https_url(url)?;
    Ok(())
}

// ============================================================================
// 1. Generic Webhook DNS-01 Provider
// ============================================================================

/// Payload posted by [`WebhookDnsProvider`] to external DNS automation hooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDnsPayload {
    /// Action requested (`"present"` or `"cleanup"`).
    pub action: String,
    /// Fully-qualified TXT record name (`"_acme-challenge.example.com"`).
    pub fqdn: String,
    /// ACME DNS-01 digest value.
    pub value: String,
    /// Recommended TTL in seconds.
    pub ttl: u32,
}

/// Built-in generic HTTPS `webhook` DNS-01 provider (`POST` create/delete TXT record with Bearer auth).
pub struct WebhookDnsProvider {
    endpoint_url: String,
    bearer_token: Option<SecretString>,
    propagation_wait: Duration,
    transport: Arc<dyn DnsHttpTransport>,
}

impl fmt::Debug for WebhookDnsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookDnsProvider")
            .field("endpoint_url", &self.endpoint_url)
            .field("bearer_token", &self.bearer_token)
            .field("propagation_wait", &self.propagation_wait)
            .finish()
    }
}

impl WebhookDnsProvider {
    /// Validated constructor enforcing `https://`, SSRF host policy, and redirect-disabled transport (`NGN-SEC-040`).
    pub fn try_new(
        endpoint_url: impl Into<String>,
        bearer_token: Option<SecretString>,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Result<Self, AcmeError> {
        let raw = endpoint_url.into();
        verify_transport_policy("webhook", transport.as_ref(), &raw)?;
        let validated_url = validate_dns_provider_https_url(&raw)?;
        Ok(Self {
            endpoint_url: validated_url,
            bearer_token,
            propagation_wait,
            transport,
        })
    }

    /// Constructs a [`WebhookDnsProvider`] (prefer [`Self::try_new`] to fail fast on invalid URLs;
    /// runtime dispatch always enforces the exact same `https://` + SSRF + redirect checks).
    #[must_use]
    pub fn new(
        endpoint_url: impl Into<String>,
        bearer_token: Option<SecretString>,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            bearer_token,
            propagation_wait,
            transport,
        }
    }

    async fn dispatch(
        &self,
        action: &str,
        record_fqdn: &str,
        txt_value: &str,
    ) -> Result<(), AcmeError> {
        verify_transport_policy("webhook", self.transport.as_ref(), &self.endpoint_url)?;
        let clean_fqdn = validate_acme_record_fqdn(record_fqdn)?;
        validate_dns01_txt_value("webhook", txt_value)?;

        let payload = WebhookDnsPayload {
            action: action.to_owned(),
            fqdn: clean_fqdn,
            value: txt_value.to_owned(),
            ttl: 60,
        };
        let body = serde_json::to_string(&payload)?;
        let req = DnsHttpRequest {
            method: "POST".to_owned(),
            url: self.endpoint_url.clone(),
            bearer_token: self.bearer_token.clone(),
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: Some(body),
            follow_redirects: false,
        };
        let rsp = self.transport.execute(req).await?;
        if !rsp.is_success() {
            return Err(AcmeError::DnsProvider {
                provider: "webhook".to_owned(),
                message: format!("webhook `{action}` failed with HTTP status {}", rsp.status),
            });
        }
        Ok(())
    }
}

impl Dns01Provider for WebhookDnsProvider {
    fn provider_name(&self) -> &str {
        "webhook"
    }

    fn present_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move { self.dispatch("present", record_fqdn, txt_value).await })
    }

    fn cleanup_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move { self.dispatch("cleanup", record_fqdn, txt_value).await })
    }

    fn propagation_delay(&self) -> Duration {
        self.propagation_wait
    }
}

// ============================================================================
// 2. Cloudflare v4 API DNS-01 Provider
// ============================================================================

/// Built-in Cloudflare v4 REST API DNS-01 provider (`cloudflare`).
pub struct CloudflareDnsProvider {
    api_base_url: String,
    zone_id: String,
    api_token: SecretString,
    propagation_wait: Duration,
    transport: Arc<dyn DnsHttpTransport>,
    /// Tracks created record IDs keyed by `(fqdn, txt_value)` for clean deletion.
    record_ids: Arc<ArcSwap<HashMap<(String, String), String>>>,
}

impl fmt::Debug for CloudflareDnsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareDnsProvider")
            .field("api_base_url", &self.api_base_url)
            .field("zone_id", &self.zone_id)
            .field("api_token", &self.api_token)
            .field("propagation_wait", &self.propagation_wait)
            .finish()
    }
}

#[derive(Serialize)]
struct CloudflareCreateTxt<'a> {
    r#type: &'static str,
    name: &'a str,
    content: &'a str,
    ttl: u32,
}

#[derive(Deserialize)]
struct CloudflareCreateResponse {
    success: bool,
    result: Option<CloudflareRecordResult>,
}

#[derive(Deserialize)]
struct CloudflareRecordResult {
    id: String,
}

impl CloudflareDnsProvider {
    /// Validated constructor checking `zone_id` (`[A-Za-z0-9_-]+`) and redirect-disabled HTTPS transport (`NGN-SEC-040`, `NGN-SEC-062`).
    pub fn try_new(
        zone_id: impl Into<String>,
        api_token: SecretString,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Result<Self, AcmeError> {
        let zid = zone_id.into();
        validate_dns_provider_id("cloudflare", "zone_id", &zid)?;
        let api_base_url = "https://api.cloudflare.com/client/v4".to_owned();
        verify_transport_policy("cloudflare", transport.as_ref(), &api_base_url)?;
        Ok(Self {
            api_base_url,
            zone_id: zid,
            api_token,
            propagation_wait,
            transport,
            record_ids: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        })
    }

    /// Creates a Cloudflare DNS-01 provider targeting `zone_id` with a redacted `api_token`.
    #[must_use]
    pub fn new(
        zone_id: impl Into<String>,
        api_token: SecretString,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Self {
        Self {
            api_base_url: "https://api.cloudflare.com/client/v4".to_owned(),
            zone_id: zone_id.into(),
            api_token,
            propagation_wait,
            transport,
            record_ids: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        }
    }

    /// Validated override for the Cloudflare API base URL (`https://` + SSRF check, `NGN-SEC-040`).
    pub fn try_with_api_base_url(mut self, base_url: impl Into<String>) -> Result<Self, AcmeError> {
        let candidate = base_url.into().trim_end_matches('/').to_owned();
        let validated = validate_dns_provider_https_url(&candidate)?;
        self.api_base_url = validated;
        Ok(self)
    }

    /// Overrides the Cloudflare API base URL (validated at request dispatch time).
    #[must_use]
    pub fn with_api_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.api_base_url = base_url.into().trim_end_matches('/').to_owned();
        self
    }
}

impl Dns01Provider for CloudflareDnsProvider {
    fn provider_name(&self) -> &str {
        "cloudflare"
    }

    fn present_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move {
            verify_transport_policy("cloudflare", self.transport.as_ref(), &self.api_base_url)?;
            validate_dns_provider_id("cloudflare", "zone_id", &self.zone_id)?;
            let clean_fqdn = validate_acme_record_fqdn(record_fqdn)?;
            validate_dns01_txt_value("cloudflare", txt_value)?;

            let payload = CloudflareCreateTxt {
                r#type: "TXT",
                name: &clean_fqdn,
                content: txt_value,
                ttl: 60,
            };
            let req = DnsHttpRequest {
                method: "POST".to_owned(),
                url: format!("{}/zones/{}/dns_records", self.api_base_url, self.zone_id),
                bearer_token: Some(self.api_token.clone()),
                headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
                body: Some(serde_json::to_string(&payload)?),
                follow_redirects: false,
            };
            let rsp = self.transport.execute(req).await?;
            if !rsp.is_success() {
                return Err(AcmeError::DnsProvider {
                    provider: "cloudflare".to_owned(),
                    message: format!("create TXT failed with HTTP {}", rsp.status),
                });
            }
            let parsed: CloudflareCreateResponse = serde_json::from_str(&rsp.body)?;
            if !parsed.success {
                return Err(AcmeError::DnsProvider {
                    provider: "cloudflare".to_owned(),
                    message: "Cloudflare API returned `success: false`".to_owned(),
                });
            }
            if let Some(rec) = parsed.result {
                validate_dns_provider_id("cloudflare", "record_id", &rec.id)?;
                let key = (clean_fqdn, txt_value.to_owned());
                let rec_id = rec.id;
                self.record_ids.rcu(|cur| {
                    let mut next = (**cur).clone();
                    next.insert(key.clone(), rec_id.clone());
                    next
                });
            }
            Ok(())
        })
    }

    fn cleanup_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move {
            verify_transport_policy("cloudflare", self.transport.as_ref(), &self.api_base_url)?;
            validate_dns_provider_id("cloudflare", "zone_id", &self.zone_id)?;
            let clean_fqdn = validate_acme_record_fqdn(record_fqdn)?;
            validate_dns01_txt_value("cloudflare", txt_value)?;

            let key = (clean_fqdn, txt_value.to_owned());
            let record_id = self.record_ids.load().get(&key).cloned();
            if let Some(id) = record_id {
                validate_dns_provider_id("cloudflare", "record_id", &id)?;
                let req = DnsHttpRequest {
                    method: "DELETE".to_owned(),
                    url: format!(
                        "{}/zones/{}/dns_records/{}",
                        self.api_base_url, self.zone_id, id
                    ),
                    bearer_token: Some(self.api_token.clone()),
                    headers: Vec::new(),
                    body: None,
                    follow_redirects: false,
                };
                let rsp = self.transport.execute(req).await?;
                if !rsp.is_success() && rsp.status != 404 {
                    return Err(AcmeError::DnsProvider {
                        provider: "cloudflare".to_owned(),
                        message: format!("delete TXT failed with HTTP {}", rsp.status),
                    });
                }
                self.record_ids.rcu(|cur| {
                    let mut next = (**cur).clone();
                    next.remove(&key);
                    next
                });
            }
            Ok(())
        })
    }

    fn propagation_delay(&self) -> Duration {
        self.propagation_wait
    }
}

// ============================================================================
// 3. AWS Route53 ChangeResourceRecordSets DNS-01 Provider
// ============================================================================

/// Built-in AWS Route53 DNS-01 provider (`route53`).
pub struct Route53DnsProvider {
    endpoint_base_url: String,
    hosted_zone_id: String,
    auth_token: SecretString,
    propagation_wait: Duration,
    transport: Arc<dyn DnsHttpTransport>,
}

impl fmt::Debug for Route53DnsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Route53DnsProvider")
            .field("endpoint_base_url", &self.endpoint_base_url)
            .field("hosted_zone_id", &self.hosted_zone_id)
            .field("auth_token", &self.auth_token)
            .field("propagation_wait", &self.propagation_wait)
            .finish()
    }
}

impl Route53DnsProvider {
    /// Validated constructor checking `hosted_zone_id` (`[A-Za-z0-9_-]+`) and redirect-disabled HTTPS transport (`NGN-SEC-040`, `NGN-SEC-062`).
    pub fn try_new(
        hosted_zone_id: impl Into<String>,
        auth_token: SecretString,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Result<Self, AcmeError> {
        let hz = hosted_zone_id.into();
        validate_dns_provider_id("route53", "hosted_zone_id", &hz)?;
        let endpoint_base_url = "https://route53.amazonaws.com/2013-04-01".to_owned();
        verify_transport_policy("route53", transport.as_ref(), &endpoint_base_url)?;
        Ok(Self {
            endpoint_base_url,
            hosted_zone_id: hz,
            auth_token,
            propagation_wait,
            transport,
        })
    }

    /// Creates a Route53 DNS-01 provider for `hosted_zone_id`.
    #[must_use]
    pub fn new(
        hosted_zone_id: impl Into<String>,
        auth_token: SecretString,
        propagation_wait: Duration,
        transport: Arc<dyn DnsHttpTransport>,
    ) -> Self {
        Self {
            endpoint_base_url: "https://route53.amazonaws.com/2013-04-01".to_owned(),
            hosted_zone_id: hosted_zone_id.into(),
            auth_token,
            propagation_wait,
            transport,
        }
    }

    /// Validated override for the Route53 API endpoint URL (`https://` + SSRF check, `NGN-SEC-040`).
    pub fn try_with_endpoint_base_url(mut self, url: impl Into<String>) -> Result<Self, AcmeError> {
        let candidate = url.into().trim_end_matches('/').to_owned();
        let validated = validate_dns_provider_https_url(&candidate)?;
        self.endpoint_base_url = validated;
        Ok(self)
    }

    /// Overrides the Route53 API endpoint URL (validated at request dispatch time).
    #[must_use]
    pub fn with_endpoint_base_url(mut self, url: impl Into<String>) -> Self {
        self.endpoint_base_url = url.into().trim_end_matches('/').to_owned();
        self
    }

    async fn change_batch(
        &self,
        action: &str,
        record_fqdn: &str,
        txt_value: &str,
    ) -> Result<(), AcmeError> {
        verify_transport_policy("route53", self.transport.as_ref(), &self.endpoint_base_url)?;
        validate_dns_provider_id("route53", "hosted_zone_id", &self.hosted_zone_id)?;
        let clean_fqdn = validate_acme_record_fqdn(record_fqdn)?;
        validate_dns01_txt_value("route53", txt_value)?;

        let safe_action = escape_xml_text(action);
        let safe_fqdn = escape_xml_text(&clean_fqdn);
        let safe_txt = escape_xml_text(txt_value);

        let xml_body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\">\
             <ChangeBatch><Changes><Change><Action>{safe_action}</Action>\
             <ResourceRecordSet><Name>{safe_fqdn}.</Name><Type>TXT</Type><TTL>60</TTL>\
             <ResourceRecords><ResourceRecord><Value>\"{safe_txt}\"</Value></ResourceRecord></ResourceRecords>\
             </ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"
        );
        let req = DnsHttpRequest {
            method: "POST".to_owned(),
            url: format!(
                "{}/hostedzone/{}/rrset/",
                self.endpoint_base_url, self.hosted_zone_id
            ),
            bearer_token: Some(self.auth_token.clone()),
            headers: vec![("Content-Type".to_owned(), "application/xml".to_owned())],
            body: Some(xml_body),
            follow_redirects: false,
        };
        let rsp = self.transport.execute(req).await?;
        if !rsp.is_success() {
            return Err(AcmeError::DnsProvider {
                provider: "route53".to_owned(),
                message: format!("Route53 `{action}` failed with HTTP {}", rsp.status),
            });
        }
        Ok(())
    }
}

impl Dns01Provider for Route53DnsProvider {
    fn provider_name(&self) -> &str {
        "route53"
    }

    fn present_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move { self.change_batch("UPSERT", record_fqdn, txt_value).await })
    }

    fn cleanup_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move { self.change_batch("DELETE", record_fqdn, txt_value).await })
    }

    fn propagation_delay(&self) -> Duration {
        self.propagation_wait
    }
}

// ============================================================================
// 4. Lock-Free In-Memory DNS-01 Provider (Offline Tests & Conformance Harness)
// ============================================================================

/// Lock-free in-memory DNS-01 TXT registry backed by [`ArcSwap`] for deterministic offline unit
/// tests and local ACME conformance testing without external network access.
#[derive(Clone, Debug, Default)]
pub struct InMemoryDns01Provider {
    records: Arc<ArcSwap<HashMap<String, Vec<String>>>>,
    propagation_wait: Duration,
}

impl InMemoryDns01Provider {
    /// Creates an empty [`InMemoryDns01Provider`] with zero propagation sleep by default.
    #[must_use]
    pub fn new() -> Self {
        Self {
            records: Arc::new(ArcSwap::from_pointee(HashMap::new())),
            propagation_wait: Duration::ZERO,
        }
    }

    /// Configures a custom simulated propagation delay.
    #[must_use]
    pub const fn with_propagation_delay(mut self, delay: Duration) -> Self {
        self.propagation_wait = delay;
        self
    }

    /// Returns all currently provisioned TXT values for `record_fqdn`.
    #[must_use]
    pub fn lookup_txt(&self, record_fqdn: &str) -> Vec<String> {
        let key = normalize_sni_domain(record_fqdn);
        self.records.load().get(&key).cloned().unwrap_or_default()
    }

    /// Returns the count of distinct FQDNs currently holding TXT records.
    #[must_use]
    pub fn active_fqdn_count(&self) -> usize {
        self.records.load().len()
    }
}

impl Dns01Provider for InMemoryDns01Provider {
    fn provider_name(&self) -> &str {
        "memory"
    }

    fn present_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move {
            let key = validate_acme_record_fqdn(record_fqdn)?;
            validate_dns01_txt_value("memory", txt_value)?;
            let val = txt_value.to_owned();
            self.records.rcu(|cur| {
                let mut next = (**cur).clone();
                let list = next.entry(key.clone()).or_default();
                if !list.contains(&val) {
                    list.push(val.clone());
                }
                next
            });
            Ok(())
        })
    }

    fn cleanup_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        Box::pin(async move {
            let key = validate_acme_record_fqdn(record_fqdn)?;
            validate_dns01_txt_value("memory", txt_value)?;
            let val = txt_value.to_owned();
            self.records.rcu(|cur| {
                let mut next = (**cur).clone();
                let remove_entry = if let Some(list) = next.get_mut(&key) {
                    list.retain(|item| item != &val);
                    list.is_empty()
                } else {
                    false
                };
                if remove_entry {
                    next.remove(&key);
                }
                next
            });
            Ok(())
        })
    }

    fn propagation_delay(&self) -> Duration {
        self.propagation_wait
    }
}
