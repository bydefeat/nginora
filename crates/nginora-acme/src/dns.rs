//! Pluggable DNS-01 (`_acme-challenge.<domain>`) provider trait and built-in adapters
//! (`cloudflare`, `route53`, `webhook`, and `InMemoryDns01Provider`).
//!
//! Required for wildcard certificates (`*.example.com`) and firewalled deployments where ports
//! `80` and `443` are inaccessible from the public internet.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use nginora_config::SecretString;
use serde::{Deserialize, Serialize};

use crate::challenge::normalize_sni_domain;
use crate::error::AcmeError;

/// Boxed `Send` future alias used by dyn-compatible async traits in `nginora-acme`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Computes the canonical RFC 8555 §8.4 DNS-01 TXT record FQDN (`_acme-challenge.<base_domain>`).
///
/// Wildcard prefixes (`*.example.com`) are stripped per RFC 8555 §8.4 so both `*.example.com`
/// and `example.com` map to `_acme-challenge.example.com`.
pub fn dns01_record_fqdn(domain: &str) -> Result<String, AcmeError> {
    let normalized = normalize_sni_domain(domain);
    let base = normalized.strip_prefix("*.").unwrap_or(&normalized);
    if base.is_empty()
        || base.contains('*')
        || base.contains('/')
        || base.contains('\\')
        || !base.contains('.')
    {
        return Err(AcmeError::InvalidDomain {
            domain: domain.to_owned(),
            reason: "DNS-01 identifier must be a valid fully-qualified DNS name".to_owned(),
        });
    }
    Ok(format!("_acme-challenge.{base}"))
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
}

impl fmt::Debug for DnsHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsHttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("bearer_token", &self.bearer_token)
            .field("headers", &self.headers)
            .field("has_body", &self.body.is_some())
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
pub trait DnsHttpTransport: Send + Sync + 'static {
    /// Sends `request` and returns the status + body.
    fn execute(
        &self,
        request: DnsHttpRequest,
    ) -> BoxFuture<'static, Result<DnsHttpResponse, AcmeError>>;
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

/// Built-in generic HTTP `webhook` DNS-01 provider (`POST` create/delete TXT record with Bearer auth).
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
    /// Constructs a [`WebhookDnsProvider`] with optional redacted Bearer authentication.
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
        let payload = WebhookDnsPayload {
            action: action.to_owned(),
            fqdn: record_fqdn.to_owned(),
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

    /// Overrides the Cloudflare API base URL (used for local mock testing).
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
            let payload = CloudflareCreateTxt {
                r#type: "TXT",
                name: record_fqdn,
                content: txt_value,
                ttl: 60,
            };
            let req = DnsHttpRequest {
                method: "POST".to_owned(),
                url: format!("{}/zones/{}/dns_records", self.api_base_url, self.zone_id),
                bearer_token: Some(self.api_token.clone()),
                headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
                body: Some(serde_json::to_string(&payload)?),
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
                let key = (record_fqdn.to_owned(), txt_value.to_owned());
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
            let key = (record_fqdn.to_owned(), txt_value.to_owned());
            let record_id = self.record_ids.load().get(&key).cloned();
            if let Some(id) = record_id {
                let req = DnsHttpRequest {
                    method: "DELETE".to_owned(),
                    url: format!(
                        "{}/zones/{}/dns_records/{}",
                        self.api_base_url, self.zone_id, id
                    ),
                    bearer_token: Some(self.api_token.clone()),
                    headers: Vec::new(),
                    body: None,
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

    /// Overrides the Route53 API endpoint URL (used for local testing or signing proxies).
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
        let xml_body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\">\
             <ChangeBatch><Changes><Change><Action>{action}</Action>\
             <ResourceRecordSet><Name>{record_fqdn}.</Name><Type>TXT</Type><TTL>60</TTL>\
             <ResourceRecords><ResourceRecord><Value>\"{txt_value}\"</Value></ResourceRecord></ResourceRecords>\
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
        let key = normalize_sni_domain(record_fqdn);
        let val = txt_value.to_owned();
        self.records.rcu(|cur| {
            let mut next = (**cur).clone();
            let list = next.entry(key.clone()).or_default();
            if !list.contains(&val) {
                list.push(val.clone());
            }
            next
        });
        Box::pin(async { Ok(()) })
    }

    fn cleanup_txt_record<'a>(
        &'a self,
        record_fqdn: &'a str,
        txt_value: &'a str,
    ) -> BoxFuture<'a, Result<(), AcmeError>> {
        let key = normalize_sni_domain(record_fqdn);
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
        Box::pin(async { Ok(()) })
    }

    fn propagation_delay(&self) -> Duration {
        self.propagation_wait
    }
}
