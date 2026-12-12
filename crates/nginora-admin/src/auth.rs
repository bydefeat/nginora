//! Authentication, constant-time Bearer token verification, UDS peer credential extraction,
//! mTLS identity handling, and RBAC enforcement (`viewer`, `operator`, `admin`).

use axum::http::HeaderMap;
use nginora_config::{AdminApiConfig, SecretString};
use serde::{Deserialize, Serialize};
use subtle::{Choice, ConstantTimeEq};

use crate::error::AdminError;
use crate::sha256;

/// RBAC role levels ordered from least to most privileged (`Viewer < Operator < Admin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Read-only inspection (`health`, `status`, `config`, `validate`, `diff`, `upstreams`, `waf`, `certs`, `routes/explain`, `metrics`, `audit`).
    Viewer,
    /// Operational live mutations (`upstreams` servers/drain/weight, `waf` bans/mode/reload, `certs` renew, `cache` purge).
    Operator,
    /// Full Control Plane privileges (`config/reload`, `config/rollback`, `certs/upload`, plus all operator and viewer endpoints).
    Admin,
}

impl Role {
    /// Returns `true` if `self` satisfies the minimum `required` RBAC role.
    #[must_use]
    pub const fn satisfies(self, required: Self) -> bool {
        (self as u8) >= (required as u8)
    }

    /// Stable lowercase role name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }
}

/// Configured Bearer token with an explicit RBAC role and human-readable label.
#[derive(Debug, Clone)]
pub struct BearerTokenSpec {
    /// Secret token value (redacted in `Debug`, zeroized on drop).
    pub token: SecretString,
    /// Assigned RBAC role.
    pub role: Role,
    /// Safe non-secret audit identifier (e.g., `"ci-deployer"`, `"prometheus-reader"`).
    pub label: String,
    /// Precomputed 32-byte SHA-256 digest of the secret for fixed-length constant-time matching.
    digest: [u8; 32],
}

impl BearerTokenSpec {
    /// Constructs a [`BearerTokenSpec`] and precomputes its fixed-length SHA-256 digest.
    #[must_use]
    pub fn new(token: SecretString, role: Role, label: impl Into<String>) -> Self {
        let digest = sha256::digest(token.expose().as_bytes());
        Self {
            token,
            role,
            label: label.into(),
            digest,
        }
    }

    /// Parses a token string from [`AdminApiConfig::bearer_tokens`].
    ///
    /// Supports optional role prefixes (`"viewer:<secret>"`, `"operator:<secret>"`,
    /// `"admin:<secret>"`); unprefixed tokens default to [`Role::Admin`].
    #[must_use]
    pub fn from_config_secret(secret: &SecretString, index: usize) -> Self {
        let raw = secret.expose();
        let (role, raw_token) = if let Some(rest) = raw.strip_prefix("viewer:") {
            (Role::Viewer, rest)
        } else if let Some(rest) = raw.strip_prefix("operator:") {
            (Role::Operator, rest)
        } else if let Some(rest) = raw.strip_prefix("admin:") {
            (Role::Admin, rest)
        } else {
            (Role::Admin, raw)
        };
        Self::new(SecretString::new(raw_token), role, format!("token-{index}"))
    }

    /// Performs a fixed-length constant-time comparison against `candidate_digest` and
    /// `candidate_bytes` using [`subtle::ConstantTimeEq`].
    #[must_use]
    pub fn matches_constant_time(
        &self,
        candidate_digest: &[u8; 32],
        candidate_bytes: &[u8],
    ) -> Choice {
        let digest_eq = self.digest.ct_eq(candidate_digest);
        let secret_bytes = self.token.expose().as_bytes();
        let len_eq = (secret_bytes.len() as u64).ct_eq(&(candidate_bytes.len() as u64));
        let mut bytes_eq = Choice::from(1u8);
        for (a, b) in secret_bytes.iter().zip(candidate_bytes.iter()) {
            bytes_eq &= a.ct_eq(b);
        }
        digest_eq & len_eq & bytes_eq
    }
}

/// Peer OS credential extracted from a Unix Domain Socket via `SO_PEERCRED` / `LOCAL_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnixPeerCredInfo {
    /// Peer effective user ID.
    pub uid: u32,
    /// Peer effective group ID.
    pub gid: u32,
    /// Optional peer process ID (available on Linux and macOS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
}

/// Verified mTLS client certificate identity attached by a TLS listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCertIdentity {
    /// Subject DN or Common Name extracted from the verified client certificate.
    pub subject: String,
    /// Assigned RBAC role mapped from certificate OU/CN policy.
    pub role: Role,
}

/// Connection-level transport context injected into each HTTP request via Axum extensions.
#[derive(Debug, Clone)]
pub enum ConnectionPeer {
    /// Local Unix Domain Socket connection with kernel-verified peer credentials.
    Unix(UnixPeerCredInfo),
    /// TCP connection (loopback or TLS-terminated) with optional verified mTLS client cert.
    Tcp {
        /// Remote socket address string.
        remote_addr: String,
        /// Optional verified mTLS client certificate identity.
        mtls_client: Option<ClientCertIdentity>,
    },
}

/// Authenticated caller identity recorded verbatim in `admin-audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorIdentity {
    /// Transport mechanism (`"uds"`, `"bearer"`, `"mtls"`, or `"loopback"`).
    pub transport: String,
    /// Peer Unix UID when authenticated over UDS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Peer Unix GID when authenticated over UDS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// Peer Unix PID when authenticated over UDS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    /// Safe non-secret principal label (token label, mTLS subject, or remote addr).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Effective RBAC role granted to this request.
    pub role: Role,
}

impl ActorIdentity {
    /// Returns a compact human-readable creator string for overlay metadata (never includes secrets).
    #[must_use]
    pub fn created_by_label(&self) -> String {
        if let Some(uid) = self.uid {
            return format!("uds:uid={uid}");
        }
        if let Some(subject) = &self.subject {
            return format!("{}:{subject}", self.transport);
        }
        self.transport.clone()
    }
}

/// Control Plane authentication & RBAC policy.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Registered Bearer tokens with roles.
    pub tokens: Vec<BearerTokenSpec>,
    /// Default RBAC role granted to authenticated Unix Domain Socket peers (when no Bearer token is presented).
    pub uds_default_role: Role,
    /// Optional explicit UID -> Role overrides for UDS callers.
    pub uds_uid_roles: Vec<(u32, Role)>,
    /// Whether unauthenticated loopback TCP requests (when no tokens and no mTLS are configured) are allowed.
    pub allow_unauthenticated_loopback: bool,
    /// Require mTLS client certificate when connecting over TCP.
    pub require_mtls: bool,
}

impl AuthConfig {
    /// Builds an [`AuthConfig`] from [`AdminApiConfig`].
    #[must_use]
    pub fn from_admin_config(cfg: &AdminApiConfig) -> Self {
        let tokens = cfg
            .bearer_tokens
            .iter()
            .enumerate()
            .map(|(idx, s)| BearerTokenSpec::from_config_secret(s, idx))
            .collect();
        Self {
            tokens,
            uds_default_role: Role::Admin,
            uds_uid_roles: Vec::new(),
            allow_unauthenticated_loopback: false,
            require_mtls: cfg.ssl_verify_client,
        }
    }

    /// Authenticates an incoming request from its connection peer context and HTTP headers,
    /// then enforces `required_role`.
    pub fn authenticate_and_authorize(
        &self,
        peer: Option<&ConnectionPeer>,
        headers: &HeaderMap,
        required_role: Role,
    ) -> Result<ActorIdentity, AdminError> {
        let actor = self.authenticate(peer, headers)?;
        if !actor.role.satisfies(required_role) {
            return Err(AdminError::forbidden(
                "NGN-E0403",
                format!(
                    "caller role '{}' lacks required role '{}'",
                    actor.role.as_str(),
                    required_role.as_str()
                ),
            ));
        }
        Ok(actor)
    }

    /// Authenticates a request without checking a specific role.
    pub fn authenticate(
        &self,
        peer: Option<&ConnectionPeer>,
        headers: &HeaderMap,
    ) -> Result<ActorIdentity, AdminError> {
        // 1. If an Authorization: Bearer header is present, ALWAYS validate it in constant time
        //    so a client presenting an explicit role-scoped token gets that exact role (or 401 on invalid token).
        if let Some(auth_val) = headers.get(axum::http::header::AUTHORIZATION) {
            let auth_str = auth_val
                .to_str()
                .map_err(|_| AdminError::unauthorized("invalid Authorization header encoding"))?;
            let token = auth_str
                .strip_prefix("Bearer ")
                .ok_or_else(|| AdminError::unauthorized("expected 'Bearer <token>' scheme"))?;
            return self.verify_bearer_token(token, peer);
        }

        // 2. Otherwise inspect connection peer identity (UDS peer credentials or verified mTLS cert).
        match peer {
            Some(ConnectionPeer::Unix(cred)) => {
                let role = self
                    .uds_uid_roles
                    .iter()
                    .find_map(|(uid, r)| if *uid == cred.uid { Some(*r) } else { None })
                    .unwrap_or(self.uds_default_role);
                Ok(ActorIdentity {
                    transport: "uds".to_owned(),
                    uid: Some(cred.uid),
                    gid: Some(cred.gid),
                    pid: cred.pid,
                    subject: None,
                    role,
                })
            }
            Some(ConnectionPeer::Tcp {
                remote_addr,
                mtls_client: Some(cert),
            }) => Ok(ActorIdentity {
                transport: "mtls".to_owned(),
                uid: None,
                gid: None,
                pid: None,
                subject: Some(format!("{} ({remote_addr})", cert.subject)),
                role: cert.role,
            }),
            Some(ConnectionPeer::Tcp {
                remote_addr,
                mtls_client: None,
            }) => {
                if self.require_mtls {
                    return Err(AdminError::unauthorized(
                        "mTLS client certificate or valid Bearer token required",
                    ));
                }
                if self.tokens.is_empty() && self.allow_unauthenticated_loopback {
                    return Ok(ActorIdentity {
                        transport: "loopback".to_owned(),
                        uid: None,
                        gid: None,
                        pid: None,
                        subject: Some(remote_addr.clone()),
                        role: Role::Admin,
                    });
                }
                Err(AdminError::unauthorized(
                    "missing Bearer token or client certificate",
                ))
            }
            None => {
                // In-process Router testing without a transport wrapper:
                // require Bearer tokens if configured; otherwise treat as local UDS test harness.
                if !self.tokens.is_empty() || self.require_mtls {
                    return Err(AdminError::unauthorized(
                        "missing Authorization Bearer token",
                    ));
                }
                Ok(ActorIdentity {
                    transport: "uds".to_owned(),
                    uid: Some(0),
                    gid: Some(0),
                    pid: None,
                    subject: Some("local".to_owned()),
                    role: self.uds_default_role,
                })
            }
        }
    }

    /// Scans EVERY configured token without short-circuiting using constant-time equality.
    fn verify_bearer_token(
        &self,
        candidate: &str,
        peer: Option<&ConnectionPeer>,
    ) -> Result<ActorIdentity, AdminError> {
        if self.tokens.is_empty() || candidate.is_empty() {
            return Err(AdminError::unauthorized("invalid Bearer token"));
        }

        let candidate_bytes = candidate.as_bytes();
        let candidate_digest = sha256::digest(candidate_bytes);

        let mut matched_idx: Option<usize> = None;
        let mut any_match = Choice::from(0u8);

        for (idx, spec) in self.tokens.iter().enumerate() {
            let eq = spec.matches_constant_time(&candidate_digest, candidate_bytes);
            if bool::from(eq) {
                matched_idx = Some(idx);
            }
            any_match |= eq;
        }

        if bool::from(any_match)
            && let Some(idx) = matched_idx
            && let Some(spec) = self.tokens.get(idx)
        {
            let (uid, gid, pid) = match peer {
                Some(ConnectionPeer::Unix(c)) => (Some(c.uid), Some(c.gid), c.pid),
                _ => (None, None, None),
            };
            return Ok(ActorIdentity {
                transport: "bearer".to_owned(),
                uid,
                gid,
                pid,
                subject: Some(spec.label.clone()),
                role: spec.role,
            });
        }

        Err(AdminError::unauthorized("invalid Bearer token"))
    }
}

/// Parses an HTTP `If-Match` header value (e.g. `"\"14\""`, `"14"`, or `"W/\"14\""`) into a snapshot epoch.
pub fn parse_if_match_epoch(headers: &HeaderMap) -> Result<Option<u64>, AdminError> {
    let Some(raw) = headers.get(axum::http::header::IF_MATCH) else {
        return Ok(None);
    };
    let s = raw
        .to_str()
        .map_err(|_| AdminError::bad_request("If-Match header must be valid ASCII"))?
        .trim();
    if s == "*" {
        return Ok(None);
    }
    let stripped = s.strip_prefix("W/").unwrap_or(s).trim();
    let unquoted = stripped
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(stripped)
        .trim();
    let epoch = unquoted.parse::<u64>().map_err(|_| {
        AdminError::bad_request(format!(
            "invalid If-Match epoch '{s}'; expected integer epoch such as \"14\""
        ))
    })?;
    Ok(Some(epoch))
}
