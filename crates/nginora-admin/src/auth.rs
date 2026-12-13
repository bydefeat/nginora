//! Authentication, fixed-length constant-time Bearer token verification, UDS peer credential
//! extraction, mTLS X.509 peer identity mapping, and RBAC enforcement (`viewer`, `operator`, `admin`).

use axum::http::HeaderMap;
use nginora_config::{AdminApiConfig, SecretString};
use serde::{Deserialize, Serialize};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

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
#[derive(Clone)]
pub struct BearerTokenSpec {
    /// Secret token value (redacted in `Debug`, zeroized on drop).
    pub token: SecretString,
    /// Assigned RBAC role.
    pub role: Role,
    /// Safe non-secret audit identifier (e.g., `"ci-deployer"`, `"prometheus-reader"`).
    pub label: String,
    /// Precomputed 32-byte SHA-256 digest of the secret for fixed-length constant-time matching.
    digest: [u8; 32],
    /// `false` if the configured token was empty/whitespace (rejected fail-closed).
    non_empty: bool,
}

impl Drop for BearerTokenSpec {
    fn drop(&mut self) {
        self.digest.zeroize();
    }
}

impl std::fmt::Debug for BearerTokenSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BearerTokenSpec")
            .field("token", &self.token)
            .field("role", &self.role)
            .field("label", &self.label)
            .finish()
    }
}

impl BearerTokenSpec {
    /// Constructs a [`BearerTokenSpec`] and precomputes its fixed-length 32-byte SHA-256 digest.
    #[must_use]
    pub fn new(token: SecretString, role: Role, label: impl Into<String>) -> Self {
        let exposed = token.expose();
        let non_empty =
            !exposed.is_empty() && !exposed.chars().any(|c| c.is_whitespace() || c.is_control());
        let digest = sha256::digest(exposed.as_bytes());
        Self {
            token,
            role,
            label: label.into(),
            digest,
            non_empty,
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
        let owned = Zeroizing::new(raw_token.to_owned());
        Self::new(
            SecretString::new(owned.as_str()),
            role,
            format!("token-{index}"),
        )
    }

    /// Compares ONLY fixed-length 32-byte SHA-256 digests in constant time (`NGN-SEC-052`),
    /// leaking zero information about configured token length.
    #[must_use]
    pub fn matches_constant_time(&self, candidate_digest: &[u8; 32]) -> Choice {
        let valid_choice = Choice::from(u8::from(self.non_empty));
        self.digest.ct_eq(candidate_digest) & valid_choice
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

/// Verified mTLS client certificate identity extracted strictly from a post-handshake TLS stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCertIdentity {
    /// Subject DN or Common Name extracted from the verified client certificate.
    pub subject: String,
    /// Assigned RBAC role mapped from certificate OU/CN policy.
    pub role: Role,
}

impl ClientCertIdentity {
    /// Maps an X.509 Subject summary and optional Organizational Unit (`OU`) to [`Role`].
    #[must_use]
    pub fn from_verified_subject(
        subject: String,
        organizational_unit: Option<&str>,
        default_role: Role,
    ) -> Self {
        let role = match organizational_unit.map(|s| s.trim().to_ascii_lowercase()) {
            Some(ou) if ou == "viewer" || ou == "viewers" => Role::Viewer,
            Some(ou) if ou == "operator" || ou == "operators" => Role::Operator,
            Some(ou) if ou == "admin" || ou == "admins" => Role::Admin,
            _ => infer_role_from_subject_dn(&subject).unwrap_or(default_role),
        };
        Self { subject, role }
    }
}

fn infer_role_from_subject_dn(subject: &str) -> Option<Role> {
    for part in subject.split(',') {
        let trimmed = part.trim();
        if let Some(ou) = trimmed
            .strip_prefix("OU=")
            .or_else(|| trimmed.strip_prefix("ou="))
        {
            let lower = ou.trim().to_ascii_lowercase();
            if lower == "viewer" || lower == "viewers" {
                return Some(Role::Viewer);
            }
            if lower == "operator" || lower == "operators" {
                return Some(Role::Operator);
            }
            if lower == "admin" || lower == "admins" {
                return Some(Role::Admin);
            }
        }
    }
    None
}

/// Connection-level transport context injected into each HTTP request via Axum extensions.
#[derive(Debug, Clone)]
pub enum ConnectionPeer {
    /// Local Unix Domain Socket connection with kernel-verified peer credentials.
    Unix(UnixPeerCredInfo),
    /// TCP connection (loopback or TLS-terminated) with optional verified post-handshake mTLS client cert.
    Tcp {
        /// Remote socket address string.
        remote_addr: String,
        /// Optional verified post-handshake mTLS client certificate identity.
        mtls_client: Option<ClientCertIdentity>,
    },
}

/// Authenticated caller identity recorded verbatim in `admin-audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorIdentity {
    /// Transport mechanism (`"uds"`, `"bearer"`, `"mtls"`, `"loopback"`, or `"signal"`).
    pub transport: String,
    /// Peer Unix UID when authenticated over UDS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Peer Unix GID when authenticated over UDS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// Peer Unix PID when authenticated over UDS or POSIX signal.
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

    /// Constructs a local POSIX signal actor (`SIGHUP` / `SIGUSR2`) for unified audit logging.
    #[must_use]
    pub fn local_signal(signal_name: &str) -> Self {
        Self {
            transport: "signal".to_owned(),
            uid: None,
            gid: None,
            pid: i32::try_from(std::process::id()).ok(),
            subject: Some(signal_name.to_owned()),
            role: Role::Admin,
        }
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
    /// Default role granted to CA-verified mTLS client certificates without an `OU=` role claim.
    pub mtls_default_role: Role,
    /// Optional explicit Subject DN -> Role overrides for mTLS client certificates.
    pub mtls_subject_roles: Vec<(String, Role)>,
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
            mtls_default_role: Role::Admin,
            mtls_subject_roles: Vec::new(),
        }
    }

    /// Resolves the effective [`Role`] for a verified mTLS certificate subject/OU.
    #[must_use]
    pub fn resolve_mtls_identity(
        &self,
        subject: String,
        organizational_unit: Option<&str>,
    ) -> ClientCertIdentity {
        if let Some((_, explicit_role)) = self
            .mtls_subject_roles
            .iter()
            .find(|(pat, _)| pat == &subject)
        {
            return ClientCertIdentity {
                subject,
                role: *explicit_role,
            };
        }
        ClientCertIdentity::from_verified_subject(
            subject,
            organizational_unit,
            self.mtls_default_role,
        )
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
    ///
    /// Fails closed (`401 Unauthorized`) whenever `peer` is `None` and no valid Bearer token
    /// is presented (`NGN-SEC-052`).
    pub fn authenticate(
        &self,
        peer: Option<&ConnectionPeer>,
        headers: &HeaderMap,
    ) -> Result<ActorIdentity, AdminError> {
        // 1. If an Authorization: Bearer header is present, ALWAYS validate it in constant time.
        if let Some(auth_val) = headers.get(axum::http::header::AUTHORIZATION) {
            let auth_str = auth_val
                .to_str()
                .map_err(|_| AdminError::unauthorized("invalid Authorization header encoding"))?;
            let token = auth_str
                .strip_prefix("Bearer ")
                .ok_or_else(|| AdminError::unauthorized("expected 'Bearer <token>' scheme"))?;
            return self.verify_bearer_token(token, peer);
        }

        // 2. Otherwise inspect verified transport peer identity (UDS peer credentials or mTLS cert).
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
                if self.tokens.is_empty()
                    && self.allow_unauthenticated_loopback
                    && remote_addr
                        .parse::<std::net::SocketAddr>()
                        .is_ok_and(|sa| sa.ip().is_loopback())
                {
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
            None => Err(AdminError::unauthorized(
                "missing transport peer credentials and Authorization Bearer token",
            )),
        }
    }

    /// Scans EVERY configured token without branching or short-circuiting, using fixed 32-byte
    /// SHA-256 digests and [`subtle::ConditionallySelectable`] (`NGN-SEC-052`).
    fn verify_bearer_token(
        &self,
        candidate: &str,
        peer: Option<&ConnectionPeer>,
    ) -> Result<ActorIdentity, AdminError> {
        if self.tokens.is_empty() || candidate.is_empty() {
            return Err(AdminError::unauthorized("invalid Bearer token"));
        }

        let mut candidate_digest = sha256::digest(candidate.as_bytes());
        let mut matched_idx: u64 = 0;
        let mut any_match = Choice::from(0u8);

        for (idx, spec) in self.tokens.iter().enumerate() {
            let eq = spec.matches_constant_time(&candidate_digest);
            let idx_u64 = u64::try_from(idx).unwrap_or(0);
            matched_idx = u64::conditional_select(&matched_idx, &idx_u64, eq);
            any_match |= eq;
        }
        candidate_digest.zeroize();

        if bool::from(any_match)
            && let Ok(slot) = usize::try_from(matched_idx)
            && let Some(spec) = self.tokens.get(slot)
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
