//! Tamper-evident hash-chained JSONL audit log (`admin-audit.jsonl`) for `nginora-admin`.

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::Mutex;

use crate::auth::ActorIdentity;
use crate::error::AdminError;
use crate::sha256;

/// Genesis hash anchoring entry sequence `1` of the tamper-evident audit chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Default maximum audit entries retained in memory for `GET /v1/audit`.
pub const DEFAULT_AUDIT_RING_CAPACITY: usize = 512;

/// Single immutable audit log line emitted before returning HTTP `2xx`/`4xx` on mutating endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Monotonic audit sequence number (`1`, `2`, ...).
    pub seq: u64,
    /// RFC 3339 UTC timestamp.
    pub ts: String,
    /// Authenticated caller identity (secrets never recorded).
    pub actor: ActorIdentity,
    /// HTTP method (`POST`, `PATCH`, `DELETE`).
    pub method: String,
    /// Request URI path (without secrets).
    pub path: String,
    /// HTTP status code returned to the caller.
    pub status: u16,
    /// Snapshot epoch prior to the operation.
    pub prev_epoch: u64,
    /// Snapshot epoch after the operation.
    pub new_epoch: u64,
    /// Human-readable summary of the mutation or failure.
    pub summary: String,
    /// SHA-256 hex digest of the preceding audit entry (or [`GENESIS_HASH`]).
    pub prev_hash: String,
    /// SHA-256 hex digest over `prev_hash` and the canonical fields of this entry.
    pub entry_hash: String,
}

impl AuditEntry {
    /// Computes the canonical SHA-256 digest binding this entry to `prev_hash`.
    #[must_use]
    pub fn compute_hash(&self) -> String {
        let payload = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.prev_hash,
            self.seq,
            self.ts,
            self.actor.transport,
            self.actor.uid.map_or_else(String::new, |u| u.to_string()),
            self.actor.gid.map_or_else(String::new, |g| g.to_string()),
            self.actor.subject.as_deref().unwrap_or(""),
            self.actor.role.as_str(),
            self.method,
            self.path,
            self.status,
            self.prev_epoch,
            self.new_epoch,
        );
        let full = format!("{payload}|{}", self.summary);
        sha256::digest_hex(full.as_bytes())
    }
}

/// Parameters required to record an audit event.
#[derive(Debug, Clone)]
pub struct AuditRecordInput {
    /// Caller identity.
    pub actor: ActorIdentity,
    /// HTTP method.
    pub method: String,
    /// Request path.
    pub path: String,
    /// Resulting HTTP status code.
    pub status: u16,
    /// Epoch before mutation.
    pub prev_epoch: u64,
    /// Epoch after mutation.
    pub new_epoch: u64,
    /// Safe redacted summary.
    pub summary: String,
}

/// Verification report returned by [`AuditLog::verify_entries`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerification {
    /// `true` iff every entry hash and predecessor link is cryptographically valid.
    pub valid: bool,
    /// Total entries checked.
    pub checked_entries: usize,
    /// First sequence number where tampering or breakage was detected, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_invalid_seq: Option<u64>,
    /// Latest valid tip hash.
    pub tip_hash: String,
}

#[derive(Debug)]
struct AuditLogInner {
    next_seq: u64,
    last_hash: String,
    entries: VecDeque<AuditEntry>,
    capacity: usize,
    file_path: Option<PathBuf>,
}

/// Thread-safe, tamper-evident JSONL audit logger with non-blocking file persistence.
#[derive(Debug, Clone)]
pub struct AuditLog {
    inner: Arc<Mutex<AuditLogInner>>,
}

impl AuditLog {
    /// Creates a new [`AuditLog`] optionally persisted to `file_path`.
    #[must_use]
    pub fn new(file_path: Option<PathBuf>) -> Self {
        Self::with_capacity(file_path, DEFAULT_AUDIT_RING_CAPACITY)
    }

    /// Creates a new [`AuditLog`] with an explicit in-memory ring capacity.
    #[must_use]
    pub fn with_capacity(file_path: Option<PathBuf>, capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(AuditLogInner {
                next_seq: 1,
                last_hash: GENESIS_HASH.to_owned(),
                entries: VecDeque::with_capacity(capacity.min(1024)),
                capacity: capacity.max(1),
                file_path,
            })),
        }
    }

    /// Records a hash-chained audit entry, flushing the JSONL line to disk via `spawn_blocking`
    /// (never blocking Tokio worker threads) BEFORE returning.
    pub async fn record(&self, input: AuditRecordInput) -> Result<AuditEntry, AdminError> {
        let mut guard = self.inner.lock().await;
        let ts = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

        let mut entry = AuditEntry {
            seq: guard.next_seq,
            ts,
            actor: input.actor,
            method: input.method,
            path: input.path,
            status: input.status,
            prev_epoch: input.prev_epoch,
            new_epoch: input.new_epoch,
            summary: input.summary,
            prev_hash: guard.last_hash.clone(),
            entry_hash: String::new(),
        };
        entry.entry_hash = entry.compute_hash();

        let serialized_line = serde_json::to_string(&entry).map_err(|err| {
            AdminError::internal(format!("failed to serialize audit entry: {err}"))
        })?;

        if let Some(path) = guard.file_path.clone() {
            tokio::task::spawn_blocking(move || append_audit_line(&path, &serialized_line))
                .await
                .map_err(|err| {
                    AdminError::internal(format!("audit log writer task failed: {err}"))
                })?
                .map_err(|err| {
                    AdminError::internal(format!("failed to write audit log entry: {err}"))
                })?;
        }

        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.last_hash = entry.entry_hash.clone();
        if guard.entries.len() >= guard.capacity {
            guard.entries.pop_front();
        }
        guard.entries.push_back(entry.clone());

        Ok(entry)
    }

    /// Returns a snapshot of recent in-memory audit entries (newest last) and chain verification.
    pub async fn recent(&self, limit: usize) -> (Vec<AuditEntry>, AuditVerification) {
        let guard = self.inner.lock().await;
        let all: Vec<AuditEntry> = guard.entries.iter().cloned().collect();
        let verification = Self::verify_entries(&all);
        let skip = all.len().saturating_sub(limit);
        let sliced = all.into_iter().skip(skip).collect();
        (sliced, verification)
    }

    /// Verifies cryptographic hash-chain integrity of an ordered slice of [`AuditEntry`] records.
    ///
    /// Supports both complete chains starting at [`GENESIS_HASH`] and truncated ring-buffer
    /// suffixes (where the first entry anchors the suffix via its own `prev_hash`).
    #[must_use]
    pub fn verify_entries(entries: &[AuditEntry]) -> AuditVerification {
        let mut expected_prev: Option<&str> = None;
        let mut tip_hash = GENESIS_HASH.to_owned();

        for entry in entries {
            if let Some(prev) = expected_prev
                && entry.prev_hash != prev
            {
                return AuditVerification {
                    valid: false,
                    checked_entries: entries.len(),
                    first_invalid_seq: Some(entry.seq),
                    tip_hash,
                };
            }
            if expected_prev.is_none() && entry.seq == 1 && entry.prev_hash != GENESIS_HASH {
                return AuditVerification {
                    valid: false,
                    checked_entries: entries.len(),
                    first_invalid_seq: Some(entry.seq),
                    tip_hash,
                };
            }
            let recomputed = entry.compute_hash();
            if recomputed != entry.entry_hash {
                return AuditVerification {
                    valid: false,
                    checked_entries: entries.len(),
                    first_invalid_seq: Some(entry.seq),
                    tip_hash,
                };
            }
            expected_prev = Some(entry.entry_hash.as_str());
            tip_hash = entry.entry_hash.clone();
        }

        AuditVerification {
            valid: true,
            checked_entries: entries.len(),
            first_invalid_seq: None,
            tip_hash,
        }
    }

    /// Parses and verifies a JSONL audit log file contents string.
    pub fn verify_jsonl_str(contents: &str) -> Result<AuditVerification, AdminError> {
        let mut entries = Vec::new();
        for (line_no, line) in contents.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(trimmed).map_err(|err| {
                AdminError::validation(
                    "NGN-E0422",
                    format!(
                        "malformed audit JSONL at line {}: {err}",
                        line_no.saturating_add(1)
                    ),
                    Vec::new(),
                )
            })?;
            entries.push(entry);
        }
        Ok(Self::verify_entries(&entries))
    }
}

fn append_audit_line(path: &Path, line: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path)?;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_data()?;
    Ok(())
}
