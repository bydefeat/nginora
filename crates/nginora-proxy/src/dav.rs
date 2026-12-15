//! Pure-Rust WebDAV core (`dav_methods`, `create_full_put_path`, `dav_access`):
//! `PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`.
//!
//! Design & security invariants:
//! - `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/`panic!()`/unchecked indexing.
//! - All blocking filesystem operations run inside `tokio::task::spawn_blocking`.
//! - Strict canonical `doc_root` containment prevents directory traversal and symlink escapes.
//! - Atomic temp-file write + rename for `PUT` with configured `dav_access` Unix permissions.

use std::borrow::Cow;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::{Bytes, BytesMut};
use http::header::HeaderName;
use http::{HeaderValue, Method};
use nginora_config::{CompressionExtConfig, DavConfig, DavMethod, StaticFileConfig};
use pingora_error::{ErrorType, OrErr, Result as PingoraResult};
use pingora_proxy::Session;

use crate::htaccess::is_hidden_ht_path;
use crate::response::{CompiledResponsePolicy, LocalResponseWriter};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Maps an HTTP request [`Method`] to an enabled [`DavMethod`] if configured in `dav_methods`.
#[must_use]
pub fn method_allowed(method: &Method, dav: &DavConfig) -> Option<DavMethod> {
    if dav.methods.is_empty() {
        return None;
    }
    let candidate = match method.as_str() {
        "PUT" => DavMethod::Put,
        "DELETE" => DavMethod::Delete,
        "MKCOL" => DavMethod::Mkcol,
        "COPY" => DavMethod::Copy,
        "MOVE" => DavMethod::Move,
        _ => return None,
    };
    dav.methods.contains(&candidate).then_some(candidate)
}

/// Request context parameters for [`handle_dav_request`].
#[derive(Debug, Clone)]
pub struct DavServeParams<'a> {
    pub normalized_uri: &'a str,
    pub location_prefix: &'a str,
    pub static_cfg: &'a StaticFileConfig,
    pub dav_cfg: &'a DavConfig,
    pub htaccess_enabled: bool,
    pub max_body_size: u64,
    pub policy: &'a CompiledResponsePolicy,
    pub comp_ext: &'a CompressionExtConfig,
}

#[derive(Debug)]
struct ResolvedDavPath {
    canon_root: PathBuf,
    target_path: PathBuf,
}

/// Executes an enabled WebDAV method (`PUT`/`DELETE`/`MKCOL`/`COPY`/`MOVE`) and writes the
/// resulting HTTP response through [`LocalResponseWriter`].
pub async fn handle_dav_request<'a, F>(
    session: &mut Session,
    method: DavMethod,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    let Some(base_dir_str) = params
        .static_cfg
        .alias
        .as_deref()
        .or(params.static_cfg.root.as_deref())
    else {
        let sent = LocalResponseWriter::write_sanitized_error(
            session,
            404,
            false,
            params.policy,
            resolve_var,
        )
        .await?;
        return Ok((404, sent));
    };
    let is_alias = params.static_cfg.alias.is_some();

    if params.htaccess_enabled && is_hidden_ht_path(params.normalized_uri) {
        let sent = LocalResponseWriter::write_sanitized_error(
            session,
            403,
            false,
            params.policy,
            resolve_var,
        )
        .await?;
        return Ok((403, sent));
    }

    match method {
        DavMethod::Put => handle_put(session, base_dir_str, is_alias, params, resolve_var).await,
        DavMethod::Delete => {
            handle_delete(session, base_dir_str, is_alias, params, resolve_var).await
        }
        DavMethod::Mkcol => {
            handle_mkcol(session, base_dir_str, is_alias, params, resolve_var).await
        }
        DavMethod::Copy | DavMethod::Move => {
            handle_copy_or_move(
                session,
                method == DavMethod::Move,
                base_dir_str,
                is_alias,
                params,
                resolve_var,
            )
            .await
        }
    }
}

async fn handle_put<'a, F>(
    session: &mut Session,
    base_dir_str: &str,
    is_alias: bool,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    if params.normalized_uri.ends_with('/') {
        return emit_dav_error(session, 409, params, resolve_var).await;
    }

    let mut body = BytesMut::new();
    if let Some(buffered) = session.as_downstream().get_retry_buffer() {
        if params.max_body_size > 0 && (buffered.len() as u64) > params.max_body_size {
            return emit_dav_error(session, 413, params, resolve_var).await;
        }
        body.extend_from_slice(&buffered);
    } else {
        while let Some(chunk) = session.as_downstream_mut().read_request_body().await? {
            if params.max_body_size > 0
                && (body.len() as u64).saturating_add(chunk.len() as u64) > params.max_body_size
            {
                return emit_dav_error(session, 413, params, resolve_var).await;
            }
            body.extend_from_slice(&chunk);
        }
    }

    let base_owned = base_dir_str.to_owned();
    let uri_owned = params.normalized_uri.to_owned();
    let prefix_owned = params.location_prefix.to_owned();
    let create_full = params.dav_cfg.create_full_put_path;
    let access_mode = params.dav_cfg.access_mode;
    let payload = body.freeze();

    let status_res = tokio::task::spawn_blocking(move || {
        let resolved = resolve_dav_target(&base_owned, is_alias, &uri_owned, &prefix_owned)?;
        put_file_sync(&resolved, &payload, create_full, access_mode)
    })
    .await
    .or_err(ErrorType::InternalError, "WebDAV PUT blocking task failed")?;

    emit_dav_result(session, status_res, params, resolve_var).await
}

async fn handle_delete<'a, F>(
    session: &mut Session,
    base_dir_str: &str,
    is_alias: bool,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    let base_owned = base_dir_str.to_owned();
    let uri_owned = params.normalized_uri.to_owned();
    let prefix_owned = params.location_prefix.to_owned();

    let status_res = tokio::task::spawn_blocking(move || {
        let resolved = resolve_dav_target(&base_owned, is_alias, &uri_owned, &prefix_owned)?;
        delete_target_sync(&resolved)
    })
    .await
    .or_err(
        ErrorType::InternalError,
        "WebDAV DELETE blocking task failed",
    )?;

    emit_dav_result(session, status_res, params, resolve_var).await
}

async fn handle_mkcol<'a, F>(
    session: &mut Session,
    base_dir_str: &str,
    is_alias: bool,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    if let Some(buffered) = session.as_downstream().get_retry_buffer() {
        if !buffered.is_empty() {
            return emit_dav_error(session, 415, params, resolve_var).await;
        }
    } else if let Some(chunk) = session.as_downstream_mut().read_request_body().await?
        && !chunk.is_empty()
    {
        return emit_dav_error(session, 415, params, resolve_var).await;
    }

    let base_owned = base_dir_str.to_owned();
    let uri_owned = params.normalized_uri.to_owned();
    let prefix_owned = params.location_prefix.to_owned();
    let access_mode = params.dav_cfg.access_mode;

    let status_res = tokio::task::spawn_blocking(move || {
        let resolved = resolve_dav_target(&base_owned, is_alias, &uri_owned, &prefix_owned)?;
        mkcol_sync(&resolved, access_mode)
    })
    .await
    .or_err(
        ErrorType::InternalError,
        "WebDAV MKCOL blocking task failed",
    )?;

    emit_dav_result(session, status_res, params, resolve_var).await
}

async fn handle_copy_or_move<'a, F>(
    session: &mut Session,
    is_move: bool,
    base_dir_str: &str,
    is_alias: bool,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    let Some(raw_dest) = session
        .req_header()
        .headers
        .get("destination")
        .and_then(|v| v.to_str().ok())
    else {
        return emit_dav_error(session, 400, params, resolve_var).await;
    };
    let Some(dst_uri) = parse_destination_path(raw_dest) else {
        return emit_dav_error(session, 400, params, resolve_var).await;
    };
    if params.htaccess_enabled && is_hidden_ht_path(&dst_uri) {
        return emit_dav_error(session, 403, params, resolve_var).await;
    }

    let overwrite = session
        .req_header()
        .headers
        .get("overwrite")
        .and_then(|v| v.to_str().ok())
        .is_none_or(|v| !v.trim().eq_ignore_ascii_case("f"));

    let base_owned = base_dir_str.to_owned();
    let src_uri_owned = params.normalized_uri.to_owned();
    let prefix_owned = params.location_prefix.to_owned();
    let create_full = params.dav_cfg.create_full_put_path;
    let access_mode = params.dav_cfg.access_mode;

    let status_res = tokio::task::spawn_blocking(move || {
        let src = resolve_dav_target(&base_owned, is_alias, &src_uri_owned, &prefix_owned)?;
        let dst = resolve_dav_target(&base_owned, is_alias, &dst_uri, &prefix_owned)?;
        copy_or_move_sync(&src, &dst, is_move, overwrite, create_full, access_mode)
    })
    .await
    .or_err(
        ErrorType::InternalError,
        "WebDAV COPY/MOVE blocking task failed",
    )?;

    emit_dav_result(session, status_res, params, resolve_var).await
}

async fn emit_dav_result<'a, F>(
    session: &mut Session,
    status_res: Result<u16, u16>,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    match status_res {
        Ok(code @ (201 | 204)) => {
            let extra: Vec<(HeaderName, HeaderValue)> = Vec::new();
            let sent = LocalResponseWriter::write_buffered_with_ext(
                session,
                code,
                None,
                &extra,
                Bytes::new(),
                (params.policy, params.comp_ext),
                resolve_var,
            )
            .await?;
            Ok((code, sent))
        }
        Ok(other) => {
            let sent = LocalResponseWriter::write_buffered_with_ext(
                session,
                other,
                Some("text/plain; charset=utf-8"),
                &[],
                Bytes::new(),
                (params.policy, params.comp_ext),
                resolve_var,
            )
            .await?;
            Ok((other, sent))
        }
        Err(err_code) => emit_dav_error(session, err_code, params, resolve_var).await,
    }
}

async fn emit_dav_error<'a, F>(
    session: &mut Session,
    status: u16,
    params: &DavServeParams<'a>,
    resolve_var: &F,
) -> PingoraResult<(u16, usize)>
where
    F: Fn(&str) -> Option<Cow<'a, str>>,
{
    let sent = LocalResponseWriter::write_sanitized_error(
        session,
        status,
        false,
        params.policy,
        resolve_var,
    )
    .await?;
    Ok((status, sent))
}

fn resolve_dav_target(
    base_dir_str: &str,
    is_alias: bool,
    normalized_uri: &str,
    location_prefix: &str,
) -> Result<ResolvedDavPath, u16> {
    if normalized_uri.contains('\0') {
        return Err(400);
    }
    let canon_root = std::fs::canonicalize(base_dir_str).map_err(|_| 404_u16)?;
    let rel_raw = if is_alias && !location_prefix.is_empty() && !location_prefix.starts_with('~') {
        normalized_uri
            .strip_prefix(location_prefix)
            .unwrap_or(normalized_uri)
    } else {
        normalized_uri
    };
    let rel = rel_raw.trim_matches('/');
    if rel.is_empty() {
        return Ok(ResolvedDavPath {
            target_path: canon_root.clone(),
            canon_root,
        });
    }

    let mut cur = canon_root.clone();
    let mut comps = Vec::new();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(seg) => comps.push(seg.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return Err(403),
        }
    }
    let last_idx = comps.len().saturating_sub(1);
    for (idx, seg) in comps.into_iter().enumerate() {
        cur.push(seg);
        if idx < last_idx && cur.exists() {
            let canon = std::fs::canonicalize(&cur).map_err(|_| 403_u16)?;
            if !canon.starts_with(&canon_root) {
                return Err(403);
            }
            cur = canon;
        }
    }
    if cur.exists() {
        let canon = std::fs::canonicalize(&cur).map_err(|_| 403_u16)?;
        if !canon.starts_with(&canon_root) {
            return Err(403);
        }
        cur = canon;
    } else if let Some(parent) = cur.parent()
        && parent.exists()
    {
        let canon_p = std::fs::canonicalize(parent).map_err(|_| 403_u16)?;
        if !canon_p.starts_with(&canon_root) {
            return Err(403);
        }
    }
    Ok(ResolvedDavPath {
        canon_root,
        target_path: cur,
    })
}

fn put_file_sync(
    resolved: &ResolvedDavPath,
    payload: &[u8],
    create_full: bool,
    access_mode: u32,
) -> Result<u16, u16> {
    if resolved.target_path == resolved.canon_root || resolved.target_path.is_dir() {
        return Err(409);
    }
    let Some(parent) = resolved.target_path.parent() else {
        return Err(403);
    };
    if !parent.exists() {
        if !create_full {
            return Err(409);
        }
        std::fs::create_dir_all(parent).map_err(|_| 500_u16)?;
        let canon_p = std::fs::canonicalize(parent).map_err(|_| 403_u16)?;
        if !canon_p.starts_with(&resolved.canon_root) {
            return Err(403);
        }
    } else if !parent.is_dir() {
        return Err(409);
    }

    let existed = resolved.target_path.exists();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = resolved
        .target_path
        .file_name()
        .map_or_else(|| "upload".to_owned(), |n| n.to_string_lossy().into_owned());
    let tmp_path = parent.join(format!(".nginora-dav-{}-{seq}.tmp", file_name));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(payload)?;
        f.sync_all()?;
        apply_unix_mode(&tmp_path, access_mode)?;
        std::fs::rename(&tmp_path, &resolved.target_path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(500);
    }
    Ok(if existed { 204 } else { 201 })
}

fn delete_target_sync(resolved: &ResolvedDavPath) -> Result<u16, u16> {
    if resolved.target_path == resolved.canon_root {
        return Err(403);
    }
    let Ok(meta) = std::fs::symlink_metadata(&resolved.target_path) else {
        return Err(404);
    };
    if meta.is_dir() {
        std::fs::remove_dir_all(&resolved.target_path).map_err(|_| 500_u16)?;
    } else {
        std::fs::remove_file(&resolved.target_path).map_err(|_| 500_u16)?;
    }
    Ok(204)
}

fn mkcol_sync(resolved: &ResolvedDavPath, access_mode: u32) -> Result<u16, u16> {
    if resolved.target_path.exists() {
        return Err(405);
    }
    let Some(parent) = resolved.target_path.parent() else {
        return Err(403);
    };
    if !parent.is_dir() {
        return Err(409);
    }
    std::fs::create_dir(&resolved.target_path).map_err(|_| 500_u16)?;
    let dir_mode = access_mode | ((access_mode & 0o444) >> 2) | 0o100;
    let _ = apply_unix_mode(&resolved.target_path, dir_mode);
    Ok(201)
}

fn copy_or_move_sync(
    src: &ResolvedDavPath,
    dst: &ResolvedDavPath,
    is_move: bool,
    overwrite: bool,
    create_full: bool,
    access_mode: u32,
) -> Result<u16, u16> {
    if !src.target_path.exists() {
        return Err(404);
    }
    if src.target_path == dst.target_path || dst.target_path == dst.canon_root {
        return Err(403);
    }
    if dst.target_path.starts_with(&src.target_path) {
        return Err(403);
    }
    let dst_existed = dst.target_path.exists();
    if dst_existed && !overwrite {
        return Err(412);
    }
    let Some(dst_parent) = dst.target_path.parent() else {
        return Err(403);
    };
    if !dst_parent.exists() {
        if !create_full {
            return Err(409);
        }
        std::fs::create_dir_all(dst_parent).map_err(|_| 500_u16)?;
    }

    if dst_existed {
        if dst.target_path.is_dir() {
            std::fs::remove_dir_all(&dst.target_path).map_err(|_| 500_u16)?;
        } else {
            std::fs::remove_file(&dst.target_path).map_err(|_| 500_u16)?;
        }
    }

    if is_move && std::fs::rename(&src.target_path, &dst.target_path).is_ok() {
        return Ok(if dst_existed { 204 } else { 201 });
    }

    if src.target_path.is_dir() {
        copy_dir_recursive(&src.target_path, &dst.target_path, access_mode).map_err(|_| 500_u16)?;
        if is_move {
            std::fs::remove_dir_all(&src.target_path).map_err(|_| 500_u16)?;
        }
    } else {
        std::fs::copy(&src.target_path, &dst.target_path).map_err(|_| 500_u16)?;
        let _ = apply_unix_mode(&dst.target_path, access_mode);
        if is_move {
            std::fs::remove_file(&src.target_path).map_err(|_| 500_u16)?;
        }
    }
    Ok(if dst_existed { 204 } else { 201 })
}

fn copy_dir_recursive(src: &Path, dst: &Path, access_mode: u32) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    let dir_mode = access_mode | ((access_mode & 0o444) >> 2) | 0o100;
    apply_unix_mode(dst, dir_mode)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let src_p = entry.path();
        let dst_p = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&src_p, &dst_p, access_mode)?;
        } else {
            std::fs::copy(&src_p, &dst_p)?;
            apply_unix_mode(&dst_p, access_mode)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn apply_unix_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn apply_unix_mode(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

fn parse_destination_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_and_query = if let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(slash) => rest.get(slash..)?,
            None => "/",
        }
    } else if trimmed.starts_with('/') {
        trimmed
    } else {
        return None;
    };
    let path_only = path_and_query.split('?').next().unwrap_or(path_and_query);
    let mut normalized = String::from("/");
    for seg in path_only.split('/').filter(|s| !s.is_empty()) {
        if seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\0') {
            return None;
        }
        if normalized.len() > 1 {
            normalized.push('/');
        }
        normalized.push_str(seg);
    }
    Some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "nginora_dav_test_{}_{}",
                std::process::id(),
                seq
            ));
            fs::create_dir_all(&p)?;
            Ok(Self(p))
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn put_mkcol_copy_move_delete_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TestDir::new()?;
        let root_str = dir.path().to_string_lossy().into_owned();

        // MKCOL /docs -> 201, duplicate -> 405
        let docs =
            resolve_dav_target(&root_str, false, "/docs", "/").map_err(|c| format!("err {c}"))?;
        assert_eq!(
            mkcol_sync(&docs, 0o640).map_err(|c| format!("err {c}"))?,
            201
        );
        assert_eq!(mkcol_sync(&docs, 0o640), Err(405));

        // PUT without create_full_put_path in missing subdir -> 409; with true -> 201, overwrite -> 204
        let nested = resolve_dav_target(&root_str, false, "/docs/sub/note.txt", "/")
            .map_err(|c| format!("err {c}"))?;
        assert_eq!(put_file_sync(&nested, b"v1", false, 0o644), Err(409));
        assert_eq!(
            put_file_sync(&nested, b"v1", true, 0o644).map_err(|c| format!("err {c}"))?,
            201
        );
        assert_eq!(
            put_file_sync(&nested, b"v2", true, 0o644).map_err(|c| format!("err {c}"))?,
            204
        );
        assert_eq!(fs::read(&nested.target_path)?, b"v2");

        // COPY + Overwrite: F -> 412, Overwrite: T -> 204
        let copy_dst = resolve_dav_target(&root_str, false, "/docs/note-copy.txt", "/")
            .map_err(|c| format!("err {c}"))?;
        assert_eq!(
            copy_or_move_sync(&nested, &copy_dst, false, false, true, 0o644)
                .map_err(|c| format!("err {c}"))?,
            201
        );
        assert_eq!(
            copy_or_move_sync(&nested, &copy_dst, false, false, true, 0o644),
            Err(412)
        );
        assert_eq!(
            copy_or_move_sync(&nested, &copy_dst, false, true, true, 0o644)
                .map_err(|c| format!("err {c}"))?,
            204
        );

        // MOVE -> 201 & DELETE -> 204
        let moved = resolve_dav_target(&root_str, false, "/docs/moved.txt", "/")
            .map_err(|c| format!("err {c}"))?;
        assert_eq!(
            copy_or_move_sync(&copy_dst, &moved, true, true, true, 0o644)
                .map_err(|c| format!("err {c}"))?,
            201
        );
        assert!(!copy_dst.target_path.exists());
        assert_eq!(
            delete_target_sync(&moved).map_err(|c| format!("err {c}"))?,
            204
        );
        assert_eq!(delete_target_sync(&moved), Err(404));
        Ok(())
    }

    #[test]
    fn destination_and_traversal_reject_parent_escape() {
        assert_eq!(
            parse_destination_path("https://example.com/a/b?x=1"),
            Some("/a/b".to_owned())
        );
        assert_eq!(
            parse_destination_path("https://example.com/a/../etc/passwd"),
            None
        );
        assert_eq!(
            resolve_dav_target("/tmp", false, "/../etc/passwd", "/").err(),
            Some(403)
        );
    }
}
