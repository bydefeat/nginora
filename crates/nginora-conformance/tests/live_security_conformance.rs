#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Live-wire Data Plane security conformance tests executing real `nginora` daemon child processes
//! over TCP and TLS loopback sockets (`NGN-SEC-002`, `003`, `005`, `007`, `009`, `010`, `036`, `074`).

use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use nginora_conformance::{
    CaseRequest, ConformanceError, MockUpstreamSpec, RunningMockUpstream, RunningNginoraProcess,
    UpstreamMode, UpstreamProtocol, allocate_ephemeral_loopback_addr, ensure_nginora_binary,
    is_binary_fresh, send_raw_http1,
};
use tempfile::TempDir;

fn fail(case_id: &str, detail: impl Into<String>) -> ConformanceError {
    ConformanceError::AssertionFailed {
        suite: "live_security_conformance".to_owned(),
        case_id: case_id.to_owned(),
        detail: detail.into(),
    }
}

fn resolve_openssl_bin() -> PathBuf {
    let brew = Path::new("/opt/homebrew/opt/openssl@3/bin/openssl");
    if brew.is_file() {
        return brew.to_path_buf();
    }
    PathBuf::from("openssl")
}

fn generate_ca_and_leaf_certs(
    dir: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf, PathBuf), ConformanceError> {
    #[cfg(unix)]
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;

    let openssl = resolve_openssl_bin();
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.pem");
    let ca_out = Command::new(&openssl)
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=Nginora Test Root CA",
            "-keyout",
        ])
        .arg(&ca_key)
        .arg("-out")
        .arg(&ca_cert)
        .output()
        .map_err(|e| ConformanceError::Process(format!("failed to invoke openssl for CA: {e}")))?;
    if !ca_out.status.success() {
        return Err(ConformanceError::Process(format!(
            "openssl CA generation failed: {}",
            String::from_utf8_lossy(&ca_out.stderr)
        )));
    }
    #[cfg(unix)]
    std::fs::set_permissions(&ca_key, std::fs::Permissions::from_mode(0o600))?;

    let make_leaf = |stem: &str, dns_name: &str| -> Result<(PathBuf, PathBuf), ConformanceError> {
        let key = dir.join(format!("{stem}.key"));
        let csr = dir.join(format!("{stem}.csr"));
        let cert = dir.join(format!("{stem}.pem"));
        let ext = dir.join(format!("{stem}.ext"));
        std::fs::write(
            &ext,
            format!(
                "subjectAltName=DNS:{dns_name}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
            ),
        )?;

        let csr_out = Command::new(&openssl)
            .args(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj"])
            .arg(format!("/CN={dns_name}"))
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&csr)
            .output()
            .map_err(|e| ConformanceError::Process(format!("openssl CSR failed: {e}")))?;
        if !csr_out.status.success() {
            return Err(ConformanceError::Process(format!(
                "openssl CSR generation failed: {}",
                String::from_utf8_lossy(&csr_out.stderr)
            )));
        }
        #[cfg(unix)]
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;

        let sign_out = Command::new(&openssl)
            .args(["x509", "-req", "-days", "2", "-CAcreateserial", "-in"])
            .arg(&csr)
            .arg("-CA")
            .arg(&ca_cert)
            .arg("-CAkey")
            .arg(&ca_key)
            .arg("-out")
            .arg(&cert)
            .arg("-extfile")
            .arg(&ext)
            .output()
            .map_err(|e| ConformanceError::Process(format!("openssl sign failed: {e}")))?;
        if !sign_out.status.success() {
            return Err(ConformanceError::Process(format!(
                "openssl leaf signing failed: {}",
                String::from_utf8_lossy(&sign_out.stderr)
            )));
        }
        Ok((cert, key))
    };

    let (pub_cert, pub_key) = make_leaf("public", "public.example.test")?;
    let (mtls_cert, mtls_key) = make_leaf("mtls", "mtls.example.test")?;
    Ok((ca_cert, pub_cert, pub_key, mtls_cert, mtls_key))
}

#[test]
fn ensure_nginora_binary_detects_stale_mtime_and_verifies_fresh_build()
-> Result<(), ConformanceError> {
    // 1. Synthetic workspace tree: verify `is_binary_fresh` flags older binary against newer `.rs` file (`NGN-SEC-074`)
    let tmp = TempDir::new()?;
    let root = tmp.path();
    let crate_src = root.join("crates/demo/src");
    std::fs::create_dir_all(&crate_src)?;
    std::fs::write(root.join("Cargo.toml"), "[workspace]\n")?;
    let rs_file = crate_src.join("lib.rs");
    std::fs::write(&rs_file, "pub fn v1() {}\n")?;

    let fake_bin = root.join("fake-nginora");
    std::fs::write(&fake_bin, "binary-bytes")?;

    let now = SystemTime::now();
    let older = now.checked_sub(Duration::from_secs(30)).unwrap_or(now);
    let newer = now.checked_add(Duration::from_secs(30)).unwrap_or(now);

    let bin_f = std::fs::OpenOptions::new().write(true).open(&fake_bin)?;
    bin_f.set_times(std::fs::FileTimes::new().set_modified(older))?;
    drop(bin_f);

    let src_f = std::fs::OpenOptions::new().write(true).open(&rs_file)?;
    src_f.set_times(std::fs::FileTimes::new().set_modified(newer))?;
    drop(src_f);

    if is_binary_fresh(&fake_bin, root) {
        return Err(fail(
            "NGN-SEC-074-stale-detect",
            "expected is_binary_fresh to return false when .rs source is newer than binary",
        ));
    }

    let bin_f2 = std::fs::OpenOptions::new().write(true).open(&fake_bin)?;
    bin_f2.set_times(std::fs::FileTimes::new().set_modified(newer))?;
    drop(bin_f2);
    if !is_binary_fresh(&fake_bin, root) {
        return Err(fail(
            "NGN-SEC-074-fresh-detect",
            "expected is_binary_fresh to return true when binary mtime >= newest source mtime",
        ));
    }

    // 2. Verify live `ensure_nginora_binary()` resolves a fresh executable passing `-v`
    let ngn = ensure_nginora_binary()?;
    let out = Command::new(&ngn)
        .arg("-v")
        .output()
        .map_err(|e| ConformanceError::Process(format!("failed to run `nginora -v`: {e}")))?;
    if !out.status.success() {
        return Err(fail("NGN-SEC-074-version", "`nginora -v` exited non-zero"));
    }
    Ok(())
}

#[tokio::test]
async fn live_tls_sni_host_mismatch_returns_421_misdirected_request() -> Result<(), ConformanceError>
{
    let ngn_bin = ensure_nginora_binary()?;
    let cert_dir = TempDir::new()?;
    let (ca_cert, pub_cert, pub_key, mtls_cert, mtls_key) =
        generate_ca_and_leaf_certs(cert_dir.path())?;

    let up_public = RunningMockUpstream::spawn(
        "public_up".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("public-ok".to_owned()),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_mtls = RunningMockUpstream::spawn(
        "mtls_up".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("mtls-secret".to_owned()),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let tls_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"worker_processes 1;
events {{ worker_connections 512; }}

http {{
    server {{
        listen {tls_addr} ssl default_server;
        server_name public.example.test;
        ssl_certificate {};
        ssl_certificate_key {};
        ssl_verify_client off;

        location / {{
            proxy_pass http://{};
        }}
    }}

    server {{
        listen {tls_addr} ssl;
        server_name mtls.example.test;
        ssl_certificate {};
        ssl_certificate_key {};
        ssl_client_certificate {};
        ssl_verify_client on;

        location / {{
            proxy_pass http://{};
        }}
    }}
}}
"#,
        pub_cert.display(),
        pub_key.display(),
        up_public.addr,
        mtls_cert.display(),
        mtls_key.display(),
        ca_cert.display(),
        up_mtls.addr,
    );

    let proc = RunningNginoraProcess::start(
        &ngn_bin,
        "sec-421-sni-host",
        &conf,
        tls_addr,
        &BTreeMap::new(),
    )
    .await?;

    let ca_pem = std::fs::read(&ca_cert)?;
    let root_cert = reqwest::Certificate::from_pem(&ca_pem)
        .map_err(|e| ConformanceError::Protocol(format!("invalid CA PEM: {e}")))?;

    let client = reqwest::Client::builder()
        .no_proxy()
        .http1_only()
        .add_root_certificate(root_cert)
        .resolve("public.example.test", tls_addr)
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(|e| ConformanceError::Protocol(format!("reqwest client build failed: {e}")))?;

    let base_url = format!("https://public.example.test:{}/check", tls_addr.port());

    // 1. Matching SNI (`public.example.test`) + matching Host (`public.example.test`) -> 200 OK
    let ok_resp = client
        .get(&base_url)
        .send()
        .await
        .map_err(|e| ConformanceError::Protocol(format!("HTTPS public request failed: {e}")))?;
    if ok_resp.status().as_u16() != 200 {
        return Err(fail(
            "NGN-SEC-036-public-200",
            format!("expected 200 on public TLS vhost, got {}", ok_resp.status()),
        ));
    }

    // 2. TLS handshake on `public.example.test` (`ssl_verify_client off`) coalesced with
    //    `Host: mtls.example.test` (`ssl_verify_client on`) MUST be rejected with 421!
    let misdirected = client
        .get(&base_url)
        .header(http::header::HOST, "mtls.example.test")
        .send()
        .await
        .map_err(|e| ConformanceError::Protocol(format!("HTTPS 421 probe failed: {e}")))?;
    if misdirected.status().as_u16() != 421 {
        return Err(fail(
            "NGN-SEC-036-coalesce-421",
            format!(
                "expected 421 Misdirected Request on SNI/Host verify_client mismatch, got {}",
                misdirected.status()
            ),
        ));
    }
    if up_mtls.stats().1 != 0 {
        return Err(fail(
            "NGN-SEC-036-zero-upstream",
            "mTLS upstream must receive 0 requests on 421 Misdirected Request rejection",
        ));
    }

    drop(proc);
    up_public.shutdown().await;
    up_mtls.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn live_rfc9111_shared_cache_isolation_private_set_cookie_vary_and_bypass()
-> Result<(), ConformanceError> {
    let ngn_bin = ensure_nginora_binary()?;
    let cache_dir = TempDir::new()?;

    let up_public = RunningMockUpstream::spawn(
        "cache_pub".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("public-body".to_owned()),
            headers: BTreeMap::from([(
                "Cache-Control".to_owned(),
                "public, max-age=60".to_owned(),
            )]),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_private = RunningMockUpstream::spawn(
        "cache_priv".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("private-user-secret".to_owned()),
            headers: BTreeMap::from([(
                "Cache-Control".to_owned(),
                "private, max-age=60".to_owned(),
            )]),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_cookie = RunningMockUpstream::spawn(
        "cache_cookie".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("session-bearing".to_owned()),
            headers: BTreeMap::from([(
                "Set-Cookie".to_owned(),
                "sid=secret123; HttpOnly".to_owned(),
            )]),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_vary = RunningMockUpstream::spawn(
        "cache_vary".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::EchoJson,
            status: Some(200),
            headers: BTreeMap::from([("Vary".to_owned(), "Accept-Language".to_owned())]),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"worker_processes 1;
events {{ worker_connections 512; }}

http {{
    proxy_cache_path {} keys_zone=sec_cache:8m;

    server {{
        listen {listen_addr} default_server;
        server_name cache.example.test;

        add_header X-Cache $upstream_cache_status always;

        location /public {{
            proxy_cache sec_cache;
            proxy_cache_valid 200 60s;
            proxy_cache_bypass $http_x_bypass;
            proxy_pass http://{};
        }}

        location /private {{
            proxy_cache sec_cache;
            proxy_cache_valid 200 60s;
            proxy_pass http://{};
        }}

        location /cookie {{
            proxy_cache sec_cache;
            proxy_cache_valid 200 60s;
            proxy_pass http://{};
        }}

        location /vary {{
            proxy_cache sec_cache;
            proxy_cache_valid 200 60s;
            proxy_pass http://{};
        }}
    }}
}}
"#,
        cache_dir.path().display(),
        up_public.addr,
        up_private.addr,
        up_cookie.addr,
        up_vary.addr,
    );

    let proc = RunningNginoraProcess::start(
        &ngn_bin,
        "sec-003-cache",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;

    let mk_req = |uri: &str, hdrs: BTreeMap<String, String>| CaseRequest {
        method: "GET".to_owned(),
        host: Some("cache.example.test".to_owned()),
        raw_uri: uri.to_owned(),
        http_version: None,
        client_ip: None,
        headers: hdrs,
        body: None,
        tls_sni: None,
    };

    // 1. Public cacheable: MISS -> HIT (only 1 upstream request!)
    let r1 = send_raw_http1(
        listen_addr,
        &mk_req("/public", BTreeMap::new()),
        Duration::from_secs(2),
    )
    .await?;
    let r2 = send_raw_http1(
        listen_addr,
        &mk_req("/public", BTreeMap::new()),
        Duration::from_secs(2),
    )
    .await?;
    if r1.headers.get("x-cache").map(String::as_str) != Some("MISS")
        || r2.headers.get("x-cache").map(String::as_str) != Some("HIT")
        || up_public.stats().1 != 1
    {
        return Err(fail(
            "NGN-SEC-003-public-hit",
            format!(
                "expected MISS then HIT with 1 upstream call, got r1={:?} r2={:?} calls={}",
                r1.headers.get("x-cache"),
                r2.headers.get("x-cache"),
                up_public.stats().1
            ),
        ));
    }

    // 2. `proxy_cache_bypass $http_x_bypass` -> BYPASS and fresh upstream fetch
    let r_bypass = send_raw_http1(
        listen_addr,
        &mk_req(
            "/public",
            BTreeMap::from([("X-Bypass".to_owned(), "1".to_owned())]),
        ),
        Duration::from_secs(2),
    )
    .await?;
    if r_bypass.headers.get("x-cache").map(String::as_str) != Some("BYPASS")
        || up_public.stats().1 != 2
    {
        return Err(fail(
            "NGN-SEC-003-bypass",
            format!(
                "expected BYPASS + 2nd upstream call, got {:?}",
                r_bypass.headers.get("x-cache")
            ),
        ));
    }

    // 3. `Cache-Control: private` MUST NEVER be stored in shared cache!
    let _ = send_raw_http1(
        listen_addr,
        &mk_req("/private", BTreeMap::new()),
        Duration::from_secs(2),
    )
    .await?;
    let p2 = send_raw_http1(
        listen_addr,
        &mk_req("/private", BTreeMap::new()),
        Duration::from_secs(2),
    )
    .await?;
    if p2.headers.get("x-cache").map(String::as_str) == Some("HIT") || up_private.stats().1 != 2 {
        return Err(fail(
            "NGN-SEC-003-private-uncacheable",
            format!(
                "Cache-Control: private must never HIT in shared cache (x-cache={:?}, calls={})",
                p2.headers.get("x-cache"),
                up_private.stats().1
            ),
        ));
    }

    // 4. `Set-Cookie` MUST NEVER be stored in shared cache!
    let _ = send_raw_http1(
        listen_addr,
        &mk_req("/cookie", BTreeMap::new()),
        Duration::from_secs(2),
    )
    .await?;
    let c2 = send_raw_http1(
        listen_addr,
        &mk_req("/cookie", BTreeMap::new()),
        Duration::from_secs(2),
    )
    .await?;
    if c2.headers.get("x-cache").map(String::as_str) == Some("HIT") || up_cookie.stats().1 != 2 {
        return Err(fail(
            "NGN-SEC-003-set-cookie-uncacheable",
            format!(
                "Set-Cookie response must never HIT in shared cache (x-cache={:?}, calls={})",
                c2.headers.get("x-cache"),
                up_cookie.stats().1
            ),
        ));
    }

    // 5. `Vary: Accept-Language` MUST partition cache keys by variant header!
    let v_en_1 = send_raw_http1(
        listen_addr,
        &mk_req(
            "/vary",
            BTreeMap::from([("Accept-Language".to_owned(), "en".to_owned())]),
        ),
        Duration::from_secs(2),
    )
    .await?;
    let v_vi_1 = send_raw_http1(
        listen_addr,
        &mk_req(
            "/vary",
            BTreeMap::from([("Accept-Language".to_owned(), "vi".to_owned())]),
        ),
        Duration::from_secs(2),
    )
    .await?;
    let v_en_2 = send_raw_http1(
        listen_addr,
        &mk_req(
            "/vary",
            BTreeMap::from([("Accept-Language".to_owned(), "en".to_owned())]),
        ),
        Duration::from_secs(2),
    )
    .await?;
    if v_en_1.headers.get("x-cache").map(String::as_str) != Some("MISS")
        || v_vi_1.headers.get("x-cache").map(String::as_str) != Some("MISS")
        || v_en_2.headers.get("x-cache").map(String::as_str) != Some("HIT")
        || !v_vi_1.body_text().contains("\"accept-language\":\"vi\"")
    {
        return Err(fail(
            "NGN-SEC-003-vary-isolation",
            format!(
                "Vary: Accept-Language failed isolation: en1={:?} vi1={:?} en2={:?}",
                v_en_1.headers.get("x-cache"),
                v_vi_1.headers.get("x-cache"),
                v_en_2.headers.get("x-cache")
            ),
        ));
    }

    drop(proc);
    up_public.shutdown().await;
    up_private.shutdown().await;
    up_cookie.shutdown().await;
    up_vary.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn live_auth_request_enforces_200_401_403_and_blocks_302_redirect_ssrf()
-> Result<(), ConformanceError> {
    let ngn_bin = ensure_nginora_binary()?;

    let up_backend = RunningMockUpstream::spawn(
        "protected_api".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::EchoJson,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_canary = RunningMockUpstream::spawn(
        "ssrf_canary".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("SSRF-FOLLOWED".to_owned()),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_auth_ok = RunningMockUpstream::spawn(
        "auth_ok".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            headers: BTreeMap::from([("X-Auth-User".to_owned(), "alice".to_owned())]),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_auth_401 = RunningMockUpstream::spawn(
        "auth_401".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(401),
            headers: BTreeMap::from([(
                "WWW-Authenticate".to_owned(),
                "Bearer realm=\"nginora\"".to_owned(),
            )]),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_auth_302 = RunningMockUpstream::spawn(
        "auth_302".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(302),
            headers: BTreeMap::from([(
                "Location".to_owned(),
                format!("http://{}/pwn", up_canary.addr),
            )]),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"worker_processes 1;
events {{ worker_connections 512; }}

http {{
    upstream auth_ok_pool {{ server {}; }}
    upstream auth_401_pool {{ server {}; }}
    upstream auth_302_pool {{ server {}; }}

    server {{
        listen {listen_addr} default_server;
        server_name auth.example.test;

        location = /_auth_ok {{
            internal;
            proxy_pass http://auth_ok_pool;
        }}
        location = /_auth_401 {{
            internal;
            proxy_pass http://auth_401_pool;
        }}
        location = /_auth_302 {{
            internal;
            proxy_pass http://auth_302_pool;
        }}

        location /ok {{
            auth_request /_auth_ok;
            auth_request_set $auth_user $upstream_http_x_auth_user;
            proxy_set_header X-Forwarded-User $auth_user;
            proxy_pass http://{};
        }}

        location /unauth {{
            auth_request /_auth_401;
            proxy_pass http://{};
        }}

        location /redir {{
            auth_request /_auth_302;
            proxy_pass http://{};
        }}
    }}
}}
"#,
        up_auth_ok.addr,
        up_auth_401.addr,
        up_auth_302.addr,
        up_backend.addr,
        up_backend.addr,
        up_backend.addr,
    );

    let proc = RunningNginoraProcess::start(
        &ngn_bin,
        "sec-007-auth-request",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;

    let mk_get = |uri: &str| CaseRequest {
        method: "GET".to_owned(),
        host: Some("auth.example.test".to_owned()),
        raw_uri: uri.to_owned(),
        http_version: None,
        client_ip: None,
        headers: BTreeMap::new(),
        body: None,
        tls_sni: None,
    };

    // 1. 200 auth subrequest -> forwards `X-Forwarded-User: alice` to backend
    let ok_resp = send_raw_http1(listen_addr, &mk_get("/ok"), Duration::from_secs(2)).await?;
    let calls = up_backend.drain_captured().await;
    let forwarded_user = calls
        .first()
        .and_then(|c| c.headers.get("x-forwarded-user"))
        .map(String::as_str);
    if ok_resp.status != 200 || forwarded_user != Some("alice") {
        return Err(fail(
            "NGN-SEC-007-allow",
            format!(
                "expected 200 with x-forwarded-user=alice, got status={} user={forwarded_user:?}",
                ok_resp.status
            ),
        ));
    }

    // 2. 401 auth subrequest -> denies with 401, preserves WWW-Authenticate, 0 backend calls
    let deny_401 = send_raw_http1(listen_addr, &mk_get("/unauth"), Duration::from_secs(2)).await?;
    if deny_401.status != 401
        || deny_401.headers.get("www-authenticate").map(String::as_str)
            != Some("Bearer realm=\"nginora\"")
        || !up_backend.drain_captured().await.is_empty()
    {
        return Err(fail(
            "NGN-SEC-007-401",
            format!(
                "expected 401 with WWW-Authenticate and 0 backend calls, got {} {:?}",
                deny_401.status, deny_401.headers
            ),
        ));
    }

    // 3. 302 redirect from auth service MUST NOT be followed (`NGN-SEC-007`): 0 canary hits, 500 fail-closed!
    let redir_resp = send_raw_http1(listen_addr, &mk_get("/redir"), Duration::from_secs(2)).await?;
    if redir_resp.status != 500
        || up_canary.stats().1 != 0
        || !up_backend.drain_captured().await.is_empty()
    {
        return Err(fail(
            "NGN-SEC-007-no-redirect-ssrf",
            format!(
                "expected 302 auth subrequest to fail closed (500) with 0 canary calls, got status={} canary_calls={}",
                redir_resp.status,
                up_canary.stats().1
            ),
        ));
    }

    drop(proc);
    up_backend.shutdown().await;
    up_canary.shutdown().await;
    up_auth_ok.shutdown().await;
    up_auth_401.shutdown().await;
    up_auth_302.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn live_ssrf_default_upstream_deny_cidrs_blocks_loopback_metadata_mapped_v6_and_unix()
-> Result<(), ConformanceError> {
    let ngn_bin = ensure_nginora_binary()?;

    let up_canary = RunningMockUpstream::spawn(
        "ssrf_target".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::StaticStatus,
            status: Some(200),
            body: Some("INTERNAL-SECRET".to_owned()),
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    // Deliberately omit `upstream_deny_cidrs` to verify fail-closed `default_upstream_deny_cidrs()`!
    let conf = format!(
        r#"worker_processes 1;
events {{ worker_connections 512; }}

http {{
    server {{
        listen {listen_addr} default_server;
        server_name ssrf.example.test;

        location /fetch {{
            set $dyn_target $http_x_target;
            proxy_pass http://$dyn_target/secret;
        }}
    }}
}}
"#
    );

    let proc = RunningNginoraProcess::start(
        &ngn_bin,
        "sec-005-ssrf-default",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;

    let blocked_targets = [
        format!("127.0.0.1:{}", up_canary.addr.port()),
        format!("[::1]:{}", up_canary.addr.port()),
        format!("[::ffff:127.0.0.1]:{}", up_canary.addr.port()),
        "169.254.169.254:80".to_owned(),
        "unix:/tmp/nginora-admin.sock".to_owned(),
    ];

    for target in &blocked_targets {
        let req = CaseRequest {
            method: "GET".to_owned(),
            host: Some("ssrf.example.test".to_owned()),
            raw_uri: "/fetch".to_owned(),
            http_version: None,
            client_ip: None,
            headers: BTreeMap::from([("X-Target".to_owned(), target.clone())]),
            body: None,
            tls_sni: None,
        };
        let resp = send_raw_http1(listen_addr, &req, Duration::from_secs(2)).await?;
        if resp.status != 502 {
            return Err(fail(
                "NGN-SEC-005-ssrf-denied",
                format!(
                    "expected 502 Bad Gateway blocking SSRF target `{target}`, got {}",
                    resp.status
                ),
            ));
        }
    }

    if up_canary.stats().1 != 0 {
        return Err(fail(
            "NGN-SEC-005-zero-canary-hits",
            format!(
                "expected 0 hits on internal loopback canary, got {}",
                up_canary.stats().1
            ),
        ));
    }

    drop(proc);
    up_canary.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn live_chunked_waf_blocks_sqli_and_xss_pre_upstream_on_proxy_and_fastcgi()
-> Result<(), ConformanceError> {
    let ngn_bin = ensure_nginora_binary()?;

    let up_http = RunningMockUpstream::spawn(
        "http_app".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Http1,
            mode: UpstreamMode::EchoJson,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let up_fcgi = RunningMockUpstream::spawn(
        "php_app".to_owned(),
        MockUpstreamSpec {
            protocol: UpstreamProtocol::Fastcgi,
            mode: UpstreamMode::EchoFastcgi,
            ..MockUpstreamSpec::default()
        },
    )
    .await?;

    let listen_addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"worker_processes 1;
events {{ worker_connections 512; }}

http {{
    waf {{
        mode block;
        ruleset crs_core;
        anomaly_threshold 5;
        inspect_body_limit 64k;
    }}

    server {{
        listen {listen_addr} default_server;
        server_name waf-chunked.example.test;

        location /api/ {{
            proxy_pass http://{};
        }}

        location ~ \.php$ {{
            fastcgi_pass {};
        }}
    }}
}}
"#,
        up_http.addr, up_fcgi.addr
    );

    let proc = RunningNginoraProcess::start(
        &ngn_bin,
        "sec-009-chunked-waf",
        &conf,
        listen_addr,
        &BTreeMap::new(),
    )
    .await?;

    // 1. Multi-chunk `Transfer-Encoding: chunked` SQLi (with MySQL `/*!50000UNION*/` comment, `NGN-SEC-010`)
    //    to `proxy_pass` MUST be blocked with 403 and 0 upstream requests!
    let sqli_chunked = CaseRequest {
        method: "POST".to_owned(),
        host: Some("waf-chunked.example.test".to_owned()),
        raw_uri: "/api/login".to_owned(),
        http_version: None,
        client_ip: None,
        headers: BTreeMap::from([
            (
                "Content-Type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            ),
            ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
        ]),
        body: Some("user=admin&id=1 /*!50000UNION*/ SELECT password FROM users--".to_owned()),
        tls_sni: None,
    };
    let sqli_resp = send_raw_http1(listen_addr, &sqli_chunked, Duration::from_secs(2)).await?;
    if sqli_resp.status != 403 || up_http.stats().1 != 0 {
        return Err(fail(
            "NGN-SEC-009-proxy-chunked-sqli",
            format!(
                "expected 403 with 0 HTTP upstream calls on chunked SQLi, got status={} calls={}",
                sqli_resp.status,
                up_http.stats().1
            ),
        ));
    }

    // 2. Multi-chunk `Transfer-Encoding: chunked` XSS to `fastcgi_pass` MUST be blocked with 403
    //    and 0 FastCGI upstream calls!
    let xss_chunked = CaseRequest {
        method: "POST".to_owned(),
        host: Some("waf-chunked.example.test".to_owned()),
        raw_uri: "/comment.php".to_owned(),
        http_version: None,
        client_ip: None,
        headers: BTreeMap::from([
            (
                "Content-Type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            ),
            ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
        ]),
        body: Some("text=<script>alert(document.cookie)</script>".to_owned()),
        tls_sni: None,
    };
    let xss_resp = send_raw_http1(listen_addr, &xss_chunked, Duration::from_secs(2)).await?;
    if xss_resp.status != 403 || up_fcgi.stats().1 != 0 {
        return Err(fail(
            "NGN-SEC-009-fastcgi-chunked-xss",
            format!(
                "expected 403 with 0 FastCGI calls on chunked XSS, got status={} fcgi_calls={}",
                xss_resp.status,
                up_fcgi.stats().1
            ),
        ));
    }

    // 3. Clean multi-chunk JSON POST passes WAF and reaches HTTP upstream intact!
    let clean_body = "{\"customer\":\"bob\",\"item\":\"enterprise_gateway\"}";
    let clean_chunked = CaseRequest {
        method: "POST".to_owned(),
        host: Some("waf-chunked.example.test".to_owned()),
        raw_uri: "/api/checkout".to_owned(),
        http_version: None,
        client_ip: None,
        headers: BTreeMap::from([
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
        ]),
        body: Some(clean_body.to_owned()),
        tls_sni: None,
    };
    let clean_resp = send_raw_http1(listen_addr, &clean_chunked, Duration::from_secs(2)).await?;
    let http_calls = up_http.drain_captured().await;
    if clean_resp.status != 200
        || http_calls.len() != 1
        || http_calls.first().map(|c| c.body.as_str()) != Some(clean_body)
    {
        return Err(fail(
            "NGN-SEC-009-clean-chunked-forward",
            format!(
                "expected clean chunked POST 200 + intact body, got status={} calls={http_calls:?}",
                clean_resp.status
            ),
        ));
    }

    drop(proc);
    up_http.shutdown().await;
    up_fcgi.shutdown().await;
    Ok(())
}
