#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! End-to-end wire verification suite for Nginora v0.1.2 Nginx & Apache HTTP Server features
//! (`tests/v012_nginx_apache_compat.rs`).
//!
//! Covers:
//! 1. `satisfy any | all;` combining `allow`/`deny` CIDR ACLs and `auth_basic`.
//! 2. `limit_rate` + `limit_rate_after` async per-request bandwidth pacing vs `limit_rate 0;` bypass.
//! 3. `valid_referers` (`none`, `blocked`, `server_names`, wildcards, regexes) and `$invalid_referer`.
//! 4. Server-Side Includes (`ssi on;`, `ssi_silent_errors`, `include virtual`, `include file`, `set`,
//!    `echo`, `if`/`elif`/`else`/`endif`, and traversal rejection).
//! 5. Opt-in Apache `.htaccess` (`htaccess on;`, `allow_override`) + automatic `403` on `.ht*`.
//! 6. WebDAV core (`dav_methods PUT DELETE MKCOL COPY MOVE;`, `create_full_put_path`, `dav_access`).
//! 7. Response trailers (`add_trailer`): HTTP/1.1 `Trailer:` header declaration AND real HTTP/2
//!    trailing `HEADERS` frame over cleartext `h2c`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use nginora_conformance::{
    CaseRequest, RawHttpResponse, RunningNginoraProcess, allocate_ephemeral_loopback_addr,
    ensure_nginora_binary, send_raw_http1,
};
use openssl::base64::encode_block;
use openssl::sha::sha1;
use tempfile::TempDir;
use tokio::net::TcpStream;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

async fn send_req(
    addr: std::net::SocketAddr,
    method: &str,
    host: &str,
    uri: &str,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
) -> Result<RawHttpResponse, Box<dyn Error + Send + Sync>> {
    let body_text = body.map(|b| String::from_utf8_lossy(&b).into_owned());
    let mut hdr_map = BTreeMap::new();
    for (k, v) in headers {
        hdr_map.insert(k, v);
    }
    let req = CaseRequest {
        method: method.to_owned(),
        host: Some(host.to_owned()),
        raw_uri: uri.to_owned(),
        http_version: Some("1.1".to_owned()),
        client_ip: None,
        headers: hdr_map,
        body: body_text,
        tls_sni: None,
    };
    Ok(send_raw_http1(addr, &req, IO_TIMEOUT).await?)
}

fn header_ci<'a>(resp: &'a RawHttpResponse, name: &str) -> Option<&'a str> {
    resp.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn body_str(resp: &RawHttpResponse) -> Cow<'_, str> {
    String::from_utf8_lossy(&resp.body)
}

#[derive(Default, Clone, Copy)]
struct TokioExecutor;

impl<F> hyper::rt::Executor<F> for TokioExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

struct TokioIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let mut tmp = [0_u8; 4096];
        let cap = buf.remaining().min(tmp.len());
        let Some(slice) = tmp.get_mut(..cap) else {
            return Poll::Ready(Ok(()));
        };
        let mut rbuf = tokio::io::ReadBuf::new(slice);
        match Pin::new(&mut self.0).poll_read(cx, &mut rbuf) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(rbuf.filled());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[derive(Default)]
struct EmptyH2Body;

impl hyper::body::Body for EmptyH2Body {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn v012_satisfy_any_and_all_with_acl_and_auth_basic() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let tmp = TempDir::new()?;
    let htpasswd = tmp.path().join("htpasswd");
    let digest = sha1(b"secret123");
    let b64 = encode_block(&digest);
    fs::write(&htpasswd, format!("alice:{{SHA}}{b64}\n"))?;

    let addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    server {{
        listen {addr};
        server_name satisfy.test;

        location /any-ip-allow {{
            satisfy any;
            allow 127.0.0.1;
            deny all;
            auth_basic "Members";
            auth_basic_user_file "{htpasswd}";
            return 200 "ok-ip-allow";
        }}

        location /any-ip-deny {{
            satisfy any;
            deny 127.0.0.1;
            allow all;
            auth_basic "Members";
            auth_basic_user_file "{htpasswd}";
            return 200 "ok-auth-fallback";
        }}

        location /all-deny {{
            satisfy all;
            deny 127.0.0.1;
            auth_basic "Members";
            auth_basic_user_file "{htpasswd}";
            return 200 "unreachable";
        }}
    }}
}}
"#,
        htpasswd = htpasswd.display()
    );

    let _proc =
        RunningNginoraProcess::start(&bin, "v012-satisfy", &conf, addr, &BTreeMap::new()).await?;

    // 1. satisfy any + allow 127.0.0.1 -> 200 WITHOUT Authorization
    let r1 = send_req(addr, "GET", "satisfy.test", "/any-ip-allow", vec![], None).await?;
    assert_eq!(r1.status, 200);
    assert_eq!(body_str(&r1), "ok-ip-allow");

    // 2. satisfy any + deny 127.0.0.1 + missing auth -> 401 WWW-Authenticate
    let r2 = send_req(addr, "GET", "satisfy.test", "/any-ip-deny", vec![], None).await?;
    assert_eq!(r2.status, 401);
    assert!(header_ci(&r2, "www-authenticate").is_some());

    // 3. satisfy any + deny 127.0.0.1 + valid Basic creds -> 200
    let creds = encode_block(b"alice:secret123");
    let r3 = send_req(
        addr,
        "GET",
        "satisfy.test",
        "/any-ip-deny",
        vec![("Authorization".to_owned(), format!("Basic {creds}"))],
        None,
    )
    .await?;
    assert_eq!(r3.status, 200);
    assert_eq!(body_str(&r3), "ok-auth-fallback");

    // 4. satisfy all + deny 127.0.0.1 + valid Basic creds -> 403
    let r4 = send_req(
        addr,
        "GET",
        "satisfy.test",
        "/all-deny",
        vec![("Authorization".to_owned(), format!("Basic {creds}"))],
        None,
    )
    .await?;
    assert_eq!(r4.status, 403);
    Ok(())
}

#[tokio::test]
async fn v012_limit_rate_and_limit_rate_after_throttling() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let tmp = TempDir::new()?;
    let root = tmp.path();
    let payload = vec![b'A'; 32 * 1024];
    fs::write(root.join("blob.bin"), &payload)?;

    let addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    server {{
        listen {addr};
        server_name rate.test;
        root "{root}";

        location /throttled/ {{
            alias "{root}/";
            limit_rate 16k;
            limit_rate_after 8k;
        }}

        location /fast/ {{
            alias "{root}/";
            limit_rate 0;
        }}
    }}
}}
"#,
        root = root.display()
    );

    let _proc =
        RunningNginoraProcess::start(&bin, "v012-limit-rate", &conf, addr, &BTreeMap::new())
            .await?;

    let t_fast = Instant::now();
    let fast_resp = send_req(addr, "GET", "rate.test", "/fast/blob.bin", vec![], None).await?;
    let fast_elapsed = t_fast.elapsed();
    assert_eq!(fast_resp.status, 200);
    assert_eq!(fast_resp.body.len(), payload.len());
    assert!(
        fast_elapsed < Duration::from_millis(750),
        "limit_rate 0 should not throttle, took {fast_elapsed:?}"
    );

    let t_slow = Instant::now();
    let slow_resp = send_req(
        addr,
        "GET",
        "rate.test",
        "/throttled/blob.bin",
        vec![],
        None,
    )
    .await?;
    let slow_elapsed = t_slow.elapsed();
    assert_eq!(slow_resp.status, 200);
    assert_eq!(slow_resp.body.len(), payload.len());
    assert!(
        slow_elapsed >= Duration::from_millis(900),
        "expected >= 900ms for 32KiB @ 16k after 8k, got {slow_elapsed:?}"
    );
    Ok(())
}

#[tokio::test]
async fn v012_valid_referers_and_invalid_referer_var() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    server {{
        listen {addr};
        server_name app.example.test;

        location /img/ {{
            valid_referers none blocked server_names *.trusted.test ~\.google\.;
            if ($invalid_referer) {{
                return 403 "hotlink-blocked";
            }}
            return 200 "ref-ok:$invalid_referer";
        }}
    }}
}}
"#
    );

    let _proc =
        RunningNginoraProcess::start(&bin, "v012-valid-referers", &conf, addr, &BTreeMap::new())
            .await?;

    let cases: [(&str, Option<&str>, u16); 6] = [
        ("none", None, 200),
        ("blocked", Some("masked-by-firewall"), 200),
        ("server_name", Some("https://app.example.test/home"), 200),
        ("wildcard", Some("https://cdn.trusted.test/gallery"), 200),
        ("regex", Some("https://www.google.com/search?q=x"), 200),
        ("hotlink", Some("http://evil.invalid/steal.html"), 403),
    ];

    for (label, ref_val, expected_status) in cases {
        let mut hdrs = Vec::new();
        if let Some(rv) = ref_val {
            hdrs.push(("Referer".to_owned(), rv.to_owned()));
        }
        let resp = send_req(addr, "GET", "app.example.test", "/img/pic.png", hdrs, None).await?;
        assert_eq!(
            resp.status, expected_status,
            "referer case '{label}' ({ref_val:?}) failed"
        );
    }
    Ok(())
}

#[tokio::test]
async fn v012_ssi_includes_vars_conditionals_and_traversal_block() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let tmp = TempDir::new()?;
    let root = tmp.path();
    fs::create_dir_all(root.join("partials"))?;
    fs::write(
        root.join("partials/hdr.html"),
        "[HDR:<!--#echo var=\"host\" -->]",
    )?;
    fs::write(root.join("sub.html"), "SUB")?;
    fs::write(
        root.join("page.html"),
        r#"<!--#include virtual="/partials/hdr.html" -->|<!--#include file="sub.html" -->|<!--#set var="role" value="ops" --><!--#if expr="$role = admin" -->A<!--#elif expr="$role = ops" -->O<!--#else -->G<!--#endif -->|<!--#include file="../etc/passwd" -->"#,
    )?;
    fs::write(
        root.join("silent.html"),
        "OK<!--#include file=\"missing.html\" -->!",
    )?;

    let addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    types {{
        text/html html;
    }}
    server {{
        listen {addr};
        server_name ssi.test;
        root "{root}";

        location / {{
            ssi on;
            ssi_silent_errors off;
        }}

        location /silent/ {{
            alias "{root}/";
            ssi on;
            ssi_silent_errors on;
        }}
    }}
}}
"#,
        root = root.display()
    );

    let _proc =
        RunningNginoraProcess::start(&bin, "v012-ssi", &conf, addr, &BTreeMap::new()).await?;

    let r1 = send_req(addr, "GET", "ssi.test", "/page.html", vec![], None).await?;
    assert_eq!(r1.status, 200);
    assert_eq!(
        body_str(&r1),
        "[HDR:ssi.test]|SUB|O|[an error occurred while processing this directive]"
    );

    let r2 = send_req(addr, "GET", "ssi.test", "/silent/silent.html", vec![], None).await?;
    assert_eq!(r2.status, 200);
    assert_eq!(body_str(&r2), "OK!");
    Ok(())
}

#[tokio::test]
async fn v012_htaccess_rules_allow_override_and_hidden_403() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let tmp = TempDir::new()?;
    let root = tmp.path();
    fs::create_dir_all(root.join("private"))?;
    fs::create_dir_all(root.join("locked"))?;
    fs::write(root.join("item.txt"), "item-content")?;

    let digest = sha1(b"apass");
    let b64 = encode_block(&digest);
    fs::write(root.join(".htpasswd"), format!("bob:{{SHA}}{b64}\n"))?;
    fs::write(
        root.join(".htaccess"),
        "Header set X-Ht yes\nRewriteEngine On\nRewriteRule ^old$ /new [R=301,L]\nRewriteRule ^item/([0-9]+)$ /item.txt [L]\n",
    )?;
    fs::write(
        root.join("private/.htaccess"),
        "AuthType Basic\nAuthName \"Priv\"\nAuthUserFile ../.htpasswd\nRequire valid-user\n",
    )?;
    fs::write(root.join("private/doc.txt"), "secret-doc")?;
    fs::write(root.join("locked/.htaccess"), "Require all denied\n")?;
    fs::write(root.join("locked/doc.txt"), "no")?;

    let addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    server {{
        listen {addr};
        server_name apache.test;
        root "{root}";

        location / {{
            htaccess on;
        }}

        location /no-override/ {{
            alias "{root}/";
            htaccess on;
            allow_override None;
        }}
    }}
}}
"#,
        root = root.display()
    );

    let _proc =
        RunningNginoraProcess::start(&bin, "v012-htaccess", &conf, addr, &BTreeMap::new()).await?;

    // 1. Direct `.htaccess` fetch -> 403 Forbidden
    let ht_secret = send_req(addr, "GET", "apache.test", "/.htaccess", vec![], None).await?;
    assert_eq!(ht_secret.status, 403);

    // 2. RewriteRule R=301 + Header set
    let redir = send_req(addr, "GET", "apache.test", "/old", vec![], None).await?;
    assert_eq!(redir.status, 301);
    assert_eq!(header_ci(&redir, "location"), Some("/new"));
    assert_eq!(header_ci(&redir, "x-ht"), Some("yes"));

    // 3. Internal rewrite + Header set
    let item = send_req(addr, "GET", "apache.test", "/item/42", vec![], None).await?;
    assert_eq!(item.status, 200);
    assert_eq!(header_ci(&item, "x-ht"), Some("yes"));
    assert_eq!(body_str(&item), "item-content");

    // 4. Require all denied -> 403
    let denied = send_req(addr, "GET", "apache.test", "/locked/doc.txt", vec![], None).await?;
    assert_eq!(denied.status, 403);

    // 5. AuthType Basic + AuthUserFile -> 401 then 200
    let unauth = send_req(addr, "GET", "apache.test", "/private/doc.txt", vec![], None).await?;
    assert_eq!(unauth.status, 401);
    let creds = encode_block(b"bob:apass");
    let auth = send_req(
        addr,
        "GET",
        "apache.test",
        "/private/doc.txt",
        vec![("Authorization".to_owned(), format!("Basic {creds}"))],
        None,
    )
    .await?;
    assert_eq!(auth.status, 200);
    assert_eq!(body_str(&auth), "secret-doc");

    // 6. allow_override None ignores `locked/.htaccess` `Require all denied`
    let bypassed = send_req(
        addr,
        "GET",
        "apache.test",
        "/no-override/locked/doc.txt",
        vec![],
        None,
    )
    .await?;
    assert_eq!(bypassed.status, 200);
    assert_eq!(body_str(&bypassed), "no");
    Ok(())
}

#[tokio::test]
async fn v012_webdav_put_mkcol_copy_move_delete_and_access_mode() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let tmp = TempDir::new()?;
    let dav_root = tmp.path().join("dav");
    fs::create_dir_all(&dav_root)?;

    let addr = allocate_ephemeral_loopback_addr()?;
    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    server {{
        listen {addr};
        server_name dav.test;

        location /webdav {{
            alias "{dav}";
            dav_methods PUT DELETE MKCOL COPY MOVE;
            create_full_put_path on;
            dav_access user:rw group:r all:r;
        }}
    }}
}}
"#,
        dav = dav_root.display()
    );

    let _proc =
        RunningNginoraProcess::start(&bin, "v012-webdav", &conf, addr, &BTreeMap::new()).await?;

    // MKCOL /webdav/col -> 201, duplicate -> 405
    let mk1 = send_req(addr, "MKCOL", "dav.test", "/webdav/col", vec![], None).await?;
    assert_eq!(mk1.status, 201);
    let mk2 = send_req(addr, "MKCOL", "dav.test", "/webdav/col", vec![], None).await?;
    assert_eq!(mk2.status, 405);

    // PUT nested /webdav/col/deep/a.txt -> 201, overwrite -> 204, GET -> hello-v2
    let p1 = send_req(
        addr,
        "PUT",
        "dav.test",
        "/webdav/col/deep/a.txt",
        vec![],
        Some(b"hello-v1".to_vec()),
    )
    .await?;
    assert_eq!(p1.status, 201);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(dav_root.join("col/deep/a.txt"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644);
    }
    let p2 = send_req(
        addr,
        "PUT",
        "dav.test",
        "/webdav/col/deep/a.txt",
        vec![],
        Some(b"hello-v2".to_vec()),
    )
    .await?;
    assert_eq!(p2.status, 204);
    let g1 = send_req(
        addr,
        "GET",
        "dav.test",
        "/webdav/col/deep/a.txt",
        vec![],
        None,
    )
    .await?;
    assert_eq!(g1.status, 200);
    assert_eq!(body_str(&g1), "hello-v2");

    // COPY -> 201, Overwrite: F on existing -> 412
    let cp1 = send_req(
        addr,
        "COPY",
        "dav.test",
        "/webdav/col/deep/a.txt",
        vec![(
            "Destination".to_owned(),
            "http://dav.test/webdav/col/b.txt".to_owned(),
        )],
        None,
    )
    .await?;
    assert_eq!(cp1.status, 201);
    let cp2 = send_req(
        addr,
        "COPY",
        "dav.test",
        "/webdav/col/deep/a.txt",
        vec![
            ("Destination".to_owned(), "/webdav/col/b.txt".to_owned()),
            ("Overwrite".to_owned(), "F".to_owned()),
        ],
        None,
    )
    .await?;
    assert_eq!(cp2.status, 412);

    // MOVE -> 201, source gone (404), DELETE -> 204 -> GET 404
    let mv = send_req(
        addr,
        "MOVE",
        "dav.test",
        "/webdav/col/b.txt",
        vec![("Destination".to_owned(), "/webdav/col/c.txt".to_owned())],
        None,
    )
    .await?;
    assert_eq!(mv.status, 201);
    let src_after = send_req(addr, "GET", "dav.test", "/webdav/col/b.txt", vec![], None).await?;
    assert_eq!(src_after.status, 404);
    let del = send_req(
        addr,
        "DELETE",
        "dav.test",
        "/webdav/col/c.txt",
        vec![],
        None,
    )
    .await?;
    assert_eq!(del.status, 204);
    let dst_after = send_req(addr, "GET", "dav.test", "/webdav/col/c.txt", vec![], None).await?;
    assert_eq!(dst_after.status, 404);
    Ok(())
}

#[tokio::test]
async fn v012_add_trailer_h1_declaration_and_h2_wire_trailers() -> TestResult {
    let bin = ensure_nginora_binary()?;
    let h1_addr = allocate_ephemeral_loopback_addr()?;
    let h2c_addr = allocate_ephemeral_loopback_addr()?;

    let conf = format!(
        r#"
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    server {{
        listen {h1_addr};
        listen {h2c_addr} http2;
        server_name trailer.test;

        location / {{
            add_trailer X-Checksum "ok-$request_id" always;
            add_trailer X-Static "sha256-verified";
            return 200 "payload-body";
        }}
    }}
}}
"#
    );

    let _proc =
        RunningNginoraProcess::start(&bin, "v012-add-trailer", &conf, h1_addr, &BTreeMap::new())
            .await?;

    // Wait briefly for secondary listener (`h2c_addr`) to bind.
    let h1_resp = send_req(h1_addr, "GET", "trailer.test", "/data", vec![], None).await?;
    assert_eq!(h1_resp.status, 200);
    assert_eq!(body_str(&h1_resp), "payload-body");
    let tr_hdr = header_ci(&h1_resp, "trailer")
        .ok_or("missing HTTP/1.1 Trailer header")?
        .to_ascii_lowercase();
    assert!(tr_hdr.contains("x-checksum"));
    assert!(tr_hdr.contains("x-static"));

    // Connect via HTTP/2 prior-knowledge (`h2c`) and verify actual trailing HEADERS frame.
    let stream = TcpStream::connect(h2c_addr).await?;
    let io = TokioIo(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor, io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method("GET")
        .uri("http://trailer.test/data")
        .body(EmptyH2Body)?;
    let resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), http::StatusCode::OK);
    let decl_tr = resp
        .headers()
        .get(http::header::TRAILER)
        .and_then(|v| v.to_str().ok())
        .ok_or("missing H2 Trailer declaration header")?
        .to_ascii_lowercase();
    assert!(decl_tr.contains("x-checksum"));

    let mut body_stream = resp.into_body();
    let mut data_buf = Vec::new();
    let mut trailers_seen: Option<http::HeaderMap> = None;
    loop {
        let frame_opt = futures::future::poll_fn(|cx| {
            hyper::body::Body::poll_frame(Pin::new(&mut body_stream), cx)
        })
        .await;
        let Some(frame_res) = frame_opt else {
            break;
        };
        let frame = frame_res?;
        if let Some(d) = frame.data_ref() {
            data_buf.extend_from_slice(d);
        }
        if let Some(t) = frame.trailers_ref() {
            trailers_seen = Some(t.clone());
        }
    }

    assert_eq!(String::from_utf8_lossy(&data_buf), "payload-body");
    let tr_map = trailers_seen.ok_or("missing HTTP/2 trailing HEADERS frame")?;
    let checksum = tr_map
        .get("x-checksum")
        .and_then(|v| v.to_str().ok())
        .ok_or("missing x-checksum trailer")?;
    assert!(checksum.starts_with("ok-"));
    assert_eq!(
        tr_map.get("x-static").and_then(|v| v.to_str().ok()),
        Some("sha256-verified")
    );
    Ok(())
}
