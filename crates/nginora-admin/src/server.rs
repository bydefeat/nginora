//! Axum Control Plane HTTP server over Unix Domain Socket (`SO_PEERCRED` / `LOCAL_PEERCRED`,
//! `0660` permissions) and optional loopback / mTLS / Bearer TCP listener, plus isolated
//! 2-thread Tokio runtime launcher.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;

use axum::Router;
use axum::body::Body;
use hyper::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::watch;
use tower::ServiceExt;
use tracing::{error, info, warn};

use crate::auth::{ClientCertIdentity, ConnectionPeer, UnixPeerCredInfo};
use crate::coordinator::ControlPlaneCoordinator;
use crate::error::AdminError;
use crate::routes::build_router;

/// Parsed bind target for [`AdminServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminBindTarget {
    /// Local Unix Domain Socket (default: `/run/nginora/admin.sock`).
    UnixSocket {
        /// Filesystem socket path.
        path: PathBuf,
        /// Socket permissions mode (default `0o660`).
        mode: u32,
    },
    /// TCP socket address (plaintext restricted strictly to loopback unless `ssl == true`).
    Tcp {
        /// Local socket address to bind.
        addr: SocketAddr,
        /// Whether TLS termination is configured.
        ssl: bool,
    },
}

impl AdminBindTarget {
    /// Parses `admin_api.listen` and enforces `NGN-E0140` (non-loopback plaintext HTTP forbidden).
    pub fn from_config(listen: &str, mode: Option<u32>, ssl: bool) -> Result<Self, AdminError> {
        if let Some(sock) = listen.strip_prefix("unix:") {
            let trimmed = sock.trim();
            if trimmed.is_empty() {
                return Err(AdminError::validation(
                    "NGN-E0103",
                    "admin_api unix socket path must be non-empty",
                    Vec::new(),
                ));
            }
            return Ok(Self::UnixSocket {
                path: PathBuf::from(trimmed),
                mode: mode.unwrap_or(0o660),
            });
        }

        let addr: SocketAddr = listen.parse().map_err(|err| {
            AdminError::validation(
                "NGN-E0103",
                format!("invalid admin_api listen address '{listen}': {err}"),
                Vec::new(),
            )
        })?;

        if !ssl && !addr.ip().is_loopback() {
            return Err(AdminError::validation(
                "NGN-E0140",
                format!(
                    "binding plaintext admin_api listener on non-loopback address '{addr}' is forbidden; enable TLS + mTLS/Bearer or bind to unix:/run/nginora/admin.sock"
                ),
                Vec::new(),
            ));
        }

        Ok(Self::Tcp { addr, ssl })
    }
}

/// Handle controlling a running [`AdminServer`] (graceful shutdown and bound address lookup).
#[derive(Debug)]
pub struct AdminServerHandle {
    shutdown_tx: watch::Sender<bool>,
    bound_unix_path: Option<PathBuf>,
    bound_tcp_addr: Option<SocketAddr>,
}

impl AdminServerHandle {
    /// Returns the bound Unix socket path, if running over UDS.
    #[must_use]
    pub fn unix_path(&self) -> Option<&Path> {
        self.bound_unix_path.as_deref()
    }

    /// Returns the bound TCP socket address, if running over TCP.
    #[must_use]
    pub const fn tcp_addr(&self) -> Option<SocketAddr> {
        self.bound_tcp_addr
    }

    /// Signals the Admin API server accept loop to stop cleanly.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Handle for an isolated 2-thread Tokio runtime hosting [`AdminServer`].
pub struct IsolatedAdminRuntime {
    shutdown_tx: watch::Sender<bool>,
    thread: Option<JoinHandle<()>>,
}

impl IsolatedAdminRuntime {
    /// Signals shutdown and joins the isolated Control Plane runtime thread.
    pub fn shutdown_and_join(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Axum Control Plane HTTP server serving `/v1/*` over UDS or TCP.
pub struct AdminServer {
    coordinator: Arc<ControlPlaneCoordinator>,
    router: Router,
}

impl AdminServer {
    /// Creates a new [`AdminServer`] wired to `coordinator`.
    #[must_use]
    pub fn new(coordinator: Arc<ControlPlaneCoordinator>) -> Self {
        let router = build_router(Arc::clone(&coordinator));
        Self {
            coordinator,
            router,
        }
    }

    /// Returns a clone of the underlying Axum [`Router`] (useful for in-process `tower::ServiceExt` tests).
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// Serves a single accepted async byte stream (`UnixStream`, `TcpStream`, TLS stream, or
    /// `tokio::io::DuplexStream`) using Hyper's HTTP/1.1 + HTTP/2 auto connection builder with
    /// `peer` credentials injected into Axum request extensions.
    pub async fn serve_io<S>(&self, stream: S, peer: ConnectionPeer)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        serve_connection(stream, peer, self.router.clone()).await;
    }

    /// Binds and serves over the Unix Domain Socket at `path` with `mode` permissions (`0660`).
    ///
    /// Extracts kernel peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`) on every accepted
    /// connection and attaches [`ConnectionPeer::Unix`] to Axum request extensions.
    pub async fn spawn_unix(
        self,
        path: PathBuf,
        mode: u32,
    ) -> Result<AdminServerHandle, AdminError> {
        let path_for_prep = path.clone();
        tokio::task::spawn_blocking(move || prepare_unix_socket_dir(&path_for_prep))
            .await
            .map_err(|err| AdminError::internal(format!("socket setup worker failed: {err}")))?
            .map_err(|err| {
                AdminError::internal(format!(
                    "failed to prepare unix socket '{}': {err}",
                    path.display()
                ))
            })?;

        let listener = UnixListener::bind(&path).map_err(|err| {
            AdminError::internal(format!(
                "failed to bind admin unix socket '{}': {err}",
                path.display()
            ))
        })?;

        let path_for_chmod = path.clone();
        tokio::task::spawn_blocking(move || set_unix_socket_mode(&path_for_chmod, mode))
            .await
            .map_err(|err| AdminError::internal(format!("socket chmod worker failed: {err}")))?
            .map_err(|err| {
                AdminError::internal(format!(
                    "failed to set permissions {mode:04o} on '{}': {err}",
                    path.display()
                ))
            })?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let router = self.router;
        let sock_cleanup = path.clone();

        tokio::spawn(async move {
            info!(path = %sock_cleanup.display(), "nginora-admin listening on unix socket");
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _addr)) => {
                                let peer_info = match stream.peer_cred() {
                                    Ok(cred) => UnixPeerCredInfo {
                                        uid: cred.uid(),
                                        gid: cred.gid(),
                                        pid: cred.pid(),
                                    },
                                    Err(err) => {
                                        warn!(error = %err, "failed to read UDS peer credentials; dropping connection");
                                        continue;
                                    }
                                };
                                let peer = ConnectionPeer::Unix(peer_info);
                                let app = router.clone();
                                tokio::spawn(async move {
                                    serve_connection(stream, peer, app).await;
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "admin unix accept error");
                            }
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&sock_cleanup);
        });

        Ok(AdminServerHandle {
            shutdown_tx,
            bound_unix_path: Some(path),
            bound_tcp_addr: None,
        })
    }

    /// Binds and serves over a TCP listener, enforcing `NGN-E0140` (non-loopback plaintext blocked).
    ///
    /// `mtls_identity` may optionally inject a verified [`ClientCertIdentity`] when fronted by a
    /// TLS terminator or in mTLS integration tests.
    pub async fn spawn_tcp(
        self,
        addr: SocketAddr,
        ssl: bool,
        mtls_identity: Option<ClientCertIdentity>,
    ) -> Result<AdminServerHandle, AdminError> {
        if !ssl && !addr.ip().is_loopback() {
            return Err(AdminError::validation(
                "NGN-E0140",
                format!(
                    "binding plaintext admin_api listener on non-loopback address '{addr}' is forbidden"
                ),
                Vec::new(),
            ));
        }

        let listener = TcpListener::bind(addr).await.map_err(|err| {
            AdminError::internal(format!("failed to bind admin TCP listener '{addr}': {err}"))
        })?;
        let local_addr = listener.local_addr().map_err(|err| {
            AdminError::internal(format!("failed to read bound TCP address: {err}"))
        })?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let router = self.router;

        tokio::spawn(async move {
            info!(addr = %local_addr, ssl, "nginora-admin listening on TCP");
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, remote)) => {
                                let peer = ConnectionPeer::Tcp {
                                    remote_addr: remote.to_string(),
                                    mtls_client: mtls_identity.clone(),
                                };
                                let app = router.clone();
                                tokio::spawn(async move {
                                    serve_connection(stream, peer, app).await;
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "admin TCP accept error");
                            }
                        }
                    }
                }
            }
        });

        Ok(AdminServerHandle {
            shutdown_tx,
            bound_unix_path: None,
            bound_tcp_addr: Some(local_addr),
        })
    }

    /// Starts the server according to `coordinator.admin_config()`.
    pub async fn spawn_from_config(self) -> Result<AdminServerHandle, AdminError> {
        let cfg = self.coordinator.admin_config();
        let target = AdminBindTarget::from_config(&cfg.listen, cfg.mode, cfg.ssl)?;
        match target {
            AdminBindTarget::UnixSocket { path, mode } => self.spawn_unix(path, mode).await,
            AdminBindTarget::Tcp { addr, ssl } => self.spawn_tcp(addr, ssl, None).await,
        }
    }
}

/// Launches [`AdminServer`] on an **isolated 2-thread Tokio runtime** on a dedicated OS thread,
/// ensuring Data Plane CPU saturation can never starve operator Control Plane commands.
pub fn spawn_isolated_admin_runtime(
    coordinator: Arc<ControlPlaneCoordinator>,
) -> Result<IsolatedAdminRuntime, AdminError> {
    let cfg = coordinator.admin_config();
    // Validate bind target eagerly (including NGN-E0140) before spawning the thread.
    let _target = AdminBindTarget::from_config(&cfg.listen, cfg.mode, cfg.ssl)?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let thread = std::thread::Builder::new()
        .name("nginora-admin-cp".to_owned())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("nginora-admin-worker")
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    error!(error = %err, "failed to construct isolated admin Tokio runtime");
                    return;
                }
            };

            rt.block_on(async move {
                let server = AdminServer::new(coordinator);
                match server.spawn_from_config().await {
                    Ok(handle) => {
                        let _ = shutdown_rx.changed().await;
                        handle.shutdown();
                    }
                    Err(err) => {
                        error!(error = %err, "nginora-admin failed to start");
                    }
                }
            });
        })
        .map_err(|err| {
            AdminError::internal(format!("failed to spawn isolated admin thread: {err}"))
        })?;

    Ok(IsolatedAdminRuntime {
        shutdown_tx,
        thread: Some(thread),
    })
}

async fn serve_connection<S>(stream: S, peer: ConnectionPeer, router: Router)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let svc = service_fn(move |mut req: Request<Incoming>| {
        let app = router.clone();
        let peer_clone = peer.clone();
        async move {
            req.extensions_mut().insert(peer_clone);
            let mapped = req.map(Body::new);
            app.oneshot(mapped).await
        }
    });

    if let Err(err) = AutoConnBuilder::new(TokioExecutor::new())
        .serve_connection(io, svc)
        .await
    {
        warn!(error = %err, "admin HTTP connection closed with error");
    }
}

fn prepare_unix_socket_dir(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

fn set_unix_socket_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}
