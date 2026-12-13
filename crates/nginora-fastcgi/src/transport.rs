//! Async transport abstraction over TCP and Unix Domain Sockets for FastCGI.

use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::net::tcp::{OwnedReadHalf as TcpOwnedReadHalf, OwnedWriteHalf as TcpOwnedWriteHalf};
#[cfg(unix)]
use tokio::net::unix::{OwnedReadHalf as UnixOwnedReadHalf, OwnedWriteHalf as UnixOwnedWriteHalf};

use crate::error::FastCgiError;

/// Parsed FastCGI upstream target (`fastcgi_pass`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FastCgiEndpoint {
    /// TCP `host:port` or `[ipv6]:port` target (e.g. `127.0.0.1:9000`).
    Tcp(String),
    /// Unix Domain Socket path (e.g. `unix:/run/php/php8.3-fpm.sock`).
    Unix(PathBuf),
}

impl FastCgiEndpoint {
    /// Parses a `fastcgi_pass` target string into a [`FastCgiEndpoint`].
    ///
    /// Supports:
    /// - `unix:/path/to/php-fpm.sock` (standard Nginx syntax)
    /// - `unix:///path/to/php-fpm.sock`
    /// - `fastcgi://host:port` (optional scheme prefix)
    /// - `host:port` / `127.0.0.1:9000` / `[::1]:9000`
    pub fn parse(pass: &str) -> Result<Self, FastCgiError> {
        let trimmed = pass.trim();
        if trimmed.is_empty() {
            return Err(FastCgiError::InvalidEndpoint(pass.to_owned()));
        }

        if let Some(rest) = trimmed.strip_prefix("unix:") {
            let path_str = if let Some(stripped) = rest.strip_prefix("//") {
                if stripped.starts_with('/') {
                    stripped
                } else {
                    rest
                }
            } else {
                rest
            };
            if path_str.is_empty() {
                return Err(FastCgiError::InvalidEndpoint(pass.to_owned()));
            }
            return Ok(Self::Unix(PathBuf::from(path_str)));
        }

        let tcp_target = trimmed.strip_prefix("fastcgi://").unwrap_or(trimmed);
        // Validate there is a non-empty host and numeric port.
        let Some((host, port_str)) = tcp_target.rsplit_once(':') else {
            return Err(FastCgiError::InvalidEndpoint(pass.to_owned()));
        };
        if host.is_empty() || port_str.parse::<u16>().is_err() {
            return Err(FastCgiError::InvalidEndpoint(pass.to_owned()));
        }
        Ok(Self::Tcp(tcp_target.to_owned()))
    }
}

/// Unified async stream supporting both TCP and Unix Domain Socket FastCGI transports.
#[derive(Debug)]
pub enum FastCgiStream {
    /// TCP connection (`TCP_NODELAY` enabled).
    Tcp(TcpStream),
    /// Unix Domain Socket connection.
    #[cfg(unix)]
    Unix(UnixStream),
}

impl FastCgiStream {
    /// Connects asynchronously to `endpoint` within `connect_timeout`.
    pub async fn connect(
        endpoint: &FastCgiEndpoint,
        connect_timeout: Duration,
    ) -> Result<Self, FastCgiError> {
        let fut = async {
            match endpoint {
                FastCgiEndpoint::Tcp(addr) => {
                    let stream = TcpStream::connect(addr).await?;
                    let _ = stream.set_nodelay(true);
                    Ok(Self::Tcp(stream))
                }
                #[cfg(unix)]
                FastCgiEndpoint::Unix(path) => {
                    let stream = UnixStream::connect(path).await?;
                    Ok(Self::Unix(stream))
                }
                #[cfg(not(unix))]
                FastCgiEndpoint::Unix(path) => Err(FastCgiError::InvalidEndpoint(format!(
                    "Unix domain sockets are not supported on this platform: {}",
                    path.display()
                ))),
            }
        };

        tokio::time::timeout(connect_timeout, fut)
            .await
            .map_err(|_| FastCgiError::ConnectTimeout(connect_timeout))?
    }

    /// Non-blocking health check for an idle pooled connection.
    ///
    /// An idle FastCGI keepalive connection must have zero pending bytes and remain open.
    /// Returns `true` if the socket is still alive and clean; `false` if closed, errored, or
    /// containing unexpected unsolicited bytes.
    #[must_use]
    pub fn is_idle_healthy(&self) -> bool {
        let mut probe = [0u8; 1];
        let res = match self {
            Self::Tcp(stream) => stream.try_read(&mut probe),
            #[cfg(unix)]
            Self::Unix(stream) => stream.try_read(&mut probe),
        };
        match res {
            // WouldBlock means the peer has not closed the socket and sent no spurious data.
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => true,
            // Ok(0) = EOF, Ok(>0) = unexpected bytes on an idle connection, Err(_) = broken.
            Ok(_) | Err(_) => false,
        }
    }

    /// Splits this connection into independent owned read and write halves so `FCGI_STDIN` can
    /// be streamed concurrently while `FCGI_STDOUT` is read.
    #[must_use]
    pub fn into_split(self) -> (FastCgiReadHalf, FastCgiWriteHalf) {
        match self {
            Self::Tcp(stream) => {
                let (read, write) = stream.into_split();
                (FastCgiReadHalf::Tcp(read), FastCgiWriteHalf::Tcp(write))
            }
            #[cfg(unix)]
            Self::Unix(stream) => {
                let (read, write) = stream.into_split();
                (FastCgiReadHalf::Unix(read), FastCgiWriteHalf::Unix(write))
            }
        }
    }
}

/// Owned read half of a split [`FastCgiStream`].
#[derive(Debug)]
pub enum FastCgiReadHalf {
    /// Owned TCP read half.
    Tcp(TcpOwnedReadHalf),
    /// Owned Unix Domain Socket read half.
    #[cfg(unix)]
    Unix(UnixOwnedReadHalf),
}

/// Owned write half of a split [`FastCgiStream`].
#[derive(Debug)]
pub enum FastCgiWriteHalf {
    /// Owned TCP write half.
    Tcp(TcpOwnedWriteHalf),
    /// Owned Unix Domain Socket write half.
    #[cfg(unix)]
    Unix(UnixOwnedWriteHalf),
}

impl FastCgiReadHalf {
    /// Reunites a split [`FastCgiReadHalf`] and [`FastCgiWriteHalf`] back into a single
    /// [`FastCgiStream`] so healthy keepalive sockets can be returned to [`crate::FastCgiPool`].
    pub fn reunite(self, write: FastCgiWriteHalf) -> Result<FastCgiStream, FastCgiError> {
        match (self, write) {
            (Self::Tcp(r), FastCgiWriteHalf::Tcp(w)) => {
                r.reunite(w).map(FastCgiStream::Tcp).map_err(|err| {
                    FastCgiError::Protocol(format!("failed to reunite TCP halves: {err}"))
                })
            }
            #[cfg(unix)]
            (Self::Unix(r), FastCgiWriteHalf::Unix(w)) => {
                r.reunite(w).map(FastCgiStream::Unix).map_err(|err| {
                    FastCgiError::Protocol(format!("failed to reunite UDS halves: {err}"))
                })
            }
            #[cfg(unix)]
            _ => Err(FastCgiError::Protocol(
                "mismatched FastCGI read/write stream transport halves".to_owned(),
            )),
        }
    }
}

impl AsyncRead for FastCgiReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for FastCgiWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl AsyncRead for FastCgiStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for FastCgiStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}
