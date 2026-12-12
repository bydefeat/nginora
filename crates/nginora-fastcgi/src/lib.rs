#![forbid(unsafe_code)]

//! Pure-Rust async FastCGI framing client over TCP and Unix Domain Sockets with cross-thread
//! keepalive connection pooling (`fastcgi_pass` for PHP-FPM).

pub use nginora_config::FastCgiConfig;
