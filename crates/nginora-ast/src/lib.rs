#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Lossless, source-spanned Nginx `.conf` lexer, recursive-descent parser, and formatter.
//!
//! Layer 0 crate: strictly synchronous with zero async, network, Tokio, or Pingora dependencies.

pub mod ast;
pub mod error;
pub mod formatter;
pub mod lexer;
pub mod parser;
pub mod span;

pub use crate::ast::{
    ArgKind, ArgToken, Argument, Comment, ConfigFile, Directive, QuoteStyle, Statement, Trivia,
    TriviaKind,
};
pub use crate::error::{FormatError, ParseError};
pub use crate::formatter::{
    ConfigFormatter, FormatOptions, MAX_FORMAT_DEPTH, SECRET_DIRECTIVES, collect_secret_arg_spans,
    format_config, format_config_redacted, format_str, is_secret_directive, is_secret_kv_key,
    redact_url_userinfo, try_format_config, try_format_config_redacted,
};
pub use crate::lexer::{Lexer, Token, TokenKind};
pub use crate::parser::{MAX_BLOCK_DEPTH, Parser, parse_str};
pub use crate::span::{FileId, SourceSpan};
