#![forbid(unsafe_code)]

//! Lossless, source-spanned Nginx `.conf` lexer, recursive-descent parser, and formatter.
//!
//! Layer 0 crate: strictly synchronous with zero async, network, Tokio, or Pingora dependencies.

use miette::Diagnostic;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Compact identifier for a loaded configuration source file.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
pub struct FileId(pub u32);

/// Exact byte and line/column source span inside a parsed `.conf` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct SourceSpan {
    /// Source file identifier.
    pub file_id: FileId,
    /// Byte offset from the start of the file.
    pub offset: usize,
    /// Byte length of the spanned token or construct.
    pub len: usize,
    /// 1-based starting line number.
    pub line: usize,
    /// 1-based starting column number.
    pub col: usize,
}

impl SourceSpan {
    /// Creates a new [`SourceSpan`].
    #[must_use]
    pub const fn new(file_id: FileId, offset: usize, len: usize, line: usize, col: usize) -> Self {
        Self {
            file_id,
            offset,
            len,
            line,
            col,
        }
    }

    /// Converts this span into a [`miette::SourceSpan`].
    #[must_use]
    pub fn to_miette_span(&self) -> miette::SourceSpan {
        miette::SourceSpan::new(self.offset.into(), self.len)
    }
}

/// Quote style used for string or key-value arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QuoteStyle {
    /// Double-quoted string (`"..."`).
    Double,
    /// Single-quoted string (`'...'`).
    Single,
}

/// Lexical classification of an AST [`Argument`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArgKind {
    /// Unquoted token (may contain `${var}`, `{2,4}`, `{tenant_id}`, or escaped chars).
    Unquoted,
    /// Double-quoted string (`"..."`).
    DoubleQuoted,
    /// Single-quoted string (`'...'`).
    SingleQuoted,
    /// Key-value argument whose value portion is quoted (e.g., `expect_body="ok"`).
    KvQuoted {
        /// Key prefix before `=`.
        key: String,
        /// Quote style of the value portion.
        quote: QuoteStyle,
    },
}

/// A single lexical argument within a [`Statement`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argument {
    /// Unescaped semantic text of the argument.
    pub value: String,
    /// Raw source text slice as written in the `.conf` file.
    pub raw: String,
    /// Lexical classification of this argument.
    pub kind: ArgKind,
    /// Source span of this argument.
    pub span: SourceSpan,
}

impl Argument {
    /// Returns the unescaped text value of this argument.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }
}

/// A directive or block statement (`head arg1 arg2;` or `head arg1 { ... }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    /// Leading token (directive name, or arbitrary key inside `map`/`geo`/`types` blocks).
    pub head: Argument,
    /// Remaining arguments following `head`.
    pub args: Vec<Argument>,
    /// Nested child statements if terminated by `{ ... }`, or `None` if terminated by `;`.
    pub block: Option<Vec<Statement>>,
    /// Full span from the start of `head` through the terminating `;` or `}`.
    pub span: SourceSpan,
}

impl Statement {
    /// Returns the leading directive/key string.
    #[must_use]
    pub fn name(&self) -> &str {
        self.head.as_str()
    }

    /// Returns `true` if this statement has a `{ ... }` block body.
    #[must_use]
    pub fn is_block(&self) -> bool {
        self.block.is_some()
    }
}

/// Top-level parsed Nginx `.conf` file AST.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ConfigFile {
    /// Identifier of the source file.
    pub file_id: FileId,
    /// Top-level statements in declaration order.
    pub statements: Vec<Statement>,
}

/// Lexer and parser errors preserving exact source spans and stable `NGN-E00xx` codes.
#[derive(Debug, Clone, PartialEq, Eq, Error, Diagnostic)]
pub enum ParseError {
    /// Unterminated single- or double-quoted string literal.
    #[error("unterminated string literal at line {}, col {}", span.line, span.col)]
    #[diagnostic(
        code("NGN-E0001"),
        help("close the string literal with a matching quote")
    )]
    UnterminatedString {
        /// Span where the string started.
        span: SourceSpan,
    },

    /// Directive statement missing its terminating `;` or `{`.
    #[error("missing semicolon ';' or block '{{' at line {}, col {}", span.line, span.col)]
    #[diagnostic(code("NGN-E0002"), help("terminate simple directives with ';'"))]
    MissingSemicolon {
        /// Span where termination was expected.
        span: SourceSpan,
    },

    /// Block opened with `{` without a matching closing `}`.
    #[error("unclosed block '{{' opened at line {}, col {}", span.line, span.col)]
    #[diagnostic(code("NGN-E0003"), help("add a matching closing '}}'"))]
    UnclosedBlock {
        /// Span of the opening `{`.
        span: SourceSpan,
    },

    /// Unexpected token encountered during parsing.
    #[error("unexpected token '{found}' at line {}, col {}", span.line, span.col)]
    #[diagnostic(code("NGN-E0002"))]
    UnexpectedToken {
        /// Unexpected token text.
        found: String,
        /// Span of the unexpected token.
        span: SourceSpan,
    },
}

impl ParseError {
    /// Returns the source span associated with this parse error.
    #[must_use]
    pub const fn span(&self) -> SourceSpan {
        match self {
            Self::UnterminatedString { span }
            | Self::MissingSemicolon { span }
            | Self::UnclosedBlock { span }
            | Self::UnexpectedToken { span, .. } => *span,
        }
    }
}

/// Parses an Nginx `.conf` source string into a source-spanned [`ConfigFile`] AST.
///
/// Stage-0 bootstrap stub; full lexer and recursive-descent parser are implemented in `ast-parser`.
pub fn parse_str(file_id: FileId, src: &str) -> Result<ConfigFile, ParseError> {
    let trimmed = src.trim();
    if trimmed.is_empty() {
        return Ok(ConfigFile {
            file_id,
            statements: Vec::new(),
        });
    }
    Err(ParseError::UnexpectedToken {
        found: trimmed.chars().take(16).collect(),
        span: SourceSpan::new(file_id, 0, trimmed.len().min(16), 1, 1),
    })
}
