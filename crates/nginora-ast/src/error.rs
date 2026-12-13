//! Lexer and parser diagnostics with exact source spans and `NGN-E00xx` codes.

use miette::Diagnostic;
use thiserror::Error;

use crate::span::SourceSpan;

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

    /// Returns the stable Nginora diagnostic code for this parse error.
    #[must_use]
    pub const fn code_str(&self) -> &'static str {
        match self {
            Self::UnterminatedString { .. } => "NGN-E0001",
            Self::MissingSemicolon { .. } | Self::UnexpectedToken { .. } => "NGN-E0002",
            Self::UnclosedBlock { .. } => "NGN-E0003",
        }
    }
}

/// Errors returned by bounded AST formatting and traversal helpers.
#[derive(Debug, Clone, PartialEq, Eq, Error, Diagnostic)]
pub enum FormatError {
    /// AST block nesting exceeded the maximum permitted depth (`MAX_BLOCK_DEPTH = 128`).
    #[error(
        "block nesting depth exceeds maximum of {max_depth} at line {}, col {}",
        span.line,
        span.col
    )]
    #[diagnostic(
        code("NGN-E0006"),
        help("reduce nested block depth to at most 128 levels")
    )]
    MaxDepthExceeded {
        /// Maximum permitted block nesting depth.
        max_depth: usize,
        /// Source span of the block that exceeded the limit.
        span: SourceSpan,
    },
}

impl FormatError {
    /// Returns the source span associated with this format error.
    #[must_use]
    pub const fn span(&self) -> SourceSpan {
        match self {
            Self::MaxDepthExceeded { span, .. } => *span,
        }
    }

    /// Returns the stable Nginora diagnostic code for this format error.
    #[must_use]
    pub const fn code_str(&self) -> &'static str {
        match self {
            Self::MaxDepthExceeded { .. } => "NGN-E0006",
        }
    }
}
