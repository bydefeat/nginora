//! Core lossless Nginx `.conf` AST node definitions.

use serde::{Deserialize, Serialize};

use crate::span::{FileId, SourceSpan};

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

/// A parsed interpolation segment inside an [`Argument`].
///
/// Nginx supports `$var` and `${var}` interpolation inside unquoted tokens as well as
/// both double-quoted and single-quoted strings; escaped `\$` is emitted as literal `$`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArgToken {
    /// Literal unescaped text segment.
    Literal(String),
    /// Unbraced variable reference (`$host`, `$http_upgrade`, `$1`).
    Var {
        /// Variable name without the leading `$`.
        name: String,
        /// Exact source span covering `$name`.
        span: SourceSpan,
    },
    /// Braced variable reference (`${host}`, `${uri}`).
    BracedVar {
        /// Variable name inside `${...}`.
        name: String,
        /// Exact source span covering `${name}`.
        span: SourceSpan,
    },
}

/// A preserved `# ...` comment with its exact source span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comment {
    /// Comment text including the leading `#` (without trailing newline).
    pub text: String,
    /// Source span of the comment.
    pub span: SourceSpan,
}

/// Classification of a non-semantic trivia item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TriviaKind {
    /// Whitespace sequence (` `, `\t`, `\r`, `\n`).
    Whitespace,
    /// Line comment starting with `#` through end-of-line.
    Comment,
}

/// A preserved trivia item (whitespace or `#` comment) with exact raw text and span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trivia {
    /// Trivia classification.
    pub kind: TriviaKind,
    /// Raw source text of the trivia item.
    pub text: String,
    /// Source span of the trivia item.
    pub span: SourceSpan,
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
    /// Pre-tokenized literal and `$var`/`${var}` segments of this argument.
    #[serde(default)]
    pub tokens: Vec<ArgToken>,
}

impl Argument {
    /// Returns the unescaped text value of this argument.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// Returns `true` if this argument contains at least one unescaped `$var` or `${var}` token.
    #[must_use]
    pub fn has_variables(&self) -> bool {
        self.tokens
            .iter()
            .any(|tok| matches!(tok, ArgToken::Var { .. } | ArgToken::BracedVar { .. }))
    }

    /// If this argument is a `key=value` pair (either [`ArgKind::KvQuoted`] or an unquoted
    /// `key=value` token), returns `Some((key, value))`.
    #[must_use]
    pub fn kv_parts(&self) -> Option<(&str, &str)> {
        match &self.kind {
            ArgKind::KvQuoted { key, .. } => {
                let prefix_len = key.len().saturating_add(1);
                let val = self.value.get(prefix_len..)?;
                Some((key.as_str(), val))
            }
            ArgKind::Unquoted => self.value.split_once('='),
            ArgKind::DoubleQuoted | ArgKind::SingleQuoted => None,
        }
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
    /// Preserved whitespace and comments immediately preceding this statement.
    #[serde(default)]
    pub leading_trivia: Vec<Trivia>,
    /// Optional inline `#` comment on the same line immediately after `{`.
    #[serde(default)]
    pub block_open_comment: Option<Comment>,
    /// Optional inline `#` comment on the same line immediately after `;` or `}`.
    #[serde(default)]
    pub trailing_comment: Option<Comment>,
    /// Preserved whitespace and comments inside `{ ... }` after the final child statement.
    #[serde(default)]
    pub block_trailing_trivia: Vec<Trivia>,
}

/// Alias for [`Statement`] matching architecture documentation terminology.
pub type Directive = Statement;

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

    /// Returns an iterator over all leading comments attached to this statement.
    pub fn leading_comments(&self) -> impl Iterator<Item = &Trivia> {
        self.leading_trivia
            .iter()
            .filter(|t| t.kind == TriviaKind::Comment)
    }
}

/// Top-level parsed Nginx `.conf` file AST.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ConfigFile {
    /// Identifier of the source file.
    pub file_id: FileId,
    /// Top-level statements in declaration order.
    pub statements: Vec<Statement>,
    /// Preserved trailing whitespace and comments at end-of-file.
    #[serde(default)]
    pub trailing_trivia: Vec<Trivia>,
}

impl ConfigFile {
    /// Returns an iterator over trailing comments at end-of-file.
    pub fn trailing_comments(&self) -> impl Iterator<Item = &Trivia> {
        self.trailing_trivia
            .iter()
            .filter(|t| t.kind == TriviaKind::Comment)
    }
}
