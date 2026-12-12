//! Lossless, zero-panic Nginx `.conf` lexer with exact byte and line/column spans.

use serde::{Deserialize, Serialize};

use crate::ast::{ArgKind, ArgToken, QuoteStyle};
use crate::error::ParseError;
use crate::span::{FileId, SourceSpan};

/// Lexical token kind produced by [`Lexer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenKind {
    /// Contiguous whitespace (` `, `\t`, `\r`, `\n`).
    Whitespace,
    /// Line comment (`# ...`, excluding trailing newline).
    Comment,
    /// Semicolon `;`.
    Semicolon,
    /// Block-opening brace `{`.
    LBrace,
    /// Block-closing brace `}`.
    RBrace,
    /// Statement argument (unquoted, double-quoted, single-quoted, or `key="val"`).
    Arg {
        /// Unescaped semantic value.
        value: String,
        /// Lexical kind of the argument.
        kind: ArgKind,
        /// Pre-tokenized literal and `$var`/`${var}` segments.
        tokens: Vec<ArgToken>,
    },
}

/// A single lexical token with its raw source slice and exact [`SourceSpan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    /// Token classification and decoded payload.
    pub kind: TokenKind,
    /// Raw source text slice as written in the `.conf` file.
    pub raw: String,
    /// Exact source span of the token.
    pub span: SourceSpan,
}

/// Streaming, strictly synchronous Nginx `.conf` lexer.
#[derive(Debug, Clone)]
pub struct Lexer<'a> {
    file_id: FileId,
    src: &'a str,
    pos: usize,
    line: usize,
    col: usize,
    at_stmt_head: bool,
}

impl<'a> Lexer<'a> {
    /// Creates a new [`Lexer`] positioned at the start of `src`.
    #[must_use]
    pub const fn new(file_id: FileId, src: &'a str) -> Self {
        Self {
            file_id,
            src,
            pos: 0,
            line: 1,
            col: 1,
            at_stmt_head: true,
        }
    }

    /// Tokenizes the entire source string into a `Vec<Token>`, preserving all trivia.
    pub fn tokenize(file_id: FileId, src: &'a str) -> Result<Vec<Token>, ParseError> {
        let mut lexer = Self::new(file_id, src);
        let mut tokens = Vec::new();
        while let Some(tok) = lexer.next_token()? {
            tokens.push(tok);
        }
        Ok(tokens)
    }

    /// Returns the current EOF [`SourceSpan`] (zero-length at current cursor position).
    #[must_use]
    pub const fn current_span(&self) -> SourceSpan {
        SourceSpan::new(self.file_id, self.pos, 0, self.line, self.col)
    }

    /// Scans and returns the next [`Token`], or `Ok(None)` at EOF.
    pub fn next_token(&mut self) -> Result<Option<Token>, ParseError> {
        let Some(ch) = self.peek() else {
            return Ok(None);
        };

        if is_whitespace(ch) {
            return Ok(Some(self.scan_whitespace()));
        }

        if ch == '#' {
            return Ok(Some(self.scan_comment()));
        }

        if ch == ';' {
            let tok = self.scan_single_char(TokenKind::Semicolon);
            self.at_stmt_head = true;
            return Ok(Some(tok));
        }

        if ch == '{' {
            let tok = self.scan_single_char(TokenKind::LBrace);
            self.at_stmt_head = true;
            return Ok(Some(tok));
        }

        if ch == '}' {
            let tok = self.scan_single_char(TokenKind::RBrace);
            self.at_stmt_head = true;
            return Ok(Some(tok));
        }

        if ch == '"' {
            let tok = self.scan_quoted_token(QuoteStyle::Double)?;
            self.at_stmt_head = false;
            return Ok(Some(tok));
        }

        if ch == '\'' {
            let tok = self.scan_quoted_token(QuoteStyle::Single)?;
            self.at_stmt_head = false;
            return Ok(Some(tok));
        }

        let tok = self.scan_unquoted_or_kv()?;
        self.at_stmt_head = false;
        Ok(Some(tok))
    }

    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn slice(&self, start: usize, end: usize) -> &'a str {
        self.src.get(start..end).unwrap_or("")
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn peek_second(&self) -> Option<char> {
        let mut iter = self.rest().chars();
        iter.next()?;
        iter.next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn scan_single_char(&mut self, kind: TokenKind) -> Token {
        let start_offset = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        let _ = self.bump();
        let raw = self.slice(start_offset, self.pos).to_owned();
        Token {
            kind,
            span: SourceSpan::new(
                self.file_id,
                start_offset,
                self.pos.saturating_sub(start_offset),
                start_line,
                start_col,
            ),
            raw,
        }
    }

    fn scan_whitespace(&mut self) -> Token {
        let start_offset = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        while let Some(ch) = self.peek() {
            if is_whitespace(ch) {
                let _ = self.bump();
            } else {
                break;
            }
        }
        let raw = self.slice(start_offset, self.pos).to_owned();
        Token {
            kind: TokenKind::Whitespace,
            span: SourceSpan::new(
                self.file_id,
                start_offset,
                self.pos.saturating_sub(start_offset),
                start_line,
                start_col,
            ),
            raw,
        }
    }

    fn scan_comment(&mut self) -> Token {
        let start_offset = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        while let Some(ch) = self.peek() {
            if ch == '\n' || ch == '\r' {
                break;
            }
            let _ = self.bump();
        }
        let raw = self.slice(start_offset, self.pos).to_owned();
        Token {
            kind: TokenKind::Comment,
            span: SourceSpan::new(
                self.file_id,
                start_offset,
                self.pos.saturating_sub(start_offset),
                start_line,
                start_col,
            ),
            raw,
        }
    }

    fn scan_quoted_token(&mut self, quote: QuoteStyle) -> Result<Token, ParseError> {
        let start_offset = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        let mut value = String::new();
        let mut tokens = Vec::new();
        self.scan_quoted_body(quote, &mut value, &mut tokens)?;
        let raw = self.slice(start_offset, self.pos).to_owned();
        let kind = match quote {
            QuoteStyle::Double => ArgKind::DoubleQuoted,
            QuoteStyle::Single => ArgKind::SingleQuoted,
        };
        Ok(Token {
            kind: TokenKind::Arg {
                value,
                kind,
                tokens,
            },
            span: SourceSpan::new(
                self.file_id,
                start_offset,
                self.pos.saturating_sub(start_offset),
                start_line,
                start_col,
            ),
            raw,
        })
    }

    fn scan_quoted_body(
        &mut self,
        quote: QuoteStyle,
        value: &mut String,
        tokens: &mut Vec<ArgToken>,
    ) -> Result<(), ParseError> {
        let open_span = SourceSpan::new(self.file_id, self.pos, 1, self.line, self.col);
        let delimiter = match quote {
            QuoteStyle::Double => '"',
            QuoteStyle::Single => '\'',
        };
        // Consume opening quote.
        let _ = self.bump();

        loop {
            let Some(ch) = self.peek() else {
                return Err(ParseError::UnterminatedString { span: open_span });
            };

            if ch == delimiter {
                let _ = self.bump();
                return Ok(());
            }

            if ch == '\\' {
                let _ = self.bump();
                let Some(escaped) = self.bump() else {
                    return Err(ParseError::UnterminatedString { span: open_span });
                };
                match quote {
                    QuoteStyle::Double => match escaped {
                        '"' => push_literal_char(value, tokens, '"'),
                        '\\' => push_literal_char(value, tokens, '\\'),
                        'n' => push_literal_char(value, tokens, '\n'),
                        'r' => push_literal_char(value, tokens, '\r'),
                        't' => push_literal_char(value, tokens, '\t'),
                        '$' => push_literal_char(value, tokens, '$'),
                        other => {
                            push_literal_char(value, tokens, '\\');
                            push_literal_char(value, tokens, other);
                        }
                    },
                    QuoteStyle::Single => match escaped {
                        '\'' => push_literal_char(value, tokens, '\''),
                        '\\' => push_literal_char(value, tokens, '\\'),
                        '$' => push_literal_char(value, tokens, '$'),
                        other => {
                            push_literal_char(value, tokens, '\\');
                            push_literal_char(value, tokens, other);
                        }
                    },
                }
                continue;
            }

            if ch == '$' {
                self.scan_dollar_var(value, tokens);
                continue;
            }

            let _ = self.bump();
            push_literal_char(value, tokens, ch);
        }
    }

    fn scan_unquoted_or_kv(&mut self) -> Result<Token, ParseError> {
        let start_offset = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        let at_head = self.at_stmt_head;

        let mut value = String::new();
        let mut tokens = Vec::new();
        let mut kind = ArgKind::Unquoted;

        while let Some(ch) = self.peek() {
            if is_whitespace(ch) || matches!(ch, ';' | '}' | '"' | '\'') {
                break;
            }

            if ch == '=' {
                let prefix = self.slice(start_offset, self.pos);
                if is_bare_word(prefix)
                    && let Some(next_ch) = self.peek_second()
                    && (next_ch == '"' || next_ch == '\'')
                {
                    let key = prefix.to_owned();
                    let quote = if next_ch == '"' {
                        QuoteStyle::Double
                    } else {
                        QuoteStyle::Single
                    };
                    let _ = self.bump(); // consume '='
                    push_literal_char(&mut value, &mut tokens, '=');
                    self.scan_quoted_body(quote, &mut value, &mut tokens)?;
                    kind = ArgKind::KvQuoted { key, quote };
                    break;
                }
                let _ = self.bump();
                push_literal_char(&mut value, &mut tokens, '=');
                continue;
            }

            if ch == '{' {
                let prefix = self.slice(start_offset, self.pos);
                if at_head && is_bare_word(prefix) {
                    // Zero-argument block head immediately followed by `{` (e.g., `http{`, `events{`).
                    break;
                }
                if is_inline_brace_group(self.rest()) {
                    // Inline regex quantifier `{2,4}` or matchit parameter `{tenant_id}`, `{*rest}`.
                    while let Some(inner) = self.bump() {
                        push_literal_char(&mut value, &mut tokens, inner);
                        if inner == '}' {
                            break;
                        }
                    }
                    continue;
                }
                // Otherwise `{` begins a block.
                break;
            }

            if ch == '$' {
                self.scan_dollar_var(&mut value, &mut tokens);
                continue;
            }

            if ch == '\\' {
                let _ = self.bump();
                match self.peek() {
                    None => {
                        push_literal_char(&mut value, &mut tokens, '\\');
                        break;
                    }
                    Some(next)
                        if matches!(next, ' ' | '\t' | ';' | '{' | '}' | '"' | '\'' | '$') =>
                    {
                        let _ = self.bump();
                        push_literal_char(&mut value, &mut tokens, next);
                    }
                    Some('\r' | '\n') => {
                        push_literal_char(&mut value, &mut tokens, '\\');
                        break;
                    }
                    Some(next) => {
                        let _ = self.bump();
                        push_literal_char(&mut value, &mut tokens, '\\');
                        push_literal_char(&mut value, &mut tokens, next);
                    }
                }
                continue;
            }

            let _ = self.bump();
            push_literal_char(&mut value, &mut tokens, ch);
        }

        let raw = self.slice(start_offset, self.pos).to_owned();
        Ok(Token {
            kind: TokenKind::Arg {
                value,
                kind,
                tokens,
            },
            span: SourceSpan::new(
                self.file_id,
                start_offset,
                self.pos.saturating_sub(start_offset),
                start_line,
                start_col,
            ),
            raw,
        })
    }

    fn scan_dollar_var(&mut self, value: &mut String, tokens: &mut Vec<ArgToken>) {
        let dollar_offset = self.pos;
        let dollar_line = self.line;
        let dollar_col = self.col;
        let _ = self.bump(); // consume '$'

        match self.peek() {
            Some('{') => {
                if let Some(ident_len) = braced_var_ident_len(self.rest()) {
                    let _ = self.bump(); // consume '{'
                    let name_start = self.pos;
                    let mut consumed = 0usize;
                    while consumed < ident_len {
                        if let Some(ch) = self.bump() {
                            consumed += ch.len_utf8();
                        } else {
                            break;
                        }
                    }
                    let name = self.slice(name_start, self.pos).to_owned();
                    let _ = self.bump(); // consume '}'
                    let span = SourceSpan::new(
                        self.file_id,
                        dollar_offset,
                        self.pos.saturating_sub(dollar_offset),
                        dollar_line,
                        dollar_col,
                    );
                    value.push_str("${");
                    value.push_str(&name);
                    value.push('}');
                    tokens.push(ArgToken::BracedVar { name, span });
                } else {
                    push_literal_char(value, tokens, '$');
                }
            }
            Some(ch) if is_ident_start(ch) => {
                let name_start = self.pos;
                while let Some(c) = self.peek() {
                    if is_ident_continue(c) {
                        let _ = self.bump();
                    } else {
                        break;
                    }
                }
                let name = self.slice(name_start, self.pos).to_owned();
                let span = SourceSpan::new(
                    self.file_id,
                    dollar_offset,
                    self.pos.saturating_sub(dollar_offset),
                    dollar_line,
                    dollar_col,
                );
                value.push('$');
                value.push_str(&name);
                tokens.push(ArgToken::Var { name, span });
            }
            Some(ch) if ch.is_ascii_digit() => {
                let _ = self.bump();
                let name = ch.to_string();
                let span = SourceSpan::new(
                    self.file_id,
                    dollar_offset,
                    self.pos.saturating_sub(dollar_offset),
                    dollar_line,
                    dollar_col,
                );
                value.push('$');
                value.push(ch);
                tokens.push(ArgToken::Var { name, span });
            }
            _ => {
                push_literal_char(value, tokens, '$');
            }
        }
    }
}

fn push_literal_char(value: &mut String, tokens: &mut Vec<ArgToken>, ch: char) {
    value.push(ch);
    if let Some(ArgToken::Literal(last)) = tokens.last_mut() {
        last.push(ch);
    } else {
        tokens.push(ArgToken::Literal(ch.to_string()));
    }
}

const fn is_whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\r' | '\n')
}

const fn is_ident_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_'
}

const fn is_ident_continue(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn is_bare_word(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !is_ident_start(first) {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Checks if `rest` begins with `{ident}` (either `[A-Za-z_][A-Za-z0-9_]*` or `[0-9]+`)
/// and returns the byte length of `ident`.
fn braced_var_ident_len(rest: &str) -> Option<usize> {
    let after_open = rest.strip_prefix('{')?;
    let mut chars = after_open.chars();
    let first = chars.next()?;
    let mut byte_len = first.len_utf8();

    if is_ident_start(first) {
        for ch in chars {
            if ch == '}' {
                return Some(byte_len);
            }
            if is_ident_continue(ch) {
                byte_len += ch.len_utf8();
            } else {
                return None;
            }
        }
        None
    } else if first.is_ascii_digit() {
        for ch in chars {
            if ch == '}' {
                return Some(byte_len);
            }
            if ch.is_ascii_digit() {
                byte_len += ch.len_utf8();
            } else {
                return None;
            }
        }
        None
    } else {
        None
    }
}

/// Returns `true` if `rest` starts with a non-empty single-line `{...}` inline brace group
/// containing no whitespace, `;`, `{`, or newlines (e.g., `{2,4}`, `{tenant_id}`, `{*rest}`).
fn is_inline_brace_group(rest: &str) -> bool {
    let Some(after_open) = rest.strip_prefix('{') else {
        return false;
    };
    let mut inner_len = 0usize;
    for ch in after_open.chars() {
        match ch {
            '}' => return inner_len > 0,
            '{' | ';' | '\r' | '\n' | ' ' | '\t' => return false,
            _ => inner_len += 1,
        }
    }
    false
}
