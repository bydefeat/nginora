//! Recursive-descent parser transforming [`Token`] streams into a lossless [`ConfigFile`] AST.

use crate::ast::{Argument, Comment, ConfigFile, Statement, Trivia, TriviaKind};
use crate::error::ParseError;
use crate::lexer::{Lexer, Token, TokenKind};
use crate::span::{FileId, SourceSpan};

/// Maximum permitted nested block depth to prevent stack exhaustion on adversarial inputs.
pub const MAX_BLOCK_DEPTH: usize = 128;

/// Parsed contents of a block or top-level configuration file.
struct BlockBody {
    statements: Vec<Statement>,
    trailing_trivia: Vec<Trivia>,
    close_span: Option<SourceSpan>,
}

/// Recursive-descent Nginx `.conf` parser.
#[derive(Debug)]
pub struct Parser {
    file_id: FileId,
    tokens: Vec<Token>,
    cursor: usize,
    eof_span: SourceSpan,
}

impl Parser {
    /// Creates a new [`Parser`] by lexing `src`.
    pub fn from_str(file_id: FileId, src: &str) -> Result<Self, ParseError> {
        let mut lexer = Lexer::new(file_id, src);
        let mut tokens = Vec::new();
        while let Some(tok) = lexer.next_token()? {
            tokens.push(tok);
        }
        let eof_span = lexer.current_span();
        Ok(Self {
            file_id,
            tokens,
            cursor: 0,
            eof_span,
        })
    }

    /// Parses the token stream into a [`ConfigFile`] AST.
    pub fn parse_config(mut self) -> Result<ConfigFile, ParseError> {
        let body = self.parse_block_body(None, 0)?;
        Ok(ConfigFile {
            file_id: self.file_id,
            statements: body.statements,
            trailing_trivia: body.trailing_trivia,
        })
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.cursor)
    }

    fn peek_at(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.cursor.saturating_add(offset))
    }

    fn bump(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.cursor).cloned()?;
        self.cursor += 1;
        Some(tok)
    }

    fn collect_trivia(&mut self) -> Vec<Trivia> {
        let mut trivia = Vec::new();
        while let Some(tok) = self.peek() {
            let kind = match tok.kind {
                TokenKind::Whitespace => TriviaKind::Whitespace,
                TokenKind::Comment => TriviaKind::Comment,
                _ => break,
            };
            if let Some(consumed) = self.bump() {
                trivia.push(Trivia {
                    kind,
                    text: consumed.raw,
                    span: consumed.span,
                });
            }
        }
        trivia
    }

    /// Consumes an inline `# comment` on the same line (preceded only by spaces/tabs).
    /// Leaves newlines and subsequent lines untouched for the next statement's `leading_trivia`.
    fn collect_same_line_comment(&mut self) -> Option<Comment> {
        let mut lookahead = 0usize;
        while let Some(tok) = self.peek_at(lookahead) {
            match tok.kind {
                TokenKind::Whitespace => {
                    if tok.raw.contains('\n') || tok.raw.contains('\r') {
                        return None;
                    }
                    lookahead += 1;
                }
                TokenKind::Comment => {
                    for _ in 0..lookahead {
                        let _ = self.bump();
                    }
                    let comment_tok = self.bump()?;
                    return Some(Comment {
                        text: comment_tok.raw,
                        span: comment_tok.span,
                    });
                }
                _ => return None,
            }
        }
        None
    }

    fn parse_block_body(
        &mut self,
        open_brace_span: Option<SourceSpan>,
        depth: usize,
    ) -> Result<BlockBody, ParseError> {
        let mut statements = Vec::new();

        loop {
            let leading_trivia = self.collect_trivia();
            let Some(next) = self.peek() else {
                if let Some(open_span) = open_brace_span {
                    return Err(ParseError::UnclosedBlock { span: open_span });
                }
                return Ok(BlockBody {
                    statements,
                    trailing_trivia: leading_trivia,
                    close_span: None,
                });
            };

            match &next.kind {
                TokenKind::RBrace => {
                    let close_span = next.span;
                    if open_brace_span.is_some() {
                        let _ = self.bump();
                        return Ok(BlockBody {
                            statements,
                            trailing_trivia: leading_trivia,
                            close_span: Some(close_span),
                        });
                    }
                    return Err(ParseError::UnexpectedToken {
                        found: "}".to_owned(),
                        span: close_span,
                    });
                }
                TokenKind::Semicolon | TokenKind::LBrace => {
                    return Err(ParseError::UnexpectedToken {
                        found: next.raw.clone(),
                        span: next.span,
                    });
                }
                TokenKind::Arg { .. } => {
                    let stmt = self.parse_statement(leading_trivia, depth)?;
                    statements.push(stmt);
                }
                TokenKind::Whitespace | TokenKind::Comment => {
                    // Already drained by collect_trivia().
                    break;
                }
            }
        }

        if let Some(open_span) = open_brace_span {
            return Err(ParseError::UnclosedBlock { span: open_span });
        }
        Ok(BlockBody {
            statements,
            trailing_trivia: Vec::new(),
            close_span: None,
        })
    }

    fn parse_statement(
        &mut self,
        mut leading_trivia: Vec<Trivia>,
        depth: usize,
    ) -> Result<Statement, ParseError> {
        let Some(head_tok) = self.bump() else {
            return Err(ParseError::UnexpectedToken {
                found: "EOF".to_owned(),
                span: self.eof_span,
            });
        };
        let head = token_to_argument(head_tok)?;
        let mut args = Vec::new();

        loop {
            // Skip trivia between arguments, preserving any mid-directive comments.
            let mid_trivia = self.collect_trivia();
            for item in mid_trivia {
                if item.kind == TriviaKind::Comment {
                    leading_trivia.push(item);
                }
            }

            let Some(next) = self.peek() else {
                let missing_span = self.missing_semicolon_span(&head, &args);
                return Err(ParseError::MissingSemicolon { span: missing_span });
            };

            match &next.kind {
                TokenKind::Arg { .. } => {
                    if let Some(arg_tok) = self.bump() {
                        args.push(token_to_argument(arg_tok)?);
                    }
                }
                TokenKind::Semicolon => {
                    let semi_span = next.span;
                    let _ = self.bump();
                    let trailing_comment = self.collect_same_line_comment();
                    let span = head.span.merge(semi_span);
                    return Ok(Statement {
                        head,
                        args,
                        block: None,
                        span,
                        leading_trivia,
                        block_open_comment: None,
                        trailing_comment,
                        block_trailing_trivia: Vec::new(),
                    });
                }
                TokenKind::LBrace => {
                    let open_span = next.span;
                    if depth >= MAX_BLOCK_DEPTH {
                        return Err(ParseError::UnexpectedToken {
                            found: "{".to_owned(),
                            span: open_span,
                        });
                    }
                    let _ = self.bump();
                    let block_open_comment = self.collect_same_line_comment();
                    let body = self.parse_block_body(Some(open_span), depth + 1)?;
                    let trailing_comment = self.collect_same_line_comment();
                    let end_span = body.close_span.unwrap_or(open_span);
                    let span = head.span.merge(end_span);
                    return Ok(Statement {
                        head,
                        args,
                        block: Some(body.statements),
                        span,
                        leading_trivia,
                        block_open_comment,
                        trailing_comment,
                        block_trailing_trivia: body.trailing_trivia,
                    });
                }
                TokenKind::RBrace => {
                    return Err(ParseError::MissingSemicolon { span: next.span });
                }
                TokenKind::Whitespace | TokenKind::Comment => {}
            }
        }
    }

    fn missing_semicolon_span(&self, head: &Argument, args: &[Argument]) -> SourceSpan {
        let last = args.last().unwrap_or(head);
        SourceSpan::new(
            self.file_id,
            last.span.end_offset(),
            0,
            last.span.line,
            last.span.col.saturating_add(last.raw.chars().count()),
        )
    }
}

fn token_to_argument(tok: Token) -> Result<Argument, ParseError> {
    match tok.kind {
        TokenKind::Arg {
            value,
            kind,
            tokens,
        } => Ok(Argument {
            value,
            raw: tok.raw,
            kind,
            span: tok.span,
            tokens,
        }),
        _ => Err(ParseError::UnexpectedToken {
            found: tok.raw,
            span: tok.span,
        }),
    }
}

/// Parses an Nginx `.conf` source string into a source-spanned [`ConfigFile`] AST.
pub fn parse_str(file_id: FileId, src: &str) -> Result<ConfigFile, ParseError> {
    let parser = Parser::from_str(file_id, src)?;
    parser.parse_config()
}
