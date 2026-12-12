//! Structure- and comment-preserving `.conf` formatter for [`ConfigFile`] ASTs.

use crate::ast::{ConfigFile, Statement, Trivia, TriviaKind};
use crate::error::ParseError;
use crate::parser::parse_str;
use crate::span::FileId;

/// Formatting options for [`ConfigFormatter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatOptions {
    /// Number of spaces per indentation level when `use_tabs` is `false`.
    pub indent_width: usize,
    /// Use a single tab per indentation level instead of spaces.
    pub use_tabs: bool,
    /// Preserve `#` comments attached to statements, blocks, and EOF.
    pub preserve_comments: bool,
    /// Preserve single blank lines separating logical groups of directives.
    pub preserve_blank_lines: bool,
}

impl Default for FormatOptions {
    fn default() -> Self {
        Self {
            indent_width: 4,
            use_tabs: false,
            preserve_comments: true,
            preserve_blank_lines: true,
        }
    }
}

/// Deterministic, idempotent Nginx `.conf` formatter preserving block hierarchy and comments.
#[derive(Debug, Clone, Default)]
pub struct ConfigFormatter {
    options: FormatOptions,
}

impl ConfigFormatter {
    /// Creates a new [`ConfigFormatter`] with the specified [`FormatOptions`].
    #[must_use]
    pub const fn new(options: FormatOptions) -> Self {
        Self { options }
    }

    /// Formats a parsed [`ConfigFile`] AST back into canonical Nginx `.conf` text.
    #[must_use]
    pub fn format(&self, config: &ConfigFile) -> String {
        let mut out = String::new();
        let mut has_emitted_item = false;

        for stmt in &config.statements {
            self.format_statement(stmt, 0, &mut has_emitted_item, &mut out);
        }

        self.format_trivia(&config.trailing_trivia, 0, &mut has_emitted_item, &mut out);

        out
    }

    fn write_indent(&self, depth: usize, out: &mut String) {
        if self.options.use_tabs {
            for _ in 0..depth {
                out.push('\t');
            }
        } else {
            let spaces = depth.saturating_mul(self.options.indent_width);
            for _ in 0..spaces {
                out.push(' ');
            }
        }
    }

    fn format_trivia(
        &self,
        trivia: &[Trivia],
        depth: usize,
        has_emitted_item: &mut bool,
        out: &mut String,
    ) {
        let mut pending_blank_line = false;

        for item in trivia {
            match item.kind {
                TriviaKind::Whitespace => {
                    if *has_emitted_item && self.options.preserve_blank_lines {
                        let newlines = item.text.bytes().filter(|&b| b == b'\n').count();
                        if newlines >= 2 {
                            pending_blank_line = true;
                        }
                    }
                }
                TriviaKind::Comment => {
                    if !self.options.preserve_comments {
                        continue;
                    }
                    if pending_blank_line {
                        out.push('\n');
                        pending_blank_line = false;
                    }
                    self.write_indent(depth, out);
                    out.push_str(item.text.trim_end());
                    out.push('\n');
                    *has_emitted_item = true;
                }
            }
        }

        if pending_blank_line && *has_emitted_item {
            // Caller will emit the next statement if one follows; blank line before EOF is avoided.
        }
    }

    fn format_leading_trivia(
        &self,
        trivia: &[Trivia],
        depth: usize,
        has_emitted_item: &mut bool,
        out: &mut String,
    ) {
        let mut pending_blank_line = false;

        for item in trivia {
            match item.kind {
                TriviaKind::Whitespace => {
                    if *has_emitted_item && self.options.preserve_blank_lines {
                        let newlines = item.text.bytes().filter(|&b| b == b'\n').count();
                        if newlines >= 2 {
                            pending_blank_line = true;
                        }
                    }
                }
                TriviaKind::Comment => {
                    if !self.options.preserve_comments {
                        continue;
                    }
                    if pending_blank_line {
                        out.push('\n');
                        pending_blank_line = false;
                    }
                    self.write_indent(depth, out);
                    out.push_str(item.text.trim_end());
                    out.push('\n');
                    *has_emitted_item = true;
                }
            }
        }

        if pending_blank_line && *has_emitted_item {
            out.push('\n');
        }
    }

    fn format_statement(
        &self,
        stmt: &Statement,
        depth: usize,
        has_emitted_item: &mut bool,
        out: &mut String,
    ) {
        self.format_leading_trivia(&stmt.leading_trivia, depth, has_emitted_item, out);

        self.write_indent(depth, out);
        out.push_str(&stmt.head.raw);
        for arg in &stmt.args {
            out.push(' ');
            out.push_str(&arg.raw);
        }

        if let Some(children) = &stmt.block {
            let has_inner_comments = self.options.preserve_comments
                && (stmt.block_open_comment.is_some()
                    || stmt
                        .block_trailing_trivia
                        .iter()
                        .any(|t| t.kind == TriviaKind::Comment));

            if children.is_empty() && !has_inner_comments {
                out.push_str(" {}");
                if self.options.preserve_comments
                    && let Some(comment) = &stmt.trailing_comment
                {
                    out.push(' ');
                    out.push_str(comment.text.trim_end());
                }
                out.push('\n');
            } else {
                out.push_str(" {");
                if self.options.preserve_comments
                    && let Some(comment) = &stmt.block_open_comment
                {
                    out.push(' ');
                    out.push_str(comment.text.trim_end());
                }
                out.push('\n');

                let mut child_emitted = false;
                for child in children {
                    self.format_statement(child, depth + 1, &mut child_emitted, out);
                }
                self.format_trivia(
                    &stmt.block_trailing_trivia,
                    depth + 1,
                    &mut child_emitted,
                    out,
                );

                self.write_indent(depth, out);
                out.push('}');
                if self.options.preserve_comments
                    && let Some(comment) = &stmt.trailing_comment
                {
                    out.push(' ');
                    out.push_str(comment.text.trim_end());
                }
                out.push('\n');
            }
        } else {
            out.push(';');
            if self.options.preserve_comments
                && let Some(comment) = &stmt.trailing_comment
            {
                out.push(' ');
                out.push_str(comment.text.trim_end());
            }
            out.push('\n');
        }

        *has_emitted_item = true;
    }
}

/// Formats a parsed [`ConfigFile`] AST with default [`FormatOptions`].
#[must_use]
pub fn format_config(config: &ConfigFile) -> String {
    ConfigFormatter::default().format(config)
}

/// Parses and formats an Nginx `.conf` string with default [`FormatOptions`].
pub fn format_str(file_id: FileId, src: &str) -> Result<String, ParseError> {
    let ast = parse_str(file_id, src)?;
    Ok(format_config(&ast))
}
