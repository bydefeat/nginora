//! Structure- and comment-preserving `.conf` formatter for [`ConfigFile`] ASTs.
//!
//! Traversal is strictly iterative (zero call-stack recursion) and enforces a hard nesting bound
//! (`<= MAX_FORMAT_DEPTH = 128`) so merged or programmatically constructed deep ASTs can never
//! cause stack overflow (`NGN-SEC-048`). Optional secret redaction mode redacts all arguments on
//! secret directives, sensitive `key=value` parameters, and URL credentials (`NGN-SEC-053`).

use crate::ast::{Argument, Comment, ConfigFile, Statement, Trivia, TriviaKind};
use crate::error::{FormatError, ParseError};
use crate::parser::{MAX_BLOCK_DEPTH, parse_str};
use crate::span::{FileId, SourceSpan};

/// Maximum block nesting depth permitted during AST formatting and traversal.
pub const MAX_FORMAT_DEPTH: usize = MAX_BLOCK_DEPTH;

/// Directive names whose arguments carry secrets and must be fully redacted in safe dumps.
pub const SECRET_DIRECTIVES: &[&str] = &[
    "ssl_certificate_key",
    "proxy_ssl_certificate_key",
    "grpc_ssl_certificate_key",
    "bearer_token",
    "dns_token",
    "eab_hmac_key",
    "auth_jwt_secret",
    "auth_hmac_secret",
    "auth_apikey_client",
    "auth_apikey_clients",
    "secret",
    "secret_file",
    "rate_limit_backend",
];

/// Returns `true` if `name` is a directive whose arguments contain sensitive material.
#[must_use]
pub fn is_secret_directive(name: &str) -> bool {
    SECRET_DIRECTIVES.contains(&name)
}

/// Returns `true` if a `key=value` argument key refers to sensitive credential material.
#[must_use]
pub fn is_secret_kv_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "secret"
            | "secret_file"
            | "token"
            | "bearer_token"
            | "dns_token"
            | "api_key"
            | "apikey"
            | "password"
            | "passwd"
            | "auth_token"
            | "private_key"
    )
}

/// Redacts embedded `user:pass@` credentials in a URL-like raw token, preserving quotes if present.
#[must_use]
pub fn redact_url_userinfo(raw: &str) -> Option<String> {
    let scheme_pos = raw.find("://")?;
    let after_scheme = scheme_pos.saturating_add(3);
    let rest = raw.get(after_scheme..)?;
    let auth_end = rest.find(['/', '?', '#', '"', '\'']).unwrap_or(rest.len());
    let authority = rest.get(..auth_end)?;
    let at_pos = authority.rfind('@')?;
    let prefix = raw.get(..after_scheme)?;
    let suffix = rest.get(at_pos..)?;
    Some(format!("{prefix}[REDACTED]{suffix}"))
}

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

/// Explicit heap frame for iterative, stack-overflow-proof block formatting.
struct BlockFrame<'a> {
    statements: &'a [Statement],
    next_idx: usize,
    depth: usize,
    has_emitted_item: bool,
    trailing_trivia: &'a [Trivia],
    closing_comment: Option<&'a Comment>,
    is_root: bool,
}

/// Deterministic, idempotent, iteratively bounded Nginx `.conf` formatter preserving block
/// hierarchy and comments.
#[derive(Debug, Clone)]
pub struct ConfigFormatter {
    options: FormatOptions,
    max_depth: usize,
    redact_secrets: bool,
}

impl Default for ConfigFormatter {
    fn default() -> Self {
        Self::new(FormatOptions::default())
    }
}

impl ConfigFormatter {
    /// Creates a new [`ConfigFormatter`] with the specified [`FormatOptions`], bounded at
    /// [`MAX_FORMAT_DEPTH`] (`128`).
    #[must_use]
    pub const fn new(options: FormatOptions) -> Self {
        Self {
            options,
            max_depth: MAX_FORMAT_DEPTH,
            redact_secrets: false,
        }
    }

    /// Creates a [`ConfigFormatter`] configured to redact all secret directive arguments,
    /// sensitive `key=value` parameters, and URL credentials (`NGN-SEC-053`).
    #[must_use]
    pub const fn redacted() -> Self {
        Self {
            options: FormatOptions {
                indent_width: 4,
                use_tabs: false,
                preserve_comments: true,
                preserve_blank_lines: true,
            },
            max_depth: MAX_FORMAT_DEPTH,
            redact_secrets: true,
        }
    }

    /// Configures the maximum block nesting depth (clamped to [`MAX_FORMAT_DEPTH`] = `128`).
    #[must_use]
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = if max_depth > MAX_FORMAT_DEPTH {
            MAX_FORMAT_DEPTH
        } else {
            max_depth
        };
        self
    }

    /// Enables or disables secret argument redaction during formatting.
    #[must_use]
    pub const fn with_redact_secrets(mut self, redact_secrets: bool) -> Self {
        self.redact_secrets = redact_secrets;
        self
    }

    /// Returns the effective maximum nesting depth enforced by this formatter (`<= 128`).
    #[must_use]
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Formats a parsed [`ConfigFile`] AST iteratively with strict depth enforcement.
    ///
    /// Returns [`FormatError::MaxDepthExceeded`] if any nested block exceeds [`Self::max_depth`].
    pub fn try_format(&self, config: &ConfigFile) -> Result<String, FormatError> {
        self.format_internal(config, true)
    }

    /// Formats a parsed [`ConfigFile`] AST back into canonical Nginx `.conf` text without risking
    /// stack overflow.
    ///
    /// If a programmatically constructed or merged AST exceeds [`Self::max_depth`] (`<= 128`),
    /// blocks beyond the bound are safely truncated with a bounded comment marker instead of
    /// descending further.
    #[must_use]
    pub fn format(&self, config: &ConfigFile) -> String {
        self.format_internal(config, false).unwrap_or_default()
    }

    fn format_internal(
        &self,
        config: &ConfigFile,
        fail_on_depth_exceeded: bool,
    ) -> Result<String, FormatError> {
        let mut out = String::new();
        let mut stack = Vec::with_capacity(16);
        stack.push(BlockFrame {
            statements: &config.statements,
            next_idx: 0,
            depth: 0,
            has_emitted_item: false,
            trailing_trivia: &config.trailing_trivia,
            closing_comment: None,
            is_root: true,
        });

        while let Some(frame) = stack.last_mut() {
            if let Some(stmt) = frame.statements.get(frame.next_idx) {
                frame.next_idx += 1;
                let depth = frame.depth;

                if stmt.block.is_some() && depth >= self.max_depth {
                    if fail_on_depth_exceeded {
                        return Err(FormatError::MaxDepthExceeded {
                            max_depth: self.max_depth,
                            span: stmt.span,
                        });
                    }
                    self.format_leading_trivia(
                        &stmt.leading_trivia,
                        depth,
                        &mut frame.has_emitted_item,
                        &mut out,
                    );
                    self.write_indent(depth, &mut out);
                    out.push_str("# [nginora: block nesting exceeded max depth ");
                    out.push_str(&self.max_depth.to_string());
                    out.push_str("]\n");
                    frame.has_emitted_item = true;
                    continue;
                }

                self.format_leading_trivia(
                    &stmt.leading_trivia,
                    depth,
                    &mut frame.has_emitted_item,
                    &mut out,
                );

                self.write_indent(depth, &mut out);
                out.push_str(&stmt.head.raw);
                for arg in &stmt.args {
                    out.push(' ');
                    self.write_argument(stmt.name(), arg, &mut out);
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
                        frame.has_emitted_item = true;
                    } else {
                        out.push_str(" {");
                        if self.options.preserve_comments
                            && let Some(comment) = &stmt.block_open_comment
                        {
                            out.push(' ');
                            out.push_str(comment.text.trim_end());
                        }
                        out.push('\n');
                        frame.has_emitted_item = true;

                        stack.push(BlockFrame {
                            statements: children,
                            next_idx: 0,
                            depth: depth.saturating_add(1),
                            has_emitted_item: false,
                            trailing_trivia: &stmt.block_trailing_trivia,
                            closing_comment: stmt.trailing_comment.as_ref(),
                            is_root: false,
                        });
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
                    frame.has_emitted_item = true;
                }
            } else if let Some(mut finished) = stack.pop() {
                if finished.is_root {
                    self.format_trivia(
                        finished.trailing_trivia,
                        0,
                        &mut finished.has_emitted_item,
                        &mut out,
                    );
                } else {
                    self.format_trivia(
                        finished.trailing_trivia,
                        finished.depth,
                        &mut finished.has_emitted_item,
                        &mut out,
                    );
                    let parent_depth = finished.depth.saturating_sub(1);
                    self.write_indent(parent_depth, &mut out);
                    out.push('}');
                    if self.options.preserve_comments
                        && let Some(comment) = finished.closing_comment
                    {
                        out.push(' ');
                        out.push_str(comment.text.trim_end());
                    }
                    out.push('\n');
                }
            }
        }

        Ok(out)
    }

    fn write_argument(&self, stmt_name: &str, arg: &Argument, out: &mut String) {
        if !self.redact_secrets {
            out.push_str(&arg.raw);
            return;
        }
        if is_secret_directive(stmt_name) {
            out.push_str("\"[REDACTED]\"");
            return;
        }
        if let Some((key, _val)) = arg.kv_parts()
            && is_secret_kv_key(key)
        {
            out.push_str(key);
            out.push_str("=\"[REDACTED]\"");
            return;
        }
        if let Some(redacted_url) = redact_url_userinfo(&arg.raw) {
            out.push_str(&redacted_url);
            return;
        }
        out.push_str(&arg.raw);
    }

    fn write_indent(&self, depth: usize, out: &mut String) {
        let clamped_depth = depth.min(MAX_FORMAT_DEPTH.saturating_add(1));
        if self.options.use_tabs {
            for _ in 0..clamped_depth {
                out.push('\t');
            }
        } else {
            let spaces = clamped_depth.saturating_mul(self.options.indent_width);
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
}

/// Iteratively collects all secret argument [`SourceSpan`]s across a [`ConfigFile`] AST,
/// enforcing [`MAX_FORMAT_DEPTH`] (`128`) without recursion.
///
/// Captures **all** arguments of multi-arg secret directives (e.g., `bearer_token tok1 tok2;`),
/// sensitive `key=value` arguments, and URL arguments containing embedded userinfo credentials.
pub fn collect_secret_arg_spans(config: &ConfigFile) -> Result<Vec<SourceSpan>, FormatError> {
    let mut spans = Vec::new();
    let mut stack: Vec<(&[Statement], usize)> = vec![(&config.statements, 0)];

    while let Some((stmts, depth)) = stack.pop() {
        for stmt in stmts {
            let name = stmt.name();
            if is_secret_directive(name) {
                for arg in &stmt.args {
                    spans.push(arg.span);
                }
            } else {
                for arg in &stmt.args {
                    let is_secret_kv = arg.kv_parts().is_some_and(|(k, _)| is_secret_kv_key(k));
                    if is_secret_kv || redact_url_userinfo(&arg.raw).is_some() {
                        spans.push(arg.span);
                    }
                }
            }
            if let Some(children) = &stmt.block {
                if depth >= MAX_FORMAT_DEPTH {
                    return Err(FormatError::MaxDepthExceeded {
                        max_depth: MAX_FORMAT_DEPTH,
                        span: stmt.span,
                    });
                }
                stack.push((children.as_slice(), depth.saturating_add(1)));
            }
        }
    }

    spans.sort_by_key(|s| (s.file_id, s.offset));
    Ok(spans)
}

/// Formats a parsed [`ConfigFile`] AST with default [`FormatOptions`].
#[must_use]
pub fn format_config(config: &ConfigFile) -> String {
    ConfigFormatter::default().format(config)
}

/// Formats a parsed [`ConfigFile`] AST with default [`FormatOptions`], failing with
/// [`FormatError::MaxDepthExceeded`] if block nesting exceeds [`MAX_FORMAT_DEPTH`] (`128`).
pub fn try_format_config(config: &ConfigFile) -> Result<String, FormatError> {
    ConfigFormatter::default().try_format(config)
}

/// Formats a parsed [`ConfigFile`] AST with all secret arguments redacted to `"[REDACTED]"`.
#[must_use]
pub fn format_config_redacted(config: &ConfigFile) -> String {
    ConfigFormatter::redacted().format(config)
}

/// Formats a parsed [`ConfigFile`] AST with all secret arguments redacted to `"[REDACTED]"`,
/// failing with [`FormatError::MaxDepthExceeded`] if block nesting exceeds [`MAX_FORMAT_DEPTH`].
pub fn try_format_config_redacted(config: &ConfigFile) -> Result<String, FormatError> {
    ConfigFormatter::redacted().try_format(config)
}

/// Parses and formats an Nginx `.conf` string with default [`FormatOptions`].
pub fn format_str(file_id: FileId, src: &str) -> Result<String, ParseError> {
    let ast = parse_str(file_id, src)?;
    Ok(format_config(&ast))
}
