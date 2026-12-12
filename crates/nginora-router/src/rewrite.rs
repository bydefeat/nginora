//! `rewrite`, `return`, and safe declarative `if` evaluation engine.
//!
//! Matches `docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md` §4.5:
//! - Safe `if` executes strictly as an ordered guard predicate without creating a pseudo-location.
//! - Nginx truthiness: empty string `""` and `"0"` are falsy; all other values are truthy.
//! - `rewrite` preserves Nginx query string handling (`?` suffix suppresses appending original `$args`)
//!   and automatic `302` redirect when replacement starts with `http://`, `https://`, or `$scheme`.
//! - Enforces `MAX_INTERNAL_REDIRECTS = 10` to prevent infinite `rewrite ... last;` loops.

use bytes::BytesMut;
use nginora_config::{
    IfBlockConfig, IfCondition, ReturnDirective, RewriteFlag, RewriteRule, WafMode,
};
use regex::{Regex, RegexBuilder};
use smallvec::SmallVec;

use crate::RouterError;
use crate::template::{HeaderTemplate, TemplateString, compile_header_templates};
use crate::vars::VarEngine;

/// Maximum number of internal redirects (`rewrite ... last;`) permitted per request (matches Nginx).
pub const MAX_INTERNAL_REDIRECTS: u8 = 10;

/// Compiled `return <code> [body_or_url];` directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledReturn {
    /// HTTP status code (`200`, `301`, `302`, `403`, `444`, etc.).
    pub status: u16,
    /// Optional body text or redirect URL template.
    pub body_or_url: Option<TemplateString>,
}

impl CompiledReturn {
    /// Compiles a [`ReturnDirective`].
    #[must_use]
    pub fn compile(dir: &ReturnDirective) -> Self {
        Self {
            status: dir.status,
            body_or_url: dir.body_or_url.as_deref().map(TemplateString::compile),
        }
    }

    /// Evaluates the `return` directive against the current request variables.
    #[must_use]
    pub fn evaluate(&self, vars: &mut VarEngine<'_>) -> ReturnAction {
        let value = self.body_or_url.as_ref().map(|tpl| vars.render_string(tpl));
        let is_redirect = matches!(self.status, 301 | 302 | 303 | 307 | 308);
        ReturnAction {
            status: self.status,
            location: if is_redirect { value.clone() } else { None },
            body: if is_redirect { None } else { value },
        }
    }
}

/// Evaluated immediate HTTP response or redirect action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReturnAction {
    /// HTTP status code.
    pub status: u16,
    /// `Location` header value for 3xx redirects.
    pub location: Option<String>,
    /// Response body text for non-3xx responses.
    pub body: Option<String>,
}

/// Compiled `rewrite <regex> <replacement> [flag];` rule.
#[derive(Debug, Clone)]
pub struct CompiledRewriteRule {
    regex: Regex,
    replacement: TemplateString,
    flag: RewriteFlag,
    has_captures: bool,
    drop_original_args: bool,
    auto_redirect: bool,
}

impl CompiledRewriteRule {
    /// Compiles a [`RewriteRule`] using linear-time Rust `regex`.
    pub fn compile(rule: &RewriteRule) -> Result<Self, RouterError> {
        let regex = Regex::new(&rule.pattern).map_err(|err| RouterError::InvalidRegex {
            pattern: rule.pattern.clone(),
            reason: err.to_string(),
        })?;
        let has_captures = regex.captures_len() > 1;
        let auto_redirect = rule.replacement.starts_with("http://")
            || rule.replacement.starts_with("https://")
            || rule.replacement.starts_with("$scheme");

        let (clean_replacement, drop_original_args) =
            if let Some(stripped) = rule.replacement.strip_suffix('?') {
                (stripped, true)
            } else {
                (rule.replacement.as_str(), false)
            };

        Ok(Self {
            regex,
            replacement: TemplateString::compile(clean_replacement),
            flag: rule.flag,
            has_captures,
            drop_original_args,
            auto_redirect,
        })
    }

    /// Evaluates this rewrite rule against `vars.current_uri()`.
    ///
    /// Returns `None` if the regex did not match.
    pub fn evaluate(&self, vars: &mut VarEngine<'_>) -> Option<RewriteOutcome> {
        let uri_owned = vars.current_uri().to_owned();
        if self.has_captures {
            let caps = self.regex.captures(&uri_owned)?;
            let mut extracted = SmallVec::new();
            for group in 1..caps.len() {
                let text = caps.get(group).map_or("", |m| m.as_str());
                extracted.push(text.into());
            }
            vars.bag_mut().set_captures(extracted);
        } else if !self.regex.is_match(&uri_owned) {
            return None;
        }

        let mut rendered = BytesMut::with_capacity(64);
        vars.render_into(&self.replacement, &mut rendered);
        let rendered_str = String::from_utf8_lossy(&rendered).into_owned();

        let original_args = vars.current_args().to_owned();
        let (new_uri, new_args) =
            merge_rewrite_args(&rendered_str, &original_args, self.drop_original_args);

        let effective_flag = match self.flag {
            RewriteFlag::Permanent => RewriteFlag::Permanent,
            RewriteFlag::Redirect => RewriteFlag::Redirect,
            _ if self.auto_redirect => RewriteFlag::Redirect,
            other => other,
        };

        match effective_flag {
            RewriteFlag::Redirect => {
                let url = format_uri_with_args(&new_uri, &new_args);
                Some(RewriteOutcome::Return(ReturnAction {
                    status: 302,
                    location: Some(url),
                    body: None,
                }))
            }
            RewriteFlag::Permanent => {
                let url = format_uri_with_args(&new_uri, &new_args);
                Some(RewriteOutcome::Return(ReturnAction {
                    status: 301,
                    location: Some(url),
                    body: None,
                }))
            }
            RewriteFlag::Last => {
                vars.bag_mut().set_uri(new_uri.clone());
                vars.bag_mut().set_args(new_args);
                vars.bag_mut().invalidate_memo();
                Some(RewriteOutcome::Last { new_uri })
            }
            RewriteFlag::Break => {
                vars.bag_mut().set_uri(new_uri.clone());
                vars.bag_mut().set_args(new_args);
                vars.bag_mut().invalidate_memo();
                Some(RewriteOutcome::Break { new_uri })
            }
            RewriteFlag::None => {
                vars.bag_mut().set_uri(new_uri.clone());
                vars.bag_mut().set_args(new_args);
                vars.bag_mut().invalidate_memo();
                Some(RewriteOutcome::Continue { new_uri })
            }
        }
    }
}

/// Outcome of evaluating a single `rewrite` rule or sequence of rewrite/if/return directives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteOutcome {
    /// URI was rewritten and processing should continue to subsequent rules.
    Continue {
        /// Updated `$uri`.
        new_uri: String,
    },
    /// Stop rewrite phase and restart `location` matching with `new_uri` (`last`).
    Last {
        /// Updated `$uri` for the next location lookup.
        new_uri: String,
    },
    /// Stop rewrite phase and stay in the current `location` (`break`).
    Break {
        /// Updated `$uri` (suppresses static `proxy_pass` URI replacement — Case 12).
        new_uri: String,
    },
    /// Immediately emit an HTTP response or 3xx redirect (`return`, `redirect`, `permanent`).
    Return(ReturnAction),
}

/// Compiled safe `if` condition.
#[derive(Debug, Clone)]
pub enum CompiledIfCondition {
    /// `($var)` — true iff non-empty and not `"0"`.
    Truthy(TemplateString),
    /// `($var = value)`.
    Equals {
        /// Variable template.
        var: TemplateString,
        /// Expected literal value.
        value: Box<str>,
    },
    /// `($var != value)`.
    NotEquals {
        /// Variable template.
        var: TemplateString,
        /// Disallowed literal value.
        value: Box<str>,
    },
    /// `($var ~ pattern)`, `~*`, `!~`, `!~*`.
    RegexMatch {
        /// Variable template.
        var: TemplateString,
        /// Compiled linear-time regex.
        regex: Regex,
        /// Negated (`!~` / `!~*`).
        negated: bool,
        /// Whether regex has capture groups.
        has_captures: bool,
    },
}

impl CompiledIfCondition {
    /// Compiles an [`IfCondition`].
    pub fn compile(cond: &IfCondition) -> Result<Self, RouterError> {
        match cond {
            IfCondition::Truthy { var } => Ok(Self::Truthy(TemplateString::compile(var))),
            IfCondition::Equals { var, value } => Ok(Self::Equals {
                var: TemplateString::compile(var),
                value: value.as_str().into(),
            }),
            IfCondition::NotEquals { var, value } => Ok(Self::NotEquals {
                var: TemplateString::compile(var),
                value: value.as_str().into(),
            }),
            IfCondition::RegexMatch {
                var,
                pattern,
                case_insensitive,
                negated,
            } => {
                let regex = RegexBuilder::new(pattern)
                    .case_insensitive(*case_insensitive)
                    .build()
                    .map_err(|err| RouterError::InvalidRegex {
                        pattern: pattern.clone(),
                        reason: err.to_string(),
                    })?;
                let has_captures = regex.captures_len() > 1;
                Ok(Self::RegexMatch {
                    var: TemplateString::compile(var),
                    regex,
                    negated: *negated,
                    has_captures,
                })
            }
        }
    }

    /// Evaluates the condition against `vars`, populating `$1..$9` if a positive regex matched.
    pub fn evaluate(&self, vars: &mut VarEngine<'_>) -> bool {
        match self {
            Self::Truthy(tpl) => {
                let val = vars.render_string(tpl);
                is_nginx_truthy(&val)
            }
            Self::Equals { var, value } => vars.render_string(var) == value.as_ref(),
            Self::NotEquals { var, value } => vars.render_string(var) != value.as_ref(),
            Self::RegexMatch {
                var,
                regex,
                negated,
                has_captures,
            } => {
                let val = vars.render_string(var);
                if *negated {
                    !regex.is_match(&val)
                } else if *has_captures {
                    if let Some(caps) = regex.captures(&val) {
                        let mut extracted = SmallVec::new();
                        for group in 1..caps.len() {
                            let text = caps.get(group).map_or("", |m| m.as_str());
                            extracted.push(text.into());
                        }
                        vars.bag_mut().set_captures(extracted);
                        true
                    } else {
                        false
                    }
                } else {
                    regex.is_match(&val)
                }
            }
        }
    }
}

/// Compiled safe declarative `if (...) { ... }` block.
#[derive(Debug, Clone)]
pub struct CompiledIfBlock {
    /// Compiled predicate condition.
    pub condition: CompiledIfCondition,
    /// Variable assignments executed when condition holds.
    pub set_vars: Box<[(Box<str>, TemplateString)]>,
    /// Rewrite rules executed when condition holds.
    pub rewrites: Box<[CompiledRewriteRule]>,
    /// Optional immediate `return`.
    pub return_directive: Option<CompiledReturn>,
    /// `add_header` directives applied when condition holds.
    pub add_headers: Box<[HeaderTemplate]>,
    /// `proxy_set_header` directives applied when condition holds.
    pub proxy_set_headers: Box<[HeaderTemplate]>,
    /// Optional WAF mode override when condition holds.
    pub waf_mode: Option<WafMode>,
}

impl CompiledIfBlock {
    /// Compiles an [`IfBlockConfig`].
    pub fn compile(cfg: &IfBlockConfig) -> Result<Self, RouterError> {
        let condition = CompiledIfCondition::compile(&cfg.condition)?;
        let set_vars = cfg
            .set_vars
            .iter()
            .map(|(k, v)| (k.as_str().into(), TemplateString::compile(v)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let mut rewrites = Vec::with_capacity(cfg.rewrites.len());
        for rule in &cfg.rewrites {
            rewrites.push(CompiledRewriteRule::compile(rule)?);
        }
        let return_directive = cfg.return_directive.as_ref().map(CompiledReturn::compile);
        let add_headers = compile_header_templates(&cfg.add_headers)?;
        let proxy_set_headers = compile_header_templates(&cfg.proxy_set_headers)?;
        Ok(Self {
            condition,
            set_vars,
            rewrites: rewrites.into_boxed_slice(),
            return_directive,
            add_headers,
            proxy_set_headers,
            waf_mode: cfg.waf_mode,
        })
    }
}

/// Compiled rewrite/policy phase for a `server` or `location` scope.
#[derive(Debug, Clone, Default)]
pub struct CompiledRewritePhase {
    /// `set $var value;` assignments.
    pub set_vars: Box<[(Box<str>, TemplateString)]>,
    /// Ordered `rewrite` rules.
    pub rewrites: Box<[CompiledRewriteRule]>,
    /// Ordered safe `if` blocks.
    pub if_blocks: Box<[CompiledIfBlock]>,
    /// Optional immediate `return`.
    pub return_directive: Option<CompiledReturn>,
}

/// Cumulative result of running a [`CompiledRewritePhase`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RewritePhaseResult {
    /// Immediate short-circuit response (`return` or `rewrite ... redirect/permanent`).
    pub return_action: Option<ReturnAction>,
    /// `true` if `rewrite ... last;` requested restarting `location` matching.
    pub restart_location_match: bool,
    /// `true` if `rewrite ... break;` (or any rewrite) modified the URI inside the location.
    pub uri_rewritten_by_break: bool,
    /// Dynamic `add_header` templates activated by matching `if` blocks.
    pub extra_add_headers: Vec<HeaderTemplate>,
    /// Dynamic `proxy_set_header` templates activated by matching `if` blocks.
    pub extra_proxy_set_headers: Vec<HeaderTemplate>,
    /// Optional WAF mode override from a matching `if` block.
    pub waf_mode_override: Option<WafMode>,
}

impl CompiledRewritePhase {
    /// Compiles `set`, `rewrite`, `if`, and `return` directives for a scope.
    pub fn compile(
        set_vars: &[(String, String)],
        rewrites: &[RewriteRule],
        if_blocks: &[IfBlockConfig],
        return_directive: Option<&ReturnDirective>,
    ) -> Result<Self, RouterError> {
        let compiled_sets = set_vars
            .iter()
            .map(|(k, v)| (k.as_str().into(), TemplateString::compile(v)))
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let mut compiled_rewrites = Vec::with_capacity(rewrites.len());
        for rule in rewrites {
            compiled_rewrites.push(CompiledRewriteRule::compile(rule)?);
        }

        let mut compiled_ifs = Vec::with_capacity(if_blocks.len());
        for block in if_blocks {
            compiled_ifs.push(CompiledIfBlock::compile(block)?);
        }

        Ok(Self {
            set_vars: compiled_sets,
            rewrites: compiled_rewrites.into_boxed_slice(),
            if_blocks: compiled_ifs.into_boxed_slice(),
            return_directive: return_directive.map(CompiledReturn::compile),
        })
    }

    /// Executes `set`, `if`, `rewrite`, and `return` in deterministic order.
    #[must_use]
    pub fn execute(&self, vars: &mut VarEngine<'_>) -> RewritePhaseResult {
        let mut result = RewritePhaseResult::default();

        // 1. Apply `set` assignments.
        for (name, tpl) in &self.set_vars {
            let val = vars.render_string(tpl);
            vars.bag_mut().set_var(name, val);
        }

        // 2. Evaluate safe `if` blocks in declaration order.
        for block in &self.if_blocks {
            if !block.condition.evaluate(vars) {
                continue;
            }
            for (name, tpl) in &block.set_vars {
                let val = vars.render_string(tpl);
                vars.bag_mut().set_var(name, val);
            }
            result
                .extra_add_headers
                .extend(block.add_headers.iter().cloned());
            result
                .extra_proxy_set_headers
                .extend(block.proxy_set_headers.iter().cloned());
            if let Some(mode) = block.waf_mode {
                result.waf_mode_override = Some(mode);
            }
            for rule in &block.rewrites {
                if let Some(outcome) = rule.evaluate(vars) {
                    match outcome {
                        RewriteOutcome::Return(action) => {
                            result.return_action = Some(action);
                            return result;
                        }
                        RewriteOutcome::Last { .. } => {
                            result.restart_location_match = true;
                            return result;
                        }
                        RewriteOutcome::Break { .. } => {
                            result.uri_rewritten_by_break = true;
                            return result;
                        }
                        RewriteOutcome::Continue { .. } => {
                            result.uri_rewritten_by_break = true;
                        }
                    }
                }
            }
            if let Some(ref ret) = block.return_directive {
                result.return_action = Some(ret.evaluate(vars));
                return result;
            }
        }

        // 3. Evaluate scope `rewrite` rules.
        for rule in &self.rewrites {
            if let Some(outcome) = rule.evaluate(vars) {
                match outcome {
                    RewriteOutcome::Return(action) => {
                        result.return_action = Some(action);
                        return result;
                    }
                    RewriteOutcome::Last { .. } => {
                        result.restart_location_match = true;
                        return result;
                    }
                    RewriteOutcome::Break { .. } => {
                        result.uri_rewritten_by_break = true;
                        return result;
                    }
                    RewriteOutcome::Continue { .. } => {
                        result.uri_rewritten_by_break = true;
                    }
                }
            }
        }

        // 4. Evaluate scope `return` directive.
        if let Some(ref ret) = self.return_directive {
            result.return_action = Some(ret.evaluate(vars));
        }

        result
    }
}

/// Nginx variable truthiness: `""` and `"0"` are false; every other string is true.
#[must_use]
pub fn is_nginx_truthy(val: &str) -> bool {
    !val.is_empty() && val != "0"
}

fn merge_rewrite_args(
    rendered: &str,
    original_args: &str,
    drop_original_args: bool,
) -> (String, String) {
    match rendered.split_once('?') {
        Some((path, added_args)) => {
            if drop_original_args || original_args.is_empty() {
                (path.to_owned(), added_args.to_owned())
            } else if added_args.is_empty() {
                (path.to_owned(), original_args.to_owned())
            } else {
                (path.to_owned(), format!("{added_args}&{original_args}"))
            }
        }
        None => {
            if drop_original_args {
                (rendered.to_owned(), String::new())
            } else {
                (rendered.to_owned(), original_args.to_owned())
            }
        }
    }
}

fn format_uri_with_args(uri: &str, args: &str) -> String {
    if args.is_empty() {
        uri.to_owned()
    } else {
        format!("{uri}?{args}")
    }
}
