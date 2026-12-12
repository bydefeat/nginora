//! Deterministic `include` / `glob` resolver with lexicographical ordering, ancestor-stack
//! circular include detection (`NGN-E0005`), and nesting depth protection (`NGN-E0006`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use nginora_ast::{ArgKind, ConfigFile, FileId, SourceSpan, Statement};

use crate::diagnostics::{SourceMap, diagnostic_from_parse_error};
use crate::{Diagnostic, DiagnosticCode};

/// Maximum permitted `include` nesting depth (`docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md` §2.1 #7).
pub const MAX_INCLUDE_DEPTH: usize = 16;

/// Output of resolving a root configuration and all transitive `include` directives.
#[derive(Debug, Clone)]
pub struct ResolvedAst {
    /// Fully expanded top-level statements with all `include`s spliced in declaration order.
    pub statements: Vec<Statement>,
    /// Source map containing the root file and every included file in load order.
    pub sources: SourceMap,
    /// Per-file unexpanded ASTs paired with their [`FileId`], used for `-T` redacted dumps.
    pub per_file_asts: Vec<(FileId, ConfigFile)>,
}

/// Resolves `include` directives and glob patterns across `.conf` AST trees.
#[derive(Debug)]
pub struct IncludeResolver<'a> {
    prefix_dir: Option<&'a Path>,
    sources: SourceMap,
    per_file_asts: Vec<(FileId, ConfigFile)>,
    active_stack: Vec<PathBuf>,
    errors: Vec<Diagnostic>,
}

impl<'a> IncludeResolver<'a> {
    /// Creates a new [`IncludeResolver`] with an optional Nginx `-p` prefix directory.
    #[must_use]
    pub fn new(prefix_dir: Option<&'a Path>) -> Self {
        Self {
            prefix_dir,
            sources: SourceMap::new(),
            per_file_asts: Vec::new(),
            active_stack: Vec::new(),
            errors: Vec::new(),
        }
    }

    /// Reads a root `.conf` file from disk, parses it, recursively expands all `include`
    /// directives, and optionally appends `-g` global CLI directives.
    pub fn resolve_file(
        mut self,
        root_path: &Path,
        global_directives: Option<&str>,
    ) -> Result<ResolvedAst, (Vec<Diagnostic>, SourceMap)> {
        let resolved_root = self.resolve_initial_path(root_path);
        let canonical = match std::fs::canonicalize(&resolved_root) {
            Ok(p) => p,
            Err(err) => {
                let diag = Diagnostic::error(
                    DiagnosticCode::E0004,
                    format!(
                        "configuration file '{}' not found or unreadable: {err}",
                        resolved_root.display()
                    ),
                    None,
                    Some("check the path passed to '-c' or default config location".to_owned()),
                );
                return Err((vec![diag], self.sources));
            }
        };

        let content = match std::fs::read_to_string(&canonical) {
            Ok(c) => c,
            Err(err) => {
                let diag = Diagnostic::error(
                    DiagnosticCode::E0004,
                    format!(
                        "failed to read configuration file '{}': {err}",
                        canonical.display()
                    ),
                    None,
                    Some("verify file permissions and path".to_owned()),
                );
                return Err((vec![diag], self.sources));
            }
        };

        let display_name = resolved_root.display().to_string();
        let file_id = self
            .sources
            .add_file(display_name, Some(canonical.clone()), content.clone());

        let parsed = match nginora_ast::parse_str(file_id, &content) {
            Ok(ast) => ast,
            Err(err) => {
                return Err((vec![diagnostic_from_parse_error(&err)], self.sources));
            }
        };
        self.per_file_asts.push((file_id, parsed.clone()));

        let base_dir = canonical
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);

        self.active_stack.push(canonical);
        let mut statements = self.expand_statements(&parsed.statements, &base_dir, 0);
        let _ = self.active_stack.pop();

        if let Some(g_src) = global_directives {
            self.append_global_directives(g_src, &base_dir, &mut statements);
        }

        if !self.errors.is_empty() {
            return Err((self.errors, self.sources));
        }

        Ok(ResolvedAst {
            statements,
            sources: self.sources,
            per_file_asts: self.per_file_asts,
        })
    }

    /// Parses an in-memory `.conf` string, expanding any `include` directives relative to
    /// `base_dir` (or `prefix_dir` / current directory if `None`).
    pub fn resolve_str(
        mut self,
        name: &str,
        src: &str,
        base_dir: Option<&Path>,
        global_directives: Option<&str>,
    ) -> Result<ResolvedAst, (Vec<Diagnostic>, SourceMap)> {
        let file_id = self.sources.add_file(name.to_owned(), None, src.to_owned());
        let parsed = match nginora_ast::parse_str(file_id, src) {
            Ok(ast) => ast,
            Err(err) => {
                return Err((vec![diagnostic_from_parse_error(&err)], self.sources));
            }
        };
        self.per_file_asts.push((file_id, parsed.clone()));

        let effective_base = base_dir
            .or(self.prefix_dir)
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);

        let mut statements = self.expand_statements(&parsed.statements, &effective_base, 0);

        if let Some(g_src) = global_directives {
            self.append_global_directives(g_src, &effective_base, &mut statements);
        }

        if !self.errors.is_empty() {
            return Err((self.errors, self.sources));
        }

        Ok(ResolvedAst {
            statements,
            sources: self.sources,
            per_file_asts: self.per_file_asts,
        })
    }

    fn append_global_directives(
        &mut self,
        g_src: &str,
        base_dir: &Path,
        statements: &mut Vec<Statement>,
    ) {
        if g_src.trim().is_empty() {
            return;
        }
        let g_id = self
            .sources
            .add_file("<cli -g>".to_owned(), None, g_src.to_owned());
        match nginora_ast::parse_str(g_id, g_src) {
            Ok(g_ast) => {
                self.per_file_asts.push((g_id, g_ast.clone()));
                let expanded = self.expand_statements(&g_ast.statements, base_dir, 0);
                statements.extend(expanded);
            }
            Err(err) => {
                self.errors.push(diagnostic_from_parse_error(&err));
            }
        }
    }

    fn resolve_initial_path(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            return path.to_path_buf();
        }
        if let Some(prefix) = self.prefix_dir {
            let candidate = prefix.join(path);
            if candidate.exists() || !path.exists() {
                return candidate;
            }
        }
        path.to_path_buf()
    }

    fn expand_statements(
        &mut self,
        statements: &[Statement],
        current_dir: &Path,
        depth: usize,
    ) -> Vec<Statement> {
        let mut out = Vec::with_capacity(statements.len());
        for stmt in statements {
            if stmt.head.kind == ArgKind::Unquoted && stmt.name() == "include" {
                self.handle_include(stmt, current_dir, depth, &mut out);
                continue;
            }

            if let Some(children) = &stmt.block {
                let expanded_children = self.expand_statements(children, current_dir, depth);
                let mut cloned = stmt.clone();
                cloned.block = Some(expanded_children);
                out.push(cloned);
            } else {
                out.push(stmt.clone());
            }
        }
        out
    }

    fn handle_include(
        &mut self,
        stmt: &Statement,
        current_dir: &Path,
        depth: usize,
        out: &mut Vec<Statement>,
    ) {
        if stmt.is_block() || stmt.args.len() != 1 {
            self.errors.push(Diagnostic::error(
                DiagnosticCode::E0102,
                format!(
                    "directive 'include' expects exactly 1 file path or glob argument, got {}",
                    stmt.args.len()
                ),
                Some(stmt.span),
                Some("use 'include path/to/file.conf;' or 'include conf.d/*.conf;'".to_owned()),
            ));
            return;
        }

        let next_depth = depth + 1;
        if next_depth > MAX_INCLUDE_DEPTH {
            self.errors.push(Diagnostic::error(
                DiagnosticCode::E0006,
                format!(
                    "include nesting depth ({next_depth}) exceeds maximum limit of {MAX_INCLUDE_DEPTH}"
                ),
                Some(stmt.span),
                Some("flatten nested include chains to at most 16 levels".to_owned()),
            ));
            return;
        }

        let Some(pattern_arg) = stmt.args.first() else {
            return;
        };
        let raw_pattern = pattern_arg.as_str();
        if raw_pattern.trim().is_empty() {
            self.errors.push(Diagnostic::error(
                DiagnosticCode::E0103,
                "include path cannot be empty",
                Some(pattern_arg.span),
                None,
            ));
            return;
        }

        let resolved_pattern = self.resolve_include_pattern(raw_pattern, current_dir);

        if contains_glob_meta(raw_pattern) {
            let pattern_str = resolved_pattern.to_string_lossy();
            let entries = match glob::glob(&pattern_str) {
                Ok(paths) => paths,
                Err(err) => {
                    self.errors.push(Diagnostic::error(
                        DiagnosticCode::E0103,
                        format!("invalid include glob pattern '{raw_pattern}': {err}"),
                        Some(pattern_arg.span),
                        Some("check wildcard syntax in include directive".to_owned()),
                    ));
                    return;
                }
            };

            let mut sorted_paths = BTreeSet::new();
            for entry in entries {
                match entry {
                    Ok(path) => {
                        if !path.is_dir() {
                            sorted_paths.insert(path);
                        }
                    }
                    Err(err) => {
                        self.errors.push(Diagnostic::error(
                            DiagnosticCode::E0004,
                            format!("failed reading glob entry for '{raw_pattern}': {err}"),
                            Some(pattern_arg.span),
                            Some("verify directory read permissions".to_owned()),
                        ));
                    }
                }
            }

            for matched_path in sorted_paths {
                self.include_single_file(&matched_path, stmt.span, next_depth, out);
            }
        } else {
            self.include_single_file(&resolved_pattern, stmt.span, next_depth, out);
        }
    }

    fn resolve_include_pattern(&self, raw_pattern: &str, current_dir: &Path) -> PathBuf {
        let p = Path::new(raw_pattern);
        if p.is_absolute() {
            return p.to_path_buf();
        }
        let primary = current_dir.join(p);
        if !contains_glob_meta(raw_pattern) && !primary.exists() {
            if let Some(prefix) = self.prefix_dir {
                let fallback = prefix.join(p);
                if fallback.exists() {
                    return fallback;
                }
            }
        }
        primary
    }

    fn include_single_file(
        &mut self,
        target_path: &Path,
        include_span: SourceSpan,
        next_depth: usize,
        out: &mut Vec<Statement>,
    ) {
        let canonical = match std::fs::canonicalize(target_path) {
            Ok(c) => c,
            Err(err) => {
                self.errors.push(Diagnostic::error(
                    DiagnosticCode::E0004,
                    format!(
                        "included configuration file '{}' not found: {err}",
                        target_path.display()
                    ),
                    Some(include_span),
                    Some(
                        "verify the file exists or use a wildcard glob like 'conf.d/*.conf' if optional"
                            .to_owned(),
                    ),
                ));
                return;
            }
        };

        if self.active_stack.contains(&canonical) {
            let mut chain: Vec<String> = self
                .active_stack
                .iter()
                .map(|p| {
                    p.file_name().map_or_else(
                        || p.display().to_string(),
                        |n| n.to_string_lossy().into_owned(),
                    )
                })
                .collect();
            let cycle_target = canonical.file_name().map_or_else(
                || canonical.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            chain.push(cycle_target);
            self.errors.push(Diagnostic::error(
                DiagnosticCode::E0005,
                format!("circular include detected: {}", chain.join(" -> ")),
                Some(include_span),
                Some("break the recursive include cycle between configuration files".to_owned()),
            ));
            return;
        }

        let content = match std::fs::read_to_string(&canonical) {
            Ok(c) => c,
            Err(err) => {
                self.errors.push(Diagnostic::error(
                    DiagnosticCode::E0004,
                    format!(
                        "failed to read included file '{}': {err}",
                        canonical.display()
                    ),
                    Some(include_span),
                    Some("verify file read permissions".to_owned()),
                ));
                return;
            }
        };

        let display_name = target_path.display().to_string();
        let file_id = self
            .sources
            .add_file(display_name, Some(canonical.clone()), content.clone());

        let parsed = match nginora_ast::parse_str(file_id, &content) {
            Ok(ast) => ast,
            Err(err) => {
                self.errors.push(diagnostic_from_parse_error(&err));
                return;
            }
        };
        self.per_file_asts.push((file_id, parsed.clone()));

        let child_dir = canonical
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);

        self.active_stack.push(canonical);
        let expanded = self.expand_statements(&parsed.statements, &child_dir, next_depth);
        let _ = self.active_stack.pop();

        out.extend(expanded);
    }
}

#[must_use]
fn contains_glob_meta(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}
