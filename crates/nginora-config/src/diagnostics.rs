//! Source file registry, `miette` graphical diagnostic rendering, and `-T` expanded
//! configuration formatting with automatic secret redaction.

use std::fmt;
use std::path::PathBuf;

use miette::{GraphicalReportHandler, GraphicalTheme, LabeledSpan, NamedSource, SourceCode};
use nginora_ast::{ConfigFile, FileId, ParseError, Statement};

use crate::{Diagnostic, DiagnosticCode, Severity};

/// Metadata and raw text of a single `.conf` source file loaded during compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSource {
    /// Assigned compact file ID.
    pub id: FileId,
    /// Display name or path shown in diagnostics and `-T` headers.
    pub name: String,
    /// Canonical or resolved filesystem path, if loaded from disk.
    pub path: Option<PathBuf>,
    /// Original UTF-8 source text.
    pub content: String,
}

/// Registry of all `.conf` files (root + resolved `include`s) participating in a build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceMap {
    files: Vec<LoadedSource>,
}

impl SourceMap {
    /// Creates an empty [`SourceMap`].
    #[must_use]
    pub fn new() -> Self {
        Self { files: Vec::new() }
    }

    /// Registers a new source file and returns its assigned [`FileId`].
    pub fn add_file(
        &mut self,
        name: impl Into<String>,
        path: Option<PathBuf>,
        content: impl Into<String>,
    ) -> FileId {
        let id = FileId(self.files.len() as u32);
        self.files.push(LoadedSource {
            id,
            name: name.into(),
            path,
            content: content.into(),
        });
        id
    }

    /// Looks up a loaded source file by [`FileId`].
    #[must_use]
    pub fn get(&self, id: FileId) -> Option<&LoadedSource> {
        self.files.get(id.0 as usize)
    }

    /// Returns all loaded files in load/expansion order.
    #[must_use]
    pub fn files(&self) -> &[LoadedSource] {
        &self.files
    }

    /// Returns the number of loaded files.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Returns `true` if no files are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// Converts an `nginora-ast` [`ParseError`] into a Layer-1 [`Diagnostic`] preserving its exact
/// `NGN-E0001..E0003` code and [`nginora_ast::SourceSpan`].
#[must_use]
pub fn diagnostic_from_parse_error(err: &ParseError) -> Diagnostic {
    match err {
        ParseError::UnterminatedString { span } => Diagnostic::error(
            DiagnosticCode::E0001,
            err.to_string(),
            Some(*span),
            Some("close the string literal with a matching quote".to_owned()),
        ),
        ParseError::MissingSemicolon { span } => Diagnostic::error(
            DiagnosticCode::E0002,
            err.to_string(),
            Some(*span),
            Some("terminate simple directives with ';'".to_owned()),
        ),
        ParseError::UnclosedBlock { span } => Diagnostic::error(
            DiagnosticCode::E0003,
            err.to_string(),
            Some(*span),
            Some("add a matching closing '}'".to_owned()),
        ),
        ParseError::UnexpectedToken { span, .. } => Diagnostic::error(
            DiagnosticCode::E0002,
            err.to_string(),
            Some(*span),
            Some("check directive syntax, quotes, and block delimiters".to_owned()),
        ),
    }
}

impl miette::Diagnostic for Diagnostic {
    fn code<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        Some(Box::new(self.code.as_str()))
    }

    fn severity(&self) -> Option<miette::Severity> {
        Some(match self.severity {
            Severity::Error => miette::Severity::Error,
            Severity::Warning => miette::Severity::Warning,
            Severity::Info => miette::Severity::Advice,
        })
    }

    fn help<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        self.help
            .as_deref()
            .map(|h| Box::new(h) as Box<dyn fmt::Display + 'a>)
    }

    fn labels(&self) -> Option<Box<dyn Iterator<Item = LabeledSpan> + '_>> {
        let span = self.span?;
        let label = LabeledSpan::at(span.to_miette_span(), self.code.as_str());
        Some(Box::new(std::iter::once(label)))
    }
}

/// Source-attached [`miette::Diagnostic`] wrapper pairing a [`Diagnostic`] with its
/// [`NamedSource`] from [`SourceMap`] for graphical caret rendering.
#[derive(Debug, Clone)]
pub struct MietteDiagnostic {
    diagnostic: Diagnostic,
    source: Option<NamedSource<String>>,
}

impl MietteDiagnostic {
    /// Attaches source text from `sources` to `diagnostic`.
    #[must_use]
    pub fn from_diagnostic(diagnostic: Diagnostic, sources: &SourceMap) -> Self {
        let source = diagnostic
            .span
            .and_then(|sp| sources.get(sp.file_id))
            .map(|file| NamedSource::new(file.name.clone(), file.content.clone()));
        Self { diagnostic, source }
    }

    /// Returns the underlying [`Diagnostic`].
    #[must_use]
    pub const fn inner(&self) -> &Diagnostic {
        &self.diagnostic
    }
}

impl fmt::Display for MietteDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.diagnostic.message)
    }
}

impl std::error::Error for MietteDiagnostic {}

impl miette::Diagnostic for MietteDiagnostic {
    fn code<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        Some(Box::new(self.diagnostic.code.as_str()))
    }

    fn severity(&self) -> Option<miette::Severity> {
        self.diagnostic.severity()
    }

    fn help<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        self.diagnostic.help()
    }

    fn source_code(&self) -> Option<&dyn SourceCode> {
        self.source.as_ref().map(|s| s as &dyn SourceCode)
    }

    fn labels(&self) -> Option<Box<dyn Iterator<Item = LabeledSpan> + '_>> {
        let span = self.diagnostic.span?;
        let label = LabeledSpan::at(span.to_miette_span(), self.diagnostic.message.clone());
        Some(Box::new(std::iter::once(label)))
    }
}

/// Renders a list of [`Diagnostic`]s with `miette`'s Unicode graphical report handler
/// (without ANSI escape sequences, suitable for deterministic CLI output and snapshot tests).
#[must_use]
pub fn render_diagnostics(diagnostics: &[Diagnostic], sources: &SourceMap) -> String {
    let handler = GraphicalReportHandler::new_themed(GraphicalTheme::unicode_nocolor());
    let mut out = String::new();
    for diag in diagnostics {
        let miette_diag = MietteDiagnostic::from_diagnostic(diag.clone(), sources);
        if handler.render_report(&mut out, &miette_diag).is_err() {
            let _ = fmt::Write::write_fmt(&mut out, format_args!("{diag}\n"));
        }
    }
    out
}

/// Formats all loaded configuration files in Nginx `-T` convention
/// (`# configuration file <path>:\n...`) with secret directive values redacted to `"[REDACTED]"`.
#[must_use]
pub fn format_expanded_conf_redacted(
    sources: &SourceMap,
    per_file_asts: &[(FileId, ConfigFile)],
) -> String {
    let mut out = String::new();
    for file in sources.files() {
        let _ = fmt::Write::write_fmt(
            &mut out,
            format_args!("# configuration file {}:\n", file.name),
        );
        let redacted = if let Some((_, ast)) = per_file_asts.iter().find(|(id, _)| *id == file.id) {
            redact_source_using_ast(&file.content, &ast.statements)
        } else {
            file.content.clone()
        };
        out.push_str(&redacted);
        if !redacted.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

fn redact_source_using_ast(src: &str, statements: &[Statement]) -> String {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    collect_secret_arg_spans(statements, &mut ranges);
    if ranges.is_empty() {
        return src.to_owned();
    }
    ranges.sort_by_key(|&(start, _)| start);

    let mut out = String::with_capacity(src.len());
    let mut cursor = 0usize;
    for (start, len) in ranges {
        let end = start.saturating_add(len);
        if start < cursor || end > src.len() {
            continue;
        }
        if let Some((before, _)) = src.split_at_checked(start) {
            if let Some((_, slice)) = before.split_at_checked(cursor) {
                out.push_str(slice);
            }
        }
        out.push_str("\"[REDACTED]\"");
        cursor = end;
    }
    if let Some((_, tail)) = src.split_at_checked(cursor) {
        out.push_str(tail);
    }
    out
}

fn collect_secret_arg_spans(statements: &[Statement], ranges: &mut Vec<(usize, usize)>) {
    for stmt in statements {
        let name = stmt.name();
        if matches!(
            name,
            "ssl_certificate_key"
                | "proxy_ssl_certificate_key"
                | "bearer_token"
                | "dns_token"
                | "secret"
                | "rate_limit_backend"
        ) {
            if let Some(first_arg) = stmt.args.first() {
                ranges.push((first_arg.span.offset, first_arg.span.len));
            }
        }
        if let Some(children) = &stmt.block {
            collect_secret_arg_spans(children, ranges);
        }
    }
}
