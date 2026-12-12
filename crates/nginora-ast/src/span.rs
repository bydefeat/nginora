//! Source file identifiers and exact byte/line/column spans.

use serde::{Deserialize, Serialize};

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

    /// Returns the starting byte offset from the start of the file.
    #[must_use]
    pub const fn byte_offset(&self) -> usize {
        self.offset
    }

    /// Returns the exclusive ending byte offset (`offset + len`, saturating on overflow).
    #[must_use]
    pub const fn end_offset(&self) -> usize {
        self.offset.saturating_add(self.len)
    }

    /// Merges `self` (start) with `end` to produce a span covering both.
    #[must_use]
    pub const fn merge(self, end: Self) -> Self {
        let len = end.end_offset().saturating_sub(self.offset);
        Self {
            file_id: self.file_id,
            offset: self.offset,
            len,
            line: self.line,
            col: self.col,
        }
    }

    /// Converts this span into a [`miette::SourceSpan`].
    #[must_use]
    pub fn to_miette_span(&self) -> miette::SourceSpan {
        miette::SourceSpan::new(self.offset.into(), self.len)
    }
}

impl From<SourceSpan> for miette::SourceSpan {
    fn from(span: SourceSpan) -> Self {
        span.to_miette_span()
    }
}
