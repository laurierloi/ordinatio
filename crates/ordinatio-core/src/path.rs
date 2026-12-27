//! Domain-relative path validation and normalization (T4-01).

use crate::error::ErrorPayload;
use crate::nfc::{nfc, nfc_lower};

pub const MAX_SEGMENT_BYTES: usize = 200;
pub const MAX_PATH_CHARS: usize = 200;
pub const WARN_PATH_CHARS: usize = 160;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidPath {
    /// Lowercase NFC, forward slashes, no leading or trailing slash.
    pub path: String,
    /// The user's casing, present only when it differs from `path`.
    pub display_path: Option<String>,
    /// True when the path is legal but longer than [`WARN_PATH_CHARS`].
    pub long_path_warning: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathErrorKind {
    Empty,
    LeadingSlash,
    TrailingSlash,
    Backslash,
    EmptySegment,
    Traversal,
    DomainPrefix,
    ReservedPrefix,
    ReservedName,
    ForbiddenChar(char),
    TrailingDotOrSpace,
    SegmentTooLong,
    PathTooLong,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathError {
    pub kind: PathErrorKind,
    /// A valid alternative, when one can be derived.
    pub suggestion: Option<String>,
}

impl PathError {
    pub fn payload(&self, raw: &str) -> ErrorPayload {
        let why = match self.kind {
            PathErrorKind::Empty => "The path is empty.".into(),
            PathErrorKind::LeadingSlash => "Paths are relative to their domain, so they cannot start with '/'.".into(),
            PathErrorKind::TrailingSlash => "The path ends with '/', so it names a folder.".into(),
            PathErrorKind::Backslash => "Only forward slashes separate folders.".into(),
            PathErrorKind::EmptySegment => "The path contains '//'.".into(),
            PathErrorKind::Traversal => "'.' and '..' segments are not allowed.".into(),
            PathErrorKind::DomainPrefix => "The path repeats its domain; paths are relative to the domain.".into(),
            PathErrorKind::ReservedPrefix => "Top-level names starting with '_' are reserved for generated files.".into(),
            PathErrorKind::ReservedName => "Windows reserves this file name (CON, NUL, COM1 and similar).".into(),
            PathErrorKind::ForbiddenChar(c) => {
                format!("The character {c:?} is not allowed on every supported system.")
            }
            PathErrorKind::TrailingDotOrSpace => "A name ends with '.' or a space, which Windows drops.".into(),
            PathErrorKind::SegmentTooLong => {
                format!("A name is longer than {MAX_SEGMENT_BYTES} bytes.")
            }
            PathErrorKind::PathTooLong => {
                format!("The path is longer than {MAX_PATH_CHARS} characters.")
            }
        };
        let fix = match &self.suggestion {
            Some(s) => format!("Rename the file to `{s}`"),
            None => "Choose a different file name".into(),
        };
        ErrorPayload::new("InvalidPath", format!("Cannot use the path `{raw}`."), why, fix)
    }
}

fn is_reserved_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or("").trim_end();
    let up = stem.to_uppercase();
    if matches!(up.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let mut ch = up.chars();
    let head: String = ch.by_ref().take(3).collect();
    // Windows also reserves the superscript forms COM¹ to COM³.
    (head == "COM" || head == "LPT") && matches!(ch.next(), Some('1'..='9' | '¹' | '²' | '³')) && ch.next().is_none()
}

fn is_forbidden(c: char) -> bool {
    matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') || c.is_control()
}

pub struct PathValidator;

impl PathValidator {
    /// Validates a path given relative to `domain`.
    pub fn validate(domain: &str, raw: &str) -> Result<ValidPath, PathError> {
        let display = nfc(raw);
        let path = nfc_lower(raw);
        if let Some(kind) = check(domain, &path).or_else(|| check(domain, &display)) {
            let suggestion = suggest(domain, raw);
            return Err(PathError { kind, suggestion });
        }
        Ok(ValidPath { long_path_warning: path.chars().count() > WARN_PATH_CHARS, display_path: (display != path).then_some(display), path })
    }
}

fn check(domain: &str, p: &str) -> Option<PathErrorKind> {
    use PathErrorKind::*;
    if p.is_empty() {
        return Some(Empty);
    }
    if p.contains('\\') {
        return Some(Backslash);
    }
    if p.starts_with('/') {
        return Some(LeadingSlash);
    }
    if p.ends_with('/') {
        return Some(TrailingSlash);
    }
    if strip_domain(domain, p).is_some() {
        return Some(DomainPrefix);
    }
    if p.starts_with('_') {
        return Some(ReservedPrefix);
    }
    for seg in p.split('/') {
        if seg.is_empty() {
            return Some(EmptySegment);
        }
        if seg == "." || seg == ".." {
            return Some(Traversal);
        }
        if let Some(c) = seg.chars().find(|&c| is_forbidden(c)) {
            return Some(ForbiddenChar(c));
        }
        if seg.ends_with(['.', ' ']) {
            return Some(TrailingDotOrSpace);
        }
        if is_reserved_name(seg) {
            return Some(ReservedName);
        }
        if seg.len() > MAX_SEGMENT_BYTES {
            return Some(SegmentTooLong);
        }
    }
    (p.chars().count() > MAX_PATH_CHARS).then_some(PathTooLong)
}

fn strip_domain<'a>(domain: &str, p: &'a str) -> Option<&'a str> {
    let p = p.strip_prefix("files/").unwrap_or(p);
    p.strip_prefix(domain)?.strip_prefix('/')
}

fn suggest(domain: &str, raw: &str) -> Option<String> {
    let s = nfc_lower(&raw.replace('\\', "/"));
    let mut rest = s.trim_start_matches('/');
    while let Some(r) = strip_domain(domain, rest) {
        rest = r.trim_start_matches('/');
    }
    let mut segs: Vec<String> = Vec::new();
    for seg in rest.split('/') {
        let clean: String = seg.chars().map(|c| if is_forbidden(c) { '-' } else { c }).collect();
        let mut clean = clean.trim_end_matches(['.', ' ']).to_owned();
        if segs.is_empty() {
            clean = clean.trim_start_matches('_').to_owned();
        }
        if clean.is_empty() {
            continue;
        }
        if is_reserved_name(&clean) {
            let (stem, ext) = clean.split_once('.').map_or((&clean[..], None), |(a, b)| (a, Some(b)));
            let stem = stem.trim_end();
            clean = ext.map_or(format!("{stem}-file"), |e| format!("{stem}-file.{e}"));
        }
        segs.push(shorten(&clean, 120, 80));
    }
    let out = nfc_lower(&segs.join("/"));
    check(domain, &out).is_none().then_some(out)
}

/// Shortens a file name to the limits while keeping its extension.
fn shorten(seg: &str, max_bytes: usize, max_chars: usize) -> String {
    if seg.len() <= max_bytes && seg.chars().count() <= max_chars {
        return seg.to_owned();
    }
    let (stem, ext) = match seg.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && e.len() <= 10 => (s, format!(".{e}")),
        _ => (seg, String::new()),
    };
    let mut out = String::new();
    for c in stem.chars().take(max_chars - ext.chars().count()) {
        if out.len() + c.len_utf8() + ext.len() > max_bytes {
            break;
        }
        out.push(c);
    }
    format!("{}{ext}", out.trim_end_matches(['.', ' ']))
}
