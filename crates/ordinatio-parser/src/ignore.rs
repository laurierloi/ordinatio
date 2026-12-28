//! `.ordignore`: which files in a folder are never documents (T4-03).

use crate::glob::glob_match;

/// Files that Ordinatio writes itself. They are ignored whatever `.ordignore` says.
pub fn is_generated(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let first = path.split('/').next().unwrap_or("");
    matches!(first, "_index.md" | "_graph" | "_templates" | "_tombstones.jsonl")
        || path.split('/').any(|s| s == "_errors")
        || (name.contains(".conflict.") && name.ends_with(".md"))
        || name.ends_with(".err.md")
        || name.ends_with(".ordstub.json")
        || (name.starts_with(".ord-") && name.ends_with(".tmp"))
        || name == ".ordignore"
}

/// Names that start with a dot hold settings that programs load by themselves, and some of
/// those settings start other programs. There are too many to list, so all of them count.
pub fn is_settings_path(path: &str) -> bool {
    as_opened(path).split('/').any(|s| s.starts_with('.'))
}

/// A path as the most lenient file systems compare it. They skip characters that nobody
/// sees, and take the long s for an s.
pub fn as_opened(path: &str) -> String {
    let unseen = |c: &char| matches!(c, '\u{AD}' | '\u{34F}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{E0000}'..='\u{E0FFF}');
    path.chars().filter(|c| !unseen(c)).map(|c| if c == '\u{17F}' { 's' } else { c }).collect()
}

/// Editor and system files, always ignored.
const BUILT_IN: &[&str] = &[
    ".obsidian/",
    ".trash/",
    ".vscode/",
    ".idea/",
    ".git/",
    ".git",
    ".stfolder/",
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "*.swp",
    "*.swo",
    "*.swx",
    "*~",
    ".#*",
    "#*#",
    "*.tmp",
    "*.crdownload",
    "*.part",
    "4913",
];

pub struct Ignore {
    patterns: Vec<String>,
}

impl Ignore {
    pub fn new(file: &str) -> Self {
        let own = file.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'));
        Self { patterns: BUILT_IN.iter().map(|s| (*s).to_owned()).chain(own.map(str::to_owned)).collect() }
    }

    /// `path` uses forward slashes and is relative to the folder being scanned.
    pub fn matches(&self, path: &str) -> bool {
        let segs: Vec<&str> = path.split('/').collect();
        is_generated(path)
            || self.patterns.iter().any(|p| match p.strip_suffix('/') {
                // A folder at any level.
                Some(dir) if !dir.contains('/') => segs[..segs.len() - 1].iter().any(|s| glob_match(dir, s)),
                Some(dir) => path.starts_with(&format!("{dir}/")),
                None if !p.contains('/') => segs.iter().any(|s| glob_match(p, s)),
                None => glob_match(p, path),
            })
    }

    /// Folders that need not be read at all.
    pub fn skips_dir(&self, path: &str) -> bool {
        self.matches(&format!("{path}/x"))
    }
}

pub fn default_file(extra: &[String]) -> String {
    let mut s = String::from("# Files that Ordinatio never stores. One pattern per line; a trailing / means a folder.\n");
    for p in BUILT_IN.iter().copied().chain(extra.iter().map(String::as_str)) {
        // A leading `#` would make the line a comment, so that pattern stays built in.
        if !p.starts_with('#') {
            s.push_str(p);
            s.push('\n');
        }
    }
    s
}

/// `<stem>.conflict.<author>.md` next to a file.
pub fn conflict_name(rel: &str, author: &str, n: usize) -> String {
    let slug: String = author.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect();
    let cut = rel.rfind('/').map_or(0, |i| i + 1);
    let stem = rel[cut..].rsplit_once('.').map_or(&rel[cut..], |(s, _)| s);
    let tail = if n > 1 { format!("-{n}") } else { String::new() };
    format!("{}{stem}.conflict.{slug}{tail}.md", &rel[..cut])
}
