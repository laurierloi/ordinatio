//! Finds text that a model reads and a person does not see (FR-30).

use ordinatio_parser::conditional::prose_comments;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HiddenKind {
    /// Characters without a shape, or that change the order in which others are shown.
    Invisible,
    /// A comment, which a rendered page leaves out.
    Comment,
    /// An image from elsewhere. Showing it tells its server that, and what is in its address.
    OutsideImage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hidden {
    pub kind: HiddenKind,
    /// One-based.
    pub line: usize,
    /// What it is, for a message.
    pub what: String,
}

fn is_rtl(c: char) -> bool {
    matches!(c, '\u{590}'..='\u{8FF}' | '\u{FB1D}'..='\u{FDFF}' | '\u{FE70}'..='\u{FEFC}')
}

/// Byte positions of characters that nobody sees. Those that ordinary writing needs, as in
/// joined emoji, flags, Persian or Hebrew, do not count.
fn invisible(text: &str) -> Vec<(usize, char)> {
    let mut out = Vec::new();
    for line in text.split_inclusive('\n') {
        let base = line.as_ptr() as usize - text.as_ptr() as usize;
        let rtl = line.chars().any(is_rtl);
        let (mut before, mut flag) = (None, false);
        let mut it = line.char_indices().peekable();
        while let Some((i, c)) = it.next() {
            let after = it.peek().map(|x| x.1);
            let plain = |x: Option<char>| x.is_none_or(|x| x.is_ascii());
            let hidden = match c {
                '\t' | '\n' => false,
                '\r' => after != Some('\n'),
                '\0'..='\u{1F}' | '\u{7F}'..='\u{9F}' => true,
                // The flags of England, Scotland and Wales are spelled with these.
                '\u{E0020}'..='\u{E007F}' => !flag,
                '\u{200C}' | '\u{200D}' => plain(before) || plain(after),
                '\u{200E}' | '\u{200F}' | '\u{61C}' => !rtl,
                '\u{FE00}'..='\u{FE0F}' => plain(before) && !matches!(before, Some('0'..='9' | '#' | '*')) || matches!(before, Some('\u{FE00}'..='\u{FE0F}')),
                '\u{E0100}'..='\u{E01EF}' => {
                    !before.is_some_and(|b| matches!(b, '\u{2E80}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}' | '\u{20000}'..='\u{3FFFF}'))
                }
                '\u{FEFF}' => base + i > 0,
                '\u{180E}'
                | '\u{200B}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{3164}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E001F}' => true,
                _ => false,
            };
            if hidden {
                out.push((base + i, c));
            }
            flag = c == '\u{1F3F4}' || flag && matches!(c, '\u{E0020}'..='\u{E007E}');
            before = Some(c);
        }
    }
    out
}

fn line_of(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

/// Everything of these kinds in a text, in the order of its lines. Invisible characters are
/// reported once for each line.
pub fn find_hidden(text: &str) -> Vec<Hidden> {
    let mut out: Vec<Hidden> = Vec::new();
    for (at, c) in invisible(text) {
        let line = line_of(text, at);
        if out.last().is_none_or(|h| h.line != line) {
            out.push(Hidden { kind: HiddenKind::Invisible, line, what: format!("invisible characters such as U+{:04X}", u32::from(c)) });
        }
    }
    for r in prose_comments(text) {
        out.push(Hidden { kind: HiddenKind::Comment, line: line_of(text, r.start), what: "a comment that a rendered page leaves out".into() });
    }
    for (n, line) in text.lines().enumerate() {
        let low = line.to_ascii_lowercase();
        // The usual way to write a comment without HTML.
        if low.trim_start().starts_with("[//]:") {
            out.push(Hidden { kind: HiddenKind::Comment, line: n + 1, what: "a comment that a rendered page leaves out".into() });
        }
        let web = |s: &str| s.contains("http://") || s.contains("https://") || s.contains("\"//") || s.contains("(//");
        let image =
            low.match_indices("![").any(|(i, _)| low[i..].split_once("](").is_some_and(|(_, to)| web(&format!("({}", to.split(')').next().unwrap_or("")))))
                || low.match_indices("<img").any(|(i, _)| web(low[i..].split('>').next().unwrap_or("")));
        if image {
            out.push(Hidden { kind: HiddenKind::OutsideImage, line: n + 1, what: "an image from another server".into() });
        }
    }
    out.sort_by_key(|h| (h.line, h.kind));
    out
}

/// The text with a visible sign in place of every character that nobody sees, for showing it
/// to someone who has to decide about it.
pub fn reveal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for (at, c) in invisible(text) {
        out.push_str(&text[from..at]);
        out.push_str(&format!("<U+{:04X}>", u32::from(c)));
        from = at + c.len_utf8();
    }
    out.push_str(&text[from..]);
    out
}
