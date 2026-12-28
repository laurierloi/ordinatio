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

/// Scripts in which U+200C and U+200D change how the letters around them are joined.
fn joins(c: char) -> bool {
    matches!(c, '\u{620}'..='\u{8FF}' | '\u{900}'..='\u{DFF}' | '\u{1000}'..='\u{109F}' | '\u{1780}'..='\u{17B3}' | '\u{17B6}'..='\u{17FF}')
}

fn is_emoji(c: char) -> bool {
    matches!(c, '\u{A9}' | '\u{AE}' | '\u{203C}' | '\u{2049}' | '\u{2122}'..='\u{27BF}' | '\u{2900}'..='\u{2BFF}' | '\u{3030}' | '\u{303D}' | '\u{3297}' | '\u{3299}' | '\u{1F000}'..='\u{1FAFF}')
        && c != '\u{2800}'
}

/// The flags of England, Scotland and Wales, which spell their region with invisible letters.
const FLAGS: [&str; 3] = [
    "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
    "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
    "\u{1F3F4}\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}",
];

/// Byte positions of characters that nobody sees: those that Unicode lets a program ignore,
/// control characters, and a few that look like nothing. The few places where ordinary writing
/// needs one do not count, and are drawn so narrowly that a run of them always counts.
fn invisible(text: &str) -> Vec<(usize, char)> {
    let mut out = Vec::new();
    for line in text.split_inclusive('\n') {
        let base = line.as_ptr() as usize - text.as_ptr() as usize;
        let (mut before, mut skip) = (None, 0);
        let mut it = line.char_indices().peekable();
        while let Some((i, c)) = it.next() {
            if let Some(f) = FLAGS.iter().find(|f| line[i..].starts_with(**f)) {
                skip = i + f.len();
            }
            if i < skip {
                before = Some(c);
                continue;
            }
            let after = it.peek().map(|x| x.1);
            let both = |f: fn(char) -> bool| before.is_some_and(f) && after.is_some_and(f);
            let hidden = match c {
                '\t' | '\n' => false,
                '\r' => after != Some('\n'),
                '\0'..='\u{1F}' | '\u{7F}'..='\u{9F}' => true,
                '\u{200C}' => !both(joins),
                // Joined emoji can have a sign for colors between them.
                '\u{200D}' => !both(joins) && !(before.is_some_and(|b| is_emoji(b) || b == '\u{FE0F}') && after.is_some_and(is_emoji)),
                // Between two letters of one direction, these change nothing.
                '\u{200E}' | '\u{200F}' | '\u{61C}' => {
                    let mark = |c: char| matches!(c, '\u{200E}' | '\u{200F}' | '\u{61C}');
                    let one_way = both(char::is_alphanumeric) && before.is_some_and(is_rtl) == after.is_some_and(is_rtl);
                    !line.chars().any(|c| is_rtl(c) && !mark(c)) || one_way || before.is_some_and(mark) || after.is_some_and(mark)
                }
                '\u{FE0E}' | '\u{FE0F}' => !before.is_some_and(|b| is_emoji(b) || matches!(b, '0'..='9' | '#' | '*')),
                '\u{FEFF}' => base + i > 0,
                '\u{AD}'
                | '\u{34F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0D}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D159}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}' => true,
                _ => false,
            };
            if hidden {
                out.push((base + i, c));
            }
            before = Some(c);
        }
    }
    out
}

fn line_of(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

/// Where a text shows an image from another server: `![a](b)`, `![a][b]` with `[b]: c`
/// elsewhere, or `<img>`. Each may go on in the next line.
fn outside_images(text: &str) -> Vec<usize> {
    // Keeps every position as it is.
    let low = text.to_ascii_lowercase();
    let web = |s: &str| {
        let s = s.trim_start_matches(|c: char| c.is_whitespace() || c == '<');
        s.starts_with("http://") || s.starts_with("https://") || s.starts_with("//")
    };
    let name = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut named = std::collections::BTreeSet::new();
    let mut at = 0;
    for line in low.split_inclusive('\n') {
        let indent = line.len() - line.trim_start_matches([' ', '>']).len();
        if let Some((label, to)) = low[at + indent..].strip_prefix('[').and_then(|r| r.split_once("]:"))
            && !label.contains("\n\n")
            && web(to)
        {
            named.insert(name(label));
        }
        at += line.len();
    }
    let mut out = Vec::new();
    for (i, _) in low.match_indices("![") {
        let rest = low[i + 2..].split("\n\n").next().unwrap_or("");
        let direct = rest.split_once("](").is_some_and(|(_, to)| web(to));
        let (alt, more) = rest.split_once(']').unwrap_or((rest, ""));
        let label = more.strip_prefix('[').and_then(|m| m.split_once(']')).map_or("", |x| x.0);
        if direct || named.contains(&name(if label.trim().is_empty() { alt } else { label })) {
            out.push(i);
        }
    }
    for (i, _) in low.match_indices("<img") {
        let tag = low[i..].split('>').next().unwrap_or("");
        if tag.contains("http://") || tag.contains("https://") || tag.contains("\"//") || tag.contains("'//") || tag.contains("=//") {
            out.push(i);
        }
    }
    out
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
    }
    out.extend(outside_images(text).into_iter().map(|at| Hidden {
        kind: HiddenKind::OutsideImage,
        line: line_of(text, at),
        what: "an image from another server".into(),
    }));
    out.dedup_by(|a, b| a == b);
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
