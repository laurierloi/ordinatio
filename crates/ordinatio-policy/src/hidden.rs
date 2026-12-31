//! Finds text that a model reads and a person does not see (FR-30).

use ordinatio_parser::conditional::{all_comments, prose_comments};
use ordinatio_parser::yaml::{Value, parse_mapping};
use std::collections::BTreeSet;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HiddenKind {
    /// Another encoding. Whoever reads it as UTF-8 sees another text than someone who does not.
    Encoding,
    /// Characters without a shape, or that change the order in which others are shown.
    Invisible,
    /// A comment, which a rendered page leaves out.
    Comment,
    /// An image from elsewhere. Showing it tells its server that, and what is in its address.
    OutsideImage,
    /// The rest of a text that is too long to be searched.
    Unsearched,
}

/// How much of a text is searched for a list, in bytes. Whoever asks for one must not have to
/// wait because of what someone wrote.
const SEARCHED: usize = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hidden {
    pub kind: HiddenKind,
    /// One-based. Zero is the name of the file.
    pub line: usize,
    /// What it is, for a message.
    pub what: String,
}

impl fmt::Display for Hidden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 { write!(f, "{} in its name", self.what) } else { write!(f, "{} in line {}", self.what, self.line) }
    }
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
        let mark = |c: char| matches!(c, '\u{200E}' | '\u{200F}' | '\u{61C}');
        // Once for each line, since a line can be long and full of marks.
        let has_rtl = line.chars().any(|c| is_rtl(c) && !mark(c));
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
                    let one_way = both(char::is_alphanumeric) && before.is_some_and(is_rtl) == after.is_some_and(is_rtl);
                    !has_rtl || one_way || before.is_some_and(mark) || after.is_some_and(mark)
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

/// The beginning of a web address, as a page would read it: without `\\` and with `&#104;` as `h`.
fn is_web(target: &str) -> bool {
    let word = target.trim_start_matches(|c: char| c.is_whitespace() || c == '<');
    let word: String = word.chars().take(200).take_while(|c| !c.is_whitespace() && !matches!(c, ')' | '>' | '[' | ']')).collect();
    let word = plain(&word).to_ascii_lowercase();
    word.starts_with("http://") || word.starts_with("https://") || word.starts_with("//")
}

/// Resolves the ways to spell the characters of an address differently.
fn plain(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(['&', '\\']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 1..];
        // The longest one that matters here is `&colon;`, apart from zeros in front of a number.
        let end = tail.bytes().take(12).position(|b| b == b';').filter(|_| rest.as_bytes()[i] == b'&');
        let c = end.and_then(|e| match &tail[..e] {
            "colon" => Some(':'),
            "sol" => Some('/'),
            n => {
                let n = n.strip_prefix('#')?;
                let code = n.strip_prefix(['x', 'X']).map_or_else(|| n.parse().ok(), |h| u32::from_str_radix(h, 16).ok());
                code.and_then(char::from_u32)
            }
        });
        if let (Some(c), Some(e)) = (c, end) {
            out.push(c);
            rest = &tail[e + 1..];
        } else {
            if rest.as_bytes()[i] == b'&' {
                out.push('&');
            }
            rest = tail;
        }
    }
    out + rest
}

/// Pairs of `[` and `]` that belong together, in the order in which they end.
struct Pair {
    open: usize,
    close: usize,
    /// Whether there are no others in it. Only such a pair can be the name of an address.
    inner: bool,
}

fn pairs(text: &str) -> Vec<Pair> {
    let (mut out, mut open) = (Vec::new(), Vec::<(usize, bool)>::new());
    let (mut escaped, mut line_is_empty) = (false, false);
    for (i, b) in text.bytes().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'[' => {
                if let Some(o) = open.last_mut() {
                    o.1 = false;
                }
                open.push((i, true));
            }
            b']' => {
                if let Some((o, inner)) = open.pop() {
                    out.push(Pair { open: o, close: i, inner });
                }
            }
            // Nothing goes on after an empty line.
            b'\n' if line_is_empty => open.clear(),
            _ => {}
        }
        line_is_empty = b == b'\n' || line_is_empty && matches!(b, b' ' | b'\t' | b'\r');
    }
    out
}

/// Where a text shows an image or a film from another server: `![a](b)`, `![a][b]` with
/// `[b]: c` elsewhere, or a tag such as `<img>`. Each may go on in the next line. An agent may
/// have written the text, so the time must not grow faster than its length.
fn outside_images(text: &str) -> Vec<usize> {
    const LONGEST_NAME: usize = 1000;
    let name = |p: &Pair| {
        let s = &text[p.open + 1..p.close];
        (p.inner && s.len() < LONGEST_NAME && !s.trim().is_empty()).then(|| s.to_lowercase().split_whitespace().collect::<Vec<_>>().join(" "))
    };
    let pairs = pairs(text);
    let named: BTreeSet<String> = pairs.iter().filter(|p| text[p.close + 1..].strip_prefix(':').is_some_and(is_web)).filter_map(name).collect();
    let after: std::collections::BTreeMap<usize, &Pair> = pairs.iter().map(|p| (p.open, p)).collect();
    let mut out = Vec::new();
    for p in pairs.iter().filter(|p| text[..p.open].ends_with('!')) {
        let direct = text[p.close + 1..].strip_prefix('(').is_some_and(is_web);
        let by_name = || after.get(&(p.close + 1)).and_then(|n| name(n)).or_else(|| name(p)).is_some_and(|n| named.contains(&n));
        if direct || by_name() {
            out.push(p.open - 1);
        }
    }
    let low = text.to_ascii_lowercase();
    let mut at = 0;
    while let Some(i) = low[at..].find('<').map(|i| at + i) {
        at = i + 1;
        if ["img", "source", "video", "audio", "image", "iframe", "embed", "object", "input"].iter().any(|t| low[at..].starts_with(t)) {
            let end = low[at..].find('>').map_or(low.len(), |e| at + e);
            if plain(&low[at..end]).contains("//") {
                out.push(i);
            }
            at = end;
        }
    }
    out
}

/// Everything of these kinds in a text, in the order of its lines. Each kind is reported once
/// for a line.
pub fn find_hidden(text: &str) -> Vec<Hidden> {
    search(text, false)
}

/// The same for a list of many texts. Only the beginning of a very long one is searched, and
/// the result says so.
pub fn find_hidden_early(text: &str) -> Vec<Hidden> {
    let end = if text.len() > SEARCHED { (0..=SEARCHED).rev().find(|i| text.is_char_boundary(*i)).unwrap_or(0) } else { text.len() };
    search(&text[..end], end < text.len())
}

/// The same for a file that is no text by its name and has bytes that are not UTF-8. `early` is for
/// a list of many. A few such bytes in a text do not make it something else. In a picture, chance
/// produces single characters that nobody sees, but not several different ones in a row. So this
/// can miss some, and where others follow a text, only a known kind of file can have such bytes.
pub fn find_hidden_in_other(path: &str, b: &[u8], early: bool) -> Vec<Hidden> {
    let part = if early { &b[..b.len().min(SEARCHED)] } else { b };
    let known = is_known_binary(path, b);
    let too_long = part.len() < b.len() && !known;
    let text = String::from_utf8_lossy(part);
    let (mut all, mut odd) = (0, 0);
    for c in text.chars() {
        all += 1;
        odd += usize::from(matches!(c, char::REPLACEMENT_CHARACTER | '\0'));
    }
    if odd * 10 < all && !known {
        let mut found = search(&text, too_long);
        found.retain(|h| matches!(h.kind, HiddenKind::Invisible | HiddenKind::Unsearched));
        return found;
    }
    let line = |at: usize| 1 + text[..at].matches('\n').count();
    let mut found = Vec::new();
    // Where a row starts, where it ends so far, its last character, its length, and whether it has
    // different ones.
    let mut row = (0, 0, ' ', 0, false);
    for (at, c) in invisible(&text).into_iter().filter(|x| !x.1.is_control()) {
        row = if row.3 > 0 && row.1 == at { (row.0, at + c.len_utf8(), c, row.3 + 1, row.4 || row.2 != c) } else { (at, at + c.len_utf8(), c, 1, false) };
        if row.3 >= 4 && row.4 {
            found.push(Hidden { kind: HiddenKind::Invisible, line: line(row.0), what: name_of(HiddenKind::Invisible, c) });
            break;
        }
    }
    if too_long {
        found.push(Hidden { kind: HiddenKind::Unsearched, line: line(text.len()), what: name_of(HiddenKind::Unsearched, ' ') });
    }
    found
}

/// Pictures, sound, fonts and the like. The name and the beginning have to agree, since a program
/// chooses by one or the other.
pub fn is_known_binary(path: &str, b: &[u8]) -> bool {
    const KNOWN: [(&[&str], usize, &[u8]); 26] = [
        (&["pdf"], 0, b"%PDF-"),
        (&["png"], 0, b"\x89PNG\r\n\x1a\n"),
        (&["jpg", "jpeg"], 0, b"\xff\xd8\xff"),
        (&["gif"], 0, b"GIF8"),
        (&["webp"], 8, b"WEBP"),
        (&["wav"], 8, b"WAVE"),
        (&["tif", "tiff"], 0, b"II*\0"),
        (&["tif", "tiff"], 0, b"MM\0*"),
        (&["ico"], 0, b"\0\0\x01\0"),
        (&["m4a", "mp4", "mov", "heic", "avif"], 4, b"ftyp"),
        (&["mp3"], 0, b"ID3"),
        // Without a tag, sound of version 1, 2 or 2.5 comes first.
        (&["mp3"], 0, b"\xff\xfb"),
        (&["mp3"], 0, b"\xff\xfa"),
        (&["mp3"], 0, b"\xff\xf3"),
        (&["mp3"], 0, b"\xff\xf2"),
        (&["mp3"], 0, b"\xff\xe3"),
        (&["mp3"], 0, b"\xff\xe2"),
        (&["ogg", "opus"], 0, b"OggS"),
        (&["flac"], 0, b"fLaC"),
        (&["woff"], 0, b"wOFF"),
        (&["woff2"], 0, b"wOF2"),
        (&["ttf"], 0, b"\0\x01\0\0"),
        (&["otf"], 0, b"OTTO"),
        (&["gz", "tgz"], 0, b"\x1f\x8b"),
        (&["wasm"], 0, b"\0asm"),
        (&["zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "epub"], 0, b"PK\x03\x04"),
    ];
    let end = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    KNOWN.iter().any(|(ends, at, start)| ends.contains(&end.as_str()) && b.get(*at..).is_some_and(|b| b.starts_with(start)))
}

/// Whether a file says that it is UTF-16.
pub fn find_encoding(b: &[u8]) -> Option<Hidden> {
    crate::scan::is_marked_utf_16(b).then(|| Hidden { kind: HiddenKind::Encoding, line: 1, what: name_of(HiddenKind::Encoding, ' ') })
}

/// Characters in the name of a file that nobody sees.
pub fn find_hidden_in_name(path: &str) -> Option<Hidden> {
    invisible(path).first().map(|x| Hidden { kind: HiddenKind::Invisible, line: 0, what: name_of(HiddenKind::Invisible, x.1) })
}

fn name_of(kind: HiddenKind, c: char) -> String {
    match kind {
        HiddenKind::Invisible => format!("invisible characters such as U+{:04X}", u32::from(c)),
        HiddenKind::Encoding => "text in UTF-16, which programs can read as different texts, starting".into(),
        HiddenKind::Comment => "a comment that a rendered page leaves out".into(),
        HiddenKind::OutsideImage => "an image from another server".into(),
        HiddenKind::Unsearched => format!("text after the first {} KB, which was not searched, starting", SEARCHED / 1024),
    }
}

/// What the settings at the top say only once they are read, such as `title: "\u200B"`. Lists
/// of documents show titles in their final form.
fn escaped(text: &str) -> Vec<(usize, HiddenKind, char)> {
    fn strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
        match v {
            Value::Str(s) => out.push(s),
            Value::Seq(v) => v.iter().for_each(|v| strings(v, out)),
            Value::Map(m) => m.iter().for_each(|(k, v)| {
                out.push(k);
                strings(v, out);
            }),
            _ => {}
        }
    }
    let mut out = Vec::new();
    // Where each line starts.
    let mut lines = vec![0];
    let (mut all, mut closed) = (text.split_inclusive('\n'), false);
    if all.next().is_none_or(|l| l.trim_start_matches('\u{FEFF}').trim_end() != "---") {
        return out;
    }
    lines[0] = text.find('\n').map_or(text.len(), |i| i + 1);
    for l in all {
        if l.trim_end() == "---" {
            closed = true;
            break;
        }
        lines.push(lines[lines.len() - 1] + l.len());
    }
    let end = lines[lines.len() - 1];
    let Some(entries) = closed.then(|| parse_mapping(&text[lines[0]..end]).ok()).flatten() else { return out };
    for e in entries {
        let at = |i: usize| lines.get(i).copied().unwrap_or(end);
        let raw = &text[at(e.lines.start)..at(e.lines.end)];
        // Only an escape makes the two differ.
        if !raw.contains('\\') {
            continue;
        }
        let shown: BTreeSet<char> = invisible(raw).into_iter().map(|x| x.1).collect();
        let written = raw.contains("<!--");
        let mut found = vec![&e.key[..]];
        strings(&e.value, &mut found);
        for s in found {
            out.extend(invisible(s).into_iter().find(|x| !shown.contains(&x.1)).map(|x| (at(e.lines.start), HiddenKind::Invisible, x.1)));
            // One that is written out is found in the text itself, unless it is shown as code. Then
            // it must not hide another one beside it. Lists show the value as one line, in which
            // conditions have no effect either.
            let comment = || !written || !all_comments(&format!("- {}", s.split_whitespace().collect::<Vec<_>>().join(" "))).is_empty();
            if s.contains("<!--") && comment() {
                out.push((at(e.lines.start), HiddenKind::Comment, ' '));
            }
            if !outside_images(s).is_empty() {
                out.push((at(e.lines.start), HiddenKind::OutsideImage, ' '));
            }
        }
    }
    out
}

fn search(text: &str, too_long: bool) -> Vec<Hidden> {
    let mut all: Vec<(usize, HiddenKind, char)> = invisible(text).into_iter().map(|(at, c)| (at, HiddenKind::Invisible, c)).collect();
    all.extend(prose_comments(text).into_iter().map(|r| (r.start, HiddenKind::Comment, ' ')));
    all.extend(escaped(text));
    all.extend(outside_images(text).into_iter().map(|at| (at, HiddenKind::OutsideImage, ' ')));
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        // The usual way to write a comment without HTML.
        if line.trim_start().starts_with("[//]:") {
            all.push((at, HiddenKind::Comment, ' '));
        }
        at += line.len();
    }
    if too_long {
        all.push((text.len(), HiddenKind::Unsearched, ' '));
    }
    all.sort_unstable();
    let mut out: Vec<Hidden> = Vec::new();
    let (mut line, mut from) = (1, 0);
    for (at, kind, c) in all {
        line += text.as_bytes()[from..at].iter().filter(|b| **b == b'\n').count();
        from = at;
        if out.iter().rev().take_while(|h| h.line == line).any(|h| h.kind == kind) {
            continue;
        }
        out.push(Hidden { kind, line, what: name_of(kind, c) });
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
