//! Finds code and HTML comments in Markdown, following CommonMark block rules.
//!
//! The result decides which conditional tags are live, so doubt resolves toward
//! "live": a tag wrongly treated as code would publish text meant to be hidden.

use std::ops::Range;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scan {
    pub code: Vec<Range<usize>>,
    pub comments: Vec<Comment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comment {
    pub range: Range<usize>,
    /// False when `-->` is missing; the range then runs to the end.
    pub closed: bool,
}

struct Fence {
    ch: u8,
    len: usize,
    start: usize,
    base: usize,
    quotes: usize,
}

#[derive(PartialEq)]
enum Html {
    No,
    UntilBlank,
    UntilClose(&'static str),
}

/// Strips up to `max` block-quote markers; returns (markers, bytes consumed).
fn strip_quotes(line: &str, max: usize) -> (usize, usize) {
    let b = line.as_bytes();
    let (mut n, mut pos) = (0, 0);
    while n < max {
        let mut p = pos;
        while p < pos + 3 && b.get(p) == Some(&b' ') {
            p += 1;
        }
        if b.get(p) != Some(&b'>') {
            break;
        }
        pos = p + 1;
        if b.get(pos) == Some(&b' ') {
            pos += 1;
        }
        n += 1;
    }
    (n, pos)
}

/// Column width and byte length of leading whitespace.
fn indent(s: &str, col: usize) -> (usize, usize) {
    let mut c = col;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b' ' => c += 1,
            b'\t' => c += 4 - c % 4,
            _ => return (c - col, i),
        }
    }
    (c - col, s.len())
}

fn fence_open(s: &str) -> Option<(u8, usize)> {
    let ch = *s.as_bytes().first()?;
    if ch != b'`' && ch != b'~' {
        return None;
    }
    let n = s.bytes().take_while(|&b| b == ch).count();
    (n >= 3 && !(ch == b'`' && s[n..].contains('`'))).then_some((ch, n))
}

/// Byte length of a list marker, when `s` starts with one.
fn list_marker(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let n = match b.first()? {
        b'-' | b'+' | b'*' => 1,
        b'0'..=b'9' => {
            let d = b.iter().take_while(|c| c.is_ascii_digit()).count();
            if d > 9 || !matches!(b.get(d), Some(b'.' | b')')) {
                return None;
            }
            d + 1
        }
        _ => return None,
    };
    matches!(b.get(n), None | Some(b' ' | b'\t')).then_some(n)
}

fn line_end(s: &str, from: usize) -> usize {
    s[from..].find('\n').map_or(s.len(), |i| from + i + 1)
}

pub fn scan(body: &str) -> Scan {
    let mut out = Scan::default();
    let mut lists: Vec<usize> = Vec::new();
    let mut quotes = 0;
    let mut fence: Option<Fence> = None;
    let mut html = Html::No;
    let mut ambiguous = false;
    let mut at = 0;
    while at < body.len() {
        let end = line_end(body, at);
        let line = body[at..end].trim_end_matches(['\n', '\r']);

        if let Some(f) = &fence {
            let (q, skip) = strip_quotes(line, f.quotes);
            let rest = &line[skip..];
            let (ind, bytes) = indent(rest, 0);
            let text = &rest[bytes..];
            let blank = text.trim().is_empty();
            if q < f.quotes || (!blank && ind < f.base) {
                // The surrounding quote or list item ended, and the fence with it.
                out.code.push(f.start..at);
                fence = None;
            } else {
                let run = text.bytes().take_while(|&b| b == f.ch).count();
                if ind - f.base.min(ind) <= 3 && run >= f.len && text[run..].trim().is_empty() {
                    out.code.push(f.start..end);
                    fence = None;
                }
                at = end;
                continue;
            }
        }

        let (q, skip) = strip_quotes(line, usize::MAX);
        if q != quotes {
            lists.clear();
            quotes = q;
        }
        let mut pos = skip;
        let mut col = 0;
        let (ind, bytes) = indent(&line[pos..], 0);
        if line[pos + bytes..].is_empty() {
            if html == Html::UntilBlank {
                html = Html::No;
            }
            at = end;
            continue;
        }
        pos += bytes;
        col += ind;
        while lists.last().is_some_and(|&b| b > col) {
            lists.pop();
        }
        while col - lists.last().copied().unwrap_or(0) <= 3 {
            let Some(m) = list_marker(&line[pos..]) else {
                break;
            };
            let (gap, gap_bytes) = indent(&line[pos + m..], col + m);
            if line[pos + m + gap_bytes..].is_empty() {
                lists.push(col + m + 1);
                pos = line.len();
                break;
            }
            // Five or more spaces: the item starts with an indented code block.
            let content = col + m + if gap > 4 { 1 } else { gap };
            lists.push(content);
            pos += m + gap_bytes;
            col += m + gap;
        }
        let base = lists.last().copied().unwrap_or(0);
        let rest = &line[pos..];
        let shallow = col - base.min(col) <= 3;
        if shallow && let Some((ch, len)) = fence_open(rest) {
            // A fence inside an HTML block may be plain HTML; readers disagree.
            ambiguous |= html != Html::No;
            fence = Some(Fence { ch, len, start: at, base, quotes: q });
            at = end;
            continue;
        }
        let comment_first = shallow && rest.starts_with("<!--");
        if html == Html::No && shallow && !comment_first && rest.starts_with('<') {
            let low = rest.to_ascii_lowercase();
            let raw = [("<pre", "</pre>"), ("<script", "</script>"), ("<style", "</style>"), ("<textarea", "</textarea>")];
            if let Some((_, close)) = raw.iter().find(|(o, _)| low.starts_with(o)) {
                html = Html::UntilClose(close);
            } else if low[1..].starts_with(|c: char| c.is_ascii_alphabetic() || "/?!".contains(c)) {
                html = Html::UntilBlank;
            }
        }
        // Backticks mean nothing in HTML blocks, including after a leading comment.
        let code_spans = html == Html::No && !comment_first;
        let next = inline(body, at + pos, end, code_spans, &mut out);
        if let Html::UntilClose(c) = html
            && line.to_ascii_lowercase().contains(c)
        {
            html = Html::No;
        }
        at = next;
    }
    if let Some(f) = fence {
        // An unclosed fence is probably a mistake: keep it as code for links,
        // but do not let it switch conditional tags off.
        out.code.push(f.start..body.len());
        ambiguous = true;
    }
    if ambiguous {
        out.comments = raw_comments(body);
    }
    out
}

/// Scans one line for code spans and comments. Returns the offset to continue at,
/// which lies past `end` when a span or comment runs over the line break.
fn inline(body: &str, from: usize, mut end: usize, code_spans: bool, out: &mut Scan) -> usize {
    let b = body.as_bytes();
    let mut i = from;
    while i < end {
        match b[i] {
            b'\\' if code_spans && b.get(i + 1) == Some(&b'`') => i += 2,
            b'`' if code_spans => {
                let n = b[i..].iter().take_while(|&&c| c == b'`').count();
                match span_close(body, i + n, n, end) {
                    Some(e) => {
                        out.code.push(i..e);
                        i = e;
                    }
                    None => i += n,
                }
            }
            b'<' if body[i..].starts_with("<!--") => {
                let c = comment_at(body, i);
                i = c.range.end;
                out.comments.push(c);
            }
            _ => i += 1,
        }
        if i > end {
            // A construct ran over the line break: finish the line it ended on.
            end = line_end(body, i);
        }
    }
    end
}

fn comment_at(body: &str, i: usize) -> Comment {
    match body[i + 4..].find("-->") {
        Some(k) => Comment { range: i..i + 4 + k + 3, closed: true },
        None => Comment { range: i..body.len(), closed: false },
    }
}

/// End offset of a code span whose opening run of `n` backticks ends at `from`.
fn span_close(body: &str, from: usize, n: usize, line_stop: usize) -> Option<usize> {
    let b = body.as_bytes();
    let find = |mut i: usize, stop: usize| {
        while i < stop {
            if b[i] != b'`' {
                i += 1;
                continue;
            }
            let run = b[i..stop].iter().take_while(|&&c| c == b'`').count();
            if run == n {
                return Some(i + run);
            }
            i += run;
        }
        None
    };
    if let Some(e) = find(from, line_stop) {
        return Some(e);
    }
    // Spans may cross lines, but never a blank line. If a comment or a new block
    // could start in between, the span is doubtful and not treated as code.
    let mut at = line_stop;
    let e = loop {
        if at >= body.len() || at - from > 4096 {
            return None;
        }
        let stop = line_end(body, at);
        if body[at..stop].trim().is_empty() {
            return None;
        }
        if let Some(e) = find(at, stop) {
            break e;
        }
        at = stop;
    };
    let inner = &body[from..e];
    let whole_lines = &body[from..line_end(body, e.saturating_sub(1))];
    let doubtful = inner.contains("<!--")
        || whole_lines.lines().skip(1).any(|l| {
            let t = l.trim_start_matches([' ', '\t', '>']);
            fence_open(t).is_some() || list_marker(t).is_some() || t.starts_with(['#', '<'])
        });
    (!doubtful).then_some(e)
}

fn raw_comments(body: &str) -> Vec<Comment> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(k) = body[i..].find("<!--") {
        let c = comment_at(body, i + k);
        i = c.range.end;
        out.push(c);
    }
    out
}
