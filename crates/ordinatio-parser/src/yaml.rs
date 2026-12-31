//! A strict reader for the YAML used in frontmatter.
//!
//! It covers block and flow collections, all scalar styles and comments. Anchors,
//! aliases, tags, duplicate keys and tab indentation are errors, never guesses: the
//! caller then leaves the file untouched. Each top-level key records its lines, so
//! healing can edit one key and keep every other byte.

use std::borrow::Cow;
use std::collections::HashSet;
use std::ops::Range;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Seq(Vec<Value>),
    Map(Vec<(String, Value)>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
    /// The text of a scalar; `None` for null and collections.
    pub fn scalar(&self) -> Option<String> {
        match self {
            Value::Str(s) => Some(s.clone()),
            Value::Bool(b) => Some(b.to_string()),
            Value::Int(i) => Some(i.to_string()),
            Value::Float(f) => Some(f.to_string()),
            _ => None,
        }
    }
    /// Scalars of a sequence, or a single scalar treated as a one-item sequence.
    pub fn scalars(&self) -> Vec<String> {
        match self {
            Value::Seq(v) => v.iter().filter_map(Value::scalar).collect(),
            v => v.scalar().into_iter().collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub key: String,
    pub value: Value,
    /// Zero-based lines occupied by this key and its value.
    pub lines: Range<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamlError {
    /// Zero-based line.
    pub line: usize,
    pub message: String,
}

const MAX_DEPTH: usize = 32;
type Res<T> = Result<T, YamlError>;

fn err<T>(line: usize, message: impl Into<String>) -> Res<T> {
    Err(YamlError { line, message: message.into() })
}

/// Parses a document whose root is a mapping (or empty).
pub fn parse_mapping(text: &str) -> Res<Vec<Entry>> {
    let mut p = Parser { lines: text.lines().map(str::to_owned).collect(), i: 0 };
    let mut out = Vec::new();
    if p.next_content()? {
        let n = indent_of(&p.lines[p.i]);
        p.mapping(n, 0, &mut out)?;
        if p.next_content()? {
            return err(p.i, "expected `key: value`");
        }
    }
    Ok(out)
}

struct Parser {
    lines: Vec<String>,
    i: usize,
}

fn indent_of(l: &str) -> usize {
    l.len() - l.trim_start_matches(' ').len()
}

fn is_dash(t: &str) -> bool {
    t == "-" || t.starts_with("- ")
}

impl Parser {
    /// Skips blank and comment lines; false at the end of input.
    fn next_content(&mut self) -> Res<bool> {
        while let Some(l) = self.lines.get(self.i) {
            let t = l.trim_start_matches(' ');
            if t.starts_with('\t') && !t.trim().is_empty() {
                return err(self.i, "tabs cannot be used for indentation");
            }
            if !t.trim().is_empty() && !t.starts_with('#') {
                return Ok(true);
            }
            self.i += 1;
        }
        Ok(false)
    }

    fn block(&mut self, indent: usize, depth: usize) -> Res<Value> {
        if depth > MAX_DEPTH {
            return err(self.i, "nesting too deep");
        }
        let t = self.lines[self.i][indent..].to_owned();
        if is_dash(&t) {
            return self.sequence(indent, depth);
        }
        if split_key(&t, self.i)?.is_some() {
            let mut entries = Vec::new();
            self.mapping(indent, depth, &mut entries)?;
            return Ok(Value::Map(entries.into_iter().map(|e| (e.key, e.value)).collect()));
        }
        self.i += 1;
        self.inline(&t, indent.saturating_sub(1), depth)
    }

    fn mapping(&mut self, indent: usize, depth: usize, out: &mut Vec<Entry>) -> Res<()> {
        let mut seen = HashSet::new();
        while self.next_content()? {
            let line = self.i;
            let n = indent_of(&self.lines[line]);
            if n < indent {
                break;
            }
            if n > indent {
                return err(line, "unexpected indentation");
            }
            let t = self.lines[line][n..].to_owned();
            if is_dash(&t) {
                return err(line, "a list item cannot follow a key at the same level");
            }
            let Some((key, rest)) = split_key(&t, line)? else {
                return err(line, "expected `key: value`");
            };
            if !seen.insert(key.clone()) {
                return err(line, format!("duplicate key `{key}`"));
            }
            self.i += 1;
            let value = if strip_comment(rest).trim().is_empty() {
                let mark = self.i;
                if self.next_content()? {
                    let l = &self.lines[self.i];
                    let m = indent_of(l);
                    if m > indent || (m == indent && is_dash(&l[m..])) {
                        self.block(m, depth + 1)?
                    } else {
                        self.i = mark;
                        Value::Null
                    }
                } else {
                    self.i = mark;
                    Value::Null
                }
            } else {
                self.inline(rest, indent, depth)?
            };
            out.push(Entry { key, value, lines: line..self.i });
        }
        Ok(())
    }

    fn sequence(&mut self, indent: usize, depth: usize) -> Res<Value> {
        let mut out = Vec::new();
        while self.next_content()? {
            let l = &self.lines[self.i];
            let n = indent_of(l);
            if n < indent || (n == indent && !is_dash(&l[n..])) {
                break;
            }
            if n > indent {
                return err(self.i, "unexpected indentation");
            }
            let rest = &l[n + 1..];
            if strip_comment(rest).trim().is_empty() {
                self.i += 1;
                out.push(if self.next_content()? && indent_of(&self.lines[self.i]) > indent {
                    let m = indent_of(&self.lines[self.i]);
                    self.block(m, depth + 1)?
                } else {
                    Value::Null
                });
                continue;
            }
            // Blank out the dash, so the item reads as a block at its own indent.
            let item = format!("{}{}", " ".repeat(n + 1), rest);
            let m = indent_of(&item);
            self.lines[self.i] = item;
            if self.lines[self.i][m..].starts_with('\t') {
                return err(self.i, "tabs cannot be used for indentation");
            }
            out.push(self.block(m, depth + 1)?);
        }
        Ok(Value::Seq(out))
    }

    /// A value that starts on the current key's line. `parent` is the key's indent.
    fn inline(&mut self, rest: &str, parent: usize, depth: usize) -> Res<Value> {
        let line = self.i - 1;
        let t = rest.trim();
        match t.as_bytes()[0] {
            b'|' | b'>' => self.block_scalar(t, parent),
            b'"' | b'\'' | b'[' | b'{' => {
                // A flow value may continue on the next lines.
                let end = self.lines.len().min(line + 1000);
                let (v, used) = Flow::parse(t, &self.lines[self.i..end], line, depth)?;
                self.i += used;
                v.map_or_else(|| err(line, "unterminated quoted text or bracket"), Ok)
            }
            b'&' | b'*' | b'!' | b'%' | b'@' | b'`' | b',' | b']' | b'}' => err(line, format!("`{}` must be quoted here", t.chars().next().unwrap_or(' '))),
            _ => {
                let mut s = strip_comment(rest).trim().to_owned();
                if s == "-" || s.starts_with("- ") || has_key_sep(&s) {
                    return err(line, "text containing `: ` must be quoted");
                }
                while let Some(l) = self.lines.get(self.i) {
                    let c = strip_comment(l).trim();
                    if c.is_empty() || indent_of(l) <= parent {
                        break;
                    }
                    if has_key_sep(c) {
                        return err(self.i, "unexpected indentation");
                    }
                    s.push(' ');
                    s.push_str(c);
                    self.i += 1;
                }
                Ok(plain(&s))
            }
        }
    }

    fn block_scalar(&mut self, header: &str, parent: usize) -> Res<Value> {
        let line = self.i - 1;
        let h = strip_comment(header).trim();
        let folded = h.starts_with('>');
        let (mut keep, mut strip, mut fixed) = (false, false, None);
        for c in h[1..].chars() {
            match c {
                '+' => keep = true,
                '-' => strip = true,
                '1'..='9' => fixed = Some(parent + (c as usize - '0' as usize)),
                _ => return err(line, "invalid block text header"),
            }
        }
        let mut body: Vec<String> = Vec::new();
        let mut indent = fixed;
        while let Some(l) = self.lines.get(self.i) {
            if l.trim().is_empty() {
                body.push(String::new());
                self.i += 1;
                continue;
            }
            let n = indent_of(l);
            let want = *indent.get_or_insert(n);
            if n < want || (n <= parent && !(parent == 0 && n > 0)) {
                break;
            }
            body.push(l[want..].to_owned());
            self.i += 1;
        }
        let trailing = body.iter().rev().take_while(|l| l.is_empty()).count();
        if !keep {
            body.truncate(body.len() - trailing);
            self.i -= trailing;
        }
        let mut s = String::new();
        for (k, l) in body.iter().enumerate() {
            if k > 0 {
                let prev = &body[k - 1];
                let fold = folded && !l.starts_with(' ') && !prev.starts_with(' ');
                match (fold, prev.is_empty(), l.is_empty()) {
                    (true, false, false) => s.push(' '),
                    (true, false, true) => {}
                    _ => s.push('\n'),
                }
            }
            s.push_str(l);
        }
        if !strip && !s.is_empty() {
            s.push('\n');
        }
        Ok(Value::Str(s))
    }
}

/// Removes a trailing ` # comment` from plain text.
fn strip_comment(s: &str) -> &str {
    let b = s.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if c == b'#' && (i == 0 || b[i - 1] == b' ' || b[i - 1] == b'\t') {
            return &s[..i];
        }
    }
    s
}

fn has_key_sep(s: &str) -> bool {
    s.contains(": ") || s.ends_with(':')
}

/// Splits `key: rest`. Returns `None` when the text is not a mapping entry.
fn split_key(t: &str, line: usize) -> Res<Option<(String, &str)>> {
    if let Some(q) = t.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let mut f = Flow { s: t.into(), i: 0, line, more: &[], used: 0 };
        let Some(k) = f.quoted(q)? else {
            return Ok(None);
        };
        let rest = &t[f.i..];
        return Ok(match rest.strip_prefix(':') {
            Some(r) if r.is_empty() || r.starts_with(' ') => Some((k, r)),
            _ => None,
        });
    }
    if t.starts_with(['[', '{']) {
        return Ok(None);
    }
    // Look for the separator outside comments, but keep the value intact: a `#`
    // in it may be inside quotes.
    let b = strip_comment(t).as_bytes();
    let pos = (0..b.len()).find(|&i| b[i] == b':' && b.get(i + 1).is_none_or(|&c| c == b' '));
    let Some(p) = pos else { return Ok(None) };
    let key = t[..p].trim_end();
    if key.is_empty() || key.starts_with(['&', '*', '!', '?', '%', '@', '`', '|', '>']) {
        return err(line, "unsupported key");
    }
    Ok(Some((key.to_owned(), &t[p + 1..])))
}

fn plain(s: &str) -> Value {
    match s {
        "" | "~" | "null" | "Null" | "NULL" => return Value::Null,
        "true" | "True" | "TRUE" => return Value::Bool(true),
        "false" | "False" | "FALSE" => return Value::Bool(false),
        _ => {}
    }
    let digits = s.trim_start_matches(['-', '+']);
    if digits.starts_with(|c: char| c.is_ascii_digit()) {
        if let Ok(i) = s.parse() {
            return Value::Int(i);
        }
        if s.contains('.')
            && let Ok(f) = s.parse()
        {
            return Value::Float(f);
        }
    }
    Value::Str(s.to_owned())
}

/// Reads a value from the text `s`. When that ends too early, the next line is added to it and
/// reading goes on from there. To start again would take time that grows with the square of the
/// lines, and an agent can write many.
struct Flow<'a> {
    s: Cow<'a, str>,
    i: usize,
    line: usize,
    more: &'a [String],
    /// How many lines of `more` were added.
    used: usize,
}

impl<'a> Flow<'a> {
    /// Parses one complete flow value, and says how many lines of `more` it took. There is no
    /// value if they end before it does.
    fn parse(s: &'a str, more: &'a [String], line: usize, depth: usize) -> Res<(Option<Value>, usize)> {
        let mut f = Flow { s: s.into(), i: 0, line, more, used: 0 };
        let Some(v) = f.value(depth)? else {
            return Ok((None, f.used));
        };
        let tail = &f.s[f.i..];
        if !strip_comment(tail).trim().is_empty() || tail.starts_with('#') {
            return err(line, "unexpected text after the value");
        }
        Ok((Some(v), f.used))
    }

    /// Whether there is anything left to read, for which it adds a line if it has to. Only
    /// inside a value that has not ended.
    fn has_more(&mut self) -> bool {
        if self.i < self.s.len() {
            return true;
        }
        let Some(l) = self.more.get(self.used) else { return false };
        let s = self.s.to_mut();
        s.push(' ');
        s.push_str(l.trim());
        self.used += 1;
        true
    }

    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.i).copied()
    }
    fn ws(&mut self) {
        while self.has_more() && matches!(self.peek(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Res<Option<Value>> {
        if depth > MAX_DEPTH {
            return err(self.line, "nesting too deep");
        }
        self.ws();
        match self.peek() {
            None => Ok(None),
            Some(q @ (b'"' | b'\'')) => Ok(self.quoted(q as char)?.map(Value::Str)),
            Some(b'[') => {
                self.i += 1;
                let mut out = Vec::new();
                loop {
                    self.ws();
                    match self.peek() {
                        None => return Ok(None),
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Some(Value::Seq(out)));
                        }
                        _ => {}
                    }
                    let Some(v) = self.value(depth + 1)? else {
                        return Ok(None);
                    };
                    out.push(v);
                    if !self.separator(b']')? {
                        return Ok(None);
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut out: Vec<(String, Value)> = Vec::new();
                let mut seen = HashSet::new();
                loop {
                    self.ws();
                    match self.peek() {
                        None => return Ok(None),
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Some(Value::Map(out)));
                        }
                        _ => {}
                    }
                    let Some(k) = self.value(depth + 1)? else {
                        return Ok(None);
                    };
                    let Some(k) = k.scalar() else {
                        return err(self.line, "a key must be plain text; quote `{{...}}`");
                    };
                    if !seen.insert(k.clone()) {
                        return err(self.line, format!("duplicate key `{k}`"));
                    }
                    self.ws();
                    let v = if self.peek() == Some(b':') {
                        self.i += 1;
                        self.ws();
                        if matches!(self.peek(), Some(b',' | b'}')) {
                            Value::Null
                        } else {
                            match self.value(depth + 1)? {
                                Some(v) => v,
                                None => return Ok(None),
                            }
                        }
                    } else {
                        Value::Null
                    };
                    out.push((k, v));
                    if !self.separator(b'}')? {
                        return Ok(None);
                    }
                }
            }
            Some(b'&' | b'*' | b'!' | b'%' | b'@' | b'`' | b',' | b']' | b'}' | b'#') => err(self.line, "this character must be quoted"),
            Some(_) => {
                let start = self.i;
                while self.has_more() {
                    let b = self.s.as_bytes();
                    let (c, next) = (b[self.i], b.get(self.i + 1));
                    let key_end = c == b':' && next.is_none_or(|n| matches!(n, b' ' | b',' | b']' | b'}'));
                    let comment = c == b'#' && b[self.i - 1] == b' ';
                    if matches!(c, b',' | b'[' | b']' | b'{' | b'}') || key_end || comment {
                        break;
                    }
                    self.i += 1;
                }
                if self.i == start {
                    return err(self.line, "unexpected `:`");
                }
                Ok(Some(plain(self.s[start..self.i].trim())))
            }
        }
    }

    /// Consumes `,`, or stops before `close`. False means more input is needed.
    fn separator(&mut self, close: u8) -> Res<bool> {
        self.ws();
        match self.peek() {
            None => Ok(false),
            Some(b',') => {
                self.i += 1;
                Ok(true)
            }
            Some(c) if c == close => Ok(true),
            Some(_) => err(self.line, "expected `,` or a closing bracket"),
        }
    }

    fn next_char(&mut self) -> Option<char> {
        let c = self.s[self.i..].chars().next()?;
        self.i += c.len_utf8();
        Some(c)
    }

    fn quoted(&mut self, q: char) -> Res<Option<String>> {
        let mut out = String::new();
        self.i += 1;
        while self.has_more() {
            let Some(c) = self.next_char() else { break };
            if c == q {
                if q == '\'' && self.peek() == Some(b'\'') {
                    self.i += 1;
                    out.push('\'');
                    continue;
                }
                return Ok(Some(out));
            }
            if c != '\\' || q == '\'' {
                out.push(c);
                continue;
            }
            if !self.has_more() {
                break;
            }
            let Some(e) = self.next_char() else { break };
            let hex = match e {
                'n' => {
                    out.push('\n');
                    0
                }
                't' => {
                    out.push('\t');
                    0
                }
                'r' => {
                    out.push('\r');
                    0
                }
                '0' => {
                    out.push('\0');
                    0
                }
                '"' | '\\' | '/' | ' ' => {
                    out.push(e);
                    0
                }
                'x' => 2,
                'u' => 4,
                'U' => 8,
                _ => return err(self.line, format!("unsupported escape `\\{e}`")),
            };
            if hex > 0 {
                // A code does not go on in the next line.
                let h: String = (0..hex).map_while(|_| self.next_char()).collect();
                let c = u32::from_str_radix(&h, 16).ok().and_then(char::from_u32);
                let Some(c) = c.filter(|_| h.len() == hex) else {
                    return err(self.line, "invalid escape");
                };
                out.push(c);
            }
        }
        Ok(None)
    }
}

/// Writes a string as a YAML scalar that reads back as the same string.
pub fn write_scalar(s: &str) -> String {
    let ok = !s.is_empty()
        && s.trim() == s
        && !s.starts_with(['-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`'])
        && !has_key_sep(s)
        && !s.contains(" #")
        && !s.chars().any(char::is_control)
        && matches!(plain(s), Value::Str(_));
    if ok {
        return s.to_owned();
    }
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
