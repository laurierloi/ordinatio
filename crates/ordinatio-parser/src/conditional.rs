//! `<!-- if: ... -->` blocks: strict grammar, fail-closed rendering (INV-09, T1-07).

use crate::markdown::{Comment, scan};
use ordinatio_core::ErrorPayload;
use ordinatio_core::json::Json;
use std::collections::BTreeSet;
use std::ops::Range;

pub const MAX_NESTING: usize = 4;
const MAX_EXPR_DEPTH: usize = 32;
const MAX_ERRORS: usize = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attr {
    Role,
    Group,
    Domain,
    Project,
    Tier,
    Cap,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    Or(Vec<Expr>),
    And(Vec<Expr>),
    Not(Box<Expr>),
    /// True when the caller has any of the values.
    Is(Attr, Vec<String>),
}

/// The facts that conditions are tested against.
#[derive(Clone, Debug, Default)]
pub struct RenderContext {
    pub roles: BTreeSet<String>,
    pub groups: BTreeSet<String>,
    pub capabilities: BTreeSet<String>,
    pub domain: String,
    pub project: Option<String>,
    pub tier: String,
}

impl Expr {
    pub fn eval(&self, c: &RenderContext) -> bool {
        match self {
            Expr::Or(v) => v.iter().any(|e| e.eval(c)),
            Expr::And(v) => v.iter().all(|e| e.eval(c)),
            Expr::Not(e) => !e.eval(c),
            Expr::Is(a, vals) => vals.iter().any(|v| match a {
                Attr::Role => c.roles.contains(v),
                Attr::Group => c.groups.contains(v),
                Attr::Cap => c.capabilities.contains(v),
                Attr::Domain => c.domain == *v,
                Attr::Project => c.project.as_ref() == Some(v),
                Attr::Tier => c.tier == *v,
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionalError {
    pub offset: usize,
    /// One-based position within the body.
    pub line: usize,
    pub column: usize,
    pub message: String,
    pub expected: String,
}

impl ConditionalError {
    /// The 422 returned when raw text with this error is saved. `line_offset` is the
    /// number of file lines before the body.
    pub fn payload(&self, path: &str, line_offset: usize) -> ErrorPayload {
        let line = self.line + line_offset;
        ErrorPayload::new(
            "ConditionalSyntax",
            format!("`{path}` has invalid conditional markup at line {line}, column {}.", self.column),
            format!("{} Expected {}.", self.message, self.expected),
            format!("Fix line {line}. A valid block looks like: <!-- if: role=reviewer --> text <!-- endif -->"),
        )
        .with_details(Json::Obj(vec![
            ("line".into(), Json::Int(line as i64)),
            ("column".into(), Json::Int(self.column as i64)),
            ("expected".into(), Json::Str(self.expected.clone())),
        ]))
    }
}

#[derive(Clone, Debug)]
struct Branch {
    cond: Option<Expr>,
    content: Range<usize>,
    children: Vec<Block>,
}

#[derive(Clone, Debug)]
struct Block {
    range: Range<usize>,
    branches: Vec<Branch>,
    /// Malformed: never shown.
    bad: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Analysis {
    pub has_conditionals: bool,
    pub errors: Vec<ConditionalError>,
    blocks: Vec<Block>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    pub text: String,
    pub errors: Vec<ConditionalError>,
}

enum Tag {
    If(Result<Expr, ExprError>),
    ElseIf(Result<Expr, ExprError>),
    Else,
    EndIf,
    /// Looks like a middle or closing tag but breaks the grammar.
    Broken,
}

struct ExprError {
    /// Byte offset inside the comment text.
    at: usize,
    message: String,
    expected: &'static str,
}

struct Frame {
    start: usize,
    tag_at: usize,
    branches: Vec<Branch>,
    bad: bool,
    had_else: bool,
}

/// Recognizes a tag. Prose comments return `None`; near misses return a broken tag,
/// because hiding too much is safe and showing too much is not.
fn classify(inner: &str) -> Option<Tag> {
    let t = inner.trim_start();
    let lead = inner.len() - t.len();
    let word_len = t.bytes().take_while(u8::is_ascii_alphabetic).count();
    let word = &t[..word_len];
    let rest = &t[word_len..];
    let low = word.to_ascii_lowercase();
    let exact = low == word;
    let bad = |message: &str, expected| Err(ExprError { at: lead, message: message.into(), expected });
    let parse = |rest: &str| {
        let body = &rest[1..];
        if !body.starts_with(|c: char| c.is_ascii_whitespace()) {
            return bad("A space is missing after the colon.", "a space after `:`");
        }
        parse_expr(body).map_err(|mut e| {
            e.at += lead + word_len + 1;
            e
        })
    };
    let looks_like_test = || {
        let r = rest.trim_start();
        let a = r.bytes().take_while(u8::is_ascii_alphabetic).count();
        attr(&r[..a].to_ascii_lowercase()).is_some() && (r.contains('=') || r.contains(" IN "))
    };
    match low.as_str() {
        "if" | "elseif" | "elif" => {
            let is_if = low == "if";
            let r = if rest.starts_with(':') && exact && low != "elif" {
                parse(rest)
            } else if rest.trim_start().starts_with(':') || looks_like_test() {
                bad("The tag is not written correctly.", "`if: ` or `elseif: ` in lowercase")
            } else {
                return None;
            };
            Some(if is_if { Tag::If(r) } else { Tag::ElseIf(r) })
        }
        "else" | "endif" => {
            let tail = rest.trim();
            if tail.is_empty() && exact {
                return Some(if low == "else" { Tag::Else } else { Tag::EndIf });
            }
            let first = tail.trim_start_matches(':').trim_start();
            let near = tail.is_empty() || tail.starts_with(':') || low == "endif" || first.starts_with("if");
            near.then_some(Tag::Broken)
        }
        "end" if rest.trim().eq_ignore_ascii_case("if") => Some(Tag::Broken),
        _ => None,
    }
}

fn attr(s: &str) -> Option<Attr> {
    Some(match s {
        "role" => Attr::Role,
        "group" => Attr::Group,
        "domain" => Attr::Domain,
        "project" => Attr::Project,
        "tier" => Attr::Tier,
        "cap" => Attr::Cap,
        _ => return None,
    })
}

fn parse_expr(s: &str) -> Result<Expr, ExprError> {
    let mut p = ExprParser { s, i: 0 };
    p.ws();
    let e = p.or(0)?;
    p.ws();
    if p.i < s.len() {
        return p.fail("There is unexpected text after the condition.", "`AND`, `OR` or `-->`");
    }
    Ok(e)
}

struct ExprParser<'a> {
    s: &'a str,
    i: usize,
}

impl ExprParser<'_> {
    fn fail<T>(&self, message: impl Into<String>, expected: &'static str) -> Result<T, ExprError> {
        Err(ExprError { at: self.i, message: message.into(), expected })
    }
    fn rest(&self) -> &str {
        &self.s[self.i..]
    }
    fn ws(&mut self) -> bool {
        let n = self.rest().bytes().take_while(u8::is_ascii_whitespace).count();
        self.i += n;
        n > 0
    }
    /// Consumes `ws+ WORD ws+`, or nothing.
    fn infix(&mut self, word: &str) -> bool {
        let save = self.i;
        if self.ws() && self.rest().starts_with(word) {
            self.i += word.len();
            if self.ws() {
                return true;
            }
        }
        self.i = save;
        false
    }
    fn or(&mut self, d: usize) -> Result<Expr, ExprError> {
        let mut v = vec![self.and(d)?];
        while self.infix("OR") {
            v.push(self.and(d)?);
        }
        Ok(if v.len() == 1 { v.remove(0) } else { Expr::Or(v) })
    }
    fn and(&mut self, d: usize) -> Result<Expr, ExprError> {
        let mut v = vec![self.unary(d)?];
        while self.infix("AND") {
            v.push(self.unary(d)?);
        }
        Ok(if v.len() == 1 { v.remove(0) } else { Expr::And(v) })
    }
    fn unary(&mut self, d: usize) -> Result<Expr, ExprError> {
        if d > MAX_EXPR_DEPTH {
            return self.fail("The condition is nested too deeply.", "a simpler condition");
        }
        if let Some(r) = self.rest().strip_prefix("NOT")
            && r.starts_with(|c: char| c.is_ascii_whitespace())
        {
            self.i += 3;
            self.ws();
            return Ok(Expr::Not(Box::new(self.unary(d + 1)?)));
        }
        if self.rest().starts_with('(') {
            self.i += 1;
            self.ws();
            let e = self.or(d + 1)?;
            self.ws();
            if !self.rest().starts_with(')') {
                return self.fail("A bracket is not closed.", "`)`");
            }
            self.i += 1;
            return Ok(e);
        }
        const ATTRS: &str = "role, group, domain, project, tier or cap";
        let n = self.rest().bytes().take_while(u8::is_ascii_alphabetic).count();
        let word = self.rest()[..n].to_owned();
        let Some(a) = attr(&word) else {
            return self.fail(format!("`{word}` is not a known attribute."), ATTRS);
        };
        self.i += n;
        if self.rest().starts_with('=') {
            self.i += 1;
            return Ok(Expr::Is(a, vec![self.value()?]));
        }
        if self.rest().starts_with(" IN ") {
            self.i += 4;
            if !self.rest().starts_with('(') {
                return self.fail("`IN` needs a list.", "`(`");
            }
            self.i += 1;
            self.ws();
            let mut v = vec![self.value()?];
            loop {
                self.ws();
                if self.rest().starts_with(')') {
                    self.i += 1;
                    return Ok(Expr::Is(a, v));
                }
                if !self.rest().starts_with(',') {
                    return self.fail("The list is not closed.", "`,` or `)`");
                }
                self.i += 1;
                self.ws();
                v.push(self.value()?);
            }
        }
        self.fail("The operator is missing or unknown.", "`=` or ` IN `")
    }
    fn value(&mut self) -> Result<String, ExprError> {
        let ok = |b: &u8| b.is_ascii_alphanumeric() || b"_-.:/@".contains(b);
        let n = self.rest().bytes().take_while(ok).count();
        if n == 0 {
            return self.fail("A value is missing.", "a value such as `reviewer`");
        }
        let v = self.rest()[..n].to_owned();
        self.i += n;
        Ok(v)
    }
}

/// Widens a tag that sits alone on its line to the whole line, so that rendering
/// leaves no blank line behind.
fn widen(body: &str, r: &Range<usize>) -> Range<usize> {
    let b = body.as_bytes();
    let pad = |c: &&u8| matches!(c, b' ' | b'\t' | b'\r');
    let start = r.start - b[..r.start].iter().rev().take_while(pad).count();
    let end = r.end + b[r.end..].iter().take_while(pad).count();
    let opens = start == 0 || b[start - 1] == b'\n';
    match b.get(end) {
        Some(b'\n') if opens => start..end + 1,
        None if opens => start..end,
        _ => r.clone(),
    }
}

fn position(body: &str, offset: usize) -> (usize, usize) {
    let before = &body[..offset];
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    (before.bytes().filter(|&b| b == b'\n').count() + 1, before[line_start..].chars().count() + 1)
}

struct Builder<'a> {
    body: &'a str,
    out: Analysis,
    stack: Vec<Frame>,
    /// Blocks open beyond the nesting limit, and where the first one started.
    over: usize,
    over_start: usize,
    /// Start of text covered by a stray middle tag, until a stray end tag.
    stray: Option<usize>,
    /// End of the last complete top-level block.
    boundary: usize,
}

impl Builder<'_> {
    fn error(&mut self, offset: usize, message: impl Into<String>, expected: impl Into<String>) {
        // Enough to act on, and it bounds the work on hostile input.
        if self.out.errors.len() >= MAX_ERRORS {
            return;
        }
        let (line, column) = position(self.body, offset);
        self.out.errors.push(ConditionalError { offset, line, column, message: message.into(), expected: expected.into() });
    }

    fn attach(&mut self, b: Block) {
        match self.stack.last_mut().and_then(|f| f.branches.last_mut()) {
            Some(br) => br.children.push(b),
            None => {
                self.boundary = b.range.end;
                self.out.blocks.push(b);
            }
        }
    }

    /// Hides everything from `start` to `end` at the top level.
    fn hide(&mut self, start: usize, end: usize) {
        while self.out.blocks.last().is_some_and(|b| b.range.start >= start) {
            self.out.blocks.pop();
        }
        self.attach(Block { range: start..end, branches: Vec::new(), bad: true });
    }

    fn expr(&mut self, at: usize, e: Result<Expr, ExprError>) -> Option<Expr> {
        e.map_err(|x| self.error(at + 4 + x.at, x.message, x.expected)).ok()
    }

    fn tag(&mut self, c: &Comment, tag: Tag) {
        self.out.has_conditionals = true;
        let at = c.range.start;
        let span = widen(self.body, &c.range);
        if self.over > 0 {
            match tag {
                Tag::If(_) => self.over += 1,
                Tag::EndIf => {
                    self.over -= 1;
                    if self.over == 0 {
                        self.attach(Block { range: self.over_start..span.end, branches: Vec::new(), bad: true });
                    }
                }
                _ => {}
            }
            return;
        }
        match tag {
            Tag::If(e) => {
                if self.stack.len() == MAX_NESTING {
                    self.error(at, "Conditions are nested too deeply.", format!("at most {MAX_NESTING} levels"));
                    self.over = 1;
                    self.over_start = span.start;
                    return;
                }
                let cond = self.expr(at, e);
                self.stack.push(Frame {
                    start: span.start,
                    tag_at: at,
                    bad: cond.is_none(),
                    had_else: false,
                    branches: vec![Branch { cond, content: span.end..span.end, children: Vec::new() }],
                });
            }
            Tag::ElseIf(_) | Tag::Else => {
                let (cond, is_else, ok) = match tag {
                    Tag::ElseIf(e) => {
                        let c = self.expr(at, e);
                        let ok = c.is_some();
                        (c, false, ok)
                    }
                    _ => (None, true, true),
                };
                let Some(f) = self.stack.last_mut() else {
                    self.error(at, "This tag has no opening `if`.", "`<!-- if: ... -->` first");
                    self.stray.get_or_insert(self.boundary);
                    return;
                };
                f.bad |= !ok || f.had_else;
                let after_else = f.had_else;
                f.had_else |= is_else;
                if let Some(b) = f.branches.last_mut() {
                    b.content.end = span.start.max(b.content.start);
                }
                f.branches.push(Branch { cond, content: span.end..span.end, children: Vec::new() });
                if after_else {
                    self.error(at, "Nothing can follow `else`.", "`<!-- endif -->`");
                }
            }
            Tag::EndIf => match self.stack.pop() {
                Some(mut f) => {
                    if let Some(b) = f.branches.last_mut() {
                        b.content.end = span.start.max(b.content.start);
                    }
                    self.attach(Block { range: f.start..span.end, branches: f.branches, bad: f.bad });
                }
                None => {
                    self.error(at, "This `endif` closes nothing.", "a matching `<!-- if: ... -->`");
                    let from = self.stray.take().unwrap_or(self.boundary);
                    self.hide(from, span.end);
                }
            },
            Tag::Broken => {
                self.error(at, "This tag is not written correctly.", "`<!-- else -->` or `<!-- endif -->`");
                match self.stack.last_mut() {
                    Some(f) => f.bad = true,
                    None => {
                        self.stray.get_or_insert(self.boundary);
                    }
                }
            }
        }
    }

    fn finish(mut self) -> Analysis {
        if let Some(f) = self.stack.first() {
            let (start, at) = (f.start, f.tag_at);
            self.error(at, "This block is never closed.", "`<!-- endif -->`");
            self.stack.clear();
            self.hide(self.stray.unwrap_or(start).min(start), self.body.len());
        } else if let Some(start) = self.stray {
            self.hide(start, self.body.len());
        }
        self.out
    }
}

pub fn analyze(body: &str) -> Analysis {
    analyze_comments(body, &scan(body).comments)
}

/// Every comment, also a conditional tag, without comments shown as code.
pub fn all_comments(body: &str) -> Vec<Range<usize>> {
    scan(body).comments.into_iter().map(|c| c.range).collect()
}

/// Comments that are no conditional tags, without comments shown as code.
pub fn prose_comments(body: &str) -> Vec<Range<usize>> {
    let inner = |c: &Comment| c.range.start + 4..c.range.end - if c.closed { 3 } else { 0 };
    scan(body).comments.into_iter().filter(|c| classify(&body[inner(c)]).is_none()).map(|c| c.range).collect()
}

pub(crate) fn analyze_comments(body: &str, comments: &[Comment]) -> Analysis {
    let mut b = Builder { body, out: Analysis::default(), stack: Vec::new(), over: 0, over_start: 0, stray: None, boundary: 0 };
    for c in comments {
        let inner = &body[c.range.start + 4..c.range.end - if c.closed { 3 } else { 0 }];
        let Some(tag) = classify(inner) else { continue };
        if c.closed {
            b.tag(c, tag);
        } else {
            b.out.has_conditionals = true;
            b.error(c.range.start, "This comment is never closed.", "`-->`");
            if b.stack.is_empty() {
                let from = b.stray.take().unwrap_or(c.range.start);
                b.hide(from, body.len());
            }
        }
    }
    b.finish()
}

impl Analysis {
    /// Parts of the body whose visibility depends on the reader.
    pub fn hidden_ranges(&self) -> Vec<Range<usize>> {
        self.blocks.iter().map(|b| b.range.clone()).collect()
    }

    /// Renders for one reader. Malformed blocks are dropped and reported.
    pub fn render(&self, body: &str, ctx: &RenderContext) -> Rendered {
        let mut text = String::with_capacity(body.len());
        emit(body, &(0..body.len()), &self.blocks, ctx, &mut text);
        Rendered { text, errors: self.errors.clone() }
    }
}

fn emit(body: &str, range: &Range<usize>, blocks: &[Block], ctx: &RenderContext, out: &mut String) {
    let mut at = range.start;
    for b in blocks {
        out.push_str(&body[at..b.range.start.max(at)]);
        at = b.range.end.max(at);
        if b.bad {
            continue;
        }
        let hit = b.branches.iter().find(|x| x.cond.as_ref().is_none_or(|c| c.eval(ctx)));
        if let Some(x) = hit {
            emit(body, &x.content, &x.children, ctx, out);
        }
    }
    out.push_str(&body[at.min(range.end)..range.end]);
}
