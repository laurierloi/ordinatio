//! Links, headings and searchable text from the unconditional part of a body.

use crate::conditional::{Analysis, analyze_comments};
use crate::markdown::scan;
use ordinatio_core::Uri;
use std::ops::Range;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyLink {
    /// `[[scr://...]]` or `[[predicate::scr://...]]`.
    Uri { predicate: Option<String>, uri: Uri },
    /// `[[Title#Heading|alias]]`, which only the store can resolve.
    Wiki { predicate: Option<String>, target: String, heading: Option<String> },
}

pub(crate) struct Extracted {
    pub links: Vec<BodyLink>,
    /// Links inside conditional blocks, reported but never indexed.
    pub ignored_links: usize,
    pub headings: Vec<String>,
    pub fts_text: String,
    pub conditionals: Analysis,
}

/// Replaces the given ranges with spaces, keeping line breaks and offsets.
fn blank(s: &str, ranges: impl IntoIterator<Item = Range<usize>>) -> String {
    let mut b = s.as_bytes().to_vec();
    for r in ranges {
        for x in &mut b[r] {
            if *x != b'\n' {
                *x = b' ';
            }
        }
    }
    // Ranges begin and end on character boundaries, so this is still UTF-8.
    String::from_utf8_lossy(&b).into_owned()
}

pub(crate) fn extract(body: &str) -> Extracted {
    let md = scan(body);
    let conditionals = analyze_comments(body, &md.comments);
    let hidden = conditionals.hidden_ranges();
    let comments = || md.comments.iter().map(|c| c.range.clone());
    let no_code = blank(body, md.code.iter().cloned().chain(comments()));
    let visible = blank(&no_code, hidden.iter().cloned());
    let fts = blank(body, hidden.iter().cloned().chain(comments()));
    let all = links(&no_code).len();
    let links = links(&visible);
    Extracted {
        ignored_links: all.saturating_sub(links.len()),
        headings: headings(&visible),
        fts_text: fts.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n"),
        links,
        conditionals,
    }
}

fn headings(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let t = l.trim_start_matches(' ');
            let n = t.bytes().take_while(|&b| b == b'#').count();
            let rest = &t[n..];
            if l.len() - t.len() > 3 || !(1..=6).contains(&n) || !rest.starts_with([' ', '\t']) {
                return None;
            }
            let h = rest.trim();
            let cut = h.trim_end_matches('#');
            let h = if cut.is_empty() || cut.ends_with(' ') { cut.trim_end() } else { h };
            (!h.is_empty()).then(|| format!("{} {h}", "#".repeat(n)))
        })
        .collect()
}

fn links(text: &str) -> Vec<BodyLink> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut rest = line;
        while let Some(a) = rest.find("[[") {
            rest = &rest[a + 2..];
            let Some(e) = rest.find("]]") else { break };
            // `[[[x]]`: start from the innermost pair.
            let inner = rest[..e].rsplit("[[").next().unwrap_or("");
            out.extend(link(inner));
            rest = &rest[e + 2..];
        }
    }
    out
}

fn link(inner: &str) -> Option<BodyLink> {
    let target = inner.split('|').next()?.trim();
    let (predicate, target) = match target.split_once("::") {
        Some((p, t)) => (Some(p.trim().to_owned()), t.trim()),
        None => (None, target),
    };
    if let Some(uri) = Uri::parse(target) {
        return Some(BodyLink::Uri { predicate, uri });
    }
    let (t, h) = target.split_once('#').map_or((target, None), |(a, b)| (a, Some(b)));
    (!target.is_empty()).then(|| BodyLink::Wiki { predicate, target: t.trim().to_owned(), heading: h.map(|h| h.trim().to_owned()) })
}

/// A `[[Title]]` link and where it is in the body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WikilinkSpan {
    pub range: Range<usize>,
    pub predicate: Option<String>,
    pub target: String,
    pub label: Option<String>,
}

/// Links by title outside code and comments, in order. Links to a heading are left
/// out, because an address cannot express the heading.
pub fn wikilink_spans(body: &str) -> Vec<WikilinkSpan> {
    let md = scan(body);
    let text = blank(body, md.code.iter().cloned().chain(md.comments.iter().map(|c| c.range.clone())));
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(a) = text[at..].find("[[").map(|i| at + i) {
        let line = text[a..].find('\n').map_or(text.len(), |i| a + i);
        let Some(e) = text[a..line].find("]]").map(|i| a + i) else {
            at = a + 2;
            continue;
        };
        let start = text[a..e].rfind("[[").map_or(a, |i| a + i);
        let inner = &text[start + 2..e];
        let label = inner.split_once('|').map(|x| x.1.trim().to_owned());
        if let Some(BodyLink::Wiki { predicate, target, heading: None }) = link(inner) {
            out.push(WikilinkSpan { range: start..e + 2, predicate, target, label });
        }
        at = e + 2;
    }
    out
}
