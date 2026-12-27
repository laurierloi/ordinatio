//! Graph export formats (FR-28).

use ordinatio_core::{ObjectKind, RdfQuad, str_enum};
use std::collections::BTreeMap;
use std::fmt::Write;

str_enum! {
    pub enum GraphFormat {
        Jsonl = "jsonl",
        NQuads = "nquads",
        TriG = "trig",
        JsonLd = "jsonld",
        Turtle = "turtle",
        Dot = "dot",
        Mermaid = "mermaid",
    }
}

type Prefixes = BTreeMap<String, String>;

fn iri(s: &str, p: &Prefixes) -> String {
    let full = match s.split_once(':') {
        // `scr://…` is an address, also where a pack names a prefix `scr`.
        Some((a, b)) if p.contains_key(a) && !b.starts_with("//") => format!("{}{b}", p[a]),
        _ => s.to_owned(),
    };
    // Characters that an IRI reference cannot contain are escaped.
    let mut out = String::from("<");
    for c in full.chars() {
        if (c as u32) <= 0x20 || "<>\"{}|^`\\".contains(c) {
            for b in c.to_string().bytes() {
                let _ = write!(out, "%{b:02X}");
            }
        } else {
            out.push(c);
        }
    }
    out.push('>');
    out
}

fn literal(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn object(q: &RdfQuad, p: &Prefixes) -> String {
    match q.object_kind {
        ObjectKind::Uri => iri(&q.object_value, p),
        ObjectKind::Literal => {
            let dt = match q.datatype.split_once(':') {
                Some(("xsd", t)) if !p.contains_key("xsd") => {
                    format!("<http://www.w3.org/2001/XMLSchema#{t}>")
                }
                _ if q.datatype.is_empty() => return literal(&q.object_value),
                _ => iri(&q.datatype, p),
            };
            format!("{}^^{dt}", literal(&q.object_value))
        }
    }
}

fn graph_name(q: &RdfQuad) -> String {
    format!("scr://{}", q.domain)
}

fn label(s: &str) -> String {
    let short = s.rsplit('/').next().unwrap_or(s);
    let kind = s.rsplit('/').nth(1).unwrap_or("");
    let l = if s.starts_with("scr://") { format!("{kind} {}", &short[short.len().saturating_sub(6)..]) } else { s.chars().take(40).collect() };
    l.chars().map(|c| if c == '"' || c.is_control() { '\'' } else { c }).collect()
}

/// Pure RDF formats leave out which document made each statement.
pub fn export(quads: &[RdfQuad], f: GraphFormat, p: &Prefixes) -> String {
    let mut out = String::new();
    let mut lines: Vec<(String, String)> =
        quads.iter().map(|q| (graph_name(q), format!("{} {} {}", iri(&q.subject, p), iri(&q.predicate, p), object(q, p)))).collect();
    lines.sort();
    lines.dedup();
    match f {
        GraphFormat::Jsonl => out.extend(quads.iter().map(|q| q.to_trama_line() + "\n")),
        GraphFormat::NQuads => out.extend(lines.iter().map(|(g, t)| format!("{t} <{g}> .\n"))),
        GraphFormat::Turtle => {
            let mut t: Vec<&String> = lines.iter().map(|l| &l.1).collect();
            t.sort();
            t.dedup();
            out.extend(t.iter().map(|t| format!("{t} .\n")));
        }
        GraphFormat::TriG => {
            let mut by: BTreeMap<&String, Vec<&String>> = BTreeMap::new();
            for (g, t) in &lines {
                by.entry(g).or_default().push(t);
            }
            for (g, ts) in by {
                let _ = writeln!(out, "<{g}> {{");
                out.extend(ts.iter().map(|t| format!("  {t} .\n")));
                out.push_str("}\n");
            }
        }
        GraphFormat::JsonLd => {
            use ordinatio_core::json::Json;
            let s = |x: &str| Json::Str(x.to_owned());
            let bare = |x: &str| iri(x, p).trim_matches(['<', '>']).to_owned();
            let mut graphs: BTreeMap<String, BTreeMap<String, BTreeMap<String, Vec<Json>>>> = BTreeMap::new();
            for q in quads {
                let o = match q.object_kind {
                    ObjectKind::Uri => Json::Obj(vec![("@id".into(), Json::Str(bare(&q.object_value)))]),
                    ObjectKind::Literal => {
                        let mut v = vec![("@value".to_owned(), s(&q.object_value))];
                        if let Some((_, t)) = object(q, p).rsplit_once("^^").filter(|_| !q.datatype.is_empty()) {
                            v.push(("@type".into(), s(t.trim_matches(['<', '>']))));
                        }
                        Json::Obj(v)
                    }
                };
                let list = graphs.entry(graph_name(q)).or_default().entry(bare(&q.subject)).or_default().entry(bare(&q.predicate)).or_default();
                if !list.contains(&o) {
                    list.push(o);
                }
            }
            let nodes = |m: BTreeMap<String, BTreeMap<String, Vec<Json>>>| {
                let node = |(id, preds): (String, BTreeMap<String, Vec<Json>>)| {
                    let mut o = vec![("@id".to_owned(), Json::Str(id))];
                    o.extend(preds.into_iter().map(|(k, v)| (k, Json::Arr(v))));
                    Json::Obj(o)
                };
                Json::Arr(m.into_iter().map(node).collect())
            };
            let all = graphs.into_iter().map(|(g, m)| Json::Obj(vec![("@id".into(), Json::Str(g)), ("@graph".into(), nodes(m))])).collect();
            let _ = writeln!(out, "{}", Json::Arr(all));
        }
        GraphFormat::Dot | GraphFormat::Mermaid => {
            let mut ids: BTreeMap<&str, usize> = BTreeMap::new();
            for q in quads {
                for n in [&q.subject, &q.object_value] {
                    let k = ids.len();
                    ids.entry(n).or_insert(k);
                }
            }
            let dot = f == GraphFormat::Dot;
            out.push_str(if dot { "digraph trama {\n" } else { "graph LR\n" });
            for (n, i) in &ids {
                let l = label(n);
                let _ = if dot {
                    writeln!(out, "  n{i} [label=\"{}\"];", l.replace('\\', "\\\\"))
                } else {
                    writeln!(out, "  n{i}[\"{}\"]", l.replace('#', "#35;").replace('<', "#lt;"))
                };
            }
            for q in quads {
                let (a, b) = (ids[q.subject.as_str()], ids[q.object_value.as_str()]);
                let _ = if dot {
                    writeln!(out, "  n{a} -> n{b} [label=\"{}\"];", label(&q.predicate))
                } else {
                    writeln!(out, "  n{a} -->|\"{}\"| n{b}", label(&q.predicate))
                };
            }
            if dot {
                out.push_str("}\n");
            }
        }
    }
    out
}
