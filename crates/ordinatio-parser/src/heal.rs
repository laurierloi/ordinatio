//! `auto_heal`: completes frontmatter without ever touching the body (FR-15).

use crate::conditional::{ConditionalError, analyze};
use crate::extract::{BodyLink, extract};
use crate::glob::PathRule;
use crate::yaml::{self, Entry, Value};
use ordinatio_core::nfc::nfc_lower;
use ordinatio_core::*;
use std::collections::{BTreeMap, BTreeSet};

/// Graph vocabulary, supplied by configuration (INV-01).
#[derive(Clone, Debug, Default)]
pub struct PrefixMap {
    /// Prefix to namespace IRI.
    pub prefixes: BTreeMap<String, String>,
    pub link_predicate: String,
    pub refs_predicate: String,
    pub derived_from_predicate: String,
    pub superseded_by_predicate: String,
    pub literal_properties: Vec<LiteralProperty>,
}

/// A frontmatter key that is exported as a literal quad.
#[derive(Clone, Debug)]
pub struct LiteralProperty {
    pub key: String,
    pub predicate: String,
    pub datatype: String,
}

/// Used when neither the file, its identity nor a path rule gives a value.
#[derive(Clone, Debug)]
pub struct DomainDefaults {
    pub doc_type: String,
    pub tier: Tier,
    pub visibility: Visibility,
    pub model_policy: ModelPolicy,
}

pub struct HealContext<'a> {
    /// Domain-relative, lowercase NFC.
    pub path: &'a str,
    pub display_path: Option<&'a str>,
    pub domain: &'a str,
    pub project: Option<&'a str>,
    pub caller_id: &'a str,
    pub caller_kind: PrincipalKind,
    pub existing_uri: Option<&'a Uri>,
    pub path_rules: &'a [PathRule],
    pub prefix_map: &'a PrefixMap,
    pub defaults: &'a DomainDefaults,
    pub default_session_ttl_days: u32,
    pub minted_ulid: Ulid,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CoreFrontmatter {
    pub uri: Uri,
    pub doc_type: String,
    pub domain: String,
    pub project: Option<String>,
    pub tier: Tier,
    pub visibility: Visibility,
    pub owner: String,
    pub owner_agents_allowed: bool,
    pub model_policy: ModelPolicy,
    pub no_dream: bool,
    pub source_trust: SourceTrust,
    pub status: DocStatus,
    pub superseded_by: Option<Uri>,
    pub review_by: Option<String>,
    pub last_verified_at: Option<String>,
    pub pinned: bool,
    pub template_version: Option<u32>,
    pub tags: Vec<String>,
    pub ttl_days: Option<u32>,
    pub external_ref: Option<String>,
    pub refs: Vec<Uri>,
    pub derived_from: Vec<Uri>,
    pub lint_ignore: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedDocument {
    pub frontmatter: CoreFrontmatter,
    /// Keys that Ordinatio does not define, in file order (Obsidian's, for example).
    pub extras: Vec<(String, Value)>,
    /// Every non-empty key present after healing.
    pub present_keys: BTreeSet<String>,
    /// Offset of the body in `normalized_bytes`.
    pub body_offset: usize,
    /// Lines before the body, for error positions.
    pub body_line: usize,
    pub title: String,
    /// Unconditional headings, with their `#` marks.
    pub headings: Vec<String>,
    pub quads: Vec<RdfQuad>,
    pub link_targets: Vec<LinkTarget>,
    /// Links by title, for the store to resolve.
    pub wikilinks: Vec<BodyLink>,
    /// Search text without conditional blocks (T3-02).
    pub fts_unconditional_text: String,
    pub has_conditionals: bool,
    pub conditional_errors: Vec<ConditionalError>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HealAction {
    FrontmatterCreated,
    FieldAdded(&'static str),
    FieldReplaced(&'static str),
    /// A caller claimed more trust than it may; the claim was lowered.
    TrustLowered {
        claimed: SourceTrust,
        stored: SourceTrust,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseWarning {
    PathTypeMismatch { expected: String, found: String },
    DomainMismatch { expected: String, found: String },
    IdentityMismatch { existing: Uri, found: Uri },
    ConditionalLinkIgnored { count: usize },
    UnknownPrefix { predicate: String },
    InvalidLinkTarget { field: String, value: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HealError {
    NotUtf8,
    /// Positions are one-based file lines.
    MalformedFrontmatter {
        line: usize,
        message: String,
    },
    InvalidField {
        line: usize,
        field: String,
        value: String,
        expected: String,
    },
    ConditionalInFrontmatter {
        line: usize,
    },
}

impl HealError {
    pub fn payload(&self, path: &str) -> ErrorPayload {
        let what = format!("`{path}` was not saved, and the file was left as it is.");
        match self {
            HealError::NotUtf8 => ErrorPayload::new("NotUtf8", what, "Markdown files must be UTF-8 text.", "Save the file again with UTF-8 encoding"),
            HealError::MalformedFrontmatter { line, message } => ErrorPayload::new(
                "MalformedFrontmatter",
                what,
                format!("The frontmatter cannot be read at line {line}: {message}."),
                format!("Correct line {line}, then save the file again"),
            ),
            HealError::InvalidField { line, field, value, expected } => ErrorPayload::new(
                "InvalidField",
                what,
                format!("`{field}` is `{value}` on line {line}, but it must be {expected}."),
                format!("Change `{field}` on line {line}, or delete the line to get the default"),
            ),
            HealError::ConditionalInFrontmatter { line } => ErrorPayload::new(
                "ConditionalInFrontmatter",
                what,
                format!("Line {line} has conditional markup, which works only in the body."),
                format!("Move the condition on line {line} below the frontmatter"),
            ),
        }
    }
}

pub struct HealResult {
    pub document: ParsedDocument,
    pub normalized_bytes: Vec<u8>,
    pub modified: bool,
    pub actions: Vec<HealAction>,
    pub warnings: Vec<ParseWarning>,
}

const KNOWN: &[&str] = &[
    "uri",
    "type",
    "domain",
    "project",
    "tier",
    "visibility",
    "owner",
    "owner_agents_allowed",
    "model_policy",
    "no_dream",
    "source_trust",
    "status",
    "superseded_by",
    "review_by",
    "last_verified_at",
    "pinned",
    "template_version",
    "tags",
    "ttl",
    "external_ref",
    "derived_from",
    "conditional",
    "refs",
    "relations",
    "lint",
];

struct Split<'a> {
    /// Frontmatter text with LF line ends, or `None` when the file has none.
    fm: Option<String>,
    body: &'a str,
}

fn split(text: &str) -> Result<Split<'_>, HealError> {
    let mut lines = text.split_inclusive('\n');
    let first = lines.next().unwrap_or("");
    if first.trim_end() != "---" || first.starts_with(' ') {
        return Ok(Split { fm: None, body: text });
    }
    let mut fm = String::new();
    let mut at = first.len();
    for l in lines {
        at += l.len();
        let t = l.trim_end_matches(['\n', '\r']);
        if t.trim_end() == "---" {
            return Ok(Split { fm: Some(fm), body: &text[at..] });
        }
        fm.push_str(t);
        fm.push('\n');
    }
    Err(HealError::MalformedFrontmatter { line: 1, message: "the opening `---` has no closing `---`".into() })
}

struct Fields<'a> {
    entries: &'a [Entry],
}

impl Fields<'_> {
    /// A usable value: null, empty and `{{auto}}` count as missing.
    fn get(&self, key: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.key == key).filter(|e| !e.value.is_null() && !matches!(e.value.as_str().map(str::trim), Some("" | "{{auto}}")))
    }
    fn invalid(e: &Entry, expected: &str) -> HealError {
        HealError::InvalidField {
            line: e.lines.start + 2,
            field: e.key.clone(),
            value: e.value.scalar().unwrap_or_else(|| "a list or mapping".into()),
            expected: expected.into(),
        }
    }
    fn read<T>(&self, key: &str, expected: &str, f: impl Fn(&str) -> Option<T>) -> Result<Option<T>, HealError> {
        let Some(e) = self.get(key) else {
            return Ok(None);
        };
        let v = e.value.scalar().and_then(|s| f(&s));
        v.map(Some).ok_or_else(|| Self::invalid(e, expected))
    }
    fn flag(&self, key: &str) -> Result<bool, HealError> {
        match self.get(key) {
            None => Ok(false),
            Some(e) => match e.value {
                Value::Bool(b) => Ok(b),
                _ => Err(Self::invalid(e, "true or false")),
            },
        }
    }
}

macro_rules! enum_field {
    ($f:expr, $key:literal, $t:ty) => {
        $f.read($key, &format!("one of: {}", <$t>::ALL.iter().map(|v| v.as_str()).collect::<Vec<_>>().join(", ")), <$t>::parse)?
    };
}

pub fn auto_heal(raw: &[u8], ctx: &HealContext<'_>) -> Result<HealResult, HealError> {
    let text = std::str::from_utf8(raw).map_err(|_| HealError::NotUtf8)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Split { fm, body } = split(text)?;
    let fm_text = fm.as_deref().unwrap_or("");
    for (i, l) in fm_text.lines().enumerate() {
        if l.contains("<!--") && analyze(&l[l.find("<!--").unwrap_or(0)..]).has_conditionals {
            return Err(HealError::ConditionalInFrontmatter { line: i + 2 });
        }
    }
    let entries = yaml::parse_mapping(fm_text).map_err(|e| HealError::MalformedFrontmatter { line: e.line + 2, message: e.message })?;
    let f = Fields { entries: &entries };
    let mut warnings = Vec::new();
    let mut actions = Vec::new();
    let rule = PathRule::best(ctx.path_rules, ctx.path);

    // Field order below: explicit value, existing identity, path rule, default.
    let slug = |s: &str| uri::is_slug(s).then(|| s.to_owned());
    let is_uri = "a scr://<domain>/<type>/<ulid> address";
    let explicit_uri = f.read("uri", is_uri, Uri::parse)?;
    let known_uri = explicit_uri.as_ref().or(ctx.existing_uri);
    let rule_type = rule.and_then(|r| r.doc_type.clone());
    let doc_type = f
        .read("type", "a lowercase name", slug)?
        .or_else(|| known_uri.map(|u| u.doc_type().to_owned()))
        .or_else(|| rule_type.clone())
        .unwrap_or_else(|| ctx.defaults.doc_type.clone());
    if let Some(expected) = rule_type.filter(|t| *t != doc_type) {
        warnings.push(ParseWarning::PathTypeMismatch { expected, found: doc_type.clone() });
    }
    let domain = f.read("domain", "a lowercase name", slug)?.unwrap_or_else(|| ctx.domain.to_owned());
    if domain != ctx.domain {
        warnings.push(ParseWarning::DomainMismatch { expected: ctx.domain.to_owned(), found: domain.clone() });
    }
    let doc_uri = match known_uri {
        Some(u) => u.clone(),
        None => Uri::new(&domain, &doc_type, ctx.minted_ulid).ok_or_else(|| HealError::InvalidField {
            line: 1,
            field: "type".into(),
            value: doc_type.clone(),
            expected: "a lowercase name".into(),
        })?,
    };
    if let (Some(found), Some(existing)) = (&explicit_uri, ctx.existing_uri)
        && found != existing
    {
        warnings.push(ParseWarning::IdentityMismatch { existing: existing.clone(), found: found.clone() });
    }
    let tier = enum_field!(f, "tier", Tier).or(rule.and_then(|r| r.tier)).unwrap_or(ctx.defaults.tier);
    let visibility = enum_field!(f, "visibility", Visibility).or(rule.and_then(|r| r.visibility)).unwrap_or(ctx.defaults.visibility);
    let model_policy = enum_field!(f, "model_policy", ModelPolicy).or(rule.and_then(|r| r.model_policy)).unwrap_or(ctx.defaults.model_policy);

    // No caller may claim more trust than its kind, or the path, allows.
    let mut ceiling = match ctx.caller_kind {
        PrincipalKind::Human => SourceTrust::HumanAuthored,
        PrincipalKind::Agent => SourceTrust::AgentDerived,
        PrincipalKind::Service => SourceTrust::UntrustedExternal,
    };
    if let Some(t) = rule.and_then(|r| r.source_trust).filter(|t| t.rank() < ceiling.rank()) {
        ceiling = t;
    }
    let claimed = enum_field!(f, "source_trust", SourceTrust);
    let source_trust = match claimed {
        Some(c) if c.rank() > ceiling.rank() => {
            actions.push(HealAction::TrustLowered { claimed: c, stored: ceiling });
            ceiling
        }
        Some(c) => c,
        None => ceiling,
    };
    let days = |s: &str| time::parse_days(s);
    let explicit_ttl = f.read("ttl", "a number of days such as 30d", days)?;
    let ttl_days = explicit_ttl.or(rule.and_then(|r| r.ttl_days)).or(match tier {
        Tier::Session => Some(ctx.default_session_ttl_days),
        _ => None,
    });
    let owner = f.read("owner", "a principal such as user:name", |s| Some(s.to_owned()))?;
    let explicit_project = f.read("project", "a lowercase name", slug)?;
    let project_given = entries.iter().any(|e| e.key == "project" && e.value.is_null());
    let project = match explicit_project {
        None if !project_given => ctx.project.map(str::to_owned),
        p => p,
    };
    let date = |s: &str| time::is_date(s).then(|| s.to_owned());
    let mut uris = |key: &str| -> Vec<Uri> {
        let mut out = Vec::new();
        for s in f.get(key).map(|e| e.value.scalars()).unwrap_or_default() {
            match Uri::parse(&s) {
                Some(u) => out.push(u),
                None => warnings.push(ParseWarning::InvalidLinkTarget { field: key.into(), value: s }),
            }
        }
        out
    };
    let (refs, derived_from) = (uris("refs"), uris("derived_from"));
    let core = CoreFrontmatter {
        uri: doc_uri,
        doc_type,
        domain,
        project,
        tier,
        visibility,
        owner: owner.unwrap_or_else(|| ctx.caller_id.to_owned()),
        owner_agents_allowed: f.flag("owner_agents_allowed")?,
        model_policy,
        no_dream: f.flag("no_dream")?,
        source_trust,
        status: enum_field!(f, "status", DocStatus).unwrap_or(DocStatus::Active),
        superseded_by: f.read("superseded_by", is_uri, Uri::parse)?,
        review_by: f.read("review_by", "a date such as 2026-12-31", date)?,
        last_verified_at: f.read("last_verified_at", "a date such as 2026-12-31", date)?,
        pinned: f.flag("pinned")?,
        template_version: f.read("template_version", "a whole number from 1", |s| s.parse().ok().filter(|&n| n >= 1))?,
        tags: f.get("tags").map(|e| e.value.scalars()).unwrap_or_default(),
        ttl_days,
        external_ref: f.read("external_ref", "a link", |s| Some(s.to_owned()))?,
        refs,
        derived_from,
        lint_ignore: f.get("lint").is_some_and(|e| e.value.as_str() == Some("ignore")),
    };

    let ex = extract(body);
    let has_conditionals = ex.conditionals.has_conditionals;
    if ex.ignored_links > 0 {
        warnings.push(ParseWarning::ConditionalLinkIgnored { count: ex.ignored_links });
    }

    // Decide which fields to write, in the order the spec lists them.
    let uri_text = core.uri.to_string();
    let ttl_text = core.ttl_days.map(|d| format!("{d}d"));
    let want: [(&'static str, Option<&str>); 10] = [
        ("uri", Some(&uri_text)),
        ("type", Some(&core.doc_type)),
        ("domain", Some(&core.domain)),
        ("project", core.project.as_deref()),
        ("tier", Some(core.tier.as_str())),
        ("visibility", Some(core.visibility.as_str())),
        ("owner", Some(&core.owner)),
        ("model_policy", Some(core.model_policy.as_str())),
        ("source_trust", Some(core.source_trust.as_str())),
        ("ttl", ttl_text.as_deref()),
    ];
    let mut edits: Vec<(&'static str, String)> = Vec::new();
    for (key, value) in want {
        let Some(v) = value else { continue };
        let lowered = key == "source_trust" && claimed.is_some_and(|c| c != source_trust);
        if f.get(key).is_none() || lowered {
            edits.push((key, yaml::write_scalar(v)));
        }
    }
    let stated = entries.iter().find(|e| e.key == "conditional").map(|e| &e.value);
    let differs = stated.map_or(has_conditionals, |v| *v != Value::Bool(has_conditionals));
    if differs {
        edits.push(("conditional", has_conditionals.to_string()));
    }

    let modified = !edits.is_empty();
    let normalized_bytes = if modified {
        if fm.is_none() {
            actions.push(HealAction::FrontmatterCreated);
        }
        let new_fm = apply_edits(fm_text, &entries, &edits, &mut actions);
        format!("---\n{new_fm}---\n{body}").into_bytes()
    } else {
        raw.to_vec()
    };

    let quads = quads(&core, &f, &ex.links, ctx.prefix_map, &mut warnings);
    let title = title(&f, &ex.headings, ctx);
    let mut present_keys: BTreeSet<String> = entries.iter().filter(|e| f.get(&e.key).is_some()).map(|e| e.key.clone()).collect();
    present_keys.extend(edits.iter().map(|e| e.0.to_owned()));
    let body_offset = normalized_bytes.len() - body.len();
    Ok(HealResult {
        document: ParsedDocument {
            link_targets: link_targets(&core.uri, &f, &ex.headings, ctx.path),
            extras: entries.iter().filter(|e| !KNOWN.contains(&e.key.as_str())).map(|e| (e.key.clone(), e.value.clone())).collect(),
            present_keys,
            body_line: normalized_bytes[..body_offset].iter().filter(|&&b| b == b'\n').count(),
            body_offset,
            title,
            headings: ex.headings,
            quads,
            wikilinks: ex.links.into_iter().filter(|l| matches!(l, BodyLink::Wiki { .. })).collect(),
            fts_unconditional_text: ex.fts_text,
            has_conditionals,
            conditional_errors: ex.conditionals.errors,
            frontmatter: core,
        },
        normalized_bytes,
        modified,
        actions,
        warnings,
    })
}

/// Rewrites only the lines of changed keys. New keys go on top, in spec order.
fn apply_edits(fm: &str, entries: &[Entry], edits: &[(&'static str, String)], actions: &mut Vec<HealAction>) -> String {
    let mut lines: Vec<Option<String>> = fm.lines().map(|l| Some(l.to_owned())).collect();
    // Keys may be uniformly indented; new ones must match.
    let pad: String = entries.first().and_then(|e| lines[e.lines.start].as_ref()).map(|l| l.chars().take_while(|&c| c == ' ').collect()).unwrap_or_default();
    let mut added = String::new();
    for (key, value) in edits {
        let line = format!("{pad}{key}: {value}");
        match entries.iter().find(|e| e.key == *key) {
            Some(e) => {
                for l in &mut lines[e.lines.clone()] {
                    *l = None;
                }
                lines[e.lines.start] = Some(line);
                actions.push(HealAction::FieldReplaced(key));
            }
            None => {
                added.push_str(&line);
                added.push('\n');
                actions.push(HealAction::FieldAdded(key));
            }
        }
    }
    for l in lines.into_iter().flatten() {
        added.push_str(&l);
        added.push('\n');
    }
    added
}

fn stem(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.').map_or(name, |(s, _)| if s.is_empty() { name } else { s })
}

fn title(f: &Fields<'_>, headings: &[String], ctx: &HealContext<'_>) -> String {
    f.get("title")
        .and_then(|e| e.value.scalar())
        .or_else(|| headings.iter().find_map(|h| h.strip_prefix("# ").map(str::to_owned)))
        .unwrap_or_else(|| stem(ctx.display_path.unwrap_or(ctx.path)).to_owned())
}

/// Canonical form of a wikilink target: lowercase NFC with single spaces.
pub fn normalize_target(s: &str) -> String {
    nfc_lower(&s.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn link_targets(uri: &Uri, f: &Fields<'_>, headings: &[String], path: &str) -> Vec<LinkTarget> {
    let mut set = BTreeSet::new();
    set.insert((LinkTargetKind::Stem, normalize_target(stem(path))));
    for a in f.get("aliases").map(|e| e.value.scalars()).unwrap_or_default() {
        set.insert((LinkTargetKind::Alias, normalize_target(&a)));
    }
    for h in headings {
        set.insert((LinkTargetKind::Heading, normalize_target(h.trim_start_matches('#'))));
    }
    set.into_iter().filter(|(_, t)| !t.is_empty()).map(|(target_kind, target_norm)| LinkTarget { target_norm, target_kind, uri: uri.clone() }).collect()
}

fn quads(core: &CoreFrontmatter, f: &Fields<'_>, links: &[BodyLink], map: &PrefixMap, warnings: &mut Vec<ParseWarning>) -> Vec<RdfQuad> {
    let mut out: Vec<RdfQuad> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |predicate: &str, value: String, kind, datatype: &str, warnings: &mut Vec<ParseWarning>| {
        let known = predicate.split_once(':').is_some_and(|(p, n)| map.prefixes.contains_key(p) && !n.is_empty());
        if !known {
            let w = ParseWarning::UnknownPrefix { predicate: predicate.to_owned() };
            if !warnings.contains(&w) {
                warnings.push(w);
            }
            return;
        }
        let q = RdfQuad {
            domain: core.domain.clone(),
            subject: core.uri.to_string(),
            predicate: predicate.to_owned(),
            object_value: value,
            object_kind: kind,
            datatype: datatype.to_owned(),
            source_uri: core.uri.clone(),
        };
        if seen.insert(q.quad_id()) {
            out.push(q);
        }
    };
    for (p, list) in [
        (&map.refs_predicate, &core.refs[..]),
        (&map.derived_from_predicate, &core.derived_from[..]),
        (&map.superseded_by_predicate, core.superseded_by.as_slice()),
    ] {
        for u in list {
            push(p, u.to_string(), ObjectKind::Uri, "", warnings);
        }
    }
    if let Some(Value::Map(rels)) = f.get("relations").map(|e| &e.value) {
        for (p, v) in rels {
            for s in v.scalars() {
                if Uri::parse(&s).is_some() {
                    push(p, s, ObjectKind::Uri, "", warnings);
                } else {
                    warnings.push(ParseWarning::InvalidLinkTarget { field: p.clone(), value: s });
                }
            }
        }
    }
    for l in &map.literal_properties {
        for s in f.get(&l.key).map(|e| e.value.scalars()).unwrap_or_default() {
            push(&l.predicate, s, ObjectKind::Literal, &l.datatype, warnings);
        }
    }
    for l in links {
        if let BodyLink::Uri { predicate, uri } = l {
            let p = predicate.as_ref().unwrap_or(&map.link_predicate);
            push(p, uri.to_string(), ObjectKind::Uri, "", warnings);
        }
    }
    out
}

/// Sets (`Some`, as written YAML) or removes (`None`) top-level frontmatter keys. All
/// other lines and the whole body stay as they are.
pub fn set_fields(raw: &[u8], fields: &[(&'static str, Option<String>)]) -> Result<Vec<u8>, HealError> {
    let text = std::str::from_utf8(raw).map_err(|_| HealError::NotUtf8)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Split { fm, body } = split(text)?;
    let mut fm = fm.unwrap_or_default();
    let parse = |t: &str| yaml::parse_mapping(t).map_err(|e| HealError::MalformedFrontmatter { line: e.line + 2, message: e.message });
    for (key, _) in fields.iter().filter(|f| f.1.is_none()) {
        if let Some(e) = parse(&fm)?.iter().find(|e| e.key == *key) {
            let keep = fm.lines().enumerate().filter(|(i, _)| !e.lines.contains(i));
            fm = keep.map(|(_, l)| format!("{l}\n")).collect();
        }
    }
    let edits: Vec<(&'static str, String)> = fields.iter().filter_map(|(k, v)| Some((*k, v.clone()?))).collect();
    let out = apply_edits(&fm, &parse(&fm)?, &edits, &mut Vec::new());
    Ok(format!("---\n{out}---\n{body}").into_bytes())
}

/// A top-level frontmatter value as written in a file.
pub fn peek(raw: &[u8], key: &str) -> Option<Value> {
    let text = std::str::from_utf8(raw).ok()?;
    let s = split(text.strip_prefix('\u{feff}').unwrap_or(text)).ok()?;
    yaml::parse_mapping(&s.fm?).ok()?.into_iter().find(|e| e.key == key).map(|e| e.value)
}

/// The `uri` written in a file, if it has a valid one.
pub fn peek_uri(raw: &[u8]) -> Option<Uri> {
    Uri::parse(peek(raw, "uri")?.as_str()?)
}

/// Rewrites the visible Markdown headings and `[[predicate::...]]` links of a body, and
/// top-level frontmatter keys, for `ord migrate-docs`. Code stays as it is.
pub struct Rewrite<'a> {
    pub keys: &'a [(String, String)],
    pub headings: &'a [(String, String)],
    pub predicates: &'a [(String, String)],
}

pub fn rewrite(raw: &[u8], r: &Rewrite<'_>) -> Result<Vec<u8>, HealError> {
    let text = std::str::from_utf8(raw).map_err(|_| HealError::NotUtf8)?;
    let Split { fm, body } = split(text.strip_prefix('\u{feff}').unwrap_or(text))?;
    let mut lines: Vec<String> = fm.unwrap_or_default().lines().map(str::to_owned).collect();
    let parsed = yaml::parse_mapping(&lines.join("\n")).map_err(|e| HealError::MalformedFrontmatter { line: e.line + 2, message: e.message })?;
    for e in &parsed {
        if let Some((_, to)) = r.keys.iter().find(|(from, _)| *from == e.key)
            && !parsed.iter().any(|x| x.key == *to)
        {
            let l = &lines[e.lines.start];
            let at = l.find(&e.key).unwrap_or(0);
            lines[e.lines.start] = format!("{}{to}{}", &l[..at], &l[at + e.key.len()..]);
        }
        if e.key == "relations" {
            for l in &mut lines[e.lines.start + 1..e.lines.end] {
                for (from, to) in r.predicates {
                    let t = l.trim_start();
                    if t.strip_prefix(from.as_str()).is_some_and(|x| x.starts_with(':')) {
                        *l = format!("{}{to}{}", &l[..l.len() - t.len()], &t[from.len()..]);
                        break;
                    }
                }
            }
        }
    }
    let code = crate::markdown::scan(body).code;
    let mut out = String::with_capacity(body.len());
    let mut at = 0;
    for line in body.split_inclusive('\n') {
        let in_code = |i: usize| code.iter().any(|c| c.contains(&i));
        let bare = line.trim_end();
        let heading = r.headings.iter().find(|(from, _)| *from == bare).filter(|_| !in_code(at));
        if let Some((_, to)) = heading {
            out.push_str(to);
            out.push_str(&line[bare.len()..]);
        } else {
            let mut i = 0;
            while i < line.len() {
                let hit = r.predicates.iter().find(|(from, _)| line[i..].starts_with(&format!("[[{from}::")) && !in_code(at + i));
                if let Some((from, to)) = hit {
                    out.push_str(&format!("[[{to}::"));
                    i += from.len() + 4;
                } else {
                    let c = line[i..].chars().next().unwrap_or(' ');
                    out.push(c);
                    i += c.len_utf8();
                }
            }
        }
        at += line.len();
    }
    let head: String = lines.iter().map(|l| format!("{l}\n")).collect();
    Ok(format!("---\n{head}---\n{out}").into_bytes())
}
