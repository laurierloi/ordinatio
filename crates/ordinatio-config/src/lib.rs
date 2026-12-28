//! Loads a `scriptorium-*` repository: `scriptorium.toml` and the folders beside it.
//!
//! Everything about domains, folders, roles and relations comes from here (INV-01).
//! Unknown keys are errors, so a typo cannot silently weaken a rule.

pub mod cron;
pub mod packs;
pub mod toml;

use ordinatio_core::nfc::nfc_lower;
use ordinatio_core::*;
use ordinatio_parser::ignore::{as_opened, is_settings_path};
use ordinatio_parser::yaml::{self, Value};
use ordinatio_parser::{DomainDefaults, LiteralProperty, PathRule, PrefixMap, glob_match};
use ordinatio_policy::{LintLevel, TemplateSpec, agent_may_hold, delegate, parse_capability, unusual_for_agent};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq)]
pub struct ConfigError {
    pub file: String,
    pub message: String,
    /// Set for errors that carry their own instructions, such as the `vault:` prefix.
    pub payload: Option<Box<ErrorPayload>>,
}

impl ConfigError {
    pub fn payload(&self) -> ErrorPayload {
        self.payload.as_deref().cloned().unwrap_or_else(|| {
            ErrorPayload::new(
                "InvalidConfig",
                format!("The configuration file `{}` cannot be used.", self.file),
                format!("{}.", self.message),
                format!("Correct `{}`, then run the command again", self.file),
            )
        })
    }
}

type Res<T> = Result<T, ConfigError>;

fn fail<T>(file: &str, message: impl Into<String>) -> Res<T> {
    Err(ConfigError { file: file.into(), message: message.into(), payload: None })
}

#[derive(Clone, Debug)]
pub struct Assets {
    pub passthrough_globs: Vec<String>,
    pub max_blob_bytes: u64,
    pub lazy_threshold_bytes: u64,
    pub allow_inline_text_types: Vec<String>,
}

/// A program that someone allowed by naming exactly what it contains (FR-34).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookRef {
    pub file: String,
    pub sha256: String,
}

impl HookRef {
    /// Reads `<file> sha256:<hash>`, where the file belongs to the repository.
    fn parse(x: &str) -> Option<Self> {
        let (f, d) = x.split_once(" sha256:")?;
        let ok = PathValidator::validate("x", f).is_ok() && sha256::is_sha256_hex(d);
        ok.then(|| Self { file: f.to_owned(), sha256: d.to_owned() })
    }
}

str_enum! {
    /// What an approval puts at stake. `High` cannot be taken back, or others act on it.
    pub enum Risk { Low = "low", High = "high" }
}

/// A process that a person may start, and that agents may ask for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionConfig {
    pub id: String,
    pub description: String,
    pub run: HookRef,
    /// Variables of the person's environment that the program gets, such as a token.
    pub env: Vec<String>,
    pub risk: Risk,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackRef {
    pub name: String,
    pub repo: String,
    pub tag: String,
    pub trust: String,
}

#[derive(Clone, Debug)]
pub struct DomainConfig {
    pub name: String,
    pub defaults: DomainDefaults,
    /// Empty allows every type.
    pub allowed_types: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    Flat,
    DomainPrefixed,
    Auto,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexStyle {
    Full,
    Summary,
    Capped,
}

#[derive(Clone, Debug)]
pub struct SliceConfig {
    pub id: String,
    pub domains: Vec<String>,
    pub projects: Vec<String>,
    pub doc_types: Vec<String>,
    pub tiers: Vec<Tier>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub layout: Layout,
    pub index_mode: IndexStyle,
    pub max_files: Option<usize>,
    pub max_bytes: Option<u64>,
    pub recency_top_k: Option<usize>,
    /// Fail instead of leaving out the oldest documents.
    pub overflow_error: bool,
}

#[derive(Clone, Debug)]
pub struct Principal {
    pub id: String,
    pub kind: PrincipalKind,
    pub roles: BTreeSet<String>,
    pub groups: BTreeSet<String>,
    pub capabilities: BTreeSet<Capability>,
    pub domains: Scope,
    pub projects: Scope,
    pub model_policy_floor: ModelPolicy,
    /// How external sign-in services know this principal: provider and subject.
    pub identities: BTreeSet<(String, String)>,
    /// Tools that an MCP gateway may offer, as patterns such as `github:get_*`.
    pub tools: BTreeSet<String>,
    /// Paths that this principal cannot change. Proposals stay possible.
    pub read_only: Vec<String>,
    /// If set, the only paths that this principal can change, apart from proposals.
    pub writable: Vec<String>,
    /// Systems that `connector:export` covers. Empty means all.
    pub export_systems: BTreeSet<String>,
}

str_enum! {
    pub enum ProviderKind { Oidc = "oidc", Oauth2 = "oauth2", WorkloadJwt = "workload_jwt" }
}

/// A sign-in service (section 7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provider {
    pub id: String,
    pub kind: ProviderKind,
    pub issuer: String,
    /// Everything else, as sorted text values. Secrets are only named, never stored.
    pub settings: BTreeMap<String, Vec<String>>,
}

/// Settings that a provider may have, and whether each can have several values.
const PROVIDER_SETTINGS: &[(&str, bool)] = &[
    ("client_id", false),
    ("client_secret_env", false),
    ("scopes", true),
    ("audiences", true),
    ("subject", false),
    ("allowed_hosted_domains", true),
    ("authorize_url", false),
    ("token_url", false),
    ("user_url", false),
    ("jwks_url", false),
];

fn provider(f: &str, mut t: Table<'_>) -> Res<Provider> {
    let id = t.need("id")?;
    if slug(&id).is_none() {
        return fail(f, format!("the provider name `{id}` must be a lowercase name"));
    }
    let Some(kind) = t.one_of("kind", "oidc, oauth2 or workload_jwt", ProviderKind::parse)? else {
        return fail(f, format!("`kind` must be set for the provider `{id}`"));
    };
    let issuer = t.need("issuer")?;
    let mut settings = BTreeMap::new();
    for (k, many) in PROVIDER_SETTINGS {
        let v = if *many { t.list(k)? } else { t.text(k)?.into_iter().collect() };
        if !v.is_empty() {
            settings.insert((*k).to_owned(), v);
        }
    }
    t.done()?;
    let need: &[&str] = match kind {
        ProviderKind::Oidc => &["client_id"],
        ProviderKind::Oauth2 => &["client_id", "client_secret_env", "authorize_url", "token_url", "user_url"],
        ProviderKind::WorkloadJwt => &["audiences"],
    };
    if let Some(k) = need.iter().find(|k| !settings.contains_key(**k)) {
        return fail(f, format!("the provider `{id}` needs `{k}`"));
    }
    // An address without encryption would let others read codes and forge keys.
    let urls = settings.iter().filter(|(k, _)| k.ends_with("_url")).flat_map(|(_, v)| v).chain([&issuer]);
    for u in urls {
        let local = ["http://127.0.0.1:", "http://localhost:"].iter().any(|p| u.starts_with(p));
        if !u.starts_with("https://") && !local {
            return fail(f, format!("`{u}` of the provider `{id}` must start with https://"));
        }
    }
    if let Some(s) = settings.get("subject").filter(|s| !matches!(s[0].as_str(), "sub" | "tid:oid")) {
        return fail(f, format!("`subject` of the provider `{id}` must be `sub` or `tid:oid`, not `{}`", s[0]));
    }
    Ok(Provider { id, kind, issuer, settings })
}

#[derive(Clone, Debug)]
pub struct Template {
    pub spec: TemplateSpec,
    pub description: String,
    pub default_path: Option<String>,
    pub default_domain_path: Option<String>,
    /// The template without its `_template` header.
    pub text: String,
    /// As written, for projection under `_templates/`.
    pub source: String,
    pub grace_days: u32,
    pub released: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub root: PathBuf,
    pub instance_id: String,
    pub default_unscoped_project: String,
    pub default_session_ttl_days: u32,
    pub max_delegation_depth: usize,
    pub packs: Vec<PackRef>,
    pub assets: Assets,
    pub prefix_map: PrefixMap,
    /// Programs of this repository that `ord validate` may run.
    pub allowed_hooks: Vec<HookRef>,
    pub path_rules: Vec<PathRule>,
    /// Paths where candidates for promotion are dropped.
    pub proposal_globs: Vec<String>,
    /// Paths whose text needs a person to vouch for it.
    pub attest_globs: Vec<String>,
    /// How many proposals of one agent may wait for a decision.
    pub max_waiting_proposals: usize,
    /// Folder where agents ask for what only a person may do.
    pub requests_path: Option<String>,
    /// Processes of this repository, by name.
    pub actions: BTreeMap<String, ActionConfig>,
    /// Folder for upstream changes to documents that were customized here.
    pub pack_updates_path: Option<String>,
    /// Folder for documents rewritten by `ord migrate-docs`.
    pub schema_migrations_path: Option<String>,
    /// Folder where documents from other instances wait for a person.
    pub transfers_path: Option<String>,
    /// How long a rejected proposal may not come back.
    pub rejection_cooldown_days: u32,
    /// Whether people may make links that open a document without signing in.
    pub public_links: bool,
    pub roles: BTreeMap<String, RoleConfig>,
    pub migrations: BTreeMap<(String, u32), Vec<MigrationOp>>,
    pub domains: BTreeMap<String, DomainConfig>,
    pub slices: BTreeMap<String, SliceConfig>,
    pub principals: BTreeMap<String, Principal>,
    pub providers: BTreeMap<String, Provider>,
    pub templates: BTreeMap<String, Template>,
    /// Bootstrap documents: path below `seed/` (first folder is the domain) and source.
    pub seeds: BTreeMap<String, Seed>,
    pub default_ignore: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seed {
    pub pack: String,
    pub bytes: Vec<u8>,
}

/// An autonomous job, run by an outside scheduler (T3-05).
#[derive(Clone, Debug)]
pub struct RoleConfig {
    pub id: String,
    pub description: String,
    pub principal: String,
    pub slice: String,
    /// In UTC.
    pub schedule: Option<cron::Cron>,
    pub max_proposals: u64,
    pub max_tokens: Option<u64>,
    /// Consecutive failures after which the job must stop.
    pub max_failures: u64,
    /// The task in words for the agent. `ord dream` needs this or a guide.
    pub prompt: Option<String>,
    /// Path of a document that says how the job is done, for what does not fit in a prompt.
    pub guide: Option<String>,
    /// What to look at in this instance, in words for the agent. `ord dream` passes it on.
    pub focus: Option<String>,
}

/// One allowed step of a document migration (T3-07).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MigrationOp {
    RenameKey { from: String, to: String },
    AddDefault { key: String, value: String },
    RenameHeading { from: String, to: String },
    MapPredicate { from: String, to: String },
    SetEnumValue { key: String, from: String, to: String },
}

/// Checked access to one mapping: every key must be read, or it is reported.
struct Table<'a> {
    file: &'a str,
    at: String,
    map: &'a [(String, Value)],
    known: Vec<&'static str>,
}

impl<'a> Table<'a> {
    fn new(file: &'a str, at: impl Into<String>, v: &'a Value) -> Res<Self> {
        let at = at.into();
        match v {
            Value::Map(m) => Ok(Self { file, at, map: m, known: vec![] }),
            Value::Null => Ok(Self { file, at, map: &[], known: vec![] }),
            _ => fail(file, format!("`{at}` must be a mapping")),
        }
    }
    fn bad<T>(&self, key: &str, want: &str) -> Res<T> {
        let dot = if self.at.is_empty() { "" } else { "." };
        fail(self.file, format!("`{}{dot}{key}` must be {want}", self.at))
    }
    fn get(&mut self, key: &'static str) -> Option<&'a Value> {
        self.known.push(key);
        self.map.iter().find(|(k, _)| k == key).map(|(_, v)| v).filter(|v| !v.is_null())
    }
    fn text(&mut self, key: &'static str) -> Res<Option<String>> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => match v.scalar() {
                Some(s) => Ok(Some(s)),
                None => self.bad(key, "text"),
            },
        }
    }
    fn need(&mut self, key: &'static str) -> Res<String> {
        match self.text(key)? {
            Some(s) => Ok(s),
            None => self.bad(key, "set"),
        }
    }
    fn list(&mut self, key: &'static str) -> Res<Vec<String>> {
        match self.get(key) {
            None => Ok(vec![]),
            Some(Value::Seq(v)) if v.iter().all(|x| x.scalar().is_some()) => Ok(v.iter().filter_map(Value::scalar).collect()),
            Some(_) => self.bad(key, "a list of text"),
        }
    }
    fn num(&mut self, key: &'static str) -> Res<Option<u64>> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Int(i)) if *i >= 0 => Ok(Some(*i as u64)),
            Some(_) => self.bad(key, "a whole number"),
        }
    }
    fn one_of<T>(&mut self, key: &'static str, want: &str, f: impl Fn(&str) -> Option<T>) -> Res<Option<T>> {
        match self.text(key)? {
            None => Ok(None),
            Some(s) => match f(&s) {
                Some(v) => Ok(Some(v)),
                None => self.bad(key, want),
            },
        }
    }
    fn rows(&mut self, key: &'static str) -> Res<Vec<Table<'a>>> {
        match self.get(key) {
            None => Ok(vec![]),
            Some(Value::Seq(v)) => v.iter().enumerate().map(|(i, x)| Table::new(self.file, format!("{key}[{i}]"), x)).collect(),
            Some(_) => self.bad(key, "a list"),
        }
    }
    fn sub(&mut self, key: &'static str) -> Res<Table<'a>> {
        static EMPTY: Value = Value::Null;
        Table::new(self.file, key, self.get(key).unwrap_or(&EMPTY))
    }
    fn done(self) -> Res<()> {
        match self.map.iter().find(|(k, _)| !self.known.contains(&k.as_str())) {
            Some((k, _)) => {
                let place = if self.at.is_empty() { String::new() } else { format!(" in `{}`", self.at) };
                fail(self.file, format!("the key `{k}`{place} is not known"))
            }
            None => Ok(()),
        }
    }
}

const TIERS: &str = "session, working or canonical";
const VISIBILITIES: &str = "private, scoped or shared";
const POLICIES: &str = "none, local_only or approved_cloud";
const TRUSTS: &str = "human_authored, agent_derived, untrusted_external or mixed";

/// Stored paths are lowercase, so a pattern in capitals would silently match nothing.
fn globs(v: Vec<String>) -> Vec<String> {
    v.iter().map(|g| nfc_lower(g)).collect()
}

fn slug(s: &str) -> Option<String> {
    uri::is_slug(s).then(|| s.to_owned())
}

fn read(p: &Path, file: &str) -> Res<String> {
    fs::read_to_string(p).or_else(|e| fail(file, format!("it cannot be read: {e}")))
}

/// Files of a folder with one of the extensions, by name.
fn files(root: &Path, dir: &str, ext: &[&str]) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = fs::read_dir(root.join(dir))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let ok = ext.iter().any(|x| name.ends_with(x)) && e.path().is_file();
            ok.then(|| (format!("{dir}/{name}"), e.path()))
        })
        .collect();
    out.sort();
    out
}

fn yaml_file(p: &Path, file: &str) -> Res<Value> {
    let t = read(p, file)?.replace("\r\n", "\n");
    match yaml::parse_mapping(&t) {
        Ok(m) => Ok(Value::Map(m.into_iter().map(|e| (e.key, e.value)).collect())),
        Err(e) => fail(file, format!("line {}: {}", e.line + 1, e.message)),
    }
}

impl Config {
    /// Loads one repository on its own.
    pub fn load(root: &Path) -> Res<Config> {
        Self::load_layers(root, &[])
    }

    /// Loads `root` on top of packs, given from lowest to highest precedence. A pack
    /// may contribute rules, templates, slices, domains and seeds, but never
    /// identities or settings: a pack must not be able to grant itself access.
    pub fn load_layers(root: &Path, packs: &[(String, PathBuf)]) -> Res<Config> {
        let mut c = Self::load_main(root)?;
        let own_rules = std::mem::take(&mut c.path_rules);
        for (name, p) in packs {
            c.load_pack_toml(name, p)?;
            c.load_folders(p, name)?;
        }
        c.path_rules.extend(own_rules);
        c.load_folders(root, "")?;
        c.load_identities(root)?;
        c.check()?;
        Ok(c)
    }

    /// Only `scriptorium.toml`, for finding out which packs are needed.
    pub fn load_unchecked(root: &Path) -> Res<Config> {
        Self::load_main(root)
    }

    fn load_main(root: &Path) -> Res<Config> {
        let file = "scriptorium.toml";
        let t = read(&root.join(file), file)?;
        let m = toml::parse(&t).or_else(|e| fail(file, format!("line {}: {}", e.line, e.message)))?;
        let v = Value::Map(m);
        let mut top = Table::new(file, "", &v)?;
        let mut i = top.sub("instance")?;
        let instance_id = match i.one_of("id", "a lowercase name", slug)? {
            Some(s) => s,
            None => return fail(file, "`instance.id` must be set"),
        };
        if let Some(r) = i.text("ordinatio_compat")? {
            check_compat(file, &r)?;
        }
        let default_unscoped_project = i.one_of("default_unscoped_project", "a lowercase name", slug)?.unwrap_or_else(|| "general".into());
        let ttl = i.num("default_session_ttl_days")?.unwrap_or(14);
        let depth = i.num("max_delegation_depth")?.unwrap_or(2);
        i.done()?;
        if !(1..=36_500).contains(&ttl) || depth > 8 {
            return fail(file, "`instance.default_session_ttl_days` or `max_delegation_depth` is out of range");
        }
        let mut packs = Vec::new();
        if let Some(Value::Map(m)) = top.get("packs") {
            for (name, v) in m {
                let mut p = Table::new(file, format!("packs.{name}"), v)?;
                packs.push(PackRef {
                    name: name.clone(),
                    repo: p.need("repo")?,
                    tag: p.need("tag")?,
                    trust: p
                        .one_of("trust", "verified, org_internal or community", |s| {
                            ["verified", "org_internal", "community"].contains(&s).then(|| s.to_owned())
                        })?
                        .unwrap_or_else(|| "community".into()),
                });
                p.done()?;
            }
        }
        let mut a = top.sub("assets")?;
        let assets = Assets {
            passthrough_globs: a.list("passthrough_globs")?,
            max_blob_bytes: a.num("max_blob_bytes")?.unwrap_or(26_214_400),
            lazy_threshold_bytes: a.num("lazy_threshold_bytes")?.unwrap_or(10_485_760),
            allow_inline_text_types: a.list("allow_inline_text_types")?,
        };
        a.done()?;
        let mut h = top.sub("validators")?;
        let mut allowed_hooks = Vec::new();
        for x in h.list("allowed_hooks")? {
            match HookRef::parse(&x) {
                Some(h) => allowed_hooks.push(h),
                None => return fail(file, format!("`{x}` in `allowed_hooks` must be a file of this repository and its hash, as `<file> sha256:<hash>`")),
            }
        }
        h.done()?;
        let mut actions = BTreeMap::new();
        for mut x in top.rows("actions")? {
            let Some(id) = x.one_of("id", "a lowercase name", slug)? else { return x.bad("id", "set") };
            let Some(run) = x.one_of("run", "a file of this repository and its hash, as `<file> sha256:<hash>`", HookRef::parse)? else {
                return x.bad("run", "set");
            };
            let a = ActionConfig {
                id: id.clone(),
                description: x.need("description")?,
                run,
                env: x.list("env")?,
                risk: x.one_of("risk", "low or high", Risk::parse)?.unwrap_or(Risk::High),
            };
            x.done()?;
            if actions.insert(id.clone(), a).is_some() {
                return fail(file, format!("the action `{id}` is defined twice"));
            }
        }
        let mut pol = top.sub("policy")?;
        let proposal_globs = globs(pol.list("proposal_globs")?);
        let attest_globs = globs(pol.list("attest_globs")?);
        let folder = |v: Option<String>| -> Res<Option<String>> {
            match v {
                Some(v) if PathValidator::validate("x", &format!("{v}/a.md")).is_ok_and(|p| p.path == format!("{v}/a.md")) => Ok(Some(v)),
                Some(v) => fail(file, format!("`{v}` is not a valid folder")),
                None => Ok(None),
            }
        };
        let pack_updates_path = folder(pol.text("pack_updates_path")?)?;
        let schema_migrations_path = folder(pol.text("schema_migrations_path")?)?;
        let transfers_path = folder(pol.text("transfers_path")?)?;
        let requests_path = folder(pol.text("requests_path")?)?;
        if let Some(p) = requests_path.as_ref().filter(|p| !proposal_globs.iter().any(|g| glob_match(g, &format!("{p}/a.md")))) {
            return fail(file, format!("`policy.requests_path` is `{p}`, which must be inside one of the `proposal_globs`"));
        }
        let max_waiting_proposals = pol.num("max_waiting_proposals")?.unwrap_or(20).min(100_000) as usize;
        let public_links = match pol.get("public_links") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return pol.bad("public_links", "true or false"),
        };
        let rejection_cooldown_days = pol.num("rejection_cooldown_days")?.unwrap_or(90).min(36_500) as u32;
        pol.done()?;
        let mut sync = top.sub("sync")?;
        let default_ignore = sync.list("ignore")?;
        sync.done()?;
        let mut c = Config {
            root: root.to_owned(),
            instance_id,
            default_unscoped_project,
            default_session_ttl_days: ttl as u32,
            max_delegation_depth: depth as usize,
            packs,
            assets,
            prefix_map: PrefixMap::default(),
            allowed_hooks,
            path_rules: vec![],
            proposal_globs,
            attest_globs,
            max_waiting_proposals,
            requests_path,
            actions,
            pack_updates_path,
            schema_migrations_path,
            transfers_path,
            rejection_cooldown_days,
            public_links,
            roles: BTreeMap::new(),
            migrations: BTreeMap::new(),
            domains: BTreeMap::new(),
            slices: BTreeMap::new(),
            principals: BTreeMap::new(),
            providers: BTreeMap::new(),
            templates: BTreeMap::new(),
            seeds: BTreeMap::new(),
            default_ignore,
        };
        c.shared_sections(&mut top)?;
        top.done()?;
        Ok(c)
    }

    /// Sections that packs may contribute as well.
    fn shared_sections(&mut self, top: &mut Table<'_>) -> Res<()> {
        let mut r = top.sub("rdf")?;
        if let Some(Value::Map(m)) = r.get("prefixes") {
            for (k, v) in m {
                match v.as_str() {
                    Some(iri) if uri::is_slug(k) && iri.contains(':') => {
                        self.prefix_map.prefixes.entry(k.clone()).or_insert_with(|| iri.to_owned());
                    }
                    _ => {
                        return fail(top.file, format!("`rdf.prefixes.{k}` must be a namespace address"));
                    }
                }
            }
        }
        let mut p = r.sub("predicates")?;
        for (key, slot) in [
            ("link", &mut self.prefix_map.link_predicate),
            ("refs", &mut self.prefix_map.refs_predicate),
            ("derived_from", &mut self.prefix_map.derived_from_predicate),
            ("superseded_by", &mut self.prefix_map.superseded_by_predicate),
        ] {
            if let Some(v) = p.text(key)?
                && slot.is_empty()
            {
                *slot = v;
            }
        }
        p.done()?;
        for mut l in r.rows("literals")? {
            self.prefix_map.literal_properties.push(LiteralProperty {
                key: l.need("key")?,
                predicate: l.need("predicate")?,
                datatype: l.text("datatype")?.unwrap_or_default(),
            });
            l.done()?;
        }
        r.done()?;
        for mut x in top.rows("path_rules")? {
            self.path_rules.push(PathRule {
                glob: nfc_lower(&x.need("glob")?),
                doc_type: x.one_of("type", "a lowercase name", slug)?,
                tier: x.one_of("tier", TIERS, Tier::parse)?,
                visibility: x.one_of("visibility", VISIBILITIES, Visibility::parse)?,
                source_trust: x.one_of("source_trust", TRUSTS, SourceTrust::parse)?,
                model_policy: x.one_of("model_policy", POLICIES, ModelPolicy::parse)?,
                ttl_days: x.num("ttl_days")?.map(|d| d.clamp(1, 36_500) as u32),
            });
            x.done()?;
        }
        Ok(())
    }

    fn load_pack_toml(&mut self, name: &str, root: &Path) -> Res<()> {
        let file = format!("{name}: pack.toml");
        let Ok(t) = fs::read_to_string(root.join("pack.toml")) else {
            return Ok(());
        };
        let m = toml::parse(&t).or_else(|e| fail(&file, format!("line {}: {}", e.line, e.message)))?;
        let v = Value::Map(m);
        let mut top = Table::new(&file, "", &v)?;
        let mut p = top.sub("pack")?;
        p.text("name")?;
        p.text("description")?;
        p.done()?;
        self.shared_sections(&mut top)?;
        top.done()
    }

    fn load_folders(&mut self, root: &Path, pack: &str) -> Res<()> {
        let label = |f: &str| {
            if pack.is_empty() { f.to_owned() } else { format!("{pack}: {f}") }
        };
        for (f, p) in files(root, "domains", &[".yaml", ".yml"]) {
            let f = label(&f);
            let v = yaml_file(&p, &f)?;
            let mut t = Table::new(&f, "", &v)?;
            let name = match t.one_of("name", "a lowercase name", slug)? {
                Some(n) => n,
                None => return fail(&f, "`name` must be set"),
            };
            t.text("description")?;
            let d = DomainConfig {
                name: name.clone(),
                defaults: DomainDefaults {
                    doc_type: match t.one_of("default_type", "a lowercase name", slug)? {
                        Some(x) => x,
                        None => return fail(&f, "`default_type` must be set"),
                    },
                    tier: t.one_of("default_tier", TIERS, Tier::parse)?.unwrap_or(Tier::Working),
                    visibility: t.one_of("default_visibility", VISIBILITIES, Visibility::parse)?.unwrap_or(Visibility::Private),
                    model_policy: t.one_of("model_policy", POLICIES, ModelPolicy::parse)?.unwrap_or(ModelPolicy::LocalOnly),
                },
                allowed_types: t.list("allowed_types")?,
            };
            t.done()?;
            self.domains.insert(name, d);
        }
        for (f, p) in files(root, "slices", &[".yaml", ".yml"]) {
            let f = label(&f);
            let v = yaml_file(&p, &f)?;
            let s = slice(&f, &v)?;
            self.slices.insert(s.id.clone(), s);
        }
        for (f, p) in files(root, "templates", &[".md"]) {
            let f = label(&f);
            let t = template(&f, &read(&p, &f)?)?;
            self.templates.insert(t.spec.doc_type.clone(), t);
        }
        for (f, p) in files(root, "roles", &[".yaml", ".yml"]) {
            let f = label(&f);
            let v = yaml_file(&p, &f)?;
            let r = role(&f, &v)?;
            self.roles.insert(r.id.clone(), r);
        }
        for (f, p) in files(root, "migrations", &[".yaml", ".yml"]) {
            let f = label(&f);
            let v = yaml_file(&p, &f)?;
            let (key, ops) = migration(&f, &v)?;
            self.migrations.insert(key, ops);
        }
        self.load_seeds(&root.join("seed"), String::new(), pack)
    }

    fn load_seeds(&mut self, dir: &Path, prefix: String, pack: &str) -> Res<()> {
        for e in fs::read_dir(dir).into_iter().flatten().flatten() {
            let Ok(name) = e.file_name().into_string() else {
                continue;
            };
            // Links could pull in files from outside the repository.
            let Ok(kind) = e.file_type() else { continue };
            let rel = format!("{prefix}{name}");
            if kind.is_dir() {
                self.load_seeds(&e.path(), format!("{rel}/"), pack)?;
            } else if kind.is_file() {
                let bytes = fs::read(e.path()).or_else(|x| fail(&rel, format!("it cannot be read: {x}")))?;
                self.seeds.insert(rel, Seed { pack: pack.to_owned(), bytes });
            }
        }
        Ok(())
    }

    fn load_identities(&mut self, root: &Path) -> Res<()> {
        let mut bundles: BTreeMap<String, Vec<Capability>> = BTreeMap::new();
        let mut groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let all = files(root, "identities", &[".yaml", ".yml"]);
        let mut docs = Vec::new();
        for (f, p) in &all {
            docs.push((f, yaml_file(p, f)?));
        }
        for (f, v) in &docs {
            let mut t = Table::new(f, "", v)?;
            if let Some(b) = t.get("bundles") {
                let Value::Map(m) = b else {
                    return fail(f, "`bundles` must be a mapping");
                };
                for (name, caps) in m {
                    let list = caps.scalars().iter().map(|c| capability(f, c)).collect::<Res<Vec<_>>>()?;
                    bundles.insert(name.clone(), list);
                }
            }
            if let Some(g) = t.get("groups") {
                let Value::Map(m) = g else {
                    return fail(f, "`groups` must be a mapping");
                };
                for (name, members) in m {
                    groups.entry(name.clone()).or_default().extend(members.scalars());
                }
            }
        }
        for (f, v) in &docs {
            let mut t = Table::new(f, "", v)?;
            t.known.extend(["bundles", "groups"]);
            for p in t.rows("providers")? {
                let p = provider(f, p)?;
                let id = p.id.clone();
                if self.providers.insert(id.clone(), p).is_some() {
                    return fail(f, format!("the provider `{id}` is defined twice"));
                }
            }
            for mut p in t.rows("principals")? {
                let id = p.need("id")?;
                let kind = match p.one_of("kind", "human, agent or service", PrincipalKind::parse)? {
                    Some(k) => k,
                    None => return fail(f, format!("`kind` must be set for `{id}`")),
                };
                let mut capabilities = BTreeSet::new();
                for b in p.list("bundles")? {
                    match bundles.get(&b) {
                        Some(c) => capabilities.extend(c),
                        None => return fail(f, format!("`{id}` uses the unknown bundle `{b}`")),
                    }
                }
                for c in p.list("capabilities")? {
                    capabilities.insert(capability(f, &c)?);
                }
                if kind == PrincipalKind::Agent
                    && let Some(c) = capabilities.iter().find(|c| !agent_may_hold(**c))
                {
                    return fail(f, format!("the agent `{id}` cannot hold `{c}`"));
                }
                let scope = |v: Vec<String>, none: Scope| match v {
                    v if v.is_empty() => none,
                    v if v.iter().any(|x| x == "*") => Scope::All,
                    v => Scope::only(v),
                };
                let floor = p.one_of("model_policy_floor", POLICIES, ModelPolicy::parse)?;
                let mut identities = BTreeSet::new();
                for mut x in p.rows("identities")? {
                    let (provider, sub) = (x.need("provider")?, x.need("sub")?);
                    x.done()?;
                    // INV-06: an e-mail address can change hands.
                    if sub.contains('@') || sub.contains(char::is_whitespace) {
                        return fail(
                            f,
                            format!("`{sub}` of `{id}` is not a fixed subject. Use the number or code that the provider never changes, not an e-mail address"),
                        );
                    }
                    identities.insert((provider, sub));
                }
                let me = Principal {
                    identities,
                    read_only: globs(p.list("read_only")?),
                    writable: globs(p.list("writable")?),
                    tools: p.list("tools")?.into_iter().collect(),
                    export_systems: p.list("export_systems")?.into_iter().collect(),
                    kind,
                    roles: p.list("roles")?.into_iter().collect(),
                    groups: groups.iter().filter(|(_, m)| m.contains(&id)).map(|(g, _)| g.clone()).collect(),
                    capabilities,
                    domains: scope(p.list("domains")?, Scope::only(Vec::<String>::new())),
                    projects: scope(p.list("projects")?, Scope::All),
                    model_policy_floor: floor.unwrap_or(if kind == PrincipalKind::Agent { ModelPolicy::ApprovedCloud } else { ModelPolicy::None }),
                    id: id.clone(),
                };
                p.done()?;
                if self.principals.insert(id.clone(), me).is_some() {
                    return fail(f, format!("`{id}` is defined twice"));
                }
            }
            t.done()?;
        }
        Ok(())
    }

    fn check(&self) -> Res<()> {
        let f = "scriptorium.toml";
        let m = &self.prefix_map;
        for (name, p) in [
            ("link", &m.link_predicate),
            ("refs", &m.refs_predicate),
            ("derived_from", &m.derived_from_predicate),
            ("superseded_by", &m.superseded_by_predicate),
        ] {
            let ok = p.split_once(':').is_some_and(|(a, b)| m.prefixes.contains_key(a) && !b.is_empty());
            if !ok {
                return fail(f, format!("`rdf.predicates.{name}` must be a name with a prefix from `rdf.prefixes`"));
            }
        }
        if self.domains.is_empty() {
            return fail("domains/", "at least one domain must be defined");
        }
        for s in self.slices.values() {
            if let Some(d) = s.domains.iter().find(|d| !self.domains.contains_key(*d)) {
                return fail(&format!("slices/{}", s.id), format!("the domain `{d}` is not defined"));
            }
        }
        let mut subjects = BTreeMap::new();
        for p in self.principals.values() {
            for i in &p.identities {
                if !self.providers.contains_key(&i.0) {
                    return fail("identities/", format!("`{}` uses the unknown provider `{}`", p.id, i.0));
                }
                if let Some(other) = subjects.insert(i, &p.id) {
                    return fail("identities/", format!("the subject `{}` of `{}` belongs to both `{other}` and `{}`", i.1, i.0, p.id));
                }
            }
        }
        for r in self.roles.values() {
            if !self.slices.contains_key(&r.slice) {
                return fail(&format!("roles/{}", r.id), format!("the slice `{}` is not defined", r.slice));
            }
        }
        for s in self.seeds.keys() {
            let d = s.split('/').next().unwrap_or("");
            if !self.domains.contains_key(d) {
                return fail(&format!("seed/{s}"), "its first folder must be a domain");
            }
        }
        Ok(())
    }

    /// Settings that are allowed, but that someone should look at.
    pub fn cautions(&self) -> Vec<String> {
        let agents = self.principals.values().filter(|p| p.kind == PrincipalKind::Agent);
        agents
            .filter_map(|p| {
                let list: Vec<String> = p.capabilities.iter().filter(|c| unusual_for_agent(**c)).map(|c| format!("`{c}`")).collect();
                (!list.is_empty()).then(|| format!("the agent `{}` holds {}, which agents usually do not need", p.id, list.join(", ")))
            })
            .collect()
    }

    pub fn is_passthrough(&self, path: &str) -> bool {
        self.assets.passthrough_globs.iter().any(|g| {
            // A pattern without a folder, such as `*.png`, applies at every level.
            glob_match(g, path) || (!g.contains('/') && glob_match(g, path.rsplit('/').next().unwrap_or(path)))
        })
    }

    pub fn is_proposal_path(&self, path: &str) -> bool {
        self.proposal_globs.iter().any(|g| glob_match(g, path))
    }

    /// Whether everyone in `chain` may change what is at this path, as far as `read_only`
    /// and `writable` go.
    pub fn may_change<'a>(&self, chain: impl IntoIterator<Item = &'a String>, path: &str) -> bool {
        let any = |l: &[String]| l.iter().any(|g| glob_match(g, path));
        self.is_proposal_path(path)
            || chain.into_iter().filter_map(|id| self.principals.get(id)).all(|p| (p.writable.is_empty() || any(&p.writable)) && !any(&p.read_only))
    }

    pub fn needs_attestation(&self, path: &str) -> bool {
        is_settings_path(path) || self.attest_globs.iter().any(|g| glob_match(g, path) || glob_match(g, &as_opened(path)))
    }

    /// The effective rights of `chain`, from the acting principal to the root.
    pub fn context(&self, chain: &[&str], now: Timestamp) -> Result<CallerContext, Box<ErrorPayload>> {
        let mut out = Vec::new();
        for id in chain {
            let p = self.principals.get(*id).ok_or_else(|| {
                ErrorPayload::new(
                    "UnknownPrincipal",
                    format!("`{id}` is not defined in this instance."),
                    "Every person and agent must be listed under `identities/`.",
                    format!("Add `{id}` to `identities/iam.yaml` in {}", self.root.display()),
                )
            })?;
            out.push(CallerContext {
                principal_id: p.id.clone(),
                kind: p.kind,
                act_chain: vec![],
                roles: p.roles.clone(),
                groups: p.groups.clone(),
                capabilities: p.capabilities.clone(),
                domains: p.domains.clone(),
                projects: p.projects.clone(),
                model_policy_floor: p.model_policy_floor,
                is_dreaming: false,
                expires_at: None,
            });
        }
        delegate(&out, self.max_delegation_depth, now).map_err(|e| {
            ErrorPayload::new("DelegationRefused", "This delegation is not allowed.", format!("{e:?}"), "Use a shorter chain of different principals").boxed()
        })
    }
}

fn capability(file: &str, s: &str) -> Res<Capability> {
    parse_capability(s).map_err(|e| {
        let p = e.payload();
        ConfigError { file: file.into(), message: p.what.clone(), payload: Some(Box::new(p)) }
    })
}

/// Checks a requirement such as `>=0.1, <0.2` against this build.
fn check_compat(file: &str, req: &str) -> Res<()> {
    let ver = |s: &str| -> Option<Vec<u64>> {
        let mut v = s.trim().split('.').map(|x| x.parse().ok()).collect::<Option<Vec<u64>>>()?;
        v.resize(3, 0);
        Some(v)
    };
    let me = ver(env!("CARGO_PKG_VERSION"));
    for part in req.split(',').map(str::trim) {
        let n = part.len() - part.trim_start_matches(['<', '>', '=']).len();
        let (Some(want), Some(me)) = (ver(&part[n..]), &me) else {
            return fail(file, "`instance.ordinatio_compat` cannot be read");
        };
        let ok = match &part[..n] {
            ">=" => *me >= want,
            ">" => *me > want,
            "<" => *me < want,
            "<=" => *me <= want,
            "=" | "" => *me == want,
            _ => false,
        };
        if !ok {
            return fail(file, format!("it needs ordinatio {req}, and this is {}", env!("CARGO_PKG_VERSION")));
        }
    }
    Ok(())
}

fn role(file: &str, v: &Value) -> Res<RoleConfig> {
    let mut t = Table::new(file, "", v)?;
    let r = RoleConfig {
        id: match t.one_of("id", "a lowercase name", slug)? {
            Some(i) => i,
            None => return fail(file, "`id` must be set"),
        },
        description: t.text("description")?.unwrap_or_default(),
        principal: t.need("principal")?,
        slice: t.need("slice")?,
        schedule: t.one_of("schedule", "five cron fields", cron::Cron::parse)?,
        max_proposals: t.num("max_proposals")?.unwrap_or(5),
        max_tokens: t.num("max_tokens")?,
        max_failures: t.num("max_failures")?.unwrap_or(3),
        prompt: t.text("prompt")?,
        guide: t.text("guide")?,
        focus: t.text("focus")?,
    };
    t.done()?;
    for (key, text) in [("prompt", &r.prompt), ("guide", &r.guide)] {
        if text.as_ref().is_some_and(|x| x.trim().is_empty()) {
            return fail(file, format!("`{key}` is empty"));
        }
    }
    Ok(r)
}

/// Frontmatter keys that decide identity or access. A migration may not touch them.
const PROTECTED: [&str; 12] =
    ["uri", "type", "domain", "owner", "visibility", "tier", "owner_agents_allowed", "model_policy", "no_dream", "source_trust", "pinned", "template_version"];

fn migration(file: &str, v: &Value) -> Res<((String, u32), Vec<MigrationOp>)> {
    let mut t = Table::new(file, "", v)?;
    let ty = t.need("type")?;
    let to = t.num("to_version")?.filter(|n| (2..=10_000).contains(n));
    let Some(to) = to else { return fail(file, "`to_version` must be 2 or higher") };
    let mut ops = Vec::new();
    for mut r in t.rows("steps")? {
        let op = r.need("op")?;
        ops.push(match op.as_str() {
            "rename_frontmatter_key" => MigrationOp::RenameKey { from: r.need("from")?, to: r.need("to")? },
            "add_frontmatter_default" => MigrationOp::AddDefault { key: r.need("key")?, value: r.need("value")? },
            "rename_heading" => MigrationOp::RenameHeading { from: r.need("from")?, to: r.need("to")? },
            "map_predicate" => MigrationOp::MapPredicate { from: r.need("from")?, to: r.need("to")? },
            "set_enum_value" => MigrationOp::SetEnumValue { key: r.need("key")?, from: r.need("from")?, to: r.need("to")? },
            _ => return fail(file, format!("the step `{op}` is not allowed")),
        });
        r.done()?;
        let keys: Vec<&String> = match &ops[ops.len() - 1] {
            MigrationOp::RenameKey { from, to } => vec![from, to],
            MigrationOp::AddDefault { key, .. } | MigrationOp::SetEnumValue { key, .. } => vec![key],
            _ => vec![],
        };
        if let Some(k) = keys.iter().find(|k| PROTECTED.contains(&k.as_str())) {
            return fail(file, format!("a migration cannot change `{k}`"));
        }
    }
    t.done()?;
    Ok(((ty, to as u32), ops))
}

fn slice(file: &str, v: &Value) -> Res<SliceConfig> {
    let mut t = Table::new(file, "", v)?;
    let id = match t.one_of("id", "a lowercase name", slug)? {
        Some(i) => i,
        None => return fail(file, "`id` must be set"),
    };
    t.text("description")?;
    let tiers = t.list("tiers")?;
    let parsed: Option<Vec<Tier>> = tiers.iter().map(|x| Tier::parse(x)).collect();
    let mut b = t.sub("budget")?;
    let s = SliceConfig {
        id,
        domains: t.list("domains")?,
        projects: t.list("projects")?,
        doc_types: t.list("types")?,
        tiers: match parsed {
            Some(v) => v,
            None => return fail(file, format!("`tiers` may contain only {TIERS}")),
        },
        include: globs(t.list("include")?),
        exclude: globs(t.list("exclude")?),
        layout: t
            .one_of("projection_layout", "flat, domain_prefixed or auto", |s| match s {
                "flat" => Some(Layout::Flat),
                "domain_prefixed" => Some(Layout::DomainPrefixed),
                "auto" => Some(Layout::Auto),
                _ => None,
            })?
            .unwrap_or(Layout::Auto),
        index_mode: t
            .one_of("index_mode", "full, summary or capped", |s| match s {
                "full" => Some(IndexStyle::Full),
                "summary" => Some(IndexStyle::Summary),
                "capped" => Some(IndexStyle::Capped),
                _ => None,
            })?
            .unwrap_or(IndexStyle::Full),
        max_files: b.num("max_files")?.map(|n| n as usize),
        max_bytes: b.num("max_bytes")?,
        recency_top_k: b.num("recency_top_k")?.map(|n| n as usize),
        overflow_error: b
            .one_of("overflow", "truncate_oldest or error", |s| match s {
                "truncate_oldest" => Some(false),
                "error" => Some(true),
                _ => None,
            })?
            .unwrap_or(false),
    };
    b.done()?;
    t.done()?;
    if s.domains.is_empty() {
        return fail(file, "`domains` must name at least one domain");
    }
    Ok(s)
}

fn template(file: &str, source: &str) -> Res<Template> {
    let source = source.replace("\r\n", "\n");
    let inner = source.strip_prefix("---\n").and_then(|s| s.split_once("\n---\n"));
    let Some((fm, body)) = inner else {
        return fail(file, "it must start with frontmatter that contains `_template:`");
    };
    let entries = yaml::parse_mapping(fm).or_else(|e| fail(file, format!("line {}: {}", e.line + 2, e.message)))?;
    let Some(h) = entries.iter().find(|e| e.key == "_template") else {
        return fail(file, "the frontmatter has no `_template:`");
    };
    let mut t = Table::new(file, "_template", &h.value)?;
    let doc_type = match t.one_of("type", "a lowercase name", slug)? {
        Some(x) => x,
        None => return fail(file, "`_template.type` must be set"),
    };
    let mut l = t.sub("lint")?;
    let level = "off, warn or error";
    let (session, working, canonical) = (
        l.one_of("session", level, LintLevel::parse)?.unwrap_or(LintLevel::Off),
        l.one_of("working", level, LintLevel::parse)?.unwrap_or(LintLevel::Warn),
        l.one_of("canonical", level, LintLevel::parse)?.unwrap_or(LintLevel::Error),
    );
    let enforce_for_roles = l.list("enforce_for_roles")?.into_iter().collect();
    l.done()?;
    let mut k = t.sub("checks")?;
    let spec = TemplateSpec {
        doc_type,
        schema_version: t.num("schema_version")?.unwrap_or(1).max(1) as u32,
        session,
        working,
        canonical,
        enforce_for_roles,
        required_frontmatter: k.list("required_frontmatter")?,
        required_headings: k.list("required_headings")?,
        min_refs: k.num("min_refs")?.unwrap_or(0) as usize,
        grace_active: false,
    };
    k.done()?;
    let days = "a number of days such as 30d";
    let out = Template {
        spec,
        description: t.text("description")?.unwrap_or_default(),
        default_path: t.text("default_path")?,
        default_domain_path: t.text("default_domain_path")?,
        grace_days: t.one_of("previous_version_grace", days, time::parse_days)?.unwrap_or(0),
        released: t.one_of("released", "a date such as 2026-12-31", |s| time::is_date(s).then(|| s.to_owned()))?,
        text: {
            // Drop the header, and the comment lines above it that describe it.
            let lines: Vec<&str> = fm.lines().collect();
            let mut start = h.lines.start;
            while start > 0 && lines[start - 1].trim_start().starts_with('#') {
                start -= 1;
            }
            let kept: Vec<&str> = lines[..start].iter().chain(&lines[h.lines.end..]).copied().filter(|l| !l.starts_with('#')).collect();
            format!("---\n{}\n---\n{body}", kept.join("\n"))
        },
        source: source.clone(),
    };
    t.done()?;
    Ok(out)
}

impl Template {
    /// The lint rules at `now`. Without a release date the grace period stays open.
    pub fn spec_at(&self, now: Timestamp) -> TemplateSpec {
        let until = self.released.as_ref().and_then(|d| Timestamp::parse(&format!("{d}T00:00:00Z"))).map(|t| t.plus_days(self.grace_days));
        let mut s = self.spec.clone();
        s.grace_active = self.grace_days > 0 && until.is_none_or(|t| now < t);
        s
    }
}
