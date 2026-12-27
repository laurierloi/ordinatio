#![allow(dead_code)]
use ordinatio_core::*;
use ordinatio_parser::*;

pub struct Rng(pub u64);
impl Rng {
    pub fn step(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.step() % n as u64) as usize
    }
    pub fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len())]
    }
}

pub fn prefix_map() -> PrefixMap {
    PrefixMap {
        prefixes: [("scr", "s#"), ("prov", "p#"), ("bb", "b#")].map(|(a, b)| (a.into(), b.into())).into(),
        link_predicate: "scr:references".into(),
        refs_predicate: "scr:references".into(),
        derived_from_predicate: "prov:wasDerivedFrom".into(),
        superseded_by_predicate: "scr:supersededBy".into(),
        literal_properties: vec![LiteralProperty { key: "stage".into(), predicate: "bb:status".into(), datatype: "xsd:string".into() }],
    }
}

pub fn rules() -> Vec<PathRule> {
    vec![
        PathRule { glob: "project/*/tasks/**".into(), tier: Some(Tier::Working), doc_type: Some("task".into()), ..Default::default() },
        PathRule {
            glob: "inbox/mobile/**".into(),
            tier: Some(Tier::Session),
            visibility: Some(Visibility::Private),
            source_trust: Some(SourceTrust::UntrustedExternal),
            ttl_days: Some(14),
            ..Default::default()
        },
    ]
}

pub fn defaults() -> DomainDefaults {
    DomainDefaults { doc_type: "note".into(), tier: Tier::Working, visibility: Visibility::Shared, model_policy: ModelPolicy::LocalOnly }
}

pub fn heal_as(raw: &[u8], path: &str, kind: PrincipalKind, existing: Option<&Uri>) -> Result<HealResult, HealError> {
    auto_heal(
        raw,
        &HealContext {
            path,
            display_path: None,
            domain: "acme",
            project: None,
            caller_id: "user:jf",
            caller_kind: kind,
            existing_uri: existing,
            path_rules: &rules(),
            prefix_map: &prefix_map(),
            defaults: &defaults(),
            default_session_ttl_days: 14,
            minted_ulid: Ulid::from_parts(1_798_070_400_000, 42),
        },
    )
}

pub fn heal(raw: &str, path: &str) -> Result<HealResult, HealError> {
    heal_as(raw.as_bytes(), path, PrincipalKind::Human, None)
}
