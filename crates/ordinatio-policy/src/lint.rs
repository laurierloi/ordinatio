//! Template checks that get stricter as a document matures (FR-16, T3-07).

use ordinatio_core::json::Json;
use ordinatio_core::{ErrorPayload, Tier, str_enum};
use ordinatio_parser::ParsedDocument;
use std::collections::BTreeSet;

str_enum! { pub enum LintLevel { Off = "off", Warn = "warn", Error = "error" } }

/// The `_template:` header, as read by configuration.
#[derive(Clone, Debug)]
pub struct TemplateSpec {
    pub doc_type: String,
    pub schema_version: u32,
    pub session: LintLevel,
    pub working: LintLevel,
    pub canonical: LintLevel,
    pub enforce_for_roles: BTreeSet<String>,
    pub required_frontmatter: Vec<String>,
    /// With their `#` marks, for example `## Summary`.
    pub required_headings: Vec<String>,
    pub min_refs: usize,
    /// Whether `previous_version_grace` is still running. The caller has the clock.
    pub grace_active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintFinding {
    pub code: &'static str,
    pub message: String,
    pub fix: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintReport {
    /// The level that applied. Findings block the save only at `Error`.
    pub level: LintLevel,
    pub findings: Vec<LintFinding>,
}

impl LintReport {
    pub fn blocks(&self) -> bool {
        self.level == LintLevel::Error && !self.findings.is_empty()
    }

    pub fn payload(&self, path: &str) -> ErrorPayload {
        let join = |f: fn(&LintFinding) -> &str| self.findings.iter().map(|x| format!("- [ ] {}", f(x))).collect::<Vec<_>>().join("\n");
        ErrorPayload::new("LintFailed", format!("`{path}` does not meet the requirements of its template."), join(|x| &x.message), join(|x| &x.fix))
            .with_details(Json::Arr(self.findings.iter().map(|f| Json::Str(f.code.into())).collect()))
    }
}

/// Checks `doc` as if it were at `tier`, which is the target tier for a promotion.
pub fn lint(doc: &ParsedDocument, tier: Tier, roles: &BTreeSet<String>, t: &TemplateSpec) -> LintReport {
    let enforced = !t.enforce_for_roles.is_disjoint(roles);
    let mut level = match tier {
        Tier::Session => t.session,
        Tier::Working => t.working,
        Tier::Canonical => t.canonical,
    };
    // `lint: ignore` never applies to canonical text or enforced deliverables.
    if doc.frontmatter.lint_ignore && tier != Tier::Canonical {
        level = LintLevel::Off;
    }
    if enforced {
        level = LintLevel::Error;
    }
    if level == LintLevel::Off {
        return LintReport { level, findings: Vec::new() };
    }
    let mut findings = Vec::new();
    let mut add = |code, message: String, fix: String| findings.push(LintFinding { code, message, fix });
    for k in &t.required_frontmatter {
        if !doc.present_keys.contains(k) {
            add("MissingField", format!("The frontmatter has no `{k}`."), format!("Add `{k}:` with a value"));
        }
    }
    for h in &t.required_headings {
        if !doc.headings.contains(h) {
            add("MissingHeading", format!("The heading `{h}` is missing."), format!("Add the heading `{h}`"));
        }
    }
    let refs = doc.frontmatter.refs.len();
    if refs < t.min_refs {
        add("TooFewRefs", format!("It has {refs} of at least {} references.", t.min_refs), "Add scr:// addresses under `refs:`".into());
    }
    let version = doc.frontmatter.template_version;
    if let Some(v) = version.filter(|&v| v < t.schema_version) {
        if t.grace_active {
            level = level.min(LintLevel::Warn);
        }
        // Being old is not a fault by itself, so it is only reported with a cause.
        if t.grace_active || !findings.is_empty() {
            findings.push(LintFinding {
                code: "LegacyTemplateVersion",
                message: format!("It uses version {v} of the `{}` template; the current one is {}.", t.doc_type, t.schema_version),
                fix: format!("ord migrate-docs --template {} --to {} --apply-as-proposals", t.doc_type, t.schema_version),
            });
        }
    }
    LintReport { level, findings }
}
