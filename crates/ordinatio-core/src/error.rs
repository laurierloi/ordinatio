//! The single error shape behind every 403, 409, 422, CLI error and sidecar (T4-10, NFR-09).

use crate::json::Json;
use crate::json_struct;

json_struct! {
    pub struct ErrorPayload {
        pub code: String,
        pub what: String,
        pub why: String,
        pub fix_command: String,
        pub docs_uri: Option<String>,
        pub details: Option<Json>,
    }
}

impl ErrorPayload {
    pub fn new(code: impl Into<String>, what: impl Into<String>, why: impl Into<String>, fix: impl Into<String>) -> Self {
        Self { code: code.into(), what: what.into(), why: why.into(), fix_command: fix.into(), docs_uri: None, details: None }
    }

    pub fn boxed(self) -> Box<Self> {
        Box::new(self)
    }

    pub fn with_details(mut self, details: Json) -> Self {
        self.details = Some(details);
        self
    }

    /// The one answer given for any path or URI the caller may not see (INV-07).
    /// It carries no input-dependent detail, so probes learn nothing from it.
    pub fn conflict_or_denied() -> Self {
        Self::new(
            "PathConflictOrDenied",
            "This path or document is not available to you.",
            "It may already be in use, or you may not have access. The system does not say which.",
            "Choose a different path, or ask a domain maintainer for access",
        )
    }

    /// Body of an `_errors/<file>.err.md` sidecar.
    pub fn to_error_sidecar(&self) -> String {
        format!("<!-- ordinatio:sidecar kind=error code={} -->\n{}", self.code, self.sections())
    }

    /// Body of a `<file>.conflict.<author>.md` sidecar.
    pub fn to_conflict_sidecar(&self, base_version: &str, remote_version: &str) -> String {
        format!("<!-- ordinatio:sidecar kind=conflict base_version={base_version} remote_version={remote_version} -->\n{}", self.sections())
    }

    fn sections(&self) -> String {
        format!("## What happened\n{}\n\n## Why\n{}\n\n## How to fix\n{}\n", self.what, self.why, self.fix_command)
    }
}

impl std::fmt::Display for ErrorPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {} {}", self.code, self.what, self.why)
    }
}
impl std::error::Error for ErrorPayload {}
