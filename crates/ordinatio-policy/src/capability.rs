//! Reading capability names from configuration, and the fixed ceiling for agents.

use ordinatio_core::{Capability, ErrorPayload};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapabilityError {
    /// The retired `vault:` prefix. There is no alias for it (section 1.2).
    UnknownPrefix {
        found: String,
        replacement: String,
    },
    Unknown {
        found: String,
    },
}

pub fn parse_capability(s: &str) -> Result<Capability, CapabilityError> {
    if let Some(c) = Capability::parse(s) {
        return Ok(c);
    }
    Err(match s.strip_prefix("vault:") {
        Some(rest) => CapabilityError::UnknownPrefix { found: s.to_owned(), replacement: format!("doc:{rest}") },
        None => CapabilityError::Unknown { found: s.to_owned() },
    })
}

impl CapabilityError {
    pub fn payload(&self) -> ErrorPayload {
        let what = |f: &str| format!("The capability `{f}` does not exist.");
        match self {
            Self::UnknownPrefix { found, replacement } => ErrorPayload::new(
                "UnknownCapabilityPrefix",
                what(found),
                "The `vault:` prefix was replaced by `doc:`.",
                if Capability::parse(replacement).is_some() {
                    format!("Replace `{found}` with `{replacement}`")
                } else {
                    format!("Replace `{found}` with a `doc:` capability; `{replacement}` does not exist either")
                },
            ),
            Self::Unknown { found } => ErrorPayload::new(
                "UnknownCapability",
                what(found),
                "Only the built-in capabilities can be granted.",
                format!("Use one of: {}", Capability::ALL.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", ")),
            ),
        }
    }
}

/// Agents never administer the system or promote to canonical, whatever they are
/// granted (INV-08).
pub fn agent_may_hold(c: Capability) -> bool {
    use Capability::*;
    !matches!(c, AdminSlices | AdminIam | AdminProviders | AdminAudit | DocPromoteCanonical)
}

/// Rights that no usual agent has (section 7.3). They can be given on purpose, but the
/// checks of the configuration point them out.
pub fn unusual_for_agent(c: Capability) -> bool {
    use Capability::*;
    matches!(c, DocReadRaw | DocDeleteSoft | DocDeleteHard | DocChangeVisibility | DocExport | ConnectorExport)
}
