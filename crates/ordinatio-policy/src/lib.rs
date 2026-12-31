//! Who may do what, and what may be stored. Pure decisions, no I/O.

pub mod access;
pub mod capability;
pub mod delegation;
pub mod hidden;
pub mod lint;
pub mod scan;

pub use access::{Action, Denial, MetadataChange, authorize, check_metadata_change, check_promotion, may_publish, may_see_raw, may_share};
pub use capability::{CapabilityError, agent_may_hold, parse_capability, unusual_for_agent};
pub use delegation::{DelegationError, delegate};
pub use hidden::{Hidden, HiddenKind, find_encoding, find_hidden, find_hidden_early, find_hidden_in_name, find_hidden_in_other, is_known_binary, reveal};
pub use lint::{LintFinding, LintLevel, LintReport, TemplateSpec, lint};
pub use scan::{Finding, scan_secret_bytes, scan_secrets};
