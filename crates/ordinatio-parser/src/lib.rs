//! Markdown and frontmatter processing for Ordinatio.
//!
//! Every function is pure: bytes in, values out, with time and randomness passed
//! in by the caller (INV-02).

pub mod conditional;
mod extract;
mod glob;
mod heal;
pub mod ignore;
mod markdown;
pub mod yaml;

pub use extract::{BodyLink, WikilinkSpan, wikilink_spans};
pub use glob::{PathRule, glob_match};
pub use heal::*;
