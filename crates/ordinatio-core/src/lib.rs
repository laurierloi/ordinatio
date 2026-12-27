//! Domain model for Ordinatio. This crate performs no I/O and reads no clock (INV-02).

pub mod base64;
pub mod error;
pub mod json;
pub mod model;
pub mod nfc;
mod nfc_tables;
pub mod path;
pub mod sha256;
pub mod time;
pub mod uri;

pub use error::ErrorPayload;
pub use model::*;
pub use path::{PathError, PathErrorKind, PathValidator, ValidPath};
pub use time::Timestamp;
pub use uri::{Ulid, Uri};
