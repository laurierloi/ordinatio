//! Storage for Ordinatio: blobs, metadata and, for synced folders, the journal.

pub mod blob;
pub mod fold;
#[cfg(feature = "postgres")]
pub mod iam;
pub mod journal;
#[cfg(feature = "postgres")]
pub mod postgres;
pub mod sqlite;
pub mod traits;
#[cfg(feature = "postgres")]
pub mod work;

pub use blob::LocalBlobs;
pub use journal::{AliasRecord, Decided, Decision, FeedbackRecord, Journal, JournalRecord, TombstoneRecord, UpsertRecord, displaced, owns_tag, split_tag};
#[cfg(feature = "postgres")]
pub use postgres::PostgresStore;
pub use sqlite::{Derive, MirrorEntry, SqliteStore, expire_event};
pub use traits::*;
