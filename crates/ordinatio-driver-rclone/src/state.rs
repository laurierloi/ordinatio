//! What this machine remembers between exchanges.

use ordinatio_core::json_struct;

json_struct! {
    /// A file as it was when this machine and the remote last agreed on it.
    pub struct Seen {
        pub path: String,
        pub sha256: String,
        /// Empty after sending, if the storage does not tell hashes. The next exchange
        /// then reads the file back.
        pub mark: Option<String>,
    }
}

json_struct! {
    pub struct StateJson {
        pub remote: String,
        pub files: Vec<Seen>,
        pub journals: Vec<Seen>,
    }
}
