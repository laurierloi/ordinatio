//! The team server of Ordinatio.
//!
//! It speaks plain HTTP and belongs behind a proxy that adds TLS. Cryptography and
//! outgoing HTTPS come from the system's OpenSSL and libcurl.

pub mod api;
pub mod http;
pub mod limits;
pub mod login;
pub mod metrics;
pub mod people;
pub mod run;
pub mod token;
