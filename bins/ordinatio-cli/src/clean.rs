//! The environment of programs that `ord` starts for an agent or for an action.
//!
//! A person's environment holds passwords and tokens for everything they use. So a program
//! gets a short list of harmless variables, and others only by name. This is no wall: it can
//! still read files that the person's account can read. For that, run it in a container, as in
//! `deploy/agent/`.

use std::process::Command;

const KEEP: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "LANG",
    "LANGUAGE",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    // How to reach the network from here.
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    // Windows starts hardly anything without these.
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "WINDIR",
    // Which instance `ord` works on.
    "ORDINATIO_DATA",
    "ORD_CTX",
];

/// Clears the environment, except for the list above and what is named in `more`.
pub fn clean(c: &mut Command, more: &[impl AsRef<str>]) {
    c.env_clear();
    for (k, v) in std::env::vars_os() {
        let Some(name) = k.to_str() else { continue };
        // Names of variables have no capitals of their own on Windows.
        let is = |x: &str| if cfg!(windows) { x.eq_ignore_ascii_case(name) } else { x == name };
        if KEEP.iter().any(|x| is(x)) || name.starts_with("LC_") || more.iter().any(|x| is(x.as_ref())) {
            c.env(&k, v);
        }
    }
}

/// What to say when a program failed that may have missed a variable.
pub const HINT: &str = "It gets only a few variables of your environment. Name others with --env <NAME>.";
