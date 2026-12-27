//! Command-line parsing: flags, options with a value, and positional arguments.

use ordinatio_core::ErrorPayload;

pub struct Args {
    pub positional: Vec<String>,
    options: Vec<(String, Option<String>)>,
    /// Everything after a lone `--`.
    pub rest: Vec<String>,
}

pub fn usage(what: impl Into<String>, fix: impl Into<String>) -> Box<ErrorPayload> {
    ErrorPayload::new("Usage", what, "The command line could not be understood.", fix).boxed()
}

impl Args {
    /// `valued` lists the options that take a value; `flags` lists those that do not.
    pub fn parse(raw: &[String], valued: &[&str], flags: &[&str]) -> Result<Self, Box<ErrorPayload>> {
        let mut a = Args { positional: vec![], options: vec![], rest: vec![] };
        let mut it = raw.iter();
        while let Some(x) = it.next() {
            if x == "--" {
                a.rest = it.cloned().collect();
                break;
            }
            let Some(o) = x.strip_prefix("--") else {
                a.positional.push(x.clone());
                continue;
            };
            let (name, value) = o.split_once('=').map_or((o, None), |(n, v)| (n, Some(v.to_owned())));
            if flags.contains(&name) && value.is_none() {
                a.options.push((name.into(), None));
            } else if valued.contains(&name) {
                let v = match value {
                    Some(v) => v,
                    None => it.next().cloned().ok_or_else(|| usage(format!("--{name} needs a value."), format!("--{name} <value>")))?,
                };
                a.options.push((name.into(), Some(v)));
            } else {
                return Err(usage(format!("The option --{name} is not known here."), "ord help"));
            }
        }
        Ok(a)
    }
    pub fn flag(&self, n: &str) -> bool {
        self.options.iter().any(|(k, v)| k == n && v.is_none())
    }
    pub fn get(&self, n: &str) -> Option<&str> {
        self.options.iter().rev().find(|(k, _)| k == n).and_then(|(_, v)| v.as_deref())
    }
    pub fn all(&self, n: &str) -> Vec<&str> {
        self.options.iter().filter(|(k, _)| k == n).filter_map(|(_, v)| v.as_deref()).collect()
    }
    pub fn need(&self, i: usize, name: &str) -> Result<&str, Box<ErrorPayload>> {
        self.positional.get(i).map(String::as_str).ok_or_else(|| usage(format!("<{name}> is missing."), "ord help"))
    }
    pub fn at_most(&self, n: usize) -> Result<(), Box<ErrorPayload>> {
        match self.positional.get(n) {
            Some(x) => Err(usage(format!("`{x}` is one argument too many."), "Put names with spaces in quotes")),
            None => Ok(()),
        }
    }
}
