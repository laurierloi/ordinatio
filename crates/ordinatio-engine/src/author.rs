//! Help for writing documents: templates, link clean-up and previews.

use crate::*;
use ordinatio_parser::normalize_target;

/// A file-name form of a title: `Fix the login!` becomes `fix-the-login`.
pub fn slugify(title: &str) -> String {
    let mut out = String::new();
    for c in nfc::nfc_lower(title).chars() {
        if c.is_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let s: String = out.trim_end_matches('-').chars().take(60).collect();
    let s = s.trim_end_matches('-');
    if s.is_empty() { "untitled".into() } else { s.into() }
}

#[derive(Debug)]
pub struct NewDocument {
    pub path: String,
    pub text: String,
}

impl<B: Backend> Engine<B> {
    /// Fills a template in. Nothing is stored.
    pub fn from_template(&self, doc_type: &str, title: &str, domain: &str, project: Option<&str>) -> CpResult<NewDocument> {
        let Some(t) = self.cfg.templates.get(doc_type) else {
            return Err(unprocessable(
                "UnknownTemplate",
                format!("There is no template for `{doc_type}`."),
                "Templates are in the `templates/` folder.",
                format!("Use one of: {}", self.cfg.templates.keys().cloned().collect::<Vec<_>>().join(", ")),
            ));
        };
        if !self.cfg.domains.contains_key(domain) {
            return Err(unprocessable(
                "UnknownDomain",
                format!("There is no domain called `{domain}`."),
                "Domains are in the `domains/` folder.",
                format!("Use one of: {}", self.cfg.domains.keys().cloned().collect::<Vec<_>>().join(", ")),
            ));
        }
        if let Some(p) = project.filter(|p| !uri::is_slug(p)) {
            return Err(unprocessable(
                "InvalidProject",
                format!("`{p}` is not a valid project name."),
                "Project names use lowercase letters, digits, `-` and `_`.",
                format!("Use `{}`", slugify(p)),
            ));
        }
        let slug = slugify(title);
        let general = &self.cfg.default_unscoped_project;
        let path = match (project, &t.default_domain_path, &t.default_path) {
            (Some(p), _, Some(d)) => d.replace("{{project}}", p),
            (None, Some(d), _) | (Some(_), Some(d), None) => d.clone(),
            (None, None, Some(d)) => d.replace("{{project}}", general),
            (_, None, None) => format!("{doc_type}/{{{{slug}}}}.md"),
        }
        .replace("{{slug}}", &slug);
        let today = self.now().to_string()[..10].to_owned();
        let mut out = String::new();
        let mut fences = 0;
        for line in t.text.split_inclusive('\n') {
            if line.trim_end() == "---" {
                fences += 1;
            }
            let bare = line.trim_end();
            // A project line without a project is dropped, not filled with nonsense.
            if fences == 1 && project.is_none() && bare.contains("{{project}}") {
                continue;
            }
            let title_text = if fences == 1 { title.replace('\\', "\\\\").replace('"', "\\\"").replace(['\n', '\r', '\t'], " ") } else { title.to_owned() };
            out.push_str(
                &line
                    .replace("{{domain}}", domain)
                    .replace("{{project}}", project.unwrap_or(general))
                    .replace("{{slug}}", &slug)
                    .replace("{{date}}", &today)
                    .replace("{{title}}", &title_text),
            );
        }
        Ok(NewDocument { path, text: out })
    }

    /// Rewrites unambiguous `[[Title]]` links in a body to stable addresses (T3-03).
    /// Returns the new text and the links that were left, with the reason.
    pub fn normalize_links(&self, ctx: &CallerContext, text: &str) -> CpResult<(String, Vec<String>)> {
        let at = commit::body_start(text);
        let (head, body) = text.split_at(at);
        let mut out = String::from(head);
        let mut left = Vec::new();
        let mut last = 0;
        for l in ordinatio_parser::wikilink_spans(body) {
            let c = self.store.candidates(ctx, &normalize_target(&l.target), self.now()).map_err(store_error)?;
            match &c[..] {
                [d] => {
                    out.push_str(&body[last..l.range.start]);
                    let shown = l.label.unwrap_or_else(|| l.target.clone());
                    let pre = l.predicate.map(|p| format!("{p}::")).unwrap_or_default();
                    out.push_str(&format!("[[{pre}{}|{shown}]]", d.uri));
                    last = l.range.end;
                }
                [] => left.push(format!("[[{}]]: no document has this title", l.target)),
                _ => left.push(format!("[[{}]]: {} documents have this title", l.target, c.len())),
            }
        }
        out.push_str(&body[last..]);
        Ok((out, left))
    }
}
