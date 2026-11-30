//! Which hosts the crawler may contact.
//!
//! Default: the *sites* of the seed URLs (`app.example.com` → `example.com`, so
//! `static.example.com` and `api.example.com` are in), plus anything passed with
//! `--scope`. Everything else is skipped and counted, never fetched.
//!
//! Exact mode (`--exact-hosts`): only the seeds' hosts and the `--scope` hosts
//! themselves, for programs whose scope lists hosts rather than `*.example.com`.
//!
//! Rules mode (`--scope-file`): a program scope with roots plus include/exclude
//! rules (exact hosts, `*.suffix`, globs). Exclusions always win. This mirrors how
//! bug-bounty programs commonly describe their scopes.

use std::collections::HashSet;
use std::net::IpAddr;

use regex::Regex;
use serde::Deserialize;
use url::Url;

/// A program scope. Hosts are compared lowercase, without a trailing dot.
///
/// A host is allowed when it matches no exclude rule, is a root or below one (when
/// `roots` is not empty), and, if `require_include`, matches an include rule.
/// `*_suffixes` match names strictly below the suffix (`*.example.com`); globs use
/// shell syntax (`*`, `?`, `[…]`) on the whole host.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScopeRules {
    pub roots: Vec<String>,
    pub include_exact: Vec<String>,
    pub include_suffixes: Vec<String>,
    pub include_globs: Vec<String>,
    pub exclude_exact: Vec<String>,
    pub exclude_suffixes: Vec<String>,
    pub exclude_globs: Vec<String>,
    pub require_include: bool,
}

#[derive(Debug, Clone)]
struct Compiled {
    roots: Vec<String>,
    include_exact: HashSet<String>,
    include_suffixes: HashSet<String>,
    include_globs: Vec<Regex>,
    exclude_exact: HashSet<String>,
    exclude_suffixes: HashSet<String>,
    exclude_globs: Vec<Regex>,
    require_include: bool,
}

fn norm(h: &str) -> String {
    h.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Shell glob → anchored regex (`*` any run of characters including dots).
fn glob(g: &str) -> Result<Regex, String> {
    let mut rx = String::from("^");
    let g = norm(g);
    let mut chars = g.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => rx.push_str(".*"),
            '?' => rx.push('.'),
            '[' => {
                rx.push('[');
                if chars.peek() == Some(&'!') {
                    chars.next();
                    rx.push('^');
                }
                for c in chars.by_ref() {
                    if c == ']' {
                        break;
                    }
                    if c == '\\' || c == '^' {
                        rx.push('\\');
                    }
                    rx.push(c);
                }
                rx.push(']');
            }
            c => rx.push_str(&regex::escape(&c.to_string())),
        }
    }
    rx.push('$');
    Regex::new(&rx).map_err(|e| format!("scope glob {g}: {e}"))
}

/// Parent domains of a host, nearest first: `a.b.c` → `b.c`, `c`.
fn parents(host: &str) -> impl Iterator<Item = &str> {
    host.match_indices('.').map(move |(i, _)| &host[i + 1..])
}

impl Compiled {
    fn new(r: &ScopeRules) -> Result<Self, String> {
        let set = |v: &[String]| v.iter().map(|h| norm(h)).filter(|h| !h.is_empty()).collect::<HashSet<_>>();
        let globs = |v: &[String]| v.iter().map(|g| glob(g)).collect::<Result<Vec<_>, _>>();
        Ok(Compiled {
            roots: r.roots.iter().map(|h| norm(h)).filter(|h| !h.is_empty()).collect(),
            include_exact: set(&r.include_exact),
            include_suffixes: set(&r.include_suffixes),
            include_globs: globs(&r.include_globs)?,
            exclude_exact: set(&r.exclude_exact),
            exclude_suffixes: set(&r.exclude_suffixes),
            exclude_globs: globs(&r.exclude_globs)?,
            require_include: r.require_include,
        })
    }

    fn allows(&self, host: &str) -> bool {
        let host = norm(host);
        if self.exclude_exact.contains(&host)
            || parents(&host).any(|p| self.exclude_suffixes.contains(p))
            || self.exclude_globs.iter().any(|g| g.is_match(&host))
        {
            return false;
        }
        if !self.roots.is_empty() && !self.roots.iter().any(|r| host == *r || host.ends_with(&format!(".{r}"))) {
            return false;
        }
        !self.require_include
            || self.include_exact.contains(&host)
            || parents(&host).any(|p| self.include_suffixes.contains(p))
            || self.include_globs.iter().any(|g| g.is_match(&host))
    }
}

/// Second-level labels under country TLDs that act as public suffixes (`co.uk`).
const CC_SECOND_LEVEL: &[&str] = &["co", "com", "net", "org", "gov", "edu", "ac", "ltd", "plc", "ne", "or", "go", "gob", "nic"];

#[derive(Debug, Clone)]
pub struct Scope {
    any: bool,
    exact: bool,
    sites: HashSet<String>,
    rules: Option<Compiled>,
}

/// Approximate registrable domain. Good enough for scoping; a PSL lookup can replace it.
pub fn site(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() || host.starts_with('[') {
        return host;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return host;
    }
    let keep = if labels[n - 1].len() == 2 && CC_SECOND_LEVEL.contains(&labels[n - 2]) { 3 } else { 2 };
    labels[n.saturating_sub(keep)..].join(".")
}

impl Scope {
    pub fn new(seeds: &[Url], extra: &[String], any: bool) -> Self {
        Self::build(seeds, extra, any, false)
    }

    /// Only these exact hosts (no other hosts of the same site).
    pub fn exact(seeds: &[Url], extra: &[String]) -> Self {
        Self::build(seeds, extra, false, true)
    }

    /// A program scope: only `rules` decide.
    pub fn rules(rules: &ScopeRules) -> Result<Self, String> {
        Ok(Scope { any: false, exact: false, sites: HashSet::new(), rules: Some(Compiled::new(rules)?) })
    }

    fn build(seeds: &[Url], extra: &[String], any: bool, exact: bool) -> Self {
        let key = |h: &str| if exact { h.trim_end_matches('.').to_ascii_lowercase() } else { site(h) };
        let mut sites: HashSet<String> = seeds.iter().filter_map(|u| u.host_str()).map(key).collect();
        for e in extra {
            let host = Url::parse(e).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_else(|| e.clone());
            sites.insert(key(&host));
        }
        Scope { any, exact, sites, rules: None }
    }

    pub fn allows(&self, u: &Url) -> bool {
        if !matches!(u.scheme(), "http" | "https") {
            return false;
        }
        if let Some(r) = &self.rules {
            return u.host_str().is_some_and(|h| r.allows(h));
        }
        let key = |h: &str| if self.exact { h.trim_end_matches('.').to_ascii_lowercase() } else { site(h) };
        self.any || u.host_str().is_some_and(|h| self.sites.contains(&key(h)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites() {
        assert_eq!(site("app.example.com"), "example.com");
        assert_eq!(site("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(site("127.0.0.1"), "127.0.0.1");
        assert_eq!(site("localhost"), "localhost");
    }

    #[test]
    fn scope_rules() {
        let s = Scope::new(&[Url::parse("https://app.example.com/").unwrap()], &["cdn.example.net".into()], false);
        assert!(s.allows(&Url::parse("https://static.example.com/a.js").unwrap()));
        assert!(s.allows(&Url::parse("https://x.example.net/a.js").unwrap()));
        assert!(!s.allows(&Url::parse("https://evil.com/a.js").unwrap()));
        assert!(!s.allows(&Url::parse("file:///etc/passwd").unwrap()));
    }

    #[test]
    fn program_rules() {
        let rules: ScopeRules = serde_json::from_str(r#"{
            "roots": ["example.com"],
            "include_exact": ["example.com", "app.example.com"],
            "include_suffixes": ["cdn.example.com"],
            "include_globs": ["api-*.example.com"],
            "exclude_exact": ["admin.example.com"],
            "exclude_suffixes": ["internal.example.com"],
            "exclude_globs": ["*staging*"],
            "require_include": true
        }"#).unwrap();
        let s = Scope::rules(&rules).unwrap();
        let ok = |u: &str| s.allows(&Url::parse(u).unwrap());
        assert!(ok("https://example.com/"));
        assert!(ok("https://APP.example.com./a.js"));
        assert!(ok("https://x.cdn.example.com/a.js"));
        assert!(ok("https://api-eu.example.com/"));
        assert!(!ok("https://cdn.example.com/"), "*.cdn.example.com is strictly below");
        assert!(!ok("https://admin.example.com/"));
        assert!(!ok("https://a.internal.example.com/"));
        assert!(!ok("https://api-staging.example.com/"), "exclusions win");
        assert!(!ok("https://docs.example.com/"), "not included");
        assert!(!ok("https://evil.com/"));
        // Without require_include: everything under the roots minus exclusions.
        let open: ScopeRules = serde_json::from_str(r#"{"roots": ["example.com"], "exclude_globs": ["*.dev.example.com"]}"#).unwrap();
        let s = Scope::rules(&open).unwrap();
        assert!(s.allows(&Url::parse("https://docs.example.com/").unwrap()));
        assert!(!s.allows(&Url::parse("https://a.dev.example.com/").unwrap()));
        assert!(!s.allows(&Url::parse("https://example.org/").unwrap()));
        assert!(serde_json::from_str::<ScopeRules>(r#"{"rots": []}"#).is_err(), "typos are errors");
    }

    #[test]
    fn exact_hosts() {
        let s = Scope::exact(&[Url::parse("https://app.example.com/").unwrap()], &["tools.example.com".into()]);
        assert!(s.allows(&Url::parse("https://app.example.com/a.js").unwrap()));
        assert!(s.allows(&Url::parse("https://tools.example.com/a.js").unwrap()));
        assert!(!s.allows(&Url::parse("https://docs.example.com/a.js").unwrap()));
        assert!(!s.allows(&Url::parse("https://example.com/").unwrap()));
    }
}
