//! Third-party library identity, version and known advisories.
//!
//! Evidence:
//! 1. **Fingerprints**: string literals that occur in a library's own published builds and in
//!    no other listed library's builds, computed by `tools/libfp/build.py` from npm packages and
//!    embedded from `data/libfp.json`. A library is present when enough of its anchors occur.
//! 2. **Version**: a version-shaped literal assigned to a name the library uses for its version
//!    (`VERSION`, `version`, …, learned from its builds), nearest to that library's anchors;
//!    or the version in its banner comment; or an AST version constant (`jQuery.fn.jquery`,
//!    AngularJS's `{full, codeName}`).
//! 3. **Banners** also identify a library on their own, but only the name a banner *starts*
//!    with counts ("Lodash … Based on Underscore.js 1.8.3" is lodash), and a build file name in
//!    the banner (`react-dom.production.min.js`) names the package.
//!
//! The advisory table is a small built-in seed; OSV (online or an offline export) replaces it.

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use jsintel_core::Library;
use oxc_ast::ast::{Expression, ObjectExpression, ObjectPropertyKind, Program};
use oxc_ast_visit::{Visit, walk};
use regex::Regex;
use serde::Deserialize;

use crate::bindings::Bindings;
use crate::tpl::unwrap;

/// Our library name → npm package name, for OSV queries. Names are npm names already; older
/// saved runs used "angularjs".
pub fn npm_name(name: &str) -> &str {
    match name {
        "angularjs" => "angular",
        "socket.io" => "socket.io-client",
        n => n,
    }
}

/// Advisories OSV can't express (end of life).
pub fn eol_note(name: &str) -> Option<&'static str> {
    matches!(name, "angularjs" | "angular").then_some("AngularJS 1.x is end-of-life: no security fixes since January 2022")
}

#[derive(Deserialize)]
struct Fingerprint {
    anchors: Vec<String>,
    min_hits: usize,
    version_keys: Vec<String>,
    /// The builder checked on this library's training builds that the version-shaped literal
    /// nearest to its anchors is its version.
    #[serde(default)]
    version_nearest: bool,
    /// Farthest a version literal sat from the anchors in the training builds (with margin).
    #[serde(default = "default_distance")]
    version_max_distance: usize,
    /// Words that introduce this library's version in its own comments or messages
    /// ("tinymce version", "hls.js version", "showdown v"), learned from its training builds
    /// and unique to it among the listed libraries.
    #[serde(default)]
    version_phrases: Vec<String>,
}

fn default_distance() -> usize {
    50_000
}

#[derive(Deserialize)]
struct FingerprintFile {
    libraries: BTreeMap<String, Fingerprint>,
}

struct Db {
    names: Vec<String>,
    fps: Vec<Fingerprint>,
    ac: AhoCorasick,
    /// anchor pattern index → library index
    owner: Vec<usize>,
    /// anchor pattern index → is a bare identifier (`componentDidMount`)
    identifier: Vec<bool>,
    /// library index → has at least one message-like (non-identifier) anchor
    has_message: Vec<bool>,
    /// anchor pattern index → is a sentence (an actual message, several words)
    sentence: Vec<bool>,
    /// library index → has at least one sentence anchor
    has_sentence: Vec<bool>,
    /// version phrases (case-insensitive) and their library
    phrases: AhoCorasick,
    phrase_owner: Vec<usize>,
}

/// Web-platform vocabulary (CSS colour names, WebGL extension names, DOM members, lifecycle
/// names) is shared far beyond any one library; a library's own messages are not.
fn is_sentence(s: &str) -> bool {
    s.split_whitespace().filter(|w| w.chars().filter(|c| c.is_ascii_alphabetic()).count() >= 2).count() >= 3
}

/// Bare identifiers are API vocabulary that compatible libraries share (preact/react,
/// zepto/jquery); messages, URLs and punctuated strings are specific.
fn is_identifier(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_' || f == '$')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_' || x == '$')
}

static DB: LazyLock<Db> = LazyLock::new(|| {
    let file: FingerprintFile = serde_json::from_str(include_str!("../data/libfp.json")).expect("valid libfp.json");
    let (mut names, mut fps, mut patterns, mut owner) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut has_message = Vec::new();
    let mut has_sentence = Vec::new();
    for (i, (name, fp)) in file.libraries.into_iter().enumerate() {
        for a in &fp.anchors {
            patterns.push(a.clone());
            owner.push(i);
        }
        has_message.push(fp.anchors.iter().any(|a| !is_identifier(a)));
        has_sentence.push(fp.anchors.iter().any(|a| is_sentence(a)));
        names.push(name);
        fps.push(fp);
    }
    let identifier = patterns.iter().map(|p| is_identifier(p)).collect();
    let sentence = patterns.iter().map(|p| is_sentence(p)).collect();
    let ac = AhoCorasick::new(&patterns).expect("anchor automaton");
    let (mut ph, mut phrase_owner) = (Vec::new(), Vec::new());
    for (i, fp) in fps.iter().enumerate() {
        for p in &fp.version_phrases {
            ph.push(p.clone());
            phrase_owner.push(i);
        }
    }
    let phrases = AhoCorasick::builder().ascii_case_insensitive(true).build(&ph).expect("phrase automaton");
    Db { names, fps, ac, owner, identifier, has_message, sentence, has_sentence, phrases, phrase_owner }
});

/// Banner spellings → npm name.
const BANNER_NAMES: &[(&str, &str)] = &[
    ("jquery ui", "jquery-ui"),
    ("jquery-ui", "jquery-ui"),
    ("jquery migrate", "jquery-migrate"),
    ("jquery", "jquery"),
    ("react-dom", "react-dom"),
    ("reactdom", "react-dom"),
    ("react", "react"),
    ("angularjs", "angular"),
    ("vue.js", "vue"),
    ("vue", "vue"),
    ("bootstrap", "bootstrap"),
    ("lodash", "lodash"),
    ("moment.js", "moment"),
    ("moment-timezone", "moment-timezone"),
    ("moment", "moment"),
    ("handlebars", "handlebars"),
    ("dompurify", "dompurify"),
    ("underscore.js", "underscore"),
    ("underscore", "underscore"),
    ("backbone.js", "backbone"),
    ("backbone", "backbone"),
    ("knockout", "knockout"),
    ("chart.js", "chart.js"),
    ("socket.io", "socket.io-client"),
    ("axios", "axios"),
    ("select2", "select2"),
    ("sweetalert2", "sweetalert2"),
    ("swiper", "swiper"),
    ("video.js", "video.js"),
    ("leaflet", "leaflet"),
    ("three.js", "three"),
    ("tinymce", "tinymce"),
    ("hls.js", "hls.js"),
    ("plyr", "plyr"),
    ("prism", "prismjs"),
    ("datatables", "datatables.net"),
    ("jszip", "jszip"),
    ("clipboard.js", "clipboard"),
    ("sortable", "sortablejs"),
    ("popper", "@popperjs/core"),
    ("tippy.js", "tippy.js"),
    ("ua-parser-js", "ua-parser-js"),
    ("js cookie", "js-cookie"),
    ("showdown", "showdown"),
    ("quill", "quill"),
    ("luxon", "luxon"),
    ("papa parse", "papaparse"),
    ("htmx", "htmx.org"),
];

/// A banner names its library first: `/*! jQuery v3.4.1 |`, `/** @license React v16.14.0`,
/// `/*!\n * Bootstrap v5.3.3 (…)`. Only leading decoration may come before the name.
static BANNER: LazyLock<Regex> = LazyLock::new(|| {
    let names: Vec<String> = BANNER_NAMES.iter().map(|(n, _)| regex::escape(n)).collect();
    Regex::new(&format!(
        r"(?i)^[\s/*!@]*(?:license\s+)?({})(?:\s+JavaScript Library)?\s*(?:-\s*)?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)\b",
        names.join("|")
    ))
    .unwrap()
});

/// A copyright notice, licence line or URL: what makes a line comment part of a header.
static HEADER_MARK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\(c\)|©|copyright|licen[cs]e|https?://").unwrap());

/// A line comment is a banner only inside a header block:
/// it, or one of the next line comments (at most 8) that follow it with only whitespace in
/// between, has a copyright notice, licence line or URL. Underscore and Backbone write their
/// headers as `//` lines followed by a copyright line; code notes such as moment-timezone's
/// `// moment 2.8.1+` stand alone.
fn line_header(program: &Program, i: usize, src: &str) -> bool {
    let comments = &program.comments;
    let text = |k: usize| src.get(comments[k].span.start as usize..comments[k].span.end as usize).unwrap_or("");
    let mut k = i;
    loop {
        if HEADER_MARK.is_match(text(k)) {
            return true;
        }
        let next = k + 1;
        if next >= comments.len() || next - i > 8 || !comments[next].is_line() {
            return false;
        }
        let gap = src.get(comments[k].span.end as usize..comments[next].span.start as usize).unwrap_or("x");
        if !gap.trim().is_empty() {
            return false;
        }
        k = next;
    }
}

/// `react-dom.production.min.js` inside a banner names the package exactly.
static BANNER_FILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b([a-z][a-z0-9.-]*?)\.(?:production|development)(?:\.min)?\.js\b").unwrap());

/// Any version-shaped string literal.
static SEMVER_LIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["']v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)["']"#).unwrap());

/// What may follow a version phrase before the version: `: `, `- `, `v`, `version `; or comment
/// decoration and a URL up to an explicit "Version:" (" * http://chartjs.org/ * Version: 2.7.3").
static AFTER_PHRASE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?i-u)(?:[ \t]*[:-]?[ \t]*(?:version[ \t]+)?v?[ \t]?",
        r"|(?:[\s*:!/()-]+|[A-Za-z][A-Za-z0-9_.:/-]*){0,6}?\bversion\b[ \t]*:?[ \t]*v?)",
        r"([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?)\b"
    ))
    .unwrap()
});

/// A library's core: the densest run of its anchor positions (sorted), where neighbouring
/// anchors are at most `gap` apart. Stray anchors elsewhere in a bundle are left out.
fn core(positions: &[usize], gap: usize) -> Vec<usize> {
    let mut best: &[usize] = &[];
    let mut start = 0;
    for i in 1..=positions.len() {
        if i == positions.len() || positions[i] - positions[i - 1] > gap {
            if i - start > best.len() {
                best = &positions[start..i];
            }
            start = i;
        }
    }
    best.to_vec()
}

/// Version getters: `{key:"version",get:function(){return"1.5.1"}}`, `get version(){return"1.5.1"}`.
static VERSION_GETTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:key\s*:\s*["']([A-Za-z_$][\w$]*)["']\s*,\s*get\s*:\s*function\s*\(\)\s*\{|\bget\s+([A-Za-z_$][\w$]*)\s*\(\)\s*\{)\s*return\s*["']v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)["']"#,
    )
    .unwrap()
});

/// three.js states its release as `REVISION: "145"` (npm version 0.145.0).
static THREE_REVISION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bREVISION["']?\s*[:=]\s*["'](\d{1,3})["']"#).unwrap());

/// `NAME = "1.2.3"`, `NAME: '1.2.3'`, `"NAME": "v1.2.3"`.
static VERSION_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z_$][\w$]*)["']?\s*[:=]\s*["']v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)["']"#).unwrap()
});

fn canonical(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    BANNER_NAMES.iter().find(|(n, _)| *n == lower).map(|(_, c)| c.to_string()).unwrap_or(lower)
}

fn parse_version(v: &str) -> Option<(u32, u32, u32)> {
    let core = v.split(['-', '+']).next()?;
    let mut it = core.split('.').map(|p| p.parse::<u32>().ok());
    Some((it.next()??, it.next()??, it.next().flatten().unwrap_or(0)))
}

/// Known advisories for a version. Each rule: (package, applies-to, ids).
pub fn advisories(name: &str, version: &str) -> Vec<String> {
    let Some(v) = parse_version(version) else { return vec![] };
    let lt = |a, b, c| v < (a, b, c);
    let mut out: Vec<&str> = Vec::new();
    match name {
        "jquery" => {
            if lt(1, 9, 0) { out.push("CVE-2012-6708 (XSS via selector)"); }
            if lt(3, 0, 0) { out.push("CVE-2015-9251 (XSS in cross-domain ajax)"); }
            if lt(3, 4, 0) { out.push("CVE-2019-11358 (prototype pollution in extend)"); }
            if lt(3, 5, 0) { out.push("CVE-2020-11022 / CVE-2020-11023 (XSS in htmlPrefilter)"); }
        }
        "jquery-ui" => {
            if lt(1, 13, 0) { out.push("CVE-2021-41182 / 41183 / 41184 (XSS in options)"); }
            if lt(1, 13, 2) { out.push("CVE-2022-31160 (XSS in checkboxradio)"); }
        }
        "lodash" => {
            if lt(4, 17, 12) { out.push("CVE-2019-10744 (prototype pollution in defaultsDeep)"); }
            if lt(4, 17, 21) { out.push("CVE-2021-23337 (command injection in template)"); }
        }
        "moment" => {
            if lt(2, 29, 2) { out.push("CVE-2022-24785 (path traversal in locale loading)"); }
            if lt(2, 29, 4) { out.push("CVE-2022-31129 (ReDoS in RFC 2822 parsing)"); }
        }
        "bootstrap" => {
            if v.0 == 3 && lt(3, 4, 0) { out.push("CVE-2018-14040 / CVE-2018-14042 (XSS in data attributes)"); }
            if v.0 == 3 && lt(3, 4, 1) { out.push("CVE-2019-8331 (XSS in tooltip/popover)"); }
            if v.0 == 4 && lt(4, 1, 2) { out.push("CVE-2018-14040 / 14041 / 14042 (XSS in data attributes)"); }
            if v.0 == 4 && lt(4, 3, 1) { out.push("CVE-2019-8331 (XSS in tooltip/popover)"); }
        }
        "handlebars" => {
            if lt(4, 3, 0) { out.push("CVE-2019-19919 (prototype pollution → RCE)"); }
            if lt(4, 7, 7) { out.push("CVE-2021-23369 (RCE when compiling untrusted templates)"); }
        }
        "dompurify" => {
            if lt(2, 0, 17) { out.push("CVE-2020-26870 (mutation XSS bypass)"); }
        }
        "angular" | "angularjs" if version.starts_with("1.") => out.extend(eol_note(name)),
        _ => {}
    }
    out.into_iter().map(str::to_string).collect()
}

struct ConstVisitor<'v, 'c> {
    b: &'v Bindings<'c>,
    found: Vec<(String, String, String)>,
    /// three.js `X.REVISION = e` where `e` resolves to "145"
    three_revision: Option<String>,
}

impl ConstVisitor<'_, '_> {
    fn literal(&self, e: &Expression) -> Option<String> {
        let v = self.b.resolve(e)?.as_literal()?;
        parse_version(&v).map(|_| v)
    }
}

impl<'a> Visit<'a> for ConstVisitor<'_, '_> {
    fn visit_assignment_expression(&mut self, it: &oxc_ast::ast::AssignmentExpression<'a>) {
        if let oxc_ast::ast::AssignmentTarget::StaticMemberExpression(m) = &it.left {
            if m.property.name == "REVISION" && self.three_revision.is_none() {
                if let Some(v) = self.b.resolve(unwrap(&it.right)).and_then(|t| t.as_literal()) {
                    if !v.is_empty() && v.len() <= 3 && v.bytes().all(|c| c.is_ascii_digit()) {
                        self.three_revision = Some(v);
                    }
                }
            }
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_object_expression(&mut self, it: &ObjectExpression<'a>) {
        let prop = |key: &str| {
            it.properties.iter().find_map(|p| match p {
                ObjectPropertyKind::ObjectProperty(p)
                    if !p.computed && p.key.static_name().as_deref() == Some(key) =>
                {
                    Some(&p.value)
                }
                _ => None,
            })
        };
        // jQuery.fn = { jquery: version, constructor: …, length: 0, … }
        if let Some(v) = prop("jquery").and_then(|e| self.literal(unwrap(e))) {
            self.found.push(("jquery".into(), v, "jQuery.fn.jquery".into()));
        }
        // angular.version = { full: "1.8.2", major: 1, …, codeName: "…" }
        if prop("codeName").is_some() {
            if let Some(v) = prop("full").and_then(|e| self.literal(unwrap(e))) {
                if v.starts_with("1.") {
                    self.found.push(("angular".into(), v, "angular.version".into()));
                }
            }
        }
        walk::walk_object_expression(self, it);
    }
}

pub fn find(program: &Program, src: &str, b: &Bindings, release_db: Option<&crate::libdb::LibDb>) -> Vec<Library> {
    // name → (version, evidence); the first evidence for a name wins, in order of reliability.
    let mut found: BTreeMap<String, (String, String)> = BTreeMap::new();

    // 1. Fingerprints.
    let db = &*DB;
    let mut hits: HashMap<usize, (std::collections::HashSet<usize>, Vec<usize>)> = HashMap::new();
    for m in db.ac.find_overlapping_iter(src) {
        let lib = db.owner[m.pattern().as_usize()];
        let e = hits.entry(lib).or_default();
        e.0.insert(m.pattern().as_usize());
        e.1.push(m.start());
    }
    let present: Vec<(usize, usize, Vec<usize>)> = hits
        .into_iter()
        .filter(|(lib, (ids, _))| {
            let strict = ids.len() >= db.fps[*lib].min_hits
                && (!db.has_message[*lib] || ids.iter().any(|&i| !db.identifier[i]))
                && (!db.has_sentence[*lib] || ids.iter().any(|&i| db.sentence[i]));
            // Old releases often lack the messages later ones have. Enough evidence of other
            // kinds also identifies the library: six message-like anchors, or ten anchors that
            // are a large share of its fingerprint.
            let messages = ids.iter().filter(|&&i| !db.identifier[i]).count();
            let share = ids.len() * 100 >= db.fps[*lib].anchors.len() * 45;
            strict || messages >= 6 || (ids.len() >= 10 && share)
        })
        .map(|(lib, (ids, pos))| (lib, ids.len(), pos))
        .collect();

    // 2. Banners (comments only); the version is used for a fingerprinted library too.
    let mut banner: BTreeMap<String, String> = BTreeMap::new();
    for (i, c) in program.comments.iter().enumerate() {
        let text = src.get(c.span.start as usize..c.span.end as usize).unwrap_or("");
        if let Some(caps) = BANNER.captures(text) {
            if c.is_line() && !line_header(program, i, src) {
                continue;
            }
            let mut name = canonical(&caps[1]);
            if let Some(f) = BANNER_FILE.captures(text) {
                let file = canonical(&f[1]);
                if file.starts_with(&name) {
                    name = file;
                }
            }
            banner.entry(name).or_insert_with(|| caps[2].to_string());
        }
    }

    // 3. AST version constants.
    let mut v = ConstVisitor { b, found: Vec::new(), three_revision: None };
    v.visit_program(program);
    let three_revision = v.three_revision.clone().or_else(|| THREE_REVISION.captures(src).map(|c| c[1].to_string()));
    let consts: BTreeMap<String, (String, String)> =
        v.found.into_iter().map(|(n, ver, ev)| (n, (ver, ev))).collect();

    // Version candidates for fingerprinted libraries: assignments to a learned version name,
    // nearest to the library's anchors.
    let (candidates, literals): (Vec<(String, String, usize)>, Vec<(String, usize)>) = if present.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        (
            VERSION_ASSIGN
                .captures_iter(src)
                .map(|c| (c[1].to_string(), c[2].to_string(), c.get(2).map_or(0, |m| m.start())))
                .chain(VERSION_GETTER.captures_iter(src).filter_map(|c| {
                    let k = c.get(1).or_else(|| c.get(2))?.as_str().to_string();
                    Some((k, c[3].to_string(), c.get(3).map_or(0, |m| m.start())))
                }))
                .collect(),
            SEMVER_LIT.captures_iter(src).map(|c| (c[1].to_string(), c.get(1).map_or(0, |m| m.start()))).collect(),
        )
    };
    // Version phrases ("tinymce version 7.1.2") found in the file, per library.
    let mut phrase_hits: HashMap<usize, Vec<(String, usize)>> = HashMap::new();
    if !present.is_empty() {
        let word = |b: Option<&u8>| b.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'$');
        for m in db.phrases.find_overlapping_iter(src) {
            // whole words only: `vue` is not a phrase hit inside `revue` or `vuex`
            let (first, last) = (src.as_bytes()[m.start()], src.as_bytes()[m.end() - 1]);
            if (first.is_ascii_alphanumeric() && word(src.as_bytes().get(m.start().wrapping_sub(1))))
                || (last.is_ascii_alphanumeric() && word(src.as_bytes().get(m.end())))
            {
                continue;
            }
            let tail = &src[m.end()..];
            let tail = &tail[..tail.char_indices().nth(80).map_or(tail.len(), |(i, _)| i)];
            if let Some(c) = AFTER_PHRASE.captures(tail) {
                phrase_hits.entry(db.phrase_owner[m.pattern().as_usize()]).or_default().push((c[1].to_string(), m.start()));
            }
        }
    }
    // Each present library's extent: from its first to its last anchor. In a bundle of several
    // libraries, a version literal inside another library's extent (and outside this one's)
    // belongs to that other library.
    let present: Vec<(usize, usize, Vec<usize>)> = present
        .into_iter()
        .map(|(lib, n, mut pos)| {
            pos.sort_unstable();
            (lib, n, pos)
        })
        .collect();
    // Extents come from each library's core, so stray anchors don't stretch them.
    let spans: Vec<(usize, usize, usize)> = present
        .iter()
        .filter_map(|(lib, _, pos)| {
            let c = core(pos, db.fps[*lib].version_max_distance.max(20_000));
            Some((*lib, *c.first()?, *c.last()?))
        })
        .collect();
    let inside = |lib: usize, p: usize| spans.iter().any(|&(l, a, b)| l == lib && a <= p && p <= b);
    let foreign = |lib: usize, p: usize| !inside(lib, p) && spans.iter().any(|&(l, a, b)| l != lib && a <= p && p <= b);
    for (lib, n, positions) in present {
        let name = db.names[lib].clone();
        let fp = &db.fps[lib];
        let near = |p: usize| {
            let i = positions.partition_point(|&x| x < p);
            [i.checked_sub(1), Some(i)].into_iter().flatten().filter_map(|j| positions.get(j)).map(|&x| x.abs_diff(p)).min()
        };
        let close = |p: usize| near(p).is_some_and(|d| d <= fp.version_max_distance) && !foreign(lib, p);
        // inside its own extent first, then nearest
        let rank = |p: usize| (!inside(lib, p), near(p).unwrap_or(usize::MAX));
        let by_key = candidates
            .iter()
            .filter(|(k, _, p)| fp.version_keys.iter().any(|vk| vk == k) && close(*p))
            .min_by_key(|(_, _, p)| rank(*p));
        let by_phrase = phrase_hits
            .get(&lib)
            .and_then(|hits| hits.iter().filter(|(_, p)| !foreign(lib, *p)).min_by_key(|(_, p)| rank(*p)));
        let (version, how) = if let Some(v) = banner.get(&name) {
            (v.clone(), "banner comment".to_string())
        } else if let Some((v, ev)) = consts.get(&name) {
            (v.clone(), ev.clone())
        } else if let (Some(r), "three") = (&three_revision, name.as_str()) {
            (format!("0.{r}.0"), "REVISION constant".to_string())
        } else if let Some((v, _)) = by_phrase {
            (v.clone(), "version phrase".to_string())
        } else if let Some((k, v, _)) = by_key {
            (v.clone(), format!("version constant `{k}`"))
        } else if let Some((v, _)) =
            literals.iter().filter(|(_, p)| fp.version_nearest && close(*p)).min_by_key(|(_, p)| rank(*p))
        {
            (v.clone(), "version literal nearest to its fingerprint".to_string())
        } else {
            ("unknown".to_string(), "no version found".to_string())
        };
        found.insert(name, (version, format!("fingerprint ({n} anchors); version: {how}")));
    }
    for (name, (version, ev)) in consts {
        found.entry(name).or_insert((version, ev));
    }
    for (name, version) in banner {
        found.entry(name).or_insert((version, "banner comment".into()));
    }
    if let Some(rdb) = release_db {
        let (lits, segs) = db_features(src);
        apply_release_db(&mut found, rdb.scan(lits, segs, version_features(src)));
    }
    found
        .into_iter()
        .map(|(name, (version, evidence))| {
            let advisories = advisories(&name, &version);
            Library { name, version, evidence, advisories, advisories_from: "built-in".into() }
        })
        .collect()
}

/// String literals exactly as the release database was built (tools/libfp/build.py `STRING` and
/// `literals`): quoted runs of 10–160 characters found by a left-to-right text scan, dropping
/// those with escapes or that look like code. The same scan on both sides, so a release's own
/// build yields exactly its stored set.
static DB_STRING: LazyLock<Regex> = LazyLock::new(|| {
    regex::RegexBuilder::new(r#"'((?:[^'\\\n]|\\.){10,160})'|"((?:[^"\\\n]|\\.){10,160})"|`((?:[^`\\$]|\\.){10,160})`"#)
        .size_limit(256 << 20)
        .dfa_size_limit(256 << 20)
        .build()
        .unwrap()
});
static DB_CODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"function\b|return\b|=>|\)\{|\};|===|!==|&&|\|\||\bvar\b|\bthis\.|\(\)").unwrap());

fn db_features(src: &str) -> (std::collections::HashSet<&str>, std::collections::HashSet<u64>) {
    use sha2::{Digest, Sha256};
    let lits: std::collections::HashSet<&str> = DB_STRING
        .captures_iter(src)
        .filter_map(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)).map(|m| m.as_str()))
        .filter(|s| !s.contains('\\') && !DB_CODE.is_match(s) && s.chars().filter(|c| "(){};=".contains(*c)).count() <= 3)
        .collect();
    let mut segs = std::collections::HashSet::new();
    // Code segments between `;`, `{`, `}` and newlines, hashed exactly as
    // tools/libfp/releases.py `segments` does.
    for seg in src.split([';', '{', '}', '\n']) {
        let seg = seg.trim();
        let n = seg.chars().count();
        if (30..=2000).contains(&n) {
            let h = Sha256::digest(seg.as_bytes());
            segs.insert(h.iter().take(6).fold(0u64, |a, &b| (a << 8) | b as u64));
        }
    }
    (lits, segs)
}

/// Version features exactly as tools/libfp/versions.py builds them: hashes of
/// every block comment, every quoted string literal of 1–160 characters and every non-empty code
/// segment between `;`, `{`, `}` and newlines. Used only to tell tied releases apart.
static V_COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)/\*.*?\*/").unwrap());
static V_STRING: LazyLock<Regex> = LazyLock::new(|| {
    regex::RegexBuilder::new(r#"'((?:[^'\\\n]|\\.){1,160})'|"((?:[^"\\\n]|\\.){1,160})"|`((?:[^`\\$]|\\.){1,160})`"#)
        .size_limit(256 << 20)
        .dfa_size_limit(256 << 20)
        .build()
        .unwrap()
});

fn version_features(src: &str) -> std::collections::HashSet<u64> {
    use sha2::{Digest, Sha256};
    let h6 = |tag: &str, s: &str| {
        let mut h = Sha256::new();
        h.update(tag.as_bytes());
        h.update([0u8]);
        h.update(s.as_bytes());
        h.finalize().iter().take(6).fold(0u64, |a, &b| (a << 8) | b as u64)
    };
    let mut out = std::collections::HashSet::new();
    for m in V_COMMENT.find_iter(src) {
        out.insert(h6("c", m.as_str()));
    }
    for c in V_STRING.captures_iter(src) {
        if let Some(m) = c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)) {
            out.insert(h6("s", m.as_str()));
        }
    }
    for seg in src.split([';', '{', '}', '\n']) {
        let seg = seg.trim();
        if !seg.is_empty() {
            out.insert(h6("g", seg));
        }
    }
    out
}

/// The release database decides versions: the release whose strings fit the file best. A
/// version the file states is kept when it is one of the best-fitting releases. It also
/// identifies a library the fingerprints missed, on strong evidence only.
fn apply_release_db(found: &mut BTreeMap<String, (String, String)>, matches: HashMap<String, crate::libdb::Match>) {
    for (name, m) in matches {
        if m.found < 3 || m.releases.is_empty() {
            continue;
        }
        let range = if m.releases.len() == 1 {
            m.releases[0].clone()
        } else {
            format!("{} to {} ({} releases with the same strings)", m.releases[0], m.releases[m.releases.len() - 1], m.releases.len())
        };
        let split = if m.version_features > 0 { format!(" (tie split by {} version features)", m.version_features) } else { String::new() };
        let how = format!("release database: {range}{split}; {} of its strings found, {} foreign", m.found, m.foreign);
        match found.get_mut(&name) {
            Some((version, evidence)) => {
                if !m.releases.iter().any(|r| r == version) {
                    *version = m.releases[0].clone();
                }
                *evidence = format!("{evidence}; {how}");
            }
            None if m.found >= 8 && m.coverage >= 0.5 && m.foreign == 0 => {
                found.insert(name, (m.releases[0].clone(), how));
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advisory_table() {
        assert_eq!(advisories("jquery", "3.4.1").len(), 1);
        assert_eq!(advisories("jquery", "1.12.4").len(), 3);
        assert!(advisories("jquery", "3.7.1").is_empty());
        assert_eq!(advisories("bootstrap", "4.3.1").len(), 0);
        assert_eq!(advisories("bootstrap", "3.3.7").len(), 2);
        assert!(advisories("lodash", "4.17.21").is_empty());
        assert_eq!(advisories("angular", "1.8.3").len(), 1);
        assert!(advisories("react", "16.0.0").is_empty());
        assert!(advisories("jquery", "not-a-version").is_empty());
    }
}
