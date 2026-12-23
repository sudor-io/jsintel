//! Third-party library identity, version and known advisories.
//!
//! Evidence:
//! 1. **Fingerprints**: string literals that occur in a library's own published builds and in
//!    no other listed package's files, embedded from `data/libfp.json`. The table holds the
//!    curated libraries (`tools/libfp/build.py`, `libraries.txt`) and npm packages chosen by a
//!    fixed popularity rule (`tools/libfp/coverage.py`, `popular.py`: jsDelivr's top 2 000, npm's
//!    high-impact packages with a browser build or a bundler entry, their common dependencies;
//!    string literals taken from the syntax tree of four releases' CDN file and bundle, unique as
//!    substrings across every package's files except its bundlers'), and function anchors. A
//!    library is present when enough of its anchors occur.
//! 2. **Version**: a version-shaped literal assigned to a name the library uses for its version
//!    (`VERSION`, `version`, …, learned from its builds), nearest to that library's anchors;
//!    or the version in its banner comment (also on a `Version:` line of a banner that names it);
//!    or a version line in the header comment before its code, for libraries whose builds state
//!    it that way (TinyMCE); or an AST version constant (`jQuery.fn.jquery`, AngularJS's
//!    `{full, codeName}`).
//! 3. **Banners** also identify a library on their own, but only the name a banner *starts*
//!    with counts ("Lodash … Based on Underscore.js 1.8.3" is lodash), and a build file name in
//!    the banner (`react-dom.production.min.js`) names the package.
//!
//! 4. **Relations** (`data/librel.json`): what a package includes (its dependencies) and carries
//!    (code its own builds hold), and lockstep umbrellas — a finding inside another's code is
//!    reported under it (`Library::includes`), a lockstep component as its umbrella.
//!
//! The advisory table is a small built-in seed; OSV (online or an offline export) replaces it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{LazyLock, OnceLock};

use aho_corasick::AhoCorasick;
use jsintel_core::{Library, VersionCandidate, VersionEvidence};
use oxc_ast::ast::{Expression, ObjectExpression, ObjectPropertyKind, Program};
use oxc_ast_visit::{Visit, walk};
use regex::Regex;
use serde::Deserialize;

use crate::bindings::Bindings;
use crate::fusion::{self, Attribution, Detector, Observation, Policy};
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
    /// Its builds state their own version in a header comment that does not name the library
    /// (TinyMCE: `/** Copyright (c) Tiny Technologies … Version: 5.7.0 (2021-02-10) */`, or a
    /// build stamp `// 4.7.6 (2018-01-29)`), learned from its training builds.
    #[serde(default)]
    version_header: bool,
    /// Packages whose builds bundle this one (an SDK that includes axios): found inside one of
    /// their code, this library is part of it, not a separate inclusion.
    #[serde(default)]
    contained_in: Vec<String>,
    /// `curated` (hand-picked list, anchors may be any substring) or `popular` (anchors are whole
    /// string literals, matched against the file's literals).
    #[serde(default)]
    source: String,
    /// Function fingerprints (`fnfp`, 64-bit hex) unique to this package and present in most of
    /// its releases: identity that survives production builds without its messages.
    #[serde(default)]
    fn_anchors: Vec<String>,
    /// More functions unique to the package, chosen so that every recorded release has several
    /// (`tools/libfp/extend_index.py`): 16 hex digits each, concatenated.
    #[serde(default)]
    fn_cover: String,
    /// How many of `anchors`, from the first, most of the package's releases share. The rest cover
    /// single releases and say less on their own.
    #[serde(default)]
    common: usize,
    /// Packages with the same code under other names (forks, re-packages), from the builder.
    #[serde(default)]
    group: Vec<String>,
    /// Curated libraries: whole string literals learned from their builds the way popular
    /// packages' anchors are (unique across every indexed package), matched by hash next to the
    /// hand-picked substring anchors.
    #[serde(default)]
    literal_anchors: Vec<String>,
    /// Popularity rank of a popular package (curated libraries have none and come first).
    #[serde(default)]
    rank: Option<u32>,
}

fn default_distance() -> usize {
    50_000
}

#[derive(Deserialize)]
struct FingerprintFile {
    libraries: BTreeMap<String, Fingerprint>,
}

/// Package relations (`data/librel.json`, `tools/libfp/relations.py apply`), read the first time
/// a file has library findings to relate.
#[derive(Deserialize, Default)]
struct RelationFile {
    /// Package → its runtime dependencies (npm metadata, three levels) that are in the identity
    /// index, each with the first and last of the package's releases that declare it. Found
    /// inside or next to it (where a bundler puts a dependency), they are reported as part of it.
    /// One string per package (`name first last|name first last|…`), parsed when it is found.
    #[serde(default, borrow)]
    includes: HashMap<&'static str, &'static str>,
    /// Package → the packages the engine reports on its own published builds (a vendored loader,
    /// bundled plugins, shared strings): found within its code, they are part of it.
    #[serde(default, borrow)]
    carries: HashMap<&'static str, &'static str>,
    /// Package → the package that releases it in lockstep (pins it at its own version, and it
    /// never published on its own: `@vue/runtime-core` → `vue`), for every package the engine
    /// can name (indexed, in the version database, or by a banner): such a component's code is
    /// reported as that package.
    #[serde(default, borrow)]
    part_of: HashMap<&'static str, &'static str>,
}

type Range = ((u32, u32, u32), (u32, u32, u32));

type Includes = HashMap<String, Option<Range>>;
type Carries = std::collections::HashSet<String>;

/// The relations of the packages asked for: a file's findings need a handful of the thousands of
/// entries, so each is parsed the first time it is.
struct Relations {
    file: RelationFile,
    /// normal form (`name_norm`) → library index
    by_norm: HashMap<String, usize>,
    /// package → the indexed libraries that name it in `contained_in`
    contained: HashMap<&'static str, Vec<usize>>,
    includes: Vec<OnceLock<Option<Includes>>>,
    carries: Vec<OnceLock<Option<Carries>>>,
    holds: Vec<OnceLock<Vec<usize>>>,
}

static REL: LazyLock<Relations> = LazyLock::new(|| {
    let db = &*DB;
    let mut contained: HashMap<&'static str, Vec<usize>> = HashMap::new();
    for (x, fp) in db.fps.iter().enumerate() {
        for c in &fp.contained_in {
            contained.entry(c).or_default().push(x);
        }
    }
    let n = db.names.len();
    Relations {
        file: serde_json::from_str(include_str!("../data/librel.json")).unwrap_or_default(),
        by_norm: db.names.iter().enumerate().map(|(i, n)| (name_norm(n), i)).collect(),
        contained,
        includes: (0..n).map(|_| OnceLock::new()).collect(),
        carries: (0..n).map(|_| OnceLock::new()).collect(),
        holds: (0..n).map(|_| OnceLock::new()).collect(),
    }
});

impl Relations {
    /// Normal forms of the package's dependencies, with the releases declaring each. (Only
    /// indexed packages have relations.)
    fn includes(&self, name: &str) -> Option<&Includes> {
        let cell = &self.includes[*DB.by_name.get(name)?];
        cell.get_or_init(|| {
            let deps = self.file.includes.get(name)?.split('|').map(|d| {
                let mut f = d.split(' ');
                let x = name_norm(f.next().unwrap_or_default());
                (x, f.next().and_then(parse_version).zip(f.next().and_then(parse_version)))
            });
            Some(deps.collect())
        })
        .as_ref()
    }

    /// Normal forms of what the package's builds carry, and of every indexed library that names
    /// it in `contained_in`.
    fn carries(&self, name: &str) -> Option<&Carries> {
        let cell = &self.carries[*DB.by_name.get(name)?];
        cell.get_or_init(|| {
            let (seen, inside) = (self.file.carries.get(name), self.contained.get(name));
            if seen.is_none() && inside.is_none() {
                return None;
            }
            let seen = seen.into_iter().flat_map(|s| s.split('|')).map(name_norm);
            Some(seen.chain(inside.into_iter().flatten().map(|&x| name_norm(&DB.names[x]))).collect())
        })
        .as_ref()
    }

    /// The indexed libraries that library `lib` includes or carries (hollow rule).
    fn holds(&self, lib: usize) -> &[usize] {
        self.holds[lib].get_or_init(|| {
            let name = &DB.names[lib];
            let deps = self.includes(name).into_iter().flat_map(|m| m.keys());
            let mut v: Vec<usize> =
                deps.chain(self.carries(name).into_iter().flatten()).filter_map(|n| self.by_norm.get(n).copied()).filter(|&a| a != lib).collect();
            v.sort_unstable();
            v.dedup();
            v
        })
    }

    fn part_of(&self, name: &str) -> Option<&'static str> {
        self.file.part_of.get(name).copied()
    }
}

struct Db {
    names: Vec<String>,
    fps: Vec<Fingerprint>,
    /// substring anchors (curated libraries)
    ac: AhoCorasick,
    /// AC pattern index → anchor index
    ac_anchor: Vec<usize>,
    /// whole-literal anchors (popular packages) by their feature hash (`fnfp::string_hash`) →
    /// anchor index
    literal_anchor: HashMap<u64, usize>,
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
    /// how many strings are credited to each library
    string_count: Vec<usize>,
    /// version phrases (case-insensitive) and their library
    phrases: AhoCorasick,
    phrase_owner: Vec<usize>,
    /// library index → indexes of the libraries it bundles
    contains: Vec<Vec<usize>>,
    /// function anchor hash → library index; library index → its number of function anchors
    fn_anchor: HashMap<u64, usize>,
    /// the function anchors most releases share, and how many each library has
    fn_common: std::collections::HashSet<u64>,
    fn_common_count: Vec<usize>,
    /// anchor index → most of its library's releases share it
    common: Vec<bool>,
    fn_count: Vec<usize>,
    /// every learned version name, exact case (`version`, `VERSION`, `reconcilerVersion`, …):
    /// `VERSION` is lodash's, `version` core-js's, and a case-fold mixed them up
    version_names: std::collections::HashSet<String>,
    /// library name → index
    by_name: HashMap<String, usize>,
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
    // `JSINTEL_PROFILE_DB`: start-up cost of the table, by step, on stderr
    let t0 = std::time::Instant::now();
    let step = |what: &str| {
        if std::env::var_os("JSINTEL_PROFILE_DB").is_some() {
            eprintln!("db: {what} {:?}", t0.elapsed());
        }
    };
    let file: FingerprintFile = serde_json::from_str(include_str!("../data/libfp.json")).expect("valid libfp.json");
    step("parse");
    let (mut names, mut fps, mut owner) = (Vec::new(), Vec::new(), Vec::new());
    let (mut identifier, mut sentence, mut common) = (Vec::new(), Vec::new(), Vec::new());
    let mut has_message = Vec::new();
    let mut has_sentence = Vec::new();
    let mut string_count = Vec::new();
    let (mut substrings, mut ac_anchor, mut literal_anchor) = (Vec::new(), Vec::new(), HashMap::new());
    for (i, (name, fp)) in file.libraries.into_iter().enumerate() {
        let (mut message, mut sentences, mut strings) = (false, false, 0);
        // each anchor classified once (identifier, sentence); strings are not kept, only their
        // hashes and, for the curated substring anchors, the automaton's patterns
        let mut add = |a: &str, substring: bool, shared: bool| {
            common.push(shared);
            let at = owner.len();
            let mut credited = true;
            if substring {
                substrings.push(a.to_string());
                ac_anchor.push(at);
            } else {
                // A string two packages have counts for one of them. The other must not be asked
                // for it: its kinds of evidence are those of the strings credited to it.
                credited = *literal_anchor.entry(crate::fnfp::string_hash(a)).or_insert(at) == at;
            }
            let (id, sen) = (is_identifier(a), is_sentence(a));
            if credited {
                message |= !id;
                sentences |= sen;
                strings += 1;
            }
            identifier.push(id);
            sentence.push(sen);
            owner.push(i);
        };
        let substring = fp.source != "popular";
        for (k, a) in fp.anchors.iter().enumerate() {
            add(a, substring, substring || k < fp.common);
        }
        for a in &fp.literal_anchors {
            add(a, false, false);
        }
        has_message.push(message);
        has_sentence.push(sentences);
        string_count.push(strings);
        names.push(name);
        fps.push(fp);
    }
    // Popular-package anchors are whole literals, looked up in a hash set: an automaton over all
    // ~7 000 anchors would take ~30 ms to build in every process.
    step("anchors");
    let ac = AhoCorasick::new(&substrings).expect("anchor automaton");
    step("automaton");
    let (mut ph, mut phrase_owner) = (Vec::new(), Vec::new());
    for (i, fp) in fps.iter().enumerate() {
        for p in &fp.version_phrases {
            ph.push(p.clone());
            phrase_owner.push(i);
        }
    }
    let phrases = AhoCorasick::builder().ascii_case_insensitive(true).build(&ph).expect("phrase automaton");
    let index: HashMap<&str, usize> = names.iter().enumerate().map(|(i, n)| (n.as_str(), i)).collect();
    let containers: Vec<Vec<usize>> = fps.iter().map(|fp| fp.contained_in.iter().filter_map(|c| index.get(c.as_str()).copied()).collect()).collect();
    let mut contains: Vec<Vec<usize>> = vec![Vec::new(); fps.len()];
    for (b, cs) in containers.iter().enumerate() {
        for &a in cs {
            contains[a].push(b);
        }
    }
    step("tables");
    let by_name = names.iter().enumerate().map(|(i, n)| (n.clone(), i)).collect();
    let version_names = fps.iter().flat_map(|fp| fp.version_keys.iter().cloned()).collect();
    let fn_common_count = fps.iter().map(|fp| fp.fn_anchors.len()).collect();
    let fn_common = fps.iter().flat_map(|fp| &fp.fn_anchors).filter_map(|h| u64::from_str_radix(h, 16).ok()).collect();
    let mut fn_anchor = HashMap::new();
    // how many functions identify each library (common and covering ones)
    let fn_count: Vec<usize> = fps
        .iter()
        .enumerate()
        .map(|(i, fp)| {
            let hs: Vec<u64> = fp.fn_anchors.iter().filter_map(|h| u64::from_str_radix(h, 16).ok()).collect();
            for &h in &hs {
                fn_anchor.insert(h, i);
            }
            for h in fp.fn_cover.as_bytes().chunks_exact(16) {
                if let Some(h) = std::str::from_utf8(h).ok().and_then(|h| u64::from_str_radix(h, 16).ok()) {
                    fn_anchor.entry(h).or_insert(i);
                }
            }
            hs.len().max(fp.fn_cover.len() / 16)
        })
        .collect();
    Db {
        names,
        fps,
        ac,
        ac_anchor,
        literal_anchor,
        owner,
        identifier,
        has_message,
        sentence,
        has_sentence,
        string_count,
        phrases,
        phrase_owner,
        contains,
        fn_anchor,
        fn_common,
        fn_common_count,
        common,
        fn_count,
        version_names,
        by_name,
    }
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
/// `/*!\n * Bootstrap v5.3.3 (…)`, `/*! Socket.IO.js build:0.7.2`. Only leading decoration may come
/// before the name.
static BANNER: LazyLock<Regex> = LazyLock::new(|| {
    let names: Vec<String> = BANNER_NAMES.iter().map(|(n, _)| regex::escape(n)).collect();
    Regex::new(&format!(
        r"(?i)^[\s/*!@]*(?:license\s+)?({})(?:\.min)?(?:\.js)?(?:\s+JavaScript Library)?\s*(?:-\s*)?(?:(?:build|version|ver|release)\s*[:.]?\s*)?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)\b",
        names.join("|")
    ))
    .unwrap()
});

/// A licence header that names its library first but states no version (lodash's banner is
/// `/** @license Lodash <https://lodash.com/> … */`; its version is in code): identity only.
static BANNER_NAME: LazyLock<Regex> = LazyLock::new(|| {
    let names: Vec<String> = BANNER_NAMES.iter().map(|(n, _)| regex::escape(n)).collect();
    // The name must end its line (optionally `.js` and a `<url>`): `vue-router`, `jQuery Easing`
    // and `React DOM` are other packages.
    Regex::new(&format!(r"(?i)^[\s/*!@]*(?:license[\s/*!@]+)?({})(?:\.js)?[ \t]*(?:<[^>\n]*>)?[ \t]*(?:\r?\n|\*/|$)", names.join("|"))).unwrap()
});

/// Any library's banner, by format rather than by a list of names: a header comment that starts
/// with a package-like name and its semantic version (`/*! Swiper 11.1.9`, `/*! numeral.js v2.0.6`,
/// `/** @license sweetalert2 v11.4.8`, `name - v1.2.3`). Two-word names need the `v`.
static GENERIC_BANNER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[\s/*!]*(?:@?license[\s/*!]+|@?preserve[\s/*!]+)?(?:((?:@[a-z0-9][a-z0-9_.-]*/)?[a-z][a-z0-9_.-]{1,40})\s*(?:-\s*)?(?:(?:build|version|ver|release)\s*[:.]?\s*)?v?|([a-z][a-z0-9_.-]{1,30} [a-z][a-z0-9_.-]{1,20})\s*(?:-\s*)?v)(\d+\.\d+\.\d+(?:-[0-9a-z.]+)?)\b").unwrap()
});

/// Words that start a comment sentence, not a library name.
const NOT_A_NAME: &[&str] = &[
    "version", "release", "released", "copyright", "license", "licence", "build", "built", "revision", "rev", "file", "see",
    "to", "the", "this", "from", "and", "or", "author", "authors", "generated", "compiled", "minified", "last", "updated",
    "modified", "date", "edited", "uses", "using", "requires", "required", "based", "ported", "forked", "fixed", "patched",
    "since", "added", "removed", "deprecated", "changed", "for", "in", "on", "at", "of", "with", "by", "as", "is", "it", "if",
    "note", "todo", "fixme", "hack", "warning", "v", "vs", "node", "npm", "es", "es5", "es6", "ecmascript", "javascript",
    "typescript", "chrome", "firefox", "safari", "ie", "edge", "webkit", "opera", "android", "ios", "http", "https", "html",
    "css", "json", "utf", "unicode", "semver",
    // parts of something, not a package
    "core", "section", "component", "components", "plugin", "plugins", "module", "modules", "lib", "library", "utils", "util",
    "helpers", "helper", "common", "main", "index", "app", "bundle", "vendor", "dist", "src", "polyfill", "polyfills", "shim",
    "shims", "runtime", "client", "server", "base", "init", "config", "theme", "styles", "style", "script", "scripts", "addon",
    "extension", "widget", "widgets", "locale", "locales", "lang", "i18n",
];

/// A package name's normal form: lower case, without a `.js`/`js`/`.css`/`css` suffix and without
/// punctuation (`Lo-Dash` and `lodash`, `UAParser.js` and `ua-parser-js`, `Materialize` and
/// `materialize-css` meet).
fn name_norm(n: &str) -> String {
    let mut s = n.trim().to_ascii_lowercase();
    for suf in [".js", "-js", "js", ".css", "-css", "css"] {
        if s.len() > suf.len() + 2 && s.ends_with(suf) {
            s.truncate(s.len() - suf.len());
            break;
        }
    }
    s.chars().filter(char::is_ascii_alphanumeric).collect()
}

/// Known packages (fingerprint table, curated banner names) by normal form; `None` where two
/// known names share one.
static KNOWN_BY_NORM: LazyLock<HashMap<String, Option<String>>> = LazyLock::new(|| {
    let mut m: HashMap<String, Option<String>> = HashMap::new();
    let known = DB.names.iter().map(String::as_str).chain(BANNER_NAMES.iter().map(|(_, c)| *c));
    for k in known {
        let e = m.entry(name_norm(k)).or_insert_with(|| Some(k.to_string()));
        if e.as_deref() != Some(k) {
            *e = None;
        }
    }
    m
});

/// A banner's name is a known package's when their normal forms agree.
fn known_name(n: &str) -> Option<&'static str> {
    KNOWN_BY_NORM.get(&name_norm(n)).and_then(|k| k.as_deref())
}

/// Display name → npm-style name: the curated table, a known package with the same normal form,
/// else lower case, spaces as `-`, no `.js`.
fn generic_name(name: &str) -> Option<String> {
    let lower = name.trim().to_ascii_lowercase();
    if BANNER_NAMES.iter().any(|(n, _)| *n == lower) {
        return Some(canonical(&lower));
    }
    let first = lower.trim_start_matches('@').split([' ', '.', '/', '-']).next().unwrap_or("");
    // a scoped package's name is whole with its scope (`@popperjs/core`, `@vue/runtime-core`):
    // only an unscoped last word can be "core of something"
    let scoped = lower.starts_with('@') && lower.contains('/') && !lower.contains(' ');
    let last = if scoped { "" } else { lower.rsplit(['/', ' ']).next().unwrap_or("") };
    if NOT_A_NAME.contains(&first) || NOT_A_NAME.contains(&last) || !lower.bytes().any(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let n = lower.replace(' ', "-");
    // a build file name: `socket.io.min.js`, `foo-min.js`
    let n = n.strip_suffix(".js").map_or(n.as_str(), |b| b.strip_suffix(".min").or_else(|| b.strip_suffix("-min")).unwrap_or(b)).to_string();
    if let Some(k) = known_name(&n).or_else(|| BANNER_NAMES.iter().find(|(b, _)| *b == n).map(|(_, c)| *c)) {
        return Some(k.to_string());
    }
    let n = n.trim_end_matches(['.', '-']);
    (n.len() >= 2).then(|| n.to_string())
}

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

/// A version line in a header comment: ` * Version: 2.1.3`, ` * @version 1.4.0`, ` * v3.2.1`, or a
/// build stamp `// 4.7.6 (2018-01-29)`. Group 1: the version.
static VERSION_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^[ \t/*!]*(?:@?version\s*:?\s*v?|v)(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)\b|^[ \t/]*v?(\d+\.\d+\.\d+)[ \t]+\(\d{4}-\d{2}-\d{2}\)[ \t]*$").unwrap()
});

/// (version, offset in `text`, is a build stamp). A build number after the version
/// (`Version: 5.0.0-1` in TinyMCE 5.0.0) is not part of the release's version.
fn version_line(text: &str) -> Option<(String, usize, bool)> {
    let c = VERSION_LINE.captures(text)?;
    let stamp = c.get(1).is_none();
    let m = c.get(1).or_else(|| c.get(2))?;
    let v = m.as_str();
    let v = match v.rsplit_once('-') {
        Some((core, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => core,
        _ => v,
    };
    Some((v.to_string(), m.start(), stamp))
}

/// `react-dom.production.min.js` inside a banner names the package exactly.
static BANNER_FILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b([a-z][a-z0-9.-]*?)\.(?:production|development)(?:\.min)?\.js\b").unwrap());

/// Any version-shaped string literal. In the quoted patterns a pre-release may hold hyphens
/// (React's `19.3.0-canary-<hash>-<date>`); `hyphen_release` says which of those are releases.
static SEMVER_LIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["']v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)["']"#).unwrap());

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

/// Version getters: `{key:"version",get:function(){return"1.5.1"}}` (also `get:function get(){…}`,
/// as Babel names it), `get version(){return"1.5.1"}`.
static VERSION_GETTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:key\s*:\s*["']([A-Za-z_$][\w$]*)["']\s*,\s*get\s*:\s*function(?:\s+[A-Za-z_$][\w$]*)?\s*\(\)\s*\{|\bget\s+([A-Za-z_$][\w$]*)\s*\(\)\s*\{)\s*return\s*["']v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)["']"#,
    )
    .unwrap()
});

/// three.js states its release as `REVISION: "145"` (npm version 0.145.0).
static THREE_REVISION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bREVISION["']?\s*[:=]\s*["'](\d{1,3})["']"#).unwrap());

/// `NAME = "1.2.3"`, `NAME: '1.2.3'`, `"NAME": "v1.2.3"`, `obj.NAME = …`, `obj['NAME'] = …`
/// (groups: object, if any; name; version).
static VERSION_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:([A-Za-z_$][\w$]*)(?:\.|\[["']))?([A-Za-z_$][\w$]*)["']?\]?\s*[:=]\s*["']v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)["']"#).unwrap()
});

/// Version patterns learned from each library's own published builds (`data/libver.json`, built
/// by `tools/libfp/libver.py`): the text right before the release's version, kept only when it
/// reads the library's builds right and never precedes a version in another library's builds.
struct LearnedPatterns {
    ac: AhoCorasick,
    /// pattern index → library index (`DB`)
    owner: Vec<usize>,
}

static LEARNED: LazyLock<LearnedPatterns> = LazyLock::new(|| {
    #[derive(Deserialize)]
    struct File {
        libraries: BTreeMap<String, Vec<String>>,
    }
    let f: File = serde_json::from_str(include_str!("../data/libver.json")).expect("libver.json");
    let (mut pats, mut owner) = (Vec::new(), Vec::new());
    for (name, ctxs) in f.libraries {
        if let Some(&i) = DB.by_name.get(&name) {
            for c in ctxs {
                pats.push(c);
                owner.push(i);
            }
        }
    }
    LearnedPatterns { ac: AhoCorasick::new(&pats).expect("learned patterns"), owner }
});

/// The version right after a learned context: optional `v`, x.y.z, optional pre-release, not
/// followed by a letter or digit.
static AFTER_CONTEXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?)").unwrap());

fn version_after(src: &str, at: usize) -> Option<(String, usize)> {
    let c = AFTER_CONTEXT.captures(src.get(at..)?)?;
    let m = c.get(1)?;
    let end = at + m.end();
    if src.as_bytes().get(end).is_some_and(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some((m.as_str().to_string(), at + m.start()))
}

/// A file name or URL that names the library and its version: `jquery-3.5.1.min.js`,
/// `/npm/swiper@8.4.7/swiper-bundle.min.js`, `/ajax/libs/lodash.js/4.17.21/lodash.min.js`.
/// Only the path's own text is read (the library is already identified by its code).
fn version_in_path(file: &str, name: &str) -> Option<String> {
    let path = file.to_ascii_lowercase().replace('\\', "/");
    let base = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    let mut stems = vec![base.clone()];
    for s in [".js", "js", "-js"] {
        if let Some(x) = base.strip_suffix(s).filter(|x| x.len() >= 3) {
            stems.push(x.to_string());
        }
    }
    for stem in stems.iter().filter(|s| s.len() >= 3) {
        let re = Regex::new(&format!(
            r"(?:^|[/_.@-]){}(?:\.js)?[-@/._]v?(\d+\.\d+\.\d+(?:-[0-9a-z]+(?:\.[0-9a-z]+)*)?)(?:[/._-]|$)",
            regex::escape(stem)
        ))
        .ok()?;
        let vs: BTreeSet<String> = re.captures_iter(&path).map(|c| c[1].to_string()).collect();
        if vs.len() == 1 {
            let v = vs.into_iter().next()?;
            // `-min`, `-slim`, `-bundle` after the version name the file, not a pre-release
            return Some(match v.split_once('-') {
                Some((core, tag)) if !USUAL_PRERELEASE.iter().any(|u| tag.starts_with(u)) => core.to_string(),
                _ => v,
            });
        }
    }
    None
}

/// Pre-release tags a library's own release may carry. Any other tag on a version found by
/// proximity or a learned name is a build or deployment identifier.
const USUAL_PRERELEASE: &[&str] = &["alpha", "beta", "rc", "next", "canary"];

/// Why a version's pre-release part rules it out as a library release (None: it does not).
fn odd_prerelease(v: &str) -> Option<&'static str> {
    let (_, pre) = v.split('+').next()?.split_once('-')?;
    let hashlike = |p: &str| {
        p.len() >= 7 && p.bytes().all(|b| b.is_ascii_hexdigit()) && p.bytes().any(|b| b.is_ascii_digit()) && p.bytes().any(|b| b.is_ascii_alphabetic())
    };
    if pre.split('.').any(hashlike) {
        return Some("carries a commit hash");
    }
    let tag: String = pre.split('.').next().unwrap_or("").chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    (!USUAL_PRERELEASE.contains(&tag.to_ascii_lowercase().as_str())).then_some("has a pre-release tag no library release uses")
}

/// A version literal whose pre-release holds a hyphen is read only when its tag is a usual one
/// (`19.3.0-canary-…`): `1.2.3-build-77` is a build number, and must not be taken as the nearest
/// literal in place of a real version. Versions without such a hyphen are judged later.
fn hyphen_release(v: &str) -> bool {
    v.split_once('-').is_none_or(|(_, pre)| !pre.contains('-')) || odd_prerelease(v).is_none()
}

/// An application's release identifier just before a version literal: `SENTRY_RELEASE={id:"…"}`,
/// `release: "…"`, `buildId = "…"`, `appVersion: "…"`. Such a value names the deployment, never a
/// library's version. `at` is the offset of the version text.
static RELEASE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:SENTRY_RELEASE|\brelease|\bbuild_?id|\bapp_?version)["'\]]?\s*[:=]\s*(?:\{\s*["']?id["']?\s*:\s*)?["']v?$"#).unwrap()
});

fn release_key_before(src: &str, at: usize) -> Option<&str> {
    let mut start = at.saturating_sub(64);
    while !src.is_char_boundary(start) {
        start += 1;
    }
    let window = src.get(start..at)?;
    RELEASE_KEY.find(window).map(|m| m.as_str())
}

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
    /// (library, version, label, offset of the version text when the value is a literal here)
    found: Vec<(String, String, String, Option<usize>)>,
    /// A learned version name set to a variable that holds a version literal — minified bundles
    /// move the literal into a variable (`const e="1.7.7"; … t.VERSION=e`): (name, version,
    /// offset of the assignment, object name).
    resolved: Vec<(String, String, usize, Option<String>)>,
    /// three.js `X.REVISION = e` where `e` resolves to "145"
    three_revision: Option<(String, Option<usize>)>,
    /// Assignments to the static members of UAParser's public API: (object, member, offset, the
    /// version `VERSION` is set to).
    ua_members: Vec<(String, &'static str, usize, Option<(String, Option<usize>)>)>,
    /// Next.js's client entry publishes itself as `window.next = {version, …}`: offset, and the
    /// version when it resolves here.
    next_global: Option<(usize, Option<(String, Option<usize>)>)>,
    /// Up to Next.js 11 the entry publishes its whole module, `window.next = n`: offset. The name
    /// alone is too common; the caller also asks for the entry's own data block.
    next_module: Option<usize>,
}

/// UAParser's documented static members (`UAParser.VERSION`, `.BROWSER`, …): property names a
/// minifier keeps. An object that has them all is the parser, whatever it is called.
const UA_MEMBERS: &[&str] = &["VERSION", "BROWSER", "CPU", "DEVICE", "ENGINE", "OS"];
/// They are set next to each other.
const UA_REACH: usize = 1_500;

/// Next.js's client entry (`packages/next/src/client/index.tsx`, MIT) exports its version just
/// before a helper that copies array-likes with `[].slice.call`: the version, when
/// `window.next = {version: x.version}` reads it through another module of the bundle.
static NEXT_VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["'](\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)["'][^"']{0,160}?\[\]\.slice\.call\("#).unwrap());

/// The page data only Next.js's client entry reads.
static NEXT_DATA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"getElementById\(["']__NEXT_DATA__["']\)"#).unwrap());

/// Next.js's version in its client entry: next to the entry's helper, else the only version
/// literal in the file.
fn next_version(src: &str) -> Option<(String, Option<usize>)> {
    let one = |re: &Regex| {
        let found: BTreeMap<String, usize> =
            re.captures_iter(src).filter(|c| hyphen_release(&c[1])).filter_map(|c| Some((c[1].to_string(), c.get(1)?.start()))).collect();
        (found.len() == 1).then(|| found.into_iter().next()).flatten()
    };
    one(&NEXT_VERSION).or_else(|| one(&SEMVER_LIT)).map(|(v, at)| (v, Some(at)))
}

/// The version of the object that has UAParser's whole static API.
fn ua_parser_version(members: &[(String, &'static str, usize, Option<(String, Option<usize>)>)]) -> Option<(String, Option<usize>)> {
    members.iter().find_map(|(obj, _, at, v)| {
        let v = v.as_ref()?;
        let all = UA_MEMBERS.iter().all(|m| members.iter().any(|(o, k, p, _)| o == obj && k == m && p.abs_diff(*at) <= UA_REACH));
        all.then(|| v.clone())
    })
}

static FULL_SEMVER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$").unwrap());

/// Offset of a string literal's text (after the quote and an optional `v`).
fn literal_offset(e: &Expression, value: &str) -> Option<usize> {
    match e {
        Expression::StringLiteral(s) => Some(s.span.start as usize + 1 + usize::from(value.starts_with('v'))),
        _ => None,
    }
}

impl ConstVisitor<'_, '_> {
    /// A version literal that a variable or member (not a literal written here) resolves to.
    fn through_variable(&self, e: &Expression) -> Option<String> {
        if !matches!(e, Expression::Identifier(_) | Expression::StaticMemberExpression(_)) {
            return None;
        }
        let v = self.b.resolve(e)?.as_literal()?;
        let v = v.strip_prefix('v').unwrap_or(&v).to_string();
        (FULL_SEMVER.is_match(&v) && hyphen_release(&v)).then_some(v)
    }

    fn literal(&self, e: &Expression) -> Option<(String, Option<usize>)> {
        let v = self.b.resolve(e)?.as_literal()?;
        // a custom build lists its modules after the version: "3.0.0 -ajax,-ajax/jsonp,-effects"
        let v = v.split_whitespace().next()?.to_string();
        parse_version(&v)?;
        let at = literal_offset(e, &v);
        Some((v, at))
    }
}

impl<'a> Visit<'a> for ConstVisitor<'_, '_> {
    fn visit_assignment_expression(&mut self, it: &oxc_ast::ast::AssignmentExpression<'a>) {
        if let oxc_ast::ast::AssignmentTarget::StaticMemberExpression(m) = &it.left {
            if let Expression::Identifier(o) = &m.object {
                if let Some(k) = UA_MEMBERS.iter().find(|k| **k == m.property.name.as_str()) {
                    let v = if *k == "VERSION" { self.literal(unwrap(&it.right)) } else { None };
                    self.ua_members.push((o.name.to_string(), *k, it.span.start as usize, v));
                }
                if m.property.name == "next" && matches!(o.name.as_str(), "window" | "self" | "globalThis") && self.next_global.is_none() {
                    if let Expression::ObjectExpression(x) = unwrap(&it.right) {
                        let version = x.properties.iter().find_map(|p| match p {
                            ObjectPropertyKind::ObjectProperty(p) if !p.computed && p.key.static_name().as_deref() == Some("version") => Some(&p.value),
                            _ => None,
                        });
                        if let Some(v) = version {
                            self.next_global = Some((it.span.start as usize, self.literal(unwrap(v))));
                        }
                    } else if matches!(unwrap(&it.right), Expression::Identifier(_)) {
                        self.next_module.get_or_insert(it.span.start as usize);
                    }
                }
            }
            if DB.version_names.contains(m.property.name.as_str()) {
                if let Some(v) = self.through_variable(unwrap(&it.right)) {
                    let obj = match &m.object {
                        Expression::Identifier(i) => Some(i.name.to_string()),
                        _ => None,
                    };
                    self.resolved.push((m.property.name.to_string(), v, it.span.start as usize, obj));
                }
            }
            if m.property.name == "REVISION" && self.three_revision.is_none() {
                if let Some(v) = self.b.resolve(unwrap(&it.right)).and_then(|t| t.as_literal()) {
                    if !v.is_empty() && v.len() <= 3 && v.bytes().all(|c| c.is_ascii_digit()) {
                        let at = literal_offset(unwrap(&it.right), &v);
                        self.three_revision = Some((v, at));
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
        for p in &it.properties {
            if let ObjectPropertyKind::ObjectProperty(p) = p {
                if let (false, Some(k)) = (p.computed, p.key.static_name()) {
                    if DB.version_names.contains(k.as_ref() as &str) {
                        if let Some(v) = self.through_variable(unwrap(&p.value)) {
                            self.resolved.push((k.to_string(), v, p.span.start as usize, None));
                        }
                    }
                }
            }
        }
        // jQuery.fn = { jquery: version, constructor: …, length: 0, … }
        if let Some((v, at)) = prop("jquery").and_then(|e| self.literal(unwrap(e))) {
            self.found.push(("jquery".into(), v, "jQuery.fn.jquery".into(), at));
        }
        // What React DOM registers with the developer tools: `{bundleType: 0, version: "18.2.0",
        // rendererPackageName: "react-dom", …}` names the package and its version together.
        // (Renderers other than React's own put React's version or theirs there.)
        if prop("rendererPackageName").and_then(|e| self.b.resolve(unwrap(e))).and_then(|t| t.as_literal()).as_deref() == Some("react-dom") {
            if let Some((v, at)) = prop("version").and_then(|e| self.literal(unwrap(e))) {
                self.found.push(("react-dom".into(), v, REACT_DOM_CONST.into(), at));
            }
        }
        // angular.version = { full: "1.8.2", major: 1, …, codeName: "…" }
        if prop("codeName").is_some() {
            if let Some((v, at)) = prop("full").and_then(|e| self.literal(unwrap(e))) {
                if v.starts_with("1.") {
                    self.found.push(("angular".into(), v, "angular.version".into(), at));
                }
            }
        }
        walk::walk_object_expression(self, it);
    }
}

/// Constants whose place names the package by itself (its own published API or registration), as
/// good as a fingerprint for identity.
const REACT_DOM_CONST: &str = "version React DOM registers with the developer tools";
const NEXT_CONST: &str = "window.next.version";
const UA_CONST: &str = "UAParser.VERSION";
const API_CONSTS: &[&str] = &[REACT_DOM_CONST, NEXT_CONST, UA_CONST];

/// String literals whose source text has escapes: decoded value and offset.
struct EscapedLiterals<'s>(Vec<(&'s str, usize)>);

impl<'a: 's, 's> Visit<'a> for EscapedLiterals<'s> {
    fn visit_string_literal(&mut self, it: &oxc_ast::ast::StringLiteral<'a>) {
        if it.raw.as_ref().is_some_and(|r| r.contains('\\')) {
            self.0.push((it.value.as_str(), it.span.start as usize));
        }
    }
}

/// Functions unique to a package that identify it alone, and beside one of its strings.
const FN_ALONE: usize = 5;
const FN_BESIDE_STRING: usize = 3;
/// A package with fewer strings than this can hardly be recognised by them.
const FEW_STRINGS: usize = 8;
/// With this many functions recorded, some would be expected where the package's code is.
const FN_KNOWN: usize = 20;

/// Whether the database shows the code is not release `v`: `v` lacks many more of the matching
/// features than the best fit, or (a release too thinly recorded to judge) nothing of its major
/// line fits while other releases fit almost fully.
fn contradicts(f: &DbFit, fits: &[String], v: &str) -> bool {
    let major = |v: &str| parse_version(v).map(|x| x.0);
    f.matched >= 20
        && !fits.is_empty()
        && !fits.iter().any(|x| x == v)
        && match f.lacks(v) {
            Some(n) => n >= f.best + (f.matched / 5).max(10),
            None => f.matched >= 40 && f.best * 20 <= f.matched && fits.iter().all(|x| major(x) != major(v)),
        }
}

/// Versions the code itself states (not a banner) that the code's fit allows: two independent
/// facts against another statement, such as an edited or stale banner over intact code.
fn code_backed<'o>(obs: &'o [Observation], fits: &[String]) -> BTreeSet<&'o String> {
    obs.iter()
        .filter(|o| !matches!(o.detector, Detector::ReleaseDb | Detector::Banner) && o.candidates.len() == 1)
        .map(|o| &o.candidates[0])
        .filter(|s| fits.contains(s))
        .collect()
}

/// Label tail of a version set on an object named after the library (`Sortable.version = …`):
/// evidence that names the library itself.
const SELF_NAMED: &str = "set on the library's object";

/// Version observations and identity of one library in one file.
#[derive(Default, Clone)]
struct Entry {
    /// "fingerprint (N anchors)" when the fingerprints identified it.
    identity: Option<String>,
    obs: Vec<Observation>,
    /// Detectors that apply to this library.
    applicable: BTreeSet<Detector>,
    /// Named only by a banner, in a form no known package has (see `Library::name_source`).
    unverified_name: bool,
    /// Version database view: per indexed release, the matching features it lacks; the fewest;
    /// how many matched; releases with too few features to judge (under a quarter of the
    /// package's richest release).
    db_fit: Option<DbFit>,
    /// Every stable release npm published for it, from the version database (empty: unknown);
    /// known whether or not its code fits any release.
    published: std::collections::HashSet<String>,
    /// Where its identity evidence is (anchors, function anchors, banners): its extent in the
    /// file, for deciding which library's code it is part of.
    positions: Vec<usize>,
    /// The core of its string anchors (stray anchors left out): where its code is, for deciding
    /// whether it sits inside another library's code.
    code_span: Option<(usize, usize)>,
    /// Remarks for the evidence text.
    notes: Vec<String>,
    /// What identified it (`fingerprint`, `function-fingerprint`, `version-db`,
    /// `licence-banner`, `lockstep`; `banner` and `banner-unverified` are added from the
    /// observations), and how many string anchors.
    basis: BTreeSet<&'static str>,
    anchor_hits: usize,
}

/// The version database's view of one library's code.
#[derive(Clone)]
struct DbFit {
    /// indexed releases (ascending) and the matching features each lacks
    lacks: Vec<(String, usize)>,
    /// the fewest any release lacks, and how many features matched
    best: usize,
    matched: usize,
    /// releases with too few recorded features to judge (under a quarter of the richest)
    thin: std::collections::HashSet<String>,
}

impl DbFit {
    /// Matching features release `v` lacks: its own count when it is indexed; otherwise the
    /// better of its indexed neighbours' (a release between two indexed ones carries one of
    /// their codes). None when the release (or every neighbour) is too thinly recorded to judge.
    fn lacks(&self, v: &str) -> Option<usize> {
        if let Some((_, f)) = self.lacks.iter().find(|(r, _)| r == v) {
            return (!self.thin.contains(v)).then_some(*f);
        }
        let k = parse_version(v)?;
        let next = self.lacks.partition_point(|(r, _)| parse_version(r).is_some_and(|x| x < k));
        [next.checked_sub(1), (next < self.lacks.len()).then_some(next)]
            .into_iter()
            .flatten()
            .filter(|&i| !self.thin.contains(&self.lacks[i].0))
            .map(|i| self.lacks[i].1)
            .min()
    }

}

impl Entry {
    /// Whether npm has `v` as a release of the package. None when the list is unknown, and for
    /// a pre-release (`2.0.0-rc.1`): the list holds stable releases only.
    fn published(&self, v: &str) -> Option<bool> {
        (!self.published.is_empty() && !v.contains('-')).then(|| self.published.contains(v))
    }

    fn add(&mut self, detector: Detector, version: String, at: Option<usize>, fallback: &str, attribution: Attribution, label: String) {
        let span = at.map(|a| (a as u32, (a + version.len()) as u32));
        let provenance = at.map_or_else(|| fallback.to_string(), |a| format!("@{a}"));
        self.obs.push(Observation { detector, candidates: vec![version], provenance, span, attribution, label });
    }
}

/// Where `version` occurs as a quoted literal, if exactly once: the shared provenance of an
/// AST constant whose value was resolved through a variable.
fn unique_literal(src: &str, version: &str) -> Option<usize> {
    let mut at = None;
    for q in ['"', '\''] {
        let lit = format!("{q}{version}{q}");
        for (i, _) in src.match_indices(lit.as_str()) {
            if at.is_some() {
                return None;
            }
            at = Some(i + 1);
        }
    }
    at
}

pub fn find(
    file: &str,
    program: &Program,
    src: &str,
    b: &Bindings,
    release_db: Option<&crate::libdb::LibDb>,
    version_db: Option<&crate::vdb::VersionDb>,
    policy: &Policy,
) -> Vec<Library> {
    // Every detector reports what it sees; `fusion::decide` chooses. No detector overrides another.
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();

    // 1. Fingerprints.
    let db = &*DB;
    let mut hits: HashMap<usize, (std::collections::HashSet<usize>, Vec<usize>)> = HashMap::new();
    let mut hit = |anchor: usize, at: usize| {
        let e = hits.entry(db.owner[anchor]).or_default();
        e.0.insert(anchor);
        e.1.push(at);
    };
    for m in db.ac.find_overlapping_iter(src) {
        hit(db.ac_anchor[m.pattern().as_usize()], m.start());
    }
    // Literals written with escapes (`"\x50opper"`, `\u0041`) hide substring anchors from the
    // raw text: their decoded values are searched too.
    if src.contains("\\x") || src.contains("\\u") {
        let mut esc = EscapedLiterals(Vec::new());
        esc.visit_program(program);
        for (value, at) in esc.0 {
            for m in db.ac.find_overlapping_iter(value) {
                hit(db.ac_anchor[m.pattern().as_usize()], at);
            }
        }
    }
    // One walk gives the string features (whole-literal anchors, by hash) and the function
    // fingerprints (version database).
    let feats = crate::fnfp::of_program(program);
    for &(h, at) in &feats.strings {
        if let Some(&a) = db.literal_anchor.get(&h) {
            hit(a, at as usize);
        }
    }
    // Function anchors: structural fingerprints unique to a package.
    let mut fn_hits: HashMap<usize, (std::collections::HashSet<u64>, Vec<usize>)> = HashMap::new();
    for &(h, at) in &feats.functions {
        if let Some(&lib) = db.fn_anchor.get(&h) {
            let e = fn_hits.entry(lib).or_default();
            e.0.insert(h);
            e.1.push(at as usize);
        }
    }
    // How many of its strings the file has, and how many it has at all.
    let string_hits: HashMap<usize, usize> = hits.iter().map(|(lib, (ids, _))| (*lib, ids.len())).collect();
    let own_strings = |lib: usize| db.string_count[lib];
    let mut present: Vec<(usize, usize, Vec<usize>)> = hits
        .into_iter()
        .filter(|(lib, (ids, _))| {
            let strict = ids.len() >= db.fps[*lib].min_hits
                && (!db.has_message[*lib] || ids.iter().any(|&i| !db.identifier[i]))
                && (!db.has_sentence[*lib] || ids.iter().any(|&i| db.sentence[i]));
            // Old releases often lack the messages later ones have. Enough evidence of other
            // kinds also identifies the library: six message-like anchors, or ten anchors that
            // are a large share of its fingerprint.
            let messages = ids.iter().filter(|&&i| !db.identifier[i]).count();
            let share = ids.len() * 100 >= own_strings(*lib) * 45;
            // Under ten strings of a small package that belong to single releases, with hardly any
            // of its functions beside them, are mostly wording or code it shares with a package
            // not indexed (right in 2 of 21 on real bundles with a published source map; with
            // three strings most releases share, 22 of 37).
            let functions = fn_hits.get(lib).map_or(0, |(hs, _)| hs.len());
            let common = ids.iter().filter(|&&i| db.common[i]).count();
            let unconfirmed = db.fps[*lib].source == "popular"
                && ids.len() < 10
                && common < 3
                && db.fn_count[*lib] < FN_KNOWN
                && functions < FN_BESIDE_STRING;
            if unconfirmed {
                return false;
            }
            strict || messages >= 6 || (ids.len() >= 10 && share)
        })
        .map(|(lib, (ids, pos))| (lib, ids.len(), pos))
        .collect();
    // Functions identify a library too: four that most of its releases share, when they are 30 %
    // of those; otherwise three beside one of its strings, or five for a package with hardly any
    // strings. Functions of single releases without one of a package's many strings are code it
    // copied from another package, which is what is here (right in 16 of 64 on the same bundles).
    // Function positions join a string-identified library's positions.
    let mut by_functions: std::collections::HashSet<usize> = std::collections::HashSet::new();
    for (lib, (hs, pos)) in fn_hits {
        let common = hs.iter().filter(|h| db.fn_common.contains(h)).count();
        let characteristic = common >= 4 && common * 10 >= db.fn_common_count[lib] * 3;
        let beside_string = hs.len() >= FN_BESIDE_STRING && string_hits.contains_key(&lib);
        let alone = hs.len() >= FN_ALONE && own_strings(lib) < FEW_STRINGS;
        if let Some(p) = present.iter_mut().find(|p| p.0 == lib) {
            p.2.extend(pos);
        } else if characteristic || beside_string || alone {
            by_functions.insert(lib);
            present.push((lib, hs.len(), pos));
        }
    }

    // 2. Banners (comments only): every banner, with the offset of its version text.
    let mut banners: Vec<(String, String, usize)> = Vec::new();
    let mut generic_names: BTreeSet<String> = BTreeSet::new();
    let mut named: Vec<(String, usize)> = Vec::new();
    // Header comments that state a version but name no library: (start, end, version, offset).
    let mut header_versions: Vec<(usize, usize, String, usize)> = Vec::new();
    for (i, c) in program.comments.iter().enumerate() {
        let text = src.get(c.span.start as usize..c.span.end as usize).unwrap_or("");
        if BANNER.captures(text).is_none() {
            // A version-less licence header (`/*!`, `@license`, or a copyright/licence/URL line)
            // still names the library.
            let header = text.starts_with("/*!") || text.contains("@license") || text.contains("@preserve") || HEADER_MARK.is_match(text);
            let in_header = header && (c.is_block() || line_header(program, i, src));
            if let (true, Some(caps)) = (in_header, BANNER_NAME.captures(text)) {
                // `/*!\n * Chart.js\n * http://chartjs.org/\n * Version: 2.1.3`: the version on a
                // later line of the banner that names the library.
                // `@license React` above `react-dom.development.js`: the build file names the package
                let mut name = canonical(&caps[1]);
                if let Some(f) = BANNER_FILE.captures(text) {
                    let file = canonical(&f[1]);
                    if file.starts_with(&name) {
                        name = file;
                    }
                }
                match version_line(text) {
                    Some((v, off, false)) => banners.push((name, v, c.span.start as usize + off)),
                    _ => named.push((name, c.span.start as usize)),
                }
            } else if let Some((v, off, _)) = version_line(text).filter(|l| in_header || l.2).filter(|_| GENERIC_BANNER.captures(text).is_none()) {
                header_versions.push((c.span.start as usize, c.span.end as usize, v, c.span.start as usize + off));
            } else if let (true, Some(caps)) = (in_header, GENERIC_BANNER.captures(text)) {
                // Any other library's banner: its name and version, by format.
                let raw = caps.get(1).or_else(|| caps.get(2)).map_or("", |m| m.as_str());
                if let Some(name) = generic_name(raw) {
                    let at = c.span.start as usize + caps.get(3).map_or(0, |m| m.start());
                    if !BANNER_NAMES.iter().any(|(_, n)| *n == name) {
                        generic_names.insert(name.clone());
                    }
                    banners.push((name, caps[3].to_string(), at));
                }
            }
        }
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
            let at = c.span.start as usize + caps.get(2).map_or(0, |m| m.start());
            banners.push((name, caps[2].to_string(), at));
        }
    }

    // 3. AST version constants.
    let mut v = ConstVisitor { b, found: Vec::new(), resolved: Vec::new(), three_revision: None, ua_members: Vec::new(), next_global: None, next_module: None };
    v.visit_program(program);
    let three_revision: Option<(String, Option<usize>)> = v
        .three_revision
        .clone()
        .or_else(|| THREE_REVISION.captures(src).map(|c| (c[1].to_string(), c.get(1).map(|m| m.start()))));
    let mut consts = v.found;
    let resolved = v.resolved;
    if let Some((version, at)) = ua_parser_version(&v.ua_members) {
        consts.push(("ua-parser-js".into(), version, UA_CONST.into(), at));
    }
    if v.next_global.is_none() && NEXT_DATA.is_match(src) {
        v.next_global = v.next_module.map(|at| (at, None));
    }
    let next_at = v.next_global.as_ref().map(|(at, _)| *at);
    if let Some((version, at)) = v.next_global.and_then(|(_, own)| own.or_else(|| next_version(src))) {
        consts.push(("next".into(), version, NEXT_CONST.into(), at));
    }

    // Version candidates for fingerprinted libraries: assignments to a learned version name,
    // nearest to the library's anchors.
    // (name, version, offset, object the name is set on)
    type Cand = (String, String, usize, Option<String>);
    let (candidates, literals): (Vec<Cand>, Vec<(String, usize)>) = if present.is_empty() && named.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        (
            VERSION_ASSIGN
                .captures_iter(src)
                .filter(|c| hyphen_release(&c[3]))
                .map(|c| (c[2].to_string(), c[3].to_string(), c.get(3).map_or(0, |m| m.start()), c.get(1).map(|m| m.as_str().to_string())))
                .chain(VERSION_GETTER.captures_iter(src).filter(|c| hyphen_release(&c[3])).filter_map(|c| {
                    let k = c.get(1).or_else(|| c.get(2))?.as_str().to_string();
                    Some((k, c[3].to_string(), c.get(3).map_or(0, |m| m.start()), None))
                }))
                // the version literal where it is unique, else the assignment
                .chain(resolved.iter().map(|(k, ver, at, o)| (k.clone(), ver.clone(), unique_literal(src, ver).unwrap_or(*at), o.clone())))
                .collect(),
            SEMVER_LIT.captures_iter(src).filter(|c| hyphen_release(&c[1])).map(|c| (c[1].to_string(), c.get(1).map_or(0, |m| m.start()))).collect(),
        )
    };
    // Version phrases ("tinymce version 7.1.2") found in the file, per library: (version,
    // phrase offset, version offset).
    let mut phrase_hits: HashMap<usize, Vec<(String, usize, usize)>> = HashMap::new();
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
                let at = m.end() + c.get(1).map_or(0, |g| g.start());
                phrase_hits.entry(db.phrase_owner[m.pattern().as_usize()]).or_default().push((c[1].to_string(), m.start(), at));
            }
        }
    }
    // Learned version patterns found in the file, per library: (version, offset of the version).
    let mut learned_hits: HashMap<usize, Vec<(String, usize)>> = HashMap::new();
    if !present.is_empty() {
        for m in LEARNED.ac.find_overlapping_iter(src) {
            if let Some(hit) = version_after(src, m.end()) {
                learned_hits.entry(LEARNED.owner[m.pattern().as_usize()]).or_default().push(hit);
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
    // A library found inside the code of a detected package that bundles it (axios inside an SDK
    // build) is part of that package: its core lies within the container's (5 % margin), and the
    // container's core reaches beyond it (a container known only by strings inside this
    // library's code says nothing).
    let span_of = |lib: usize| spans.iter().find(|s| s.0 == lib).map(|&(_, a, b)| (a, b));
    // The mirror case first: a bundler whose evidence lies entirely inside the code of a library
    // it bundles (strings of that library's releases outside the bundler's training) is not there.
    // (Curated libraries were validated by hand and are never hollow.)
    // The included library's whole extent (first to last anchor) counts: in a development build
    // its anchors are far apart and its densest run is short.
    let extents: HashMap<usize, (usize, usize)> =
        present.iter().filter_map(|p| Some((p.0, (*p.2.first()?, *p.2.last()?)))).collect();
    let extent_of = |lib: usize| extents.get(&lib).copied();
    // The bundler with more evidence than the library is no stray match (`@turf/turf` around one
    // of its modules).
    let amount: HashMap<usize, usize> = present.iter().map(|p| (p.0, p.1)).collect();
    let hollow = |lib: usize| {
        db.fps[lib].source != "curated" && span_of(lib).is_some_and(|(ca, cb)| {
            db.contains[lib].iter().chain(REL.holds(lib)).any(|&b| amount.get(&b) >= amount.get(&lib) && extent_of(b).is_some_and(|(a, b2)| {
                let m = (b2 - a) / 20;
                ca >= a.saturating_sub(m) && cb <= b2 + m
            }))
        })
    };
    // (A library inside the code of a detected package that includes it is reported as part of
    // that package: `nest`, once every finding has its evidence.)
    // ... unless ten or more of its own strings are there: an anchor of it is never a string of a
    // library it bundles, so a few may be stray but ten are its code (ECharts around zrender).
    let present: Vec<(usize, usize, Vec<usize>)> =
        present.into_iter().filter(|(lib, n, _)| !hollow(*lib) || (*n >= 10 && !by_functions.contains(lib))).collect();
    let inside = |lib: usize, p: usize| spans.iter().any(|&(l, a, b)| l == lib && a <= p && p <= b);
    // The code of a package that bundles the library is around it, not foreign to it: there, what
    // is nearer to the package's own evidence than to the library's is the package's.
    let evidence: HashMap<usize, Vec<usize>> = present.iter().map(|p| (p.0, p.2.clone())).collect();
    let distance = |lib: usize, p: usize| {
        let at = evidence.get(&lib)?;
        let i = at.partition_point(|&x| x < p);
        [i.checked_sub(1), Some(i)].into_iter().flatten().filter_map(|j| at.get(j)).map(|&x| x.abs_diff(p)).min()
    };
    let bundles = |l: usize, lib: usize| db.contains[l].contains(&lib) || REL.holds(l).contains(&lib);
    let foreign = |lib: usize, p: usize| {
        !inside(lib, p)
            && spans.iter().any(|&(l, a, b)| {
                l != lib && a <= p && p <= b && !(bundles(l, lib) && distance(lib, p).unwrap_or(usize::MAX) < distance(l, p).unwrap_or(usize::MAX))
            })
    };
    for (lib, n, positions) in present {
        let name = db.names[lib].clone();
        let fp = &db.fps[lib];
        let near = |p: usize| {
            let i = positions.partition_point(|&x| x < p);
            [i.checked_sub(1), Some(i)].into_iter().flatten().filter_map(|j| positions.get(j)).map(|&x| x.abs_diff(p)).min()
        };
        let own = spans.iter().find(|s| s.0 == lib).map(|&(_, a, b)| (a, b));
        // Distances were learned on minified builds; pretty-printed code (indentation, long names,
        // comments) spreads the same code over about four times the bytes.
        let stretch = own.map_or(1, |(a, b)| {
            let lines = src.as_bytes()[a..b].iter().filter(|&&c| c == b'\n').count();
            if b > a && lines * 1024 / (b - a) >= 8 { 4 } else { 1 }
        });
        let close = |p: usize| near(p).is_some_and(|d| d <= fp.version_max_distance * stretch) && !foreign(lib, p);
        // A version line in the header comment before the library's code, for libraries whose
        // builds state their version that way: the nearest such comment before its core, with no
        // other library's code in between and not inside another library.
        let by_header = own.filter(|_| fp.version_header).and_then(|(a, _)| {
            header_versions
                .iter()
                .filter(|h| h.1 <= a && !spans.iter().any(|&(l, a2, b2)| l != lib && ((h.1 <= a2 && a2 < a) || (a2 <= h.0 && h.0 <= b2))))
                .max_by_key(|h| h.1)
        });
        // inside its own extent first, then nearest
        let rank = |p: usize| (!inside(lib, p), near(p).unwrap_or(usize::MAX));
        // `Sortable.version = "0.7.1"`: set on an object named after the library, the version
        // attributes itself, wherever it sits in a bundle of several libraries.
        let lib_norm = name_norm(&name);
        let self_named = |o: &Option<String>| o.as_deref().is_some_and(|o| o.len() >= 3 && name_norm(o) == lib_norm);
        let by_key = candidates
            .iter()
            // exact case near its code; a name that differs only in case (axios 0.x `version`,
            // 1.x `VERSION`) only inside its own code core, where another library's constant
            // (core-js `version` next to lodash's `VERSION`) cannot be
            .filter(|(k, _, p, o)| {
                let exact = fp.version_keys.iter().any(|vk| vk == k);
                let folded = fp.version_keys.iter().any(|vk| vk.eq_ignore_ascii_case(k)) && inside(lib, *p) && !foreign(lib, *p);
                (exact && (close(*p) || self_named(o))) || folded
            })
            // a name that says "version" before other learned names (`zrender: "5.4.4"` in an
            // ECharts build is a dependency's version)
            .min_by_key(|(k, _, p, o)| (!self_named(o), !k.to_ascii_lowercase().contains("version"), rank(*p)))
            .map(|(k, v, p, _)| (k, v, p));
        let by_phrase = phrase_hits
            .get(&lib)
            .and_then(|hits| hits.iter().filter(|(_, p, _)| !foreign(lib, *p)).min_by_key(|(_, p, _)| rank(*p)));
        let nearest = literals.iter().filter(|(_, p)| fp.version_nearest && close(*p)).min_by_key(|(_, p)| rank(*p));
        // learned patterns: each distinct version at its best-placed occurrence, in or near its code
        let mut by_learned: BTreeMap<&str, usize> = BTreeMap::new();
        for (v, p) in learned_hits.get(&lib).into_iter().flatten().filter(|(_, p)| (inside(lib, *p) || close(*p)) && !foreign(lib, *p)) {
            let best = by_learned.entry(v.as_str()).or_insert(*p);
            if rank(*p) < rank(*best) {
                *best = *p;
            }
        }
        let e = entries.entry(name.clone()).or_default();
        e.positions.extend(positions.iter().copied());
        e.code_span = span_of(lib).or(e.code_span);
        e.identity = Some(if by_functions.contains(&lib) {
            e.basis.insert("function-fingerprint");
            format!("function fingerprints ({n} unique to it)")
        } else {
            e.basis.insert("fingerprint");
            e.anchor_hits = n;
            format!("fingerprint ({n} anchors)")
        });
        if !fp.version_phrases.is_empty() || fp.version_header {
            e.applicable.insert(Detector::VersionPhrase);
        }
        if !fp.version_keys.is_empty() {
            e.applicable.insert(Detector::VersionAssignment);
        }
        if fp.version_nearest {
            e.applicable.insert(Detector::NearestLiteral);
        }
        if let Some((v, _, at)) = by_phrase {
            e.add(Detector::VersionPhrase, v.clone(), Some(*at), "", Attribution::Probable, "version phrase".into());
        }
        if let Some((_, _, v, at)) = by_header {
            e.add(Detector::VersionPhrase, v.clone(), Some(*at), "", Attribution::Probable, "version line in the header comment before its code".into());
        }
        if let Some((k, v, at)) = by_key {
            e.add(Detector::VersionAssignment, v.clone(), Some(*at), "", Attribution::Probable, format!("version constant `{k}`"));
        }
        if let Some((v, at)) = nearest {
            e.add(Detector::NearestLiteral, v.clone(), Some(*at), "", Attribution::Weak, "version literal nearest to its fingerprint".into());
        }
        if LEARNED.owner.contains(&lib) {
            e.applicable.insert(Detector::LearnedPattern);
        }
        for (v, at) in by_learned {
            e.add(Detector::LearnedPattern, v.to_string(), Some(at), "", Attribution::Probable, "version pattern learned from its published builds".into());
        }
    }
    for (name, version, at) in banners {
        let e = entries.entry(name).or_default();
        e.positions.push(at);
        e.add(Detector::Banner, version, Some(at), "", Attribution::Verified, "banner comment".into());
    }
    for (name, at) in named {
        let norm = name_norm(&name);
        // `Sortable.version = "0.7.1"` under a version-less licence banner: a version set on an
        // object named after the library, when there is exactly one such version
        let own: Vec<&Cand> = candidates
            .iter()
            .filter(|(k, _, _, o)| matches!(k.as_str(), "version" | "VERSION") && o.as_deref().is_some_and(|o| o.len() >= 3 && name_norm(o) == norm))
            .collect();
        let e = entries.entry(name).or_default();
        e.positions.push(at);
        if e.identity.is_none() && e.obs.is_empty() {
            e.identity = Some("licence banner without a version".into());
            e.basis.insert("licence-banner");
            e.applicable.insert(Detector::VersionAssignment);
            let versions: BTreeSet<&str> = own.iter().map(|(_, v, _, _)| v.as_str()).collect();
            if let ([(k, v, at, _), ..], 1) = (own.as_slice(), versions.len()) {
                e.add(Detector::VersionAssignment, v.clone(), Some(*at), "", Attribution::Probable, format!("version constant `{k}` {SELF_NAMED}"));
            }
        }
    }
    for (name, version, label, at) in consts {
        let at = at.or_else(|| unique_literal(src, &version));
        let fallback = format!("ast:{label}");
        let e = entries.entry(name).or_default();
        if API_CONSTS.contains(&label.as_str()) {
            e.basis.insert("api-constant");
            e.applicable.insert(Detector::AstConstant);
            e.positions.extend(at);
            e.identity.get_or_insert_with(|| "its own API".into());
        }
        e.add(Detector::AstConstant, version, at, &fallback, Attribution::Verified, label);
    }
    // Next.js's client entry whose version is not in this file (a chunk of its own holds it)
    if let Some(at) = next_at {
        let e = entries.entry("next".into()).or_default();
        e.basis.insert("api-constant");
        e.applicable.insert(Detector::AstConstant);
        e.positions.push(at);
        e.identity.get_or_insert_with(|| "its own API".into());
    }
    if let (Some((r, at)), Some(e)) = (&three_revision, entries.get_mut("three")) {
        e.add(Detector::RevisionConstant, format!("0.{r}.0"), *at, "revision", Attribution::Verified, "REVISION constant".into());
    }
    for (name, e) in entries.iter_mut() {
        e.applicable.insert(Detector::Banner);
        if name == "jquery" || name == "angular" {
            e.applicable.insert(Detector::AstConstant);
        }
        if name == "three" {
            e.applicable.insert(Detector::RevisionConstant);
        }
    }
    // The file's name or URL names an identified library and its version.
    for (name, e) in entries.iter_mut() {
        if e.identity.is_none() {
            continue;
        }
        if let Some(v) = version_in_path(file, name) {
            e.applicable.insert(Detector::LearnedPattern);
            e.add(Detector::LearnedPattern, v, None, "file-name", Attribution::Probable, "the file name names it and its version".into());
        }
    }
    // 4a. Version database: the releases whose function and string features fit the library's
    // code best; ties and near-ties are all candidates, and too little evidence gives nothing.
    if let Some(vdb) = version_db {
        version_db_observations(&feats, vdb, &spans, &mut entries);
        build_hash_observations(src, vdb, &mut entries);
    }
    // 4b. Optional string release database (older format): one more observation (its whole tie
    // set), never an override. It also identifies a library the fingerprints missed, on strong
    // evidence only.
    if let Some(rdb) = release_db {
        let (lits, segs) = db_features(src);
        for (name, m) in rdb.scan(lits, segs, version_features(src)) {
            if m.found < 3 || m.releases.is_empty() {
                continue;
            }
            let strong = m.found >= 8 && m.coverage >= 0.5 && m.foreign == 0;
            if !entries.contains_key(&name) && !strong {
                continue;
            }
            let attribution = if m.foreign == 0 && m.coverage >= 0.5 { Attribution::Probable } else { Attribution::Weak };
            let e = entries.entry(name).or_default();
            e.obs.push(Observation {
                detector: Detector::ReleaseDb,
                candidates: m.releases.clone(),
                provenance: "release_db".into(),
                span: None,
                attribution,
                label: release_db_label(&m),
            });
        }
        for e in entries.values_mut() {
            e.applicable.insert(Detector::ReleaseDb);
        }
    }
    // A version literal set as the application's release (`SENTRY_RELEASE`, `release`, `buildId`,
    // `appVersion`) is never a library's version, whichever detector read it.
    for e in entries.values_mut() {
        let mut notes = Vec::new();
        e.obs.retain(|o| {
            let Some(key) = o.span.and_then(|(a, _)| release_key_before(src, a as usize)) else { return true };
            let key: String = key.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            notes.push(format!("{} ({}) is the application's release identifier (`{key}`), not a library version: set aside", o.candidates.join(" | "), o.label));
            false
        });
        e.notes.extend(notes);
    }
    for (name, e) in entries.iter_mut() {
        // a name a fingerprint or the curated table confirms is verified
        e.unverified_name = generic_names.contains(name)
            && e.identity.is_none()
            && !db.names.iter().any(|n| n == name)
            && !BANNER_NAMES.iter().any(|(_, c)| c == name);
    }
    // A banner that names an indexed package whose code the file does not have — its anchors
    // absent and the version database matching fewer than its minimum of that package's
    // release-specific features (enough of them recorded to tell) — directly before another
    // library's code is a foreign banner (a header pasted over another library): it is not
    // evidence of that package, and the library it heads says so.
    if let Some(vdb) = version_db {
        let foreign: Vec<(String, String)> = entries
            .iter()
            .filter(|(n, e)| {
                e.identity.is_none()
                    && e.db_fit.is_none()
                    && db.by_name.contains_key(*n)
                    && e.obs.iter().all(|o| o.detector == Detector::Banner)
                    // a release npm has, no older than the oldest recorded one, among releases
                    // recorded well enough to show its code
                    && vdb.shard(n).is_some_and(|sh| {
                        let first = sh.releases.first().and_then(|r| parse_version(r));
                        sh.counts.iter().copied().max().unwrap_or(0) >= 40
                            && e.obs.iter().all(|o| {
                                o.candidates.first().is_some_and(|v| sh.all.contains(v) && first.is_some_and(|f| parse_version(v).is_some_and(|x| x >= f)))
                            })
                    })
            })
            .filter_map(|(n, e)| {
                // the code after the banner: the identified library whose evidence comes next
                // (or around it), with no other finding's evidence in between
                let at = *e.positions.iter().min()?;
                let (host, (start, _)) = entries
                    .iter()
                    .filter(|(m, f)| *m != n && f.identity.is_some())
                    .filter_map(|(m, f)| Some((m, extent(f)?)))
                    .filter(|(_, (_, b))| *b >= at)
                    .min_by_key(|(_, (a, _))| *a)?;
                let between = entries.iter().any(|(m, f)| m != n && m != host && f.positions.iter().any(|&p| at < p && p < start));
                (!between).then(|| (n.clone(), host.clone()))
            })
            .collect();
        for (n, host) in foreign {
            if let Some(e) = entries.remove(&n) {
                let v = e.obs.first().and_then(|o| o.candidates.first()).cloned().unwrap_or_default();
                if let Some(h) = entries.get_mut(&host) {
                    h.notes.push(format!("a banner naming {n} {v} heads its code, but {n}'s code is not in the file (no anchors, no release-specific features): a foreign banner"));
                }
            }
        }
    }
    // `JSINTEL_LIBS_FLAT=1`: every finding as found (the relations builder reads them so)
    let (top, mut nested) = if *LIBS_FLAT { (entries, BTreeMap::new()) } else { nest(promote_lockstep(entries)) };
    let mut out = Vec::new();
    for (name, e) in top {
        let kids: Vec<Library> = nested
            .remove(&name)
            .unwrap_or_default()
            .into_iter()
            .flat_map(|(n, e)| split_instances(e).into_iter().map(move |e| (n.clone(), e)))
            .map(|(n, e)| library(n, e, policy))
            .collect();
        let mut libs: Vec<Library> = split_instances(e).into_iter().map(|e| library(name.clone(), e, policy)).collect();
        if let Some(first) = libs.first_mut() {
            first.includes = kids;
        }
        out.extend(libs);
    }
    out
}

/// The whole file is a recorded release build (version database hashes, as served or
/// normalised): the package is identified, and the version is exact when the hash names one
/// release. Builds that several releases share byte for byte name all of them (a tie, never
/// collapsed); a hash several packages share (aliases, forks) speaks only for a package the file
/// is already known to hold.
fn build_hash_observations(src: &str, vdb: &crate::vdb::VersionDb, entries: &mut BTreeMap<String, Entry>) {
    if !vdb.has_build_hashes() {
        return;
    }
    let mut by_pkg: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (p, v) in vdb.build_matches(src) {
        by_pkg.entry(p).or_default().push(v);
    }
    let several = by_pkg.len() > 1;
    // The library the file's first banner names: a package's published build can be a vendored
    // copy of another library (a package shipping `jquery.min.js`); the banner says whose code it is.
    let first_banner: Option<String> = entries
        .iter()
        .filter_map(|(n, e)| e.obs.iter().filter(|o| o.detector == Detector::Banner).filter_map(|o| o.span).map(|s| s.0).min().map(|at| (at, n)))
        .min()
        .map(|(_, n)| n.clone());
    for (pkg, mut versions) in by_pkg {
        let known = entries.contains_key(&pkg);
        if !known && (several || first_banner.as_ref().is_some_and(|n| *n != pkg)) {
            continue;
        }
        // (Releases can ship identical builds and only some releases' builds are recorded, so a
        // single-release match can name a neighbour of the true release. Measured on dev+cal: 2 of
        // 300 hash-decided versions; widening to the database's equal fits cost 36 right answers.)
        versions.sort_by(|a, b| parse_version(a).cmp(&parse_version(b)).then_with(|| a.cmp(b)));
        let e = entries.entry(pkg.clone()).or_default();
        e.basis.insert("build-hash");
        e.applicable.insert(Detector::BuildHash);
        if e.identity.is_none() {
            e.identity = Some(format!("identical to a published build of {pkg}"));
        }
        let label = if versions.len() == 1 {
            format!("identical to the published build of {pkg} {}", versions[0])
        } else {
            format!("identical to the published builds of {pkg} {}", versions.join(", "))
        };
        e.obs.push(Observation {
            detector: Detector::BuildHash,
            candidates: versions,
            provenance: "build_hash".into(),
            span: None,
            attribution: Attribution::Verified,
            label,
        });
    }
}

/// Packages released in lockstep with an umbrella package (`vue` pins `@vue/runtime-core`,
/// `@vue/reactivity` … at its own version in every release) are that package's code: their
/// findings join the umbrella's. Their version-database fits describe one release, so the
/// candidate sets are intersected (the best-supported one alone when they share none).
fn promote_lockstep(mut entries: BTreeMap<String, Entry>) -> BTreeMap<String, Entry> {
    let mut by_root: BTreeMap<String, Vec<(String, Entry)>> = BTreeMap::new();
    // a component that another detected package (not of the same umbrella) holds is that
    // package's (Alpine.js bundles `@vue/reactivity`)
    let parts: Vec<(String, String)> = entries
        .keys()
        .filter_map(|n| {
            let root = REL.part_of(n)?.to_string();
            let held = entries.keys().any(|y| *y != root && REL.part_of(y) != Some(root.as_str()) && holds(&entries, y, n));
            (root != *n && !held).then(|| (n.clone(), root))
        })
        .collect();
    for (name, root) in parts {
        if let Some(p) = entries.remove(&name) {
            by_root.entry(root).or_default().push((name, p));
        }
    }
    for (root, parts) in by_root {
        let how = |p: &Entry| match &p.identity {
            Some(id) => id.clone(),
            None if p.obs.iter().any(|o| o.detector == Detector::Banner) => "banner comment".into(),
            None => "identified".into(),
        };
        let list: Vec<String> = parts.iter().map(|(n, p)| format!("{n} ({})", how(p))).collect();
        let r = entries.entry(root).or_default();
        r.identity = Some(match r.identity.take() {
            Some(id) => format!("{id}; with the packages it releases in lockstep: {}", list.join(", ")),
            None => format!("the packages it releases in lockstep: {}", list.join(", ")),
        });
        let mut dbs: Vec<Observation> = Vec::new();
        r.obs.retain(|o| {
            let keep = o.detector != Detector::ReleaseDb;
            if !keep {
                dbs.push(o.clone());
            }
            keep
        });
        r.basis.insert("lockstep");
        for (n, p) in parts {
            r.basis.extend(p.basis.iter().copied());
            r.anchor_hits = r.anchor_hits.max(p.anchor_hits);
            r.positions.extend(p.positions);
            r.applicable.extend(p.applicable);
            if r.db_fit.as_ref().map_or(0, |f| f.matched) < p.db_fit.as_ref().map_or(0, |f| f.matched) {
                r.db_fit = p.db_fit;
            }
            for mut o in p.obs {
                o.label = format!("{n}: {}", o.label);
                if o.detector == Detector::ReleaseDb {
                    dbs.push(o);
                } else {
                    r.obs.push(o);
                }
            }
        }
        match dbs.len() {
            0 => {}
            1 => r.obs.extend(dbs),
            _ => {
                let common: Vec<String> = dbs[0].candidates.iter().filter(|v| dbs[1..].iter().all(|o| o.candidates.contains(v))).cloned().collect();
                if common.is_empty() {
                    // no release fits every package: the best-supported fit alone
                    let best = dbs.iter().max_by_key(|o| (o.attribution == Attribution::Probable, std::cmp::Reverse(o.candidates.len()))).cloned();
                    r.obs.extend(best);
                } else {
                    let range = match common.as_slice() {
                        [one] => one.clone(),
                        [first, .., last] => format!("{first} to {last} ({} releases)", common.len()),
                        [] => unreachable!(),
                    };
                    let probable = dbs.iter().any(|o| o.attribution == Attribution::Probable && o.candidates == common);
                    r.obs.push(Observation {
                        detector: Detector::ReleaseDb,
                        candidates: common,
                        provenance: "version_db".into(),
                        span: None,
                        attribution: if probable { Attribution::Probable } else { Attribution::Weak },
                        label: format!(
                            "version database: {range}, the releases every lockstep package fits ({})",
                            dbs.iter().map(|o| o.label.clone()).collect::<Vec<_>>().join("; ")
                        ),
                    });
                }
            }
        }
    }
    entries
}

fn extent(e: &Entry) -> Option<(usize, usize)> {
    Some((*e.positions.iter().min()?, *e.positions.iter().max()?))
}

fn extent_len(e: &Entry) -> usize {
    extent(e).map_or(0, |(a, b)| b - a)
}

/// Whether finding `y` holds finding `x` (see `nest`): `y`'s package includes `x`'s and `x` is
/// inside or next to `y`'s code, or `x` is a name only a banner gives inside `y`'s code; of two
/// findings that each include the other (a fork and its original) only the more popular holds.
fn holds(entries: &BTreeMap<String, Entry>, y: &String, x: &String) -> bool {
    let db = &*DB;
    if x == y {
        return false;
    }
    // curated first, then by popularity rank; of two equally ranked packages (two curated
    // libraries sharing code, react and react-dom) neither holds the other
    let popularity = |n: &String| db.by_name.get(n).map_or(u32::MAX, |&i| if db.fps[i].source == "curated" { 0 } else { db.fps[i].rank.unwrap_or(u32::MAX - 1) });
    let includes = |n: &str| REL.includes(n);
    let carries = |n: &str| REL.carries(n);
    // the held one by where its code is (an anchor that also occurs past its code, lodash-es
    // strings after its last function, must not stretch it out of its holder); the holder by
    // all its evidence
    let (ex, ey) = (entries[x].code_span.or_else(|| extent(&entries[x])), extent(&entries[y]));
    let inside = matches!((ex, ey), (Some((a, b)), Some((ya, yb))) if ya <= a && b <= yb);
    // within its code give or take a tenth of it (at least 4 kB): a component's banner before
    // the includer's first anchor, a plugin after its last
    let within = matches!((ex, ey), (Some((a, b)), Some((ya, yb))) if {
        let slack = ((yb - ya) / 10).max(4_096);
        ya.saturating_sub(slack) <= a && b <= yb + slack
    });
    // A name only a banner gives (no known package has it) inside a known library's code is a
    // component that library's build carries (select2's AMD loader, video.js's vtt.js):
    // measured, such names are rarely libraries of their own (4 % on the development benchmark).
    let unverified_inside = entries[x].unverified_name && !entries[y].unverified_name && inside;
    // what its own builds carry: only within its code (a library whose strings it shares, react
    // next to react-dom, has code of its own outside)
    let carried = within && carries(y).is_some_and(|s| s.contains(&name_norm(x)));
    // a dependency of the releases the code can be: any version the evidence names for `y` (or
    // any release, without version evidence) within the releases that declare it
    let versions: Vec<(u32, u32, u32)> = entries[y].obs.iter().flat_map(|o| &o.candidates).filter_map(|v| parse_version(v)).collect();
    let declared = includes(y).and_then(|s| s.get(&name_norm(x))).is_some_and(|r| match r {
        Some((a, b)) if !versions.is_empty() => versions.iter().any(|v| a <= v && v <= b),
        _ => true,
    });
    let included = declared
        && match (ex, ey) {
            (Some((a, b)), Some((ya, yb))) => {
                let w = ((yb - ya) / 2).max(20_000);
                a <= yb + w && ya.saturating_sub(w) <= b
            }
            // no location to tell a separate copy by
            _ => true,
        };
    // aliases (one code base under two names, `group`) found on the same code: the more popular
    // name holds the other
    let alias = db.by_name.get(x).is_some_and(|&i| db.fps[i].group.iter().any(|g| g == y))
        && matches!((ex, ey), (Some((a, b)), Some((ya, yb))) if a <= yb && ya <= b);
    if alias {
        return popularity(y) < popularity(x);
    }
    let ny = name_norm(y);
    let mutual = includes(x).is_some_and(|s| s.contains_key(&ny)) || carries(x).is_some_and(|s| s.contains(&ny));
    // of two that each include the other, the one with code of its own (anchors) holds a
    // banner-only one; otherwise the more popular
    let code = |n: &String| entries[n].basis.contains("fingerprint") || entries[n].basis.contains("function-fingerprint");
    let wins = match (code(y), code(x)) {
        (true, false) => true,
        (false, true) => false,
        _ => popularity(y) < popularity(x),
    };
    (unverified_inside || carried || included) && (!mutual || wins)
}

/// A finding inside (or next to) the code of another finding whose package includes it — a
/// dependency its releases declare, or code its own published builds carry (select2's AMD
/// loader, Materialize's Hammer.js) — is reported as part of that package, not as a separate
/// inclusion; so is a name only a banner gives, inside a known library's code. "Next to": within
/// half the includer's extent (at least 20 000 bytes) of it, where a bundler places a
/// dependency. Returns the top-level findings and, per top-level finding, the findings it holds.
#[allow(clippy::type_complexity)]
fn nest(entries: BTreeMap<String, Entry>) -> (BTreeMap<String, Entry>, BTreeMap<String, Vec<(String, Entry)>>) {
    let names: Vec<String> = entries.keys().cloned().collect();
    if std::env::var("JSINTEL_DEBUG_NEST").is_ok() {
        for (n, e) in &entries {
            eprintln!("nest {n}: extent {:?} positions {}", extent(e), e.positions.len());
        }
    }
    let mut parent: HashMap<String, String> = HashMap::new();
    for x in &names {
        let holder = names
            .iter()
            .filter(|y| holds(&entries, y, x))
            .max_by_key(|y| (extent_len(&entries[*y]), std::cmp::Reverse((*y).clone())));
        if let Some(y) = holder {
            parent.insert(x.clone(), y.clone());
        }
    }
    // each held finding goes to its outermost holder (a cycle keeps its members top-level)
    let root = |x: &String| -> Option<String> {
        let mut cur = parent.get(x)?;
        for _ in 0..names.len() {
            match parent.get(cur) {
                Some(p) if p == x => return None,
                Some(p) => cur = p,
                None => return Some(cur.clone()),
            }
        }
        None
    };
    let roots: HashMap<String, String> = names.iter().filter_map(|x| root(x).map(|r| (x.clone(), r))).collect();
    let mut top = BTreeMap::new();
    let mut held: BTreeMap<String, Vec<(String, Entry)>> = BTreeMap::new();
    for (name, e) in entries {
        match roots.get(&name) {
            Some(r) => held.entry(r.clone()).or_default().push((name, e)),
            None => {
                top.insert(name, e);
            }
        }
    }
    (top, held)
}

/// Version-database observations for every identified library the database knows. A library's
/// query is the
/// features inside its code: its fingerprint core widened by a fifth (at least 20 000 bytes), or
/// the whole file for a library without one, never features inside another library's core.
fn version_db_observations(feats: &crate::fnfp::Features, vdb: &crate::vdb::VersionDb, spans: &[(usize, usize, usize)], entries: &mut BTreeMap<String, Entry>) {
    let db = &*DB;
    // Shared code first: a library whose code fits an alias's or fork's releases (same code base
    // under another name) clearly better is that package.
    let names: Vec<String> = entries.keys().cloned().collect();
    for name in names {
        let Some(&lib) = db.names.iter().position(|n| *n == name).as_ref() else { continue };
        let fp = &db.fps[lib];
        // aliases and forks only: bundling is decided by the container rules on the spans
        let related: Vec<String> = fp.group.iter().filter(|r| **r != name && vdb.has(r) && !entries.contains_key(*r)).cloned().collect();
        if related.is_empty() || !vdb.has(&name) {
            continue;
        }
        let own = spans.iter().find(|s| s.0 == lib).map(|&(_, a, b)| (a, b));
        let query = region_query(feats, own, spans, lib);
        let score = |pkg: &str| vdb.shard(pkg).and_then(|s| s.attribute(&query, 0)).map_or(0i64, |f| f.matched as i64 - 2 * f.foreign as i64);
        let mine = score(&name);
        if let Some((best, other)) = related.iter().map(|r| (score(r), r)).max() {
            if best >= mine + (mine / 4).max(10) {
                let mut e = entries.remove(&name).expect("listed above");
                e.identity = Some(format!(
                    "{}; its code fits {other}'s releases better than {name}'s (version database: {best} against {mine})",
                    e.identity.clone().unwrap_or_else(|| "identified".into())
                ));
                entries.insert(other.clone(), e);
            }
        }
    }
    let names: Vec<String> = entries.keys().filter(|n| vdb.has(n)).cloned().collect();
    if names.is_empty() {
        return;
    }
    for name in names {
        let Some(shard) = vdb.shard(&name) else { continue };
        if let Some(e) = entries.get_mut(&name) {
            e.applicable.insert(Detector::ReleaseDb);
            e.published = shard.all.iter().cloned().collect();
        }
        let lib = db.names.iter().position(|n| *n == name).unwrap_or(usize::MAX);
        let own = spans.iter().find(|s| s.0 == lib).map(|&(_, a, b)| (a, b));
        let located = region_features(feats, own, spans, lib);
        let query: Vec<u64> = located.iter().map(|(h, _)| *h).collect();
        // Build differences make a few features miss: releases within 2 % of the best fit (at
        // least one feature) are candidates too (`JSINTEL_VDB_TOLERANCE`, per mille, for
        // experiments).
        let Some((foreign_all, _)) = shard.foreign_counts(&query) else { continue };
        let Some(probe) = shard.attribute(&query, 0) else { continue };
        let tolerance = (probe.matched * *VDB_TOLERANCE_PERMILLE).div_ceil(1000).max(1);
        let Some(fit) = shard.attribute(&query, tolerance) else { continue };
        let range = match fit.candidates.as_slice() {
            [one] => one.clone(),
            [first, .., last] => format!("{first} to {last} ({} releases fit equally)", fit.candidates.len()),
            [] => continue,
        };
        let attribution = if fit.candidates.len() == 1 && fit.foreign * 20 <= fit.matched { Attribution::Probable } else { Attribution::Weak };
        let e = entries.get_mut(&name).expect("listed above");
        // A library known by its banner alone has no anchors to locate its code: the densest run
        // of the features its releases record is where its code is.
        if !e.basis.contains("fingerprint") && !e.basis.contains("function-fingerprint") {
            let mut at: Vec<usize> = located.iter().filter(|(h, _)| shard.has_feature(*h)).map(|(_, p)| *p as usize).collect();
            at.sort_unstable();
            let c = core(&at, 20_000);
            if c.len() >= crate::vdb::MIN_MATCHED {
                e.positions.extend([c[0], c[c.len() - 1]]);
            }
        }
        let richest = shard.counts.iter().copied().max().unwrap_or(0);
        let thin = shard.releases.iter().zip(&shard.counts).filter(|(_, c)| **c * 4 < richest).map(|(v, _)| v.clone()).collect();
        if std::env::var("JSINTEL_DEBUG_VDB").is_ok() {
            let v: Vec<String> = shard.releases.iter().zip(&foreign_all).zip(&shard.counts).map(|((r, f), c)| format!("{r}:{f}/{c}")).collect();
            eprintln!("vdb {name}: matched {} best {} | {}", fit.matched, fit.foreign, v.join(" "));
        }
        e.db_fit = Some(DbFit {
            lacks: shard.releases.iter().cloned().zip(foreign_all).collect(),
            best: fit.foreign,
            matched: fit.matched,
            thin,
        });
        if e.identity.is_none() && fit.matched >= 4 * crate::vdb::MIN_MATCHED {
            // code that fits the package's releases confirms a name a banner gave
            e.identity = Some(format!("version database ({} of its release-specific features)", fit.matched));
            e.basis.insert("version-db");
        }
        e.obs.push(Observation {
            detector: Detector::ReleaseDb,
            candidates: fit.candidates.clone(),
            provenance: "version_db".into(),
            span: None,
            attribution,
            label: format!(
                "version database: {range}; {} release-specific features matched, {} missing in the best fit",
                fit.matched, fit.foreign
            ),
        });
    }
}

static LIBS_FLAT: LazyLock<bool> = LazyLock::new(|| std::env::var("JSINTEL_LIBS_FLAT").is_ok_and(|v| v == "1"));

/// `JSINTEL_VDB_REGION=file`: query the whole file (experiment).
static VDB_WHOLE_FILE: LazyLock<bool> = LazyLock::new(|| std::env::var("JSINTEL_VDB_REGION").is_ok_and(|v| v == "file"));

static VDB_TOLERANCE_PERMILLE: LazyLock<usize> =
    LazyLock::new(|| std::env::var("JSINTEL_VDB_TOLERANCE").ok().and_then(|v| v.parse().ok()).unwrap_or(20));

/// The file's features inside a library's code: its fingerprint core widened by a fifth (at
/// least 20 000 bytes), or the whole file without one, never inside another library's core.
fn region_query(feats: &crate::fnfp::Features, own: Option<(usize, usize)>, spans: &[(usize, usize, usize)], lib: usize) -> Vec<u64> {
    region_features(feats, own, spans, lib).into_iter().map(|(h, _)| h).collect()
}

/// The same features with their offsets.
fn region_features(feats: &crate::fnfp::Features, own: Option<(usize, usize)>, spans: &[(usize, usize, usize)], lib: usize) -> Vec<(u64, u32)> {
    if *VDB_WHOLE_FILE {
        return feats.functions.iter().chain(&feats.strings).copied().collect();
    }
    let region = own.map(|(a, b)| {
        let m = ((b - a) / 5).max(20_000);
        (a.saturating_sub(m), b + m)
    });
    let in_own = |at: usize| own.is_some_and(|(a, b)| a <= at && at <= b);
    let in_other = |at: usize| spans.iter().any(|&(l, a, b)| l != lib && a <= at && at <= b);
    let keep = |at: u32| {
        let at = at as usize;
        region.is_none_or(|(a, b)| a <= at && at <= b) && (in_own(at) || !in_other(at))
    };
    feats.functions.iter().chain(&feats.strings).filter(|(_, at)| keep(*at)).copied().collect()
}

/// Two copies of one library in one bundle (two releases concatenated, a stale vendored copy
/// next to the current one) each start with their own banner. When a library has banners with
/// different versions, the file is cut at those banners and every located observation belongs
/// to the copy whose banner precedes it; each copy whose evidence agrees on a version is
/// reported as its own instance. Evidence before the first banner, and evidence without a
/// location (the release database), stays with the whole file's entry only when no split is
/// made. A disagreement *inside* one copy is still a conflict for the policy to decide.
fn split_instances(e: Entry) -> Vec<Entry> {
    let mut banners: Vec<(u32, &str)> = e
        .obs
        .iter()
        .filter(|o| o.detector == Detector::Banner && o.candidates.len() == 1)
        .filter_map(|o| o.span.map(|(s, _)| (s, o.candidates[0].as_str())))
        .collect();
    banners.sort_unstable();
    banners.dedup_by(|a, b| a.1 == b.1 && a.0 == b.0);
    let distinct: BTreeSet<&str> = banners.iter().map(|b| b.1).collect();
    if distinct.len() < 2 {
        return vec![e];
    }
    // Region i starts at banner i (a banner's own text is in its region).
    let starts: Vec<u32> = banners.iter().map(|b| b.0).collect();
    let region = |at: u32| starts.partition_point(|&s| s <= at).checked_sub(1);
    let mut parts: Vec<Entry> = (0..starts.len())
        .map(|_| Entry {
            identity: e.identity.clone(),
            obs: Vec::new(),
            applicable: e.applicable.clone(),
            unverified_name: e.unverified_name,
            db_fit: None,
            published: e.published.clone(),
            positions: e.positions.clone(),
            code_span: e.code_span,
            notes: e.notes.clone(),
            basis: e.basis.clone(),
            anchor_hits: e.anchor_hits,
        })
        .collect();
    for o in &e.obs {
        if let Some(i) = o.span.and_then(|(s, _)| region(s)) {
            parts[i].obs.push(o.clone());
        }
    }
    // Neighbouring regions that agree (a banner repeated by a sub-module) are one copy.
    let version_of = |p: &Entry| -> Option<String> {
        let vs: BTreeSet<&String> = p.obs.iter().filter(|o| o.candidates.len() == 1).map(|o| &o.candidates[0]).collect();
        (vs.len() == 1).then(|| vs.into_iter().next().unwrap().clone())
    };
    let mut merged: Vec<Entry> = Vec::new();
    for p in parts {
        match (merged.last_mut(), version_of(&p)) {
            (Some(last), Some(v)) if version_of(last).as_deref() == Some(v.as_str()) => last.obs.extend(p.obs),
            _ => merged.push(p),
        }
    }
    merged.retain(|p| !p.obs.is_empty());
    let consistent = merged.iter().filter(|p| version_of(p).is_some()).count();
    if consistent < 2 {
        return vec![e];
    }
    merged
}

fn release_db_label(m: &crate::libdb::Match) -> String {
    let range = if m.releases.len() == 1 {
        m.releases[0].clone()
    } else {
        format!("{} to {} ({} releases with the same strings)", m.releases[0], m.releases[m.releases.len() - 1], m.releases.len())
    };
    let split = if m.version_features > 0 { format!(" (tie split by {} version features)", m.version_features) } else { String::new() };
    format!("release database: {range}{split}; {} of its strings found, {} foreign", m.found, m.foreign)
}

/// How often findings identified this way name a library that is really there, from the
/// development benchmark's measurement (name precision by identity evidence on the dev and cal
/// splits, `remediation/scripts/lib_identity_precision.py`): `high` ≥ 95 %, `medium` ≥ 80 %,
/// `low` below. A level for the kind of evidence, not a probability for this finding.
///
/// `corroborated`: a second, independent kind of evidence agrees with the fingerprints (see
/// [`corroboration`]).
fn identity_confidence(basis: &BTreeSet<&'static str>, anchors: usize, corroborated: bool) -> &'static str {
    let has = |k: &str| basis.contains(k);
    // the file is a published build of the package, byte for byte
    if has("build-hash") {
        return "high";
    }
    if has("banner-unverified") {
        return "low";
    }
    // measured on the final index (dev+cal, p8i): a banner with the package's string anchors
    // 99.9–100 %, with function fingerprints only 90.0 %; 10 or more anchors alone 93.0 %, 5–9
    // 70.3 %, under 5 47.6 %; function fingerprints alone 63.6 %; a known package's banner alone
    // 77.1 %, with a database fit 87.8 %; a version-less licence banner 69.2 %; a name only a
    // banner gives 8.6 %
    let anchors_any = has("fingerprint");
    match (has("banner"), anchors_any, has("function-fingerprint")) {
        (true, true, _) => "high",
        (true, false, true) => "medium",
        (true, false, false) if has("version-db") => "medium",
        (false, true, _) if anchors >= 10 => "medium",
        // its own API or registration, by name
        _ if has("api-constant") => "medium",
        _ if corroborated => "medium",
        _ => "low",
    }
}

/// Whether a weakly fingerprinted library has a second kind of evidence for its identity.
/// Measured on the v03-s run (dev+cal, findings that were `low`): the code around it states a
/// version npm published for that package, right in 96 of 102; at least 20 release-specific
/// features match and the best release lacks at most a fifth of them, beside five anchors or
/// function fingerprints, right in 143 of 158 (beside fewer anchors only 30 of 43: stays low).
fn corroboration(e: &Entry, obs: &[Observation]) -> bool {
    let fingerprinted = e.basis.contains("fingerprint") || e.basis.contains("function-fingerprint");
    let stated = obs.iter().any(|o| {
        matches!(o.detector, Detector::VersionPhrase | Detector::VersionAssignment | Detector::LearnedPattern)
            && o.span.is_some()
            && o.candidates.len() == 1
            && e.published(&o.candidates[0]) == Some(true)
    });
    let fits = (e.anchor_hits >= 5 || e.basis.contains("function-fingerprint"))
        && e.db_fit.as_ref().is_some_and(|f| f.matched >= 20 && f.best * 5 <= f.matched);
    fingerprinted && (stated || fits)
}

/// `JSINTEL_LIB_EVIDENCE_DUMP=<file>` (development): every library decision's full evidence —
/// all observations including those set aside or not used, identity basis, the database fit —
/// is appended to `<file>` as one JSON line per input, for replaying fusion policies offline
/// (v0.2 S5). Version strings and offsets only; no source text.
pub fn evidence_dump_path() -> Option<&'static std::path::Path> {
    static P: LazyLock<Option<std::path::PathBuf>> =
        LazyLock::new(|| std::env::var_os("JSINTEL_LIB_EVIDENCE_DUMP").filter(|v| !v.is_empty()).map(std::path::PathBuf::from));
    P.as_deref()
}

thread_local! {
    static DUMPED: std::cell::RefCell<Vec<serde_json::Value>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The evidence records collected on this thread since the last call (see
/// [`evidence_dump_path`]).
pub fn take_evidence_dump() -> Vec<serde_json::Value> {
    DUMPED.with(|d| std::mem::take(&mut *d.borrow_mut()))
}

fn dump_record(name: &str, e: &Entry, used: &[Observation], basis: &BTreeSet<&'static str>, confidence: &str, d: &fusion::Decision) {
    let ob = |o: &Observation| {
        serde_json::json!({
            "detector": o.detector.name(), "family": o.detector.family(), "candidates": o.candidates,
            "provenance": o.provenance, "span": o.span, "attribution": o.attribution.name(), "label": o.label,
            "used": used.iter().any(|u| u.detector == o.detector && u.provenance == o.provenance && u.candidates == o.candidates),
        })
    };
    let fit = e.db_fit.as_ref().map(|f| {
        serde_json::json!({ "best": f.best, "matched": f.matched, "lacks": f.lacks, "thin": f.thin.iter().collect::<BTreeSet<_>>() })
    });
    let rec = serde_json::json!({
        "name": name, "identity_basis": basis, "identity_confidence": confidence, "anchor_hits": e.anchor_hits,
        "unverified_name": e.unverified_name, "published_known": !e.published.is_empty(),
        "published": e.obs.iter().flat_map(|o| &o.candidates).filter_map(|v| e.published(v).map(|p| (v.clone(), p))).collect::<BTreeMap<_, _>>(),
        "applicable": e.applicable.iter().map(|d| d.name()).collect::<Vec<_>>(),
        "observations": e.obs.iter().map(ob).collect::<Vec<_>>(), "db_fit": fit,
        "decision": { "status": d.status.name(), "version": d.version, "how": d.how },
    });
    DUMPED.with(|v| v.borrow_mut().push(rec));
}

/// One library finding from its evidence: decision, evidence string, advisories.
fn library(name: String, e: Entry, policy: &Policy) -> Library {
    // A version that only proximity or a learned name ties to this library (a version constant,
    // a phrase, the nearest literal) and that npm never published for it is another package's
    // (zrender's version inside an ECharts build): set aside whenever the release list is known,
    // whether or not the code fits any indexed release.
    let mut set_aside: Vec<String> = Vec::new();
    let obs: Vec<Observation> = e
        .obs
        .iter()
        .filter(|o| {
            let weak = matches!(o.detector, Detector::VersionPhrase | Detector::VersionAssignment | Detector::NearestLiteral);
            let unpublished = o.candidates.len() == 1 && e.published(&o.candidates[0]) == Some(false);
            if weak && unpublished {
                set_aside.push(format!("{} ({}) is not a published release of {name}: set aside", o.candidates[0], o.label));
                return false;
            }
            // A pre-release that is not a usual one (`5.2.23-uos51.26`) or carries a hash
            // (`1.4.0-9f3c2ab`) is a build or deployment identifier, not a release npm lists:
            // only evidence that names the library may state it.
            if let (true, [v]) = (weak, o.candidates.as_slice()) {
                if let Some(why) = odd_prerelease(v) {
                    set_aside.push(format!("{v} ({}) {why}: set aside", o.label));
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();
    // Identity first (spec: reject weak package identity before voting). A finding whose
    // identity evidence is weak keeps its name, but versions that only proximity, a phrase or a
    // learned name ties to it do not vote. Evidence that names the library itself still does: a
    // banner, its own code constant (`jQuery.fn.jquery`, three's `REVISION`), a version set on an
    // object named after it, its code's fit to the version database's releases.
    let found: BTreeSet<Detector> = e.obs.iter().map(|o| o.detector).collect();
    let mut basis = e.basis.clone();
    if e.unverified_name {
        basis.insert("banner-unverified");
    } else if found.contains(&Detector::Banner) {
        basis.insert("banner");
    }
    // A licence banner with no code evidence of the package (no anchors, no function or
    // database fingerprint) says only that the text is there.
    let code_evidence = e.anchor_hits > 0 || ["fingerprint", "function-fingerprint", "version-db", "api-constant"].iter().any(|b| basis.contains(b));
    if basis.contains("licence-banner") && !code_evidence {
        basis.insert("banner-only");
    }
    let corroborated = corroboration(&e, &obs);
    let confidence = if basis.contains("banner-only") { "low" } else { identity_confidence(&basis, e.anchor_hits, corroborated) };
    let weak_identity = confidence == "low";
    let mut obs = obs;
    if weak_identity {
        let before = obs.len();
        // ... unless npm's release list for the package has that version (a published release
        // of it, not another package's number such as React's `16.8.0` beside a weak match)
        obs.retain(|o| {
            matches!(o.detector, Detector::Banner | Detector::ReleaseDb | Detector::AstConstant | Detector::RevisionConstant)
                || (o.detector == Detector::VersionAssignment && o.label.ends_with(SELF_NAMED))
                || (o.candidates.len() == 1 && e.published(&o.candidates[0]) == Some(true))
        });
        let dropped = before - obs.len();
        if dropped > 0 {
            set_aside.push(format!("identity evidence is weak: {dropped} version observation(s) from nearby code or learned names not used"));
        }
    }
    let mut d = fusion::decide(&obs, policy);
    // A stated version whose release's features fit the code clearly worse than the best fit
    // (it lacks at least max(10, a fifth of the matched features) more): the file's claim and its
    // code disagree — a conflict, never a silent replacement. A release the database did not
    // index is judged by its indexed neighbours.
    let fits: Vec<String> = obs.iter().find(|o| o.provenance == "version_db").map(|o| o.candidates.clone()).unwrap_or_default();
    // Statements that disagree, of which the code backs exactly one and contradicts the others.
    if let (fusion::Status::Conflict, Some(f)) = (d.status, &e.db_fit) {
        let stated: BTreeSet<&String> =
            obs.iter().filter(|o| o.detector != Detector::ReleaseDb && o.candidates.len() == 1).map(|o| &o.candidates[0]).collect();
        if let [s] = code_backed(&obs, &fits).into_iter().collect::<Vec<_>>().as_slice() {
            if stated.len() > 1 && stated.iter().all(|x| x == s || contradicts(f, &fits, x)) {
                let others: Vec<&str> = stated.iter().filter(|x| *x != s).map(|x| x.as_str()).collect();
                d.how = format!("stated in the code, which fits that release ({} matching features, {} missing); {} disagrees with the code", f.matched, f.best, others.join(", "));
                d.candidates = std::iter::once(((*s).clone(), 2)).chain(others.iter().map(|o| (o.to_string(), 1))).map(|(version, groups)| fusion::Candidate { version, groups, support_permille: None }).collect();
                d.version = Some((*s).clone());
                d.status = fusion::Status::Exact;
            }
        }
    }
    if let (fusion::Status::Exact, Some(f), Some(v)) = (d.status, &e.db_fit, d.version.clone()) {
        // (the database decided it, or the file is that release's published build byte for byte)
        let decided_by_db = obs.iter().any(|o| {
            (o.detector == Detector::ReleaseDb && o.label == d.how) || (o.detector == Detector::BuildHash && o.candidates.len() == 1 && o.candidates[0] == v)
        });
        let (best, matched) = (f.best, f.matched);
        // The file states more than one version of it (two copies, a stale vendored one): the
        // database's query holds both copies' code and cannot speak against either.
        let stated: BTreeSet<&String> =
            obs.iter().filter(|o| o.detector != Detector::ReleaseDb && o.candidates.len() == 1).map(|o| &o.candidates[0]).collect();
        // The code can outvote a statement (`contradicts`, `code_backed`).
        let contradicted = !decided_by_db && contradicts(f, &fits, &v);
        let in_code: BTreeSet<&String> = code_backed(&obs, &fits).into_iter().filter(|s| **s != v).collect();
        if let (true, 1, Some(s)) = (contradicted, in_code.len(), in_code.iter().next()) {
            let by = obs.iter().find(|o| o.candidates.len() == 1 && o.candidates[0] == **s).map(|o| o.label.clone()).unwrap_or_default();
            d.how = format!("{by}, and its code fits that release ({matched} matching features, {best} missing); {v} ({}) disagrees with the code", d.how);
            d.version = Some((*s).clone());
            let mut cands = vec![fusion::Candidate { version: (*s).clone(), groups: 2, support_permille: None }];
            cands.push(fusion::Candidate { version: v.clone(), groups: 1, support_permille: None });
            d.candidates = cands;
        } else if contradicted && stated.len() <= 1 && f.lacks(&v).is_none() {
            d.how = format!("conflicting evidence: {v} ({}) but its code fits {} ({matched} matching features, {best} missing)", d.how, fits.join(" | "));
            d.status = fusion::Status::Conflict;
            d.version = None;
            let mut cands = vec![fusion::Candidate { version: v.clone(), groups: 1, support_permille: None }];
            cands.extend(fits.iter().map(|f| fusion::Candidate { version: f.clone(), groups: 1, support_permille: None }));
            d.candidates = cands;
        } else
        // only a release with enough recorded features can contradict, on enough evidence
        if let Some(fx) = f.lacks(&v).filter(|_| !decided_by_db && matched >= 20 && stated.len() <= 1) {
            if fx >= best + (matched / 5).max(10) {
                let db = obs.iter().find(|o| o.provenance == "version_db");
                let fits = db.map(|o| o.candidates.clone()).unwrap_or_default();
                let which = if f.lacks.iter().any(|(r, _)| *r == v) {
                    format!("release {v} lacks")
                } else {
                    format!("the indexed releases next to {v} (not indexed) lack at least")
                };
                d.how = format!(
                    "conflicting evidence: {v} ({}) but its code fits {} better (version database: {which} {fx} of {matched} matching features, the best fit {best})",
                    d.how,
                    fits.join(" | ")
                );
                d.status = fusion::Status::Conflict;
                d.version = None;
                let mut cands = vec![fusion::Candidate { version: v.clone(), groups: 1, support_permille: None }];
                cands.extend(fits.into_iter().map(|f| fusion::Candidate { version: f, groups: 1, support_permille: None }));
                d.candidates = cands;
            }
        }
        // A stated version the database cannot judge (older than every indexed release, or one
        // npm never published) against a clear single-release fit of enough features: the
        // claim and the code disagree.
        if d.status == fusion::Status::Exact && !decided_by_db && stated.len() <= 1 && matched >= 20 && f.lacks(&v).is_none() {
            let db = obs.iter().find(|o| o.detector == Detector::ReleaseDb && o.attribution == Attribution::Probable && !o.candidates.contains(&v));
            let oldest = f.lacks.first().and_then(|(r, _)| parse_version(r));
            let below = parse_version(&v).zip(oldest).is_some_and(|(x, o)| x < o);
            if let Some(db) = db.filter(|_| below || e.published(&v) == Some(false)) {
                let why = if below { "older than every indexed release" } else { "not a published release" };
                d.how = format!("conflicting evidence: {v} ({}, {why}) but its code fits {} ({matched} matching features)", d.how, db.candidates.join(" | "));
                d.status = fusion::Status::Conflict;
                d.version = None;
                let mut cands = vec![fusion::Candidate { version: v, groups: 1, support_permille: None }];
                cands.extend(db.candidates.iter().map(|f| fusion::Candidate { version: f.clone(), groups: 1, support_permille: None }));
                d.candidates = cands;
            }
        }
    }
    if evidence_dump_path().is_some() {
        dump_record(&name, &e, &obs, &basis, confidence, &d);
    }
    let mut evidence = match &e.identity {
        Some(id) => format!("{id}; version: {}", d.how),
        None => d.how.clone(),
    };
    for s in set_aside.iter().chain(&e.notes) {
        evidence = format!("{evidence}; {s}");
    }
    // The release database's view is always stated, also when it did not decide.
    if let Some(db) = e.obs.iter().find(|o| o.detector == Detector::ReleaseDb) {
        if d.how != db.label {
            evidence = format!("{evidence}; {}", db.label);
        }
    }
    let version = d.version.clone().unwrap_or_else(|| "unknown".to_string());
    let exact = d.status == fusion::Status::Exact;
    // Confirmed advisories need an exact version of an identity of at least medium confidence;
    // anything weaker gets them as possible advisories only.
    let confirmed = if exact && !e.unverified_name && !weak_identity { advisories(&name, &version) } else { vec![] };
    if e.unverified_name {
        evidence = format!("{evidence} (name as the banner writes it; not matched to a known package)");
    }
    // What would apply if a candidate is the real version: possible, not confirmed.
    let mut possible_advisories: Vec<String> = Vec::new();
    if exact && weak_identity {
        for a in advisories(&name, &version) {
            possible_advisories.push(format!("if this is {name} {version} (weak identity): {a}"));
        }
    }
    if !exact {
        for c in &d.candidates {
            for a in advisories(&name, &c.version) {
                let line = format!("if {}: {a}", c.version);
                if !possible_advisories.contains(&line) {
                    possible_advisories.push(line);
                }
            }
        }
    }
    Library {
        identity_basis: basis.iter().map(|b| b.to_string()).collect(),
        identity_confidence: Some(confidence.to_string()),
        extent: jsintel_core::Extent(e.code_span.or_else(|| extent(&e)).map(|(a, b)| (a as u32, b as u32))),
        advisories: confirmed,
        advisories_from: "built-in".into(),
        version_status: Some(d.status.name().to_string()),
        version_policy: Some(policy.label()),
        version_candidates: if d.candidates.len() > 1 || !exact {
            d.candidates
                .iter()
                .map(|c| VersionCandidate { version: c.version.clone(), groups: c.groups, support_permille: c.support_permille })
                .collect()
        } else {
            vec![]
        },
        version_evidence: e
            .obs
            .iter()
            .map(|o| VersionEvidence {
                detector: o.detector.name().into(),
                family: o.detector.family().into(),
                status: if o.candidates.len() == 1 { "candidate".into() } else { "ambiguous".into() },
                candidates: o.candidates.clone(),
                provenance: o.provenance.clone(),
                attribution: o.attribution.name().into(),
                span: o.span,
                details: o.label.clone(),
            })
            .collect(),
        version_abstained: e.applicable.difference(&found).map(|d| d.name().to_string()).collect(),
        possible_advisories,
        name_source: e.unverified_name.then(|| "banner-unverified".to_string()),
        includes: vec![],
        name,
        version,
        evidence,
    }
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

#[cfg(test)]
mod tests {
    #[test]
    fn a_stable_only_release_list_cannot_rule_out_a_pre_release() {
        let e = Entry { published: ["2.0.0".to_string(), "2.1.0".to_string()].into_iter().collect(), ..Default::default() };
        assert_eq!(e.published("2.1.0"), Some(true));
        assert_eq!(e.published("2.0.5"), Some(false));
        assert_eq!(e.published("2.2.0-rc.1"), None);
        assert_eq!(Entry::default().published("2.1.0"), None);
    }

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
