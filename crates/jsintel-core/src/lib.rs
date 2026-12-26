//! Shared data model for jsintel. Pure types, no logic beyond small helpers.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EndpointKind {
    Http,
    Websocket,
    Eventsource,
    Beacon,
}

/// Where in the analysed file something was found (1-based line, 0-based column).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Location {
    pub line: u32,
    pub column: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    /// HTTP method when known (`GET`, `POST`, …).
    pub method: Option<String>,
    /// URL template. Unresolved pieces appear as `{name}` holes.
    pub url: String,
    pub kind: EndpointKind,
    /// Which pattern produced this endpoint: fetch, axios, jquery, xhr, wrapper, string, …
    pub source: String,
    pub confidence: Confidence,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub query_params: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub body_params: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub headers: Vec<String>,
    pub location: Location,
}

impl Endpoint {
    /// Identity used for dedupe and diffing.
    pub fn key(&self) -> (Option<&str>, &str) {
        (self.method.as_deref(), self.url.as_str())
    }
}

/// What a found value is, as far as static evidence allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SecretClass {
    /// A credential that must not be exposed.
    #[default]
    Sensitive,
    /// An identifier the provider designs to be visible in browsers (publishable keys, DSNs,
    /// site keys, client IDs, anon JWTs). Exposure alone is not a finding.
    Public,
    /// The evidence does not say which: e.g. an `apiKey` of no known provider, or a value
    /// shaped like a UUID or hash in a credential-named slot.
    Unknown,
    /// A value published in a provider's documentation (`AKIAIOSFODNN7EXAMPLE`, Stripe's docs
    /// test key) or a credential shown in a documentation comment (`@example`, "e.g."): valid
    /// syntax, nothing to rotate.
    Example,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Secret {
    pub kind: String,
    /// Redacted preview, or the full value when the caller opted in.
    pub value: String,
    pub location: Location,
    /// Further places the same value occurs in this input (at most 20); `location` is the
    /// strongest occurrence (a live assignment rather than a documentation example).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub also_at: Vec<Location>,
    /// How to judge it, e.g. that a key type is public by design.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub note: Option<String>,
    #[serde(default)]
    pub class: SecretClass,
    /// How sure the detector is that this is a real value of `kind` (provider format: high;
    /// credential-named variable: low).
    #[serde(default = "secret_confidence_default")]
    pub confidence: Confidence,
}

fn secret_confidence_default() -> Confidence {
    Confidence::High
}

/// How a reference to another script was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptSource {
    /// Enumerated from a webpack runtime's chunk-filename function.
    WebpackChunk,
    /// `import("./x.js")`.
    DynamicImport,
    /// Next.js `_buildManifest.js` / `_ssgManifest.js`.
    NextManifest,
    /// A string literal that names a `.js` file.
    StringRef,
    /// `<script src>` / `<link rel=modulepreload|preload>` in HTML.
    HtmlTag,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ScriptRef {
    /// As written in the source (often relative to the bundle's public path).
    pub url: String,
    pub source: ScriptSource,
}

/// Where a link was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LinkSource {
    /// An HTML tag: `<a href>`, a frame, a canonical or alternate page, a `data-href` attribute.
    Markup,
    /// A host the page connects to early: `<link rel="preconnect">`, `dns-prefetch`.
    ResourceHint,
    /// A value in a page's JSON data, or in JSON kept inside a script's string.
    Data,
    /// An HTML template an AngularJS application loads (`templateUrl`).
    Template,
}

/// An address a page or script names without calling it: where a visitor can go, a host it
/// connects to. Kept apart from `Endpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageLink {
    /// As written, entities decoded and the fragment removed.
    pub url: String,
    pub source: LinkSource,
    pub location: Location,
}

/// A GraphQL operation found in the code.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GraphqlOp {
    /// `query`, `mutation`, `subscription`, or `persisted` (only a hash is known).
    pub operation: String,
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub variables: Vec<String>,
    /// Persisted-query sha256 hash.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub hash: Option<String>,
    /// Full document text when available (tagged templates, strings).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub document: Option<String>,
    pub location: Location,
}

/// A path from attacker-influenced input to a dangerous DOM/JS sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomFlow {
    /// e.g. `innerHTML`, `eval`, `document.write`, `location`.
    pub sink: String,
    /// e.g. `location.hash`, `message event data`.
    pub source: String,
    /// Extra context (e.g. "origin checked in handler").
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub note: Option<String>,
    pub location: Location,
}

/// A third-party library identified in the bundle.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Library {
    pub name: String,
    pub version: String,
    /// `banner-unverified` when the name is as a banner wrote it and matches no known package
    /// (fingerprint table, curated names): shown, but never used to look advisories up.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub name_source: Option<String>,
    /// How it was identified (banner comment, version constant, …).
    pub evidence: String,
    /// Known advisories for this version.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub advisories: Vec<String>,
    /// Where `advisories` came from: "built-in" (a small seed table, not exhaustive)
    /// or "osv.dev".
    #[serde(default = "builtin")]
    pub advisories_from: String,
    /// `exact`, `conflict` (evidence of equal standing disagrees), `ambiguous` (only an
    /// indistinguishable candidate set is known) or `unknown`; `version` is "unknown" unless
    /// exact. Schema 2; absent in 0.1 reports.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub version_status: Option<String>,
    /// The version decision policy (`conservative`, or an experimental one).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub version_policy: Option<String>,
    /// Every version some evidence supports, the decided one first (listed when there is more
    /// than one, or no decision).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub version_candidates: Vec<VersionCandidate>,
    /// Every version observation, for audit and later calibration.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub version_evidence: Vec<VersionEvidence>,
    /// Detectors that apply to this library but found no version.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub version_abstained: Vec<String>,
    /// Advisories of candidate versions when the version is not exact: what would apply if
    /// that candidate is the real version. Not confirmed findings.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub possible_advisories: Vec<String>,
    /// Packages found inside this library's code that are part of it: dependencies its
    /// releases declare and code its own published builds carry (select2's bundled AMD loader,
    /// ajv's `fast-uri`), reported here rather than as separate inclusions. Each is a full
    /// finding (version, advisories).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub includes: Vec<Library>,
    /// What identified the library: `banner` (a banner names a known package), `fingerprint`
    /// (strings unique to it), `function-fingerprint`, `version-db` (code that fits its
    /// releases), `lockstep` (packages it releases in lockstep), `licence-banner`,
    /// `banner-unverified`, `sourcemap-path`, `api-constant` (its own published API or
    /// registration, by name: `window.next`, what React DOM registers).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub identity_basis: Vec<String>,
    /// `high`, `medium` or `low`: how often findings identified this way named a library that was
    /// really there, measured on the development benchmark (≥ 95 %, ≥ 80 %, below). A level for
    /// the kind of evidence, not a probability for this finding.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub identity_confidence: Option<String>,
    /// Byte range of the library's code in the analysed text, when known. Not serialised: used
    /// locally (the AI review skips identified library code); reports are unchanged.
    #[serde(skip)]
    pub extent: Extent,
}

/// A library's byte range in the analysed text: local metadata that is never serialised and
/// never takes part in comparisons (a report read back from JSON equals the one written).
#[derive(Debug, Clone, Copy, Default)]
pub struct Extent(pub Option<(u32, u32)>);

impl PartialEq for Extent {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for Extent {}
impl PartialOrd for Extent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Extent {
    fn cmp(&self, _: &Self) -> std::cmp::Ordering {
        std::cmp::Ordering::Equal
    }
}

impl Library {
    /// True unless the version is unknown or the decision was not exact. Reports saved by
    /// 0.1 have no status: their version counts if it is not "unknown".
    pub fn version_is_exact(&self) -> bool {
        self.version != "unknown" && self.version_status.as_deref().is_none_or(|s| s == "exact")
    }

    /// This library and every package it includes, depth first.
    pub fn with_included(&self) -> Vec<&Library> {
        let mut out = vec![self];
        for l in &self.includes {
            out.extend(l.with_included());
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VersionCandidate {
    pub version: String,
    /// Independent evidence groups supporting it (observations of one source fact count once).
    pub groups: u32,
    /// Normalized evidence support, per mille, for the experimental scoring policies. NOT a
    /// probability of being correct (uncalibrated).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub support_permille: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VersionEvidence {
    /// banner, ast_constant, revision_constant, version_phrase, version_assignment,
    /// nearest_literal, release_db, build_hash, learned_pattern.
    pub detector: String,
    /// explicit_comment, explicit_code, explicit_text, explicit_learned, proximity, database,
    /// exact_build.
    pub family: String,
    /// `candidate` (one version) or `ambiguous` (several, e.g. a database tie).
    pub status: String,
    pub candidates: Vec<String>,
    /// The underlying source fact; observations with the same provenance are one group.
    pub provenance: String,
    /// verified, probable, weak.
    pub attribution: String,
    /// Byte span of the version text in the analysed (decoded) input.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub span: Option<(u32, u32)>,
    pub details: String,
}

fn builtin() -> String {
    "built-in".into()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Path or URL of the analysed file. Sources rebuilt from a source map are named
    /// `<map url>!<original path>`.
    pub file: String,
    /// The file or page whose analysis led to this one (crawl mode).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub discovered_from: Option<String>,
    pub sha256: String,
    pub bytes: usize,
    pub endpoints: Vec<Endpoint>,
    pub secrets: Vec<Secret>,
    pub sourcemaps: Vec<String>,
    pub hosts: Vec<String>,
    /// Other scripts this file can load (lazy chunks, dynamic imports, manifests).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub scripts: Vec<ScriptRef>,
    /// Links of a page or script (see [`LinkSource`]) that are not already endpoints, routes or
    /// scripts, one per URL.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub links: Vec<PageLink>,
    /// Client-side routes (router configs, Next.js pages).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub routes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub graphql: Vec<GraphqlOp>,
    /// Candidate DOM XSS flows (hints for manual review, not confirmed bugs).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub dom_flows: Vec<DomFlow>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub libraries: Vec<Library>,
    /// Webpack public path (`__webpack_require__.p = "…"`) when it is a constant.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub public_path: Option<String>,
    pub parse_errors: usize,
    /// Set when the file was not analysed (too large, nested too deeply, …).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub skipped: Option<String>,
    /// How the input was read and analysed: status, encoding, parse mode, limits and
    /// diagnostics. Added in schema 2; absent in reports saved by 0.1.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub input: Option<InputInfo>,
}

impl Report {
    /// Analysis status; reports saved by 0.1 have no `input` and count as complete unless
    /// they were skipped.
    pub fn status(&self) -> AnalysisStatus {
        match &self.input {
            Some(i) => i.status,
            None if self.skipped.is_some() => AnalysisStatus::Skipped,
            None => AnalysisStatus::Complete,
        }
    }
}

/// Whether an input was fully analysed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AnalysisStatus {
    /// Decoded without loss and parsed without errors.
    #[default]
    Complete,
    /// Analysed, but some of it may be missing: parse errors, lossy decoding, recovered
    /// characters. Findings are usable; absence of a finding proves less.
    Partial,
    /// Not analysed (resource limit); no findings.
    Skipped,
    /// Could not be read or analysed at all.
    Failed,
}

/// One machine-readable diagnostic about the input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Stable identifier, e.g. `size-limit`, `nesting-limit`, `lossy-decoding`,
    /// `nul-recovered`, `parse-errors`, `language-fallback`, `html-content`.
    pub code: String,
    pub message: String,
}

/// How an input was read and analysed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct InputInfo {
    pub status: AnalysisStatus,
    /// `utf-8`, `utf-8-bom`, `utf-16le`, `utf-16be` (source encoding of the bytes read).
    pub encoding: String,
    /// Parse mode used: `javascript`, `jsx`, `typescript`, `tsx`, `html` (inline scripts),
    /// `sfc` (Vue/Svelte script blocks); empty when nothing was parsed.
    pub language: String,
    /// Configured per-input size limit in bytes (raw and decoded size are both checked).
    pub max_bytes: u64,
    /// Configured bracket-nesting limit.
    pub max_nesting: u64,
    /// Measured bracket nesting (conservative: may over-count, never under-counts brackets
    /// outside strings, comments and template text).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub nesting: Option<u64>,
    /// Estimated depth of the deepest syntax-tree path, in bracket levels: bracket nesting plus
    /// unbracketed operator/member/call/statement chains (a chain link counts a third of a level).
    /// Inputs above the safety bound are skipped instead of exhausting the stack.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub expression_depth: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub diagnostics: Vec<Diagnostic>,
}
