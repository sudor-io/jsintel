//! Library version evidence fusion (decision record JSINTEL-LIB-001).
//!
//! Every version detector emits observations; none overrides another. Observations that
//! share the same underlying fact (the same version literal in the source, the same
//! comment) form one evidence group and count once. A policy then decides:
//!
//! - **conservative** (default): library-specific explicit evidence first (banner, AST
//!   version constant, revision constant), then version phrases and learned version
//!   assignments, then the literal nearest to the fingerprint, then the optional release
//!   database. The first tier with evidence decides; if its groups disagree the result is a
//!   conflict (no version), and weaker evidence never overrides stronger evidence. A
//!   database tie is reported as a candidate set, never as its first release.
//! - **majority** (experimental): one vote per independent group (an ambiguous group splits
//!   its vote); a strict plurality wins, otherwise no version.
//! - **weighted** (experimental): reliability-weighted fusion with weights from an
//!   explicitly supplied configuration. No weights ship as defaults; the illustrative ones
//!   in the decision record are not calibrated.
//!
//! "Support" is the normalized evidence support of a candidate, NOT a probability of being
//! correct; it is reported in per mille.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use serde::Deserialize;

/// Version detectors, in the order of the pre-fusion precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Detector {
    Banner,
    AstConstant,
    RevisionConstant,
    VersionPhrase,
    VersionAssignment,
    NearestLiteral,
    ReleaseDb,
    /// The whole file is byte-identical to a published release build (version database hashes).
    BuildHash,
    /// A version pattern learned from the library's own published builds (`data/libver.json`),
    /// or the file name / URL naming the library and its version.
    LearnedPattern,
}

/// Detectors a weights file must give (the 0.2 set; newer detectors have defaults, see
/// `Weights::weight`).
pub const DETECTORS: [Detector; 7] = [
    Detector::Banner,
    Detector::AstConstant,
    Detector::RevisionConstant,
    Detector::VersionPhrase,
    Detector::VersionAssignment,
    Detector::NearestLiteral,
    Detector::ReleaseDb,
];

impl Detector {
    pub fn name(self) -> &'static str {
        match self {
            Detector::Banner => "banner",
            Detector::AstConstant => "ast_constant",
            Detector::RevisionConstant => "revision_constant",
            Detector::VersionPhrase => "version_phrase",
            Detector::VersionAssignment => "version_assignment",
            Detector::NearestLiteral => "nearest_literal",
            Detector::ReleaseDb => "release_db",
            Detector::BuildHash => "build_hash",
            Detector::LearnedPattern => "learned_pattern",
        }
    }

    pub fn family(self) -> &'static str {
        match self {
            Detector::Banner => "explicit_comment",
            Detector::AstConstant | Detector::RevisionConstant | Detector::VersionAssignment => {
                "explicit_code"
            }
            Detector::VersionPhrase => "explicit_text",
            Detector::NearestLiteral => "proximity",
            Detector::ReleaseDb => "database",
            Detector::BuildHash => "exact_build",
            Detector::LearnedPattern => "explicit_learned",
        }
    }

    /// Conservative-policy tier: 0 library-specific explicit (and the exact build, and a version
    /// pattern the library's own releases state their version with), 1 learned explicit,
    /// 2 proximity, 3 database.
    fn tier(self) -> u8 {
        match self {
            Detector::Banner | Detector::AstConstant | Detector::RevisionConstant | Detector::BuildHash | Detector::LearnedPattern => 0,
            Detector::VersionPhrase | Detector::VersionAssignment => 1,
            Detector::NearestLiteral => 2,
            Detector::ReleaseDb => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Attribution {
    /// The evidence names the library (banner) or is its own API (jQuery.fn.jquery).
    Verified,
    /// Unique to the library and inside its extent (phrase, learned version key, clean DB fit).
    Probable,
    /// Proximity only, or a database fit with foreign strings or low coverage.
    Weak,
}

impl Attribution {
    pub fn name(self) -> &'static str {
        match self {
            Attribution::Verified => "verified",
            Attribution::Probable => "probable",
            Attribution::Weak => "weak",
        }
    }
}

/// One detector's output for one library in one file.
#[derive(Debug, Clone)]
pub struct Observation {
    pub detector: Detector,
    /// One version, or several equally supported ones (a database tie).
    pub candidates: Vec<String>,
    /// The underlying fact: `@<offset>` of the version literal, `comment@<offset>`, `db`.
    /// Observations with the same provenance and candidates are one evidence group.
    pub provenance: String,
    pub span: Option<(u32, u32)>,
    pub attribution: Attribution,
    /// Human-readable label, as in pre-fusion evidence strings ("banner comment", …).
    pub label: String,
}

/// Experimental weighted-fusion configuration (`--lib-weights`), versioned.
#[derive(Debug, Clone, Deserialize)]
pub struct Weights {
    pub schema: String,
    pub id: String,
    /// True only if the weights were fitted on a calibration split; reported with results.
    #[serde(default)]
    pub calibrated: bool,
    /// Detector name → reliability weight (0..1).
    pub weights: HashMap<String, f64>,
    /// Attribution quality → multiplier (0..1): verified, probable, weak.
    pub quality: HashMap<String, f64>,
    pub min_support: f64,
    pub min_margin: f64,
    pub min_score: f64,
}

impl Weights {
    pub fn from_json(text: &str) -> Result<Weights, String> {
        let w: Weights = serde_json::from_str(text).map_err(|e| e.to_string())?;
        if w.schema != "jsintel-lib-weights/1" {
            return Err(format!(
                "unsupported schema '{}' (expected jsintel-lib-weights/1)",
                w.schema
            ));
        }
        for d in DETECTORS {
            match w.weights.get(d.name()) {
                Some(v) if (0.0..=1.0).contains(v) => {}
                Some(v) => return Err(format!("weight for {} is {v}, outside 0..1", d.name())),
                None => return Err(format!("no weight for detector {}", d.name())),
            }
        }
        for q in ["verified", "probable", "weak"] {
            match w.quality.get(q) {
                Some(v) if (0.0..=1.0).contains(v) => {}
                _ => {
                    return Err(format!(
                        "quality multiplier for {q} missing or outside 0..1"
                    ));
                }
            }
        }
        for (k, v) in [("min_support", w.min_support), ("min_margin", w.min_margin)] {
            if !(0.0..=1.0).contains(&v) {
                return Err(format!("{k} is {v}, outside 0..1"));
            }
        }
        if !w.min_score.is_finite() || w.min_score < 0.0 {
            return Err(format!("min_score is {}, must be ≥ 0", w.min_score));
        }
        Ok(w)
    }

    fn weight(&self, o: &Observation) -> f64 {
        let w = match (self.weights.get(o.detector.name()), o.detector) {
            (Some(&w), _) => w,
            (None, Detector::BuildHash) => 1.0,
            (None, Detector::LearnedPattern) => self.weights.get("version_phrase").copied().unwrap_or(0.0),
            (None, _) => 0.0,
        };
        w * self.quality[o.attribution.name()]
    }
}

#[derive(Debug, Clone, Default)]
pub enum Policy {
    #[default]
    Conservative,
    Majority,
    Weighted(Arc<Weights>),
}

impl Policy {
    pub fn label(&self) -> String {
        match self {
            Policy::Conservative => "conservative".into(),
            Policy::Majority => "majority (experimental)".into(),
            Policy::Weighted(w) => format!(
                "weighted (experimental; weights '{}', {})",
                w.id,
                if w.calibrated {
                    "calibrated"
                } else {
                    "NOT calibrated"
                }
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// One version is supported (and nothing at least as strong disagrees).
    Exact,
    /// Evidence of equal standing names different versions.
    Conflict,
    /// Only an indistinguishable candidate set (a database tie) is known.
    Ambiguous,
    /// No version evidence.
    Unknown,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Status::Exact => "exact",
            Status::Conflict => "conflict",
            Status::Ambiguous => "ambiguous",
            Status::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub version: String,
    /// Independent evidence groups that support it.
    pub groups: u32,
    /// Normalized evidence support in per mille (majority and weighted policies only).
    pub support_permille: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub status: Status,
    pub version: Option<String>,
    /// Every version some evidence supports, the decided one first.
    pub candidates: Vec<Candidate>,
    /// Human-readable reason ("banner comment", "conflicting evidence: …").
    pub how: String,
}

/// An evidence group: observations of one underlying fact.
struct Group<'o> {
    members: Vec<&'o Observation>,
    candidates: Vec<String>,
}

impl Group<'_> {
    fn tier(&self) -> u8 {
        self.members
            .iter()
            // builds that several releases share byte for byte are a tie, like a database fit
            .map(|o| if o.detector == Detector::BuildHash && o.candidates.len() > 1 { 3 } else { o.detector.tier() })
            .min()
            .unwrap_or(u8::MAX)
    }
    /// The member that speaks for the group: strongest tier, then pre-fusion precedence.
    fn lead(&self) -> &Observation {
        self.members
            .iter()
            .min_by_key(|o| (o.detector.tier(), o.detector))
            .unwrap()
    }
}

fn groups(obs: &[Observation]) -> Vec<Group<'_>> {
    let mut by: BTreeMap<(String, Vec<String>), Vec<&Observation>> = BTreeMap::new();
    for o in obs.iter().filter(|o| !o.candidates.is_empty()) {
        let mut c = o.candidates.clone();
        c.sort();
        c.dedup();
        by.entry((o.provenance.clone(), c)).or_default().push(o);
    }
    by.into_iter()
        .map(|((_, candidates), members)| Group {
            members,
            candidates,
        })
        .collect()
}

/// Versions with the number of groups that support each.
fn tally(gs: &[Group]) -> BTreeMap<String, u32> {
    let mut t = BTreeMap::new();
    for g in gs {
        for v in &g.candidates {
            *t.entry(v.clone()).or_insert(0) += 1;
        }
    }
    t
}

fn candidates(
    gs: &[Group],
    chosen: Option<&str>,
    support: Option<&BTreeMap<String, f64>>,
) -> Vec<Candidate> {
    let total: f64 = support.map(|s| s.values().sum()).unwrap_or(0.0);
    let mut out: Vec<Candidate> = tally(gs)
        .into_iter()
        .map(|(version, groups)| {
            let support_permille = support.and_then(|s| {
                (total > 0.0).then(|| {
                    ((s.get(&version).copied().unwrap_or(0.0) / total) * 1000.0).round() as u32
                })
            });
            Candidate {
                version,
                groups,
                support_permille,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        (Some(b.version.as_str()) == chosen)
            .cmp(&(Some(a.version.as_str()) == chosen))
            .then(b.support_permille.cmp(&a.support_permille))
            .then(b.groups.cmp(&a.groups))
            .then(a.version.cmp(&b.version))
    });
    out
}

fn conflict_how(gs: &[&Group]) -> String {
    let mut parts: BTreeSet<String> = BTreeSet::new();
    for g in gs {
        parts.insert(format!("{} ({})", g.candidates.join(" | "), g.lead().label));
    }
    format!(
        "conflicting evidence: {}",
        parts.into_iter().collect::<Vec<_>>().join(", ")
    )
}

pub fn decide(obs: &[Observation], policy: &Policy) -> Decision {
    let gs = groups(obs);
    if gs.is_empty() {
        return Decision {
            status: Status::Unknown,
            version: None,
            candidates: vec![],
            how: "no version found".into(),
        };
    }
    match policy {
        Policy::Conservative => conservative(&gs),
        Policy::Majority => {
            let mut votes: BTreeMap<String, f64> = BTreeMap::new();
            for g in &gs {
                for v in &g.candidates {
                    *votes.entry(v.clone()).or_insert(0.0) += 1.0 / g.candidates.len() as f64;
                }
            }
            scored(
                &gs,
                votes,
                |top, second, _| top >= 1.0 && top > second,
                "majority of independent evidence groups",
            )
        }
        Policy::Weighted(w) => {
            let mut score: BTreeMap<String, f64> = BTreeMap::new();
            for g in &gs {
                // Capped: a group counts with its strongest member, never the sum.
                let wg = g.members.iter().map(|o| w.weight(o)).fold(0.0, f64::max);
                for v in &g.candidates {
                    *score.entry(v.clone()).or_insert(0.0) += wg / g.candidates.len() as f64;
                }
            }
            let total: f64 = score.values().sum();
            let (ms, mm, msc) = (w.min_support, w.min_margin, w.min_score);
            scored(
                &gs,
                score,
                move |top, second, _| {
                    total > 0.0 && top / total >= ms && (top - second) / total >= mm && top >= msc
                },
                "reliability-weighted evidence",
            )
        }
    }
}

fn conservative(gs: &[Group]) -> Decision {
    for tier in 0..=3u8 {
        let in_tier: Vec<&Group> = gs.iter().filter(|g| g.tier() == tier).collect();
        if in_tier.is_empty() {
            continue;
        }
        let versions: BTreeSet<&String> = in_tier.iter().flat_map(|g| &g.candidates).collect();
        let single = in_tier.iter().all(|g| g.candidates.len() == 1);
        if versions.len() == 1 && single {
            let v = (*versions.iter().next().unwrap()).clone();
            let lead = in_tier
                .iter()
                .map(|g| g.lead())
                .min_by_key(|o| o.detector)
                .unwrap();
            return Decision {
                status: Status::Exact,
                candidates: candidates(gs, Some(&v), None),
                version: Some(v),
                how: lead.label.clone(),
            };
        }
        // Two ties that share releases agree (the file is the same build in 3.3.3 and 3.3.4, and
        // its code fits 3.0.0 to 3.3.4): the shared releases are what both allow. One left is
        // that release; a disagreement is only an empty intersection.
        if tier == 3 && in_tier.len() > 1 {
            let mut shared: Vec<&String> = in_tier[0].candidates.iter().collect();
            shared.retain(|v| in_tier[1..].iter().all(|g| g.candidates.contains(v)));
            if let [first, .., last] = shared.as_slice() {
                return Decision {
                    status: Status::Ambiguous,
                    version: None,
                    candidates: shared.iter().map(|v| Candidate { version: (*v).clone(), groups: in_tier.len() as u32, support_permille: None }).collect(),
                    how: format!("{} releases fit all of its evidence ({first} to {last})", shared.len()),
                };
            }
            if let [one] = shared.as_slice() {
                return Decision {
                    status: Status::Exact,
                    candidates: candidates(gs, Some(one), None),
                    version: Some((*one).clone()),
                    how: format!("the only release that fits all of its evidence: {}", in_tier[0].lead().label),
                };
            }
        }
        let status = if tier == 3 && in_tier.len() == 1 {
            Status::Ambiguous
        } else {
            Status::Conflict
        };
        let how = if status == Status::Ambiguous {
            in_tier[0].lead().label.clone()
        } else {
            conflict_how(&in_tier)
        };
        return Decision {
            status,
            version: None,
            candidates: candidates(gs, None, None),
            how,
        };
    }
    unreachable!("groups are never empty here")
}

fn scored(
    gs: &[Group],
    score: BTreeMap<String, f64>,
    accept: impl Fn(f64, f64, f64) -> bool,
    label: &str,
) -> Decision {
    let mut ranked: Vec<(&String, f64)> = score.iter().map(|(v, s)| (v, *s)).collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(b.0)));
    let top = ranked.first().map_or(0.0, |x| x.1);
    let second = ranked.get(1).map_or(0.0, |x| x.1);
    if accept(top, second, ranked.iter().map(|x| x.1).sum()) {
        let v = ranked[0].0.clone();
        return Decision {
            status: Status::Exact,
            candidates: candidates(gs, Some(&v), Some(&score)),
            how: format!("{label} ({} group(s))", gs.len()),
            version: Some(v),
        };
    }
    let only_db = gs.len() == 1 && gs[0].tier() == 3;
    let status = if only_db {
        Status::Ambiguous
    } else {
        Status::Conflict
    };
    let refs: Vec<&Group> = gs.iter().collect();
    Decision {
        status,
        version: None,
        candidates: candidates(gs, None, Some(&score)),
        how: conflict_how(&refs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(d: Detector, v: &[&str], prov: &str) -> Observation {
        let attribution = match d {
            Detector::Banner | Detector::AstConstant | Detector::RevisionConstant => {
                Attribution::Verified
            }
            Detector::NearestLiteral => Attribution::Weak,
            _ => Attribution::Probable,
        };
        Observation {
            detector: d,
            candidates: v.iter().map(|s| s.to_string()).collect(),
            provenance: prov.into(),
            span: None,
            attribution,
            label: d.name().into(),
        }
    }

    /// Illustrative weights from the decision record (NOT calibrated; tests only).
    fn illustrative() -> Policy {
        Policy::Weighted(Arc::new(
            Weights::from_json(include_str!(
                "../tests/fixtures/lib-weights-illustrative.json"
            ))
            .unwrap(),
        ))
    }

    use Detector::*;

    #[test]
    fn explicit_version_beats_a_wrong_database_fit() {
        let obs = [
            o(AstConstant, &["3.7.1"], "@10"),
            o(ReleaseDb, &["3.6.1"], "db"),
        ];
        let d = decide(&obs, &Policy::Conservative);
        assert_eq!(
            (d.status, d.version.as_deref()),
            (Status::Exact, Some("3.7.1"))
        );
        assert_eq!(
            d.candidates.len(),
            2,
            "the disagreeing database fit is still reported"
        );
        assert_eq!(d.candidates[0].version, "3.7.1");
    }

    #[test]
    fn two_ties_that_share_releases_agree() {
        let d = decide(&[o(BuildHash, &["1.0.0", "1.0.1"], "build_hash"), o(ReleaseDb, &["1.0.0", "1.0.1", "1.1.0"], "db")], &Policy::Conservative);
        assert_eq!((d.status, d.version.as_deref()), (Status::Ambiguous, None));
        assert_eq!(d.candidates.iter().map(|c| c.version.as_str()).collect::<Vec<_>>(), ["1.0.0", "1.0.1"]);
        let d = decide(&[o(BuildHash, &["1.0.0", "1.0.1"], "build_hash"), o(ReleaseDb, &["1.0.1", "1.1.0"], "db")], &Policy::Conservative);
        assert_eq!((d.status, d.version.as_deref()), (Status::Exact, Some("1.0.1")));
        let d = decide(&[o(BuildHash, &["1.0.0", "1.0.1"], "build_hash"), o(ReleaseDb, &["2.0.0", "2.1.0"], "db")], &Policy::Conservative);
        assert_eq!(d.status, Status::Conflict, "nothing in common is a conflict");
    }

    #[test]
    fn a_database_tie_is_never_collapsed() {
        let d = decide(
            &[o(ReleaseDb, &["1.0.0", "1.0.1", "1.0.2"], "db")],
            &Policy::Conservative,
        );
        assert_eq!((d.status, d.version), (Status::Ambiguous, None));
        assert_eq!(d.candidates.len(), 3);
        let d = decide(&[o(ReleaseDb, &["1.0.1"], "db")], &Policy::Conservative);
        assert_eq!(
            (d.status, d.version.as_deref()),
            (Status::Exact, Some("1.0.1"))
        );
        for p in [Policy::Majority, illustrative()] {
            let d = decide(&[o(ReleaseDb, &["1.0.0", "1.0.1"], "db")], &p);
            assert_eq!((d.status, d.version), (Status::Ambiguous, None));
        }
    }

    #[test]
    fn the_same_literal_counts_once() {
        // AST constant, assignment regex and nearest literal all saw the literal at @100.
        let obs = [
            o(AstConstant, &["3.7.1"], "@100"),
            o(VersionAssignment, &["3.7.1"], "@100"),
            o(NearestLiteral, &["3.7.1"], "@100"),
            o(VersionPhrase, &["3.6.0"], "@900"),
            o(Banner, &["3.6.0"], "@900"),
        ];
        assert_eq!(groups(&obs).len(), 2);
        let d = decide(&obs, &Policy::Majority);
        assert_eq!(
            (d.status, d.version),
            (Status::Conflict, None),
            "1 group against 1 group: no majority"
        );
        assert!(
            d.candidates
                .iter()
                .all(|c| c.groups == 1 && c.support_permille == Some(500))
        );
    }

    #[test]
    fn weaker_evidence_never_overrides_stronger() {
        let obs = [
            o(Banner, &["2.0.0"], "@1"),
            o(VersionAssignment, &["1.0.0"], "@50"),
            o(VersionPhrase, &["1.0.0"], "@60"),
            o(NearestLiteral, &["1.0.0"], "@70"),
            o(ReleaseDb, &["1.0.0"], "db"),
        ];
        let d = decide(&obs, &Policy::Conservative);
        assert_eq!(
            (d.status, d.version.as_deref(), d.how.as_str()),
            (Status::Exact, Some("2.0.0"), "banner")
        );
        // Weighted mode with the illustrative (uncalibrated) weights lets four medium/weak
        // groups outvote one banner. That is why weighted mode is experimental and why the
        // conservative policy is the default until weights are calibrated.
        let d = decide(&obs, &illustrative());
        assert_eq!(d.version.as_deref(), Some("1.0.0"));
        assert!(d.candidates.iter().all(|c| c.support_permille.is_some()));
    }

    #[test]
    fn strong_evidence_that_disagrees_is_a_conflict() {
        let obs = [
            o(Banner, &["3.7.1"], "@1"),
            o(AstConstant, &["1.12.4"], "@500"),
        ];
        let d = decide(&obs, &Policy::Conservative);
        assert_eq!((d.status, d.version), (Status::Conflict, None));
        assert!(
            d.how.contains("3.7.1") && d.how.contains("1.12.4"),
            "{}",
            d.how
        );
    }

    #[test]
    fn precedence_inside_a_tier_names_the_lead() {
        let obs = [
            o(AstConstant, &["1.12.4"], "@5"),
            o(Banner, &["1.12.4"], "@1"),
        ];
        assert_eq!(decide(&obs, &Policy::Conservative).how, "banner");
    }

    #[test]
    fn no_evidence() {
        let d = decide(&[], &Policy::Conservative);
        assert_eq!(
            (d.status, d.version, d.how.as_str()),
            (Status::Unknown, None, "no version found")
        );
    }

    #[test]
    fn repeated_observations_do_not_amplify_a_weighted_vote() {
        let one = [
            o(NearestLiteral, &["1.0.0"], "@7"),
            o(Banner, &["2.0.0"], "@1"),
        ];
        let mut many = one.to_vec();
        for _ in 0..10 {
            many.push(o(NearestLiteral, &["1.0.0"], "@7"));
        }
        let (a, b) = (
            decide(&one, &illustrative()),
            decide(&many, &illustrative()),
        );
        assert_eq!(a.candidates, b.candidates);
        assert_eq!(b.version.as_deref(), Some("2.0.0"));
    }

    #[test]
    fn majority_needs_a_strict_plurality() {
        let obs = [
            o(Banner, &["1.0.0"], "@1"),
            o(VersionPhrase, &["1.0.0"], "@2"),
            o(NearestLiteral, &["2.0.0"], "@3"),
        ];
        let d = decide(&obs, &Policy::Majority);
        assert_eq!(
            (d.status, d.version.as_deref()),
            (Status::Exact, Some("1.0.0"))
        );
        assert_eq!(d.candidates[0].support_permille, Some(667));
    }

    #[test]
    fn weights_are_validated() {
        let good = include_str!("../tests/fixtures/lib-weights-illustrative.json");
        assert!(Weights::from_json(good).is_ok());
        assert!(Weights::from_json(&good.replace("jsintel-lib-weights/1", "x")).is_err());
        assert!(Weights::from_json(&good.replace("\"banner\": 0.95", "\"banner\": 1.5")).is_err());
        assert!(Weights::from_json(&good.replace("\"release_db\"", "\"other\"")).is_err());
        assert!(!Weights::from_json(good).unwrap().calibrated);
    }
}
