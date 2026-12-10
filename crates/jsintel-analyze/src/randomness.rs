//! Is a string key material (random) or structure (words, identifiers, counters)?
//!
//! Two calibrated tests replace fixed Shannon-entropy thresholds:
//!
//! * [`random_like`]: the entropy of a token's random part compared with what a random string of
//!   the same length over the same alphabet shows. A fixed threshold cannot do this: 3.5 bits
//!   rejects about one in five genuinely random 32-character hex keys (their expected entropy is
//!   3.61) while accepting long camel-case identifiers. The bound used here, the exact expected
//!   entropy minus `3/√n`, keeps more than 99.9 % of random strings for every length and alphabet
//!   (checked by simulation for lengths 12–128 and alphabets of 16–94 symbols).
//! * [`wordiness`]: the share of letters that sit in word-like runs under a letter-bigram model of
//!   English words (`bigram.rs`). It is used where the name gives little evidence (a bare `key`):
//!   on the real-world corpus (dev+cal) it removes all 72 identifier-like values (TypeScript
//!   message keys, `TIME_24_WITH_SECONDS`, `getXAxisTickTextY2Overflow`) that pass the other
//!   tests under such names, at a cost of one of 245 synthetic secrets under such names.

use crate::bigram::BIGRAM;

/// Expected plug-in (Shannon) entropy in bits of `n` independent uniform draws over `m` symbols:
/// `m · Σₖ P(count = k) · −(k/n)·log₂(k/n)` with `count ~ Binomial(n, 1/m)`.
pub fn expected_entropy(n: usize, m: f64) -> f64 {
    if n < 2 || m < 2.0 {
        return 0.0;
    }
    let (nf, p) = (n as f64, 1.0 / m);
    let mut pmf = (1.0 - p).powf(nf); // P(count = 0)
    let mut sum = 0.0;
    for k in 1..=n {
        let kf = k as f64;
        pmf *= (nf - kf + 1.0) / kf * p / (1.0 - p);
        if pmf < 1e-300 && kf > nf * p {
            break;
        }
        let f = kf / nf;
        sum += pmf * (-f * f.log2());
    }
    m * sum
}

fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| -(c as f64 / n) * (c as f64 / n).log2()).sum()
}

/// Alphabet size implied by the character classes present: hex (16), or lower/upper letters and
/// digits plus the separators of base64/base64url (`+/-_.~`) one by one, or 32 printable symbols.
pub fn alphabet(s: &str) -> f64 {
    let b = s.as_bytes();
    if !b.is_empty() && b.iter().all(u8::is_ascii_digit) {
        return 10.0;
    }
    if !b.is_empty() && (b.iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c)) || b.iter().all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(c))) {
        return 16.0;
    }
    let mut m = 0.0;
    if b.iter().any(u8::is_ascii_lowercase) {
        m += 26.0;
    }
    if b.iter().any(u8::is_ascii_uppercase) {
        m += 26.0;
    }
    if b.iter().any(u8::is_ascii_digit) {
        m += 10.0;
    }
    let mut syms: Vec<u8> = b.iter().copied().filter(|c| !c.is_ascii_alphanumeric()).collect();
    syms.sort_unstable();
    syms.dedup();
    if syms.iter().all(|c| b"+/-_.~".contains(c)) {
        m += syms.len() as f64;
    } else {
        m += 32.0;
    }
    m.max(2.0)
}

/// The random part of a token: without `=` padding; after a short letter prefix when the rest
/// is hex (`SK` + 32 hex, Twilio API keys); the longest piece between `-_.:` separators when that
/// piece is long (`xoxb-…-…-<random>`, `dop_v1_<hex>`, `key-<hex>`).
pub fn body(s: &str) -> &str {
    let t = s.trim_end_matches('=');
    let letters = t.bytes().take_while(u8::is_ascii_alphabetic).count();
    if (1..=8).contains(&letters) {
        let rest = t[letters..].trim_start_matches(['_', '-']);
        if rest.len() >= 16 && rest.bytes().all(|c| c.is_ascii_hexdigit()) && alphabet(rest) == 16.0 {
            return rest;
        }
    }
    let longest = t.split(['-', '_', '.', ':']).max_by_key(|p| p.len()).unwrap_or(t);
    if longest.len() >= 12 && longest.len() < t.len() { longest } else { t }
}

/// The random part of `s` looks like random draws over its alphabet (see the module docs).
pub fn random_like(s: &str) -> bool {
    let b = body(s);
    let n = b.len();
    if n < 8 || periodic(b.as_bytes()) {
        return false;
    }
    entropy(b) >= expected_entropy(n, alphabet(b)) - 3.0 / (n as f64).sqrt()
}

/// A repetition of a shorter block (`12345678` twice, `abcabcabc`): never random.
fn periodic(b: &[u8]) -> bool {
    (1..=b.len() / 2).any(|p| (p..b.len()).all(|i| b[i] == b[i - p]))
}

/// A token's descriptive prefix (`sb_secret_`, `myco-key-`): up to two short words before a `_`
/// or `-`, kept only when at least 16 characters follow. Word checks look past it.
pub fn strip_prefix(s: &str) -> &str {
    let b = s.as_bytes();
    let word = |from: usize, max: usize| -> Option<usize> {
        let first = *b.get(from)?;
        if !first.is_ascii_alphabetic() {
            return None;
        }
        let len = b[from..].iter().take_while(|c| c.is_ascii_alphanumeric()).count();
        (len <= max && matches!(b.get(from + len), Some(b'_' | b'-'))).then_some(from + len + 1)
    };
    let mut end = match word(0, 11) {
        Some(e) => e,
        None => return s,
    };
    if let Some(e) = word(end, 6) {
        end = e;
    }
    if s.len() - end >= 16 { &s[end..] } else { s }
}

/// Average bits per letter by which the bigram model prefers `run` (a lower-case word with its
/// boundaries) over uniformly random letters.
fn word_score(run: &[u8]) -> f64 {
    let mut prev = 0usize;
    let mut bits = 0.0;
    for &c in run.iter().chain(std::iter::once(&0u8)) {
        let cur = if c == 0 { 0 } else { (c.to_ascii_lowercase() - b'a' + 1) as usize };
        bits += BIGRAM[prev * 27 + cur] as f64 / 16.0;
        prev = cur;
    }
    let steps = (run.len() + 1) as f64;
    27f64.log2() - bits / steps
}

/// Share of the letters of `s` that sit in word-like runs: letter runs of three or more, split at
/// lower→upper case changes (camelCase), whose bigram score is above 0.3 bit per letter.
pub fn wordiness(s: &str) -> f64 {
    let b = s.as_bytes();
    let letters = b.iter().filter(|c| c.is_ascii_alphabetic()).count();
    if letters == 0 {
        return 0.0;
    }
    let mut wordy = 0usize;
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        while i < b.len() && b[i].is_ascii_alphabetic() && !(b[i].is_ascii_uppercase() && b[i - 1].is_ascii_lowercase()) {
            i += 1;
        }
        let run = &b[start..i];
        if run.len() >= 3 && word_score(run) > 0.3 {
            wordy += run.len();
        }
    }
    wordy as f64 / letters as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_entropy_matches_known_values() {
        // simulated means: 3.611 (32 hex), 4.033 (20 of 62), 5.182 (64 of 64)
        assert!((expected_entropy(32, 16.0) - 3.611).abs() < 0.005);
        assert!((expected_entropy(20, 62.0) - 4.033).abs() < 0.005);
        assert!((expected_entropy(64, 64.0) - 5.182).abs() < 0.005);
    }

    #[test]
    fn random_tokens_pass_and_structure_does_not() {
        // synthetic values; provider prefixes are split (`concat!`) so repository secret scanners
        // do not take them for live credentials
        for s in [
            "ed18731b608e76eb0c0deb873ca6cccd", // 32 hex, entropy 3.35 (a fixed 3.5 rejected it)
            "5834c7e61510b0070005404c037b6586",
            concat!("SK", "d1d185eee1cc8d54851e2495c1c171d0"),
            concat!("xoxp", "-858564323537-160500533582-djqStiEVXWNj5T6ZczTNUnBk"),
            concat!("dop_v1", "_167b6b3b6ff1b699c988991fefb0dafc11f0e0155e9ef55d0917f5a6d365a322"),
            "o_*6bhBrY^#3I61Iu",
            "khzyhPYL/I2i+BL5Y7oUPgYMY1TjrqlRYULcBIaN",
        ] {
            assert!(random_like(s), "{s}");
        }
        for s in ["aaaaaaaaaaaaaaaa1", "1234567812345678", "abababababababab12"] {
            assert!(!random_like(s), "{s}");
        }
        // an upper-case identifier is as diverse as random text over its alphabet: entropy cannot
        // tell, the word model can (next test)
        assert!(random_like("TIME_24_WITH_SECONDS"));
    }

    #[test]
    fn words_and_identifiers_are_wordy() {
        for s in ["Property_assignment_expected_1136", "getXAxisTickTextY2Overflow", "user-settings-panel-2", "Octal_digit_expected_1178", "TIME_24_WITH_SECONDS"] {
            assert!(wordiness(strip_prefix(s)) >= 0.4, "{s} {}", wordiness(strip_prefix(s)));
        }
        for s in ["lHADlYh9AMALijemVIYgFXOdXevO4AHZmBko356qvgpxs2FPAznLzi8GqAiFH0dQ", "V6APZ$TGOrAVDCQ4ButTOA", "pBgqfvXvpE92g5QYOvw4ClAL6FcS8oNxxCUEhOQ/miC="] {
            assert!(wordiness(s) < 0.4, "{s} {}", wordiness(s));
        }
        assert_eq!(strip_prefix(concat!("sb_secret", "_jsi2yDQUds7Js6da32M8Mr94Sf4tQ5wUTIVJgZU1")), "jsi2yDQUds7Js6da32M8Mr94Sf4tQ5wUTIVJgZU1");
        assert_eq!(strip_prefix("short_x"), "short_x");
    }
}
