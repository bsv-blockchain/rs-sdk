//! Differential parity test: Rust TOTP against the normative `@bsv/sdk` reference.
//!
//! Every expected value here was emitted by the real built TypeScript SDK, not
//! hand-written and not produced by the Rust code itself. Regenerate with:
//!
//! ```sh
//! node tests/vectors/gen_totp_parity.mjs [path/to/@bsv/sdk]
//! ```
//!
//! The vectors pin three things that a same-implementation test cannot catch:
//! the legacy unpadded truncation, the asymmetric skew window, and the exact
//! wording of every bound the reference enforces.

use bsv::totp::{TotpAlgorithm, TotpError, TotpOptions, TotpValidateOptions, TOTP};
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/totp_ts_parity.json");

fn corpus() -> Value {
    serde_json::from_str(VECTORS).expect("totp_ts_parity.json must parse")
}

/// Secrets keyed by the generator's names, so the JSON stays readable.
fn secret(name: &str) -> Vec<u8> {
    match name {
        "ascii20" => b"12345678901234567890".to_vec(),
        "ascii32" => b"12345678901234567890123456789012".to_vec(),
        "ascii64" => b"1234567890123456789012345678901234567890123456789012345678901234".to_vec(),
        "short" => b"seed".to_vec(),
        other => panic!("vector references unknown secret {other}"),
    }
}

fn algorithm(name: &str) -> TotpAlgorithm {
    TotpAlgorithm::parse(name).unwrap_or_else(|_| panic!("unknown algorithm {name}"))
}

/// The corpus must come from the reference, and say which version it was.
#[test]
fn corpus_is_attributed_to_the_reference() {
    let corpus = corpus();
    let gen = &corpus["generator"];
    assert_eq!(
        gen["package"].as_str().unwrap(),
        "@bsv/sdk",
        "expected values must come from the reference package"
    );
    assert!(
        gen["deterministic"].as_bool().unwrap(),
        "a nondeterministic generator would make this test flaky"
    );
    // 4.1.1 is the checkout this port targets; the crate's own pinned baseline
    // is 2.4.1, and totp semantics are unchanged between them.
    assert_eq!(gen["version"].as_str().unwrap(), "4.1.1");
}

#[test]
fn generation_matches_the_reference() {
    let corpus = corpus();
    let cases = corpus["cases"].as_array().unwrap();
    assert!(
        cases.len() >= 55,
        "expected the full algorithm x timestamp x width matrix"
    );

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let secret = secret(case["secret"].as_str().unwrap());
        let opts = TotpOptions::at_millis(case["timestamp"].as_u64().unwrap())
            .with_digits(case["digits"].as_u64().unwrap() as u32)
            .with_period(case["period"].as_u64().unwrap())
            .with_algorithm(algorithm(case["algorithm"].as_str().unwrap()));

        let legacy = TOTP::generate(&secret, &opts).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(legacy, case["legacy"].as_str().unwrap(), "{name} legacy path");

        let secure = TOTP::generate_secure(&secret, &opts).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(secure, case["secure"].as_str().unwrap(), "{name} secure path");
    }
}

/// The one case that proves the legacy path does not zero-pad.
///
/// The generator searched the timestamp space for a counter whose truncated
/// decimal form is shorter than the requested width, because that is the only
/// situation where truncation and padding differ.
#[test]
fn legacy_path_truncates_where_secure_path_pads() {
    let corpus = corpus();
    let case = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c.get("note").is_some())
        .expect("corpus must contain the unpadded-legacy probe case");

    let digits = case["digits"].as_u64().unwrap() as usize;
    let secret = secret(case["secret"].as_str().unwrap());
    let opts = TotpOptions::at_millis(case["timestamp"].as_u64().unwrap())
        .with_digits(digits as u32)
        .with_algorithm(algorithm(case["algorithm"].as_str().unwrap()));

    let legacy = TOTP::generate(&secret, &opts).unwrap();
    let secure = TOTP::generate_secure(&secret, &opts).unwrap();

    assert_eq!(legacy, case["legacy"].as_str().unwrap());
    assert_eq!(secure, case["secure"].as_str().unwrap());
    assert!(
        legacy.chars().count() < digits,
        "probe case must be shorter than the width, got {legacy:?} at width {digits}"
    );
    assert_eq!(
        secure.chars().count(),
        digits,
        "the secure path must always pad to the full width"
    );
    assert_ne!(legacy, secure, "the two conventions must differ here");
    assert!(
        secure.ends_with(&legacy),
        "both derive from the same truncated value; only padding differs"
    );
}

#[test]
fn validation_verdicts_match_the_reference() {
    let corpus = corpus();
    let cases = corpus["validate"].as_array().unwrap();
    assert!(cases.len() >= 28, "skew and trim cases must all be present");

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let secret = secret(case["secret"].as_str().unwrap());
        let opts = TotpValidateOptions::at_millis(case["timestamp"].as_u64().unwrap())
            .with_digits(case["digits"].as_u64().unwrap() as u32)
            .with_skew(case["skew"].as_u64().unwrap())
            .with_algorithm(algorithm(case["algorithm"].as_str().unwrap()));
        let passcode = case["passcode"].as_str().unwrap();
        let want = case["expect"].as_bool().unwrap();

        let got = TOTP::validate_secure(&secret, passcode, &opts)
            .unwrap_or_else(|e| panic!("{name}: unexpected error {e}"));
        assert_eq!(got, want, "{name}: validate verdict diverged");
    }
}

/// Each rejected input must fail in Rust too, with a message that states the
/// same numeric contract the reference states.
#[test]
fn rejection_messages_state_the_same_bounds_as_the_reference() {
    let corpus = corpus();
    let ts: u64 = 59_000;
    let secret = secret("ascii20");

    // Replay each reference rejection and capture the Rust message.
    let mut actual: Vec<(&str, String)> = Vec::new();
    let mut record = |name: &'static str, result: Result<(), TotpError>| {
        let err = result.expect_err("reference rejects this case, so Rust must too");
        actual.push((name, err.to_string()));
    };

    record("digits-zero", TOTP::generate(&secret, &TotpOptions::at_millis(ts).with_digits(0)).map(|_| ()));
    record("digits-eleven", TOTP::generate(&secret, &TotpOptions::at_millis(ts).with_digits(11)).map(|_| ()));
    record("period-zero", TOTP::generate(&secret, &TotpOptions::at_millis(ts).with_period(0)).map(|_| ()));
    record(
        "period-over-max",
        TOTP::generate(&secret, &TotpOptions::at_millis(ts).with_period(86_401)).map(|_| ()),
    );
    record(
        "skew-over-max",
        TOTP::validate_secure(
            &secret,
            "123456",
            &TotpValidateOptions::at_millis(ts).with_skew(101),
        )
        .map(|_| ()),
    );
    record(
        "empty-secret",
        TOTP::generate(b"", &TotpOptions::at_millis(ts)).map(|_| ()),
    );

    let expected: Vec<(&str, &str)> = corpus["throws"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["name"].as_str().unwrap() != "unknown-algorithm")
        .map(|t| (t["name"].as_str().unwrap(), t["message"].as_str().unwrap()))
        .collect();

    assert_eq!(actual.len(), expected.len());
    for (name, got) in &actual {
        let want = expected
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("no reference message recorded for {name}"))
            .1;
        assert_eq!(got, want, "{name}: error message must state the same bound");
    }
}

/// The reference validates its algorithm at runtime; Rust makes the bad state
/// unrepresentable, so the only reachable path is parsing the wire spelling.
#[test]
fn algorithm_set_is_closed_in_rust_and_rejected_at_parse() {
    assert_eq!(TotpAlgorithm::parse("SHA-1").unwrap().as_str(), "SHA-1");
    assert_eq!(TotpAlgorithm::parse("SHA-256").unwrap().as_str(), "SHA-256");
    assert_eq!(TotpAlgorithm::parse("SHA-512").unwrap().as_str(), "SHA-512");

    let err = TotpAlgorithm::parse("SHA-3").unwrap_err();
    let corpus = corpus();
    let want = corpus["throws"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "unknown-algorithm")
        .unwrap()["message"]
        .as_str()
        .unwrap();
    assert_eq!(err.to_string(), want);
    assert!(matches!(err, TotpError::UnsupportedAlgorithm));
}
