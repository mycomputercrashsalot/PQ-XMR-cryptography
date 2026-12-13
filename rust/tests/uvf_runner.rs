//! the test of the universal vector format runner: the corpus at the repository's vectors
//! directory answers the report a consumer reads -- the known answers, the fixtures, the
//! negatives, and the named skips

use monero_pq::uvf::run_corpus;

#[test]
fn the_corpus_answers_the_runner() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors");
    let report = run_corpus(dir).expect("the corpus run");
    // the root fix for the count drift: the expected file count reads from the attestation's
    // own signed manifest, the same source of truth the corpus discipline maintains, so a
    // corpus growth updates the attestation (which the discipline already demands) and this
    // test follows it -- the manual re-baseline that broke three times is gone
    let attestation: serde_json::Value = serde_json::from_str(
        include_str!("../../vectors/CORPUS-ATTESTATION.json"),
    )
    .expect("the attestation's shape");
    let signed_count = attestation["entries"].as_array().expect("the manifest's entries").len();
    // the walker sees one file more than the signed entries: the attestation itself, which
    // the walk names as a skip -- the count follows the signed manifest plus that one
    assert_eq!(report.files, signed_count + 1, "every vector file the walker found answers the count the attestation signed, plus the attestation itself");
    assert_eq!(report.known_answers, 60, "the ML-KEM and the hqc known-answer suites, the twenty round-3 pairs the plan asked the judge to judge");
    assert_eq!(report.fixtures, 7, "the envelope fixtures and the two per-lane quad walks");
    assert_eq!(report.negatives, 12, "the negative vectors, the newer entries' four negatives among them");
    assert_eq!(report.skipped, 25, "the 20 slh-dsa suites, the attestation, the registry-compat fixture, the multi-recipient fixture, the hqc nist anchor (the round-4 shapes the c lane holds), and the fuzz regression seed file, all named");
    assert_eq!(report.failures, 0, "no failures");
}
