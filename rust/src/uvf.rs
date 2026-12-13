//! the universal vector format runner: the crate's publishable conformance harness, the
//! thing a consumer (carrot.rs, fcmp, a stranger) runs against the corpus without touching
//! this repository's test suite.
//!
//! the runner walks a directory of vector files and answers each one it can hold: the
//! ML-KEM known-answer suites (the deterministic encapsulation and the decapsulation under
//! the vector's own keys), the envelope fixtures (the differential open), and the negative
//! vectors (the uniform rejection). the SLH-DSA known-answer suites and the corpus
//! attestation are named as skipped -- this crate holds no SLH-DSA -- so the report counts
//! what ran, what passed, what rejected, and what the crate cannot judge.
//!
//!     let report = monero_pq::uvf::run_corpus("../vectors").unwrap();
//!     assert_eq!(report.failures, 0);

use std::path::Path;

use kem::Decapsulate;
use ml_kem::kem::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Encoded, EncodedSizeUser, EncapsulateDeterministic, MlKem1024, MlKem1024Params, MlKem768, MlKem768Params};

use crate::{
    decrypt, open_authenticated, decrypt_triple, MoneroPqKeyPair, MoneroPqSigningKeyPair,
    MoneroPqTripleKeyPair, MLKEM768_PRIVATE_LENGTH, MLKEM768_PUBLIC_LENGTH,
    X25519_PRIVATE_LENGTH, X25519_PUBLIC_LENGTH,
};

/// the report of one corpus run: what the walker found, what ran, what held
#[derive(Debug, Default, PartialEq)]
pub struct CorpusReport {
    /// every vector file the walker found
    pub files: usize,
    /// the known-answer suites that ran and held
    pub known_answers: usize,
    /// the fixtures that opened to their expected payloads
    pub fixtures: usize,
    /// the negatives that answered the uniform rejection
    pub negatives: usize,
    /// the files this crate cannot judge, named in the report's text
    pub skipped: usize,
    /// the failures: any file that ran and did not hold
    pub failures: usize,
}

/// the one vector's shape, which every runner of every language reads
#[derive(serde::Deserialize)]
struct Vector {
    #[allow(dead_code)]
    algorithm: String,
    input: serde_json::Value,
    #[serde(default)]
    expected: Option<serde_json::Value>,
    #[serde(default, rename = "failureMode")]
    failure_mode: Option<String>,
}

/// runs the corpus at the directory, answering the report
pub fn run_corpus(dir: &str) -> Result<CorpusReport, String> {
    let mut report = CorpusReport::default();
    let path = Path::new(dir);
    let mut names: Vec<String> = std::fs::read_dir(path)
        .map_err(|e| format!("the corpus directory {}: {}", dir, e))?
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            if name.ends_with(".json") {
                Some(name)
            } else {
                None
            }
        })
        .collect();
    names.sort();

    for name in &names {
        report.files += 1;
        let text = std::fs::read_to_string(path.join(name))
            .map_err(|e| format!("the vector file {}: {}", name, e))?;
        if name == "CORPUS-ATTESTATION.json" {
            // the attestation's shape differs from the vectors': the manifest and the
            // signature, not the input and the expected -- named as skipped, not parsed
            report.skipped += 1;
            continue;
        }
        if name == "registry-compat-fixture.json" {
            // the registry-compatibility fixture's shape is the kotlin drill's: the entries
            // map with their own keys, not the universal vector's input and expected -- the
            // kotlin's compat drill consumes it, and this runner names it as skipped
            report.skipped += 1;
            continue;
        }
        if name == "multi-recipient-fixture.json" {
            // the multi-recipient fixture's shape is the array of recipients with their own
            // keys and positions -- the kotlin's vector test consumes it (both positions
            // open, the cross-position fails); this runner names it as skipped
            report.skipped += 1;
            continue;
        }
        if name == "hqc-128-nist-anchor-count-0000.json" {
            // the nist anchor's shape is the vector's (the anchored triple), but this crate
            // holds the round-3 hqc while the anchor pins the round-4 shapes -- the c lane's
            // own test consumes it; this runner names it as skipped
            report.skipped += 1;
            continue;
        }
        if name == "fuzz-regression-seeds.json" {
            // the fuzz history, not a vector: the kotlin walk's recorded seeds, held in the
            // corpus so the discipline travels with the attested files
            report.skipped += 1;
            continue;
        }
        let vector: Vector = serde_json::from_str(&text)
            .map_err(|e| format!("the vector's shape {}: {}", name, e))?;

        if name.starts_with("quad-kotlin-fixture") || name.starts_with("quad-c-fixture") {
            // the per-lane quad fixtures: the vintage skew keeps this crate from opening
            // either lane's quad (the ss lengths differ: sixteen, sixty-four, thirty-two),
            // but the field map is the agreement the corpus pins -- the version byte, the
            // four length-prefixed ciphertext fields, the nonce, the sealed payload
            run_quad_fixture_walk(&name, &text, &mut report)?;
            continue;
        }
        if name.starts_with("hqc-128-count-") {
            // the captured HQC-128 pairs: this crate's own vintage (oqs 0.13's round-3
            // shapes), so the decapsulation judges them -- the judge the plan asked for
            run_hqc_known_answer(&name, &vector, &mut report)?;
            continue;
        }
        if name.starts_with("hqc-") {
            // the remaining hqc file is the nist anchor, already named above: the round-4
            // shapes the c lane's vendored liboqs holds, not this crate's round-3
            report.skipped += 1;
            continue;
        }

        if name.starts_with("ml-kem-768-count-") || name.starts_with("ml-kem-1024-count-") {
            run_known_answer(&name, &vector, name.contains("1024"), &mut report)?;
        } else if name.starts_with("hybrid-envelope-reject-")
            || name.starts_with("triple-envelope-reject-")
            || name.starts_with("quad-envelope-reject-") {
            run_negative(name, &vector, &mut report)?;
        } else if name.contains("fixture") {
            run_fixture(name, &vector, &mut report)?;
        } else {
            // the SLH-DSA suites: this crate holds no SLH-DSA, so they are named, not run
            report.skipped += 1;
        }
    }
    Ok(report)
}

/// one ML-KEM known answer: the deterministic encapsulation under the vector's message, the
/// decapsulation under the vector's private key, both against the expected values
fn run_known_answer(name: &str, vector: &Vector, is_1024: bool, report: &mut CorpusReport) -> Result<(), String> {
    let input = &vector.input;
    let expected = vector.expected.as_ref().ok_or("the known answer holds an expected")?;
    let hex_field = |value: &serde_json::Value, field: &str| -> Result<Vec<u8>, String> {
        let text = value.get(field).and_then(|v| v.as_str()).ok_or(format!("{}: the field {}", name, field))?;
        hex::decode(text).map_err(|e| format!("{}: the hex of {}: {}", name, field, e))
    };
    let public = hex_field(input, "publicKey")?;
    let private = hex_field(input, "privateKey")?;
    let message = hex_field(input, "message")?;
    let expected_ct = hex_field(expected, "ciphertext")?;
    let expected_ss = hex_field(expected, "sharedSecret")?;

    if is_1024 {
        if public.len() != 1568 || private.len() != 3168 || expected_ct.len() != 1568 {
            report.failures += 1;
            return Err(format!("{}: the 1024 lengths do not hold", name));
        }
        let ek = EncapsulationKey::<MlKem1024Params>::from_bytes(
            Encoded::<EncapsulationKey<MlKem1024Params>>::from_slice(&public),
        );
        // the deterministic encapsulation under the message the vector names
        if message.len() != 32 {
            report.failures += 1;
            return Err(format!("{}: the message is not the thirty-two bytes the KAT names", name));
        }
        let m: ml_kem::B32 = *ml_kem::B32::from_slice(&message);
        let (ct, ss) = ek.encapsulate_deterministic(&m).map_err(|e| format!("{}: the encapsulation: {:?}", name, e))?;
        if ct.as_slice() != expected_ct.as_slice() || ss.as_slice() != expected_ss.as_slice() {
            report.failures += 1;
            return Err(format!("{}: the encapsulation does not answer the known values", name));
        }
        let dk = DecapsulationKey::<MlKem1024Params>::from_bytes(
            Encoded::<DecapsulationKey<MlKem1024Params>>::from_slice(&private),
        );
        let ss2 = dk
            .decapsulate(ml_kem::Ciphertext::<MlKem1024>::from_slice(expected_ct.as_slice()))
            .map_err(|e| format!("{}: the decapsulation: {:?}", name, e))?;
        if ss2.as_slice() != expected_ss.as_slice() {
            report.failures += 1;
            return Err(format!("{}: the decapsulation does not answer the known secret", name));
        }
    } else {
        if public.len() != 1184 || private.len() != 2400 || expected_ct.len() != 1088 {
            report.failures += 1;
            return Err(format!("{}: the 768 lengths do not hold", name));
        }
        let ek = EncapsulationKey::<MlKem768Params>::from_bytes(
            Encoded::<EncapsulationKey<MlKem768Params>>::from_slice(&public),
        );
        if message.len() != 32 {
            report.failures += 1;
            return Err(format!("{}: the message is not the thirty-two bytes the KAT names", name));
        }
        let m: ml_kem::B32 = *ml_kem::B32::from_slice(&message);
        let (ct, ss) = ek.encapsulate_deterministic(&m).map_err(|e| format!("{}: the encapsulation: {:?}", name, e))?;
        if ct.as_slice() != expected_ct.as_slice() || ss.as_slice() != expected_ss.as_slice() {
            report.failures += 1;
            return Err(format!("{}: the encapsulation does not answer the known values", name));
        }
        let dk = DecapsulationKey::<MlKem768Params>::from_bytes(
            Encoded::<DecapsulationKey<MlKem768Params>>::from_slice(&private),
        );
        let ss2 = dk
            .decapsulate(ml_kem::Ciphertext::<MlKem768>::from_slice(expected_ct.as_slice()))
            .map_err(|e| format!("{}: the decapsulation: {:?}", name, e))?;
        if ss2.as_slice() != expected_ss.as_slice() {
            report.failures += 1;
            return Err(format!("{}: the decapsulation does not answer the known secret", name));
        }
    }
    report.known_answers += 1;
    Ok(())
}

/// one negative: the envelope must answer the crate's uniform rejection
fn run_hqc_known_answer(name: &str, vector: &Vector, report: &mut CorpusReport) -> Result<(), String> {
    let input = &vector.input;
    let expected = vector.expected.as_ref().ok_or("the hqc known answer holds an expected")?;
    let hex_field = |value: &serde_json::Value, field: &str| -> Result<Vec<u8>, String> {
        let text = value.get(field).and_then(|v| v.as_str()).ok_or(format!("{}: the field {}", name, field))?;
        hex::decode(text).map_err(|e| format!("{}: the hex of {}: {}", name, field, e))
    };
    let private = hex_field(input, "privateKey")?;
    let ciphertext = hex_field(input, "ciphertext")?;
    let expected_ss = hex_field(expected, "sharedSecret")?;

    // this crate's own vintage: oqs 0.13's round-3 hqc, the shapes the captured pairs hold
    let scheme = oqs::kem::Kem::new(oqs::kem::Algorithm::Hqc128)
        .map_err(|e| format!("{}: the hqc scheme did not open: {}", name, e))?;
    let sk = scheme.secret_key_from_bytes(&private)
        .ok_or_else(|| format!("{}: the private key did not parse", name))?;
    let ct = scheme.ciphertext_from_bytes(&ciphertext)
        .ok_or_else(|| format!("{}: the ciphertext did not parse", name))?;
    let ss = scheme.decapsulate(&sk, &ct)
        .map_err(|e| format!("{}: the decapsulation failed: {}", name, e))?;

    if ss.as_ref() != expected_ss.as_slice() {
        return Err(format!("{}: the shared secret the decapsulation answered is not the vector's", name));
    }
    report.known_answers += 1;
    Ok(())
}

fn run_quad_fixture_walk(name: &str, text: &str, report: &mut CorpusReport) -> Result<(), String> {
    let parsed: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| format!("{}: the fixture's shape: {}", name, e))?;
    let envelope_hex = parsed["input"]["envelope"].as_str()
        .ok_or_else(|| format!("{}: the envelope field", name))?;
    let envelope = hex::decode(envelope_hex).map_err(|e| format!("{}: the hex: {}", name, e))?;

    // the field map the two lanes hold together: the version, then the length-prefixed
    // fields in the format's order, the lengths pinned -- the agreement, not the crypto
    if envelope[0] != 0x06 {
        return Err(format!("{}: the version byte is not the quad's", name));
    }
    let mut cursor: usize = 1;
    let mut field = || -> Result<usize, String> {
        if cursor + 4 > envelope.len() {
            return Err(format!("{}: the field length ran past the envelope", name));
        }
        let length = u32::from_be_bytes([envelope[cursor], envelope[cursor + 1], envelope[cursor + 2], envelope[cursor + 3]]) as usize;
        cursor += 4;
        if cursor + length > envelope.len() {
            return Err(format!("{}: a field ran past the envelope", name));
        }
        cursor += length;
        Ok(length)
    };
    let lengths = [field()?, field()?, field()?, field()?, field()?, field()?];
    let expected = [44usize, 1088, 1568, 4433, 12, 46 + 16];
    if lengths != expected {
        return Err(format!("{}: the field map is not the agreement's: {:?}", name, lengths));
    }
    if cursor != envelope.len() {
        return Err(format!("{}: something trails the seal", name));
    }
    report.fixtures += 1;
    Ok(())
}

fn run_negative(name: &str, vector: &Vector, report: &mut CorpusReport) -> Result<(), String> {
    if vector.failure_mode.as_deref() != Some("uniform-rejection") {
        report.failures += 1;
        return Err(format!("{}: the negative does not name its failure mode", name));
    }
    let input = &vector.input;
    let hex_field = |field: &str| -> Result<Vec<u8>, String> {
        let text = input.get(field).and_then(|v| v.as_str()).ok_or(format!("{}: the field {}", name, field))?;
        hex::decode(text).map_err(|e| format!("{}: the hex of {}: {}", name, field, e))
    };
    let envelope = hex_field("envelope")?;

    // the dispatch on the file's name: the newer entries' negatives open through their own
    // readers, the failure the vector names the failure the walker checks -- and their
    // field names differ from the first entry's, so the dispatch answers before the
    // first entry's extraction runs
    let aad = input.get("aad").and_then(|v| v.as_str()).map(|s| s.as_bytes()).unwrap_or(&[]);
    if name.starts_with("triple-envelope-reject-") {
        let mut triple = crate::generate_triple_key_pair(&mut rand_core::OsRng);
        *triple.x25519_private = hex_field("x25519PrivateKey")?;
        *triple.mlkem768_private = hex_field("mlkem768PrivateKey")?;
        *triple.mlkem1024_private = hex_field("mlkem1024PrivateKey")?;
        return match crate::decrypt_triple(&envelope, &triple, aad) {
            Ok(_) => { report.failures += 1; Err(format!("{}: the negative opened", name)) }
            Err(_) => { report.negatives += 1; Ok(()) }
        };
    }
    if name.starts_with("quad-envelope-reject-") {
        let mut quad = crate::generate_quad_key_pair(&mut rand_core::OsRng);
        *quad.x25519_private = hex_field("x25519PrivateKey")?;
        *quad.mlkem768_private = hex_field("mlkem768PrivateKey")?;
        *quad.mlkem1024_private = hex_field("mlkem1024PrivateKey")?;
        *quad.hqc_private = hex_field("hqcPrivateKey")?;
        return match crate::decrypt_quad(&envelope, &quad, aad) {
            Ok(_) => { report.failures += 1; Err(format!("{}: the negative opened", name)) }
            Err(_) => { report.negatives += 1; Ok(()) }
        };
    }

    // a key pair holding the vector's private halves, which the rejection is the named
    // recipient's
    let x25519_private = hex_field("x25519PrivateKey")?;
    let mlkem_private = hex_field("mlkemPrivateKey")?;
    let mut keypair = crate::generate_key_pair(&mut rand_core::OsRng);
    *keypair.x25519_private = x25519_private;
    *keypair.mlkem768_private = mlkem_private;
    let empty_aad: &[u8] = &[];
    match decrypt(&envelope, &keypair, empty_aad) {
        Ok(_) => {
            report.failures += 1;
            Err(format!("{}: the negative opened", name))
        }
        Err(_) => {
            report.negatives += 1;
            Ok(())
        }
    }
}

/// one fixture: the envelope opens to the expected payload
fn run_fixture(name: &str, vector: &Vector, report: &mut CorpusReport) -> Result<(), String> {
    let input = &vector.input;
    let expected = vector.expected.as_ref().ok_or("the fixture holds an expected")?;
    let hex_field = |value: &serde_json::Value, field: &str| -> Result<Vec<u8>, String> {
        let text = value.get(field).and_then(|v| v.as_str()).ok_or(format!("{}: the field {}", name, field))?;
        hex::decode(text).map_err(|e| format!("{}: the hex of {}: {}", name, field, e))
    };
    let envelope = hex_field(input, "envelope")?;
    let expected_plaintext = hex_field(expected, "plaintext")?;
    let aad = input
        .get("aad")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .as_bytes()
        .to_vec();

    if name.starts_with("v2-") {
        let keypair = fixture_keypair(name, input)?;
        let sender = fixture_sender(name, input)?;
        match open_authenticated(&envelope, &keypair, &sender, &aad) {
            Ok(plaintext) if plaintext.as_slice() == expected_plaintext.as_slice() => {
                report.fixtures += 1;
                Ok(())
            }
            Ok(_) => {
                report.failures += 1;
                Err(format!("{}: the fixture opened to another payload", name))
            }
            Err(e) => {
                report.failures += 1;
                Err(format!("{}: the fixture did not open: {:?}", name, e))
            }
        }
    } else if name.starts_with("v3-") {
        let keypair = fixture_triple_keypair(name, input)?;
        match decrypt_triple(&envelope, &keypair, &aad) {
            Ok(plaintext) if plaintext.as_slice() == expected_plaintext.as_slice() => {
                report.fixtures += 1;
                Ok(())
            }
            Ok(_) => {
                report.failures += 1;
                Err(format!("{}: the fixture opened to another payload", name))
            }
            Err(e) => {
                report.failures += 1;
                Err(format!("{}: the fixture did not open: {:?}", name, e))
            }
        }
    } else {
        let keypair = fixture_keypair(name, input)?;
        match decrypt(&envelope, &keypair, &aad) {
            Ok(plaintext) if plaintext.as_slice() == expected_plaintext.as_slice() => {
                report.fixtures += 1;
                Ok(())
            }
            Ok(_) => {
                report.failures += 1;
                Err(format!("{}: the fixture opened to another payload", name))
            }
            Err(e) => {
                report.failures += 1;
                Err(format!("{}: the fixture did not open: {:?}", name, e))
            }
        }
    }
}

/// the key pair of a v1-shaped fixture
fn fixture_keypair(name: &str, input: &serde_json::Value) -> Result<MoneroPqKeyPair, String> {
    let hex_field = |field: &str| -> Result<Vec<u8>, String> {
        let text = input.get(field).and_then(|v| v.as_str()).ok_or(format!("{}: the field {}", name, field))?;
        hex::decode(text).map_err(|e| format!("{}: the hex of {}: {}", name, field, e))
    };
    let x25519_public = hex_field("x25519PublicKey")?;
    let x25519_private = hex_field("x25519PrivateKey")?;
    let mlkem_public = hex_field("mlkemPublicKey").or_else(|_| hex_field("mlkem768PublicKey"))?;
    let mlkem_private = hex_field("mlkemPrivateKey").or_else(|_| hex_field("mlkem768PrivateKey"))?;
    if x25519_public.len() != X25519_PUBLIC_LENGTH || x25519_private.len() != X25519_PRIVATE_LENGTH
        || mlkem_public.len() != MLKEM768_PUBLIC_LENGTH || mlkem_private.len() != MLKEM768_PRIVATE_LENGTH {
        return Err(format!("{}: the fixture's key lengths do not hold", name));
    }
    Ok(MoneroPqKeyPair {
        x25519_public,
        x25519_private: zeroize::Zeroizing::new(x25519_private),
        mlkem768_public: mlkem_public,
        mlkem768_private: zeroize::Zeroizing::new(mlkem_private),
    })
}

/// the triple key pair of a v3 fixture
fn fixture_triple_keypair(name: &str, input: &serde_json::Value) -> Result<MoneroPqTripleKeyPair, String> {
    let hex_field = |field: &str| -> Result<Vec<u8>, String> {
        let text = input.get(field).and_then(|v| v.as_str()).ok_or(format!("{}: the field {}", name, field))?;
        hex::decode(text).map_err(|e| format!("{}: the hex of {}: {}", name, field, e))
    };
    Ok(MoneroPqTripleKeyPair {
        x25519_public: hex_field("x25519PublicKey")?,
        x25519_private: zeroize::Zeroizing::new(hex_field("x25519PrivateKey")?),
        mlkem768_public: hex_field("mlkem768PublicKey")?,
        mlkem768_private: zeroize::Zeroizing::new(hex_field("mlkem768PrivateKey")?),
        mlkem1024_public: hex_field("mlkem1024PublicKey")?,
        mlkem1024_private: zeroize::Zeroizing::new(hex_field("mlkem1024PrivateKey")?),
    })
}

/// the sender's public halves of a v2 fixture
fn fixture_sender(name: &str, input: &serde_json::Value) -> Result<MoneroPqSigningKeyPair, String> {
    let hex_field = |field: &str| -> Result<Vec<u8>, String> {
        let text = input.get(field).and_then(|v| v.as_str()).ok_or(format!("{}: the field {}", name, field))?;
        hex::decode(text).map_err(|e| format!("{}: the hex of {}: {}", name, field, e))
    };
    Ok(MoneroPqSigningKeyPair {
        ed25519_public: hex_field("ed25519PublicKey")?,
        ed25519_private: zeroize::Zeroizing::new(Vec::new()),
        mldsa65_public: hex_field("mldsa65PublicKey")?,
        mldsa65_private: zeroize::Zeroizing::new(Vec::new()),
    })
}
