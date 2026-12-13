//! the conformance of the second and third registry entries: the fixtures the kotlin sealed
//! (the cross-implementation differential), the round trips, and the negatives that answer the
//! one uniform failure.

use ml_dsa::signature::{Keypair as MlDsaKeypair, Signer as MlDsaSigner, Verifier as MlDsaVerifier};
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65};
use ml_dsa::Signature as MlDsaSignature;
use monero_pq::{
    decrypt_triple, encrypt_triple, generate_key_pair, generate_signing_key_pair,
    generate_triple_key_pair, open_authenticated, seal_authenticated, EnvelopeError,
    MoneroPqKeyPair, MoneroPqSigningKeyPair, MoneroPqTripleKeyPair,
};
use rand_core::OsRng;

fn vectors(name: &str) -> serde_json::Value {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors").join(name),
    )
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

const ED_PKCS8: &[u8] = &[0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

/// the kotlin's second-entry fixture opens in rust: the cross-implementation differential,
/// both signatures verifying under this implementation, the inner envelope answering the
/// expected payload
#[test]
fn the_kotlin_second_entry_fixture_opens() {
    let f = vectors("v2-fixture.json");
    let input = &f["input"];
    let recipient = MoneroPqKeyPair {
        x25519_public: hex::decode(input["x25519PublicKey"].as_str().unwrap()).unwrap(),
        x25519_private: hex::decode(input["x25519PrivateKey"].as_str().unwrap()).unwrap().into(),
        mlkem768_public: hex::decode(input["mlkemPublicKey"].as_str().unwrap()).unwrap(),
        mlkem768_private: hex::decode(input["mlkemPrivateKey"].as_str().unwrap()).unwrap().into(),
    };
    let sender = MoneroPqSigningKeyPair {
        ed25519_public: hex::decode(input["ed25519PublicKey"].as_str().unwrap()).unwrap(),
        ed25519_private: hex::decode(input["ed25519PrivateKey"].as_str().unwrap()).unwrap().into(),
        mldsa65_public: hex::decode(input["mldsa65PublicKey"].as_str().unwrap()).unwrap(),
        mldsa65_private: hex::decode(input["mldsa65PrivateKey"].as_str().unwrap()).unwrap().into(),
    };
    let envelope = hex::decode(input["envelope"].as_str().unwrap()).unwrap();
    let aad = input["aad"].as_str().unwrap().as_bytes();
    let opened = open_authenticated(&envelope, &recipient, &sender, aad)
        .expect("the kotlin's authenticated envelope opens");
    let expected = hex::decode(f["expected"]["plaintext"].as_str().unwrap()).unwrap();
    assert_eq!(*opened, expected);
}

/// the kotlin's third-entry fixture opens in rust: the three-way combiner's derivation
/// agreeing across implementations
#[test]
fn the_kotlin_third_entry_fixture_opens() {
    let f = vectors("v3-fixture.json");
    let input = &f["input"];
    let recipient = MoneroPqTripleKeyPair {
        x25519_public: hex::decode(input["x25519PublicKey"].as_str().unwrap()).unwrap(),
        x25519_private: hex::decode(input["x25519PrivateKey"].as_str().unwrap()).unwrap().into(),
        mlkem768_public: hex::decode(input["mlkem768PublicKey"].as_str().unwrap()).unwrap(),
        mlkem768_private: hex::decode(input["mlkem768PrivateKey"].as_str().unwrap()).unwrap().into(),
        mlkem1024_public: hex::decode(input["mlkem1024PublicKey"].as_str().unwrap()).unwrap(),
        mlkem1024_private: hex::decode(input["mlkem1024PrivateKey"].as_str().unwrap()).unwrap().into(),
    };
    let envelope = hex::decode(input["envelope"].as_str().unwrap()).unwrap();
    let aad = input["aad"].as_str().unwrap().as_bytes();
    let opened = decrypt_triple(&envelope, &recipient, aad)
        .expect("the kotlin's combiner envelope opens");
    let expected = hex::decode(f["expected"]["plaintext"].as_str().unwrap()).unwrap();
    assert_eq!(*opened, expected);
}

/// the second entry's round trip: rust seals, rust opens, the sender's keys bind
#[test]
fn the_second_entry_round_trips() {
    let recipient = generate_key_pair(&mut OsRng);
    let sender = generate_signing_key_pair(&mut OsRng);
    let payload = b"the payload of the second entry's round trip";
    let aad = b"the round trip's binding";
    let envelope =
        seal_authenticated(payload, &recipient, &sender, aad, &mut OsRng).expect("the seal");
    let opened = open_authenticated(&envelope, &recipient, &sender, aad).expect("the open");
    assert_eq!(&*opened, payload);
}

/// the third entry's round trip: the combiner seals and opens
#[test]
fn the_third_entry_round_trips() {
    let recipient = generate_triple_key_pair(&mut OsRng);
    let payload = b"the payload of the third entry's round trip";
    let aad = b"the round trip's binding";
    let envelope = encrypt_triple(payload, &recipient, aad, &mut OsRng).expect("the seal");
    let opened = decrypt_triple(&envelope, &recipient, aad).expect("the open");
    assert_eq!(&*opened, payload);
}

/// the negatives of the second entry: the tampered signature, the other sender, the wrong
/// recipient, the version boundary, the truncation -- all the one uniform failure
#[test]
fn the_second_entry_negatives_answer_the_uniform_failure() {
    let recipient = generate_key_pair(&mut OsRng);
    let sender = generate_signing_key_pair(&mut OsRng);
    let other = generate_signing_key_pair(&mut OsRng);
    let payload = b"the payload";
    let aad = b"the binding";
    let mut envelope =
        seal_authenticated(payload, &recipient, &sender, aad, &mut OsRng).unwrap();

    // the tampered byte of the inner envelope
    let last = envelope.len() - 1;
    envelope[last] ^= 1;
    assert!(matches!(
        open_authenticated(&envelope, &recipient, &sender, aad),
        Err(EnvelopeError)
    ));
    envelope[last] ^= 1;

    // the other sender's keys
    assert!(matches!(
        open_authenticated(&envelope, &recipient, &other, aad),
        Err(EnvelopeError)
    ));

    // the wrong recipient
    let other_recipient = generate_key_pair(&mut OsRng);
    assert!(matches!(
        open_authenticated(&envelope, &other_recipient, &sender, aad),
        Err(EnvelopeError)
    ));

    // the version boundary: the third entry's version does not open here
    envelope[0] = 0x03;
    assert!(matches!(
        open_authenticated(&envelope, &recipient, &sender, aad),
        Err(EnvelopeError)
    ));
    envelope[0] = 0x02;

    // the truncation
    for length in [0usize, 1, 5, 10, 100] {
        let truncated = &envelope[..length.min(envelope.len())];
        assert!(matches!(
            open_authenticated(truncated, &recipient, &sender, aad),
            Err(EnvelopeError)
        ));
    }
}

/// the negatives of the third entry: the tampered ciphertexts, the wrong recipient, the
/// version boundary, the truncation
#[test]
fn the_third_entry_negatives_answer_the_uniform_failure() {
    let recipient = generate_triple_key_pair(&mut OsRng);
    let other = generate_triple_key_pair(&mut OsRng);
    let payload = b"the payload";
    let aad = b"the binding";
    let mut envelope = encrypt_triple(payload, &recipient, aad, &mut OsRng).unwrap();

    let last = envelope.len() - 1;
    envelope[last] ^= 1;
    assert!(matches!(decrypt_triple(&envelope, &recipient, aad), Err(EnvelopeError)));
    envelope[last] ^= 1;

    assert!(matches!(decrypt_triple(&envelope, &other, aad), Err(EnvelopeError)));

    envelope[0] = 0x01;
    assert!(matches!(decrypt_triple(&envelope, &recipient, aad), Err(EnvelopeError)));
    envelope[0] = 0x03;

    for length in [0usize, 1, 5, 10, 100] {
        let truncated = &envelope[..length.min(envelope.len())];
        assert!(matches!(decrypt_triple(truncated, &recipient, aad), Err(EnvelopeError)));
    }
}

/// the sizes the formats name: the envelope's fields at their fixed lengths, so a future
/// reader of this test knows the format did not drift
#[test]
fn the_entries_carry_the_lengths_the_formats_name() {
    let recipient = generate_key_pair(&mut OsRng);
    let sender = generate_signing_key_pair(&mut OsRng);
    let envelope =
        seal_authenticated(b"12345", &recipient, &sender, b"", &mut OsRng).unwrap();
    // 1 + (4+44) + (4+1952) + (4+64) + (4+3309) + the inner (4 + 1+16+44+1088+12+5+16)
    // the inner: 0x01 + [4+44 spki] + [4+1088 ct] + [4+12 nonce] + [4+21 sealed (5+16 tag)]
    let inner_length = 1 + 48 + 1092 + 16 + 4 + 5 + 16;
    assert_eq!(envelope.len(), 1 + 48 + 1956 + 68 + 3313 + 4 + inner_length);

    let triple = generate_triple_key_pair(&mut OsRng);
    let envelope3 = encrypt_triple(b"12345", &triple, b"", &mut OsRng).unwrap();
    let sealed_length = 5 + 16;
    assert_eq!(envelope3.len(), 1 + 48 + 1092 + 1572 + 16 + 4 + sealed_length);
}
