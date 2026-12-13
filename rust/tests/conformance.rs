//! the conformance suite of the rust implementation: the same vectors every implementation of
//! the program holds, read from the shared files of the repository root. the fixture is the
//! differential: one envelope that the kotlin and the c implementations sealed, which this one
//! must open to the same payload, and one that this one seals, which the others hold.

use monero_pq::{decrypt, encrypt, generate_key_pair, MoneroPqKeyPair, MLKEM768_PRIVATE_LENGTH, MLKEM768_PUBLIC_LENGTH, X25519_PRIVATE_LENGTH, X25519_PUBLIC_LENGTH};
use rand_core::OsRng;
use serde::Deserialize;

/// the universal vector format of the program, which every runner of every language reads
#[derive(Deserialize)]
struct Vector {
    algorithm: String,
    #[serde(default, rename = "parameterSet")]
    parameter_set: Option<String>,
    direction: String,
    input: serde_json::Value,
    #[serde(default)]
    expected: Option<serde_json::Value>,
    #[serde(default, rename = "failureMode")]
    failure_mode: Option<String>,
}

/// the fixture's shape: the key pair, the envelope, the associated data, and the payload
#[derive(Deserialize)]
struct Fixture {
    input: FixtureInput,
}

#[derive(Deserialize)]
struct FixtureInput {
    #[serde(rename = "x25519PublicKey")]
    x25519_public: String,
    #[serde(rename = "x25519PrivateKey")]
    x25519_private: String,
    #[serde(rename = "mlkemPublicKey")]
    mlkem768_public: String,
    #[serde(rename = "mlkemPrivateKey")]
    mlkem768_private: String,
    envelope: String,
    aad: String,
}

#[derive(Deserialize)]
struct Expected {
    plaintext: String,
}

fn vectors_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors")
}

fn read_vector(name: &str) -> Vector {
    let text = std::fs::read_to_string(vectors_dir().join(name)).expect("the vector file");
    serde_json::from_str(&text).expect("the vector's shape")
}

/// the key pair of the fixture, which every implementation holds the same
fn fixture_keypair(fixture: &Fixture) -> MoneroPqKeyPair {
    MoneroPqKeyPair {
        x25519_public: hex::decode(&fixture.input.x25519_public).unwrap(),
        x25519_private: hex::decode(&fixture.input.x25519_private).unwrap().into(),
        mlkem768_public: hex::decode(&fixture.input.mlkem768_public).unwrap(),
        mlkem768_private: hex::decode(&fixture.input.mlkem768_private).unwrap().into(),
    }
}

/// the differential: the envelope that the kotlin implementation sealed and the c one opens,
/// which the rust one must open to the same payload, and seal again to an envelope the same
/// recipient answers
#[test]
fn the_fixture_of_the_other_implementations_opens() {
    let fixture: Fixture =
        serde_json::from_str(&std::fs::read_to_string(vectors_dir().join("hybrid-envelope-fixture.json")).unwrap()).unwrap();
    let keypair = fixture_keypair(&fixture);
    let envelope = hex::decode(&fixture.input.envelope).unwrap();
    let aad = fixture.input.aad.as_bytes();
    let expected: Expected = serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(vectors_dir().join("hybrid-envelope-fixture.json")).unwrap()).unwrap()["expected"].clone(),
    )
    .unwrap();
    let plaintext = hex::decode(&expected.plaintext).unwrap();

    let opened = decrypt(&envelope, &keypair, aad).expect("the fixture envelope opens under the rust reader");
    assert_eq!(opened, plaintext, "the payload the other implementations hold");

    // the seal of this implementation, which the same recipient answers: the round trip of the
    // fixture's own key pair, whose halves the lengths of the format name
    assert_eq!(keypair.x25519_public.len(), X25519_PUBLIC_LENGTH);
    assert_eq!(keypair.x25519_private.len(), X25519_PRIVATE_LENGTH);
    assert_eq!(keypair.mlkem768_public.len(), MLKEM768_PUBLIC_LENGTH);
    assert_eq!(keypair.mlkem768_private.len(), MLKEM768_PRIVATE_LENGTH);
    let sealed = encrypt(&plaintext, &keypair, aad, &mut OsRng).expect("the fixture key pair seals");
    let reopened = decrypt(&sealed, &keypair, aad).expect("what this implementation sealed opens");
    assert_eq!(reopened, plaintext);
}

/// every negative vector of the format, whose tampered envelopes no opener may survive
#[test]
fn no_rejected_envelope_of_the_vectors_opens() {
    let mut checked = 0;
    for entry in std::fs::read_dir(vectors_dir()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if !name.starts_with("hybrid-envelope-reject-") {
            continue;
        }
        let vector: Vector = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(vector.failure_mode.as_deref(), Some("uniform-rejection"), "the vector {name} names its failure");
        let fixture: Fixture = serde_json::from_str(
            &std::fs::read_to_string(vectors_dir().join("hybrid-envelope-fixture.json")).unwrap(),
        )
        .unwrap();
        let keypair = fixture_keypair(&fixture);
        let envelope = hex::decode(vector.input["envelope"].as_str().unwrap()).unwrap();
        let aad = fixture.input.aad.as_bytes();
        assert!(decrypt(&envelope, &keypair, aad).is_err(), "the vector {name} opened");
        checked += 1;
    }
    assert!(checked >= 8, "the negative vectors of the suite, which the runner counted {checked} of");
}

/// the envelope that the c implementation sealed with the fixture's key pair: the third pairing
/// of the three-way differential, which this reader must open to the same payload
#[test]
fn the_fixture_that_the_c_implementation_sealed_opens() {
    let fixture: Fixture =
        serde_json::from_str(&std::fs::read_to_string(vectors_dir().join("hybrid-envelope-fixture.json")).unwrap()).unwrap();
    let keypair = fixture_keypair(&fixture);
    let vector: Vector = serde_json::from_str(
        &std::fs::read_to_string(vectors_dir().join("hybrid-envelope-c-fixture.json")).unwrap(),
    )
    .unwrap();
    let envelope = hex::decode(vector.input["envelope"].as_str().unwrap()).unwrap();
    let aad = fixture.input.aad.as_bytes();
    let expected: Expected = serde_json::from_value(vector.expected.clone().unwrap()).unwrap();
    let plaintext = hex::decode(&expected.plaintext).unwrap();
    let opened = decrypt(&envelope, &keypair, aad).expect("the c envelope opens under the rust reader");
    assert_eq!(opened, plaintext);
}

/// the round trip of a fresh key pair, across the sizes the format's four-byte prefix allows
#[test]
fn whatever_seals_across_the_sizes_opens() {
    let sizes = [0usize, 1, 15, 16, 17, 63, 64, 65, 255, 256, 1023, 1024, 4096, 1 << 16];
    for (round, size) in sizes.iter().enumerate() {
        let recipient = generate_key_pair(&mut OsRng);
        let payload: Vec<u8> = (0..*size).map(|i| (i * 7 + round) as u8).collect();
        let aad = format!("the associated data of round {round}").into_bytes();
        let envelope = encrypt(&payload, &recipient, &aad, &mut OsRng).expect("the seal");
        let opened = decrypt(&envelope, &recipient, &aad).expect("the open");
        assert_eq!(opened, payload, "round {round} of size {size}");
    }
}

/// a byte of every field of the envelope, which no mutation of the seal survives
#[test]
fn no_tampered_field_of_the_envelope_opens() {
    let recipient = generate_key_pair(&mut OsRng);
    let payload = b"the payload whose every field the tamper names".to_vec();
    let aad = b"the tamper's associated data".to_vec();
    let envelope = encrypt(&payload, &recipient, &aad, &mut OsRng).unwrap();
    let ephemeral_offset = 1 + 4 + 40;
    let ciphertext_offset = 1 + 4 + 44 + 4;
    let nonce_offset = ciphertext_offset + 1088 + 4;
    let payload_offset = nonce_offset + 12 + 4;
    for index in [0usize, ephemeral_offset, ciphertext_offset, nonce_offset, payload_offset, envelope.len() - 1] {
        let mut tampered = envelope.clone();
        tampered[index] ^= 1;
        assert!(decrypt(&tampered, &recipient, &aad).is_err(), "the mutation at byte {index} opened");
    }
}

/// another recipient's key, and another associated data, both answer the same failure
#[test]
fn no_envelope_of_another_key_or_binding_opens() {
    let recipient = generate_key_pair(&mut OsRng);
    let other = generate_key_pair(&mut OsRng);
    let envelope = encrypt(b"the payload of the binding", &recipient, b"the binding", &mut OsRng).unwrap();
    assert!(decrypt(&envelope, &other, b"the binding").is_err(), "another recipient's key opened");
    assert!(decrypt(&envelope, &recipient, b"another binding").is_err(), "another associated data opened");
}
