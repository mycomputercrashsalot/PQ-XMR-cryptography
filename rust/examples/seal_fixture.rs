//! seals the fixture's payload with the fixture's key pair and prints the envelope as hex, which
//! the differential suites of the kotlin and the c implementations read: the proof that what this
//! implementation seals, the others open.

use monero_pq::{decrypt, encrypt, MoneroPqKeyPair};

fn main() {
    // the fixture's key pair and payload, which every implementation holds the same
    let fixture = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/hybrid-envelope-fixture.json")).unwrap();
    let fixture: serde_json::Value = serde_json::from_str(&fixture).unwrap();
    let keypair = MoneroPqKeyPair {
        x25519_public: hex::decode(fixture["input"]["x25519PublicKey"].as_str().unwrap()).unwrap(),
        x25519_private: hex::decode(fixture["input"]["x25519PrivateKey"].as_str().unwrap()).unwrap().into(),
        mlkem768_public: hex::decode(fixture["input"]["mlkemPublicKey"].as_str().unwrap()).unwrap(),
        mlkem768_private: hex::decode(fixture["input"]["mlkemPrivateKey"].as_str().unwrap()).unwrap().into(),
    };
    let aad = fixture["input"]["aad"].as_str().unwrap().as_bytes();
    let plaintext = hex::decode(fixture["expected"]["plaintext"].as_str().unwrap()).unwrap();

    let envelope = encrypt(&plaintext, &keypair, aad, &mut rand_core::OsRng).expect("the fixture key pair seals");
    // what this implementation sealed, this one opens: the sanity of the seal itself
    let opened = decrypt(&envelope, &keypair, aad).expect("what this implementation sealed opens");
    assert_eq!(opened, plaintext);
    println!("{}", hex::encode(&envelope));
}
