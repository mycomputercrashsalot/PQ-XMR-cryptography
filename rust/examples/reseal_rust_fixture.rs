//! re-seals the rust fixture's envelope under the current binding: the keys, the payload,
//! and the aad stay exactly what the fixture pins; only the envelope field is rewritten.
//! phase 0.1's migration tool, the rust lane's own

use monero_pq::{decrypt, encrypt, MoneroPqKeyPair};

fn main() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/hybrid-envelope-rust-fixture.json");
    let fixture: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let unhex = |s: &str| hex::decode(s).unwrap();
    let keypair = MoneroPqKeyPair {
        x25519_public: unhex(fixture["input"]["x25519PublicKey"].as_str().unwrap()),
        x25519_private: unhex(fixture["input"]["x25519PrivateKey"].as_str().unwrap()).into(),
        mlkem768_public: unhex(fixture["input"]["mlkemPublicKey"].as_str().unwrap()),
        mlkem768_private: unhex(fixture["input"]["mlkemPrivateKey"].as_str().unwrap()).into(),
    };
    let aad = fixture["input"]["aad"].as_str().unwrap().as_bytes();
    let plaintext = unhex(fixture["expected"]["plaintext"].as_str().unwrap());

    let envelope = encrypt(&plaintext, &keypair, aad, &mut rand_core::OsRng).expect("the fixture key pair seals");
    let opened = decrypt(&envelope, &keypair, aad).expect("what this implementation sealed opens");
    assert_eq!(opened, plaintext);

    let mut updated = fixture.clone();
    updated["input"]["envelope"] = serde_json::Value::String(hex::encode(&envelope));
    std::fs::write(&path, serde_json::to_string_pretty(&updated).unwrap() + "\n").unwrap();
    println!("re-sealed: {}", path.display());
}
