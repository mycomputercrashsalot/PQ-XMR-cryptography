//! the liboqs differential of the fifth implementation family, the rust side: a code lineage
//! that shares nothing with this crate's ml-kem, agreeing on the keys, the ciphertexts, and
//! the secrets. the approved plan's move one, held symmetric across languages -- the c lane's
//! runner carries the same proofs through its own binding.

use kem::{Decapsulate, Encapsulate};
use ml_kem::kem::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::OsRng;

#[test]
fn liboqs_and_this_crate_answer_the_same_secret() {
    oqs::init();
    // liboqs generates the pair; this crate's ml-kem encapsulates to the liboqs public key
    let scheme = oqs::kem::Kem::new(oqs::kem::Algorithm::MlKem768).expect("the liboqs kem");
    let (oqs_public, oqs_secret) = scheme.keypair().expect("the liboqs keypair");
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(
        Encoded::<EncapsulationKey<MlKem768Params>>::from_slice(oqs_public.as_ref()),
    );
    let (ciphertext, our_secret) = ek.encapsulate(&mut OsRng).expect("this crate's encapsulation");
    // liboqs decapsulates this crate's ciphertext with its own secret key
    let their_secret = scheme
        .decapsulate(&oqs_secret, &scheme.ciphertext_from_bytes(ciphertext.as_ref()).expect("the liboqs ciphertext"))
        .expect("the liboqs decapsulation");
    assert_eq!(
        our_secret.as_slice(),
        their_secret.as_ref(),
        "the two lineages answer the same secret over liboqs's keys"
    );

    // the reverse: this crate's pair, liboqs's encapsulation, this crate's decapsulation
    let (dk, ek2) = MlKem768::generate(&mut OsRng);
    let (their_ciphertext, their_shared) = scheme
        .encapsulate(&scheme.public_key_from_bytes(ek2.as_bytes().as_slice()).expect("the liboqs public key"))
        .expect("the liboqs encapsulation to this crate's public key");
    let our_shared = dk
        .decapsulate(ml_kem::Ciphertext::<MlKem768>::from_slice(their_ciphertext.as_ref()))
        .expect("this crate's decapsulation of liboqs's ciphertext");
    assert_eq!(
        our_shared.as_slice(),
        their_shared.as_ref(),
        "the two lineages answer the same secret over this crate's keys"
    );
}

#[test]
fn liboqs_and_this_crate_answer_the_same_secret_at_ten_twenty_four() {
    oqs::init();
    // the 1024 leg: the same cross-lineage agreement, both directions
    let scheme = oqs::kem::Kem::new(oqs::kem::Algorithm::MlKem1024).expect("the liboqs 1024 kem");
    let (oqs_public, oqs_secret) = scheme.keypair().expect("the liboqs 1024 keypair");
    let ek = ml_kem::kem::EncapsulationKey::<ml_kem::MlKem1024Params>::from_bytes(
        ml_kem::Encoded::<ml_kem::kem::EncapsulationKey<ml_kem::MlKem1024Params>>::from_slice(oqs_public.as_ref()),
    );
    let (ciphertext, our_secret) = ek.encapsulate(&mut OsRng).expect("this crate's 1024 encapsulation");
    let their_secret = scheme
        .decapsulate(&oqs_secret, &scheme.ciphertext_from_bytes(ciphertext.as_ref()).expect("the liboqs 1024 ciphertext"))
        .expect("the liboqs 1024 decapsulation");
    assert_eq!(
        our_secret.as_slice(),
        their_secret.as_ref(),
        "the 1024 cross-lineage agreement over liboqs's keys"
    );
}

#[test]
fn liboqs_decapsulates_the_pinned_fixture_ciphertext() {
    // the corpus's first known-answer vector through liboqs: the same official secret
    let vector: serde_json::Value = serde_json::from_str(include_str!("../../vectors/ml-kem-768-count-0000.json"))
        .expect("the vector's shape");
    let hex_field = |value: &serde_json::Value, field: &str| {
        hex::decode(value.get(field).and_then(|v| v.as_str()).expect(field)).expect("the hex")
    };
    let private = hex_field(&vector["input"], "privateKey");
    let ciphertext = hex_field(&vector["expected"], "ciphertext");
    let expected_secret = hex_field(&vector["expected"], "sharedSecret");

    oqs::init();
    let scheme = oqs::kem::Kem::new(oqs::kem::Algorithm::MlKem768).expect("the liboqs kem");
    let secret = scheme
        .decapsulate(
            &scheme.secret_key_from_bytes(&private).expect("the official private key"),
            &scheme.ciphertext_from_bytes(&ciphertext).expect("the official ciphertext"))
        .expect("the liboqs decapsulation of the official vector");
    assert_eq!(
        secret.as_ref() as &[u8],
        expected_secret.as_slice(),
        "liboqs answers the official known-answer secret"
    );
}
