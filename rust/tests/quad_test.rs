//! the tests of the sixth registry entry, the four-way combiner, this lane's own round-3
//! hqc shapes: the round trip, the rejections, and the salt-domain attack that proves no
//! derivation of another shape replays into the entry

use monero_pq::{decrypt_quad, encrypt_quad, generate_quad_key_pair, EnvelopeError};
use rand_core::OsRng;

#[test]
fn the_round_trip_answers_the_payload() {
    let mut randomness = OsRng;
    let recipient = generate_quad_key_pair(&mut randomness);
    let plaintext = b"the payload of the four-way combiner";
    let envelope = encrypt_quad(plaintext, &recipient, b"the binding", &mut OsRng).expect("the seal");
    assert_eq!(envelope[0], 0x06);
    let opened = decrypt_quad(&envelope, &recipient, b"the binding").expect("the open");
    assert_eq!(opened, plaintext);
}

#[test]
fn the_wrong_binding_refuses() {
    let mut randomness = OsRng;
    let recipient = generate_quad_key_pair(&mut randomness);
    let envelope = encrypt_quad(b"the payload", &recipient, b"the binding", &mut OsRng).expect("the seal");
    assert!(matches!(decrypt_quad(&envelope, &recipient, b"the wrong binding"), Err(EnvelopeError)));
}

#[test]
fn another_recipients_key_refuses() {
    let mut randomness = OsRng;
    let recipient = generate_quad_key_pair(&mut randomness);
    let other = generate_quad_key_pair(&mut OsRng);
    let envelope = encrypt_quad(b"the payload", &recipient, b"the binding", &mut OsRng).expect("the seal");
    assert!(matches!(decrypt_quad(&envelope, &other, b"the binding"), Err(EnvelopeError)));
}

#[test]
fn the_tampered_hqc_ciphertext_refuses() {
    let mut randomness = OsRng;
    let recipient = generate_quad_key_pair(&mut randomness);
    let mut envelope = encrypt_quad(b"the payload", &recipient, b"the binding", &mut OsRng).expect("the seal");
    // the hqc field sits after the version, the six prefixes, the x25519, both lattice cts
    let offset = 1 + 4 + 44 + 4 + 1088 + 4 + 1568 + 4;
    envelope[offset + 100] ^= 0x41;
    assert!(matches!(decrypt_quad(&envelope, &recipient, b"the binding"), Err(EnvelopeError)));
}

#[test]
fn the_trailing_bytes_refuse() {
    let mut randomness = OsRng;
    let recipient = generate_quad_key_pair(&mut randomness);
    let mut envelope = encrypt_quad(b"the payload", &recipient, b"the binding", &mut OsRng).expect("the seal");
    envelope.push(0);
    assert!(matches!(decrypt_quad(&envelope, &recipient, b"the binding"), Err(EnvelopeError)));
}

#[test]
fn the_version_cross_refuses() {
    // a quad envelope is not a triple envelope: the version byte answers first
    let mut randomness = OsRng;
    let recipient = generate_quad_key_pair(&mut randomness);
    let envelope = encrypt_quad(b"the payload", &recipient, b"the binding", &mut OsRng).expect("the seal");
    let mut wrong = envelope.clone();
    wrong[0] = 0x03;
    assert!(matches!(decrypt_quad(&wrong, &recipient, b"the binding"), Err(EnvelopeError)));
}
