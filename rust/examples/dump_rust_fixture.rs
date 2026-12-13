//! dumps the rust-sealed v2 envelope with its keys, for the kotlin's reverse differential

use monero_pq::{generate_key_pair, generate_signing_key_pair, seal_authenticated};

fn main() {
    let mut rng = rand_core::OsRng;
    let recipient = generate_key_pair(&mut rng);
    let sender = generate_signing_key_pair(&mut rng);
    let payload = b"the payload of the reverse differential";
    let aad = b"the reverse differential's binding";
    let envelope = seal_authenticated(payload, &recipient, &sender, aad, &mut rng).unwrap();

    let hex = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
    println!("RUST_X25519_PUBLIC={}", hex(&recipient.x25519_public));
    println!("RUST_X25519_PRIVATE={}", hex(&recipient.x25519_private));
    println!("RUST_MLKEM_PUBLIC={}", hex(&recipient.mlkem768_public));
    println!("RUST_MLKEM_PRIVATE={}", hex(&recipient.mlkem768_private));
    println!("RUST_ED_PUBLIC={}", hex(&sender.ed25519_public));
    println!("RUST_MLDSA_PUBLIC={}", hex(&sender.mldsa65_public));
    println!("RUST_ENVELOPE={}", hex(&envelope));
}
