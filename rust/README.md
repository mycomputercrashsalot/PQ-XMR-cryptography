# monero-pq

The rust leg of the MoneroPq conformance program: the post-quantum envelope registry for the
Monero ecosystem, byte-compatible with the kotlin (Bouncy Castle) and the c (PQClean + OpenSSL)
implementations, judged by the same vector corpus.

## The registry

| entry | version | the primitives | the claim |
|---|---|---|---|
| first | 0x01 | X25519 + ML-KEM-768, HKDF-SHA256, AES-256-GCM | survives either assumption falling |
| second | 0x02 | the first + Ed25519 & ML-DSA-65 hybrid signature | the re-seal is closed |
| third | 0x03 | X25519 + ML-KEM-768 + ML-KEM-1024 | survives any two assumptions falling |

Every failure answers one uniform rejection (`EnvelopeError`, "the envelope did not open"):
a tampered seal, another recipient's key, another sender's signature, and a version this
reader does not open are indistinguishable.

## The api

```rust
use monero_pq::{generate_key_pair, encrypt, decrypt};
use rand_core::OsRng;

let recipient = generate_key_pair(&mut OsRng);
let envelope = encrypt(b"the payload", &recipient, b"the binding", &mut OsRng)?;
let opened = decrypt(&envelope, &recipient, b"the binding")?;
```

The second and third entries follow the same shape: `seal_authenticated` / `open_authenticated`
with the sender's signing pair, `encrypt_triple` / `decrypt_triple` with the triple key pair.

## The conformance

The tests hold the cross-implementation differential: the envelopes the kotlin sealed open
here (`../vectors/v2-fixture.json`, `v3-fixture.json`), and the envelopes this crate seals are
the same bytes. The attack probes and the negative batteries run in `cargo test`; the official
known-answer suites run in the kotlin and c runners of the same corpus, and the rust's own
known-answer leg is the follow-up the conformance table names.

The ML-DSA-65 private key travels in its expanded form (the 4032 bytes the format names),
the interop encoding every implementation holds, though the crate's own preferred form is the
thirty-two-byte seed.

## The state

Publish-ready, not published: nothing leaves this machine without the program's owner saying
so. The version is 0.1.0; the API will hold until the first external review.
