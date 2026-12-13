# the post-quantum conformance program

one byte format, every language, the same answers.

the monero protocol will eventually need a post-quantum migration, and when that day comes the
migration lands first in the libraries: monero-kotlin, monero-c, monero-cpp and their siblings,
the things wallets and exchanges actually build on. today that layer has no pq story, which means
every binding would have to get ML-KEM right on its own, with no shared way to prove they agree.

this repository is the program's home: the shared test vectors, the per-language runners, and the
differential oracles that make agreement mechanical instead of narrative.

## the envelope

the first vertical is a hybrid X25519 + ML-KEM-768 envelope (FIPS 203): the same hybrid shape the
TLS world is standardizing, as a library-level primitive. no protocol changes, no consensus
changes, nothing touching monero itself.

the format: a version byte, then four fields, each a four-byte big-endian length prefix followed
by the bytes: the ephemeral X25519 public key (44 bytes of SPKI), the ML-KEM-768 ciphertext (1088
bytes), the GCM nonce (12 bytes), and the seal (payload + 16-byte tag). the derivation pours both
shared secrets, the ML-KEM first, into one HKDF-SHA256 with the salt `MoneroPq-Hybrid-Envelope-v1`
and the associated data as its info, and the answer seals with AES-256-GCM whose additional
authenticated data covers the caller's binding, the ephemeral key, and the ML-KEM ciphertext.

## the implementations

three implementations hold the format, with nothing shared between their cryptography:

- **kotlin** ([monero-kotlin-org](../monero-kotlin-org)): BouncyCastle's ML-KEM-768, the JDK's
  X25519, HKDF, and AES-GCM. the reference implementation of the program's origin.
- **c** ([monero-c](../monero-c)): PQClean's ML-KEM-768 vendored and pinned at a commit,
  OpenSSL's X25519, HKDF, and AES-GCM. the ABI the other languages bind.
- **rust** (`rust/` in this repository): the RustCrypto stack's ML-KEM, x25519-dalek, AES-GCM,
  and HKDF. the independent third voice, whose code base shares nothing with the other two.

every pairing of the three opens every other's envelopes: the three-way differential holds in
all nine directions, each one a test in the sealing implementation's own suite.

## the caller's key material

The X25519 half of the seal validates the shape of the recipient's public key before it uses it,
because the format names the wrapping; the ML-KEM half takes the recipient's public key as the
caller provides it, because FIPS 203 asks no validation of the encapsulation input. The
consequence is an asymmetry worth naming: a caller who passes a corrupted ML-KEM public key
still gets an envelope, one that opens under no key at all -- the payload is silently
unrecoverable. The conformance suites pin the honest key pairs; the caller who builds one from
untrusted bytes owns the validation, exactly as they own the X25519 half's trust.

## the vectors

`vectors/` holds the universal vector format: a JSON object per vector with the algorithm, the
parameter set, the direction, the input, the expected answer, the failure mode of a negative, and
the provenance. the positives are the official ML-KEM-768 known-answer suites (twenty entries of
the NIST file) and the differential fixtures; the negatives are the tampered envelopes no opener
may survive, each naming one way the format breaks.

a new language joins the program by reading `vectors/` and answering them: the known answers
first, then the fixtures in both directions, then the negatives with the uniform rejection.

## the layout

- `rust/` — the rust implementation and its conformance suite
- `python/` — the FFI binding to the c ABI, and the same vectors through it
- `vectors/` — the shared vectors, the single source every runner reads

## the status

a solo bootstrap: three implementations green, the differential live in every direction, the
official vectors pinned in two suites, the c side fuzzed with two hundred deterministic mutations
of the fixture, and the audits (two independent passes, eighteen findings) answered and fixed.
the next languages are next steps, not achievements: c#, python, dart, typescript, each one a
runner away.
