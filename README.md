one byte format, every language, the same answers.

the monero protocol will eventually need a post-quantum migration, and when that day comes the
migration lands first in the libraries: the stuff wallets and exchanges actually build on.
today that layer has no pq story, which means every binding would have to get ML-KEM right on
its own, with no shared way to prove implementations agree.

this repo is that shared way: one envelope registry, one test-vector corpus, per-language
runners, and differential oracles.

## the registry

six versioned envelope entries, each a distinct construction with its own version byte:

| entry | version | the primitives | the claim |
|---|---|---|---|
| first | 0x01 | x25519 + ml-kem-768, hkdf-sha256, aes-256-gcm | survives either assumption falling |
| second | 0x02 | the first + ed25519 and ml-dsa-65 hybrid signature | the envelope names who sealed it; the re-seal is closed |
| third | 0x03 | x25519 + ml-kem-768 + ml-kem-1024 | survives any two assumptions falling |
| fourth | 0x04 | one payload, wrapped independently for every recipient | the recipient count is bounded; the wraps are independent |
| sixth | 0x06 | x25519 + ml-kem-768 + ml-kem-1024 + hqc-128 | survives a full break of structured lattices |

(0x05 is reserved for the seed-backup draft; the slh-dsa attestation pair sits beside the
registry as its own object.)

the combiner entries pour every shared secret into one hkdf-sha256 derivation whose salt names
the entry alone, so no derivation of another shape replays into it. every failure answers one
uniform rejection. a reader that meets an unknown version answers the same failure, so entries
land beside old ones without rewriting callers.

the entries are envelope constructions, not a drop-in replacement for monero's diffie-hellman
patterns: a kem cannot agree on a secret from public keys alone. the sender encapsulates and
the recipient decapsulates, one-directional and async, which is the shape encrypting a wallet
file, a seed backup, or a channel handshake needs. where a monero-shaped pattern needs a dh
secret, the combiner entries keep the x25519 leg right beside the kem secrets in one derivation.

## the implementations

four implementations hold the format, with nothing shared between their cryptography:

- kotlin — bouncy castle's ml-kem, the jdk's x25519, hkdf, and aes-gcm
- c — pqclean's ml-kem vendored and pinned at a commit, liboqs for hqc, openssl's x25519
- rust — the rustcrypto stack, the oqs crate for hqc; the independent voice
- python — a ctypes binding over the c abi, the conformance checker's quick lane

the differential holds in every direction: an envelope any implementation seals, every other
opens — twelve directions across four lineages, each one a test in the sealing implementation's
own suite.

## the receipts

- 163 kotlin tests, 0 failures — the round trips, the tamper and chimera batteries, the
  entropy audit, the rotation drill, the suite-list attacks as permanent regressions
- c: 10 test targets, all green under asan and ubsan — the null-input battery over every
  function, the dudect constant-time battery, the fuzz walk
- the corpus: 98 files, attested — the official ml-kem-768 and ml-kem-1024 known-answer
  suites, twenty hqc-128 pairs, the nist anchor, the envelope fixtures, the negative vectors

## how to conform

1. read the format spec (`docs/pq-envelope.md`)
2. take the corpus (`vectors/`) and the runner for your language
3. make your implementation answer the vectors
4. the runner's badge is generated, not claimed

## the docs

- format spec and the threat model: `docs/pq-envelope.md`
- license: MIT
