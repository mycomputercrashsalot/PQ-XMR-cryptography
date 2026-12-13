# The supply-chain digest audit — the wave-boundary receipts

The pinned dependencies of the MoneroPq family, digested at this wave boundary
(2026-12-11, after the four-way combiner landed in all three lanes). Every wave boundary
re-digests and re-files this page; a digest that moved without a wave's commit naming it is
the supply-chain signal.

## The C lane

| what | version | sha256 |
|---|---|---|
| liboqs static (the vendored build) | 0.16.0 | `e2d4b6acfd90b44cacb95b0c1c9ee08882b8b859a3bf26217742ab1af83198ae` |
| PQClean sources (ml-kem-768 + ml-kem-1024, concatenated) | the vendored snapshot | `9518e19be4e7ee47a0064e5d13f2b8bfa8ce19d0246716b2f017cb3f811a487f` |

The liboqs static is built from the official 0.16.0 tarball with the HQC family enabled;
the build command lives in `monero-c-pq-worktree/src/utils/liboqs/README.md`. The
algorithm name is `HQC-1` in this version (the round-4 category names) and the shared
secret is the round-4 thirty-two bytes.

## The kotlin lane

| what | version | sha256 |
|---|---|---|
| Bouncy Castle (bcprov-jdk18on) | 1.80 | `e8ad209f8c58d291a37ca9750e9e9fac60596956c983e49dd8282381dd8b3249` |
| The PQ sources themselves (MoneroPq.kt, concatenated) | this wave | `591ffe8705fee28fd249b3488b7f64b4858f702f1cd89cb00c30b71f032ff0c8` |

BC 1.80's HQC-128 answers the round-3 shapes: the public key 2249 bytes, the shared
secret 16. The vintage skew across the lanes is named in each implementation's docs.

## The rust lane

| what | version | the pin |
|---|---|---|
| ml-kem crate | 0.2.3 | `Cargo.lock` (`registry+https://github.com/rust-lang/crates.io-index`) |
| oqs crate | 0.11.3 | `Cargo.lock` (same index) |

The oqs crate vendors its own liboqs 0.13.0 (the round-3 sixty-four-byte secret), built at
fetch time from the crate's pinned source; the lock file's the pin.

## The cryptanalysis watch (reviewed at this boundary)

- **ML-KEM**: FIPS 203 final; no practical break known; the CVE watch (the PQClean and
  BC feeds) answers nothing this boundary. The PQClean snapshot's digest pins above.
- **HQC**: the round-4 submission; the NIST selection's expected 2025-2027 window; no
  cryptanalytic advance this boundary. The three-vintage skew (BC's round-3 16-byte, the
  rust's round-3 64-byte, the c lane's round-4 32-byte shared secrets) is the adoption
  risk the docs name — the quad's envelopes are per-lane by design until the vintages
  converge.
- **X25519**: unchanged; the classical leg's assumption holds.
- **The combiner**: the four-way derivation's salt domain separates it from every other
  shape; no cross-shape replay found (the red-team attack test holds the proof).

The next boundary re-digests after the next wave lands.
## the signature lane's liboqs (the second slh-dsa verification)

- liboqs-sig.a (the 0.16.0 source, the slh-dsa family alone): 611f2d302bc6f7bbf55a6ec21d254beb349e9a43420692c5e0dcad8a8b1d230f
  the same pinned source as the kem lane's library, built with the signature family
  enabled; the twenty attestation vectors verify through it, the single-implementation
  weakness the corpus's caveat named, closed by the cross-verification
