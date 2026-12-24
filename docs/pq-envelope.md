# The Hybrid Envelope

The `MoneroPq` object seals the bytes that an application encrypts at rest — a wallet export, a
note, a payment request — to a recipient that holds one hybrid key pair. The envelope keeps its
confidentiality while either the classical or the post-quantum assumption holds, and falls only
when both fall: the sender encapsulates a shared secret with the recipient's ML-KEM-768 key of
FIPS 203 and agrees a second over X25519 with a key pair that lives only for the envelope, and the
two secrets pour into one HKDF-SHA256 derivation whose session key seals the payload with
AES-256-GCM.

## What it protects

The confidentiality and the integrity of the payload against an adversary who can read the
envelope and forge any message, including one who later breaks X25519 with a quantum computer, or
who breaks ML-KEM-768 while X25519 stands. The authentication covers the payload, the associated
data the caller names, and the envelope's own public parts, so no field of the envelope can be
swapped without the seal answering.

## What it assumes

The recipient's private halves stay private. The random number generator of the platform answers
fresh bytes: the ephemeral key pair, the ML-KEM encapsulation, and the GCM nonce all draw from it.
The cryptographic libraries underneath — the platform's X25519 and AES-GCM, Bouncy Castle's
ML-KEM-768 — behave as their specifications say, which the known-answer vectors and the
differential fixtures of the test suite pin.

## What breaks it

A recipient whose private halves leak: both secrets of the derivation fall. A platform whose
randomness repeats: the GCM nonce reuses under one session key, which the hybrid derivation makes
per-envelope, so the repetition needs the same two secrets too. An implementation that answers
different messages for different failures: this one does not — every rejection, from the tampered
payload to the wrong recipient to the malformed length, answers the same error, because the
authentication reveals nothing of which check fell.

## The secret memory of a garbage collected runtime

The derivation's secrets — both shared secrets and the session key — are wiped before the call
returns, and the private halves of the c abi's key pair are wiped before their release. That is
the most a garbage collected runtime can promise: the copies that the runtime itself made while
the arrays were live are beyond the wipe's reach, which is why the private key material never
becomes a `String`, never leaves the arrays, and the caller who copies it anywhere wipes the copy.
The c implementation, which manages its own memory, wipes the same secrets with the same
discipline; its envelope is byte for byte the same one this library writes.

## The format

The envelope is the version byte, then four fields, each behind a four-byte big-endian length:
the X.509 encoding of the ephemeral X25519 public key, the ML-KEM-768 ciphertext of 1088 bytes,
the GCM nonce of 12 bytes, and the sealed payload with its 16-byte tag appended. The GCM's
authenticated data binds, in order, the version byte, the caller's aad, the ephemeral public
key, and the PQ ciphertext (or ciphertexts) — the version byte joined in the
phase 0.1, so the registry's selector is authenticated in every core envelope's tag and not
only in the authenticated entry's transcript. The derivation's
salt is `MoneroPq-Hybrid-Envelope-v1`, its info the associated data the caller names, its input
the concatenation of the ML-KEM shared secret and the X25519 shared secret, in that order. A
reader that changes any of this breaks the differential fixtures of both implementations, which
is the point of them.

## The caller's binding

The associated data is optional in the signature, and the caller who passes nothing still holds
a sound envelope: it binds only itself. That is a footgun worth naming plainly -- an envelope
sealed with no binding cut-and-pastes into any context and opens there, because nothing of the
context entered the derivation or the authentication. The caller who means the envelope for a
purpose binds the purpose: the wallet's name, the account's index, the message's place in a
conversation. The library cannot choose the binding for them; it can only refuse to pretend the
absence of one is the same as a sound one.

One divergence across the implementations is worth recording: an attacker who crafts an
ephemeral public key of low order -- a point whose agreement always answers the same secret --
meets a rejection in every implementation, but through different paths. The JDK's XDH rejects
the agreement itself; OpenSSL and the rust dalek compute the all-zero secret and the seal fails
at the tag. The envelope's answer is the same uniform failure either way, and the zero secret
contributes nothing the ML-KEM half does not carry alone, so the security holds; a future
conformance level may pin the path, not just the answer.

## The migration path

The envelope is the first entry of the algorithm registry that the conformance program builds on:
a later suite — a stronger combiner, a different parameter set — lands as a registry entry with
its own version byte and its own vectors, and the reader that meets a version it does not know. the C abi ships four of the six entries — the multi-recipient and the reserved stay kotlin-side — and the C v1 accepts any parseable ephemeral length where the kotlin pins forty-four bytes, a divergence the kotlin reader enforces strictly
answers the same uniform failure. Nothing about the migration rewrites the callers.

## The quantum assessment

Against a quantum adversary, this envelope guarantees the following and nothing more: given that
Shor's algorithm fully compromises the X25519 half — roughly 2,330 logical qubits and 10^11
Toffoli gates by the standard estimates, an engineering obstacle today, not a physical one — the
session key's secrecy reduces to the Module-LWE hardness of ML-KEM-768 (quantum core-SVP around
2^165, the NIST category 3 that AES-192 equivalence names) plus the PRF security of
HKDF-SHA256, which Grover and the collision algorithms leave whole. Symmetrically, given any
future weakness in ML-KEM, secrecy reduces to the X25519 discrete log. The version byte, the ML-KEM ciphertext, and
the ephemeral public key sit in the authenticated data (in that order, after the caller's aad),
and the two halves sit in the derivation, so the post-quantum half cannot be silently stripped
from a sealed envelope and the registry's selector cannot be flipped: whoever removes either
must re-seal, which needs the session key, which needs both halves.

What it does not guarantee, said plainly:

- **No forward secrecy.** The recipient's key is static; whoever later steals it decrypts every
  envelope they hold, with no quantum computer at all. For the data this seals — wallet exports,
  transport messages — the static-key compromise is the dominant real vector, ahead of any
  cryptographically relevant quantum computer.
- **No sender authentication.** A channel-controlling attacker can substitute an entire envelope
  with one sealed to their own key, undetectably. The static keys must be authenticated
  out-of-band or the caller accepts the substitution.
- **The decapsulation oracle is closed but the side channels are the real break.** ML-KEM's
  implicit rejection answers a malformed ciphertext with a pseudorandom secret, so the
  decapsulation outcome leaks nothing through the seal; the failure rate of 2^-142 puts the
  statistical attack out of reach. What remains realistic is the implementation side channel in
  the lattice arithmetic, which no format can fix. The uniform failure of this implementation was
  probed for timing: the rejection classes of the c abi — the malformed length, the wrong version,
  the tampered ciphertext, the tampered tag, the wrong recipient — all answer within eight
  percent of the full path's time, the noise floor of the measurement.
- **The nonce bound.** AES-256-GCM under one key holds to 2^32 random nonces; every envelope
  derives its own session key from a fresh encapsulation, so the bound is per-envelope and
  trivially satisfied — but a future mode that reuses a session key inherits the bound.

The envelope is a migration bridge with a category-3 ceiling, not a proof of quantum safety.

## The authenticated envelope: the second registry entry

The first entry binds the payload to the recipient and to nothing else; whoever holds the
recipient's public key can write an envelope, and a channel that substitutes a whole envelope for
its own seals one the reader cannot tell from the honest one. That is the bridge's gap: a
migration carries traffic one way, but a foundation has to name who built on it. The second
registry entry closes it.

The version byte 0x02 names it. The format carries the sender's two public keys, the two
signatures, and the first entry's envelope whole:

- the version 0x02
- the sender's Ed25519 public key, 44 bytes of X.509 encoding, behind the four-byte length
- the sender's ML-DSA-65 public key, 1952 bytes, behind the four-byte length
- the Ed25519 signature, 64 bytes, behind the four-byte length
- the ML-DSA-65 signature, 3309 bytes, behind the four-byte length
- the version 0x01 envelope whole, behind the four-byte length

Both signatures cover the same transcript: the version 0x02, both public keys in their order
above, and the inner envelope. The reader verifies both; either failure answers the same uniform
rejection the first entry answers, and no reader accepts an envelope whose signatures do not
both hold. The hybrid signature holds the same logic the hybrid key agreement holds: an attacker
must forge under Ed25519 and under ML-DSA-65 both, so the stronger of the two carries the
authentication through any transition -- the classical half holds it until the quantum arrives,
the lattice half holds it after.

The sender's key pair is the sender's own hybrid pair: Ed25519 for the classical half,
ML-DSA-65 for the post-quantum half. The seal of the second entry takes the payload, the
recipient's hybrid key pair, the sender's signing pair, and the associated data; the open takes
the envelope, the recipient's private halves, and the sender's public halves. A reader who holds
only the recipient's key cannot verify; a reader who holds only the sender's key cannot open:
the authentication and the confidentiality are separate answers, each needing its own half.

The registry discipline holds: a reader that meets a version it does not know answers the
uniform failure, so the second entry lands beside the first without rewriting any caller of the
first.

## The three-way combiner: the third registry entry

The version byte 0x03 names it. The format carries the ephemeral X25519 public key, the
ML-KEM-768 ciphertext, the ML-KEM-1024 ciphertext, the GCM nonce, and the seal, each behind the
four-byte length, and the derivation pours the three shared secrets into one HKDF in the order
the format fixes: the 768, the 1024, the classical. The associated data covers the caller's
binding and all three of the envelope's public parts.

The security claim, said plainly: the envelope survives when any two of its distinct assumption families fall — the ml-kem entries share one module-lwe family, and every entry shares x25519, hkdf-sha256 and gcm. The
attacker who breaks ML-KEM-768 -- a cryptanalytic advance against one lattice parameter set --
still faces the 1024's category-5 lattice and the X25519 discrete log. The attacker with a
quantum computer breaks X25519 but faces both lattices. The combiner's reduction: the session
key's secrecy holds while any one of the three underlying assumptions holds, which is the
strongest statement a concatenation-into-HKDF combiner can make and the one the second entry's
signature analysis mirrors.

The official known-answer corpus of both parameter sets runs in every suite: the twenty-entry
ML-KEM-768 vectors and the twenty-entry ML-KEM-1024 vectors, each through the decapsulation and
the deterministic encapsulation, so a wrong-but-self-consistent implementation cannot pass. The
1024's corpus enters through the same vector generator as the 768's, one JSON file per entry,
the universal format every runner reads.

The costs, measured and named:

- **the timing receipt** -- an Apple M5 Pro, one hundred rounds, a 1024-byte payload, the mean
  and the sample standard deviation, the c implementation of the abi:
  the first entry (X25519 + ML-KEM-768): seal 200.4 µs (sd 35.5), open 222.4 µs (sd 44.1);
  the third entry (X25519 + 768 + 1024): seal 410.8 µs (sd 78.6), open 457.7 µs (sd 69.6);
  the ratios: seal 2.05x, open 2.06x. The kotlin implementation's own table, the BouncyCastle
  route, is executable now (`MoneroPqTimingReceiptTest`, the same machine, twenty rounds, the
  same 1024-byte payload): the first entry seals at 0.22 ms (sd 0.02) and opens at 0.17 ms,
  the third at 0.32/0.36 ms, the quad at 2.94/4.01 ms -- the hqc leg costing what the fourth
  family costs -- and the 256-recipient seal at 43.91 ms with the single-position open at
  0.25 ms. The JVM's jit amortizes the second lattice differently; the c numbers are the
  abi's contract, and the kotlin receipt's ratios hold on the machine that ran them.
- **the memory receipt** -- the resident delta of a hundred seal/open pairs per entry is zero
  bytes for both: the envelope allocates, uses, wipes, and frees without growth, which is the
  leak discipline the wipes and the guards promise, measured.

The caller who chooses between the entries chooses with these numbers: the first entry is the
TLS world's default and the two-lattice ceiling costs twice the seal on this machine. The data
that must outlive every assumption pays it; the transport message that re-keys every session
does not.

## The long-life attestations: the signature pair beside the versioned entries

The SLH-DSA-SHA2-128s attestation is not an envelope. It is a signature that stands alone, for
the artifacts that outlive key rotations: a corpus release, a policy statement, a seed backup's
provenance. The keys are thirty-two and sixty-four bytes, the signature is 7856, and the
assumption is the hash function alone -- no lattice, no structured problem, only SHA-2's
preimage and second-preimage resistance. That is the most conservative post-quantum assumption
a signature can rest on today, and the doc prices it honestly. The signature covers the
envelope bytes alone; the format byte that names what the envelope is sits outside that
coverage by design -- the verifier reads it before it can verify, and any swap of the
envelope's own bytes still fails the tag.

The timing receipt, measured by the executable receipt the test suite holds
(`MoneroPqAttestationTimingTest`), ten rounds, a forty-eight-byte message, warmed, this
machine: keygen 88.6 ms, **sign 643.0 ms (sd 20.6), verify 0.7 ms (sd 0.0)**. The asymmetry is
the design: signing is a ceremony you hold rarely, verification is a check everyone runs. The
slow suite is a fact the runner records, not a reason to skip -- the corpus takes under a
minute of signing and verifies in milliseconds. (An earlier draft of this table carried
unwarmed first-round numbers, 133.3/1510.9/1.0; the review caught that the receipt
did not reproduce, and the executable receipt replaced it. The lesson is in the receipts
discipline: a number without the code that measured it is a memory, not a receipt.)

### The decision table: where each signature lives

| the artifact | the signature | why |
|---|---|---|
| an envelope's sender binding | Ed25519 + ML-DSA-65 | the transport message: fast to seal, fast to verify, the hybrid holds both transitions |
| a corpus release, a vector manifest | SLH-DSA-SHA2-128s | outlives key rotations and lattice cryptanalysis alike; signed once, verified by every runner |
| a seed backup's provenance | SLH-DSA-SHA2-128s over the hybrid envelope | the envelope hides the seed (X25519 + ML-KEM-768 today, the combiner when the policy says), the attestation names who held it and when |
| a payment request's expiry | the second entry's hybrid | the request lives minutes, not decades; the fast signature is the honest cost |

The rule in one sentence: **the longer the artifact must stay trustworthy, the more
conservative the signature that carries it, and the signature is chosen when the artifact is
written, not when it is attacked.**

### The corpus attestation: the program eats its own cooking

The conformance corpus -- seventy-three vector files, the ML-KEM suites, the envelope fixtures,
the negatives, the attestation corpus itself -- carries a manifest: every file, sorted by path,
its SHA-256, the count and each path and digest written in a fixed order. A fresh SLH-DSA pair
signs the manifest's digest; the attestation travels with the corpus as
`CORPUS-ATTESTATION.json`; every runner recomputes the manifest from the files it holds and
verifies the signature. A corpus file changed, added, or removed after the attestation changes
the digest and the runner fails; a forged attestation fails the signature. The private half of
the attestation key never persists -- each corpus release attests under a new key, and the
provenance says so.

### The rejection timings, named honestly

The uniform failure promises one exception type and one message, not one *time*. The rejection
paths fall into classes with different costs: the format's parse (a wrong version, a bad
length: around a microsecond), the key decode (a malformed public key: a few microseconds),
and the cryptography (a signature that does not hold, a seal that does not open: hundreds of
microseconds to milliseconds). A caller with a stopwatch and a controlled machine can learn
which class refused a file; what they cannot learn is anything about the key material or the
payload. The KAT and timing suites hold the deep classes within two percent of each other,
and that is the promise the registry makes: the uniform failure is about the *cause* being
indistinguishable, and the honest reader of this doc knows the time still carries the class.

### The corpus of the attestation pair itself

The attestation corpus is generated, not official: twenty entries whose keygen entropy and
messages derive from the entry's index through SHA-256, replayed through Bouncy Castle's
own deterministic SLH-DSA keygen. The same seed must answer the same key pair in any
implementation that holds the same key-derivation convention (BC's), which is a weaker
portability claim than a standard's -- the vectors' provenance names it, and the process
the review flagged the earlier draft's naming, which the generation path does not
actually follow. The signature must verify under the public key the entry carries. The provenance of every entry names
this plainly -- the NIST ACVP suite for SLH-DSA sits behind the demo-server registration and
arrives with the ACVP conformance track, and until then the fixed-seed corpus is the runner's
judge. The single-implementation caveat is the corpus's named weakness; the second
implementation (the C or liboqs route) is the follow-up that closes it.

### The seed backup shape (the draft)

The seed under the hybrid envelope, the backup attested under SLH-DSA: the format is
`0x05 || the second entry's envelope || the attestation pair's signature over the envelope`,
where the envelope hides the seed and the attestation names the holder and the moment. The
migration from today's backups: the v1 reader refuses the 0x05 version with the one uniform
error; the v2 reader opens the envelope, verifies the attestation, and hands the caller the
seed plus the attestation's public key -- the caller decides whether that key is the one they
expected. The implementation waits for the surface wave; the format is written here so the
surface implements toward a fixed shape and not a sketch.

## The surfaces: the wallet file v2 and the payment request

### The wallet file v2

The first real consumer of the registry. The format: the magic `MPQW`, the version byte
`0x02`, the registry entry byte (which envelope suite carries the seed -- the registry lives
inside the format, so a future suite is a field, not a migration), the four-byte length and
the envelope, and inside it the three length-prefixed fields: the seed, the spend secret key,
the view secret key.

The reader dispatches on the registry byte and never on a guess. The v2 file opens in a v2
reader only; a file of another version answers the one uniform error that names the wallet
file as the reason. The v1 wallet file (the monero-project's own format) is not this format:
a v1 reader handed this file refuses it on the magic, and this reader handed a v1 file
refuses it on the magic the same way.

**The writer exists, the reader's exact inverse**: the reader and the migration were
written and tested on a fixture wallet first, and the writer that followed is judged by
the same reader -- a file it answers is a file the reader opens, the round trip the tests
hold through all three entries.

### The payment request

The object that names an amount, an address, a memo, and an expiry, carried under the second
entry's authenticated envelope. Inside the payload: the amount as eight little-endian bytes
(the ecosystem's atomic units), the address and the memo as length-prefixed fields, the
expiry as eight big-endian epoch milliseconds. **The expiry is enforced at the open**: a
request whose moment has passed answers the one uniform rejection, not a warning, so a stale
request cannot be paid by a reader that trusts this object. The clock is the caller's, so the
tests hold their own clock and the production caller holds the system's.

### The lws channel (the spec, the implementation behind a flag)

The application-layer hybrid between the wallet and the lws server. The threat: the transport
is TLS today, which is fine until the harvest-now recordings of today's sessions meet the
quantum computers of later; the channel's job is that a recorded session is worth nothing
then.

- **The handshake**: the client generates an ephemeral X25519 + ML-KEM-768 pair (or the
  combiner, when the policy names it), sends the publics with the channel's own binding
  (`lws-channel-v1 || the wallet's view key hash || the server's name`), the server answers
  its halves, both sides derive the session key through the same HKDF the registry's entries
  use -- the post-quantum secret poured first and the classical second, the registry's order
  in every entry -- the channel's salt naming `lws-channel-v1` so no envelope key and no
  channel key can be confused.
- **The replay defense**: every request carries a sequence number bound into the channel's
  associated data. GCM catches modification, never repetition -- a bit-exact replay carries a
  valid tag, so the tag is not the defense. The server holds the highest sequence it has
  accepted per channel (the monotonic floor) and a window below it (the reordering allowance);
  a sequence above the window advances the floor, a sequence inside the window is checked
  against the window's record and rejected if seen, a sequence below the window is a replay
  and is rejected. The floor never slides backward, so a recorded session's requests cannot
  be replayed once the channel has moved past them, and every rejection answers the channel's
  own uniform failure. The floor and the window belong to one epoch, not to the channel's
  whole life: every handshake starts the next epoch, both sides counting the channel's
  handshakes, the epoch's id rides in the associated data so no message crosses epochs even
  if a key ever repeated, and the rekey's fresh handshake brings a fresh window with the
  sequence from zero -- a floor held across epochs would refuse every post-rekey message. The window's state moves only after the tag verifies: the open path
  checks the sequence tentatively, runs the authenticated decryption, and commits the floor
  and the record only on success, so an injected sequence -- however high -- cannot advance
  the floor or lock out honest traffic.
- **The rekey cadence**: the message cadence is the channel's -- the seal refuses at 2^20
  messages -- and the hour is the caller's policy on its own clock; the rekey itself is the
  caller's fresh handshake over fresh ephemerals, which starts the next epoch: a fresh
  session, a fresh window, the sequence from zero. The old keys are wiped. A session key
  from yesterday opens nothing from today, by construction.
- **The failure posture**: what a MITM sees (the handshake's publics, the lengths, the
  timings -- not the payload), what a recorded session is worth in ten years (nothing, while
  any one of the handshake's assumptions holds), and what the channel does not promise (the
  server's identity is the TLS layer's job; the channel does not replace it, it hardens the
  payload against the future).
- **The handshake's remaining shape**: the server returns its KEM ciphertext in the same
  message as its public halves (one round trip, no waiting); the key confirmation is the
  first encrypted message carrying a fixed label both sides derive (`lws-channel-v1-confirm`
  hashed with the session key) so both sides prove they hold the same key before any request
  travels; the rekey's in-flight rule is drain-then-switch -- the requests sealed under the
  old key that arrive within the window after the rekey message are answered under the old
  key, and everything after the window is refused; the view-key-hash binding is *derived*,
  not traveled -- both sides hash the view key into the channel's associated data at the
  handshake, so the binding never crosses the wire as a separable field. The hash is of the
  wallet's private view key, and it is a value of the pair alone: the light-wallet model
  hands the server the view key at registration, so the wallet and its server derive the
  binding and no one else can. It is not public -- a hash of the public view key would bind
  the session to nothing the wallet holds -- and it is the channel's authentication anchor:
  the binding names the wallet the server registered, and a channel whose binding names
  another wallet is not this wallet's channel.
- **The client side implements behind a flag**; the server proposal goes to vtnerd only
  through Sean, with the spec as the offer.

## The formal lemma: the combiner's indistinguishability (stated, the scope named)

**The lemma.** Let K1, K2, K3 be three key-encapsulation schemes, each of which answers a
shared secret that is indistinguishable from uniform given its public key and its ciphertext
-- for the two lattice KEMs this is ML-KEM's own IND-CPA under the FO transform's post-
processing, and for the classical half it is the *computational* Diffie-Hellman
unpredictability of the raw X25519 agreement (the code concatenates the raw secret into the
HKDF's extract; it does not hash the classical half alone first). The per-scheme hypothesis
is stated honestly: the raw agreement's bytes are publicly distinguishable from uniform
(roughly one byte in sixteen fails the u-coordinate membership test), so the classical half
does not satisfy a uniformity hypothesis on its own -- what it satisfies is that no
adversary predicts the agreement's value, and the extractor's robustness (the HKDF extract
over the concatenated inputs) turns that unpredictability into a uniform key. This is the
weaker hypothesis the shipped derivation actually rests on, named by the broad crypto red
team after the lemma's earlier draft claimed a hashed agreement the code does not perform.
Let HKDF's expand be modeled as a random oracle H. Then the session key

    K = H(salt, s1 || s2 || s3; info)

is indistinguishable from uniform to any *passive* adversary that holds the three public
keys, the envelope, and the oracle H, provided at least one Ki remains secure -- and the
advantage is bounded by the advantage of the single Kem that survives.

**The proof shape (the game hops).**

1. *Game 0* is the real session-key experiment against a passive adversary.
2. *The reduction that carries "at least one" -- say it is K1 that holds.* Hop 1 replaces s1
   with a uniform string. If the adversary distinguishes this hop, we build the
   distinguisher against K1 itself: run the adversary with s1 drawn from K1's real
   encapsulation or from the challenger's uniform hand, and whatever advantage it shows is
   K1's advantage. So the hop costs at most Adv^K1.
3. *With s1 uniform in the adversary's view*, the derivation's input now contains thirty-two
   uniform bytes the adversary cannot predict, independent of everything else it holds.
   However many of K2 and K3 have fallen, their secrets contribute at most structure the
   adversary already sees; the union bound over the remaining hops' costs is
   Adv^K2 + Adv^K3, each hop replacing its secret with uniform under its own reduction.
4. *The oracle closes it.* After the hops, K is H applied to an input holding at least one
   uniform, unpredictable thirty-two-byte block. The adversary's oracle queries cannot
   include this input (it cannot guess the uniform block with better than negligible
   probability), so K is uniform in its view, and the total advantage is bounded by the
   surviving scheme's advantage -- the broken ones contribute only their own reductions'
   overhead, and the bound an adversary must beat is the one scheme that still holds.

**The derivation's shape across the registry's entries.** The first entry and the
multi-recipient's wraps share one derivation function and one salt, but the v4 wrap's info
carries the shape's tag (`MoneroPq-Multi-Recipient-Wrap-v4`) ahead of the caller's
associated data: the wrap key is never the v1 session key of the same KEM secret, classical
secret, and associated data. The barrier between the shapes is the separation of their keys,
not only the tag's authenticity -- the forbidden-attack keystream recovered from one shape's
key opens nothing in the other. The third entry's derivation differs by construction (its 96-byte
triple-secret IKM cannot equal a 64-byte v1 IKM as an HMAC input). The per-shape derivation
domains -- a shape tag in the salt or the info, so v1 and v4 stop sharing a KDF -- were the
wave-11 consideration, and the wave's decision record below keeps the shared salt for the
shapes that already shipped: the barrier is the proven tag and the length-separated IKM, not
a migrated domain, and the discipline applies forward only, as the quad's own salt began.

**What this statement covers and what it does not.** The lemma covers the combiner and the
derivation only, against a *passive* adversary: the recorded envelope, the public keys, and
no oracle but H. The deployed reader answers an open-oracle (a caller who learns whether an
envelope opened), and that game needs the KEMs' IND-CCA -- which the FO transform gives the
lattice KEMs and which the classical half enters the HKDF raw, as the code does -- so the
lemma's assumption is named per scheme in the form each scheme actually provides it. The
GCM mode above the key, the authenticity of the second entry's signatures, and the side
channels are outside the claim; they are measured, not proven. The lemma is stated in the
standard game-hopping style and has not been machine-checked; the hax/Hacspec encoding
toward F* is the follow-up, and its arrival changes the confidence in the bookkeeping, not
the lemma.

**The second entry's transcript and what a verify-only consumer must check.** The v2
transcript covers the version, both sender keys, and the inner envelope, but not the
caller's associated data: a signed envelope presented under a different claimed aad passes
both signature checks and only the inner decrypt rejects. Every reader in this registry
opens the full envelope (the decrypt is the check), so the gap is closed in practice -- but
a future verify-only API must bind the aad into the transcript or refuse to serve one, and
that rule is recorded here before any such API exists. The same paragraph names the
stripping shape: the v2 wrapper's inner field is a complete v1-shaped envelope, and a
recipient handed the unwrapped inner envelope would open it with the sender's
authentication silently gone -- which is exactly what the second entry exists to close. The
inner envelope's derivation carries the authenticated shape's own context
(`MoneroPq-Authenticated-Inner` ahead of the caller's associated data), so the inner is
never a valid standalone envelope of the first entry: the stripped wrapper does not open in
the v1 reader, the downgrade dies at the tag, and the registry's never-retire rule costs
nothing. A consumer that cannot check versions still must not accept envelopes from
strangers -- but no longer needs the version check to survive this attack.

## The real-world shapes: the multi-recipient envelope and the rotation drill

### The multi-recipient envelope (version 0x04)

One payload sealed to N recipients, the payload encrypted once under one session key, each
recipient holding an independent wrap of that key under their own ML-KEM-768 encapsulation and
their own ephemeral X25519 agreement. The format: the version byte, the two-byte recipient
count (bounded at 256, the bound tested at the boundary and one past it), then per recipient
the length-prefixed ephemeral public, the ciphertext, and the wrapped payload key, then the
payload's own nonce and seal. The wraps' and the payload's associated data bind the recipient
count and the caller's binding, so the parts of two envelopes do not splice.

**The independence property**: a recipient's open reads only their own wrap -- the other
recipients' wraps are bytes it never touches -- so tampering one recipient's wrap does not
break another's open, and a recipient's open reveals nothing about the other recipients'
keys. The wrap key is unique per recipient per envelope for an *honest* sender (a fresh KEM
secret every seal), so the fixed wrap nonce's uniqueness holds by construction, not by
counting -- the honest-sender scope the review asked to have named. The wrap nonce is
not a public constant: it derives from the wrap key itself (`MoneroPq-Multi-Recipient-Nonce-v4`
and the key through SHA-256, the first twelve bytes), unique with the key without RNG and
without wire bytes. A sender whose randomness repeats can still produce two wraps under one
key and one nonce -- the derivation follows the key -- and nothing in the format detects it;
the mitigation is the sender's own randomness discipline. But the blast radius stays inside
the wrap shape: the shapes' derivations are separate domains, so the recovered keystream
opens no v1 envelope and nothing outside the wraps that share the repeated key. (A
wrap spliced between envelopes opens at its own GCM layer only when the associated data
matches; it is the payload seal that fails, and the phrase "does not open" means the whole
open fails.)

### The rotation drill

The registry's procedure rehearsed on a fixture, a test in CI and not a wiki page: the
recipient rotates from the first entry's pair to the third entry's triple pair; the old
envelopes still open (the registry never retires a reader); the new envelopes refuse the old
reader with the uniform failure; and the re-seal -- open the old, seal under the new -- carries
the payload byte-for-byte. The wallet runs this drill the day its owner rotates; the CI runs
it every build.


### The streaming envelope

Payloads larger than memory seal and open in chunks. The header is the first entry's own
envelope (version 0x01) carrying the stream seed and the chunk count (a raw eight-byte
big-endian field); each chunk is AES-256-GCM under `HKDF(seed, the chunk's index)` with its
own fresh random nonce -- the per-chunk key differs by index, so nonces never repeat under
one key -- and the associated data `the caller's binding || the header's SHA-256 || the
index || the count`, the code's own write order -- so a chunk
removed fails on the gap the opener walks, a reordered chunk fails on the index, a chunk
replayed from another stream fails on the header digest, and a replayed chunk of the same
stream fails on the index that has already moved. The count is bounded at a million chunks;
the sealer past the count and the opener past the count answer the uniform failure. Sixteen
mebibytes flow through in one-mebibyte chunks holding never more than one chunk in memory,
which is the point.

### The replay and the cache posture

The envelope opens (the first three entries) carry no state between calls: every open is its
own derivation and its own verification, so a caller may cache nothing between envelopes
except what the caller already holds -- the key pairs and the associated data. The stream
opener holds state *within* a stream (the seed, the next index, the header digest) by design;
the caller who caches an opener caches a position in one stream, never a key. The doc names
what is safe to cache: the key pairs (they are the caller's own), the streams' headers (they
are sealed), and the openers (they are the position). Nothing else needs caching, and the
timing of a cached-versus-uncached envelope open is the same derivation both times.


## The fuzzing fleet and the crash triage runbook

The fleet holds two lanes. The kotlin's surface fuzzer (`MoneroPqSurfaceFuzzTest`) walks a
seeded random path across every public surface -- the envelope entries, the wallet file, the
payment request, the multi-recipient frame, the stream -- asserting the one invariant that
must never break: every rejection answers its surface's uniform failure, and no other
exception type escapes. The CI budget runs the pinned seed (the regression corpus: any input
that ever broke a surface joins the walk's seed list); the nightly budget runs a fresh seed.

The c lane's fuzz suite runs under the address and the undefined-behavior sanitizers in the
nightly build, and holds its own 387-check battery as the regression corpus.

**The crash triage runbook.** When the fuzzer finds an input that escapes the uniform
failure:

1. Pin the input: the seed, the round, the surface, and the exception -- the reproduction is
   the first commit, before any fix.
2. Classify: a wrong-but-caught exception is a uniformity break (serious); a wrong payload
   answered is a correctness break (critical); a hang or a memory error under the sanitizers
   is a safety break (critical).
3. Fix, then add the pinned input to the walk's seed list -- the corpus grows only when a
   new branch is found, never on a schedule.
4. The fix's commit carries the input in its message, so the regression vector's origin
   travels with the repair.


## The operational runbooks

The crash triage runbook (above) covers the fuzzer's findings. These three cover the events
the program cannot prevent, which the broad process audit found unnamed.

**The PQClean CVE.** When a vulnerability lands in the vendored PQClean (the pin
`0586a824fc0d49df0b6b6e9179d8d15d06d0974f`): (1) read the advisory and map it to the
algorithms the c lane uses -- ML-KEM-768 and ML-KEM-1024 only, so an ML-KEM-512 or a
Dilithium finding does not touch this program; (2) if the finding touches a used algorithm,
check whether the kotlin's Bouncy Castle and the rust's crates hold the same flaw (three
implementations, three codebases, three advisory surfaces -- the differential is also a
diversity); (3) bump the pin to the fixed PQClean, re-run the whole fleet (the KATs prove
the algorithms still answer), and record the old and the new pins beside each other in the
pin's README; (4) if the flaw is exploitable through the envelope's own surface, write the
negative vector that demonstrates the exploit class before the bump, so the corpus grows
with the lesson.

**The Bouncy Castle release.** The kotlin's BC is the build's pinned `1.80`. A new BC
release: (1) read the changelog for the ML-KEM, ML-DSA, and SLH-DSA entries; (2) bump the
dependency, run the family (the KATs, the fixtures, the differentials -- the corpus is the
judge, and a BC behavior change that breaks a fixture is a finding, not a nuisance); (3) if
a fixture breaks, determine whether BC changed a serialization or a convention, re-dump the
affected fixtures, and re-attest the corpus; the differentials against the rust and the c
lanes decide which side moved.

**The key compromise.** A recipient's key pair that leaks: (1) every envelope sealed to it
is compromised -- there is no forward secrecy in the registry's shapes, which the threat
model names; (2) the rotation drill is the response: generate the new pair, re-seal the
payloads that matter (the drill's `testTheReSealCarriesThePayloadAcrossTheRotation` is the
proof the path holds), and destroy the old pair's private halves; (3) the old envelopes
still open -- the registry never retires a reader -- so the destruction of the old *private*
keys is the caller's step, and no format feature substitutes for it; (4) the multi-recipient
envelope's independence property limits the blast radius of one recipient's compromise to
the payloads that recipient could open, not the other recipients' wraps.

## The entropy audit (wave 9's engineering core)

Every randomness source the envelope family draws from, written down and tested for the
repeated-or-zero state:

- **The JDK's `SecureRandom`** backs the ephemeral X25519 keypairs and the GCM nonces. The
  implementation resolves to the platform's CSPRNG (on macOS, the `arc4random`-family
  seeded from the kernel's entropy pool), never blocks, and re-seeds on the pool's own
  schedule. The envelope asks it for forty-four bytes of public key per seal and twelve of
  nonce.
- **Bouncy Castle's `SecureRandom`** (the shared instance the object holds) backs the
  ML-KEM-768, the ML-KEM-1024, and the HQC-128 keypairs, and the ML-KEM and HQC
  encapsulations' internal randomness. It delegates to the JDK's source.

The tests (`MoneroPqEntropyAuditTest`) hold the two failure modes the audit names: a
thousand envelopes repeat no nonce and answer no all-zero one; a hundred keypairs share no
public half and hold no degenerate one; a hundred seals of one plaintext differ (the
derivation draws fresh secrets every time); and the four-way combiner, which draws from
every source at once, repeats nothing across a hundred envelopes. The audit does not and
cannot prove the CSPRNG's own strength -- that is the platform's claim -- only that the
family's use of it never repeats or degenerates on this machine.

## The sanitizer matrix on the PQ paths (move 3's third item)

The C fleet's eight test binaries hold three clean passes and one named absence:

- **AddressSanitizer**: 8/8 ctests green, no reports -- no overflow, no use-after-free, no
  leak on any PQ path (the independent ASAN run of the liboqs differential
  agrees).
- **UndefinedBehaviorSanitizer**: 8/8 ctests green, no runtime errors -- no undefined
  behavior in the C, the C++, or the PQClean paths.
- **The clang static analyser**: the four PQ implementation and test files analyzed with
  zero warnings -- the uninitialized-read class MSAN would probe.
- **MemorySanitizer: unavailable on this platform.** Apple's arm64 toolchain does not ship
  MSAN (`clang: error: unsupported option '-fsanitize=memory' for target
  'arm64-apple-darwin25.5.0'`), and MSAN requires every linked library instrumented --
  including the vendored liboqs static and OpenSSL -- which the platform's absence makes
  moot. The static analyser's zero-warning pass covers the uninitialized-read class on the
  family's own code; the honest receipt is the absence, named.

## The per-shape derivation domains (wave 11's decision record)

The first, third, and fourth entries share one derivation salt; the sixth (the quad) began
the per-shape discipline with its own. The decision this wave records: **the shared salt
stays for the shapes that already shipped, and the barrier is proven, not assumed.** Three
folds hold the shapes apart, and `MoneroPqCrossShapeAttackTest` attacks all three:

1. **The derivation inputs differ in length**: the pair's IKM is sixty-four bytes, the
   triple's ninety-six, the quad's one-twelve. HKDF's extract is length-separated by
   construction; an attacker who holds every secret of one shape and rebuilds another's
   key under the same salt still fails the tag, because the IKM they can build is the wrong
   length for the shape they attack.
2. **The version byte answers first**: a reader checks its own version before any
   cryptography, so a spliced envelope never reaches a derivation with the wrong shape.
3. **The GCM tag binds the whole envelope**: the AAD covers every public field in the
   shape's own order.

**The decision is permanent, not deferred.** The shipped shapes (the first, the third,
and the fourth entries) keep the shared salt for the registry's life: migrating them would
break every pinned differential in the corpus for a barrier the tests prove already holds,
and before the registry freezes is exactly when that trade reads worst -- the freeze would
pin the churn, not the gain. The question this section records as closed: no versioned
migration of the shipped shapes' derivation domains will land. The discipline applies
forward only -- every new entry takes its own domain from its first seal, as the quad's
own salt began -- and if the barrier's proof ever breaks (the trigger watch names the
evidence bar), the response is a new entry under a new domain, never a migration of the
shipped ones.

## The wave-12 trigger watch (written before anything triggers it)

What would move the default suite, and what the family does when it happens:

- **A lattice break** (ML-KEM-768 or -1024 falls): the quad's code-based leg carries the
  envelope; the default moves from the pair (0x01) to the quad (0x06) by a registry vote,
  and the readers never retire, so every sealed envelope stays openable. The trigger's
  evidence bar: a practical break published and reproduced, not an announcement.
- **A code-based break** (HQC falls): the quad degrades to the triple's assurance; the
  default stays the pair unless the lattice also fell.
- **An X25519 break** (the classical leg): every entry shares the classical half, so the
  response is a new entry with a different classical agreement, not a migration of the
  shipped ones.
- **A combiner weakness** (the concatenation-into-HKDF shape falls): the response is a new
  entry with the robust-combiner shape the research wave holds; the salt-domain separation
  means the new entry cannot collide with the old derivations.
- **A dependency CVE**: the three operational runbooks (the PQClean CVE, the Bouncy Castle
  release, the key compromise) hold the procedure; each names the digest to compare against
  `SUPPLY-CHAIN-DIGESTS.md` at the wave boundary.

## The suite list's check order 

The version check in `decryptWithSuites` answers before any cryptography runs, while a
binding mismatch pays the full ML-KEM + HKDF + GCM path — a timing difference the review
named. The note this file records: the version check belongs to the parse class, the same
class as the length checks, and the file's own timing discipline (the deep failures within
two percent of each other, the parse class outside it) already covers the distinction. The
uniform *message* holds everywhere; the timing story names two classes, not one, as the
threat model has always held.

## The combiner analysis (move D's research receipt)

What the shipped combiner rests on, what a robust combiner would add, and the cost of the
upgrade — written as the decision record the trigger needs, before anything
triggers it.

### What rests on what today

Every entry pours its shared secrets into one concatenation and extracts through
HKDF-SHA256. The security rests on two assumptions:

1. **HKDF's extractor assumption**: SHA-256's HMAC is a computational randomness extractor
   — that enough min-entropy in the concatenation yields a key indistinguishable from
   uniform. This is the same assumption the TLS 1.3 key schedule and every HKDF-based
   hybrid rests on; it is standard, widely reviewed, and not specific to this family.
2. **The concatenation's shape**: the attacker needs *both* secrets to rebuild the key,
   because the extractor's input holds both. The lemma this file records (the CDH
   unpredictability plus the extractor's robustness) is the formal statement.

The shape's known theoretical gap: the concatenation is not a *robust* combiner. If one
secret is uniform and the other is adversarially chosen (not merely unknown), the standard
extractor argument still holds *if* the extractor treats its input as one string — which
HKDF does — but the proof's hygiene is weaker than a dual-PRF construction's. No practical
attack follows from this gap; it is a proof-shape difference, not a weakness anyone has
demonstrated.

### What a robust combiner would add

The standard technique: derive two keys independently — one from each secret under its own
HKDF domain — and combine them with a keyless combiner (XOR, or a hash of both derived
keys). The result is robust under the weaker assumption that *at least one* secret is
uniform, without the extractor needing to see the concatenation as one well-formed source.

### The cost

One extra HKDF pass and one hash per derivation — negligible next to the ML-KEM
encapsulations. The real cost is the format: the derived key changes, so every sealed
envelope under a robust-combiner entry is a *new entry* — and the salt-domain separation
(the discipline that began with the quad) guarantees the new derivation cannot collide with
any shipped one. The migration is the reader-never-retires rule: new seals under the new
entry, old envelopes open forever.

### The decision

Stay with the concatenation-into-HKDF for every shipped entry. The robust combiner is the
response shape if the concatenation's proof gap ever becomes an attack — the watch
trigger watch names the evidence bar (a practical break, published and reproduced, not an
announcement) — and the cost receipt above is the plan for that day: a new entry, the
salt domain separating it from everything shipped, the corpus growing its fixtures, the
three lanes each landing their leg. Until then, the standard assumption the whole
ecosystem shares is the honest thing to rest on.
