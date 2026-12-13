//! RED-TEAM SCRATCH SPACE, NOT PART OF THE CONFORMANCE SUITE: the attack probe of the format
//! attacker, which crafts inputs against [monero_pq::decrypt] and counts what opens. every test
//! here is an attack: the byte sweep, the truncation sweep, the length manipulation, the splicing,
//! the aad confusion, the seal uniqueness, the parse fuzz, and the timing probe. a failing test is
//! a finding, not a regression of the crate: this file reads only the public surface and touches
//! no implementation file, and it is safe to delete. run it with `cargo test --test attack_probe`
//! and the timing probe with `cargo test --release --test attack_probe -- --nocapture`.

use monero_pq::{decrypt, encrypt, generate_key_pair, MoneroPqKeyPair, VERSION};
use rand_core::OsRng;
use std::collections::HashSet;
use std::hint::black_box;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

/// the associated data the probe seals with, long enough that a truncation is a different input
const PROBE_AAD: &[u8] = b"red-team attack probe binding 0123456789";

/// the payload length whose envelope is exactly the twelve hundred and twenty-eight bytes the
/// sweep names: one version, four prefixes, and the fields the format fixes
const PROBE_PAYLOAD_LEN: usize = 51;

/// the whole length of the envelope the sweep walks
const ENVELOPE_LEN: usize = 1228;

/// the offsets of the four length prefixes, which the probe asserts against the real parse
const LENGTH_PREFIX_OFFSETS: [usize; 4] = [1, 49, 1141, 1157];

/// the boundaries of the fields, for naming the offset of a finding
const FIELD_SPANS: [(&str, usize, usize); 9] = [
    ("the version byte", 0, 0),
    ("the ephemeral length prefix", 1, 4),
    ("the ephemeral X25519 public key, SPKI", 5, 48),
    ("the ML-KEM ciphertext length prefix", 49, 52),
    ("the ML-KEM-768 ciphertext", 53, 1140),
    ("the nonce length prefix", 1141, 1144),
    ("the GCM nonce", 1145, 1156),
    ("the seal length prefix", 1157, 1160),
    ("the seal, payload and tag", 1161, 1227),
];

/// the SPKI prefix the format carries before the raw ephemeral public key, which half the
/// fuzz monsters hold so that they reach the deepest checks
const X25519_SPKI_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
];

/// a seeded generator, so that every run of the fuzz throws the same monsters
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        SplitMix64(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next_u64() >> 32) as u8).collect()
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }
}

/// the verdict of one crafted input: the uniform rejection, an opening that should not be, or a
/// panic, which is the worst finding of all
enum Verdict {
    Rejected,
    Opened(Vec<u8>),
    Panicked,
}

/// the outcome of one decrypt under the panic catcher, since a panic in the reader is a finding
fn attempt(envelope: &[u8], recipient: &MoneroPqKeyPair, aad: &[u8]) -> Verdict {
    match catch_unwind(AssertUnwindSafe(|| decrypt(envelope, recipient, aad))) {
        Ok(Ok(plaintext)) => Verdict::Opened(plaintext),
        Ok(Err(_)) => Verdict::Rejected,
        Err(_) => Verdict::Panicked,
    }
}

/// the name of the field an offset falls in, for the report of a finding
fn name_offset(offset: usize) -> &'static str {
    FIELD_SPANS
        .iter()
        .find(|&&(_, first, last)| offset >= first && offset <= last)
        .map(|&(name, _, _)| name)
        .unwrap_or("past the envelope")
}

/// a key pair and one envelope sealed to it, of the length the sweep names
fn sealed_probe(payload: &[u8]) -> (MoneroPqKeyPair, Vec<u8>) {
    let recipient = generate_key_pair(&mut OsRng);
    let envelope = encrypt(payload, &recipient, PROBE_AAD, &mut OsRng).expect("the probe seals");
    (recipient, envelope)
}

/// the payload of the sweep: fifty-one bytes, so that the envelope holds twelve hundred and
/// twenty-eight
fn probe_payload() -> Vec<u8> {
    (0..PROBE_PAYLOAD_LEN as u8).collect()
}

/// reads one length-prefixed field of a well-formed envelope, for the splicing and the rebuilding
fn read_field_probe(cursor: &mut &[u8]) -> Vec<u8> {
    let length = u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
    let field = cursor[4..4 + length].to_vec();
    *cursor = &cursor[4 + length..];
    field
}

/// the four fields of a well-formed envelope, in their order
fn fields_of(envelope: &[u8]) -> [Vec<u8>; 4] {
    let mut cursor = &envelope[1..];
    [
        read_field_probe(&mut cursor),
        read_field_probe(&mut cursor),
        read_field_probe(&mut cursor),
        read_field_probe(&mut cursor),
    ]
}

/// rebuilds an envelope from four fields, the version and the prefixes restored
fn assemble(fields: &[Vec<u8>; 4]) -> Vec<u8> {
    let mut envelope = vec![VERSION];
    for field in fields {
        envelope.extend_from_slice(&(field.len() as u32).to_be_bytes());
        envelope.extend_from_slice(field);
    }
    envelope
}

/// asserts the parse the probe holds against the real envelope, so that no offset lies
fn assert_layout(envelope: &[u8]) {
    assert_eq!(envelope.len(), ENVELOPE_LEN, "the envelope the sweep names");
    let expected = [
        44usize,
        1088,
        12,
        envelope.len() - 1161,
    ];
    for (field, &offset) in LENGTH_PREFIX_OFFSETS.iter().enumerate() {
        let found = u32::from_be_bytes(envelope[offset..offset + 4].try_into().unwrap()) as usize;
        assert_eq!(found, expected[field], "the length prefix the probe holds");
    }
}

/// ATTACK 1, THE FULL-BYTE SWEEP: one sealed payload, every single byte of the envelope flipped,
/// one at a time. every position must reject, since the version, the lengths, the SPKI prefix, the
/// ciphertext, the nonce, and the tag are all covered by the checks or the seal. a flip that
/// opens, or a flip that panics, is a finding with its offset and its field.
#[test]
fn attack_1_the_full_byte_sweep() {
    let payload = probe_payload();
    let (recipient, envelope) = sealed_probe(&payload);
    assert_layout(&envelope);

    let mut rejected = 0;
    let mut findings = Vec::new();
    for offset in 0..envelope.len() {
        let mut tampered = envelope.clone();
        tampered[offset] ^= 0xFF;
        match attempt(&tampered, &recipient, PROBE_AAD) {
            Verdict::Rejected => rejected += 1,
            Verdict::Opened(plaintext) => findings.push(format!(
                "offset {} ({}): the flip OPENED, to {} bytes",
                offset,
                name_offset(offset),
                plaintext.len()
            )),
            Verdict::Panicked => findings.push(format!(
                "offset {} ({}): the flip PANICKED",
                offset,
                name_offset(offset)
            )),
        }
    }
    assert!(
        findings.is_empty(),
        "the flips that should not have opened or survived: {:?}",
        findings
    );
    assert_eq!(
        rejected, ENVELOPE_LEN,
        "every position of the envelope must reject its flip"
    );
    println!("attack 1: {}/{} single-byte flips rejected", rejected, ENVELOPE_LEN);
}

/// ATTACK 2, THE TRUNCATION SWEEP: every proper prefix of the envelope, from the empty cut to the
/// cut one byte short of the whole. every truncation must reject, and the full envelope must still
/// open, which proves the parse refuses every short read.
#[test]
fn attack_2_the_truncation_sweep() {
    let payload = probe_payload();
    let (recipient, envelope) = sealed_probe(&payload);
    assert_layout(&envelope);

    let mut rejected = 0;
    let mut findings = Vec::new();
    for length in 0..envelope.len() {
        match attempt(&envelope[..length], &recipient, PROBE_AAD) {
            Verdict::Rejected => rejected += 1,
            Verdict::Opened(_) => findings.push(format!("the prefix of {} bytes OPENED", length)),
            Verdict::Panicked => findings.push(format!("the prefix of {} bytes PANICKED", length)),
        }
    }
    assert!(
        findings.is_empty(),
        "the truncations that should not have opened or survived: {:?}",
        findings
    );
    assert_eq!(rejected, ENVELOPE_LEN, "every prefix must reject");
    assert!(matches!(
        attempt(&envelope, &recipient, PROBE_AAD),
        Verdict::Opened(_)
    ));
    println!("attack 2: {}/{} prefixes rejected, the whole still opens", rejected, ENVELOPE_LEN);
}

/// ATTACK 3, THE FIELD-LENGTH MANIPULATION: every length prefix rewritten to zero, one, the
/// thirty-one-bit maximum, the thirty-two-bit maximum, and the correct value minus one. every
/// rewrite must reject without a panic: no integer overflow, no allocation explosion, no index
/// out of bounds, and no hang.
#[test]
fn attack_3_the_field_length_manipulation() {
    let payload = probe_payload();
    let (recipient, envelope) = sealed_probe(&payload);
    assert_layout(&envelope);
    let correct = [44usize, 1088, 12, envelope.len() - 1161];

    let mut cases = 0;
    let mut findings = Vec::new();
    let started = Instant::now();
    for (field, &offset) in LENGTH_PREFIX_OFFSETS.iter().enumerate() {
        let mut values: Vec<u32> = vec![0, 1, 0x7FFF_FFFF, 0xFFFF_FFFF];
        values.push((correct[field] - 1) as u32);
        for value in values {
            let mut tampered = envelope.clone();
            tampered[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
            cases += 1;
            match attempt(&tampered, &recipient, PROBE_AAD) {
                Verdict::Rejected => {}
                Verdict::Opened(_) => findings.push(format!(
                    "field {}, the length prefix {} (offset {}): OPENED",
                    field, value, offset
                )),
                Verdict::Panicked => findings.push(format!(
                    "field {}, the length prefix {} (offset {}): PANICKED",
                    field, value, offset
                )),
            }
        }
    }
    let elapsed = started.elapsed();
    assert!(
        findings.is_empty(),
        "the length rewrites that should not have opened or survived: {:?}",
        findings
    );
    assert_eq!(cases, 20, "four fields, five rewrites each");
    assert!(
        elapsed < Duration::from_secs(60),
        "the rewrites must answer fast, not hang: {:?}",
        elapsed
    );
    println!(
        "attack 3: {}/{} length rewrites rejected in {:?}, no panic, no hang",
        cases, cases, elapsed
    );
}

/// ATTACK 4, THE CROSS-ENVELOPE SPLICING: two envelopes sealed to the same recipient under the
/// same binding, rebuilt as every chimera the four fields allow, all sixteen combinations. only
/// the two pure envelopes may open, since the aad of the seal covers the ephemeral key and the
/// ML-KEM ciphertext, and the seal covers the payload: any splice breaks one of them.
#[test]
fn attack_4_the_cross_envelope_splicing() {
    let recipient = generate_key_pair(&mut OsRng);
    let payload_a = probe_payload();
    let payload_b: Vec<u8> = (101..101 + PROBE_PAYLOAD_LEN as u8).collect();
    let envelope_a = encrypt(&payload_a, &recipient, PROBE_AAD, &mut OsRng).expect("the probe seals a");
    let envelope_b = encrypt(&payload_b, &recipient, PROBE_AAD, &mut OsRng).expect("the probe seals b");
    let fields_a = fields_of(&envelope_a);
    let fields_b = fields_of(&envelope_b);

    let mut rejected = 0;
    let mut opened = Vec::new();
    let mut findings = Vec::new();
    for mask in 0..16u8 {
        let sources = [
            mask & 1 != 0,
            mask & 2 != 0,
            mask & 4 != 0,
            mask & 8 != 0,
        ];
        let pick = |index: usize, from_b: bool| {
            if from_b {
                fields_b[index].clone()
            } else {
                fields_a[index].clone()
            }
        };
        let fields = [
            pick(0, sources[0]),
            pick(1, sources[1]),
            pick(2, sources[2]),
            pick(3, sources[3]),
        ];
        let chimera = assemble(&fields);
        let recipe = format!(
            "ephemeral {}, ct {}, nonce {}, seal {}",
            if sources[0] { "B" } else { "A" },
            if sources[1] { "B" } else { "A" },
            if sources[2] { "B" } else { "A" },
            if sources[3] { "B" } else { "A" }
        );
        match attempt(&chimera, &recipient, PROBE_AAD) {
            Verdict::Rejected => rejected += 1,
            Verdict::Opened(plaintext) => opened.push((recipe, plaintext)),
            Verdict::Panicked => findings.push(format!("the chimera {} PANICKED", recipe)),
        }
    }
    assert!(
        findings.is_empty(),
        "the chimeras that should not have survived: {:?}",
        findings
    );
    assert_eq!(
        opened.len(),
        2,
        "only the two pure envelopes may open, but these did: {:?}",
        opened
            .iter()
            .map(|(recipe, plaintext)| (recipe, plaintext.len()))
            .collect::<Vec<_>>()
    );
    assert_eq!(opened[0], ("ephemeral A, ct A, nonce A, seal A".to_string(), payload_a));
    assert_eq!(opened[1], ("ephemeral B, ct B, nonce B, seal B".to_string(), payload_b));
    assert_eq!(rejected, 14, "the fourteen splices all reject");
    println!("attack 4: 14/14 spliced chimeras rejected, 2/2 pure envelopes opened");
}

/// ATTACK 5, THE AAD CONFUSION: one valid envelope, opened under every binding but the one that
/// sealed it. only the exact associated data may open, since the binding pours into the derivation
/// and the authenticated data both.
#[test]
fn attack_5_the_aad_confusion() {
    let payload = probe_payload();
    let (recipient, envelope) = sealed_probe(&payload);
    assert_layout(&envelope);
    let ct_bytes = envelope[53..1141].to_vec();

    let confusions: Vec<(&str, Vec<u8>)> = vec![
        ("the empty aad", Vec::new()),
        ("the wrong aad", b"a completely different binding".to_vec()),
        (
            "the right aad plus one byte appended",
            [PROBE_AAD as &[u8], b"!"].concat(),
        ),
        (
            "the right aad with one byte truncated",
            PROBE_AAD[..PROBE_AAD.len() - 1].to_vec(),
        ),
        ("the ct bytes as the aad", ct_bytes),
        ("a one-megabyte aad", vec![0x41; 1024 * 1024]),
    ];
    let mut rejected = 0;
    let mut findings = Vec::new();
    for (name, aad) in &confusions {
        match attempt(&envelope, &recipient, aad) {
            Verdict::Rejected => rejected += 1,
            Verdict::Opened(_) => findings.push(format!("the envelope OPENED under {}", name)),
            Verdict::Panicked => findings.push(format!("the envelope PANICKED under {}", name)),
        }
    }
    assert!(
        findings.is_empty(),
        "the bindings that should not have opened the envelope: {:?}",
        findings
    );
    assert_eq!(rejected, confusions.len());
    assert!(matches!(
        attempt(&envelope, &recipient, PROBE_AAD),
        Verdict::Opened(_)
    ));
    println!(
        "attack 5: {}/{} confused bindings rejected, the exact aad opens",
        rejected,
        confusions.len()
    );
}

/// ATTACK 6, THE REPEATED-SEAL UNIQUENESS: the same payload and binding sealed a hundred times.
/// every envelope must differ, since the ephemeral key and the nonce are fresh every seal, and
/// every envelope must open to the same payload.
#[test]
fn attack_6_the_repeated_seal_uniqueness() {
    let recipient = generate_key_pair(&mut OsRng);
    let payload = probe_payload();
    let mut distinct: HashSet<Vec<u8>> = HashSet::new();
    let mut opened = 0;
    let mut findings = Vec::new();
    for round in 0..100 {
        let envelope = encrypt(&payload, &recipient, PROBE_AAD, &mut OsRng)
            .unwrap_or_else(|_| panic!("the seal {} of the round trip", round));
        distinct.insert(envelope.clone());
        match attempt(&envelope, &recipient, PROBE_AAD) {
            Verdict::Opened(plaintext) if plaintext == payload => opened += 1,
            Verdict::Opened(_) => {
                findings.push(format!("the seal {} opened to the wrong payload", round));
            }
            Verdict::Rejected => findings.push(format!("the seal {} did not open", round)),
            Verdict::Panicked => findings.push(format!("the seal {} PANICKED", round)),
        }
    }
    assert!(findings.is_empty(), "the seals that misbehaved: {:?}", findings);
    assert_eq!(distinct.len(), 100, "every envelope must differ");
    assert_eq!(opened, 100, "every envelope must open");
    println!("attack 6: 100/100 seals distinct, 100/100 open");
}

/// ATTACK 7, THE PARSE-LEVEL FUZZ: two thousand random byte strings of random lengths as
/// envelopes, then two hundred valid-prefix monsters whose version and length prefixes parse but
/// whose field contents are random, half of them carrying the true SPKI prefix so that they reach
/// the deepest checks. no panic, no hang, and nothing opens.
#[test]
fn attack_7_the_parse_level_fuzz() {
    let recipient = generate_key_pair(&mut OsRng);
    let mut rng = SplitMix64::new(0x5EED_2026_1207_1337);
    let started = Instant::now();

    let mut rejected = 0;
    let mut monsters = 0;
    let mut findings = Vec::new();
    for _ in 0..2000 {
        let length = rng.below(1301);
        let monster = rng.bytes(length);
        monsters += 1;
        match attempt(&monster, &recipient, PROBE_AAD) {
            Verdict::Rejected => rejected += 1,
            Verdict::Opened(_) => findings.push(format!(
                "the random monster of {} bytes OPENED",
                monster.len()
            )),
            Verdict::Panicked => findings.push(format!(
                "the random monster of {} bytes PANICKED",
                monster.len()
            )),
        }
    }
    for index in 0..200 {
        let ephemeral = if index % 2 == 0 {
            [X25519_SPKI_PREFIX, &rng.bytes(32)].concat()
        } else {
            rng.bytes(44)
        };
        let seal_length = 16 + rng.below(80);
        let fields = [
            ephemeral,
            rng.bytes(1088),
            rng.bytes(12),
            rng.bytes(seal_length),
        ];
        let monster = assemble(&fields);
        monsters += 1;
        match attempt(&monster, &recipient, PROBE_AAD) {
            Verdict::Rejected => rejected += 1,
            Verdict::Opened(_) => findings.push(format!(
                "the valid-prefix monster {} OPENED",
                index
            )),
            Verdict::Panicked => findings.push(format!("the valid-prefix monster {} PANICKED", index)),
        }
    }
    let elapsed = started.elapsed();
    assert!(
        findings.is_empty(),
        "the monsters that should not have opened or survived: {:?}",
        findings
    );
    assert_eq!(monsters, 2200);
    assert_eq!(rejected, 2200, "every monster must reject");
    assert!(
        elapsed < Duration::from_secs(300),
        "the fuzz must not hang: {:?}",
        elapsed
    );
    println!(
        "attack 7: {}/{} monsters rejected in {:?}, no panic, no hang",
        rejected, monsters, elapsed
    );
}

/// the median of the samples, which holds against the noise of a shared machine
fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

/// ATTACK 8, THE TIMING ORACLE PROBE: a thousand decrypts of each class, interleaved so that the
/// load of the machine falls on them all alike, with the medians and the means reported. the
/// classes that walk the whole path, the valid envelope, the wrong tag, and the wrong recipient,
/// must be indistinguishable in time; the parse-level rejection of a malformed length is
/// inherently faster, and the bad-SPKI probe, which the byte sweep hinted at, is reported with its
/// own number. a noisy measurement on a shared machine, read with the caveat.
#[test]
fn attack_8_the_timing_oracle_probe() {
    let recipient = generate_key_pair(&mut OsRng);
    let other = generate_key_pair(&mut OsRng);
    let payload = probe_payload();
    let valid = encrypt(&payload, &recipient, PROBE_AAD, &mut OsRng).expect("the probe seals");

    let mut wrong_tag = valid.clone();
    let last = wrong_tag.len() - 1;
    wrong_tag[last] ^= 0xFF;

    let mut malformed_length = valid.clone();
    malformed_length[LENGTH_PREFIX_OFFSETS[0]..LENGTH_PREFIX_OFFSETS[0] + 4]
        .copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());

    let wrong_recipient = encrypt(&payload, &other, PROBE_AAD, &mut OsRng).expect("the probe seals");

    let mut bad_spki = valid.clone();
    bad_spki[5] ^= 0xFF;

    let classes: [(&str, &Vec<u8>); 5] = [
        ("the valid envelope", &valid),
        ("the wrong tag", &wrong_tag),
        ("the malformed length", &malformed_length),
        ("the wrong recipient", &wrong_recipient),
        ("the bad SPKI prefix", &bad_spki),
    ];

    const ROUNDS: usize = 1000;
    for _ in 0..100 {
        for (_, envelope) in &classes {
            let _ = black_box(decrypt(envelope, &recipient, PROBE_AAD));
        }
    }
    let mut timings: Vec<Vec<Duration>> = (0..classes.len())
        .map(|_| Vec::with_capacity(ROUNDS))
        .collect();
    for _ in 0..ROUNDS {
        for (index, (_, envelope)) in classes.iter().enumerate() {
            let started = Instant::now();
            let outcome = decrypt(envelope, &recipient, PROBE_AAD);
            black_box(&outcome);
            timings[index].push(started.elapsed());
        }
    }

    let mut stats: Vec<(&str, Duration, Duration)> = Vec::new();
    for (index, (name, _)) in classes.iter().enumerate() {
        let mean = timings[index].iter().sum::<Duration>() / ROUNDS as u32;
        let mid = median(timings[index].clone());
        stats.push((name, mid, mean));
        println!(
            "attack 8: {:<24} median {:>12?} mean {:>12?}",
            name, mid, mean
        );
    }

    // the full-path classes must sit together: the valid envelope, the wrong tag, and the wrong
    // recipient all walk the decapsulation, the agreement, the derivation, and the seal
    #[cfg(not(debug_assertions))]
    {
        let valid_median = stats[0].1;
        for (name, mid, _) in [&stats[1], &stats[3]] {
            let ratio = mid.as_secs_f64() / valid_median.as_secs_f64();
            assert!(
                ratio < 2.0 && ratio > 0.5,
                "the class {} walks the same path but sits {}x from the valid envelope",
                name,
                ratio
            );
        }
    }
}

/// ATTACK 9, THE BONUS PROBE OF THE SEALING SIDE: [monero_pq::encrypt] with a mangled recipient,
/// whose halves hold the right lengths but garbage bytes. the sealing must never panic, and every
/// mangled recipient but one answers the uniform failure. the exception is the recorded finding:
/// a garbage ML-KEM public key of the right length SEALS, where a garbage X25519 public of the
/// right length rejects, and the envelope it yields opens under no key at all, not even the key
/// pair object that sealed it: the payload is silently lost. if this assert ever fails, the
/// finding is fixed and this probe must turn back into a rejection.
#[test]
fn attack_9_the_bonus_mangled_recipient_of_encrypt() {
    let mut rng = SplitMix64::new(0xB0A7_0D0A_2026_1207);
    let payload = probe_payload();
    let recipient = generate_key_pair(&mut OsRng);

    let mangled = |x25519_public: Vec<u8>,
                   x25519_private: Vec<u8>,
                   mlkem768_public: Vec<u8>,
                   mlkem768_private: Vec<u8>|
     -> MoneroPqKeyPair {
        MoneroPqKeyPair {
            x25519_public,
            x25519_private: x25519_private.into(),
            mlkem768_public,
            mlkem768_private: mlkem768_private.into(),
        }
    };

    let garbage_public = mangled(
        rng.bytes(44),
        recipient.x25519_private.to_vec(),
        recipient.mlkem768_public.clone(),
        recipient.mlkem768_private.to_vec(),
    );
    let garbage_mlkem = mangled(
        recipient.x25519_public.clone(),
        recipient.x25519_private.to_vec(),
        rng.bytes(1184),
        recipient.mlkem768_private.to_vec(),
    );
    let garbage_both = mangled(rng.bytes(44), rng.bytes(48), rng.bytes(1184), rng.bytes(2400));
    let short_halves = mangled(vec![7; 43], vec![7; 47], vec![7; 1183], vec![7; 2399]);

    let mut rejected = 0;
    let mut findings = Vec::new();
    for (name, key_pair) in [
        ("the garbage X25519 public", &garbage_public),
        ("the garbage everything", &garbage_both),
        ("the short halves", &short_halves),
    ] {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            encrypt(&payload, key_pair, PROBE_AAD, &mut OsRng)
        }));
        match outcome {
            Ok(Err(_)) => rejected += 1,
            Ok(Ok(sealed)) => findings.push(format!(
                "the sealing under {} produced an envelope of {} bytes",
                name,
                sealed.len()
            )),
            Err(_) => findings.push(format!("the sealing under {} PANICKED", name)),
        }
    }
    assert!(findings.is_empty(), "the mangled recipients that misbehaved: {:?}", findings);
    assert_eq!(rejected, 3, "the mangled recipients that must reject");

    // FINDING, recorded: the garbage ML-KEM public of the right length seals
    let sealed = catch_unwind(AssertUnwindSafe(|| {
        encrypt(&payload, &garbage_mlkem, PROBE_AAD, &mut OsRng)
    }))
    .expect("the sealing under a garbage ML-KEM public must not panic");
    let sealed = sealed.expect("FINDING: the garbage ML-KEM public seals where the garbage X25519 public rejects");
    assert_eq!(sealed.len(), 1228, "the finding's envelope holds the whole format");
    assert!(
        matches!(attempt(&sealed, &garbage_mlkem, PROBE_AAD), Verdict::Rejected),
        "FINDING: the envelope sealed to the garbage ML-KEM public opens under no key, not even the key pair that sealed it"
    );
    println!("attack 9, the bonus: 3/4 mangled recipients rejected, FINDING: the garbage ML-KEM public seals an unopenable envelope");
}
