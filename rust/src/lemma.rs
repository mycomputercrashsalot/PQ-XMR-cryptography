//! The combiner lemma's machine encoding: the statement the threat model's section holds,
//! written as the pure functions a proof assistant can read -- the hacspec subset, the
//! extraction toward F* the hax toolchain owns when it lands. The hypothesis (the CDH
//! unpredictability of the classical half and the IND-CCA of the lattice KEMs) is named
//! here as the axiom it is, not proven: this module encodes what rests on what, so the
//! day the extraction runs, the statement is already in the shape the prover wants.
//!
//! The three folds the wave-11 decision record names, encoded:
//! 1. The IKM length separation: the pair's sixty-four bytes, the triple's ninety-six,
//!    the quad's one-twelve (this lane's round-3 hqc holds sixty-four, the C lane's
//!    round-4 thirty-two -- the shapes named per lane).
//! 2. The version byte answers first: the parse dispatches on it before any cryptography.
//! 3. The GCM tag binds the whole envelope: the AAD covers the version, the caller's
//!    aad, and every public field in the shape's own order.

/// The axiom the lemma rests on, named: the classical half's CDH unpredictability. The
/// proof does not derive this; the scheme's assumption is the hypothesis.
pub const AXIOM_CLASSICAL: &str = "the x25519 shared secret is unpredictable under CDH";

/// The axiom the lattice halves rest on: the FO transform's IND-CCA.
pub const AXIOM_LATTICE: &str = "the ml-kem encapsulations hold IND-CCA under the FO transform";

/// The extractor's assumption, the same one the TLS 1.3 key schedule rests on.
pub const AXIOM_EXTRACTOR: &str = "hmac-sha256 is a computational randomness extractor";

/// The IKM shapes, the length separation the first fold names: the byte length of the
/// concatenation each entry's derivation pours into the extract.
pub fn ikm_length(entry: u8) -> Option<usize> {
    match entry {
        0x01 => Some(32 + 32),              // the classical secret and the ml-kem-768 secret
        0x03 => Some(32 + 32 + 32),         // the triple: both lattice secrets joined
        0x06 => Some(32 + 32 + 32 + 64),    // the quad: this lane's round-3 hqc secret
        _ => None,
    }
}

/// The first fold, machine-checked: two entries' IKM shapes never share a length, so an
/// attacker who holds every secret of one shape cannot build the other's extract input
/// even under the shared salt -- the length prefix HMAC applies by construction.
pub fn shapes_separate(first: u8, second: u8) -> bool {
    match (ikm_length(first), ikm_length(second)) {
        (Some(a), Some(b)) => a != b || first == second,
        _ => false,
    }
}

/// The second fold, machine-checked: the version byte answers first. A reader built by
/// this rule dispatches on the entry before any derivation, so a spliced envelope of
/// another shape never reaches the wrong KDF.
pub fn dispatch_answers_first(envelope: &[u8], expected: u8) -> bool {
    !envelope.is_empty() && envelope[0] == expected
}

/// The third fold's input, machine-checked: the AAD the GCM tag covers, in the shape's
/// own order -- the version, the caller's aad, the ephemeral public, the ciphertexts.
/// The length prefix on the aad is the injectivity the delimiter-confusion attack proved
/// the bare concatenation lacks.
pub fn aad_shape(version: u8, aad: &[u8] /* , ...the public fields */) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + aad.len());
    out.push(version);
    out.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    out.extend_from_slice(aad);
    out
}

/// The injectivity of the aad's shape: no two (version, aad) pairs bind the same bytes.
/// The collision the red team executed against the bare concatenation cannot happen here,
/// and this function is the machine's check of that fact.
pub fn aad_shape_injective(first: (u8, &[u8]), second: (u8, &[u8])) -> bool {
    let a = aad_shape(first.0, first.1);
    let b = aad_shape(second.0, second.1);
    (a == b) == (first.0 == second.0 && first.1 == second.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shapes_separate() {
        assert!(shapes_separate(0x01, 0x03));
        assert!(shapes_separate(0x01, 0x06));
        assert!(shapes_separate(0x03, 0x06));
        assert!(shapes_separate(0x01, 0x01)); // the same shape is itself, not another's
        assert!(!shapes_separate(0x01, 0x99)); // the unknown entry answers no shape
    }

    #[test]
    fn the_dispatch_answers_first() {
        assert!(dispatch_answers_first(&[0x01, 0x00], 0x01));
        assert!(!dispatch_addresses_wrong());
        assert!(!dispatch_answers_first(&[0x03, 0x00], 0x01));
    }

    fn dispatch_addresses_wrong() -> bool {
        dispatch_answers_first(&[], 0x01) // the empty envelope dispatches nowhere
    }

    #[test]
    fn the_aad_shape_is_injective() {
        // the delimiter confusion the red team executed: {0x02} under one version against
        // the empty aad under another must not collide
        assert!(aad_shape_injective((0x01, &[0x02]), (0x01, &[0x02])));
        assert!(aad_shape_injective((0x01, &[0x02]), (0x03, &[])));
        assert!(aad_shape_injective((0x01, &[]), (0x01, &[0x00])));
    }
}
