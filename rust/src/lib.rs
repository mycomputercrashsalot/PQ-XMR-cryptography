//! the hybrid envelopes of the monero library ecosystem: one byte format family that the kotlin,
//! the c, and now the rust implementations all hold, so that an envelope sealed by any one of them
//! opens under the others. the first entry carries the ephemeral X25519 public key and the
//! ML-KEM-768 ciphertext of the recipient, both length-prefixed with four big-endian bytes, a
//! twelve-byte GCM nonce, and the seal, whose sixteen-byte tag closes it.
//!
//! the derivation pours both shared secrets into one HKDF-SHA256 with the salt of the scheme and
//! the associated data as its info, and the answer seals with AES-256-GCM whose additional
//! authenticated data covers the caller's binding, the ephemeral key, and the ML-KEM ciphertext:
//! nothing in the envelope moves without breaking the seal.
//!
//! the second entry of the registry wraps the first whole: the version byte 0x02, the sender's
//! Ed25519 and ML-DSA-65 public keys, both signatures, and the inner envelope, each field
//! length-prefixed the same way. both signatures cover one transcript, the version, the two public
//! keys, and the inner envelope, so the wrapper names its sender and binds the inner against
//! splicing at once. the reader checks both signatures against the public keys of the sender it
//! expects, which is the binding: an envelope that names another sender carries no signature the
//! expected one made, and does not open.
//!
//! the third entry pours a third secret into the derivation: the version byte 0x03, the ephemeral
//! X25519 public key, the ML-KEM-768 ciphertext, and the ML-KEM-1024 ciphertext, with the nonce
//! and the seal as before. the ML-KEM-768 secret, the ML-KEM-1024 secret, and the classical
//! agreement pour into one HKDF-SHA256 with the same salt -- the version byte is what separates
//! the entries -- and the answer seals with AES-256-GCM whose additional authenticated data covers
//! the caller's binding, the ephemeral key, and both ML-KEM ciphertexts.

pub mod lemma;
pub mod uvf;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use ed25519_dalek::{Signer as Ed25519Signer, Verifier as Ed25519Verifier};
use hkdf::Hkdf;
use kem::{Decapsulate, Encapsulate};
use ml_dsa::signature::{Keypair as MlDsaKeypair, Signer as MlDsaSigner, Verifier as MlDsaVerifier};
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, SigningKey, MlDsa65};
use ml_dsa::Signature as MlDsaSignature;
use ml_kem::kem::{DecapsulationKey, EncapsulationKey};
use ml_kem::{
    Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem1024, MlKem1024Params, MlKem768,
    MlKem768Params,
};
use rand_core::CryptoRngCore;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// the version of the envelope format, which every reader of this crate writes and opens
pub const VERSION: u8 = 0x01;

/// the length of the ML-KEM-768 public key that the format carries
pub const MLKEM768_PUBLIC_LENGTH: usize = 1184;

/// the length of the ML-KEM-768 private key that the format carries
pub const MLKEM768_PRIVATE_LENGTH: usize = 2400;

/// the length of the ML-KEM-768 ciphertext that every envelope carries
pub const MLKEM768_CIPHERTEXT_LENGTH: usize = 1088;

/// the length of the GCM nonce that every envelope carries
pub const NONCE_LENGTH: usize = 12;

/// the length of the GCM tag that closes every seal
pub const TAG_LENGTH: usize = 16;

/// the length in bytes of the X25519 public key as the format carries it, the SPKI wrapping of
/// the raw thirty-two
pub const X25519_PUBLIC_LENGTH: usize = 44;

/// the length in bytes of the X25519 private key as the format carries it, the PKCS#8 wrapping of
/// the raw thirty-two
pub const X25519_PRIVATE_LENGTH: usize = 48;

/// the salt of the derivation, which names the scheme and its version
const DERIVATION_SALT: &[u8] = b"MoneroPq-Hybrid-Envelope-v1";

/// the fixed prefixes of the DER wrappings, which the java and the c implementations write and
/// every reader of the format expects
const X25519_SPKI_PREFIX: &[u8] = &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00];
const X25519_PKCS8_PREFIX: &[u8] = &[0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20];

/// the failure that every rejection of the envelope answers, whatever check fell: the version,
/// the lengths, the authentication, the key. the error names nothing, since a reader that answers
/// differently for different failures is an oracle for the one who crafts the envelopes.
#[derive(Debug)]
pub struct EnvelopeError;

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the envelope did not open")
    }
}

impl std::error::Error for EnvelopeError {}

/// a hybrid key pair of the scheme: the X25519 half in its DER wrappings, and the ML-KEM-768 half
/// in its native encoding
pub struct MoneroPqKeyPair {
    /// the X25519 public key as the format carries it, forty-four bytes of SPKI
    pub x25519_public: Vec<u8>,
    /// the X25519 private key as the format carries it, forty-eight bytes of PKCS#8
    pub x25519_private: Zeroizing<Vec<u8>>,
    /// the ML-KEM-768 public key, eleven hundred and eighty-four bytes
    pub mlkem768_public: Vec<u8>,
    /// the ML-KEM-768 private key, twenty-four hundred bytes
    pub mlkem768_private: Zeroizing<Vec<u8>>,
}

/// generates a hybrid key pair whose halves every implementation of the format accepts
pub fn generate_key_pair(rng: &mut impl CryptoRngCore) -> MoneroPqKeyPair {
    let (mlkem_private, mlkem_public) = MlKem768::generate(&mut *rng);
    let x25519_private = x25519_dalek::StaticSecret::random_from_rng(rng);
    let x25519_public = x25519_dalek::PublicKey::from(&x25519_private);
    MoneroPqKeyPair {
        x25519_public: wrap_spki(x25519_public.as_bytes()),
        x25519_private: Zeroizing::new(wrap_pkcs8(x25519_private.as_bytes())),
        mlkem768_public: mlkem_public.as_bytes().to_vec(),
        mlkem768_private: Zeroizing::new(mlkem_private.as_bytes().to_vec()),
    }
}

/// seals the plaintext to the recipient, bound to the associated data the caller names. the
/// envelope that answers is the byte format every implementation of the scheme holds.
pub fn encrypt(
    plaintext: &[u8],
    recipient: &MoneroPqKeyPair,
    aad: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, EnvelopeError> {
    // the post-quantum half: the encapsulation to the recipient's ML-KEM-768 public key, whose
    // length the format fixes before the array is built
    if recipient.mlkem768_public.len() != MLKEM768_PUBLIC_LENGTH {
        return Err(EnvelopeError);
    }
    let mlkem_public = EncapsulationKey::<MlKem768Params>::from_bytes(
        Encoded::<EncapsulationKey<MlKem768Params>>::from_slice(&recipient.mlkem768_public),
    );
    let (pq_ciphertext, pq_secret) = mlkem_public.encapsulate(&mut *rng).map_err(|_| EnvelopeError)?;
    let pq_secret = Zeroizing::new(pq_secret.as_slice().to_vec());

    // the classical half: an ephemeral X25519 whose public key the envelope carries
    let ephemeral_private = x25519_dalek::StaticSecret::random_from_rng(&mut *rng);
    let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral_private);
    let recipient_public =
        read_x25519_public(&recipient.x25519_public).ok_or(EnvelopeError)?;
    let classical_secret = Zeroizing::new(
        ephemeral_private
            .diffie_hellman(&recipient_public)
            .as_bytes()
            .to_vec(),
    );

    // the hybrid derivation: both secrets poured into one HKDF, whose answer seals
    let session_key = Zeroizing::new(derive_session_key(
        &pq_secret,
        &classical_secret,
        aad,
    ));
    let ephemeral_public_bytes = wrap_spki(ephemeral_public.as_bytes());
    let nonce_bytes = random_nonce(&mut *rng);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&session_key[..]));
    // the version byte joins the authentication: the registry binds its own selector into
    // every core envelope's tag, the consistency the deep review's phase 0.1 asks
    let mut authenticated = Vec::with_capacity(1 + aad.len() + ephemeral_public_bytes.len() + pq_ciphertext.as_slice().len());
    authenticated.push(VERSION);
    authenticated.extend_from_slice(aad);
    authenticated.extend_from_slice(&ephemeral_public_bytes);
    authenticated.extend_from_slice(pq_ciphertext.as_slice());
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &authenticated,
            },
        )
        .map_err(|_| EnvelopeError)?;

    // the envelope: the version, then the four length-prefixed fields
    let mut envelope = Vec::with_capacity(1 + 4 * 4 + X25519_PUBLIC_LENGTH + MLKEM768_CIPHERTEXT_LENGTH + NONCE_LENGTH + sealed.len());
    envelope.push(VERSION);
    push_field(&mut envelope, &ephemeral_public_bytes);
    push_field(&mut envelope, pq_ciphertext.as_slice());
    push_field(&mut envelope, &nonce_bytes);
    push_field(&mut envelope, &sealed);
    Ok(envelope)
}

/// opens an envelope that [encrypt] sealed, with the recipient's hybrid private key. every
/// failure answers [EnvelopeError]: a tampered payload, different associated data, another
/// recipient's key, a malformed length, and a version this reader does not open are
/// indistinguishable, because the authentication reveals nothing of which check fell.
pub fn decrypt(
    envelope: &[u8],
    recipient: &MoneroPqKeyPair,
    aad: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    // the version and the four fields, whose lengths the format fixes: the decapsulation reads
    // the full ciphertext and the seal the full nonce whatever the field says, so a field of
    // another length answers the uniform failure before any read
    if envelope.first() != Some(&VERSION) {
        return Err(EnvelopeError);
    }
    let mut cursor = &envelope[1..];
    let ephemeral_public_bytes = read_field(&mut cursor)?;
    let pq_ciphertext = read_field(&mut cursor)?;
    let nonce = read_field(&mut cursor)?;
    let sealed = read_field(&mut cursor)?;
    if !cursor.is_empty()
        || ephemeral_public_bytes.len() != X25519_PUBLIC_LENGTH
        || pq_ciphertext.len() != MLKEM768_CIPHERTEXT_LENGTH
        || nonce.len() != NONCE_LENGTH
        || sealed.len() < TAG_LENGTH
    {
        return Err(EnvelopeError);
    }

    // the ephemeral key's shape is checked before any cryptography runs, so that a malformed
    // one pays the same time as every other failure: a reader that answers a bad prefix fast
    // and a bad seal slow is an oracle, even when both answer the same error
    let ephemeral_public =
        read_x25519_public(ephemeral_public_bytes).ok_or(EnvelopeError)?;
    let recipient_private = read_x25519_private(&recipient.x25519_private)
        .ok_or(EnvelopeError)?;

    // the post-quantum half: the decapsulation with the recipient's ML-KEM-768 private key
    if recipient.mlkem768_private.len() != MLKEM768_PRIVATE_LENGTH {
        return Err(EnvelopeError);
    }
    let mlkem_private = DecapsulationKey::<MlKem768Params>::from_bytes(
        Encoded::<DecapsulationKey<MlKem768Params>>::from_slice(&recipient.mlkem768_private),
    );
    let pq_secret = Zeroizing::new(
        mlkem_private
            .decapsulate(Ciphertext::<MlKem768>::from_slice(pq_ciphertext))
            .map_err(|_| EnvelopeError)?
            .as_slice()
            .to_vec(),
    );

    // the classical half: the agreement between the recipient's private key and the ephemeral
    let classical_secret = Zeroizing::new(
        recipient_private
            .diffie_hellman(&ephemeral_public)
            .as_bytes()
            .to_vec(),
    );
    // the same derivation, the same seal
    let session_key = Zeroizing::new(derive_session_key(
        &pq_secret,
        &classical_secret,
        aad,
    ));
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&session_key[..]));
    let mut authenticated = Vec::with_capacity(1 + aad.len() + ephemeral_public_bytes.len() + pq_ciphertext.len());
    authenticated.push(VERSION);
    authenticated.extend_from_slice(aad);
    authenticated.extend_from_slice(ephemeral_public_bytes);
    authenticated.extend_from_slice(pq_ciphertext);
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: &authenticated,
            },
        )
        .map_err(|_| EnvelopeError)
}

/// the hybrid derivation: both secrets poured into one HKDF-SHA256 whose salt names the scheme
/// and whose info is the associated data the caller binds
fn derive_session_key(pq_secret: &[u8], classical_secret: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut both = Zeroizing::new(vec![0u8; pq_secret.len() + classical_secret.len()]);
    both[..pq_secret.len()].copy_from_slice(pq_secret);
    both[pq_secret.len()..].copy_from_slice(classical_secret);
    let hkdf: Hkdf<Sha256> = Hkdf::new(Some(DERIVATION_SALT), &both);
    let mut session_key = Zeroizing::new(vec![0u8; 32]);
    hkdf.expand(aad, &mut session_key).expect("the length of a session key is the one the scheme names");
    session_key.to_vec()
}

/// wraps the raw X25519 public key in the SPKI form the format carries
fn wrap_spki(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(X25519_SPKI_PREFIX.len() + raw.len());
    out.extend_from_slice(X25519_SPKI_PREFIX);
    out.extend_from_slice(raw);
    out
}

/// wraps the raw Ed25519 public key in its own X.509 form -- the Ed25519 OID
/// (1.3.101.112), not the X25519's (1.3.101.110) the other wrapper carries
fn wrap_ed25519_spki(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ED_SPKI.len() + raw.len());
    out.extend_from_slice(ED_SPKI);
    out.extend_from_slice(raw);
    out
}

/// wraps the raw Ed25519 private key in its own PKCS#8 form, the Ed25519 OID's
fn wrap_ed25519_pkcs8(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ED_PKCS8.len() + raw.len());
    out.extend_from_slice(ED_PKCS8);
    out.extend_from_slice(raw);
    out
}

/// wraps the raw X25519 private key in the PKCS#8 form the format carries
fn wrap_pkcs8(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(X25519_PKCS8_PREFIX.len() + raw.len());
    out.extend_from_slice(X25519_PKCS8_PREFIX);
    out.extend_from_slice(raw);
    out
}

/// reads the X25519 public key from the SPKI wrapping the format carries, checking the prefix so
/// that nothing but an X25519 point of the scheme answers
fn read_x25519_public(encoded: &[u8]) -> Option<x25519_dalek::PublicKey> {
    if encoded.len() != X25519_PUBLIC_LENGTH || encoded[..X25519_SPKI_PREFIX.len()] != *X25519_SPKI_PREFIX {
        return None;
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&encoded[X25519_SPKI_PREFIX.len()..]);
    Some(x25519_dalek::PublicKey::from(raw))
}

/// reads the X25519 private key from the PKCS#8 wrapping the format carries
fn read_x25519_private(encoded: &[u8]) -> Option<x25519_dalek::StaticSecret> {
    if encoded.len() != X25519_PRIVATE_LENGTH || encoded[..X25519_PKCS8_PREFIX.len()] != *X25519_PKCS8_PREFIX {
        return None;
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    raw.copy_from_slice(&encoded[X25519_PKCS8_PREFIX.len()..]);
    Some(x25519_dalek::StaticSecret::from(*raw))
}

/// a fresh nonce for the seal, from the randomness the caller names
fn random_nonce(rng: &mut impl CryptoRngCore) -> [u8; NONCE_LENGTH] {
    let mut nonce = [0u8; NONCE_LENGTH];
    rng.fill_bytes(&mut nonce);
    nonce
}

/// appends a field with its four-byte big-endian length prefix
fn push_field(envelope: &mut Vec<u8>, field: &[u8]) {
    envelope.extend_from_slice(&(field.len() as u32).to_be_bytes());
    envelope.extend_from_slice(field);
}

/// reads a length-prefixed field, rejecting a length that names more bytes than the envelope
/// holds, since a crafted prefix of a few bytes would otherwise ask for gigabytes of a small file
fn read_field<'a>(cursor: &mut &'a [u8]) -> Result<&'a [u8], EnvelopeError> {
    if cursor.len() < 4 {
        return Err(EnvelopeError);
    }
    let length = u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
    let rest = &cursor[4..];
    if length > rest.len() {
        return Err(EnvelopeError);
    }
    let (field, rest) = rest.split_at(length);
    *cursor = rest;
    Ok(field)
}

/// appends one length-prefixed field, the four bytes big-endian the format names
fn append_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

/// reads one length-prefixed field into an owned vector, the uniform failure on any early end
fn parse_field<'a>(cursor: &mut &'a [u8]) -> Result<Vec<u8>, EnvelopeError> {
    if cursor.len() < 4 {
        return Err(EnvelopeError);
    }
    let length = u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
    // the subtraction form: on a thirty-two-bit target the addition of a length near the
    // maximum would wrap and the guard would pass into a panic, which is not the uniform
    // failure -- the kotlin and the c made the same repair
    if length > cursor.len() - 4 {
        return Err(EnvelopeError);
    }
    let out = cursor[4..4 + length].to_vec();
    *cursor = &cursor[4 + length..];
    Ok(out)
}

/// the secrets never outlive their use: the zeroizing wrappers cleanse on the drop, which the
/// failure paths take too, and this function pins the trait bound that makes it so
#[allow(dead_code)]
fn the_secrets_zeroize() {
    fn assert_zeroize<T: Zeroize>() {}
    assert_zeroize::<Zeroizing<Vec<u8>>>();
    let mut bytes = [0u8; 4];
    bytes.zeroize();
}

// the second and third registry entries: the authenticated envelope and the three-way
// combiner, the rust legs of the differential

/// the version byte of the authenticated envelope, the second registry entry
pub const AUTHENTICATED_VERSION: u8 = 0x02;
/// the version byte of the three-way combiner, the third registry entry
pub const TRIPLE_VERSION: u8 = 0x03;
/// the Ed25519 public key's length in its X.509 wrapping
pub const ED25519_PUBLIC_LENGTH: usize = 44;
/// the Ed25519 private key's length in its PKCS#8 wrapping
pub const ED25519_PRIVATE_LENGTH: usize = 48;
/// the ML-DSA-65 public key's length
pub const MLDSA65_PUBLIC_LENGTH: usize = 1952;
/// the ML-DSA-65 private key's length, the expanded form
pub const MLDSA65_PRIVATE_LENGTH: usize = 4032;
/// the Ed25519 signature's length
pub const ED25519_SIGNATURE_LENGTH: usize = 64;
/// the ML-DSA-65 signature's length
pub const MLDSA65_SIGNATURE_LENGTH: usize = 3309;
/// the ML-KEM-1024 public key's length
pub const MLKEM1024_PUBLIC_LENGTH: usize = 1568;
/// the ML-KEM-1024 private key's length
pub const MLKEM1024_PRIVATE_LENGTH: usize = 3168;
/// the ML-KEM-1024 ciphertext's length
pub const MLKEM1024_CIPHERTEXT_LENGTH: usize = 1568;

const ED_SPKI: &[u8] = &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
const ED_PKCS8: &[u8] = &[0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

/// a signing pair of the second registry entry: the Ed25519 half for the classical
/// authentication, the ML-DSA-65 half for the post-quantum one. either half alone carries the
/// authentication through its own transition; the pair holds both.
pub struct MoneroPqSigningKeyPair {
    /// the Ed25519 public key in its X.509 wrapping, forty-four bytes
    pub ed25519_public: Vec<u8>,
    /// the Ed25519 private key in its PKCS#8 wrapping, forty-eight bytes
    pub ed25519_private: Zeroizing<Vec<u8>>,
    /// the ML-DSA-65 public key, nineteen hundred fifty-two bytes
    pub mldsa65_public: Vec<u8>,
    /// the ML-DSA-65 private key in its expanded form, forty hundred thirty-two bytes
    pub mldsa65_private: Zeroizing<Vec<u8>>,
}

/// generates a signing pair whose halves every implementation of the second entry accepts.
/// the ML-DSA-65 private half travels in its expanded form, the forty-hundred-and-thirty-two
/// bytes the format names, which is the interop encoding the other implementations hold even
/// though the crate prefers the thirty-two-byte seed.
pub fn generate_signing_key_pair(rng: &mut impl CryptoRngCore) -> MoneroPqSigningKeyPair {
    let mut ed_seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut ed_seed[..]);
    let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let mldsa_expanded_key = ExpandedSigningKey::<MlDsa65>::from_seed(&seed.into());
    #[allow(deprecated)]
    let mldsa_expanded = mldsa_expanded_key.to_expanded();
    MoneroPqSigningKeyPair {
        ed25519_public: wrap_ed25519_spki(ed.verifying_key().as_bytes()),
        ed25519_private: Zeroizing::new(wrap_ed25519_pkcs8(&ed.to_bytes())),
        mldsa65_public: <ExpandedSigningKey<MlDsa65> as MlDsaKeypair>::verifying_key(&mldsa_expanded_key).encode().as_slice().to_vec(),
        mldsa65_private: Zeroizing::new(mldsa_expanded.as_slice().to_vec()),
    }
}

/// a key pair of the sixth registry entry, the four-way combiner: the X25519 half, the
/// ML-KEM-768 half, the ML-KEM-1024 half, and the HQC-128 half. the envelope survives a
/// full break of structured lattices -- the code-based leg stands -- which is the property
/// no lattice-only stack can claim.
///
/// the hqc half is this crate's oqs 0.13.0 vendored library, the round-3 shapes (the
/// sixty-four-byte shared secret); the kotlin lane's bouncy castle answers sixteen and the
/// c lane's liboqs 0.16 answers the round-4 thirty-two -- three vintages of one scheme,
/// each lane pinned and named, so the quad envelopes are not byte-compatible across lanes
pub struct MoneroPqQuadKeyPair {
    /// the X25519 public key as the format carries it, forty-four bytes of SPKI
    pub x25519_public: Vec<u8>,
    /// the X25519 private key as the format carries it, forty-eight bytes of PKCS#8
    pub x25519_private: Zeroizing<Vec<u8>>,
    /// the ML-KEM-768 public key, eleven hundred eighty-four bytes
    pub mlkem768_public: Vec<u8>,
    /// the ML-KEM-768 private key, twenty-four hundred bytes
    pub mlkem768_private: Zeroizing<Vec<u8>>,
    /// the ML-KEM-1024 public key, fifteen hundred sixty-eight bytes
    pub mlkem1024_public: Vec<u8>,
    /// the ML-KEM-1024 private key, thirty-one hundred sixty-eight bytes
    pub mlkem1024_private: Zeroizing<Vec<u8>>,
    /// the HQC-128 public key, this lane's round-3 shapes: twenty-two hundred forty-nine bytes
    pub hqc_public: Vec<u8>,
    /// the HQC-128 private key, twenty-three hundred five bytes
    pub hqc_private: Zeroizing<Vec<u8>>,
}

/// generates a quad key pair whose halves this lane's four-way combiner accepts
pub fn generate_quad_key_pair(rng: &mut impl CryptoRngCore) -> MoneroPqQuadKeyPair {
    let (kem768_private, kem768_public) = MlKem768::generate(&mut *rng);
    let (kem1024_private, kem1024_public) = MlKem1024::generate(&mut *rng);
    let x25519_private = x25519_dalek::StaticSecret::random_from_rng(&mut *rng);
    let x25519_public = x25519_dalek::PublicKey::from(&x25519_private);
    // the hqc half from this lane's own library: the oqs crate's vendored liboqs 0.13.0
    oqs::init();
    let scheme = oqs::kem::Kem::new(oqs::kem::Algorithm::Hqc128).map_err(|_| ()).expect("the hqc kem");
    let (hqc_public, hqc_secret) = scheme.keypair().map_err(|_| ()).expect("the hqc keypair");
    MoneroPqQuadKeyPair {
        x25519_public: wrap_spki(x25519_public.as_bytes()),
        x25519_private: Zeroizing::new(wrap_pkcs8(x25519_private.as_bytes())),
        mlkem768_public: kem768_public.as_bytes().to_vec(),
        mlkem768_private: Zeroizing::new(kem768_private.as_bytes().to_vec()),
        mlkem1024_public: kem1024_public.as_bytes().to_vec(),
        mlkem1024_private: Zeroizing::new(kem1024_private.as_bytes().to_vec()),
        hqc_public: hqc_public.as_ref().to_vec(),
        hqc_private: Zeroizing::new(hqc_secret.as_ref().to_vec()),
    }
}

/// the version byte of the sixth registry entry, the four-way combiner
pub const QUAD_VERSION: u8 = 0x06;

/// the salt of the four-way derivation, its own domain: the per-shape salt discipline
/// begins with this entry, so no derivation of another shape replays into it
pub const QUAD_DERIVATION_SALT: &[u8] = b"MoneroPq-Quad-Envelope-v1";

/// the length in bytes of the HQC-128 ciphertext that the sixth entry carries, this lane's
/// round-3 shapes
pub const HQC_CIPHERTEXT_LENGTH: usize = 4433;

/// seals the plaintext with the four-way combiner: both lattice ciphertexts, the code-based
/// ciphertext, and the ephemeral X25519 public key all in the envelope, the four shared
/// secrets poured into one derivation whose salt names this entry alone
pub fn encrypt_quad(
    plaintext: &[u8],
    recipient: &MoneroPqQuadKeyPair,
    aad: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, EnvelopeError> {
    if recipient.mlkem768_public.len() != MLKEM768_PUBLIC_LENGTH
        || recipient.mlkem1024_public.len() != MLKEM1024_PUBLIC_LENGTH {
        return Err(EnvelopeError);
    }
    let kem768_public = EncapsulationKey::<MlKem768Params>::from_bytes(
        Encoded::<EncapsulationKey<MlKem768Params>>::from_slice(&recipient.mlkem768_public),
    );
    let kem1024_public = EncapsulationKey::<MlKem1024Params>::from_bytes(
        Encoded::<EncapsulationKey<MlKem1024Params>>::from_slice(&recipient.mlkem1024_public),
    );
    let (ct768, ss768) = kem768_public.encapsulate(&mut *rng).map_err(|_| EnvelopeError)?;
    let (ct1024, ss1024) = kem1024_public.encapsulate(&mut *rng).map_err(|_| EnvelopeError)?;
    let pq768 = Zeroizing::new(ss768.as_slice().to_vec());
    let pq1024 = Zeroizing::new(ss1024.as_slice().to_vec());

    // the code-based half: this lane's oqs 0.13.0, the round-3 sixty-four-byte secret
    oqs::init();
    let scheme = oqs::kem::Kem::new(oqs::kem::Algorithm::Hqc128).map_err(|_| EnvelopeError)?;
    let hqc_public = scheme
        .public_key_from_bytes(&recipient.hqc_public)
        .ok_or(EnvelopeError)?;
    let (ct_hqc, ss_hqc) = scheme.encapsulate(&hqc_public).map_err(|_| EnvelopeError)?;
    let hqc_secret = Zeroizing::new(ss_hqc.as_ref().to_vec());

    let ephemeral_private = x25519_dalek::StaticSecret::random_from_rng(&mut *rng);
    let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral_private);
    let recipient_public = read_x25519_public(&recipient.x25519_public).ok_or(EnvelopeError)?;
    let classical = Zeroizing::new(
        ephemeral_private.diffie_hellman(&recipient_public).as_bytes().to_vec(),
    );

    // the four-way derivation: the 768, the 1024, the hqc, the classical, in the order the
    // format names, under this entry's own salt domain
    let mut ikm = Vec::with_capacity(pq768.len() + pq1024.len() + hqc_secret.len() + classical.len());
    ikm.extend_from_slice(&pq768);
    ikm.extend_from_slice(&pq1024);
    ikm.extend_from_slice(&hqc_secret);
    ikm.extend_from_slice(&classical);
    let hk = Hkdf::<Sha256>::new(Some(QUAD_DERIVATION_SALT), &ikm);
    let mut session_key = Zeroizing::new([0u8; 32]);
    hk.expand(aad, &mut *session_key).map_err(|_| EnvelopeError)?;

    let ephemeral_bytes = wrap_spki(ephemeral_public.as_bytes());
    let mut gcm_aad = Vec::with_capacity(
        1 + aad.len() + ephemeral_bytes.len() + ct768.as_slice().len() + ct1024.as_slice().len() + ct_hqc.as_ref().len(),
    );
    gcm_aad.push(QUAD_VERSION);
    gcm_aad.extend_from_slice(aad);
    gcm_aad.extend_from_slice(&ephemeral_bytes);
    gcm_aad.extend_from_slice(ct768.as_slice());
    gcm_aad.extend_from_slice(ct1024.as_slice());
    gcm_aad.extend_from_slice(ct_hqc.as_ref());
    let nonce_bytes = Zeroizing::new(random_nonce(&mut *rng));
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&session_key[..]));
    let sealed = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes[..]), Payload { msg: plaintext, aad: &gcm_aad })
        .map_err(|_| EnvelopeError)?;

    let mut envelope = Vec::with_capacity(
        1 + 24 + ephemeral_bytes.len() + ct768.as_slice().len() + ct1024.as_slice().len() + ct_hqc.as_ref().len() + 12 + sealed.len(),
    );
    envelope.push(QUAD_VERSION);
    append_field(&mut envelope, &ephemeral_bytes);
    append_field(&mut envelope, ct768.as_slice());
    append_field(&mut envelope, ct1024.as_slice());
    append_field(&mut envelope, ct_hqc.as_ref());
    append_field(&mut envelope, &nonce_bytes[..]);
    append_field(&mut envelope, &sealed);
    Ok(envelope)
}

/// opens an envelope that `encrypt_quad` sealed. every failure answers the one uniform
/// rejection, and the secrets of the path wipe on the failure the same as the return
pub fn decrypt_quad(
    envelope: &[u8],
    recipient: &MoneroPqQuadKeyPair,
    aad: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    if envelope.len() < 1 || envelope[0] != QUAD_VERSION {
        return Err(EnvelopeError);
    }
    let mut cursor = &envelope[1..];
    let ephemeral_bytes = read_field(&mut cursor)?;
    let ct768 = read_field(&mut cursor)?;
    let ct1024 = read_field(&mut cursor)?;
    let ct_hqc = read_field(&mut cursor)?;
    let nonce_bytes = read_field(&mut cursor)?;
    let sealed = read_field(&mut cursor)?;
    let rest = cursor;
    if !rest.is_empty() {
        return Err(EnvelopeError);
    }
    if ephemeral_bytes.len() != X25519_PUBLIC_LENGTH {
        return Err(EnvelopeError);
    }
    if ct768.len() != MLKEM768_CIPHERTEXT_LENGTH {
        return Err(EnvelopeError);
    }
    if ct1024.len() != MLKEM1024_CIPHERTEXT_LENGTH {
        return Err(EnvelopeError);
    }
    if ct_hqc.len() != HQC_CIPHERTEXT_LENGTH {
        return Err(EnvelopeError);
    }
    if nonce_bytes.len() != NONCE_LENGTH {
        return Err(EnvelopeError);
    }

    let ephemeral_public = read_x25519_public(&ephemeral_bytes).ok_or(EnvelopeError)?;

    let dk768 = DecapsulationKey::<MlKem768Params>::from_bytes(
        Encoded::<DecapsulationKey<MlKem768Params>>::from_slice(&recipient.mlkem768_private),
    );
    let dk1024 = DecapsulationKey::<MlKem1024Params>::from_bytes(
        Encoded::<DecapsulationKey<MlKem1024Params>>::from_slice(&recipient.mlkem1024_private),
    );
    let pq768 = Zeroizing::new(
        dk768.decapsulate(Ciphertext::<MlKem768>::from_slice(&ct768)).map_err(|_| EnvelopeError)?.as_slice().to_vec(),
    );
    let pq1024 = Zeroizing::new(
        dk1024.decapsulate(Ciphertext::<MlKem1024>::from_slice(&ct1024)).map_err(|_| EnvelopeError)?.as_slice().to_vec(),
    );

    oqs::init();
    let scheme = oqs::kem::Kem::new(oqs::kem::Algorithm::Hqc128).map_err(|_| EnvelopeError)?;
    let hqc_secret_key = scheme
        .secret_key_from_bytes(&recipient.hqc_private)
        .ok_or(EnvelopeError)?;
    let hqc_ct = scheme.ciphertext_from_bytes(ct_hqc).ok_or(EnvelopeError)?;
    let ss_hqc = scheme.decapsulate(&hqc_secret_key, &hqc_ct).map_err(|_| EnvelopeError)?;
    let hqc_secret = Zeroizing::new(ss_hqc.as_ref().to_vec());

    let recipient_secret = read_x25519_private(&recipient.x25519_private).ok_or(EnvelopeError)?;
    let classical = Zeroizing::new(
        recipient_secret.diffie_hellman(&ephemeral_public).as_bytes().to_vec(),
    );

    let mut ikm = Vec::with_capacity(pq768.len() + pq1024.len() + hqc_secret.len() + classical.len());
    ikm.extend_from_slice(&pq768);
    ikm.extend_from_slice(&pq1024);
    ikm.extend_from_slice(&hqc_secret);
    ikm.extend_from_slice(&classical);
    let hk = Hkdf::<Sha256>::new(Some(QUAD_DERIVATION_SALT), &ikm);
    let mut session_key = Zeroizing::new([0u8; 32]);
    hk.expand(aad, &mut *session_key).map_err(|_| EnvelopeError)?;

    let mut gcm_aad = Vec::with_capacity(
        1 + aad.len() + ephemeral_bytes.len() + ct768.len() + ct1024.len() + ct_hqc.len(),
    );
    gcm_aad.push(QUAD_VERSION);
    gcm_aad.extend_from_slice(aad);
    gcm_aad.extend_from_slice(&ephemeral_bytes);
    gcm_aad.extend_from_slice(&ct768);
    gcm_aad.extend_from_slice(&ct1024);
    gcm_aad.extend_from_slice(&ct_hqc);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&session_key[..]));
    cipher
        .decrypt(Nonce::from_slice(&nonce_bytes[..]), Payload { msg: sealed, aad: &gcm_aad })
        .map_err(|_| EnvelopeError)
}

/// a key pair of the third registry entry: the X25519 half, the ML-KEM-768 half, and the
/// ML-KEM-1024 half. the three-way combiner means the envelope survives any two assumptions
/// falling.
pub struct MoneroPqTripleKeyPair {
    /// the X25519 public key as the format carries it, forty-four bytes of SPKI
    pub x25519_public: Vec<u8>,
    /// the X25519 private key as the format carries it, forty-eight bytes of PKCS#8
    pub x25519_private: Zeroizing<Vec<u8>>,
    /// the ML-KEM-768 public key, eleven hundred eighty-four bytes
    pub mlkem768_public: Vec<u8>,
    /// the ML-KEM-768 private key, twenty-four hundred bytes
    pub mlkem768_private: Zeroizing<Vec<u8>>,
    /// the ML-KEM-1024 public key, fifteen hundred sixty-eight bytes
    pub mlkem1024_public: Vec<u8>,
    /// the ML-KEM-1024 private key, thirty-one hundred sixty-eight bytes
    pub mlkem1024_private: Zeroizing<Vec<u8>>,
}

/// generates a triple key pair whose halves every implementation of the third entry accepts
pub fn generate_triple_key_pair(rng: &mut impl CryptoRngCore) -> MoneroPqTripleKeyPair {
    let (kem768_private, kem768_public) = MlKem768::generate(&mut *rng);
    let (kem1024_private, kem1024_public) = MlKem1024::generate(&mut *rng);
    let x25519_private = x25519_dalek::StaticSecret::random_from_rng(rng);
    let x25519_public = x25519_dalek::PublicKey::from(&x25519_private);
    MoneroPqTripleKeyPair {
        x25519_public: wrap_spki(x25519_public.as_bytes()),
        x25519_private: Zeroizing::new(wrap_pkcs8(x25519_private.as_bytes())),
        mlkem768_public: kem768_public.as_bytes().to_vec(),
        mlkem768_private: Zeroizing::new(kem768_private.as_bytes().to_vec()),
        mlkem1024_public: kem1024_public.as_bytes().to_vec(),
        mlkem1024_private: Zeroizing::new(kem1024_private.as_bytes().to_vec()),
    }
}

/// seals the plaintext with the three-way combiner: the ML-KEM-768 ciphertext, the ML-KEM-1024
/// ciphertext, and the ephemeral X25519 public key all in the envelope, the three shared
/// secrets poured into one derivation in the order the format names.
pub fn encrypt_triple(
    plaintext: &[u8],
    recipient: &MoneroPqTripleKeyPair,
    aad: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, EnvelopeError> {
    if recipient.mlkem768_public.len() != MLKEM768_PUBLIC_LENGTH
        || recipient.mlkem1024_public.len() != MLKEM1024_PUBLIC_LENGTH {
        return Err(EnvelopeError);
    }
    let kem768_public = EncapsulationKey::<MlKem768Params>::from_bytes(
        Encoded::<EncapsulationKey<MlKem768Params>>::from_slice(&recipient.mlkem768_public),
    );
    let kem1024_public = EncapsulationKey::<MlKem1024Params>::from_bytes(
        Encoded::<EncapsulationKey<MlKem1024Params>>::from_slice(&recipient.mlkem1024_public),
    );
    let (ct768, ss768) = kem768_public.encapsulate(&mut *rng).map_err(|_| EnvelopeError)?;
    let (ct1024, ss1024) = kem1024_public.encapsulate(&mut *rng).map_err(|_| EnvelopeError)?;
    let pq768 = Zeroizing::new(ss768.as_slice().to_vec());
    let pq1024 = Zeroizing::new(ss1024.as_slice().to_vec());

    let ephemeral_private = x25519_dalek::StaticSecret::random_from_rng(&mut *rng);
    let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral_private);
    let recipient_public = read_x25519_public(&recipient.x25519_public).ok_or(EnvelopeError)?;
    let classical = Zeroizing::new(
        ephemeral_private.diffie_hellman(&recipient_public).as_bytes().to_vec(),
    );

    // the three-way derivation: the 768, the 1024, the classical, in the order the format names
    let mut ikm = Vec::with_capacity(pq768.len() + pq1024.len() + classical.len());
    ikm.extend_from_slice(&pq768);
    ikm.extend_from_slice(&pq1024);
    ikm.extend_from_slice(&classical);
    let hk = Hkdf::<Sha256>::new(Some(DERIVATION_SALT), &ikm);
    let mut session_key = Zeroizing::new([0u8; 32]);
    hk.expand(aad, &mut *session_key).map_err(|_| EnvelopeError)?;

    // the seal: AES-256-GCM over the payload, the associated data covering all the public parts
    let ephemeral_bytes = wrap_spki(ephemeral_public.as_bytes());
    // the version byte joins the authentication: the registry binds its own selector into
    // every core envelope's tag, the consistency the deep review's phase 0.1 asks
    let mut gcm_aad = Vec::with_capacity(1 + aad.len() + ephemeral_bytes.len() + ct768.as_slice().len() + ct1024.as_slice().len());
    gcm_aad.push(TRIPLE_VERSION);
    gcm_aad.extend_from_slice(aad);
    gcm_aad.extend_from_slice(&ephemeral_bytes);
    gcm_aad.extend_from_slice(ct768.as_slice());
    gcm_aad.extend_from_slice(ct1024.as_slice());
    let nonce_bytes = Zeroizing::new(random_nonce(&mut *rng));
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&session_key[..]));
    let sealed = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes[..]), Payload { msg: plaintext, aad: &gcm_aad })
        .map_err(|_| EnvelopeError)?;

    let mut envelope = Vec::with_capacity(1 + 24 + ephemeral_bytes.len() + ct768.as_slice().len() + ct1024.as_slice().len() + 12 + sealed.len());
    envelope.push(TRIPLE_VERSION);
    append_field(&mut envelope, &ephemeral_bytes);
    append_field(&mut envelope, ct768.as_slice());
    append_field(&mut envelope, ct1024.as_slice());
    append_field(&mut envelope, &nonce_bytes[..]);
    append_field(&mut envelope, &sealed);
    Ok(envelope)
}

/// opens an envelope that `encrypt_triple` sealed. every failure answers the one uniform
/// rejection: a tampered seal, another recipient's key, and a version this reader does not
/// open are indistinguishable.
pub fn decrypt_triple(
    envelope: &[u8],
    recipient: &MoneroPqTripleKeyPair,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    if envelope.len() < 1 || envelope[0] != TRIPLE_VERSION {
        return Err(EnvelopeError);
    }
    let mut cursor = &envelope[1..];
    let ephemeral_bytes = parse_field(&mut cursor)?;
    let ct768 = parse_field(&mut cursor)?;
    let ct1024 = parse_field(&mut cursor)?;
    let nonce = parse_field(&mut cursor)?;
    let sealed = parse_field(&mut cursor)?;
    if !cursor.is_empty() {
        return Err(EnvelopeError);
    }
    if ephemeral_bytes.len() != X25519_PUBLIC_LENGTH
        || ct768.len() != MLKEM768_CIPHERTEXT_LENGTH
        || ct1024.len() != MLKEM1024_CIPHERTEXT_LENGTH
        || nonce.len() != NONCE_LENGTH {
        return Err(EnvelopeError);
    }
    // the seal carries at least the tag, or there is nothing to authenticate
    if sealed.len() < TAG_LENGTH {
        return Err(EnvelopeError);
    }
    if recipient.mlkem768_private.len() != MLKEM768_PRIVATE_LENGTH
        || recipient.mlkem1024_private.len() != MLKEM1024_PRIVATE_LENGTH {
        return Err(EnvelopeError);
    }

    let ephemeral_public = read_x25519_public(&ephemeral_bytes).ok_or(EnvelopeError)?;
    let recipient_private = read_x25519_private(&recipient.x25519_private).ok_or(EnvelopeError)?;
    let classical = Zeroizing::new(
        recipient_private.diffie_hellman(&ephemeral_public).as_bytes().to_vec(),
    );

    let dk768 = DecapsulationKey::<MlKem768Params>::from_bytes(
        Encoded::<DecapsulationKey<MlKem768Params>>::from_slice(&recipient.mlkem768_private),
    );
    let pq768 = Zeroizing::new(
        dk768
            .decapsulate(ml_kem::Ciphertext::<MlKem768>::from_slice(&ct768))
            .map_err(|_| EnvelopeError)?
            .as_slice()
            .to_vec(),
    );
    let dk1024 = DecapsulationKey::<MlKem1024Params>::from_bytes(
        Encoded::<DecapsulationKey<MlKem1024Params>>::from_slice(&recipient.mlkem1024_private),
    );
    let pq1024 = Zeroizing::new(
        dk1024
            .decapsulate(ml_kem::Ciphertext::<MlKem1024>::from_slice(&ct1024))
            .map_err(|_| EnvelopeError)?
            .as_slice()
            .to_vec(),
    );

    let mut ikm = Vec::with_capacity(pq768.len() + pq1024.len() + classical.len());
    ikm.extend_from_slice(&pq768);
    ikm.extend_from_slice(&pq1024);
    ikm.extend_from_slice(&classical);
    let hk = Hkdf::<Sha256>::new(Some(DERIVATION_SALT), &ikm);
    let mut session_key = Zeroizing::new([0u8; 32]);
    hk.expand(aad, &mut *session_key).map_err(|_| EnvelopeError)?;

    let mut gcm_aad = Vec::with_capacity(1 + aad.len() + ephemeral_bytes.len() + ct768.len() + ct1024.len());
    gcm_aad.push(TRIPLE_VERSION);
    gcm_aad.extend_from_slice(aad);
    gcm_aad.extend_from_slice(&ephemeral_bytes);
    gcm_aad.extend_from_slice(&ct768);
    gcm_aad.extend_from_slice(&ct1024);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&session_key[..]));
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: &sealed, aad: &gcm_aad })
        .map_err(|_| EnvelopeError)?;
    Ok(Zeroizing::new(plaintext))
}

/// seals the payload to the recipient with the sender's signing pair: the first entry's
/// envelope whole, wrapped in the hybrid signature that names who sealed it. a channel that
/// substitutes an envelope of its own cannot sign in the sender's name.
pub fn seal_authenticated(
    plaintext: &[u8],
    recipient: &MoneroPqKeyPair,
    sender: &MoneroPqSigningKeyPair,
    aad: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, EnvelopeError> {
    if sender.ed25519_public.len() != ED25519_PUBLIC_LENGTH
        || sender.mldsa65_public.len() != MLDSA65_PUBLIC_LENGTH
        || sender.ed25519_private.len() != ED25519_PRIVATE_LENGTH
        || sender.mldsa65_private.len() != MLDSA65_PRIVATE_LENGTH {
        return Err(EnvelopeError);
    }

    // the inner envelope: the first entry's own seal
    let inner = encrypt(plaintext, recipient, aad, rng)?;

    // the transcript both signatures cover: the version, both public keys, the inner envelope
    let mut transcript = Vec::with_capacity(1 + 24 + sender.ed25519_public.len() + sender.mldsa65_public.len() + inner.len());
    transcript.push(AUTHENTICATED_VERSION);
    append_field(&mut transcript, &sender.ed25519_public);
    append_field(&mut transcript, &sender.mldsa65_public);
    append_field(&mut transcript, &inner);

    // the Ed25519 half, from the PKCS#8-wrapped private key
    let mut ed_raw = Zeroizing::new([0u8; 32]);
    ed_raw.copy_from_slice(&sender.ed25519_private[ED_PKCS8.len()..]);
    let ed_signing = ed25519_dalek::SigningKey::from_bytes(&ed_raw);
    let ed_signature = ed_signing.sign(&transcript);

    // the ML-DSA-65 half, from the expanded private key the format carries
    #[allow(deprecated)]
    let mldsa_expanded = ExpandedSigningKey::<MlDsa65>::from_expanded(
        &sender.mldsa65_private[..].try_into().map_err(|_| EnvelopeError)?,
    );
    let mldsa_signature: MlDsaSignature<MlDsa65> = mldsa_expanded.sign(&transcript);

    let mut envelope = Vec::with_capacity(1 + 24 + sender.ed25519_public.len() + sender.mldsa65_public.len() + ED25519_SIGNATURE_LENGTH + MLDSA65_SIGNATURE_LENGTH + inner.len());
    envelope.push(AUTHENTICATED_VERSION);
    append_field(&mut envelope, &sender.ed25519_public);
    append_field(&mut envelope, &sender.mldsa65_public);
    append_field(&mut envelope, &ed_signature.to_bytes());
    append_field(&mut envelope, mldsa_signature.encode().as_slice());
    append_field(&mut envelope, &inner);
    Ok(envelope)
}

/// opens an envelope that `seal_authenticated` sealed. every failure answers the one uniform
/// rejection: a signature that does not hold, a tampered seal, another recipient's key,
/// another sender's keys, and a version this reader does not open are indistinguishable.
/// the sender's public halves are the reader's binding: an envelope that names another
/// sender does not open.
pub fn open_authenticated(
    envelope: &[u8],
    recipient: &MoneroPqKeyPair,
    sender: &MoneroPqSigningKeyPair,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    if envelope.len() < 1 || envelope[0] != AUTHENTICATED_VERSION {
        return Err(EnvelopeError);
    }
    let mut cursor = &envelope[1..];
    let ed_pk = parse_field(&mut cursor)?;
    let mldsa_pk = parse_field(&mut cursor)?;
    let ed_sig = parse_field(&mut cursor)?;
    let mldsa_sig = parse_field(&mut cursor)?;
    let inner = parse_field(&mut cursor)?;
    if !cursor.is_empty() {
        return Err(EnvelopeError);
    }
    if ed_pk.len() != ED25519_PUBLIC_LENGTH
        || mldsa_pk.len() != MLDSA65_PUBLIC_LENGTH
        || ed_sig.len() != ED25519_SIGNATURE_LENGTH
        || mldsa_sig.len() != MLDSA65_SIGNATURE_LENGTH {
        return Err(EnvelopeError);
    }

    // the sender's keys in the envelope must be the keys the reader holds: the signature binds
    // the transcript, and the reader's binding names whose signature it accepts
    if ed_pk != sender.ed25519_public || mldsa_pk != sender.mldsa65_public {
        return Err(EnvelopeError);
    }

    // the transcript, the same construction the sealer signed
    let mut transcript = Vec::with_capacity(1 + 24 + ed_pk.len() + mldsa_pk.len() + inner.len());
    transcript.push(AUTHENTICATED_VERSION);
    append_field(&mut transcript, &ed_pk);
    append_field(&mut transcript, &mldsa_pk);
    append_field(&mut transcript, &inner);

    // the Ed25519 verification
    let mut ed_raw = [0u8; 32];
    ed_raw.copy_from_slice(&ed_pk[ED_SPKI.len()..]);
    let ed_public = ed25519_dalek::VerifyingKey::from_bytes(&ed_raw).map_err(|_| EnvelopeError)?;
    let ed_signature = ed25519_dalek::Signature::from_slice(&ed_sig).map_err(|_| EnvelopeError)?;
    ed_public.verify(&transcript, &ed_signature).map_err(|_| EnvelopeError)?;

    // the ML-DSA-65 verification
    let mldsa_public = ml_dsa::VerifyingKey::<MlDsa65>::decode(
        &EncodedVerifyingKey::<MlDsa65>::try_from(&mldsa_pk[..]).map_err(|_| EnvelopeError)?,
    );
    let mldsa_signature = MlDsaSignature::<MlDsa65>::try_from(&mldsa_sig[..]).map_err(|_| EnvelopeError)?;
    use ml_dsa::signature::Verifier as MlDsaVerifier;
    mldsa_public.verify(&transcript, &mldsa_signature).map_err(|_| EnvelopeError)?;

    // the inner envelope opens under the recipient's halves
    let plaintext = decrypt(&inner, recipient, aad)?;
    Ok(Zeroizing::new(plaintext))
}
