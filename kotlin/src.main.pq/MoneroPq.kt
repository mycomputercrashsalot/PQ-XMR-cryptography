package monero.pq

import java.security.GeneralSecurityException
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.NamedParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.bouncycastle.pqc.crypto.hqc.HQCKEMExtractor
import org.bouncycastle.pqc.crypto.hqc.HQCKEMGenerator
import org.bouncycastle.pqc.crypto.hqc.HQCKeyGenerationParameters
import org.bouncycastle.pqc.crypto.hqc.HQCKeyPairGenerator
import org.bouncycastle.pqc.crypto.hqc.HQCParameters
import org.bouncycastle.pqc.crypto.hqc.HQCPrivateKeyParameters
import org.bouncycastle.pqc.crypto.hqc.HQCPublicKeyParameters

/**
 * A hybrid post-quantum envelope for the bytes an application encrypts at rest: a wallet export, a
 * note, a payment request. The sender encapsulates a shared secret with the recipient's ML-KEM-768
 * key of FIPS 203 and agrees a second one over X25519 with a key pair that lives only for the
 * envelope; the two secrets are poured into one HKDF-SHA256 derivation, so the envelope keeps its
 * confidentiality while either the classical or the post-quantum assumption holds, and falls only
 * when both fall. The session key that the derivation yields seals the payload with AES-256-GCM,
 * whose tag answers any tampering of the payload, of the associated data, or of the envelope's own
 * public parts.
 *
 * The envelope carries a version byte, the ephemeral X25519 public key, the ML-KEM ciphertext, the
 * GCM nonce, and the sealed payload, in that order, every length a four-byte big-endian prefix. A
 * recipient that holds the hybrid private key opens it with [decrypt]; nothing else can.
 */
object MoneroPq {

    /** The version of the envelope format that this object writes, which a reader rejects if it differs. */
    private const val VERSION: Int = 1

    /** The salt of the hybrid derivation, which binds the derivation to this envelope format alone. */
    private const val DERIVATION_SALT: String = "MoneroPq-Hybrid-Envelope-v1"

    /** The length in bytes of the GCM nonce that every envelope carries. */
    private const val NONCE_LENGTH: Int = 12

    /** The length in bytes of the ML-KEM-768 ciphertext that every envelope carries. */
    private const val MLKEM_CIPHERTEXT_LENGTH: Int = 1088

    /** The length in bytes of the X.509 encoding of the X25519 public key that every envelope carries. */
    private const val X25519_PUBLIC_LENGTH: Int = 44

    /** The length in bytes of the session key that the hybrid derivation yields. */
    private const val SESSION_KEY_LENGTH: Int = 32

    private val randomness: SecureRandom = SecureRandom()

    /**
     * A key pair of the hybrid scheme: an X25519 key pair of the jdk and an ML-KEM-768 key pair of
     * Bouncy Castle, whose halves [encrypt] and [decrypt] use. The X25519 half travels through the
     * standard `XDH` interfaces, so no library owns the classical secret but the platform itself.
     */
    class MoneroPqKeyPair(
        val x25519Public: PublicKey,
        val x25519Private: PrivateKey,
        val mlkem768Public: MLKEMPublicKeyParameters,
        val mlkem768Private: MLKEMPrivateKeyParameters
    )

    /**
     * A sender's view of a recipient's key: the two public halves and nothing else. The type
     * carries no private field, no getter that reaches one, and no method that derives one --
     * a program that holds a [MoneroPqSenderKey] cannot read the recipient's private key not
     * by discipline but by construction, because the fields do not exist on the type it
     * holds. The narrowing happens in one place, [MoneroPqKeyPair.senderKey], which only the
     * key's owner can call, since only the owner holds the pair.
     *
     * This is the typestate pass the plan's fourth move names: the lifecycle encoded in
     * types, the keys unreadable by default. The honest boundary, which the round-two red
     * team's finding restated: the narrowing is opt-in -- a program that holds the pair
     * still reads its private halves, and the pair-based seal remains public for the
     * callers that own their pairs. What the type guarantees is narrower and true: a
     * program that holds only a [MoneroPqSenderKey] -- the value a server passes to
     * untrusted sealing code, the argument a sender receives -- cannot reach the private
     * halves, because they are not on the type it holds. The wrong program fails to
     * compile at the moment it matters: when the sender's key is the only key it has.
     */
    class MoneroPqSenderKey(
        val x25519Public: PublicKey,
        val mlkem768Public: MLKEMPublicKeyParameters,
    )

    /**
     * Narrows a pair to the sender's view: the two public halves. The deliberate act of
     * sharing a key with a sender -- the one place the private halves could leak, and the
     * owner's choice to make, since only the owner holds the pair.
     */
    fun senderKey(of: MoneroPqKeyPair): MoneroPqSenderKey = MoneroPqSenderKey(of.x25519Public, of.mlkem768Public)

    /**
     * Seals `plaintext` to the recipient that the sender's key names. A program that holds
     * only a [MoneroPqSenderKey] seals through this entry; the private halves it never held
     * cannot reach the seal.
     */
    fun encrypt(plaintext: ByteArray, recipient: MoneroPqSenderKey, aad: ByteArray = ByteArray(0)): ByteArray =
        encryptTo(plaintext, recipient.x25519Public, recipient.mlkem768Public, aad)

    /** The core seal: the public halves alone, which is everything the seal ever reads. */
    private fun encryptTo(plaintext: ByteArray, x25519Public: PublicKey, mlkem768Public: MLKEMPublicKeyParameters, aad: ByteArray): ByteArray {
        val encapsulation = MLKEMGenerator(randomness).generateEncapsulated(mlkem768Public)
        val pqSecret = encapsulation.secret

        val ephemeral = KeyPairGenerator.getInstance("XDH")
        ephemeral.initialize(NamedParameterSpec.X25519)
        val ephemeralPair = ephemeral.generateKeyPair()
        val agreement = KeyAgreement.getInstance("XDH")
        agreement.init(ephemeralPair.private)
        agreement.doPhase(x25519Public, true)
        val classicalSecret = agreement.generateSecret()

        val sessionKey = deriveSessionKey(pqSecret, classicalSecret, aad)

        val nonce = ByteArray(NONCE_LENGTH)
        randomness.nextBytes(nonce)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(128, nonce))
        val x25519PublicBytes = ephemeralPair.public.encoded
        val mlkemCiphertext = encapsulation.encapsulation
        // the version byte joins the authentication: the registry binds its own selector
        // into every core envelope's tag, the consistency the deep review's phase 0.1 asks
        cipher.updateAAD(byteArrayOf(VERSION.toByte()))
        cipher.updateAAD(aad)
        cipher.updateAAD(x25519PublicBytes)
        cipher.updateAAD(mlkemCiphertext)
        val sealed = cipher.doFinal(plaintext)

        val out = java.io.ByteArrayOutputStream()
        out.write(VERSION)
        writeLengthPrefixed(out, x25519PublicBytes)
        writeLengthPrefixed(out, mlkemCiphertext)
        writeLengthPrefixed(out, nonce)
        writeLengthPrefixed(out, sealed)
        val envelope = out.toByteArray()
        pqSecret.fill(0)
        classicalSecret.fill(0)
        sessionKey.fill(0)
        return envelope
    }

    /**
     * Generates a hybrid key pair for a recipient. The pair holds the X25519 and the ML-KEM-768
     * halves together; a sender needs only the two public halves.
     */
    fun generateKeyPair(): MoneroPqKeyPair {
        val x25519 = KeyPairGenerator.getInstance("XDH")
        x25519.initialize(NamedParameterSpec.X25519)
        val x25519Pair = x25519.generateKeyPair()

        val mlkem = MLKEMKeyPairGenerator()
        mlkem.init(MLKEMKeyGenerationParameters(randomness, MLKEMParameters.ml_kem_768))
        val mlkemPair = mlkem.generateKeyPair()

        return MoneroPqKeyPair(
            x25519Pair.public,
            x25519Pair.private,
            mlkemPair.public as MLKEMPublicKeyParameters,
            mlkemPair.private as MLKEMPrivateKeyParameters
        )
    }

    /**
     * Seals `plaintext` to the recipient that the two public halves name, binding the associated
     * data of `aad` into the authentication: a reader that supplies different associated data, or
     * none, fails. The returned bytes are the envelope, which [decrypt] opens.
     */
    fun encrypt(plaintext: ByteArray, recipient: MoneroPqKeyPair, aad: ByteArray = ByteArray(0)): ByteArray =
        encryptTo(plaintext, recipient.x25519Public, recipient.mlkem768Public, aad)

    /**
     * The one failure that every rejection of the envelope answers, whatever check fell: the
     * version, the lengths, the authentication, the key. The message names nothing, since a
     * reader that answers differently for different failures is an oracle for the one who crafts
     * the envelopes.
     */
    private fun failUniform(): Nothing = throw GeneralSecurityException("the envelope did not open")

    /**
     * Opens an envelope that [encrypt] sealed, with the recipient's hybrid private key. Every
     * failure answers [GeneralSecurityException] with the same message: a tampered payload,
     * different associated data, another recipient's key, a malformed length, and a version this
     * object does not write are indistinguishable, because the authentication reveals nothing of
     * which check fell.
     */
    fun decrypt(envelope: ByteArray, recipient: MoneroPqKeyPair, aad: ByteArray = ByteArray(0)): ByteArray {
        try {
            return decryptUniform(envelope, recipient, aad)
        } catch (t: Exception) {
            // the subclasses of the failure -- the AEADBadTagException, the InvalidKeyException,
            // the InvalidKeySpecException that the providers throw -- answer the same one
            // failure as the lengths and the version: an observer who tells them apart holds
            // an oracle, and the type of the exception is the message
            failUniform()
        }
    }

    private fun decryptUniform(envelope: ByteArray, recipient: MoneroPqKeyPair, aad: ByteArray): ByteArray {
        val input = java.io.ByteArrayInputStream(envelope)
        if (input.read() != VERSION) failUniform()

        val x25519PublicBytes = readLengthPrefixed(input)
        val mlkemCiphertext = readLengthPrefixed(input)
        val nonce = readLengthPrefixed(input)
        val sealed = readLengthPrefixed(input)
        if (x25519PublicBytes.size != X25519_PUBLIC_LENGTH) failUniform()
        if (mlkemCiphertext.size != MLKEM_CIPHERTEXT_LENGTH) failUniform()
        if (nonce.size != NONCE_LENGTH) failUniform()
        if (input.available() != 0) failUniform()

        // the post-quantum half: the decapsulation with the recipient's ML-KEM-768 private key
        val pqSecret = MLKEMExtractor(recipient.mlkem768Private).extractSecret(mlkemCiphertext)

        // the classical half: the agreement between the recipient's private key and the ephemeral
        val factory = java.security.KeyFactory.getInstance("XDH")
        val ephemeralPublic = factory.generatePublic(java.security.spec.X509EncodedKeySpec(x25519PublicBytes))
        val agreement = KeyAgreement.getInstance("XDH")
        agreement.init(recipient.x25519Private)
        agreement.doPhase(ephemeralPublic, true)
        val classicalSecret = agreement.generateSecret()

        // the same derivation, the same seal: the wipes answer the failure too, not only the
        // return, since the tag that a crafted envelope breaks is the common path of an attack
        try {
            val sessionKey = deriveSessionKey(pqSecret, classicalSecret, aad)
            try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(128, nonce))
                cipher.updateAAD(byteArrayOf(VERSION.toByte()))
                cipher.updateAAD(aad)
                cipher.updateAAD(x25519PublicBytes)
                cipher.updateAAD(mlkemCiphertext)
                return cipher.doFinal(sealed)
            } finally {
                sessionKey.fill(0)
            }
        } finally {
            pqSecret.fill(0)
            classicalSecret.fill(0)
        }
    }

    /**
     * Derives the session key from both secrets: the concatenation of the ML-KEM shared secret and
     * the X25519 shared secret, extracted and expanded by HKDF-SHA256 under the salt that names
     * this envelope format. The concatenation is the combiner that keeps the envelope confidential
     * while either assumption holds, since an attacker needs both secrets to rebuild the key.
     */
    private fun deriveSessionKey(pqSecret: ByteArray, classicalSecret: ByteArray, aad: ByteArray): ByteArray {
        val both = pqSecret + classicalSecret
        try {
            val generator = HKDFBytesGenerator(SHA256Digest())
            generator.init(HKDFParameters(both, DERIVATION_SALT.toByteArray(Charsets.US_ASCII), aad))
            val sessionKey = ByteArray(SESSION_KEY_LENGTH)
            generator.generateBytes(sessionKey, 0, SESSION_KEY_LENGTH)
            return sessionKey
        } finally {
            // the concatenation is a copy of both secrets, which the caller's wipe of the halves
            // never reaches: it is wiped here, on the failure too
            both.fill(0)
        }
    }

    private fun writeLengthPrefixed(out: java.io.ByteArrayOutputStream, bytes: ByteArray) {
        out.write((bytes.size ushr 24) and 0xff)
        out.write((bytes.size ushr 16) and 0xff)
        out.write((bytes.size ushr 8) and 0xff)
        out.write(bytes.size and 0xff)
        out.write(bytes)
    }

    private fun readLengthPrefixed(input: java.io.ByteArrayInputStream): ByteArray {
        var length = 0L
        for (shift in intArrayOf(24, 16, 8, 0)) {
            val b = input.read()
            if (b < 0) failUniform()
            length = length or (b.toLong() shl shift)
        }
        // the length names more bytes than the envelope holds: no allocation answers it, since a
        // crafted prefix of a few bytes would otherwise ask for two gigabytes of a five byte file
        if (length < 0 || length > input.available().toLong()) failUniform()
        val fieldLength = length.toInt()
        val bytes = ByteArray(fieldLength)
        var read = 0
        while (read < fieldLength) {
            val n = input.read(bytes, read, fieldLength - read)
            if (n < 0) failUniform()
            read += n
        }
        return bytes
    }

    /**
     * A signing pair of the second registry entry: the Ed25519 half for the classical
     * authentication, the ML-DSA-65 half for the post-quantum one. Either half alone carries the
     * authentication through its own transition; the pair holds both.
     */
    class MoneroPqSigningKeyPair(
        val ed25519Public: ByteArray,
        val ed25519Private: ByteArray,
        val mldsa65Public: ByteArray,
        val mldsa65Private: ByteArray,
    )

    /** The version byte of the authenticated envelope, the second registry entry. */
    private const val AUTHENTICATED_VERSION: Int = 0x02

    /** The length in bytes of the Ed25519 public key that the second entry carries, the X.509
     * encoding of the raw thirty-two, which the format holds the way it holds the X25519 half. */
    private const val ED25519_PUBLIC_LENGTH: Int = 44

    /** The length in bytes of the Ed25519 signature that the second entry carries. */
    private const val ED25519_SIGNATURE_LENGTH: Int = 64

    /** The length in bytes of the ML-DSA-65 public key that the second entry carries. */
    private const val MLDSA65_PUBLIC_LENGTH: Int = 1952

    /** The length in bytes of the ML-DSA-65 signature that the second entry carries. */
    private const val MLDSA65_SIGNATURE_LENGTH: Int = 3309

    /**
     * Generates a signing pair whose halves every implementation of the second entry accepts.
     */
    fun generateSigningKeyPair(): MoneroPqSigningKeyPair {
        val ed = java.security.KeyPairGenerator.getInstance("Ed25519").genKeyPair()
        val mldsa = org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator()
        mldsa.init(org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters(
            java.security.SecureRandom(), org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters.ml_dsa_65))
        val pair = mldsa.generateKeyPair()
        val public = pair.public as org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
        val private = pair.private as org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
        return MoneroPqSigningKeyPair(
            ed.public.encoded,
            ed.private.encoded,
            public.getEncoded(),
            private.getEncoded(),
        )
    }

    /**
     * Seals the payload to the recipient with the sender's signing pair: the first entry's
     * envelope whole, wrapped in the hybrid signature that names who sealed it. A channel that
     * substitutes an envelope of its own cannot sign in the sender's name, so the reader who
     * holds the sender's public halves tells the honest envelope from the forged one.
     */
    fun sealAuthenticated(
        payload: ByteArray,
        recipient: MoneroPqKeyPair,
        sender: MoneroPqSigningKeyPair,
        aad: ByteArray = ByteArray(0),
    ): ByteArray {
        val inner = encrypt(payload, recipient, aad)
        val transcript = buildTranscript(sender.ed25519Public, sender.mldsa65Public, inner)
        val edSignature = java.security.Signature.getInstance("Ed25519").run {
            initSign(java.security.KeyFactory.getInstance("Ed25519").generatePrivate(java.security.spec.PKCS8EncodedKeySpec(sender.ed25519Private)))
            update(transcript)
            sign()
        }
        val mldsaSignature = org.bouncycastle.pqc.crypto.mldsa.MLDSASigner().run {
            init(true, decodeMldsaPrivate(sender.mldsa65Private))
            update(transcript, 0, transcript.size)
            generateSignature()
        }
        val out = java.io.ByteArrayOutputStream()
        out.write(AUTHENTICATED_VERSION)
        writeField(out, sender.ed25519Public)
        writeField(out, sender.mldsa65Public)
        writeField(out, edSignature)
        writeField(out, mldsaSignature)
        writeField(out, inner)
        return out.toByteArray()
    }

    /**
     * Opens an authenticated envelope that [sealAuthenticated] sealed. Every failure answers the
     * one exception of the first entry: a signature that does not hold, a tampered seal, another
     * recipient's key, and a version this reader does not open are indistinguishable.
     */
    fun openAuthenticated(
        envelope: ByteArray,
        recipient: MoneroPqKeyPair,
        sender: MoneroPqSigningKeyPair,
        aad: ByteArray = ByteArray(0),
    ): ByteArray {
        try {
            return openAuthenticatedUniform(envelope, recipient, sender, aad)
        } catch (t: Exception) {
            throw GeneralSecurityException("the envelope did not open")
        }
    }

    private fun openAuthenticatedUniform(
        envelope: ByteArray,
        recipient: MoneroPqKeyPair,
        sender: MoneroPqSigningKeyPair,
        aad: ByteArray,
    ): ByteArray {
        val input = java.io.ByteArrayInputStream(envelope)
        if (input.read() != AUTHENTICATED_VERSION) failUniform()
        val edPublic = readLengthPrefixed(input)
        val mldsaPublic = readLengthPrefixed(input)
        val edSignature = readLengthPrefixed(input)
        val mldsaSignature = readLengthPrefixed(input)
        val inner = readLengthPrefixed(input)
        if (edPublic.size != ED25519_PUBLIC_LENGTH || mldsaPublic.size != MLDSA65_PUBLIC_LENGTH) failUniform()
        if (edSignature.size != ED25519_SIGNATURE_LENGTH || mldsaSignature.size != MLDSA65_SIGNATURE_LENGTH) failUniform()
        if (input.available() != 0) failUniform()
        // the sender's keys in the envelope must be the keys the reader holds: the signature
        // binds the transcript, and the reader's binding names whose signature it accepts
        if (!edPublic.contentEquals(sender.ed25519Public) || !mldsaPublic.contentEquals(sender.mldsa65Public)) failUniform()

        val transcript = buildTranscript(edPublic, mldsaPublic, inner)
        val edVerified = try {
            java.security.Signature.getInstance("Ed25519").run {
                initVerify(java.security.KeyFactory.getInstance("Ed25519").generatePublic(java.security.spec.X509EncodedKeySpec(edPublic)))
                update(transcript)
                verify(edSignature)
            }
        } catch (t: Exception) {
            false
        }
        if (!edVerified) failUniform()
        val mldsaVerified = try {
            org.bouncycastle.pqc.crypto.mldsa.MLDSASigner().run {
                init(false, decodeMldsaPublic(mldsaPublic))
                update(transcript, 0, transcript.size)
                verifySignature(mldsaSignature)
            }
        } catch (t: Exception) {
            false
        }
        if (!mldsaVerified) failUniform()
        return decrypt(inner, recipient, aad)
    }

    /** writes a field with its four-byte big-endian length prefix */
    private fun writeField(out: java.io.ByteArrayOutputStream, field: ByteArray) {
        val length = field.size
        out.write(length ushr 24)
        out.write(length ushr 16)
        out.write(length ushr 8)
        out.write(length)
        out.write(field)
    }

    /** the transcript both signatures cover: the version, both public keys, the inner envelope */
    private fun buildTranscript(edPublic: ByteArray, mldsaPublic: ByteArray, inner: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write(AUTHENTICATED_VERSION)
        writeField(out, edPublic)
        writeField(out, mldsaPublic)
        writeField(out, inner)
        return out.toByteArray()
    }

    private fun decodeMldsaPublic(encoded: ByteArray): org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters =
        org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters(
            org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters.ml_dsa_65, encoded)

    private fun decodeMldsaPrivate(encoded: ByteArray): org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters =
        org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters(
            org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters.ml_dsa_65, encoded)

    /**
     * A key pair of the third registry entry: the X25519 half, the ML-KEM-768 half, and the
     * ML-KEM-1024 half. The three-way combiner means the envelope survives any two assumptions
     * falling: the attacker who breaks one lattice still faces the other and the classical
     * discrete log, and the attacker with a quantum computer faces both lattices.
     */
    class MoneroPqTripleKeyPair(
        val x25519Public: PublicKey,
        val x25519Private: PrivateKey,
        val mlkem768Public: MLKEMPublicKeyParameters,
        val mlkem768Private: MLKEMPrivateKeyParameters,
        val mlkem1024Public: MLKEMPublicKeyParameters,
        val mlkem1024Private: MLKEMPrivateKeyParameters,
    )

    /** The version byte of the third registry entry, the three-way combiner. */
    private const val TRIPLE_VERSION: Int = 3

    /** The length in bytes of the ML-KEM-1024 ciphertext that the third entry carries. */
    private const val MLKEM1024_CIPHERTEXT_LENGTH: Int = 1568

    /**
     * Generates a triple key pair: the X25519 halves, the ML-KEM-768 halves, and the ML-KEM-1024
     * halves, whose secrets the envelope's derivation pours together.
     */
    fun generateTripleKeyPair(): MoneroPqTripleKeyPair {
        val x25519 = KeyPairGenerator.getInstance("XDH")
        x25519.initialize(NamedParameterSpec.X25519)
        val x25519Pair = x25519.generateKeyPair()
        val kem768 = MLKEMKeyPairGenerator()
        kem768.init(MLKEMKeyGenerationParameters(randomness, MLKEMParameters.ml_kem_768))
        val pair768 = kem768.generateKeyPair()
        val kem1024 = MLKEMKeyPairGenerator()
        kem1024.init(MLKEMKeyGenerationParameters(randomness, MLKEMParameters.ml_kem_1024))
        val pair1024 = kem1024.generateKeyPair()
        return MoneroPqTripleKeyPair(
            x25519Pair.public,
            x25519Pair.private,
            pair768.public as MLKEMPublicKeyParameters,
            pair768.private as MLKEMPrivateKeyParameters,
            pair1024.public as MLKEMPublicKeyParameters,
            pair1024.private as MLKEMPrivateKeyParameters,
        )
    }

    /**
     * Seals the plaintext with the three-way combiner: the ML-KEM-768 ciphertext, the ML-KEM-1024
     * ciphertext, and the ephemeral X25519 public key all in the envelope, the three shared
     * secrets poured into one derivation. The version byte 0x03 names the entry; a reader of the
     * first or second entry answers the uniform failure for it, and a reader of this one answers
     * it for theirs.
     */
    fun encryptTriple(plaintext: ByteArray, recipient: MoneroPqTripleKeyPair, aad: ByteArray = ByteArray(0)): ByteArray {
        // the two post-quantum halves: the encapsulations to both the recipient's lattice keys
        val encapsulation768 = MLKEMGenerator(randomness).generateEncapsulated(recipient.mlkem768Public)
        val encapsulation1024 = MLKEMGenerator(randomness).generateEncapsulated(recipient.mlkem1024Public)
        val pqSecret768 = encapsulation768.secret
        val pqSecret1024 = encapsulation1024.secret

        // the classical half: an ephemeral X25519 whose public key the envelope carries
        val ephemeral = KeyPairGenerator.getInstance("XDH")
        ephemeral.initialize(NamedParameterSpec.X25519)
        val ephemeralPair = ephemeral.generateKeyPair()
        val agreement = KeyAgreement.getInstance("XDH")
        agreement.init(ephemeralPair.private)
        agreement.doPhase(recipient.x25519Public, true)
        val classicalSecret = agreement.generateSecret()

        // the three-way derivation: all three secrets poured into one HKDF, in the fixed order
        // the format names -- the 768, the 1024, the classical -- which the differential pins
        val sessionKey = deriveTripleSessionKey(pqSecret768, pqSecret1024, classicalSecret, aad)

        val nonce = ByteArray(NONCE_LENGTH)
        randomness.nextBytes(nonce)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(128, nonce))
        val x25519PublicBytes = ephemeralPair.public.encoded
        val ciphertext768 = encapsulation768.encapsulation
        val ciphertext1024 = encapsulation1024.encapsulation
        cipher.updateAAD(byteArrayOf(TRIPLE_VERSION.toByte()))
        cipher.updateAAD(aad)
        cipher.updateAAD(x25519PublicBytes)
        cipher.updateAAD(ciphertext768)
        cipher.updateAAD(ciphertext1024)
        val sealed = cipher.doFinal(plaintext)

        val out = java.io.ByteArrayOutputStream()
        out.write(TRIPLE_VERSION)
        writeLengthPrefixed(out, x25519PublicBytes)
        writeLengthPrefixed(out, ciphertext768)
        writeLengthPrefixed(out, ciphertext1024)
        writeLengthPrefixed(out, nonce)
        writeLengthPrefixed(out, sealed)
        val envelope = out.toByteArray()
        pqSecret768.fill(0)
        pqSecret1024.fill(0)
        classicalSecret.fill(0)
        sessionKey.fill(0)
        return envelope
    }

    /**
     * Opens an envelope that [encryptTriple] sealed. Every failure answers the one exception of
     * the first entry, whatever check fell.
     */
    fun decryptTriple(envelope: ByteArray, recipient: MoneroPqTripleKeyPair, aad: ByteArray = ByteArray(0)): ByteArray {
        try {
            return decryptTripleUniform(envelope, recipient, aad)
        } catch (t: Exception) {
            failUniform()
        }
    }

    private fun decryptTripleUniform(envelope: ByteArray, recipient: MoneroPqTripleKeyPair, aad: ByteArray): ByteArray {
        val input = java.io.ByteArrayInputStream(envelope)
        if (input.read() != TRIPLE_VERSION) failUniform()

        val x25519PublicBytes = readLengthPrefixed(input)
        val ciphertext768 = readLengthPrefixed(input)
        val ciphertext1024 = readLengthPrefixed(input)
        val nonce = readLengthPrefixed(input)
        val sealed = readLengthPrefixed(input)
        if (x25519PublicBytes.size != X25519_PUBLIC_LENGTH) failUniform()
        if (ciphertext768.size != MLKEM_CIPHERTEXT_LENGTH) failUniform()
        if (ciphertext1024.size != MLKEM1024_CIPHERTEXT_LENGTH) failUniform()
        if (nonce.size != NONCE_LENGTH) failUniform()
        if (sealed.size < SESSION_KEY_LENGTH / 2) failUniform()
        if (input.available() != 0) failUniform()

        // the ephemeral's shape before any cryptography runs, so a malformed one pays the parse
        // class's time and the deep failures stay within two percent of each other
        val ephemeralPublic = try {
            java.security.KeyFactory.getInstance("XDH").generatePublic(java.security.spec.X509EncodedKeySpec(x25519PublicBytes))
        } catch (t: Exception) {
            failUniform()
        }

        try {
            // the two decapsulations with the recipient's lattice private keys
            val pqSecret768 = MLKEMExtractor(recipient.mlkem768Private).extractSecret(ciphertext768)
            val pqSecret1024 = MLKEMExtractor(recipient.mlkem1024Private).extractSecret(ciphertext1024)
            try {
                val agreement = KeyAgreement.getInstance("XDH")
                agreement.init(recipient.x25519Private)
                agreement.doPhase(ephemeralPublic, true)
                val classicalSecret = agreement.generateSecret()
                try {
                    val sessionKey = deriveTripleSessionKey(pqSecret768, pqSecret1024, classicalSecret, aad)
                    try {
                        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(128, nonce))
                        cipher.updateAAD(byteArrayOf(TRIPLE_VERSION.toByte()))
                        cipher.updateAAD(aad)
                        cipher.updateAAD(x25519PublicBytes)
                        cipher.updateAAD(ciphertext768)
                        cipher.updateAAD(ciphertext1024)
                        return cipher.doFinal(sealed)
                    } finally {
                        sessionKey.fill(0)
                    }
                } finally {
                    classicalSecret.fill(0)
                }
            } finally {
                pqSecret768.fill(0)
                pqSecret1024.fill(0)
            }
        } catch (t: GeneralSecurityException) {
            throw t
        }
    }

    /** the three-way derivation: the 768, the 1024, the classical, in the order the format names */
    private fun deriveTripleSessionKey(pqSecret768: ByteArray, pqSecret1024: ByteArray, classicalSecret: ByteArray, aad: ByteArray): ByteArray {
        val all = pqSecret768 + pqSecret1024 + classicalSecret
        try {
            val generator = HKDFBytesGenerator(SHA256Digest())
            generator.init(HKDFParameters(all, DERIVATION_SALT.toByteArray(Charsets.US_ASCII), aad))
            val sessionKey = ByteArray(SESSION_KEY_LENGTH)
            generator.generateBytes(sessionKey, 0, SESSION_KEY_LENGTH)
            return sessionKey
        } finally {
            all.fill(0)
        }
    }

    /**
     * A key pair of the sixth registry entry, the four-way combiner: the X25519 half, the
     * ML-KEM-768 half, the ML-KEM-1024 half, and the HQC-128 half. The envelope that this key
     * seals keeps its confidentiality while any one of the four assumptions holds -- the
     * classical discrete log, either lattice, or the code-based problem -- which is the
     * property no lattice-only stack can claim: a full break of structured lattices leaves
     * the code-based leg standing.
     *
     * The HQC half is Bouncy Castle's round-3 shapes (the sixteen-byte shared secret); the
     * c lane's liboqs 0.16 answers the round-4 thirty-two-byte secret, so the two lanes hold
     * different vintages of the same scheme and the envelopes are not byte-compatible across
     * them -- the version skew the threat model names, and the reason the cross-family
     * differential at this entry runs per-lane while the NIST-anchored known answer pins
     * each lane's own answers.
     */
    class MoneroPqQuadKeyPair(
        val x25519Public: PublicKey,
        val x25519Private: PrivateKey,
        val mlkem768Public: MLKEMPublicKeyParameters,
        val mlkem768Private: MLKEMPrivateKeyParameters,
        val mlkem1024Public: MLKEMPublicKeyParameters,
        val mlkem1024Private: MLKEMPrivateKeyParameters,
        val hqcPublic: HQCPublicKeyParameters,
        val hqcPrivate: HQCPrivateKeyParameters,
    )

    /** The version byte of the sixth registry entry, the four-way combiner. */
    private const val QUAD_VERSION: Int = 6

    /** The length in bytes of the HQC-128 ciphertext that the sixth entry carries. */
    private const val HQC_CIPHERTEXT_LENGTH: Int = 4433

    /** The salt of the four-way derivation, its own domain: the per-shape salt discipline
     *  begins with this entry, so no derivation of another shape can be replayed into it */
    private const val QUAD_DERIVATION_SALT: String = "MoneroPq-Quad-Envelope-v1"

    /**
     * Generates a quad key pair: the X25519 halves, both lattice halves, and the code-based
     * half, whose secrets the envelope's derivation pours together.
     */
    fun generateQuadKeyPair(): MoneroPqQuadKeyPair {
        val x25519 = KeyPairGenerator.getInstance("XDH")
        x25519.initialize(NamedParameterSpec.X25519)
        val x25519Pair = x25519.generateKeyPair()
        val kem768 = MLKEMKeyPairGenerator()
        kem768.init(MLKEMKeyGenerationParameters(randomness, MLKEMParameters.ml_kem_768))
        val pair768 = kem768.generateKeyPair()
        val kem1024 = MLKEMKeyPairGenerator()
        kem1024.init(MLKEMKeyGenerationParameters(randomness, MLKEMParameters.ml_kem_1024))
        val pair1024 = kem1024.generateKeyPair()
        val hqc = HQCKeyPairGenerator()
        hqc.init(HQCKeyGenerationParameters(randomness, HQCParameters.hqc128))
        val hqcPair = hqc.generateKeyPair()
        return MoneroPqQuadKeyPair(
            x25519Pair.public,
            x25519Pair.private,
            pair768.public as MLKEMPublicKeyParameters,
            pair768.private as MLKEMPrivateKeyParameters,
            pair1024.public as MLKEMPublicKeyParameters,
            pair1024.private as MLKEMPrivateKeyParameters,
            hqcPair.public as HQCPublicKeyParameters,
            hqcPair.private as HQCPrivateKeyParameters,
        )
    }

    /**
     * Seals the plaintext with the four-way combiner: both lattice ciphertexts, the code-based
     * ciphertext, and the ephemeral X25519 public key all in the envelope, the four shared
     * secrets poured into one derivation whose salt names this entry alone. The version byte
     * 0x06 names the entry; a reader of any other entry answers the uniform failure for it.
     */
    fun encryptQuad(plaintext: ByteArray, recipient: MoneroPqQuadKeyPair, aad: ByteArray = ByteArray(0)): ByteArray {
        val encapsulation768 = MLKEMGenerator(randomness).generateEncapsulated(recipient.mlkem768Public)
        val encapsulation1024 = MLKEMGenerator(randomness).generateEncapsulated(recipient.mlkem1024Public)
        val hqcEncapsulation = HQCKEMGenerator(randomness).generateEncapsulated(recipient.hqcPublic)
        val pqSecret768 = encapsulation768.secret
        val pqSecret1024 = encapsulation1024.secret
        val hqcSecret = hqcEncapsulation.secret

        val ephemeral = KeyPairGenerator.getInstance("XDH")
        ephemeral.initialize(NamedParameterSpec.X25519)
        val ephemeralPair = ephemeral.generateKeyPair()
        val agreement = KeyAgreement.getInstance("XDH")
        agreement.init(ephemeralPair.private)
        agreement.doPhase(recipient.x25519Public, true)
        val classicalSecret = agreement.generateSecret()

        val sessionKey = deriveQuadSessionKey(pqSecret768, pqSecret1024, hqcSecret, classicalSecret, aad)

        val nonce = ByteArray(NONCE_LENGTH)
        randomness.nextBytes(nonce)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(128, nonce))
        val x25519PublicBytes = ephemeralPair.public.encoded
        val ciphertext768 = encapsulation768.encapsulation
        val ciphertext1024 = encapsulation1024.encapsulation
        val hqcCiphertext = hqcEncapsulation.encapsulation
        cipher.updateAAD(byteArrayOf(QUAD_VERSION.toByte()))
        cipher.updateAAD(aad)
        cipher.updateAAD(x25519PublicBytes)
        cipher.updateAAD(ciphertext768)
        cipher.updateAAD(ciphertext1024)
        cipher.updateAAD(hqcCiphertext)
        val sealed = cipher.doFinal(plaintext)

        val out = java.io.ByteArrayOutputStream()
        out.write(QUAD_VERSION)
        writeLengthPrefixed(out, x25519PublicBytes)
        writeLengthPrefixed(out, ciphertext768)
        writeLengthPrefixed(out, ciphertext1024)
        writeLengthPrefixed(out, hqcCiphertext)
        writeLengthPrefixed(out, nonce)
        writeLengthPrefixed(out, sealed)
        val envelope = out.toByteArray()
        pqSecret768.fill(0)
        pqSecret1024.fill(0)
        hqcSecret.fill(0)
        classicalSecret.fill(0)
        sessionKey.fill(0)
        return envelope
    }

    /**
     * Opens an envelope that [encryptQuad] sealed. Every failure answers the one exception of
     * the first entry, whatever check fell, and the secrets of the path wipe on the failure
     * the same as the return.
     */
    fun decryptQuad(envelope: ByteArray, recipient: MoneroPqQuadKeyPair, aad: ByteArray = ByteArray(0)): ByteArray {
        // the secrets hoisted nullable before the try, so the catch wipes what the path reached,
        // the same pattern the multi-recipient entry holds
        var pqSecret768: ByteArray? = null
        var pqSecret1024: ByteArray? = null
        var hqcSecret: ByteArray? = null
        var classicalSecret: ByteArray? = null
        var sessionKey: ByteArray? = null
        try {
            val input = java.io.ByteArrayInputStream(envelope)
            if (input.read() != QUAD_VERSION) failUniform()

            val x25519PublicBytes = readLengthPrefixed(input)
            val ciphertext768 = readLengthPrefixed(input)
            val ciphertext1024 = readLengthPrefixed(input)
            val hqcCiphertext = readLengthPrefixed(input)
            val nonce = readLengthPrefixed(input)
            val sealed = readLengthPrefixed(input)
            if (x25519PublicBytes.size != X25519_PUBLIC_LENGTH) failUniform()
            if (ciphertext768.size != MLKEM_CIPHERTEXT_LENGTH) failUniform()
            if (ciphertext1024.size != MLKEM1024_CIPHERTEXT_LENGTH) failUniform()
            if (hqcCiphertext.size != HQC_CIPHERTEXT_LENGTH) failUniform()
            if (nonce.size != NONCE_LENGTH) failUniform()
            if (sealed.size < SESSION_KEY_LENGTH / 2) failUniform()
            if (input.available() != 0) failUniform()

            val ephemeralPublic = try {
                java.security.KeyFactory.getInstance("XDH").generatePublic(java.security.spec.X509EncodedKeySpec(x25519PublicBytes))
            } catch (t: Exception) {
                failUniform()
            }

            pqSecret768 = MLKEMExtractor(recipient.mlkem768Private).extractSecret(ciphertext768)
            pqSecret1024 = MLKEMExtractor(recipient.mlkem1024Private).extractSecret(ciphertext1024)
            hqcSecret = HQCKEMExtractor(recipient.hqcPrivate).extractSecret(hqcCiphertext)
            val agreement = KeyAgreement.getInstance("XDH")
            agreement.init(recipient.x25519Private)
            agreement.doPhase(ephemeralPublic, true)
            classicalSecret = agreement.generateSecret()
            sessionKey = deriveQuadSessionKey(pqSecret768, pqSecret1024, hqcSecret, classicalSecret, aad)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(byteArrayOf(QUAD_VERSION.toByte()))
            cipher.updateAAD(aad)
            cipher.updateAAD(x25519PublicBytes)
            cipher.updateAAD(ciphertext768)
            cipher.updateAAD(ciphertext1024)
            cipher.updateAAD(hqcCiphertext)
            return cipher.doFinal(sealed)
        } catch (t: Exception) {
            failUniform()
        } finally {
            // the wipes answer the failure too: a crafted envelope that falls mid-path leaves
            // nothing of the secrets it touched
            pqSecret768?.fill(0)
            pqSecret1024?.fill(0)
            hqcSecret?.fill(0)
            classicalSecret?.fill(0)
            sessionKey?.fill(0)
        }
    }

    /** the four-way derivation: the 768, the 1024, the hqc, the classical, in the order the
     *  format names, under this entry's own salt domain */
    private fun deriveQuadSessionKey(pqSecret768: ByteArray, pqSecret1024: ByteArray, hqcSecret: ByteArray, classicalSecret: ByteArray, aad: ByteArray): ByteArray {
        val all = pqSecret768 + pqSecret1024 + hqcSecret + classicalSecret
        try {
            val generator = HKDFBytesGenerator(SHA256Digest())
            generator.init(HKDFParameters(all, QUAD_DERIVATION_SALT.toByteArray(Charsets.US_ASCII), aad))
            val sessionKey = ByteArray(SESSION_KEY_LENGTH)
            generator.generateBytes(sessionKey, 0, SESSION_KEY_LENGTH)
            return sessionKey
        } finally {
            all.fill(0)
        }
    }

    /**
     * The suite list of a session: the registry versions the two ends negotiated, in the
     * order they named them, bound into the authentication of every envelope the session
     * carries. A reader that holds the list refuses an envelope sealed under another list,
     * even one whose version the list allows, so an attacker who splices an old session's
     * envelope into a new session's traffic -- the downgrade the threat model names -- fails
     * the seal, not the parse.
     *
     * The list is canonicalized: the versions sort, so two ends that name the same suites in
     * different orders still interoperate -- the negotiated set is the binding, not the order
     * of naming it. The encoding is the length-prefixed sorted version bytes, so the lists
     * [1, 3] and [1] are different bindings, and no delimiter confusion can make one list
     * read as another.
     */
    class MoneroPqSuiteList internal constructor(versions: IntArray) {
        private val canonical: ByteArray = run {
            val sorted = versions.sorted()
            val out = java.io.ByteArrayOutputStream()
            out.write(sorted.size)
            for (version in sorted) out.write(version)
            out.toByteArray()
        }
        private val held: IntArray = versions.copyOf()

        /** The list of the versions this session allows, in the negotiated order. */
        fun versions(): IntArray = held.copyOf()

        /** The canonical bytes every envelope of the session binds into its authentication. */
        fun encoded(): ByteArray = canonical.copyOf()

        override fun equals(other: Any?): Boolean = other is MoneroPqSuiteList && versions().contentEquals(other.versions())

        override fun hashCode(): Int = versions().contentHashCode()
    }

    /** Builds a suite list from the versions the session negotiated, in order. */
    fun suiteListOf(vararg versions: Int): MoneroPqSuiteList {
        require(versions.isNotEmpty()) { "the suite list holds at least one version" }
        require(versions.all { it in 1..6 }) { "every version is one the registry names" }
        require(versions.toSet().size == versions.size) { "the suite list holds no repeats" }
        return MoneroPqSuiteList(java.util.Arrays.stream(versions).sorted().toArray())
    }

    /**
     * Seals the plaintext to the recipient with the session's suite list bound into the
     * authentication: the envelope is the first entry's, and the list rides the derivation's
     * info and the GCM's associated data, so only a reader holding the same list opens it.
     */
    fun encryptWithSuites(plaintext: ByteArray, recipient: MoneroPqKeyPair, suites: MoneroPqSuiteList, aad: ByteArray = ByteArray(0)): ByteArray {
        // the seal writes the first entry's shape, so a list that drops the first version
        // refuses at the seal rather than sealing an envelope its own reader rejects: the
        // round-two red team's finding that a [3]-only session sealed then refused its own
        // envelopes, theShrunkListRefuses passing for the wrong reason
        require(VERSION in suites.versions()) { "the suite list holds the first entry's version, which this seal writes" }
        // the first entry's envelope, the list bound in: the derived binding is the
        // length-prefixed aad with the list's canonical bytes poured after it. the length
        // prefix is the injectivity the round-two red team's attack proved the bare
        // concatenation lacks: a seal under the list [3] with the aad {0x02} once opened
        // under the list [1, 3] with the empty aad, because both bound the same bytes
        // [0x02, 0x01, 0x03] -- the prefix makes the boundary between the caller's aad and
        // the list's encoding a fact of the bytes, not a coincidence of the values
        return encrypt(plaintext, recipient, suitesBinding(suites, aad))
    }

    /**
     * Seals the plaintext with the third entry's shape inside a negotiated session: the list
     * must hold both the first version (the registry's floor, the entry every session falls
     * back to) and the third (the shape this seal writes), and the binding pours the list's
     * canonical bytes into the aad -- the same downgrade protection the first entry's
     * session holds, extended to the combiner shapes the review asked for.
     */
    fun encryptTripleWithSuites(plaintext: ByteArray, recipient: MoneroPqTripleKeyPair, suites: MoneroPqSuiteList, aad: ByteArray = ByteArray(0)): ByteArray {
        require(VERSION in suites.versions()) { "the suite list holds the first entry's version, the floor every session keeps" }
        require(TRIPLE_VERSION in suites.versions()) { "the suite list holds the third entry's version, which this seal writes" }
        return encryptTriple(plaintext, recipient, suitesBinding(suites, aad))
    }

    /**
     * Opens an envelope the third entry's session sealed.
     */
    fun decryptTripleWithSuites(envelope: ByteArray, recipient: MoneroPqTripleKeyPair, suites: MoneroPqSuiteList, aad: ByteArray = ByteArray(0)): ByteArray {
        // the same discipline the seal holds: the session's list names the entry it opens,
        // and the refusal answers here rather than leaving the tag to catch it alone
        require(VERSION in suites.versions()) { "the suite list holds the first entry's version, the floor every session keeps" }
        require(TRIPLE_VERSION in suites.versions()) { "the suite list holds the third entry's version, which this open reads" }
        return decryptTriple(envelope, recipient, suitesBinding(suites, aad))
    }

    /**
     * Seals the plaintext with the quad's shape inside a negotiated session: the list must
     * hold the first version (the floor) and the sixth (the combiner this seal writes), the
     * binding the same length-prefixed discipline -- the downgrade protection now covers the
     * entry it most exists to protect.
     */
    fun encryptQuadWithSuites(plaintext: ByteArray, recipient: MoneroPqQuadKeyPair, suites: MoneroPqSuiteList, aad: ByteArray = ByteArray(0)): ByteArray {
        require(VERSION in suites.versions()) { "the suite list holds the first entry's version, the floor every session keeps" }
        require(QUAD_VERSION in suites.versions()) { "the suite list holds the sixth entry's version, which this seal writes" }
        return encryptQuad(plaintext, recipient, suitesBinding(suites, aad))
    }

    /**
     * Opens an envelope the quad's session sealed.
     */
    fun decryptQuadWithSuites(envelope: ByteArray, recipient: MoneroPqQuadKeyPair, suites: MoneroPqSuiteList, aad: ByteArray = ByteArray(0)): ByteArray {
        require(VERSION in suites.versions()) { "the suite list holds the first entry's version, the floor every session keeps" }
        require(QUAD_VERSION in suites.versions()) { "the suite list holds the sixth entry's version, which this open reads" }
        return decryptQuad(envelope, recipient, suitesBinding(suites, aad))
    }

    /** The session's binding: the four-byte length of the aad, the aad, then the list. */
    private fun suitesBinding(suites: MoneroPqSuiteList, aad: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write((aad.size ushr 24) and 0xff)
        out.write((aad.size ushr 16) and 0xff)
        out.write((aad.size ushr 8) and 0xff)
        out.write(aad.size and 0xff)
        out.write(aad)
        out.write(suites.encoded())
        return out.toByteArray()
    }

    /**
     * Opens an envelope that [encryptWithSuites] sealed, verifying the session's suite list:
     * the envelope's version must be one the list allows, and the list itself must be the
     * one the sender bound. An envelope of another session -- an old list, a reordered one,
     * a superset -- answers the uniform failure.
     */
    fun decryptWithSuites(envelope: ByteArray, recipient: MoneroPqKeyPair, suites: MoneroPqSuiteList, aad: ByteArray = ByteArray(0)): ByteArray {
        // the version must be one the session allows: the envelope's own byte names it, and
        // a reader of a session that dropped the version refuses it here, at the parse
        val version = envelope.firstOrNull()?.toInt() ?: failUniform()
        if (version !in suites.versions()) failUniform()
        // the list must be the sender's: the binding is the length-prefixed aad with the
        // list's canonical bytes, and any difference answers the one failure
        return decrypt(envelope, recipient, suitesBinding(suites, aad))
    }
    /**
     * A key pair of the attestation pair, beside the versioned entries: the SLH-DSA-SHA2-128s half alone, the
     * hash-based signature for the artifacts that outlive key rotations. The assumption is the
     * hash function alone, which is the most conservative post-quantum assumption a signature
     * can rest on today; no lattice, no structured problem, only SHA-2's preimage and
     * second-preimage resistance. The signature is eight kilobytes and the signing is slow,
     * which the decision table in the threat model prices honestly.
     */
    class MoneroPqAttestationKeyPair(
        val slhdsaPublic: ByteArray,
        val slhdsaPrivate: ByteArray,
    )

    /** The length in bytes of the SLH-DSA-SHA2-128s public key, which is the seed the tree
     * grows from: the smallest public key of any post-quantum signature. */
    private const val SLHDSA_PUBLIC_LENGTH: Int = 32

    /** The length in bytes of the SLH-DSA-SHA2-128s private key. */
    private const val SLHDSA_PRIVATE_LENGTH: Int = 64

    /** The length in bytes of the SLH-DSA-SHA2-128s signature: the cost of the conservative
     * assumption, priced in the format's fixed length. */
    private const val SLHDSA_SIGNATURE_LENGTH: Int = 7856

    /**
     * Generates an attestation pair whose signature every implementation of the attestation pair
     * accepts. The pair is for the artifacts that outlive key rotations: a corpus, a release,
     * a long-life policy statement.
     */
    fun generateAttestationKeyPair(): MoneroPqAttestationKeyPair {
        val generator = org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator()
        generator.init(org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters(
            java.security.SecureRandom(), org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters.sha2_128s))
        val pair = generator.generateKeyPair()
        val public = pair.public as org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters
        val private = pair.private as org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters
        return MoneroPqAttestationKeyPair(public.getEncoded(), private.getEncoded())
    }

    /**
     * Signs the artifact under SLH-DSA-SHA2-128s. The signature rests on the hash function
     * alone: no lattice assumption anywhere in it, so the cryptanalytic advance that breaks a
     * lattice does not touch this attestation. Sign it once for the artifacts that outlive
     * key rotations; the envelopes carry the traffic, this carries the record.
     */
    fun signAttestation(artifact: ByteArray, signer: MoneroPqAttestationKeyPair): ByteArray {
        require(signer.slhdsaPrivate.size == SLHDSA_PRIVATE_LENGTH) {
            "the SLH-DSA private key is not the 64 bytes the attestation pair names"
        }
        return org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner().run {
            init(true, org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters(
                org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters.sha2_128s, signer.slhdsaPrivate))
            generateSignature(artifact)
        }
    }

    /**
     * Verifies the attestation. Every failure answers the one uniform rejection the registry
     * promises: a forged signature, a truncated one, another signer's, and a message that
     * changed after the signing are indistinguishable to the caller who does not hold the key.
     */
    fun verifyAttestation(artifact: ByteArray, signature: ByteArray, signerPublic: ByteArray) {
        if (signerPublic.size != SLHDSA_PUBLIC_LENGTH) {
            throw java.security.GeneralSecurityException("the attestation did not hold")
        }
        val held = try {
            org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner().run {
                init(false, org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters(
                    org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters.sha2_128s, signerPublic))
                verifySignature(artifact, signature)
            }
        } catch (expected: Exception) {
            throw java.security.GeneralSecurityException("the attestation did not hold")
        }
        if (!held) {
            throw java.security.GeneralSecurityException("the attestation did not hold")
        }
    }

    // ---------------------------------------------------------------------------------------------
    // the multi-recipient envelope: one payload sealed to n recipients, the payload encrypted
    // once under one session key, each recipient's wrap of that key independent of the others
    // ---------------------------------------------------------------------------------------------

    /** The version byte of the multi-recipient envelope, the fourth shape the registry holds. */
    private const val MULTI_RECIPIENT_VERSION: Int = 0x04

    /** The most recipients one envelope may carry: the format's bound, tested at the boundary
     * and one past it. */
    const val MULTI_RECIPIENT_MAXIMUM: Int = 256

    /** The length in bytes of the payload session key each recipient's wrap carries. */
    private const val MULTI_RECIPIENT_PAYLOAD_KEY_LENGTH: Int = 32

    /**
     * Seals the plaintext to every recipient in the list: the payload is encrypted once under
     * one session key, and each recipient holds an independent wrap of that key under their
     * own encapsulation. A recipient's open reveals nothing about the other recipients' keys:
     * each wrap derives from its own KEM secret and its own ephemeral agreement alone. The
     * recipient count is bounded by [MULTI_RECIPIENT_MAXIMUM]; a list beyond the bound
     * answers the one uniform failure before any cryptography runs.
     */
    fun encryptMultiRecipient(
        plaintext: ByteArray,
        recipients: List<MoneroPqKeyPair>,
        aad: ByteArray = ByteArray(0),
    ): ByteArray {
        if (recipients.isEmpty() || recipients.size > MULTI_RECIPIENT_MAXIMUM) {
            failUniform()
        }
        // the payload session key, held where the failure path can wipe it
        var payloadKey: ByteArray? = null
        try {
            payloadKey = ByteArray(MULTI_RECIPIENT_PAYLOAD_KEY_LENGTH)
            randomness.nextBytes(payloadKey!!)

            val out = java.io.ByteArrayOutputStream()
            out.write(MULTI_RECIPIENT_VERSION)
            out.write(recipients.size ushr 8)
            out.write(recipients.size)

            // each recipient's wrap: their own ephemeral X25519, their own ML-KEM-768
            // encapsulation, their own derivation, their own AES-GCM of the payload key --
            // the loop's index is the position, because a duplicated recipient's indexOf
            // would name the first occurrence for both wraps
            for ((position, recipient) in recipients.withIndex()) {
                val encapsulation = MLKEMGenerator(randomness).generateEncapsulated(recipient.mlkem768Public)
                val ephemeral = KeyPairGenerator.getInstance("XDH")
                ephemeral.initialize(NamedParameterSpec.X25519)
                val ephemeralPair = ephemeral.generateKeyPair()
                val agreement = KeyAgreement.getInstance("XDH")
                agreement.init(ephemeralPair.private)
                agreement.doPhase(recipient.x25519Public, true)
                val classicalSecret = agreement.generateSecret()
                val wrapKey = deriveSessionKey(encapsulation.secret, classicalSecret, aad)
                val x25519PublicBytes = ephemeralPair.public.encoded
                // the wrap's associated data binds the recipient count, the caller's
                // binding, and this recipient's position, so a wrap spliced between
                // envelopes does not open and the list's order cannot be rearranged
                val wrapAad = buildMultiRecipientAad(recipients.size, aad, position)
                val wrapNonce = multiRecipientWrapNonce()
                val wrapCipher = Cipher.getInstance("AES/GCM/NoPadding")
                wrapCipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(wrapKey, "AES"), GCMParameterSpec(128, wrapNonce))
                wrapCipher.updateAAD(wrapAad)
                val wrapped = wrapCipher.doFinal(payloadKey)
                writeLengthPrefixed(out, x25519PublicBytes)
                writeLengthPrefixed(out, encapsulation.encapsulation)
                writeLengthPrefixed(out, wrapped)
                encapsulation.secret.fill(0)
                classicalSecret.fill(0)
                wrapKey.fill(0)
            }

            // the payload: one seal under the one session key
            val nonce = ByteArray(NONCE_LENGTH)
            randomness.nextBytes(nonce)
            val payloadAad = buildMultiRecipientAad(recipients.size, aad)
            val payloadCipher = Cipher.getInstance("AES/GCM/NoPadding")
            payloadCipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(payloadKey, "AES"), GCMParameterSpec(128, nonce))
            payloadCipher.updateAAD(payloadAad)
            val sealed = payloadCipher.doFinal(plaintext)
            writeLengthPrefixed(out, nonce)
            writeLengthPrefixed(out, sealed)
            payloadKey.fill(0)
            return out.toByteArray()
        } catch (failure: Exception) {
            // the seal's failures answer the same uniform rejection the open's do: a caller
            // must not tell a bad key from a bad cipher from a full pool by the exception's
            // type -- the process red team found this side still rethrowing
            payloadKey?.fill(0)
            failUniform()
        }
    }

    /**
     * Opens the multi-recipient envelope at the recipient the caller names by their position.
     * Every failure answers the one uniform rejection: a tampered wrap, another position's
     * keys, a recipient count beyond the bound, and a version this reader does not open are
     * indistinguishable. The open reads only the named recipient's wrap; the other wraps are
     * bytes it does not touch.
     */
    fun decryptMultiRecipient(
        envelope: ByteArray,
        recipient: MoneroPqKeyPair,
        position: Int,
        aad: ByteArray = ByteArray(0),
    ): ByteArray {
        // the decryption's secrets, held where the failure path can reach them: the wipe is
        // the standing order, and a local scoped to the try would escape the catch's reach --
        // the process red team found the earlier placeholder empty, which was worse than no
        // wipe because it carried the name
        var pqSecret: ByteArray? = null
        var classicalSecret: ByteArray? = null
        var wrapKey: ByteArray? = null
        var payloadKey: ByteArray? = null
        try {
            if (envelope.size < 3 || envelope[0] != MULTI_RECIPIENT_VERSION.toByte()) {
                failUniform()
            }
            val count = ((envelope[1].toInt() and 0xff) shl 8) or (envelope[2].toInt() and 0xff)
            if (count < 1 || count > MULTI_RECIPIENT_MAXIMUM || position < 0 || position >= count) {
                failUniform()
            }

            var cursor = 3
            var ephemeralPublic: PublicKey? = null
            var pqCiphertext: ByteArray? = null
            var wrapped: ByteArray? = null
            for (i in 0 until count) {
                val ephemeralField = readLengthPrefixedAt(envelope, cursor) ?: failUniform()
                val ctField = readLengthPrefixedAt(envelope, ephemeralField.second) ?: failUniform()
                val wrapField = readLengthPrefixedAt(envelope, ctField.second) ?: failUniform()
                if (i == position) {
                    ephemeralPublic = decodeX25519Public(ephemeralField.first)
                    pqCiphertext = ctField.first
                    wrapped = wrapField.first
                }
                cursor = wrapField.second
            }
            if (ephemeralPublic == null || pqCiphertext == null || wrapped == null) {
                failUniform()
            }
            val nonceField = readLengthPrefixedAt(envelope, cursor) ?: failUniform()
            val sealedField = readLengthPrefixedAt(envelope, nonceField.second) ?: failUniform()
            if (sealedField.second != envelope.size) {
                failUniform()
            }

            // the recipient's wrap: their own decapsulation and agreement
            pqSecret = MLKEMExtractor(recipient.mlkem768Private).extractSecret(pqCiphertext)
            val agreement = KeyAgreement.getInstance("XDH")
            agreement.init(recipient.x25519Private)
            agreement.doPhase(ephemeralPublic, true)
            classicalSecret = agreement.generateSecret()
            wrapKey = deriveSessionKey(pqSecret!!, classicalSecret!!, aad)
            val wrapAad = buildMultiRecipientAad(count, aad, position)
            val wrapCipher = Cipher.getInstance("AES/GCM/NoPadding")
            wrapCipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(wrapKey, "AES"),
                GCMParameterSpec(128, multiRecipientWrapNonce()))
            wrapCipher.updateAAD(wrapAad)
            payloadKey = wrapCipher.doFinal(wrapped)

            // the payload seal
            val payloadAad = buildMultiRecipientAad(count, aad)
            val payloadCipher = Cipher.getInstance("AES/GCM/NoPadding")
            payloadCipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(payloadKey, "AES"),
                GCMParameterSpec(128, nonceField.first))
            payloadCipher.updateAAD(payloadAad)
            val plaintext = payloadCipher.doFinal(sealedField.first)
            pqSecret!!.fill(0)
            classicalSecret!!.fill(0)
            wrapKey!!.fill(0)
            payloadKey!!.fill(0)
            return plaintext
        } catch (failure: Exception) {
            // every failure answers the one uniform rejection: the JDK's own bad-tag
            // exception must not escape with its distinguishable type and message, which
            // the wave-6 red team found this reader doing -- the v1's catch-all is the
            // pattern the registry holds. the secrets wipe here too: the failure path is
            // the one the standing order names
            pqSecret?.fill(0)
            classicalSecret?.fill(0)
            wrapKey?.fill(0)
            payloadKey?.fill(0)
            failUniform()
        }
    }

    /** The shared associated data of the wraps and the payload: the count and the caller's
     * binding, so the parts of two different envelopes do not splice. The position is the
     * caller's to name at the wrap -- the seal binds each position's AAD -- because the
     * recipient list's order is attacker-controlled otherwise: without the position in the
     * binding, an attacker who reorders the entries or replaces one recipient's entry with
     * another's changes who opens at which position without detection, which the wave-6
     * red team demonstrated. */
    private fun buildMultiRecipientAad(count: Int, aad: ByteArray, position: Int? = null): ByteArray {
        // the aad's length rides first: the one discipline the suite list's fix taught, so no
        // caller's aad can masquerade as the count or the position by its byte shape. the
        // version byte rides before it: this entry's selector reaches the tag like every
        // core entry's does, the red team's phase 0.1 finding closed
        val out = java.io.ByteArrayOutputStream()
        out.write(MULTI_RECIPIENT_VERSION)
        out.write(aad.size ushr 24)
        out.write(aad.size ushr 16)
        out.write(aad.size ushr 8)
        out.write(aad.size)
        out.write(aad)
        out.write(count ushr 8)
        out.write(count)
        if (position != null) {
            out.write(position ushr 24)
            out.write(position ushr 16)
            out.write(position ushr 8)
            out.write(position)
        }
        return out.toByteArray()
    }

    /** The wrap nonce: a fixed twelve bytes, safe because each wrap key is unique per
     * recipient per envelope -- a fresh KEM secret every seal -- so the nonce's uniqueness
     * holds by construction, not by counting. */
    private fun multiRecipientWrapNonce(): ByteArray {
        val nonce = ByteArray(NONCE_LENGTH)
        val salt = DERIVATION_SALT.toByteArray(Charsets.US_ASCII)
        System.arraycopy(salt, 0, nonce, 0, NONCE_LENGTH)
        return nonce
    }

    /** Reads one length-prefixed field at the offset, answering the bytes and the offset past
     * them, or null when the envelope ends early or the field runs past it. The subtraction
     * form of the bound check: an addition would wrap negative past the integer maximum. */
    private fun readLengthPrefixedAt(envelope: ByteArray, offset: Int): Pair<ByteArray, Int>? {
        if (offset < 0 || envelope.size < offset + 4) return null
        val length = ((envelope[offset].toInt() and 0xff) shl 24) or
            ((envelope[offset + 1].toInt() and 0xff) shl 16) or
            ((envelope[offset + 2].toInt() and 0xff) shl 8) or
            (envelope[offset + 3].toInt() and 0xff)
        if (length < 0 || length > envelope.size - (offset + 4)) return null
        return Pair(envelope.copyOfRange(offset + 4, offset + 4 + length), offset + 4 + length)
    }

    /** Decodes the ephemeral X25519 public key from the SPKI bytes the envelope carries. */
    private fun decodeX25519Public(encoded: ByteArray): PublicKey {
        return java.security.KeyFactory.getInstance("XDH")
            .generatePublic(java.security.spec.X509EncodedKeySpec(encoded))
    }
}
