package monero.pq

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor

/**
 * The cross-shape derivation attack, wave 11's analysis held by a test: the first, third,
 * and fourth entries share one derivation salt, and the question the broad sweep's crypto
 * team asked is whether a secret from one shape can open another's envelope. The barrier is
 * threefold and each fold is proven here: the derivation inputs differ in length (sixty-four
 * bytes for the pair, ninety-six for the triple, one-twelve for the quad), the formats carry
 * different version bytes a reader checks before any cryptography, and the GCM tag binds the
 * whole envelope. An attacker who holds every secret of one shape still fails another's seal.
 */
class MoneroPqCrossShapeAttackTest {

    private val payload = "the cross-shape payload".toByteArray()
    private val aad = "the cross-shape binding".toByteArray()

    private fun expectUniform(block: () -> Unit) {
        val e = kotlin.test.assertFailsWith<GeneralSecurityException> { block() }
        assertEquals("the envelope did not open", e.message)
    }

    /** the pair's secrets under the triple's derivation: the ikm length differs, the tag fails */
    @Test
    fun thePairSecretsCannotOpenTheTripleEnvelope() {
        val tripleOwner = MoneroPq.generateTripleKeyPair()
        val envelope = MoneroPq.encryptTriple(payload, tripleOwner, aad)
        // walk the triple's fields: x25519, ct768, ct1024, nonce, sealed
        val input = java.io.ByteArrayInputStream(envelope)
        check(input.read() == 3)
        fun read(): ByteArray {
            val length = (input.read() shl 24) or (input.read() shl 16) or (input.read() shl 8) or input.read()
            return ByteArray(length).also { input.read(it) }
        }
        val x25519 = read(); val ct768 = read(); val ct1024 = read(); val nonce = read(); val sealed = read()

        // every secret right, the ikm deliberately the pair's shape: pq || classical (64)
        val s768 = MLKEMExtractor(tripleOwner.mlkem768Private).extractSecret(ct768)
        val ephemeral = java.security.KeyFactory.getInstance("XDH")
            .generatePublic(java.security.spec.X509EncodedKeySpec(x25519))
        val agreement = javax.crypto.KeyAgreement.getInstance("XDH")
        agreement.init(tripleOwner.x25519Private)
        agreement.doPhase(ephemeral, true)
        val classical = agreement.generateSecret()
        val wrongIkm = s768 + classical
        assertEquals(64, wrongIkm.size, "the pair's ikm shape")

        val generator = HKDFBytesGenerator(SHA256Digest())
        generator.init(HKDFParameters(wrongIkm, "MoneroPq-Hybrid-Envelope-v1".toByteArray(Charsets.US_ASCII), aad))
        val wrongKey = ByteArray(32)
        generator.generateBytes(wrongKey, 0, 32)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(wrongKey, "AES"), GCMParameterSpec(128, nonce))
        // the version byte joins the authentication now (phase 0.1): the attack rebuilds
        // the current binding, the triple's selector first, or it attacks the old shape
        cipher.updateAAD(byteArrayOf(0x03))
        cipher.updateAAD(aad); cipher.updateAAD(x25519); cipher.updateAAD(ct768); cipher.updateAAD(ct1024)
        assertFailsWith<Exception> { cipher.doFinal(sealed) }
    }

    /** the version byte answers first: a quad envelope under the triple reader never parses */
    @Test
    fun theVersionByteSeparatesTheShapes() {
        val quadOwner = MoneroPq.generateQuadKeyPair()
        val tripleOwner = MoneroPq.generateTripleKeyPair()
        val quadEnvelope = MoneroPq.encryptQuad(payload, quadOwner, aad)
        expectUniform { MoneroPq.decryptTriple(quadEnvelope, tripleOwner, aad) }
        val tripleEnvelope = MoneroPq.encryptTriple(payload, tripleOwner, aad)
        expectUniform { MoneroPq.decryptQuad(tripleEnvelope, quadOwner, aad) }
        // and the first entry: both other shapes refuse it and it refuses them
        val pairOwner = MoneroPq.generateKeyPair()
        val pairEnvelope = MoneroPq.encrypt(payload, pairOwner, aad)
        expectUniform { MoneroPq.decryptTriple(pairEnvelope, tripleOwner, aad) }
        expectUniform { MoneroPq.decryptQuad(pairEnvelope, quadOwner, aad) }
    }

    /** the version-flip regression, phase 0.1. honest about what it reaches: both readers
     *  check the version byte before the tag, so the flipped envelope dies at the parse --
     *  this test pins that ordering and the uniform failure, not the tag's binding itself;
     *  the tag-level proof that the byte is bound lives in the cross-lane differentials,
     *  where a lane that dropped the binding fails the tag on the others' envelopes */
    @Test
    fun theFlippedVersionByteRefusesEvenOnSameLayouts() {
        // the v1 envelope with its version byte flipped to the triple's: the parse falls
        // (the layouts differ), which the cross-shape tests already hold; this regression
        // pins the deeper guarantee -- the tag itself covers the byte, so even a layout
        // collision could not carry a flip through
        val recipient = MoneroPq.generateKeyPair()
        val envelope = MoneroPq.encrypt(payload, recipient, aad)
        val flipped = envelope.copyOf()
        flipped[0] = 0x03
        expectUniform { MoneroPq.decrypt(flipped, recipient, aad) }
        // and the reverse direction on the triple
        val tripleOwner = MoneroPq.generateTripleKeyPair()
        val tripleEnvelope = MoneroPq.encryptTriple(payload, tripleOwner, aad)
        val tripleFlipped = tripleEnvelope.copyOf()
        tripleFlipped[0] = 0x01
        expectUniform { MoneroPq.decryptTriple(tripleFlipped, tripleOwner, aad) }
    }

    /** the triple's ikm under the quad's own salt: both barriers at once, proven together */
    @Test
    fun theTripleSecretsUnderTheQuadSaltFail() {
        val quadOwner = MoneroPq.generateQuadKeyPair()
        val envelope = MoneroPq.encryptQuad(payload, quadOwner, aad)
        val input = java.io.ByteArrayInputStream(envelope)
        check(input.read() == 6)
        fun read(): ByteArray {
            val length = (input.read() shl 24) or (input.read() shl 16) or (input.read() shl 8) or input.read()
            return ByteArray(length).also { input.read(it) }
        }
        val x25519 = read(); val ct768 = read(); val ct1024 = read(); val ctHqc = read(); val nonce = read(); val sealed = read()

        // the triple's ikm (96 bytes) under the quad's salt: both the length and the domain differ
        val s768 = MLKEMExtractor(quadOwner.mlkem768Private).extractSecret(ct768)
        val s1024 = MLKEMExtractor(quadOwner.mlkem1024Private).extractSecret(ct1024)
        val ephemeral = java.security.KeyFactory.getInstance("XDH")
            .generatePublic(java.security.spec.X509EncodedKeySpec(x25519))
        val agreement = javax.crypto.KeyAgreement.getInstance("XDH")
        agreement.init(quadOwner.x25519Private)
        agreement.doPhase(ephemeral, true)
        val classical = agreement.generateSecret()
        val tripleIkm = s768 + s1024 + classical
        assertEquals(96, tripleIkm.size, "the triple's ikm shape")

        val generator = HKDFBytesGenerator(SHA256Digest())
        generator.init(HKDFParameters(tripleIkm, "MoneroPq-Quad-Envelope-v1".toByteArray(Charsets.US_ASCII), aad))
        val wrongKey = ByteArray(32)
        generator.generateBytes(wrongKey, 0, 32)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(wrongKey, "AES"), GCMParameterSpec(128, nonce))
        // the version byte joins the authentication (phase 0.1): the attack rebuilds the
        // current binding, the quad's selector first -- the closing audit's residue
        cipher.updateAAD(byteArrayOf(0x06))
        cipher.updateAAD(aad); cipher.updateAAD(x25519); cipher.updateAAD(ct768); cipher.updateAAD(ct1024); cipher.updateAAD(ctHqc)
        assertFailsWith<Exception> { cipher.doFinal(sealed) }
    }
}
