package monero.pq

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.Tag

/**
 * The second registry entry's suite: the authenticated envelope whose hybrid signature names who
 * sealed it. The first entry's properties all hold here -- the round trip, the uniform rejection,
 * the tamper of every field -- and on top of them the authentication's own: the signature that
 * does not hold, the sender's key that is not the one the reader holds, and the inner envelope
 * that no substitution survives.
 */
@Tag("unit")
class MoneroPqAuthenticatedTest {

    @Test
    fun testTheAuthenticatedEnvelopeRoundTrips() {
        val recipient = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        val payload = "the payload that names its sender".toByteArray(Charsets.US_ASCII)
        val aad = "the second entry's binding".toByteArray(Charsets.US_ASCII)

        val envelope = MoneroPq.sealAuthenticated(payload, recipient, sender, aad)
        val opened = MoneroPq.openAuthenticated(envelope, recipient, sender, aad)
        assertContentEquals(payload, opened)

        // the format: the version, then five length-prefixed fields whose sizes the entry fixes
        assertTrue(envelope.size == 1 + 20 + 44 + 1952 + 64 + 3309 + (1 + 16 + 44 + 1088 + 12 + payload.size + 16))
    }

    @Test
    fun testEveryFieldTamperAnswersTheUniformFailure() {
        val recipient = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        val payload = ByteArray(64) { it.toByte() }
        val aad = "the tamper of the second entry".toByteArray(Charsets.US_ASCII)
        val envelope = MoneroPq.sealAuthenticated(payload, recipient, sender, aad)

        // a byte of every field: the version, the Ed25519 public key, the ML-DSA public key, the
        // Ed25519 signature, the ML-DSA signature, the inner envelope's own fields
        val edPublicOffset = 1 + 4 + 8
        val mldsaPublicOffset = 1 + 4 + 44 + 4 + 700
        val edSignatureOffset = 1 + 4 + 44 + 4 + 1952 + 4 + 10
        val mldsaSignatureOffset = 1 + 4 + 44 + 4 + 1952 + 4 + 64 + 4 + 1500
        val innerOffset = 1 + 4 + 44 + 4 + 1952 + 4 + 64 + 4 + 3309 + 4 + 50
        for (index in intArrayOf(0, edPublicOffset, mldsaPublicOffset, edSignatureOffset, mldsaSignatureOffset, innerOffset, envelope.size - 1)) {
            val tampered = envelope.copyOf().also { it[index] = (it[index] + 1).toByte() }
            assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.openAuthenticated(tampered, recipient, sender, aad) }
        }
    }

    @Test
    fun testTheSignatureOfAnotherSenderDoesNotOpen() {
        val recipient = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        val other = MoneroPq.generateSigningKeyPair()
        val payload = "the payload of the honest sender".toByteArray(Charsets.US_ASCII)
        val envelope = MoneroPq.sealAuthenticated(payload, recipient, sender)

        // the reader who holds another sender's keys rejects: the envelope names the signer
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.openAuthenticated(envelope, recipient, other) }

        // and the envelope cannot be re-signed in the other's name: the transcript binds the
        // inner envelope, so a forged wrapper over the honest inner envelope fails too. both
        // wrappers name their fields in the same sizes, so the inner field of each begins at the
        // same offset: the version, the two public keys, the two signatures
        val innerFieldStart = 1 + 4 + 44 + 4 + 1952 + 4 + 64 + 4 + 3309
        val honestInnerField = envelope.copyOfRange(innerFieldStart, envelope.size)
        val forged = MoneroPq.sealAuthenticated(ByteArray(8), recipient, other)
        val forgedWithHonestInner = forged.copyOfRange(0, innerFieldStart) + honestInnerField
        // the honest inner envelope under the forged signature: the transcript differs, so the
        // signature does not hold
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.openAuthenticated(forgedWithHonestInner, recipient, other) }
    }

    @Test
    fun resealToAnotherKeyFails() {
        // the attacker who holds their own recipient pair cannot relay an honest sender's
        // envelope to their own key: the signature covers the inner envelope whole, and the
        // inner envelope sealed to another recipient is a different transcript
        val honestRecipient = MoneroPq.generateKeyPair()
        val attackerRecipient = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        val payload = "the payload the attacker wants to relay".toByteArray(Charsets.US_ASCII)

        val envelope = MoneroPq.sealAuthenticated(payload, honestRecipient, sender)
        // the attacker's re-seal of the same payload in the sender's name: they cannot sign it
        val resealed = MoneroPq.sealAuthenticated(payload, attackerRecipient, sender)
        // the honest envelope opens under the honest recipient only
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.openAuthenticated(envelope, attackerRecipient, sender) }
        assertContentEquals(payload, MoneroPq.openAuthenticated(envelope, honestRecipient, sender))
        // the attacker's re-seal, which the test built with the sender's key pair that a real
        // attacker does not hold, verifies under the sender and opens under the attacker's
        // recipient alone: the signature follows the transcript, and the inner envelope follows
        // the recipient it was sealed to, which no rewrap moves
        assertContentEquals(payload, MoneroPq.openAuthenticated(resealed, attackerRecipient, sender))
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.openAuthenticated(resealed, honestRecipient, sender) }
    }

    @Test
    fun noHalfSignatureOpens() {
        // the order's own name for this proof: a reader that accepts under one half alone
        // is a bug. the seal signs the transcript with both halves; this test replaces the
        // ML-DSA half with a signature from another key over the same transcript, so the
        // Ed25519 half alone still verifies and the hybrid must still refuse
        val recipient = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        val other = MoneroPq.generateSigningKeyPair()
        val payload = "the payload of the half-signature test".toByteArray(Charsets.US_ASCII)
        val aad = "the half-signature binding".toByteArray(Charsets.US_ASCII)
        val envelope = MoneroPq.sealAuthenticated(payload, recipient, sender, aad)

        // the other sender signs the same transcript with their ML-DSA half
        val inner = extractInnerEnvelope(envelope)
        val transcript = buildTheTranscript(sender.ed25519Public, sender.mldsa65Public, inner)
        val otherMldsa = org.bouncycastle.pqc.crypto.mldsa.MLDSASigner().run {
            init(true, decodeTheMldsaPrivate(other.mldsa65Private))
            update(transcript, 0, transcript.size)
            generateSignature()
        }

        // the envelope with the Ed25519 half of the sender and the ML-DSA half of the other
        // key: one half verifies alone, the pair does not, and the reader refuses
        val chimera = replaceMldsaSignature(envelope, otherMldsa)
        org.junit.jupiter.api.Assertions.assertEquals("the envelope did not open",
            kotlin.test.assertFailsWith<java.security.GeneralSecurityException> {
                MoneroPq.openAuthenticated(chimera, recipient, sender, aad)
            }.message)
    }

    /** one field's length at the offset, the four big-endian bytes */
    private fun fieldLengthAt(envelope: ByteArray, offset: Int): Int =
        ((envelope[offset].toInt() and 0xff) shl 24) or
            ((envelope[offset + 1].toInt() and 0xff) shl 16) or
            ((envelope[offset + 2].toInt() and 0xff) shl 8) or
            (envelope[offset + 3].toInt() and 0xff)

    /** one field's bytes at the offset, and the offset past it */
    private fun fieldAt(envelope: ByteArray, offset: Int): Pair<ByteArray, Int> {
        val length = fieldLengthAt(envelope, offset)
        return Pair(envelope.copyOfRange(offset + 4, offset + 4 + length), offset + 4 + length)
    }

    /** the v2 frame's five fields: the ed public, the mldsa public, the ed signature, the
     * mldsa signature, the inner v1 envelope */
    private fun v2Fields(envelope: ByteArray): List<ByteArray> {
        var cursor = 1
        val fields = mutableListOf<ByteArray>()
        for (i in 0 until 5) {
            val (field, next) = fieldAt(envelope, cursor)
            fields.add(field)
            cursor = next
        }
        return fields
    }

    /** the inner v1 envelope, the fifth field */
    private fun extractInnerEnvelope(envelope: ByteArray): ByteArray = v2Fields(envelope)[4]

    /** the transcript's derivation, the lib's own rule mirrored for the test */
    private fun buildTheTranscript(edPublic: ByteArray, mldsaPublic: ByteArray, inner: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write(0x02)
        for (field in listOf(edPublic, mldsaPublic, inner)) {
            out.write(field.size ushr 24); out.write(field.size ushr 16)
            out.write(field.size ushr 8); out.write(field.size)
            out.write(field)
        }
        return out.toByteArray()
    }

    /** the BC ML-DSA private key from the raw seed the signing pair holds */
    private fun decodeTheMldsaPrivate(raw: ByteArray):
        org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters =
        org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters.ml_dsa_65.let {
            org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters(it, raw)
        }

    /** rebuilds the envelope with the swapped ML-DSA signature: the same five fields, the
     * fourth replaced */
    private fun replaceMldsaSignature(envelope: ByteArray, replacement: ByteArray): ByteArray {
        val fields = v2Fields(envelope)
        val out = java.io.ByteArrayOutputStream()
        out.write(0x02)
        for (field in listOf(fields[0], fields[1], fields[2], replacement, fields[4])) {
            out.write(field.size ushr 24); out.write(field.size ushr 16)
            out.write(field.size ushr 8); out.write(field.size)
            out.write(field)
        }
        return out.toByteArray()
    }

    fun testTheAssociatedDataBindsTheSecondEntry() {
        val recipient = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        val payload = ByteArray(16) { (it * 3).toByte() }
        val aad = "the binding".toByteArray(Charsets.US_ASCII)
        val envelope = MoneroPq.sealAuthenticated(payload, recipient, sender, aad)

        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.openAuthenticated(envelope, recipient, sender, "the other binding".toByteArray()) }
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.openAuthenticated(envelope, recipient, sender) }
        assertContentEquals(payload, MoneroPq.openAuthenticated(envelope, recipient, sender, aad))
    }

    @Test
    fun testTheVersionOneEnvelopeDoesNotAnswerTheSecondReader() {
        val recipient = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        val envelope = MoneroPq.encrypt(ByteArray(8), recipient)
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.openAuthenticated(envelope, recipient, sender) }
        // and the second entry's envelope does not answer the first reader
        val authenticated = MoneroPq.sealAuthenticated(ByteArray(8), recipient, sender)
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decrypt(authenticated, recipient) }
    }

    @Test
    fun testTheWrongRecipientDoesNotOpenTheSecondEntry() {
        val recipient = MoneroPq.generateKeyPair()
        val other = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        val envelope = MoneroPq.sealAuthenticated(ByteArray(8), recipient, sender)
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.openAuthenticated(envelope, other, sender) }
    }
}
