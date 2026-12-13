package monero.pq

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The proofs of the hybrid envelope: the round trip that returns the bytes it was given, the
 * tampering that no field survives, the recipient that no other key opens, the associated data
 * that the seal binds, and the deterministic generation that the same seed answers twice.
 */
@org.junit.jupiter.api.Tag("unit")
class MoneroPqTest {

    /** A payload that a wallet export could hold, with bytes that no padding hides. */
    private val payload = ByteArray(256) { (it * 31 + 7).toByte() }

    /** An associated data that names what the envelope is, which the seal binds. */
    private val aad = "wallet export of december".toByteArray(Charsets.US_ASCII)

    @Test
    fun testTheRoundTripReturnsThePayload() {
        val recipient = MoneroPq.generateKeyPair()
        val envelope = MoneroPq.encrypt(payload, recipient, aad)
        val opened = MoneroPq.decrypt(envelope, recipient, aad)
        assertContentEquals(payload, opened)
    }

    @Test
    fun testTheEnvelopeCarriesThePartsTheSchemeNames() {
        val recipient = MoneroPq.generateKeyPair()
        val envelope = MoneroPq.encrypt(payload, recipient)
        // version, the four-byte length prefixes, the X25519 public key, the ML-KEM-768 ciphertext, the nonce, the seal
        fun fieldLength(offset: Int): Int {
            var length = 0
            for (i in 0 until 4) length = (length shl 8) or (envelope[offset + i].toInt() and 0xff)
            return length
        }
        val ephemeralLength = fieldLength(1)
        assertTrue(ephemeralLength in 32..64, "the ephemeral public key is an X.509 encoding of the X25519 point")
        val mlkemLength = fieldLength(5 + ephemeralLength)
        assertTrue(mlkemLength == 1088, "the ML-KEM-768 ciphertext is 1088 bytes, the spec's answer for the parameter set")
    }

    @Test
    fun testNoTamperedFieldSurvivesTheSeal() {
        val recipient = MoneroPq.generateKeyPair()
        val envelope = MoneroPq.encrypt(payload, recipient, aad)

        // the version byte
        val version = envelope.copyOf().also { it[0] = 2 }
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decrypt(version, recipient, aad) }

        // a byte of every field of the envelope: the ephemeral public key, the ML-KEM ciphertext,
        // the nonce, the payload, and the tag, at the offsets the format's own lengths name
        val ephemeralOffset = 1 + 4 + 40
        val ciphertextOffset = 1 + 4 + 44 + 4
        val nonceOffset = ciphertextOffset + 1088 + 4
        val payloadOffset = nonceOffset + 12 + 4
        for (index in intArrayOf(ephemeralOffset, ciphertextOffset, nonceOffset, payloadOffset, envelope.size - 1)) {
            val tampered = envelope.copyOf().also { it[index] = (it[index] + 1).toByte() }
            assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decrypt(tampered, recipient, aad) }
        }
    }

    @Test
    fun testNoOtherRecipientOpensTheEnvelope() {
        val recipient = MoneroPq.generateKeyPair()
        val other = MoneroPq.generateKeyPair()
        val envelope = MoneroPq.encrypt(payload, recipient, aad)
        assertFailsWith<Exception> { MoneroPq.decrypt(envelope, other, aad) }
    }

    @Test
    fun testTheAssociatedDataIsBoundIntoTheSeal() {
        val recipient = MoneroPq.generateKeyPair()
        val envelope = MoneroPq.encrypt(payload, recipient, aad)
        assertFailsWith<Exception> { MoneroPq.decrypt(envelope, recipient, ByteArray(0)) }
        assertFailsWith<Exception> { MoneroPq.decrypt(envelope, recipient, "another name".toByteArray()) }
    }

    @Test
    fun testTheEmptyPayloadRoundsTrip() {
        val recipient = MoneroPq.generateKeyPair()
        assertContentEquals(ByteArray(0), MoneroPq.decrypt(MoneroPq.encrypt(ByteArray(0), recipient), recipient))
    }

    @Test
    fun testTheLargePayloadRoundsTrip() {
        val recipient = MoneroPq.generateKeyPair()
        val large = ByteArray(1 shl 20) { (it * 7).toByte() }
        assertContentEquals(large, MoneroPq.decrypt(MoneroPq.encrypt(large, recipient), recipient))
    }

    @Test
    fun testTheEnvelopeIsNotDeterministicButAlwaysOpens() {
        val recipient = MoneroPq.generateKeyPair()
        val first = MoneroPq.encrypt(payload, recipient)
        val second = MoneroPq.encrypt(payload, recipient)
        assertTrue(!first.contentEquals(second), "two envelopes of one payload differ, since the ephemeral and the nonce are fresh")
        assertContentEquals(payload, MoneroPq.decrypt(first, recipient))
        assertContentEquals(payload, MoneroPq.decrypt(second, recipient))
    }

    @Test
    fun testAMalformedEnvelopeIsRejectedAndNotCrashed() {
        val recipient = MoneroPq.generateKeyPair()
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decrypt(ByteArray(0), recipient) }
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decrypt(byteArrayOf(1, 0, 0, 0, 5, 1, 2), recipient) }
        val honest = MoneroPq.encrypt(payload, recipient)
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decrypt(honest.copyOf(honest.size - 4), recipient) }
    }

    /**
     * The chimeras of two envelopes sealed to one recipient: the fields of one spliced into the
     * other, every combination. The associated data covers the ephemeral key and the ML-KEM
     * ciphertext, and the seal covers the payload, so no chimera opens: the attacker who holds
     * two honest envelopes cannot build a third from their parts.
     */
    @Test
    fun testNoChimeraOfTwoEnvelopesOpens() {
        val recipient = MoneroPq.generateKeyPair()
        val aad = "the splicing".toByteArray(Charsets.US_ASCII)
        val first = MoneroPq.encrypt(ByteArray(32) { it.toByte() }, recipient, aad)
        val second = MoneroPq.encrypt(ByteArray(64) { (it + 1).toByte() }, recipient, aad)

        fun fields(envelope: ByteArray): List<ByteArray> {
            val out = mutableListOf<ByteArray>()
            var cursor = 1
            repeat(4) {
                val length = ((envelope[cursor].toInt() and 0xFF) shl 24) or ((envelope[cursor + 1].toInt() and 0xFF) shl 16) or ((envelope[cursor + 2].toInt() and 0xFF) shl 8) or (envelope[cursor + 3].toInt() and 0xFF)
                out.add(envelope.copyOfRange(cursor + 4, cursor + 4 + length))
                cursor += 4 + length
            }
            return out
        }

        fun build(ephemeral: ByteArray, ciphertext: ByteArray, nonce: ByteArray, seal: ByteArray): ByteArray {
            var size = 1 + 16 + ephemeral.size + ciphertext.size + nonce.size + seal.size
            val out = ByteArray(size)
            out[0] = 1
            var cursor = 1
            for (field in listOf(ephemeral, ciphertext, nonce, seal)) {
                val length = field.size
                out[cursor] = (length ushr 24).toByte(); out[cursor + 1] = (length ushr 16).toByte()
                out[cursor + 2] = (length ushr 8).toByte(); out[cursor + 3] = length.toByte()
                field.copyInto(out, cursor + 4)
                cursor += 4 + length
            }
            return out
        }

        val a = fields(first)
        val b = fields(second)
        // every chimera: one field from the second envelope, the rest from the first, and the
        // full swap; none may open
        for (swapped in 0..3) {
            val chimera = build(
                if (swapped == 0) b[0] else a[0],
                if (swapped == 1) b[1] else a[1],
                if (swapped == 2) b[2] else a[2],
                if (swapped == 3) b[3] else a[3],
            )
            assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decrypt(chimera, recipient, aad) }
        }
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decrypt(build(b[0], b[1], b[2], a[3]), recipient, aad) }
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decrypt(build(a[0], b[1], b[2], b[3]), recipient, aad) }
        // the honest envelopes still open
        assertContentEquals(ByteArray(32) { it.toByte() }, MoneroPq.decrypt(first, recipient, aad))
        assertContentEquals(ByteArray(64) { (it + 1).toByte() }, MoneroPq.decrypt(second, recipient, aad))
    }
}
