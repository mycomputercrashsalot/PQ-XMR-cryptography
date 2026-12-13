package monero.pq

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Tag

/**
 * The third registry entry's suite: the three-way combiner whose envelope survives any two
 * assumptions falling. The first entry's properties all hold -- the round trip, the uniform
 * rejection, the tamper of every field -- and on top of them the combiner's own: the
 * cross-parameter chimeras that no splice of the 768 and the 1024 survives, the version
 * boundaries that no reader of another entry crosses, and the key lengths that the format
 * fixes for all three halves.
 */
@Tag("unit")
class MoneroPqTripleTest {

    @Test
    fun testTheTripleEnvelopeRoundTrips() {
        val recipient = MoneroPq.generateTripleKeyPair()
        val payload = "the payload of the three-way combiner".toByteArray(Charsets.US_ASCII)
        val aad = "the third entry's binding".toByteArray(Charsets.US_ASCII)

        val envelope = MoneroPq.encryptTriple(payload, recipient, aad)
        val opened = MoneroPq.decryptTriple(envelope, recipient, aad)
        assertContentEquals(payload, opened)

        // the format: the version, then five length-prefixed fields whose sizes the entry fixes:
        // the 44 of the X25519, the 1088 of the 768, the 1568 of the 1024, the 12, the seal
        assertEquals(1 + 20 + 44 + 1088 + 1568 + 12 + payload.size + 16, envelope.size)
    }

    @Test
    fun testEveryFieldTamperAnswersTheUniformFailure() {
        val recipient = MoneroPq.generateTripleKeyPair()
        val payload = ByteArray(96) { it.toByte() }
        val aad = "the tamper of the third entry".toByteArray(Charsets.US_ASCII)
        val envelope = MoneroPq.encryptTriple(payload, recipient, aad)

        // a byte of every field: the version, the ephemeral key, the 768 ciphertext, the 1024
        // ciphertext, the nonce, the payload, the tag
        val ephemeralOffset = 1 + 4 + 40
        val ct768Offset = 1 + 4 + 44 + 4
        val ct1024Offset = ct768Offset + 1088 + 4
        val nonceOffset = ct1024Offset + 1568 + 4
        val payloadOffset = nonceOffset + 12 + 4
        for (index in intArrayOf(0, ephemeralOffset, ct768Offset, ct1024Offset, nonceOffset, payloadOffset, envelope.size - 1)) {
            val tampered = envelope.copyOf().also { it[index] = (it[index] + 1).toByte() }
            assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decryptTriple(tampered, recipient, aad) }
        }
    }

    @Test
    fun testNoCrossParameterChimeraOpens() {
        // the 768 ciphertext of one envelope spliced into the 1024's place, and back: the field
        // lengths differ (1088 against 1568) so the parse catches most of it, but the chimeras
        // built of honest lengths -- two envelopes of the same entry, one field swapped -- pin
        // that the associated data binds both ciphertexts and no splice survives
        val recipient = MoneroPq.generateTripleKeyPair()
        val aad = "the chimera's binding".toByteArray(Charsets.US_ASCII)
        val first = MoneroPq.encryptTriple(ByteArray(32) { it.toByte() }, recipient, aad)
        val second = MoneroPq.encryptTriple(ByteArray(64) { (it + 1).toByte() }, recipient, aad)

        fun fields(envelope: ByteArray): List<ByteArray> {
            val out = mutableListOf<ByteArray>()
            var cursor = 1
            repeat(5) {
                var length = 0
                for (shift in intArrayOf(24, 16, 8, 0)) length = length or ((envelope[cursor++].toInt() and 0xFF) shl shift)
                out.add(envelope.copyOfRange(cursor, cursor + length))
                cursor += length
            }
            return out
        }

        val a = fields(first)
        val b = fields(second)
        fun build(x25519: ByteArray, ct768: ByteArray, ct1024: ByteArray, nonce: ByteArray, seal: ByteArray): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            out.write(3)
            for (field in listOf(x25519, ct768, ct1024, nonce, seal)) {
                val length = field.size
                out.write(length ushr 24); out.write(length ushr 16); out.write(length ushr 8); out.write(length)
                out.write(field)
            }
            return out.toByteArray()
        }

        // every single-field swap between two honest envelopes of the same entry
        for (swapped in 0..4) {
            val chimera = build(
                if (swapped == 0) b[0] else a[0],
                if (swapped == 1) b[1] else a[1],
                if (swapped == 2) b[2] else a[2],
                if (swapped == 3) b[3] else a[3],
                if (swapped == 4) b[4] else a[4],
            )
            assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decryptTriple(chimera, recipient, aad) }
        }
        // the honest envelopes still open
        assertContentEquals(ByteArray(32) { it.toByte() }, MoneroPq.decryptTriple(first, recipient, aad))
        assertContentEquals(ByteArray(64) { (it + 1).toByte() }, MoneroPq.decryptTriple(second, recipient, aad))
    }

    @Test
    fun testTheVersionBoundariesHold() {
        val tripleRecipient = MoneroPq.generateTripleKeyPair()
        val recipient = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()

        // the third entry's envelope answers no reader of the first or the second
        val triple = MoneroPq.encryptTriple(ByteArray(8), tripleRecipient)
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decrypt(triple, recipient) }
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.openAuthenticated(triple, recipient, sender) }

        // and the first and second entries' envelopes answer no reader of the third
        val first = MoneroPq.encrypt(ByteArray(8), recipient)
        val second = MoneroPq.sealAuthenticated(ByteArray(8), recipient, sender)
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decryptTriple(first, tripleRecipient) }
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decryptTriple(second, tripleRecipient) }
    }

    @Test
    fun testTheAssociatedDataBindsTheThirdEntry() {
        val recipient = MoneroPq.generateTripleKeyPair()
        val payload = ByteArray(24) { (it * 5).toByte() }
        val aad = "the binding of the three".toByteArray(Charsets.US_ASCII)
        val envelope = MoneroPq.encryptTriple(payload, recipient, aad)

        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decryptTriple(envelope, recipient, "another binding".toByteArray()) }
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decryptTriple(envelope, recipient) }
        assertContentEquals(payload, MoneroPq.decryptTriple(envelope, recipient, aad))
    }

    @Test
    fun testTheWrongRecipientDoesNotOpenTheThirdEntry() {
        val recipient = MoneroPq.generateTripleKeyPair()
        val other = MoneroPq.generateTripleKeyPair()
        val envelope = MoneroPq.encryptTriple(ByteArray(8), recipient)
        assertFailsWith<java.security.GeneralSecurityException> { MoneroPq.decryptTriple(envelope, other) }
    }

    @Test
    fun testTheCostsOfTheEntriesAreMeasured() {
        // the timing table of the registry: the seal and the open of each entry on this machine,
        // so the caller who chooses between 768 and 1024 chooses with numbers
        val recipient768 = MoneroPq.generateKeyPair()
        val recipientTriple = MoneroPq.generateTripleKeyPair()
        val payload = ByteArray(1024) { it.toByte() }
        val aad = "the timing".toByteArray(Charsets.US_ASCII)
        val rounds = 20

        // the warmup, then the measured rounds
        repeat(5) { MoneroPq.encrypt(payload, recipient768, aad) }
        repeat(5) { MoneroPq.encryptTriple(payload, recipientTriple, aad) }

        var firstSeal = 0L
        var firstOpen = 0L
        var thirdSeal = 0L
        var thirdOpen = 0L
        repeat(rounds) {
            var started = System.nanoTime()
            val first = MoneroPq.encrypt(payload, recipient768, aad)
            firstSeal += System.nanoTime() - started
            started = System.nanoTime()
            MoneroPq.decrypt(first, recipient768, aad)
            firstOpen += System.nanoTime() - started

            started = System.nanoTime()
            val third = MoneroPq.encryptTriple(payload, recipientTriple, aad)
            thirdSeal += System.nanoTime() - started
            started = System.nanoTime()
            MoneroPq.decryptTriple(third, recipientTriple, aad)
            thirdOpen += System.nanoTime() - started
        }
        val firstSealMicros = firstSeal / rounds / 1000
        val firstOpenMicros = firstOpen / rounds / 1000
        val thirdSealMicros = thirdSeal / rounds / 1000
        val thirdOpenMicros = thirdOpen / rounds / 1000
        println("the timing table of the registry, $rounds rounds, a ${payload.size} byte payload:")
        println("  the first entry (X25519 + ML-KEM-768):  seal ${firstSealMicros} us, open ${firstOpenMicros} us")
        println("  the third entry (X25519 + 768 + 1024):  seal ${thirdSealMicros} us, open ${thirdOpenMicros} us")
        println("  the ratio: seal ${thirdSealMicros.toDouble() / firstSealMicros}, open ${thirdOpenMicros.toDouble() / firstOpenMicros}")
        // the entry exists and round trips, which is the assertion; the table is the receipt
        assertTrue(thirdSealMicros > 0 && thirdOpenMicros > 0)
    }
}
