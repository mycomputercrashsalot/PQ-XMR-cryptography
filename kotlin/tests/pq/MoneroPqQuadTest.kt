package monero.pq

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import java.security.GeneralSecurityException

/**
 * The tests of the sixth registry entry, the four-way combiner: both lattice legs, the
 * code-based leg, and the classical leg poured into one derivation whose salt names this
 * entry alone. The cross-family chimeras are the entry's own: a code-based ciphertext not
 * sealed to the key refuses the envelope, and a lattice ciphertext in the code-based field
 * never parses.
 */
class MoneroPqQuadTest {

    private fun expectUniform(block: () -> Unit) {
        val e = kotlin.test.assertFailsWith<GeneralSecurityException> { block() }
        assertEquals("the envelope did not open", e.message)
    }

    private val payload = "the payload of the four-way combiner".toByteArray()
    private val aad = "the quad binding".toByteArray()

    private fun quadPair(): MoneroPq.MoneroPqQuadKeyPair = MoneroPq.generateQuadKeyPair()

    @Test
    fun theRoundTripAnswersThePayload() {
        val recipient = quadPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient, aad)
        val opened = MoneroPq.decryptQuad(envelope, recipient, aad)
        assertEquals(payload.toList(), opened.toList())
        assertEquals(payload.size, opened.size)
    }

    @Test
    fun theEmptyAadRoundTrip() {
        val recipient = quadPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient)
        val opened = MoneroPq.decryptQuad(envelope, recipient)
        assertEquals(payload.size, opened.size)
    }

    @Test
    fun theEnvelopeCarriesTheVersionByte() {
        val recipient = quadPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient, aad)
        assertEquals(6, envelope[0].toInt() and 0xff)
    }

    @Test
    fun theEnvelopeAnswersTheCost() {
        // the cost receipt the plan names: the four-way envelope's size, measured not guessed
        val recipient = quadPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient, aad)
        // version 1 + four length prefixes (20) + x25519 44 + ct768 1088 + ct1024 1568 +
        // hqc 4433 + nonce 12 + the sealed payload (the plaintext + the 16-byte gcm tag)
        val expected = 1 + 4 * 6 + 44 + 1088 + 1568 + 4433 + 12 + payload.size + 16
        assertEquals(expected, envelope.size, "the four-way envelope's cost, measured")
    }

    @Test
    fun differentAadRefuses() {
        val recipient = quadPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient, aad)
        expectUniform { MoneroPq.decryptQuad(envelope, recipient, "the wrong binding".toByteArray()) }
    }

    @Test
    fun anotherRecipientsQuadKeyRefuses() {
        val recipient = quadPair()
        val other = quadPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient, aad)
        expectUniform { MoneroPq.decryptQuad(envelope, other, aad) }
    }

    @Test
    fun aTripleReaderRefusesTheQuadEnvelope() {
        val quadRecipient = quadPair()
        val tripleRecipient = MoneroPq.generateTripleKeyPair()
        val envelope = MoneroPq.encryptQuad(payload, quadRecipient, aad)
        expectUniform { MoneroPq.decryptTriple(envelope, tripleRecipient, aad) }
    }

    @Test
    fun aQuadReaderRefusesTheTripleEnvelope() {
        val quadRecipient = quadPair()
        val tripleRecipient = MoneroPq.generateTripleKeyPair()
        val envelope = MoneroPq.encryptTriple(payload, tripleRecipient, aad)
        expectUniform { MoneroPq.decryptQuad(envelope, quadRecipient, aad) }
    }

    @Test
    fun theTamperedHqcCiphertextRefuses() {
        val recipient = quadPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient, aad).copyOf()
        // the hqc field sits after the version, the four-byte lengths, the x25519 public,
        // and both lattice ciphertexts: find it by the format's own order
        val offset = 1 + 4 + 44 + 4 + 1088 + 4 + 1568 + 4
        envelope[offset + 100] = (envelope[offset + 100].toInt() xor 0x41).toByte()
        expectUniform { MoneroPq.decryptQuad(envelope, recipient, aad) }
    }

    @Test
    fun theSwappedHqcCiphertextRefuses() {
        // the cross-family chimera: the same key's envelope, the hqc ciphertext replaced by
        // another key's hqc ciphertext of the same length -- the code-based leg's own seal
        val recipient = quadPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient, aad)
        val other = quadPair()
        val otherEnvelope = MoneroPq.encryptQuad(payload, other, aad)

        // both envelopes hold the hqc ciphertext at the same offset: cut it from each
        fun hqcField(bytes: ByteArray): ByteArray {
            val input = java.io.ByteArrayInputStream(bytes)
            check(input.read() == 6)
            repeat(3) { readFour(input) } // x25519, ct768, ct1024
            return readFour(input)
        }
        fun replaceHqc(bytes: ByteArray, replacement: ByteArray): ByteArray {
            val offset = 1 + 4 + 44 + 4 + 1088 + 4 + 1568 + 4
            val out = bytes.copyOf()
            System.arraycopy(replacement, 0, out, offset, replacement.size)
            return out
        }
        val chimera = replaceHqc(envelope, hqcField(otherEnvelope))
        expectUniform { MoneroPq.decryptQuad(chimera, recipient, aad) }
    }

    @Test
    fun theLatticeCiphertextInTheCodeFieldRefuses() {
        // the other cross-family chimera: the hqc field replaced by a lattice ciphertext --
        // the length check answers it before any decapsulation runs, the uniform failure
        val recipient = quadPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient, aad)
        fun field(bytes: ByteArray, index: Int): ByteArray {
            val input = java.io.ByteArrayInputStream(bytes)
            check(input.read() == 6)
            repeat(index) { readFour(input) }
            return readFour(input)
        }
        val latticeCiphertext = field(envelope, 2) // the 1024's
        val offset = 1 + 4 + 44 + 4 + 1088 + 4 + 1568
        val out = envelope.copyOf()
        // the 1024's 1568 bytes where the hqc's 4433 belong: the field shrinks, the parse falls
        val chimera = out.sliceArray(0 until offset) + latticeCiphertext + out.sliceArray(offset + 4 + 4433 until out.size)
        expectUniform { MoneroPq.decryptQuad(chimera, recipient, aad) }
    }

    @Test
    fun trailingBytesRefuse() {
        val recipient = quadPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient, aad) + byteArrayOf(0)
        expectUniform { MoneroPq.decryptQuad(envelope, recipient, aad) }
    }

    private fun readFour(input: java.io.ByteArrayInputStream): ByteArray {
        val length = (input.read() shl 24) or (input.read() shl 16) or (input.read() shl 8) or input.read()
        val bytes = ByteArray(length)
        check(input.read(bytes) == length)
        return bytes
    }
}
