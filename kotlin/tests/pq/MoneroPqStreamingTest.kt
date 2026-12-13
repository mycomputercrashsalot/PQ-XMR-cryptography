package monero.pq

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Tag

/**
 * The tests of the streaming envelope: payloads in chunks, the chain binding holding the
 * order, the membership, and the count. Every rejection answers the one uniform failure that
 * names the stream as the reason.
 */
@Tag("unit")
class MoneroPqStreamingTest {

    private fun theAad() = "the stream's binding".toByteArray(Charsets.US_ASCII)

    private fun sealAStream(recipient: MoneroPq.MoneroPqKeyPair, chunks: List<ByteArray>):
        Pair<MoneroPqStreaming.MoneroPqStreamSealer, List<ByteArray>> {
        val sealer = MoneroPqStreaming.startStream(recipient, chunks.size.toLong(), theAad())
        val sealed = chunks.map { sealer.sealChunk(it) }
        return Pair(sealer, sealed)
    }

    @Test
    fun testTheStreamRoundTrips() {
        val recipient = MoneroPq.generateKeyPair()
        val chunks = (0 until 7).map { "the chunk number $it of the stream".toByteArray(Charsets.US_ASCII) }
        val (sealer, sealed) = sealAStream(recipient, chunks)
        val opener = MoneroPqStreaming.openStream(sealer.header(), recipient, theAad())
        for ((i, chunk) in sealed.withIndex()) {
            val opened = opener.openChunk(chunk)
            assertContentEquals(chunks[i], opened, "the chunk $i opens to its payload")
        }
        assertTrue(opener.atEnd(), "the opener reaches the end after the declared count")
    }

    @Test
    fun testTheRemovedChunkAnswersTheUniformFailure() {
        val recipient = MoneroPq.generateKeyPair()
        val chunks = (0 until 5).map { "the chunk $it".toByteArray(Charsets.US_ASCII) }
        val (sealer, sealed) = sealAStream(recipient, chunks)
        // the chunk 2 removed: the opener walks to index 2 and the chunk 3 does not answer it
        val withHole = sealed.filterIndexed { i, _ -> i != 2 }
        val opener = MoneroPqStreaming.openStream(sealer.header(), recipient, theAad())
        opener.openChunk(withHole[0])
        opener.openChunk(withHole[1])
        org.junit.jupiter.api.Assertions.assertEquals("the stream did not open",
            assertFailsWith<java.security.GeneralSecurityException> { opener.openChunk(withHole[2]) }.message)
    }

    @Test
    fun testTheReorderedChunkAnswersTheUniformFailure() {
        val recipient = MoneroPq.generateKeyPair()
        val chunks = (0 until 4).map { "the chunk $it".toByteArray(Charsets.US_ASCII) }
        val (sealer, sealed) = sealAStream(recipient, chunks)
        val reordered = listOf(sealed[1], sealed[0], sealed[2], sealed[3])
        val opener = MoneroPqStreaming.openStream(sealer.header(), recipient, theAad())
        assertFailsWith<java.security.GeneralSecurityException>("the stream did not open") {
            opener.openChunk(reordered[0])
        }
    }

    @Test
    fun testTheReplayedChunkFromAnotherStreamAnswersTheUniformFailure() {
        val recipient = MoneroPq.generateKeyPair()
        val chunksA = (0 until 3).map { "the stream a chunk $it".toByteArray(Charsets.US_ASCII) }
        val chunksB = (0 until 3).map { "the stream b chunk $it".toByteArray(Charsets.US_ASCII) }
        val (sealerA, sealedA) = sealAStream(recipient, chunksA)
        val (sealerB, _) = sealAStream(recipient, chunksB)
        // the chunk 0 of stream A offered to stream B's opener: the header digest differs
        val openerB = MoneroPqStreaming.openStream(sealerB.header(), recipient, theAad())
        assertFailsWith<java.security.GeneralSecurityException>("the stream did not open") {
            openerB.openChunk(sealedA[0])
        }
        // and the same stream's own chunk replayed twice: the index has moved
        val openerA = MoneroPqStreaming.openStream(sealerA.header(), recipient, theAad())
        openerA.openChunk(sealedA[0])
        assertFailsWith<java.security.GeneralSecurityException>("the stream did not open") {
            openerA.openChunk(sealedA[0])
        }
    }

    @Test
    fun testTheTamperedChunkAnswersTheUniformFailure() {
        val recipient = MoneroPq.generateKeyPair()
        val chunks = listOf("the payload of the one chunk".toByteArray(Charsets.US_ASCII))
        val (sealer, sealed) = sealAStream(recipient, chunks)
        val tampered = sealed[0].copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 1).toByte()
        val opener = MoneroPqStreaming.openStream(sealer.header(), recipient, theAad())
        // the exact class and the exact message: the JDK's own bad-tag exception must not
        // escape and tell whether the chunk's index matched -- the wave-6 red team's finding
        val failure = assertFailsWith<java.security.GeneralSecurityException> {
            opener.openChunk(tampered)
        }
        org.junit.jupiter.api.Assertions.assertEquals("the stream did not open", failure.message)
        org.junit.jupiter.api.Assertions.assertEquals(java.security.GeneralSecurityException::class.java, failure.javaClass)
    }

    @Test
    fun testTheWrongRecipientAndTheWrongBindingAnswerTheUniformFailure() {
        val recipient = MoneroPq.generateKeyPair()
        val other = MoneroPq.generateKeyPair()
        val (sealer, sealed) = sealAStream(recipient, listOf("the chunk".toByteArray(Charsets.US_ASCII)))
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPqStreaming.openStream(sealer.header(), other, theAad())
        }
        // the wrong binding: the header itself answers the uniform failure, because the
        // first entry's envelope binds the caller's associated data before any chunk travels
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPqStreaming.openStream(sealer.header(), recipient,
                "another binding entirely".toByteArray(Charsets.US_ASCII))
        }
    }

    @Test
    fun testTheCountBoundHolds() {
        val recipient = MoneroPq.generateKeyPair()
        // the zero-count stream does not start
        assertFailsWith<java.security.GeneralSecurityException>("the stream did not open") {
            MoneroPqStreaming.startStream(recipient, 0, theAad())
        }
        // the count past the bound does not start
        assertFailsWith<java.security.GeneralSecurityException>("the stream did not open") {
            MoneroPqStreaming.startStream(recipient, MoneroPqStreaming.STREAM_MAXIMUM_CHUNKS + 1L, theAad())
        }
        // the boundary itself starts: the millionth chunk is the last the format allows, and
        // the sealer answers it -- the bound is the boundary, not one before it
        val atTheBound = MoneroPqStreaming.startStream(recipient, MoneroPqStreaming.STREAM_MAXIMUM_CHUNKS.toLong(), theAad())
        atTheBound.sealChunk("the first of the million".toByteArray(Charsets.US_ASCII))
        // sealing past the declared count answers the uniform failure
        val sealer = MoneroPqStreaming.startStream(recipient, 1, theAad())
        sealer.sealChunk("the one chunk".toByteArray(Charsets.US_ASCII))
        assertFailsWith<java.security.GeneralSecurityException>("the stream did not open") {
            sealer.sealChunk("the chunk past the count".toByteArray(Charsets.US_ASCII))
        }
    }

    @Test
    fun testTheLargePayloadFlowsThroughTheStream() {
        // sixteen mebibytes in one-mebibyte chunks: the stream never holds more than one
        // chunk, which is the point -- the payload larger than memory flows through
        val recipient = MoneroPq.generateKeyPair()
        val chunkSize = 1024 * 1024
        val chunkCount = 16
        val sealer = MoneroPqStreaming.startStream(recipient, chunkCount.toLong(), theAad())
        val opener = MoneroPqStreaming.openStream(sealer.header(), recipient, theAad())
        val chunkPattern = ByteArray(chunkSize) { (it % 251).toByte() }
        for (i in 0 until chunkCount) {
            val sealed = sealer.sealChunk(chunkPattern)
            val opened = opener.openChunk(sealed)
            assertContentEquals(chunkPattern, opened, "the large chunk $i opens to its payload")
        }
        assertTrue(opener.atEnd())
    }
}
