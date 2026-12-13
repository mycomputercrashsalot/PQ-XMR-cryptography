package monero.pq

import java.security.SecureRandom
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Tag

/**
 * The property invariants of the envelope, generated rather than enumerated: every run draws its
 * payloads, its associated data, and its mutations from a randomness whose seed the first line
 * fixes, so a failure reproduces byte for byte. The properties are the specification that any
 * implementation of the format must hold: what seals opens, what is mutated never does, and a key
 * pair serves any number of envelopes.
 */
@Tag("unit")
class MoneroPqPropertyTest {

    /** the seed of the suite, which a failure names in its message for the reproduction */
    private val seed = 20261207L

    private val randomness = SecureRandom(byteArrayOf(7, 7, 2026.toByte())).also { it.setSeed(seed) }

    @Test
    fun testWhateverSealsAcrossTheSizesOpens() {
        repeat(50) { round ->
            val recipient = MoneroPq.generateKeyPair()
            val size = intArrayOf(0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 1023, 1024, 4096, 1 shl 16)[round % 14]
            val payload = ByteArray(size) { randomness.nextInt(256).toByte() }
            val aad = when (round % 3) {
                0 -> ByteArray(0)
                1 -> ByteArray(randomness.nextInt(64)) { randomness.nextInt(256).toByte() }
                else -> "the associated data of round $round".toByteArray(Charsets.US_ASCII)
            }
            val envelope = MoneroPq.encrypt(payload, recipient, aad)
            val opened = MoneroPq.decrypt(envelope, recipient, aad)
            assertTrue(opened.contentEquals(payload), "round $round of size $size: what sealed opened")
        }
    }

    @Test
    fun testNoRandomMutationOfASealedEnvelopeOpens() {
        repeat(30) { round ->
            val recipient = MoneroPq.generateKeyPair()
            val payload = ByteArray(randomness.nextInt(1024) + 1) { randomness.nextInt(256).toByte() }
            val aad = "the mutation round $round".toByteArray(Charsets.US_ASCII)
            val envelope = MoneroPq.encrypt(payload, recipient, aad)
            repeat(5) { mutation ->
                val index = randomness.nextInt(envelope.size)
                val tampered = envelope.copyOf().also { it[index] = (it[index].toInt() xor (1 shl randomness.nextInt(8))).toByte() }
                val failed = try {
                    MoneroPq.decrypt(tampered, recipient, aad)
                    false
                } catch (t: java.security.GeneralSecurityException) {
                    true
                } catch (t: Throwable) {
                    false
                }
                assertTrue(failed, "round $round mutation $mutation at byte $index: the mutated envelope opened")
            }
        }
    }

    @Test
    fun testOneKeyPairServesAnyNumberOfEnvelopes() {
        val recipient = MoneroPq.generateKeyPair()
        val payloads = (1..10).map { ByteArray(it * 100) { randomness.nextInt(256).toByte() } }
        val envelopes = payloads.map { MoneroPq.encrypt(it, recipient) }
        // every envelope opens, and no envelope answers another's payload
        for (i in payloads.indices) {
            assertContentEquals(payloads[i], MoneroPq.decrypt(envelopes[i], recipient))
            for (j in payloads.indices) {
                if (i == j) continue
                assertTrue(!envelopes[i].contentEquals(envelopes[j]), "two payloads of one key pair sealed to one envelope")
            }
        }
    }
}
