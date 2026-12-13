package monero.pq

import kotlin.test.Test
import kotlin.test.assertTrue
import org.junit.jupiter.api.Tag

/**
 * The kotlin lane's timing receipt, executable: the C lane's discipline (the machine, the
 * rounds, the deviation) applied to this side, where the doc's BC ratios were prose. The
 * receipt prints the seal and open costs of the first, third, and sixth entries and the
 * multi-recipient open at 256 recipients, and asserts the sane bounds -- the numbers a
 * wallet developer budgets against, measured not guessed on the machine that ran them.
 *
 * The assertions are bounds, not point claims: the timing receipt's job is the order of
 * magnitude and the ratio between the entries, not a benchmark's precision. A machine
 * under load moves the absolute numbers; the ratios hold.
 */
@Tag("unit")
class MoneroPqTimingReceiptTest {

    private val payload = ByteArray(1024) { it.toByte() }
    private val aad = "the timing receipt's binding".toByteArray()
    private val rounds = 20

    private fun time(block: () -> Unit): Double {
        val start = System.nanoTime()
        block()
        return (System.nanoTime() - start) / 1_000_000.0
    }

    private fun receipt(name: String, block: () -> Unit): Double {
        // the warm-up round: the jit's compilation is not the cost being measured
        block()
        val times = DoubleArray(rounds) { time(block) }
        val mean = times.average()
        val deviation = kotlin.math.sqrt(times.map { (it - mean) * (it - mean) }.average())
        println("the receipt: $name -- %.2f ms mean, %.2f ms deviation, $rounds rounds".format(mean, deviation))
        return mean
    }

    @Test
    fun theEntriesAnswerTheirCosts() {
        val owner = MoneroPq.generateKeyPair()
        val tripleOwner = MoneroPq.generateTripleKeyPair()
        val quadOwner = MoneroPq.generateQuadKeyPair()

        val firstSeal = receipt("the first entry's seal") { MoneroPq.encrypt(payload, owner, aad) }
        val firstEnvelope = MoneroPq.encrypt(payload, owner, aad)
        val firstOpen = receipt("the first entry's open") { MoneroPq.decrypt(firstEnvelope, owner, aad) }

        val tripleSeal = receipt("the third entry's seal") { MoneroPq.encryptTriple(payload, tripleOwner, aad) }
        val tripleEnvelope = MoneroPq.encryptTriple(payload, tripleOwner, aad)
        val tripleOpen = receipt("the third entry's open") { MoneroPq.decryptTriple(tripleEnvelope, tripleOwner, aad) }

        val quadSeal = receipt("the sixth entry's seal") { MoneroPq.encryptQuad(payload, quadOwner, aad) }
        val quadEnvelope = MoneroPq.encryptQuad(payload, quadOwner, aad)
        val quadOpen = receipt("the sixth entry's open") { MoneroPq.decryptQuad(quadEnvelope, quadOwner, aad) }

        // the sane bounds: every entry answers in the tens of milliseconds, not the seconds
        assertTrue(firstSeal < 100, "the first entry's seal: $firstSeal ms")
        assertTrue(firstOpen < 100, "the first entry's open: $firstOpen ms")
        assertTrue(tripleSeal < 200, "the third entry's seal: $tripleSeal ms")
        assertTrue(tripleOpen < 200, "the third entry's open: $tripleOpen ms")
        assertTrue(quadSeal < 300, "the sixth entry's seal: $quadSeal ms")
        assertTrue(quadOpen < 300, "the sixth entry's open: $quadOpen ms")

        // the ratio the doc claims in prose: the combiner's cost grows with its legs,
        // the quad's the most expensive because it holds the most
        assertTrue(quadSeal > tripleSeal, "the quad's seal costs more than the triple's")
        assertTrue(tripleSeal > firstSeal, "the triple's seal costs more than the first's")
    }

    @Test
    fun theMultiRecipientOpenAt256Recipients() {
        val recipients = List(256) { MoneroPq.generateKeyPair() }
        val sealed = receipt("the multi-recipient seal at 256") {
            MoneroPq.encryptMultiRecipient(payload, recipients, aad)
        }
        // the open at the last position: the worst case walks every wrap before the payload
        val envelope = MoneroPq.encryptMultiRecipient(payload, recipients, aad)
        val opened = receipt("the multi-recipient open at position 255") {
            MoneroPq.decryptMultiRecipient(envelope, recipients[255], 255, aad)
        }
        assertTrue(sealed < 5000, "the 256-recipient seal: $sealed ms")
        assertTrue(opened < 500, "the single-position open: $opened ms")
    }
}
