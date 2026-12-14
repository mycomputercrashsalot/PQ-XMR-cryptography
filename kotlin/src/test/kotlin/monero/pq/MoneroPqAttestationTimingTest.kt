package monero.pq

import kotlin.test.Test
import kotlin.test.assertTrue
import org.junit.jupiter.api.Tag

/**
 * The timing receipt of the attestation pair, as an executable: the numbers the threat model's
 * table carries come from this test, measured on the machine that runs it, warmed, with the
 * rounds and the mean and the deviation printed. The receipt is honest about its own
 * conditions: the JVM's warmup, the machine's load, and the toolchain all shape it, and the
 * doc names them.
 */
@Tag("unit")
class MoneroPqAttestationTimingTest {

    @Test
    fun testTheAttestationCostsAreMeasured() {
        val rounds = 10
        val message = ByteArray(48) { (it * 3).toByte() }

        // the keygen, warmed
        var keyPair = MoneroPq.generateAttestationKeyPair()
        repeat(3) { MoneroPq.generateAttestationKeyPair() }
        val keygenTimes = LongArray(rounds) {
            val t0 = System.nanoTime()
            keyPair = MoneroPq.generateAttestationKeyPair()
            System.nanoTime() - t0
        }

        // the signing, warmed
        var signature = MoneroPq.signAttestation(message, keyPair)
        repeat(2) { MoneroPq.signAttestation(message, keyPair) }
        val signTimes = LongArray(rounds) {
            val t0 = System.nanoTime()
            signature = MoneroPq.signAttestation(message, keyPair)
            System.nanoTime() - t0
        }

        // the verification, warmed: the fast half of the asymmetry
        MoneroPq.verifyAttestation(message, signature, keyPair.slhdsaPublic)
        val verifyTimes = LongArray(rounds) {
            val t0 = System.nanoTime()
            MoneroPq.verifyAttestation(message, signature, keyPair.slhdsaPublic)
            System.nanoTime() - t0
        }

        fun mean(times: LongArray): Double = times.average()
        fun sd(times: LongArray): Double {
            val m = mean(times)
            return kotlin.math.sqrt(times.map { (it - m) * (it - m) }.average())
        }

        // the receipt, printed for the XML and the runner's log
        println("the attestation pair's timing receipt, $rounds rounds, a 48-byte message, warmed, this machine:")
        println("  keygen  %8.1f ms".format(mean(keygenTimes) / 1e6))
        println("  sign    %8.1f ms (sd %5.1f)".format(mean(signTimes) / 1e6, sd(signTimes) / 1e6))
        println("  verify  %8.1f ms (sd %5.1f)".format(mean(verifyTimes) / 1e6, sd(verifyTimes) / 1e6))

        // the receipt's claims the test holds: the signing is the ceremony, the verification
        // is the check, and the asymmetry is the design
        assertTrue(mean(signTimes) > mean(verifyTimes) * 10,
            "the signing is at least an order of magnitude the verification's cost")
        assertTrue(mean(keygenTimes) < mean(signTimes),
            "the keygen is cheaper than the signing")
    }
}
