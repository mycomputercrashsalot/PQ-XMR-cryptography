package monero.pq

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import org.junit.jupiter.api.Tag

/**
 * The key rotation drill: the registry's procedure rehearsed on a fixture, a test that runs in
 * CI and not a wiki page. A recipient rotates from the first entry's key pair to the third
 * entry's triple pair: the old envelopes still open (the registry never retires a reader), the
 * new envelopes refuse the old suite when the policy says so, and the drill walks the whole
 * path a rotation actually takes.
 */
@Tag("unit")
class MoneroPqRotationDrillTest {

    @Test
    fun testTheRotationDrillHoldsTheWholePath() {
        val payload = "the payload across the rotation".toByteArray(Charsets.US_ASCII)
        val aad = "the rotation's binding".toByteArray(Charsets.US_ASCII)

        // before the rotation: the first entry's key pair, the envelopes it holds
        val oldPair = MoneroPq.generateKeyPair()
        val oldEnvelope = MoneroPq.encrypt(payload, oldPair, aad)

        // the rotation: the new triple pair, the envelopes re-sealed under it
        val newPair = MoneroPq.generateTripleKeyPair()
        val newEnvelope = MoneroPq.encryptTriple(payload, newPair, aad)

        // the old envelopes still open: the registry never retires a reader
        val openedOld = MoneroPq.decrypt(oldEnvelope, oldPair, aad)
        assertContentEquals(payload, openedOld, "the old envelope opens after the rotation")

        // the new envelopes open under the new pair
        val openedNew = MoneroPq.decryptTriple(newEnvelope, newPair, aad)
        assertContentEquals(payload, openedNew, "the new envelope opens under the new pair")

        // the new envelope does not open under the old reader: the third entry's version is
        // not the first's, and the uniform failure answers
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPq.decrypt(newEnvelope, oldPair, aad)
        }
        // the old envelope does not open under the new reader
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPq.decryptTriple(oldEnvelope, newPair, aad)
        }
    }

    @Test
    fun testTheReSealCarriesThePayloadAcrossTheRotation() {
        // the migration's honest shape: open the old envelope, seal the payload under the new
        // pair, verify the new envelope answers the same payload -- the drill a wallet runs
        // the day its owner rotates
        val payload = "the payload the rotation carries".toByteArray(Charsets.US_ASCII)
        val aad = "the rotation's binding".toByteArray(Charsets.US_ASCII)
        val oldPair = MoneroPq.generateKeyPair()
        val oldEnvelope = MoneroPq.encrypt(payload, oldPair, aad)

        val newPair = MoneroPq.generateTripleKeyPair()
        val carried = MoneroPq.decrypt(oldEnvelope, oldPair, aad)
        val reSealed = MoneroPq.encryptTriple(carried, newPair, aad)
        val opened = MoneroPq.decryptTriple(reSealed, newPair, aad)
        assertContentEquals(payload, opened, "the re-sealed envelope answers the same payload")

        // the old envelope's destruction is the caller's step; the drill proves the crypto
        // holds through the whole path, and the old key's envelopes stay open as long as the
        // caller keeps the old pair
        assertContentEquals(payload, MoneroPq.decrypt(oldEnvelope, oldPair, aad))
    }
}
