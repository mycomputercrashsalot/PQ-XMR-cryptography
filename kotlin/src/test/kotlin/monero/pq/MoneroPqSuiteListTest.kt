package monero.pq

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.assertFailsWith
import java.security.GeneralSecurityException

/**
 * The tests of the suite list, the downgrade protection the plan's fourth move names: the
 * session's negotiated versions bound into every envelope's authentication, so an attacker
 * who splices an old session's envelope into a new session's traffic fails the seal. The
 * canonical form is the sorted set: [1, 3] and [3, 1] name one binding, [1] names another.
 */
class MoneroPqSuiteListTest {

    private val payload = "the payload of the downgrade protection".toByteArray()
    private val aad = "the session binding".toByteArray()

    private fun expectUniform(block: () -> Unit) {
        val e = kotlin.test.assertFailsWith<GeneralSecurityException> { block() }
        assertEquals("the envelope did not open", e.message)
    }

    private fun pair(): MoneroPq.MoneroPqKeyPair = MoneroPq.generateKeyPair()

    @Test
    fun theRoundTripAnswersThePayload() {
        val recipient = pair()
        val suites = MoneroPq.suiteListOf(1, 3)
        val envelope = MoneroPq.encryptWithSuites(payload, recipient, suites, aad)
        val opened = MoneroPq.decryptWithSuites(envelope, recipient, suites, aad)
        assertEquals(payload.size, opened.size)
    }

    @Test
    fun theCanonicalOrderInteroperates() {
        // two ends that name the same suites in different orders hold the same binding
        val recipient = pair()
        val senderList = MoneroPq.suiteListOf(3, 1)
        val readerList = MoneroPq.suiteListOf(1, 3)
        val envelope = MoneroPq.encryptWithSuites(payload, recipient, senderList, aad)
        val opened = MoneroPq.decryptWithSuites(envelope, recipient, readerList, aad)
        assertEquals(payload.size, opened.size)
    }

    @Test
    fun theDroppedVersionRefuses() {
        // the session that dropped the version: the envelope's own byte names 1, the list
        // that moved past it refuses at the parse
        val recipient = pair()
        val envelope = MoneroPq.encryptWithSuites(payload, recipient, MoneroPq.suiteListOf(1), aad)
        expectUniform { MoneroPq.decryptWithSuites(envelope, recipient, MoneroPq.suiteListOf(3), aad) }
    }

    @Test
    fun theOldSessionsEnvelopeRefusesTheNewList() {
        // the attacker-spliced suite field: an old session's envelope, valid in itself,
        // replayed into a session whose list grew -- the binding differs, the seal fails
        val recipient = pair()
        val oldList = MoneroPq.suiteListOf(1)
        val newList = MoneroPq.suiteListOf(1, 3)
        val envelope = MoneroPq.encryptWithSuites(payload, recipient, oldList, aad)
        expectUniform { MoneroPq.decryptWithSuites(envelope, recipient, newList, aad) }
    }

    @Test
    fun theNewSessionsEnvelopeRefusesTheOldList() {
        // the reverse splice: the new session's envelope under the old list
        val recipient = pair()
        val oldList = MoneroPq.suiteListOf(1)
        val newList = MoneroPq.suiteListOf(1, 3)
        val envelope = MoneroPq.encryptWithSuites(payload, recipient, newList, aad)
        expectUniform { MoneroPq.decryptWithSuites(envelope, recipient, oldList, aad) }
    }

    @Test
    fun theShrunkListRefuses() {
        // the session that removed a suite: the envelope sealed under the wider list fails.
        // the honest reason is the version check -- the envelope's own byte names 1, the
        // narrow list dropped it -- which the delimiter-confusion review named; the binding would
        // refuse it too, but the parse answers first, and both answers are the one failure
        val recipient = pair()
        val wideList = MoneroPq.suiteListOf(1, 3)
        val narrowList = MoneroPq.suiteListOf(3)
        val envelope = MoneroPq.encryptWithSuites(payload, recipient, wideList, aad)
        expectUniform { MoneroPq.decryptWithSuites(envelope, recipient, narrowList, aad) }
    }

    @Test
    fun theDifferentAadRefuses() {
        val recipient = pair()
        val suites = MoneroPq.suiteListOf(1)
        val envelope = MoneroPq.encryptWithSuites(payload, recipient, suites, aad)
        expectUniform { MoneroPq.decryptWithSuites(envelope, recipient, suites, "the wrong binding".toByteArray()) }
    }

    @Test
    fun theBareEnvelopeRefusesTheSuiteReader() {
        // an envelope sealed without the list cannot open under one: the binding differs
        val recipient = pair()
        val envelope = MoneroPq.encrypt(payload, recipient, aad)
        expectUniform { MoneroPq.decryptWithSuites(envelope, recipient, MoneroPq.suiteListOf(1), aad) }
    }

    @Test
    fun theSuiteReaderEnvelopeRefusesTheBareReader() {
        // and the reverse: the list-bound envelope under the bare reader
        val recipient = pair()
        val envelope = MoneroPq.encryptWithSuites(payload, recipient, MoneroPq.suiteListOf(1), aad)
        expectUniform { MoneroPq.decrypt(envelope, recipient, aad) }
    }

    @Test
    fun theDelimiterConfusionAttackRefuses() {
        // the executed delimiter-confusion attack, held as a regression: a seal under the
        // list [3] with the aad {0x02} once opened under the list [1, 3] with the empty aad,
        // because the bare concatenation bound the same bytes [0x02, 0x01, 0x03]. the
        // length-prefixed binding makes the boundary a fact of the bytes; the attack now
        // refuses at the seal's own require, since [3] drops the first version -- so the
        // probe's reader side is pinned by the shrunk-list test and this test pins the seal
        assertFailsWith<IllegalArgumentException> {
            MoneroPq.encryptWithSuites(payload, pair(), MoneroPq.suiteListOf(3), byteArrayOf(0x02))
        }
        // and the binding's injectivity directly: the same aad under two lists never collides
        val recipient = pair()
        val narrow = MoneroPq.encryptWithSuites(payload, recipient, MoneroPq.suiteListOf(1, 3), byteArrayOf(0x02))
        expectUniform { MoneroPq.decryptWithSuites(narrow, recipient, MoneroPq.suiteListOf(1, 3), ByteArray(0)) }
        expectUniform { MoneroPq.decryptWithSuites(narrow, recipient, MoneroPq.suiteListOf(3), byteArrayOf(0x02, 0x01)) }
    }

    @Test
    fun theEmptyListRefusesToBuild() {
        assertFailsWith<IllegalArgumentException> { MoneroPq.suiteListOf() }
    }

    @Test
    fun theRepeatedVersionsRefuseToBuild() {
        assertFailsWith<IllegalArgumentException> { MoneroPq.suiteListOf(1, 1) }
    }

    @Test
    fun theUnknownVersionRefusesToBuild() {
        assertFailsWith<IllegalArgumentException> { MoneroPq.suiteListOf(9) }
    }

    /** the combiner sessions join the negotiation, phase 2.3: the triple's seal under the
     *  list that holds it, the refusal when the list drops it, and the splice of one
     *  session's envelope into another -- the downgrade protection extended */
    @Test
    fun theTripleSessionNegotiates() {
        val owner = MoneroPq.generateTripleKeyPair()
        val suites = MoneroPq.suiteListOf(1, 3)
        val sealed = MoneroPq.encryptTripleWithSuites(payload, owner, suites, aad)
        val opened = MoneroPq.decryptTripleWithSuites(sealed, owner, suites, aad)
        assertTrue(opened.contentEquals(payload), "the round trip")

        // the list that drops the third version refuses the triple's seal
        val shrunk = MoneroPq.suiteListOf(1)
        val refused = kotlin.runCatching { MoneroPq.encryptTripleWithSuites(payload, owner, shrunk, aad) }
        assertTrue(refused.isFailure, "a [1]-only session refuses the triple's seal")

        // the splice: the [1,3] session's envelope does not open in a [1,3,6] session
        val wider = MoneroPq.suiteListOf(1, 3, 6)
        val spliced = kotlin.runCatching { MoneroPq.decryptTripleWithSuites(sealed, owner, wider, aad) }
        assertTrue(spliced.isFailure, "the wider session refuses the narrower session's envelope")
    }

    /** the quad's session: the entry the downgrade protection most exists to protect */
    @Test
    fun theQuadSessionNegotiates() {
        val owner = MoneroPq.generateQuadKeyPair()
        val suites = MoneroPq.suiteListOf(1, 6)
        val sealed = MoneroPq.encryptQuadWithSuites(payload, owner, suites, aad)
        val opened = MoneroPq.decryptQuadWithSuites(sealed, owner, suites, aad)
        assertTrue(opened.contentEquals(payload), "the round trip")

        // the list that drops the sixth version refuses the quad's seal
        val shrunk = MoneroPq.suiteListOf(1)
        val refused = kotlin.runCatching { MoneroPq.encryptQuadWithSuites(payload, owner, shrunk, aad) }
        assertTrue(refused.isFailure, "a [1]-only session refuses the quad's seal")

        // the floor holds: a session that drops the first version refuses every seal
        val noFloor = MoneroPq.suiteListOf(6)
        val floorRefused = kotlin.runCatching { MoneroPq.encryptQuadWithSuites(payload, owner, noFloor, aad) }
        assertTrue(floorRefused.isFailure, "a session without the first version refuses the quad's seal too")

        // the downgrade: the [1,6] session's envelope does not open in a [1,3,6] session
        val wider = MoneroPq.suiteListOf(1, 3, 6)
        val spliced = kotlin.runCatching { MoneroPq.decryptQuadWithSuites(sealed, owner, wider, aad) }
        assertTrue(spliced.isFailure, "the wider session refuses the narrower session's quad")
    }
}
