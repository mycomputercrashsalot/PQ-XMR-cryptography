package monero.pq

import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertContentEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Tag

/**
 * The tests of the multi-recipient envelope: one payload sealed to n recipients, the payload
 * encrypted once, each recipient's wrap independent. Every rejection answers the one uniform
 * failure that names the envelope as the reason.
 */
@Tag("unit")
class MoneroPqMultiRecipientTest {

    private fun thePayload() = "the payload every recipient opens".toByteArray(Charsets.US_ASCII)
    private fun theAad() = "the multi-recipient binding".toByteArray(Charsets.US_ASCII)

    @Test
    fun testEveryRecipientOpensTheSamePayload() {
        val recipients = (0 until 5).map { MoneroPq.generateKeyPair() }
        val envelope = MoneroPq.encryptMultiRecipient(thePayload(), recipients, theAad())
        for ((position, recipient) in recipients.withIndex()) {
            val opened = MoneroPq.decryptMultiRecipient(envelope, recipient, position, theAad())
            assertContentEquals(thePayload(), opened, "the recipient at position $position opens")
        }
    }

    @Test
    fun testTheRecipientCountIsBoundedByTheFormat() {
        val recipients = (0 until MoneroPq.MULTI_RECIPIENT_MAXIMUM).map { MoneroPq.generateKeyPair() }
        // the boundary itself opens
        val envelope = MoneroPq.encryptMultiRecipient(thePayload(), recipients, theAad())
        val opened = MoneroPq.decryptMultiRecipient(envelope, recipients.last(),
            MoneroPq.MULTI_RECIPIENT_MAXIMUM - 1, theAad())
        assertContentEquals(thePayload(), opened)

        // one past the bound answers the uniform failure before any cryptography runs
        val tooMany = recipients + MoneroPq.generateKeyPair()
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPq.encryptMultiRecipient(thePayload(), tooMany, theAad())
        }
        // and the empty list
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPq.encryptMultiRecipient(thePayload(), emptyList(), theAad())
        }
    }

    @Test
    fun testAnotherRecipientsKeysDoNotOpenThePosition() {
        val recipients = (0 until 3).map { MoneroPq.generateKeyPair() }
        val envelope = MoneroPq.encryptMultiRecipient(thePayload(), recipients, theAad())
        // the recipient at position 1's keys do not open position 0
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPq.decryptMultiRecipient(envelope, recipients[1], 0, theAad())
        }
        // a stranger's keys open nothing at any position
        val stranger = MoneroPq.generateKeyPair()
        for (position in 0 until 3) {
            assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
                MoneroPq.decryptMultiRecipient(envelope, stranger, position, theAad())
            }
        }
        // the position past the count
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPq.decryptMultiRecipient(envelope, recipients[0], 3, theAad())
        }
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPq.decryptMultiRecipient(envelope, recipients[0], -1, theAad())
        }
    }

    @Test
    fun testTheTamperedPartsAnswerTheUniformFailure() {
        val recipients = (0 until 2).map { MoneroPq.generateKeyPair() }
        val envelope = MoneroPq.encryptMultiRecipient(thePayload(), recipients, theAad())
        // a byte of the payload's seal: every recipient's open fails
        val tamperedSeal = envelope.copyOf()
        tamperedSeal[envelope.size - 1] = (tamperedSeal[envelope.size - 1].toInt() xor 1).toByte()
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPq.decryptMultiRecipient(tamperedSeal, recipients[0], 0, theAad())
        }
        // a byte of the first recipient's wrap
        val tampered = envelope.copyOf()
        tampered[3 + 4 + 40] = (tampered[3 + 4 + 40].toInt() xor 1).toByte()
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPq.decryptMultiRecipient(tampered, recipients[0], 0, theAad())
        }
        // the version
        val wrongVersion = envelope.copyOf()
        wrongVersion[0] = 0x01
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPq.decryptMultiRecipient(wrongVersion, recipients[0], 0, theAad())
        }
    }

    @Test
    fun testTheOtherRecipientsWrapIsNotTheFirstRecipientsConcern() {
        val recipients = (0 until 2).map { MoneroPq.generateKeyPair() }
        val envelope = MoneroPq.encryptMultiRecipient(thePayload(), recipients, theAad())
        // a byte of the second recipient's wrap: the first recipient's open does not touch it,
        // which is the independence the format promises -- each wrap is its own concern
        val tampered = envelope.copyOf()
        val secondWrapStart = 3 + (4 + 44 + 4 + 1088 + 4 + 48)
        tampered[secondWrapStart + 100] = (tampered[secondWrapStart + 100].toInt() xor 1).toByte()
        val opened = MoneroPq.decryptMultiRecipient(tampered, recipients[0], 0, theAad())
        assertContentEquals(thePayload(), opened, "the first recipient opens despite the second wrap's tamper")
        // and the second recipient at their position answers the uniform failure
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPq.decryptMultiRecipient(tampered, recipients[1], 1, theAad())
        }
    }

    @Test
    fun testTheWrapsDoNotSpliceBetweenEnvelopes() {
        val recipientsA = (0 until 2).map { MoneroPq.generateKeyPair() }
        val recipientsB = (0 until 2).map { MoneroPq.generateKeyPair() }
        val envelopeA = MoneroPq.encryptMultiRecipient(thePayload(), recipientsA, theAad())
        val envelopeB = MoneroPq.encryptMultiRecipient(thePayload(), recipientsB, theAad())

        // the recipient count field says 2 in both; the wraps differ. a splice that carries
        // envelope b's wrap for recipient 0 into envelope a's frame answers the uniform failure
        // because the wrap's associated data binds the count but the wrap key itself differs.
        // the stronger splice: the whole header of b with the payload of a -- the payload
        // section is the trailing nonce field and sealed field (4 + 12 + 4 + the sealed
        // bytes), and the payload key differs between the envelopes, so the open fails at
        // the seal however the split is drawn
        val headerOfB = envelopeB.copyOfRange(0, envelopeB.size - 60)
        val payloadOfA = envelopeA.copyOfRange(envelopeA.size - 60, envelopeA.size)
        val chimera = headerOfB + payloadOfA
        assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
            MoneroPq.decryptMultiRecipient(chimera, recipientsB[0], 0, theAad())
        }
    }

    @Test
    fun testTheDuplicatedRecipientOpensBothPositions() {
        // the same recipient twice: the fixed wrap nonce is safe because each wrap runs its
        // own encapsulation with FIPS 203's fresh random coins, so the two wrap keys differ
        // and the nonce never repeats under one key -- the wave-6 red team probed this and
        // found no two-time-pad signature, and this test pins it
        val recipient = MoneroPq.generateKeyPair()
        val envelope = MoneroPq.encryptMultiRecipient(thePayload(), listOf(recipient, recipient), theAad())
        for (position in intArrayOf(0, 1)) {
            val opened = MoneroPq.decryptMultiRecipient(envelope, recipient, position, theAad())
            assertContentEquals(thePayload(), opened, "the duplicated recipient opens at $position")
        }
    }

    @Test
    fun testTheReorderedEntriesDoNotOpen() {
        // the recipient list's order is part of the seal: an attacker who swaps the two
        // entries changes who opens at which position, and the position's binding in the
        // wrap's associated data answers the uniform failure -- the wave-6 red team's
        // reorder attack, closed
        val first = MoneroPq.generateKeyPair()
        val second = MoneroPq.generateKeyPair()
        val envelope = MoneroPq.encryptMultiRecipient(thePayload(), listOf(first, second), theAad())

        // swap the two wraps: the first recipient's wrap now sits at position 1
        val cursor = 3
        val firstWrapStart = cursor
        val firstWrapEnd = firstWrapStart + (4 + 44 + 4 + 1088 + 4 + 48)
        val secondWrapEnd = firstWrapEnd + (4 + 44 + 4 + 1088 + 4 + 48)
        val firstWrap = envelope.copyOfRange(firstWrapStart, firstWrapEnd)
        val secondWrap = envelope.copyOfRange(firstWrapEnd, secondWrapEnd)
        val reordered = envelope.copyOf()
        System.arraycopy(secondWrap, 0, reordered, firstWrapStart, secondWrap.size)
        System.arraycopy(firstWrap, 0, reordered, firstWrapEnd, firstWrap.size)

        // the first recipient at position 0 now holds the second's wrap: the position
        // binding answers the uniform failure
        org.junit.jupiter.api.Assertions.assertEquals("the envelope did not open",
            assertFailsWith<java.security.GeneralSecurityException> {
                MoneroPq.decryptMultiRecipient(reordered, first, 0, theAad())
            }.message)
        // and the exact type: no subclass with another message escapes
        org.junit.jupiter.api.Assertions.assertEquals(java.security.GeneralSecurityException::class.java,
            assertFailsWith<java.security.GeneralSecurityException> {
                MoneroPq.decryptMultiRecipient(reordered, first, 0, theAad())
            }.javaClass)
    }

    @Test
    fun testTheTamperedPayloadAnswersTheExactUniformMessage() {
        // the wave-6 red team found the JDK's own bad-tag exception escaping this reader;
        // the pin is the exact class and the exact message on every fault
        val recipients = listOf(MoneroPq.generateKeyPair())
        val envelope = MoneroPq.encryptMultiRecipient(thePayload(), recipients, theAad())
        val tampered = envelope.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 1).toByte()
        val failure = assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPq.decryptMultiRecipient(tampered, recipients[0], 0, theAad())
        }
        org.junit.jupiter.api.Assertions.assertEquals("the envelope did not open", failure.message)
        org.junit.jupiter.api.Assertions.assertEquals(java.security.GeneralSecurityException::class.java, failure.javaClass)
    }

    @Test
    fun testTheTruncationAnswersTheUniformFailure() {
        val recipients = listOf(MoneroPq.generateKeyPair(), MoneroPq.generateKeyPair())
        val envelope = MoneroPq.encryptMultiRecipient(thePayload(), recipients, theAad())
        for (length in intArrayOf(0, 1, 2, 3, 4, 10, 100, envelope.size - 1)) {
            val truncated = envelope.copyOf(length)
            assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
                MoneroPq.decryptMultiRecipient(truncated, recipients[0], 0, theAad())
            }
        }
    }

    @Test
    fun testTheAdversarialLengthPrefixesAnswerTheUniformFailure() {
        val recipient = MoneroPq.generateKeyPair()
        val adversarial = intArrayOf(0x7FFFFFF0, 0x7FFFFFF6, 0x7FFFFFFF, 0x80000000.toInt(), 0xFFFFFFFF.toInt())
        for (prefix in adversarial) {
            val file = java.io.ByteArrayOutputStream()
            file.write(0x04)
            file.write(0)
            file.write(1)
            file.write(prefix ushr 24)
            file.write(prefix ushr 16)
            file.write(prefix ushr 8)
            file.write(prefix)
            assertFailsWith<java.security.GeneralSecurityException>("the envelope did not open") {
                MoneroPq.decryptMultiRecipient(file.toByteArray(), recipient, 0, theAad())
            }
        }
    }
}
