package monero.pq

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import org.junit.jupiter.api.Tag

/**
 * The tests of the PQ-signed payment request: the object that names an amount, an address, a
 * memo, and an expiry, the expiry enforced at the open. Every rejection answers the one
 * uniform failure that names the payment request as the reason.
 */
@Tag("unit")
class MoneroPqPaymentRequestTest {

    private fun aRequest(expiry: Long = 2_000_000_000_000) = MoneroPqPaymentRequest.MoneroPqPaymentRequestContents(
        1234567890123L,
        "the address in its ecosystem encoding".toByteArray(Charsets.US_ASCII),
        "the memo the requester wrote".toByteArray(Charsets.US_ASCII),
        expiry,
    )



    /**
     * The hand-built fixture, from the format's own description and not from the writer: the
     * amount's eight little-endian bytes and the expiry's eight big-endian bytes laid out by
     * hand, so a correlated swap of the byte orders in both the writer and the reader would
     * fail here even when every round trip through the production pair passes. The envelope
     * is the honest production one -- the byte orders under test are the payload's, not the
     * seal's.
     */
    @Test
    fun testTheHandBuiltFixturePinsTheByteOrders() {
        val payer = MoneroPq.generateKeyPair()
        val requester = MoneroPq.generateSigningKeyPair()

        // the amount 0x0102030405060708, little-endian: 08 07 06 05 04 03 02 01
        // the address and memo, length-prefixed; the expiry 0x0A0B0C0D0E0F1011, big-endian
        val address = byteArrayOf(0x61, 0x62, 0x63)
        val memo = ByteArray(0)
        val payload = java.io.ByteArrayOutputStream()
        payload.write(byteArrayOf(0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01))
        payload.write(byteArrayOf(0x00, 0x00, 0x00, 0x03)); payload.write(address)
        payload.write(byteArrayOf(0x00, 0x00, 0x00, 0x00))
        payload.write(byteArrayOf(0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11))
        val envelope = MoneroPq.sealAuthenticated(payload.toByteArray(), payer, requester)

        val opened = MoneroPqPaymentRequest.openPaymentRequest(envelope, payer, requester, 0x00)
        val expectedAmount = 0x0102030405060708L
        val expectedExpiry = 0x0A0B0C0D0E0F1011L
        assertEquals(expectedAmount, opened.amount, "the amount carries the little-endian order the format names")
        assertEquals(expectedExpiry, opened.expiryEpochMillis, "the expiry carries the big-endian order the format names")
        assertContentEquals(address, opened.address)
    }

    @Test
    fun testTheAdversarialLengthPrefixesAnswerTheUniformFailure() {
        val payer = MoneroPq.generateKeyPair()
        val requester = MoneroPq.generateSigningKeyPair()
        // the requester is the protocol's own counterparty: the crafted prefixes arrive
        // behind a signature that verifies, so the parse itself must hold the uniform failure
        val adversarial = intArrayOf(0x7FFFFFF0, 0x7FFFFFF6, 0x7FFFFFFF, 0x80000000.toInt(), 0xFFFFFFFF.toInt())
        for (prefix in adversarial) {
            val payload = java.io.ByteArrayOutputStream()
            // the amount's eight bytes
            for (shift in 0 until 64 step 8) payload.write((1L shr shift).toInt() and 0xff)
            // the address's crafted length
            payload.write(prefix ushr 24)
            payload.write(prefix ushr 16)
            payload.write(prefix ushr 8)
            payload.write(prefix)
            val envelope = MoneroPq.sealAuthenticated(payload.toByteArray(), payer, requester)
            org.junit.jupiter.api.Assertions.assertEquals("the payment request did not open", assertFailsWith<java.security.GeneralSecurityException> {
                MoneroPqPaymentRequest.openPaymentRequest(envelope, payer, requester, 1_000_000_000_000)
            }.message)
        }
    }

    @Test
    fun testTheRequestRoundTrips() {
        val payer = MoneroPq.generateKeyPair()
        val requester = MoneroPq.generateSigningKeyPair()
        val request = aRequest()
        val envelope = MoneroPqPaymentRequest.sealPaymentRequest(request, payer, requester)
        val opened = MoneroPqPaymentRequest.openPaymentRequest(envelope, payer, requester, 1_000_000_000_000)
        assertEquals(request.amount, opened.amount)
        assertContentEquals(request.address, opened.address)
        assertContentEquals(request.memo, opened.memo)
        assertEquals(request.expiryEpochMillis, opened.expiryEpochMillis)
    }

    @Test
    fun testTheStaleRequestIsARejectionNotAWarning() {
        val payer = MoneroPq.generateKeyPair()
        val requester = MoneroPq.generateSigningKeyPair()
        val envelope = MoneroPqPaymentRequest.sealPaymentRequest(aRequest(), payer, requester)
        // the moment has passed
        org.junit.jupiter.api.Assertions.assertEquals("the payment request did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqPaymentRequest.openPaymentRequest(envelope, payer, requester, 2_000_000_000_000)
        }.message)
        // one millisecond before the expiry: the request still opens, the boundary is the expiry itself
        val opened = MoneroPqPaymentRequest.openPaymentRequest(envelope, payer, requester, 1_999_999_999_999)
        assertEquals(1234567890123L, opened.amount)
    }

    @Test
    fun testTheForgedRequestAnswersTheUniformFailure() {
        val payer = MoneroPq.generateKeyPair()
        val requester = MoneroPq.generateSigningKeyPair()
        val other = MoneroPq.generateSigningKeyPair()
        val envelope = MoneroPqPaymentRequest.sealPaymentRequest(aRequest(), payer, requester)
        org.junit.jupiter.api.Assertions.assertEquals("the payment request did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqPaymentRequest.openPaymentRequest(envelope, payer, other, 1_000_000_000_000)
        }.message)
        // a byte of the envelope: the amount cannot be changed after the sealing
        val tampered = envelope.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 1).toByte()
        org.junit.jupiter.api.Assertions.assertEquals("the payment request did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqPaymentRequest.openPaymentRequest(tampered, payer, requester, 1_000_000_000_000)
        }.message)
    }

    @Test
    fun testTheWrongPayerAnswersTheUniformFailure() {
        val payer = MoneroPq.generateKeyPair()
        val otherPayer = MoneroPq.generateKeyPair()
        val requester = MoneroPq.generateSigningKeyPair()
        val envelope = MoneroPqPaymentRequest.sealPaymentRequest(aRequest(), payer, requester)
        org.junit.jupiter.api.Assertions.assertEquals("the payment request did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqPaymentRequest.openPaymentRequest(envelope, otherPayer, requester, 1_000_000_000_000)
        }.message)
    }

    @Test
    fun testTheAmountLittleEndianCarriesTheFullRange() {
        val payer = MoneroPq.generateKeyPair()
        val requester = MoneroPq.generateSigningKeyPair()
        for (amount in longArrayOf(0L, 1L, -1L, Long.MIN_VALUE, Long.MAX_VALUE, 1234567890123456789L)) {
            val request = MoneroPqPaymentRequest.MoneroPqPaymentRequestContents(
                amount, ByteArray(0), ByteArray(0), 2_000_000_000_000)
            val envelope = MoneroPqPaymentRequest.sealPaymentRequest(request, payer, requester)
            val opened = MoneroPqPaymentRequest.openPaymentRequest(envelope, payer, requester, 1_000_000_000_000)
            assertEquals(amount, opened.amount, "the amount $amount carries through the little-endian order")
        }
    }
}
