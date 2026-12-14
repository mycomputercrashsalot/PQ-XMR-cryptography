package monero.pq

/**
 * The PQ-signed payment request: the object that names an amount, an address, a memo, and an
 * expiry, carried under the second registry entry's authenticated envelope. The expiry is
 * enforced at the open: a request whose moment has passed answers the one uniform rejection,
 * not a warning, so a stale request cannot be paid by a reader that trusts this object.
 *
 * The format, inside the envelope's payload, in the order the bytes land:
 *
 * - the amount, eight bytes, little-endian, the atomic units the Monero ecosystem names
 * - the address, four bytes of big-endian length then the address's bytes in the encoding the
 *   ecosystem's wallets already carry
 * - the memo, four bytes of big-endian length then the bytes, empty when the request carries
 *   none
 * - the expiry, eight bytes, big-endian, the epoch milliseconds after which the request is
 *   stale
 *
 * The reader enforces the expiry against the clock the caller names, so the test holds its
 * own clock and the production caller holds the system's.
 */
object MoneroPqPaymentRequest {

    /**
     * A payment request: the amount in atomic units, the address in its ecosystem encoding,
     * the memo, and the expiry after which the request is stale.
     */
    class MoneroPqPaymentRequestContents(
        val amount: Long,
        val address: ByteArray,
        val memo: ByteArray,
        val expiryEpochMillis: Long,
    )

    /**
     * Seals a payment request to the payer under the requester's signing pair. The request
     * carries its own expiry; the payer's reader enforces it at the open.
     */
    fun sealPaymentRequest(
        request: MoneroPqPaymentRequestContents,
        payer: MoneroPq.MoneroPqKeyPair,
        requester: MoneroPq.MoneroPqSigningKeyPair,
    ): ByteArray {
        val payload = java.io.ByteArrayOutputStream()
        writeLongLittleEndian(payload, request.amount)
        writeField(payload, request.address)
        writeField(payload, request.memo)
        writeLongBigEndian(payload, request.expiryEpochMillis)
        return MoneroPq.sealAuthenticated(payload.toByteArray(), payer, requester)
    }

    /**
     * Opens a payment request the requester sealed. The expiry is enforced: a request whose
     * moment has passed answers the uniform rejection, and so does every other failure -- a
     * forged signature, another requester, a tampered amount. The caller who holds the
     * requester's public halves and the clock tells the honest request from the stale one and
     * from the forged one, and nothing else.
     */
    fun openPaymentRequest(
        envelope: ByteArray,
        payer: MoneroPq.MoneroPqKeyPair,
        requester: MoneroPq.MoneroPqSigningKeyPair,
        nowEpochMillis: Long,
    ): MoneroPqPaymentRequestContents {
        val payload = try {
            MoneroPq.openAuthenticated(envelope, payer, requester)
        } catch (expected: Exception) {
            throw java.security.GeneralSecurityException("the payment request did not open")
        }
        if (payload.size < 8) {
            throw java.security.GeneralSecurityException("the payment request did not open")
        }
        var offset = 0
        val amount = readLongLittleEndian(payload, offset)
        offset += 8
        val (afterAddress, address) = readField(payload, offset)
            ?: throw java.security.GeneralSecurityException("the payment request did not open")
        offset = afterAddress
        val (afterMemo, memo) = readField(payload, offset)
            ?: throw java.security.GeneralSecurityException("the payment request did not open")
        offset = afterMemo
        if (payload.size < offset + 8) {
            throw java.security.GeneralSecurityException("the payment request did not open")
        }
        val expiry = readLongBigEndian(payload, offset)
        offset += 8
        if (offset != payload.size) {
            throw java.security.GeneralSecurityException("the payment request did not open")
        }
        // the expiry is enforced at the open: the stale request is a rejection, not a warning
        if (nowEpochMillis >= expiry) {
            throw java.security.GeneralSecurityException("the payment request did not open")
        }
        return MoneroPqPaymentRequestContents(amount, address, memo, expiry)
    }

    /** Writes the eight bytes of a long, little-endian, the amount's order. */
    private fun writeLongLittleEndian(out: java.io.ByteArrayOutputStream, value: Long) {
        for (shift in 0 until 64 step 8) {
            out.write((value shr shift).toInt() and 0xff)
        }
    }

    /** Reads the eight bytes of a long, little-endian. */
    private fun readLongLittleEndian(bytes: ByteArray, offset: Int): Long {
        var value = 0L
        for (shift in 0 until 64 step 8) {
            value = value or ((bytes[offset + shift / 8].toLong() and 0xff) shl shift)
        }
        return value
    }

    /** Writes the eight bytes of a long, big-endian, the expiry's order. */
    private fun writeLongBigEndian(out: java.io.ByteArrayOutputStream, value: Long) {
        for (shift in 56 downTo 0 step 8) {
            out.write((value shr shift).toInt() and 0xff)
        }
    }

    /** Reads the eight bytes of a long, big-endian. */
    private fun readLongBigEndian(bytes: ByteArray, offset: Int): Long {
        var value = 0L
        for (shift in 56 downTo 0 step 8) {
            value = (value shl 8) or (bytes[offset + (56 - shift) / 8].toLong() and 0xff)
        }
        return value
    }

    /** Writes one length-prefixed field, the four bytes big-endian the envelopes use. */
    private fun writeField(out: java.io.ByteArrayOutputStream, field: ByteArray) {
        out.write(field.size ushr 24)
        out.write(field.size ushr 16)
        out.write(field.size ushr 8)
        out.write(field.size)
        out.write(field)
    }

    /** Reads one length-prefixed field, answering the offset past it and the bytes, or null. */
    private fun readField(payload: ByteArray, offset: Int): Pair<Int, ByteArray>? {
        if (offset < 0 || payload.size < offset + 4) return null
        val length = ((payload[offset].toInt() and 0xff) shl 24) or
            ((payload[offset + 1].toInt() and 0xff) shl 16) or
            ((payload[offset + 2].toInt() and 0xff) shl 8) or
            (payload[offset + 3].toInt() and 0xff)
        if (length < 0 || length > payload.size - (offset + 4)) return null
        return Pair(offset + 4 + length, payload.copyOfRange(offset + 4, offset + 4 + length))
    }
}
