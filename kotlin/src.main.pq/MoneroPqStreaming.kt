package monero.pq

/**
 * The streaming envelope: payloads larger than memory seal and open in chunks, the chunk
 * chain bound by the associated data so a chunk removed, reordered, or replayed from another
 * envelope fails.
 *
 * The format:
 *
 * - the header, the first registry entry's own envelope (version 0x01), carrying the stream
 *   seed and the chunk count as its payload: `[4-byte len + seed 32] [count as 8 raw
 *   big-endian bytes]`
 * - the chunks, each `AES-256-GCM` under the per-chunk key `HKDF(seed, the chunk's index)`,
 *   with the associated data `the caller's aad || the header's SHA-256 || the chunk's index
 *   || the total count` (the caller's binding first, matching the code's write order), so a
 *   chunk from another stream fails on the header digest, a reordered chunk fails on the
 *   index, and a removed chunk fails on the gap the opener walks. Each chunk carries its own
 *   fresh random nonce -- the per-chunk key differs by index, so the nonces never repeat
 *   under one key
 *
 * The stream's reader opens the header first (the first entry's uniform failure), then the
 * chunks in order; every chunk failure answers the one uniform rejection. The chain's
 * binding is the header's digest, so the chunks of two streams sealed to the same recipient
 * with the same count never splice.
 */
object MoneroPqStreaming {

    /** The seed length the stream's header carries. */
    private const val STREAM_SEED_LENGTH: Int = 32

    /** The maximum chunks one stream may carry: the format's bound, tested at the boundary. */
    const val STREAM_MAXIMUM_CHUNKS: Int = 1_000_000

    /**
     * The sealer of one stream: holds the stream seed and the header, and seals the chunks in
     * order. The caller writes the header first, then each chunk as it arrives; payloads
     * larger than memory flow through without ever holding more than one chunk.
     */
    class MoneroPqStreamSealer internal constructor(
        private val seed: ByteArray,
        private val chunkCount: Long,
        private val header: ByteArray,
        private val aad: ByteArray,
    ) {
        private var nextIndex: Long = 0

        /** The header the writer emits first. */
        fun header(): ByteArray = header

        /**
         * Seals the next chunk. The chunks must arrive in order; the sealer answers the
         * chunk's bytes for the reader's next call. A stream sealed past its declared count
         * answers the uniform failure.
         */
        fun sealChunk(chunk: ByteArray): ByteArray {
            if (nextIndex >= chunkCount) {
                throw java.security.GeneralSecurityException("the stream did not open")
            }
            val index = nextIndex++
            return sealOneChunk(seed, index, chunkCount, chunk, aad, header)
        }
    }

    /**
     * The opener of one stream: opens the header, then the chunks in order, verifying the
     * chain binding of each. A chunk out of order, from another stream, or past the declared
     * count answers the one uniform failure.
     */
    class MoneroPqStreamOpener internal constructor(
        private val seed: ByteArray,
        private val chunkCount: Long,
        private val aad: ByteArray,
        private val headerDigest: ByteArray,
    ) {
        private var nextIndex: Long = 0

        /**
         * Opens the next chunk. The chunks must arrive in the order the sealer wrote them;
         * the opener answers the chunk's payload. The last chunk the opener answers carries
         * the stream's end.
         */
        fun openChunk(chunk: ByteArray): ByteArray {
            if (nextIndex >= chunkCount) {
                throw java.security.GeneralSecurityException("the stream did not open")
            }
            val index = nextIndex++
            return openOneChunk(seed, index, chunkCount, chunk, aad, headerDigest)
        }

        /** Whether every declared chunk has opened. */
        fun atEnd(): Boolean = nextIndex >= chunkCount
    }

    /**
     * Starts a stream of `chunkCount` chunks to the recipient. The header travels first; the
     * chunks follow in order.
     */
    fun startStream(
        recipient: MoneroPq.MoneroPqKeyPair,
        chunkCount: Long,
        aad: ByteArray = ByteArray(0),
    ): MoneroPqStreamSealer {
        if (chunkCount < 1 || chunkCount > STREAM_MAXIMUM_CHUNKS) {
            throw java.security.GeneralSecurityException("the stream did not open")
        }
        try {
            val seed = ByteArray(STREAM_SEED_LENGTH)
            java.security.SecureRandom().nextBytes(seed)
            // the header's payload: the seed and the count, the first entry's envelope over
            // both, so the stream's key material travels under the registry's own seal
            val payload = java.io.ByteArrayOutputStream()
            payload.write(seed.size ushr 24); payload.write(seed.size ushr 16)
            payload.write(seed.size ushr 8); payload.write(seed.size)
            payload.write(seed)
            for (shift in 56 downTo 0 step 8) {
                payload.write((chunkCount shr shift).toInt() and 0xff)
            }
            val header = MoneroPq.encrypt(payload.toByteArray(), recipient, aad)
            return MoneroPqStreamSealer(seed, chunkCount, header, aad)
        } catch (failure: java.security.GeneralSecurityException) {
            throw failure
        } catch (failure: Exception) {
            throw java.security.GeneralSecurityException("the stream did not open")
        }
    }

    /**
     * Opens a stream's header and answers the opener. The header is the first entry's own
     * envelope; its uniform failure answers every malformed header.
     */
    fun openStream(
        header: ByteArray,
        recipient: MoneroPq.MoneroPqKeyPair,
        aad: ByteArray = ByteArray(0),
    ): MoneroPqStreamOpener {
        try {
            val payload = MoneroPq.decrypt(header, recipient, aad)
            if (payload.size < 4 + STREAM_SEED_LENGTH) {
                throw java.security.GeneralSecurityException("the stream did not open")
            }
            val seedLength = ((payload[0].toInt() and 0xff) shl 24) or
                ((payload[1].toInt() and 0xff) shl 16) or
                ((payload[2].toInt() and 0xff) shl 8) or
                (payload[3].toInt() and 0xff)
            if (seedLength != STREAM_SEED_LENGTH) {
                throw java.security.GeneralSecurityException("the stream did not open")
            }
            if (payload.size < 4 + STREAM_SEED_LENGTH + 8) {
                throw java.security.GeneralSecurityException("the stream did not open")
            }
            val seed = payload.copyOfRange(4, 4 + STREAM_SEED_LENGTH)
            if (payload.size != 4 + STREAM_SEED_LENGTH + 8) {
                throw java.security.GeneralSecurityException("the stream did not open")
            }
            var chunkCount = 0L
            for (i in 0 until 8) {
                chunkCount = (chunkCount shl 8) or (payload[4 + STREAM_SEED_LENGTH + i].toLong() and 0xff)
            }
            if (chunkCount < 1 || chunkCount > STREAM_MAXIMUM_CHUNKS) {
                throw java.security.GeneralSecurityException("the stream did not open")
            }
            val headerDigest = java.security.MessageDigest.getInstance("SHA-256").digest(header)
            return MoneroPqStreamOpener(seed, chunkCount, aad, headerDigest)
        } catch (failure: java.security.GeneralSecurityException) {
            throw failure
        } catch (failure: Exception) {
            throw java.security.GeneralSecurityException("the stream did not open")
        }
    }

    /** Seals one chunk under the per-chunk key with the chain binding. */
    private fun sealOneChunk(
        seed: ByteArray,
        index: Long,
        chunkCount: Long,
        chunk: ByteArray,
        aad: ByteArray,
        header: ByteArray,
    ): ByteArray {
        val headerDigest = java.security.MessageDigest.getInstance("SHA-256").digest(header)
        val chunkKey = deriveChunkKey(seed, index)
        val nonce = ByteArray(12)
        java.security.SecureRandom().nextBytes(nonce)
        val chain = buildChainAad(headerDigest, index, chunkCount, aad)
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE,
            javax.crypto.spec.SecretKeySpec(chunkKey, "AES"),
            javax.crypto.spec.GCMParameterSpec(128, nonce))
        cipher.updateAAD(chain)
        val sealed = cipher.doFinal(chunk)
        val out = java.io.ByteArrayOutputStream()
        writeLong(out, index)
        out.write(nonce)
        out.write(sealed)
        chunkKey.fill(0)
        return out.toByteArray()
    }

    /** Opens one chunk, verifying the chain binding and the index. */
    private fun openOneChunk(
        seed: ByteArray,
        index: Long,
        chunkCount: Long,
        chunk: ByteArray,
        aad: ByteArray,
        headerDigest: ByteArray,
    ): ByteArray {
        // the chunk key, held where the failure path can wipe it
        var chunkKey: ByteArray? = null
        try {
            if (chunk.size < 8 + 12) {
                throw java.security.GeneralSecurityException("the stream did not open")
            }
            val nonce = chunk.copyOfRange(8, 8 + 12)
            val sealed = chunk.copyOfRange(8 + 12, chunk.size)
            chunkKey = deriveChunkKey(seed, index)
            val chain = buildChainAad(headerDigest, index, chunkCount, aad)
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(javax.crypto.Cipher.DECRYPT_MODE,
                javax.crypto.spec.SecretKeySpec(chunkKey!!, "AES"),
                javax.crypto.spec.GCMParameterSpec(128, nonce))
            cipher.updateAAD(chain)
            val plaintext = cipher.doFinal(sealed)
            chunkKey!!.fill(0)
            return plaintext
        } catch (failure: Exception) {
            // the one uniform failure, the catch-all the v1 holds: the JDK's raw
            // AEADBadTagException must not escape and tell the caller whether the chunk's
            // index matched the opener's position -- which the wave-6 red team found this
            // reader doing. the chunk key wipes here too: the failure path is a path
            chunkKey?.fill(0)
            throw java.security.GeneralSecurityException("the stream did not open")
        }
    }

    /** The per-chunk key: a double-HMAC construction over the seed with the chunk's index
     * as the info -- extract with the seed, expand with the extracted block. Not the
     * HKDF of the named standard, but the same shape: two HMAC-SHA-256 passes, the first
     * mixing the seed with the index, the second deriving the block from the mix. The
     * honest name, which the wave-6 red team asked for. */
    private fun deriveChunkKey(seed: ByteArray, index: Long): ByteArray {
        val info = ByteArray(8)
        for (shift in 56 downTo 0 step 8) {
            info[7 - shift / 8] = ((index shr shift).toInt() and 0xff).toByte()
        }
        val hkdf = javax.crypto.spec.SecretKeySpec(seed, "HmacSHA256").let {
            val mac = javax.crypto.Mac.getInstance("HmacSHA256")
            mac.init(it)
            mac.doFinal(info)
        }
        // the extract-then-expand: the seed as the IKM, the derived block as the key
        val hkdf2 = javax.crypto.Mac.getInstance("HmacSHA256")
        hkdf2.init(javax.crypto.spec.SecretKeySpec(hkdf, "HmacSHA256"))
        hkdf2.update(ByteArray(0))
        val key = hkdf2.doFinal(info)
        return key
    }

    /** The chain's associated data: the header's digest, the index, the count, the caller's
     * binding -- so a chunk removed, reordered, or replayed from another stream fails. */
    private fun buildChainAad(headerDigest: ByteArray, index: Long, chunkCount: Long, aad: ByteArray): ByteArray {
        // the aad's length rides first: the same discipline the suite list and the multi-recipient
        // wrap hold, so the variable aad cannot bleed into the fixed fields that follow it
        val out = java.io.ByteArrayOutputStream()
        out.write(aad.size ushr 24)
        out.write(aad.size ushr 16)
        out.write(aad.size ushr 8)
        out.write(aad.size)
        out.write(aad)
        out.write(headerDigest)
        writeLong(out, index)
        writeLong(out, chunkCount)
        return out.toByteArray()
    }

    /** Writes a long as eight big-endian bytes. */
    private fun writeLong(out: java.io.ByteArrayOutputStream, value: Long) {
        for (shift in 56 downTo 0 step 8) {
            out.write((value shr shift).toInt() and 0xff)
        }
    }
}
