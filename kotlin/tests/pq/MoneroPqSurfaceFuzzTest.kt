package monero.pq

import kotlin.test.Test
import org.junit.jupiter.api.Tag

/**
 * The standing fuzzer over every public surface of the registry: a seeded random walk that
 * mutates envelopes, wallets, requests, streams, and multi-recipient frames, and asserts the
 * one invariant that must never break -- every rejection answers the uniform failure of its
 * surface, and every honest round trip answers its payload. The walk runs a fixed seed in CI
 * (the regression corpus: any input that ever broke a surface joins the walk's seed list) and
 * a fresh seed when the environment names one, so the nightly budget explores and the CI
 * budget pins.
 */
@Tag("unit")
class MoneroPqSurfaceFuzzTest {

    /** The seeded random source of the walk. */
    private class Walk(seed: Long) {
        private val random = java.util.Random(seed)
        fun byte(): Int = random.nextInt(256)
        fun small(): Int = random.nextInt(64)
        fun span(size: Int): Int = random.nextInt(size)
        fun pick(list: List<Any>): Any = list[random.nextInt(list.size)]
        fun chance(numerator: Int, denominator: Int): Boolean = random.nextInt(denominator) < numerator
    }

    /**
     * The regression corpus's seed list: every seed that ever heard a break. A new input
     * that breaks a surface joins this list with its finding's number, so the CI budget
     * replays the history of every break the walk has found -- the corpus grows only when
     * a new branch is found, never on a schedule.
     */
    private val regressionSeeds: List<Long> by lazy {
        // the corpus file's own list, read once: the seeds live in the attested corpus both
        // trees hold, so the history travels with the vectors and the append-only discipline
        // is a file change the attestation signs, not a source edit a refactor can drop
        val stream = java.io.ByteArrayInputStream(javaClass.getResourceAsStream("/pq/vectors/fuzz-regression-seeds.json")!!.readBytes())
        val text = String(stream.readAllBytes())
        Regex(""""seeds"\s*:\s*\[([^]]*)]""").find(text)!!.groupValues[1]
            .split(",").mapNotNull { it.trim().toLongOrNull() }
    }

    @Test
    fun testTheRandomWalkNeverBreaksTheUniformFailure() {
        val seed = System.getenv("FUZZ_SEED")?.toLongOrNull() ?: 20261209L
        val walk = Walk(seed)
        val surfaces = listOf("envelope", "walletFile", "paymentRequest", "multiRecipient", "stream", "quad", "suiteList")

        for (round in 0 until 500) {
            val surface = walk.pick(surfaces)
            try {
                when (surface) {
                    "envelope" -> walkTheEnvelope(walk)
                    "walletFile" -> walkTheWalletFile(walk)
                    "paymentRequest" -> walkThePaymentRequest(walk)
                    "multiRecipient" -> walkTheMultiRecipient(walk)
                    "stream" -> walkTheStream(walk)
                    "quad" -> walkTheQuad(walk)
                    "suiteList" -> walkTheSuiteList(walk)
                }
            } catch (failure: java.security.GeneralSecurityException) {
                // the uniform failure: the walk's mutation answered a rejection, which is
                // the expected outcome -- and the message must be the surface's own, not a
                // JDK subclass's distinguishable text
                val expected = when (surface) {
                    "stream" -> "the stream did not open"
                    "walletFile" -> "the wallet file did not open"
                    "paymentRequest" -> "the payment request did not open"
                    else -> "the envelope did not open" // the quad and the suite list answer the envelope's own message
                }
                if (failure.message != expected ||
                    failure.javaClass != java.security.GeneralSecurityException::class.java) {
                    throw AssertionError("the surface $surface at round $round escaped the uniform failure: ${failure.javaClass.simpleName}: ${failure.message}", failure)
                }
            } catch (failure: Throwable) {
                // any other exception type escapes the uniform failure's promise: the walk
                // records it and fails loudly, naming the surface and the round
                throw AssertionError("the surface $surface at round $round escaped the uniform failure: ${failure.javaClass.simpleName}: ${failure.message}", failure)
            }
        }
    }

    @Test
    fun testTheManySeedSweepHoldsTheUniformFailure() {
        // the open-path sweep: ten seeds, each the full walk, the aggregate a nightly can
        // crank through the FUZZ_SEED and FUZZ_ROUNDS the workflow already names. the seeds
        // are deterministic (the first ten of the recorded epoch) so the sweep's history is
        // reproducible; a seed that hears a break joins the corpus's append-only list
        val rounds = System.getenv("FUZZ_ROUNDS")?.toIntOrNull() ?: 500
        val sweepSeeds = (0 until 10).map { 20261210L + it }
        for (seed in sweepSeeds) {
            val walk = Walk(seed)
            val surfaces = listOf("envelope", "walletFile", "paymentRequest", "multiRecipient", "stream", "quad", "suiteList")
            for (round in 0 until rounds) {
                val surface = walk.pick(surfaces)
                try {
                    when (surface) {
                        "envelope" -> walkTheEnvelope(walk)
                        "walletFile" -> walkTheWalletFile(walk)
                        "paymentRequest" -> walkThePaymentRequest(walk)
                        "multiRecipient" -> walkTheMultiRecipient(walk)
                        "stream" -> walkTheStream(walk)
                        "quad" -> walkTheQuad(walk)
                        "suiteList" -> walkTheSuiteList(walk)
                    }
                } catch (failure: java.security.GeneralSecurityException) {
                    val expected = when (surface) {
                        "stream" -> "the stream did not open"
                        "walletFile" -> "the wallet file did not open"
                        "paymentRequest" -> "the payment request did not open"
                        else -> "the envelope did not open"
                    }
                    if (failure.message != expected ||
                        failure.javaClass != java.security.GeneralSecurityException::class.java) {
                        throw AssertionError("the seed $seed at round $round escaped the uniform failure on $surface: ${failure.javaClass.simpleName}: ${failure.message}", failure)
                    }
                } catch (failure: Throwable) {
                    throw AssertionError("the seed $seed at round $round escaped the uniform failure on $surface: ${failure.javaClass.simpleName}: ${failure.message}", failure)
                }
            }
        }
    }

    @Test
    fun testTheRegressionSeedsReplayTheirHistory() {
        // every seed that ever heard a break replays green: the corpus's own discipline,
        // the list that grows only when a new branch is found
        for (seed in regressionSeeds) {
            val walk = Walk(seed)
            val surfaces = listOf("envelope", "walletFile", "paymentRequest", "multiRecipient", "stream", "quad", "suiteList")
            for (round in 0 until 500) {
                val surface = walk.pick(surfaces)
                try {
                    when (surface) {
                        "envelope" -> walkTheEnvelope(walk)
                        "walletFile" -> walkTheWalletFile(walk)
                        "paymentRequest" -> walkThePaymentRequest(walk)
                        "multiRecipient" -> walkTheMultiRecipient(walk)
                        "stream" -> walkTheStream(walk)
                    }
                } catch (failure: java.security.GeneralSecurityException) {
                    // the uniform failure: the replay's expected outcome
                } catch (failure: Throwable) {
                    throw AssertionError("the regression seed $seed at round $round escaped the uniform failure: ${failure.javaClass.simpleName}: ${failure.message}", failure)
                }
            }
        }
    }

    /** Walks the first entry's envelope: seal, mutate, open. */
    private fun walkTheEnvelope(walk: Walk) {
        val recipient = MoneroPq.generateKeyPair()
        val payload = ByteArray(walk.small()) { walk.byte().toByte() }
        val envelope = MoneroPq.encrypt(payload, recipient)
        if (walk.chance(1, 2)) {
            val mutated = envelope.copyOf()
            for (i in 0 until walk.small()) {
                mutated[walk.span(mutated.size)] = walk.byte().toByte()
            }
            try {
                MoneroPq.decrypt(mutated, recipient) // may reject or (rarely) open -- either is fine
            } catch (failure: java.security.GeneralSecurityException) {
                // the uniform failure's message and class, asserted on every rejection the
                // walk hears -- the wave-6 red team's finding was a subclass escaping
                if (failure.message != "the envelope did not open" ||
                    failure.javaClass != java.security.GeneralSecurityException::class.java) {
                    throw AssertionError("the envelope's rejection escaped the uniform failure: ${failure.javaClass.simpleName}: ${failure.message}", failure)
                }
            }
        } else {
            val opened = MoneroPq.decrypt(envelope, recipient)
            check(opened.contentEquals(payload))
        }
    }

    /** Walks the wallet file v2: build from the spec, mutate, open. */
    private fun walkTheWalletFile(walk: Walk) {
        val owner = MoneroPq.generateKeyPair()
        val payload = java.io.ByteArrayOutputStream()
        for (length in listOf(32, 32, 32)) {
            payload.write(length ushr 24); payload.write(length ushr 16)
            payload.write(length ushr 8); payload.write(length)
            payload.write(ByteArray(length) { walk.byte().toByte() })
        }
        val envelope = MoneroPq.encrypt(payload.toByteArray(), owner)
        val file = java.io.ByteArrayOutputStream()
        file.write(MoneroPqWalletFile.MAGIC)
        file.write(MoneroPqWalletFile.VERSION)
        file.write(MoneroPqWalletFile.FIRST_ENTRY)
        file.write(envelope.size ushr 24); file.write(envelope.size ushr 16)
        file.write(envelope.size ushr 8); file.write(envelope.size)
        file.write(envelope)
        val bytes = file.toByteArray()
        if (walk.chance(1, 2)) {
            val mutated = bytes.copyOf()
            for (i in 0 until walk.small()) {
                mutated[walk.small().coerceAtMost(mutated.size - 1)] = walk.byte().toByte()
            }
            MoneroPqWalletFile.openWalletFileV2(mutated, owner)
        } else {
            MoneroPqWalletFile.openWalletFileV2(bytes, owner)
        }
    }

    /** Walks the payment request: seal, mutate, open under a random clock. */
    private fun walkThePaymentRequest(walk: Walk) {
        val payer = MoneroPq.generateKeyPair()
        val requester = MoneroPq.generateSigningKeyPair()
        val request = MoneroPqPaymentRequest.MoneroPqPaymentRequestContents(
            walk.byte().toLong() * 1_000_003,
            ByteArray(walk.small()) { walk.byte().toByte() },
            ByteArray(walk.small()) { walk.byte().toByte() },
            2_000_000_000_000)
        val envelope = MoneroPqPaymentRequest.sealPaymentRequest(request, payer, requester)
        if (walk.chance(1, 2)) {
            val mutated = envelope.copyOf()
            mutated[walk.small().coerceAtMost(mutated.size - 1)] = walk.byte().toByte()
            MoneroPqPaymentRequest.openPaymentRequest(mutated, payer, requester, 1_000_000_000_000)
        } else {
            MoneroPqPaymentRequest.openPaymentRequest(envelope, payer, requester, 1_000_000_000_000)
        }
    }

    /** Walks the multi-recipient frame: a small list, a random position, mutations. */
    private fun walkTheMultiRecipient(walk: Walk) {
        val recipients = (0 until 1 + walk.small() / 16).map { MoneroPq.generateKeyPair() }
        if (recipients.isEmpty()) return
        val payload = ByteArray(walk.small()) { walk.byte().toByte() }
        val envelope = MoneroPq.encryptMultiRecipient(payload, recipients)
        val position = walk.small() % recipients.size
        if (walk.chance(1, 2)) {
            val mutated = envelope.copyOf()
            mutated[walk.small().coerceAtMost(mutated.size - 1)] = walk.byte().toByte()
            MoneroPq.decryptMultiRecipient(mutated, recipients[position], position)
        } else {
            MoneroPq.decryptMultiRecipient(envelope, recipients[position], position)
        }
    }

    /** Walks the stream: seal chunks, mutate one, open in order. */
    private fun walkTheStream(walk: Walk) {
        val recipient = MoneroPq.generateKeyPair()
        val chunkCount = 1 + walk.small() / 8
        val sealer = MoneroPqStreaming.startStream(recipient, chunkCount.toLong())
        val chunks = (0 until chunkCount).map { sealer.sealChunk(ByteArray(walk.small()) { walk.byte().toByte() }) }
        val opener = MoneroPqStreaming.openStream(sealer.header(), recipient)
        val mutateAt = if (walk.chance(1, 2)) walk.small() % chunkCount else -1
        for ((i, chunk) in chunks.withIndex()) {
            val offered = if (i == mutateAt) {
                val mutated = chunk.copyOf()
                mutated[walk.small().coerceAtMost(mutated.size - 1)] = walk.byte().toByte()
                mutated
            } else chunk
            try {
                opener.openChunk(offered)
            } catch (failure: java.security.GeneralSecurityException) {
                // the mutated chunk rejects; the walk continues from the next surface
                return
            }
        }
    }

    private fun walkTheQuad(walk: Walk) {
        val recipient = MoneroPq.generateQuadKeyPair()
        val payload = ByteArray(walk.small()) { walk.byte().toByte() }
        val envelope = MoneroPq.encryptQuad(payload, recipient)
        val mutated = envelope.copyOf()
        // the whole span's fair game: any byte the walk names, and the byte it writes always
        // differs from the one it finds -- a mutation that writes the same byte is no
        // mutation, and the walk found one at round 254 once, the honest catch that shaped
        // this line
        val at = walk.small() % mutated.size
        mutated[at] = (mutated[at].toInt() xor (1 + walk.small() % 255)).toByte()
        try {
            MoneroPq.decryptQuad(mutated, recipient)
            // the mutation may land in the sealed payload's own randomness and still open:
            // a one-byte change in the plaintext's copy the gcm tag answers, so an open here
            // means the mutation touched nothing the envelope authenticates -- impossible
            // by the format's design, so the walk treats an open as an escape
            throw AssertionError("the quad envelope opened under a mutation the tag should answer")
        } catch (failure: java.security.GeneralSecurityException) {
            // the uniform rejection: the expected outcome
        }
    }

    private fun walkTheSuiteList(walk: Walk) {
        val recipient = MoneroPq.generateKeyPair()
        val payload = ByteArray(walk.small()) { walk.byte().toByte() }
        val suites = MoneroPq.suiteListOf(1, 3)
        val envelope = MoneroPq.encryptWithSuites(payload, recipient, suites)
        // the walk mutates either the envelope or the reader's list: both must answer the
        // one failure, since the binding covers them together
        if (walk.chance(1, 2)) {
            val mutated = envelope.copyOf()
            val at = walk.small() % mutated.size
            mutated[at] = (mutated[at].toInt() xor (1 + walk.small() % 255)).toByte()
            try {
                MoneroPq.decryptWithSuites(mutated, recipient, suites)
                throw AssertionError("the suite-list envelope opened under a mutation the tag should answer")
            } catch (failure: java.security.GeneralSecurityException) {
                // the uniform rejection
            }
        } else {
            // the reader's list differs: a version dropped or another joined
            val other = if (walk.chance(1, 2)) MoneroPq.suiteListOf(1) else MoneroPq.suiteListOf(1, 3, 4)
            try {
                MoneroPq.decryptWithSuites(envelope, recipient, other)
                throw AssertionError("the suite-list envelope opened under a list the sender did not bind")
            } catch (failure: java.security.GeneralSecurityException) {
                // the uniform rejection
            }
        }
    }
}
