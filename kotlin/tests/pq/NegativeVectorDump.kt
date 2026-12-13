package monero.pq

import kotlin.test.Test
import org.junit.jupiter.api.Tag

/**
 * Dumps the negative vectors of the newer entries: the triple's and the quad's tampered and
 * truncated envelopes, every one answering the uniform rejection -- the corpus's negative
 * coverage held only the first entry's shape, and the plan's phase 3.3 asks the newer
 * entries' negatives to exist. Run with NEGATIVE_OUT=<the vectors directory>.
 */
@Tag("unit")
class NegativeVectorDump {
    @Test
    fun dumpTheNegatives() {
        val outDir = System.getenv("NEGATIVE_OUT") ?: return
        val hex = { b: ByteArray -> b.joinToString("") { "%02x".format(it) } }
        val payload = "the payload of the negative vectors".toByteArray(Charsets.US_ASCII)
        val aad = "the negative binding".toByteArray(Charsets.US_ASCII)

        fun write(name: String, algorithm: String, input: Map<String, String>, note: String) {
            val w = java.io.PrintWriter(java.io.File(outDir, name))
            w.println("{")
            w.println("  \"algorithm\": \"$algorithm\",")
            w.println("  \"parameterSet\": \"768\",")
            w.println("  \"direction\": \"decrypt\",")
            w.println("  \"input\": {")
            input.entries.forEachIndexed { i, (k, v) ->
                w.println("    \"$k\": \"$v\"${if (i < input.size - 1) "," else ""}")
            }
            w.println("  },")
            w.println("  \"expected\": null,")
            w.println("  \"failureMode\": \"uniform-rejection\",")
            w.println("  \"provenance\": {")
            w.println("    \"source\": \"monero-kotlin MoneroPq\",")
            w.println("    \"note\": \"$note\"")
            w.println("  }")
            w.println("}")
            w.close()
        }

        // the triple's negatives: the tampered ciphertext and the trailing bytes
        run {
            val owner = MoneroPq.generateTripleKeyPair()
            val envelope = MoneroPq.encryptTriple(payload, owner, aad)
            val tampered = envelope.copyOf()
            tampered[tampered.size / 2] = (tampered[tampered.size / 2] + 1).toByte()
            write("triple-envelope-reject-tampered.json", "triple-x25519-mlkem768-mlkem1024-aes256gcm", mapOf(
                "x25519PublicKey" to hex(owner.x25519Public.encoded),
                "x25519PrivateKey" to hex(owner.x25519Private.encoded),
                "mlkem768PublicKey" to hex(owner.mlkem768Public.encoded),
                "mlkem768PrivateKey" to hex(owner.mlkem768Private.encoded),
                "mlkem1024PublicKey" to hex(owner.mlkem1024Public.encoded),
                "mlkem1024PrivateKey" to hex(owner.mlkem1024Private.encoded),
                "aad" to String(aad, Charsets.US_ASCII),
                "envelope" to hex(tampered),
            ), "the triple's ciphertext byte flipped, which no opener may survive")
            write("triple-envelope-reject-trailing.json", "triple-x25519-mlkem768-mlkem1024-aes256gcm", mapOf(
                "x25519PublicKey" to hex(owner.x25519Public.encoded),
                "x25519PrivateKey" to hex(owner.x25519Private.encoded),
                "mlkem768PublicKey" to hex(owner.mlkem768Public.encoded),
                "mlkem768PrivateKey" to hex(owner.mlkem768Private.encoded),
                "mlkem1024PublicKey" to hex(owner.mlkem1024Public.encoded),
                "mlkem1024PrivateKey" to hex(owner.mlkem1024Private.encoded),
                "aad" to String(aad, Charsets.US_ASCII),
                "envelope" to hex(envelope + byteArrayOf(0)),
            ), "the trailing byte after the seal, which the whole-frame reader refuses")
        }

        // the quad's negatives: the tampered hqc field and the wrong version byte
        run {
            val owner = MoneroPq.generateQuadKeyPair()
            val envelope = MoneroPq.encryptQuad(payload, owner, aad)
            val tampered = envelope.copyOf()
            tampered[tampered.size / 2] = (tampered[tampered.size / 2] + 1).toByte()
            write("quad-envelope-reject-tampered.json", "quad-x25519-mlkem768-mlkem1024-hqc128-aes256gcm", mapOf(
                "x25519PublicKey" to hex(owner.x25519Public.encoded),
                "x25519PrivateKey" to hex(owner.x25519Private.encoded),
                "mlkem768PublicKey" to hex(owner.mlkem768Public.encoded),
                "mlkem768PrivateKey" to hex(owner.mlkem768Private.encoded),
                "mlkem1024PublicKey" to hex(owner.mlkem1024Public.encoded),
                "mlkem1024PrivateKey" to hex(owner.mlkem1024Private.encoded),
                "hqcPublicKey" to hex(owner.hqcPublic.encoded),
                "hqcPrivateKey" to hex(owner.hqcPrivate.encoded),
                "aad" to String(aad, Charsets.US_ASCII),
                "envelope" to hex(tampered),
            ), "the quad's mid-envelope byte flipped, which no opener may survive")
            val flipped = envelope.copyOf()
            flipped[0] = 0x01
            write("quad-envelope-reject-version.json", "quad-x25519-mlkem768-mlkem1024-hqc128-aes256gcm", mapOf(
                "x25519PublicKey" to hex(owner.x25519Public.encoded),
                "x25519PrivateKey" to hex(owner.x25519Private.encoded),
                "mlkem768PublicKey" to hex(owner.mlkem768Public.encoded),
                "mlkem768PrivateKey" to hex(owner.mlkem768Private.encoded),
                "mlkem1024PublicKey" to hex(owner.mlkem1024Public.encoded),
                "mlkem1024PrivateKey" to hex(owner.mlkem1024Private.encoded),
                "hqcPublicKey" to hex(owner.hqcPublic.encoded),
                "hqcPrivateKey" to hex(owner.hqcPrivate.encoded),
                "aad" to String(aad, Charsets.US_ASCII),
                "envelope" to hex(flipped),
            ), "the version byte flipped to the first entry's, which the quad's reader refuses at the parse")
        }
        println("dumped: the four negatives")
    }
}
