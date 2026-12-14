package monero.pq

import kotlin.test.Test
import org.junit.jupiter.api.Tag

/**
 * Dumps the quad fixture of the kotlin lane: the four halves of the key pair, the payload, the
 * binding, and the envelope this lane seals -- the per-lane fixture the corpus holds beside the
 * c lane's own, because the hqc vintage skew keeps the lanes from opening each other's quads
 * (BC's round-3 shapes against the vendored liboqs's round-4); what the two fixtures pin
 * together is the format agreement: the version byte, the field order, the lengths each lane's
 * own vintage answers. Run with QUAD_FIXTURE_OUT=<the vectors directory> in the environment.
 */
@Tag("unit")
class QuadFixtureDump {
    @Test
    fun dumpTheQuadFixture() {
        val outDir = System.getenv("QUAD_FIXTURE_OUT") ?: return
        val hex = { b: ByteArray -> b.joinToString("") { "%02x".format(it) } }

        val owner = MoneroPq.generateQuadKeyPair()
        val payload = "the payload of the four-way combiner's fixture".toByteArray(Charsets.US_ASCII)
        val aad = "the quad fixture's binding".toByteArray(Charsets.US_ASCII)
        val envelope = MoneroPq.encryptQuad(payload, owner, aad)

        val json = java.io.StringWriter()
        val w = java.io.PrintWriter(json)
        w.println("{")
        w.println("  \"algorithm\": \"quad-x25519-mlkem768-mlkem1024-hqc128-aes256gcm\",")
        w.println("  \"parameterSet\": \"128\",")
        w.println("  \"direction\": \"decrypt\",")
        w.println("  \"input\": {")
        w.println("    \"x25519PublicKey\": \"${hex(owner.x25519Public.encoded)}\",")
        w.println("    \"x25519PrivateKey\": \"${hex(owner.x25519Private.encoded)}\",")
        w.println("    \"mlkem768PublicKey\": \"${hex(owner.mlkem768Public.encoded)}\",")
        w.println("    \"mlkem768PrivateKey\": \"${hex(owner.mlkem768Private.encoded)}\",")
        w.println("    \"mlkem1024PublicKey\": \"${hex(owner.mlkem1024Public.encoded)}\",")
        w.println("    \"mlkem1024PrivateKey\": \"${hex(owner.mlkem1024Private.encoded)}\",")
        w.println("    \"hqcPublicKey\": \"${hex(owner.hqcPublic.encoded)}\",")
        w.println("    \"hqcPrivateKey\": \"${hex(owner.hqcPrivate.encoded)}\",")
        w.println("    \"envelope\": \"${hex(envelope)}\",")
        w.println("    \"aad\": \"${String(aad, Charsets.US_ASCII)}\"")
        w.println("  },")
        w.println("  \"expected\": {")
        w.println("    \"plaintext\": \"${hex(payload)}\"")
        w.println("  },")
        w.println("  \"failureMode\": null,")
        w.println("  \"provenance\": {")
        w.println("    \"source\": \"monero-kotlin MoneroPq\",")
        w.println("    \"sealedBy\": \"MoneroPq.encryptQuad\",")
        w.println("    \"note\": \"the kotlin lane's quad, bouncy castle's hqc round-3 shapes (the sixteen-byte secret); the c lane's fixture holds the liboqs round-4 shapes beside it -- the format agreement, not the crypto agreement, while the vintages differ\"")
        w.println("  }")
        w.println("}")
        w.close()
        java.io.File(outDir, "quad-kotlin-fixture.json").writeText(json.toString())
        println("dumped: quad-kotlin-fixture.json")
    }
}
