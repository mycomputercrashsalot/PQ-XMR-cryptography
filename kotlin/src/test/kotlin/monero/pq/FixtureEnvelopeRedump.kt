package monero.pq

import kotlin.test.Test
import org.junit.jupiter.api.Tag
import java.io.File
import java.security.KeyFactory
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters

/**
 * Re-seals the corpus fixtures whose envelopes predate a format change: the keys, the
 * payload, and the binding stay exactly what the fixture pins; only the envelope field is
 * rewritten, under the binding the current implementation writes. Phase 0.1's migration
 * tool -- run with FIXTURE_RESEAL_DIR=<the vectors directory> in the environment.
 */
@Tag("unit")
class FixtureEnvelopeRedump {
    @Test
    fun reSealTheFixtures() {
        val outDir = System.getenv("FIXTURE_RESEAL_DIR") ?: return
        val dir = File(outDir)

        val hex = { b: ByteArray -> b.joinToString("") { "%02x".format(it) } }
        val unhex = { s: String ->
            ByteArray(s.length / 2) { ((Character.digit(s[it * 2], 16) shl 4) + Character.digit(s[it * 2 + 1], 16)).toByte() }
        }
        fun keypairOf(node: com.fasterxml.jackson.databind.JsonNode): MoneroPq.MoneroPqKeyPair {
            val factory = KeyFactory.getInstance("XDH")
            return MoneroPq.MoneroPqKeyPair(
                factory.generatePublic(X509EncodedKeySpec(unhex(node.at("/input/x25519PublicKey").asText()))),
                factory.generatePrivate(PKCS8EncodedKeySpec(unhex(node.at("/input/x25519PrivateKey").asText()))),
                MLKEMPublicKeyParameters(org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768, unhex(node.at("/input/mlkemPublicKey").asText())),
                MLKEMPrivateKeyParameters(org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768, unhex(node.at("/input/mlkemPrivateKey").asText())),
            )
        }

        // the hybrid fixture: the v1 envelope re-sealed with the fixture's own keys
        val hybrid = File(dir, "hybrid-envelope-fixture.json")
        if (hybrid.exists()) {
            val root = com.fasterxml.jackson.databind.ObjectMapper().readTree(hybrid)
            val recipient = keypairOf(root)
            val payload = unhex(root.at("/expected/plaintext").asText())
            val aad = root.at("/input/aad").asText().toByteArray(Charsets.US_ASCII)
            val envelope = MoneroPq.encrypt(payload, recipient, aad)
            // the input's envelope field, rewritten in place with the same json shape
            val updated = com.fasterxml.jackson.databind.ObjectMapper().readTree(hybrid.readText()) as com.fasterxml.jackson.databind.node.ObjectNode
            (updated.get("input") as com.fasterxml.jackson.databind.node.ObjectNode)
                .put("envelope", hex(envelope))
            hybrid.writeText(updated.toString() + "\n")
            println("re-sealed: ${hybrid.name}")
        }

        // the v3 fixture: the triple's keys, the triple's seal
        val v3 = File(dir, "v3-fixture.json")
        if (v3.exists()) {
            val root = com.fasterxml.jackson.databind.ObjectMapper().readTree(v3)
            val factory = KeyFactory.getInstance("XDH")
            val triple = MoneroPq.MoneroPqTripleKeyPair(
                factory.generatePublic(X509EncodedKeySpec(unhex(root.at("/input/x25519PublicKey").asText()))),
                factory.generatePrivate(PKCS8EncodedKeySpec(unhex(root.at("/input/x25519PrivateKey").asText()))),
                MLKEMPublicKeyParameters(org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768, unhex(root.at("/input/mlkem768PublicKey").asText())),
                MLKEMPrivateKeyParameters(org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768, unhex(root.at("/input/mlkem768PrivateKey").asText())),
                MLKEMPublicKeyParameters(org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_1024, unhex(root.at("/input/mlkem1024PublicKey").asText())),
                MLKEMPrivateKeyParameters(org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_1024, unhex(root.at("/input/mlkem1024PrivateKey").asText())),
            )
            val payload = unhex(root.at("/expected/plaintext").asText())
            val aad = root.at("/input/aad").asText().toByteArray(Charsets.US_ASCII)
            val envelope = MoneroPq.encryptTriple(payload, triple, aad)
            val updated = com.fasterxml.jackson.databind.ObjectMapper().readTree(v3.readText()) as com.fasterxml.jackson.databind.node.ObjectNode
            (updated.get("input") as com.fasterxml.jackson.databind.node.ObjectNode).put("envelope", hex(envelope))
            v3.writeText(updated.toString() + "\n")
            println("re-sealed: ${v3.name}")
        }

        // the v2 fixture: the recipient's pair plus the sender's signing pair
        val v2 = File(dir, "v2-fixture.json")
        if (v2.exists()) {
            val root = com.fasterxml.jackson.databind.ObjectMapper().readTree(v2)
            val factory = KeyFactory.getInstance("XDH")
            val recipient = MoneroPq.MoneroPqKeyPair(
                factory.generatePublic(X509EncodedKeySpec(unhex(root.at("/input/x25519PublicKey").asText()))),
                factory.generatePrivate(PKCS8EncodedKeySpec(unhex(root.at("/input/x25519PrivateKey").asText()))),
                MLKEMPublicKeyParameters(org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768, unhex(root.at("/input/mlkemPublicKey").asText())),
                MLKEMPrivateKeyParameters(org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768, unhex(root.at("/input/mlkemPrivateKey").asText())),
            )
            val sender = MoneroPq.MoneroPqSigningKeyPair(
                unhex(root.at("/input/ed25519PublicKey").asText()),
                unhex(root.at("/input/ed25519PrivateKey").asText()),
                unhex(root.at("/input/mldsa65PublicKey").asText()),
                unhex(root.at("/input/mldsa65PrivateKey").asText()),
            )
            val payload = unhex(root.at("/expected/plaintext").asText())
            val aad = root.at("/input/aad").asText().toByteArray(Charsets.US_ASCII)
            val envelope = MoneroPq.sealAuthenticated(payload, recipient, sender, aad)
            val updated = com.fasterxml.jackson.databind.ObjectMapper().readTree(v2.readText()) as com.fasterxml.jackson.databind.node.ObjectNode
            (updated.get("input") as com.fasterxml.jackson.databind.node.ObjectNode).put("envelope", hex(envelope))
            v2.writeText(updated.toString() + "\n")
            println("re-sealed: ${v2.name}")
        }
    }
}
