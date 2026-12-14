package monero.pq

import kotlin.test.Test
import kotlin.test.assertContentEquals
import org.junit.jupiter.api.Tag

/**
 * The registry's cross-release compatibility drill: the envelopes the fixture pins, sealed
 * under fixed keys by the release that wrote the fixture, must open under this reader -- the
 * proof a future release does not retire its predecessors' envelopes, which is the registry's
 * own promise. The fixture is the corpus's file, regenerated only by the dump tool under the
 * environment's named directory; the drill reads it, never re-seals it.
 */
@Tag("unit")
class MoneroPqRegistryCompatDrillTest {

    private fun hex(string: String): ByteArray =
        ByteArray(string.length / 2) {
            ((Character.digit(string[it * 2], 16) shl 4) + Character.digit(string[it * 2 + 1], 16)).toByte()
        }

    private fun theFixture(): Map<String, Any> {
        val stream = javaClass.classLoader.getResourceAsStream("pq/vectors/registry-compat-fixture.json")
            ?: throw IllegalStateException("the registry compatibility fixture is not in the resources")
        val tree = com.fasterxml.jackson.databind.ObjectMapper().readTree(stream.readAllBytes())
        return buildMap {
            tree.fields().forEach { (key, value) -> put(key, value) }
        }
    }

    @Test
    fun testTheFirstEntryEnvelopeOfTheFixtureOpens() {
        val fixture = theFixture()
        val first = (fixture["entries"] as com.fasterxml.jackson.databind.JsonNode)["first"]!!
        val keypair = keyPairOf(first)
        val envelope = hex(first["envelope"]!!.asText())
        val aad = first["aad"]!!.asText().toByteArray(Charsets.US_ASCII)
        val opened = MoneroPq.decrypt(envelope, keypair, aad)
        assertContentEquals(expectedPlaintext(), opened,
            "the fixture's first-entry envelope opens under this reader")
    }

    @Test
    fun testTheThirdEntryEnvelopeOfTheFixtureOpens() {
        val fixture = theFixture()
        val third = (fixture["entries"] as com.fasterxml.jackson.databind.JsonNode)["third"]!!
        val keypair = tripleKeyPairOf(third)
        val envelope = hex(third["envelope"]!!.asText())
        val aad = third["aad"]!!.asText().toByteArray(Charsets.US_ASCII)
        val opened = MoneroPq.decryptTriple(envelope, keypair, aad)
        assertContentEquals(expectedPlaintext(), opened,
            "the fixture's third-entry envelope opens under this reader")
    }

    private fun expectedPlaintext(): ByteArray =
        hex(((theFixture()["expected"] as com.fasterxml.jackson.databind.JsonNode)["plaintext"]!!).asText())

    private fun keyPairOf(entry: com.fasterxml.jackson.databind.JsonNode): MoneroPq.MoneroPqKeyPair {
        val factory = java.security.KeyFactory.getInstance("XDH")
        return MoneroPq.MoneroPqKeyPair(
            factory.generatePublic(java.security.spec.X509EncodedKeySpec(hex(entry["x25519PublicKey"]!!.asText()))),
            factory.generatePrivate(java.security.spec.PKCS8EncodedKeySpec(hex(entry["x25519PrivateKey"]!!.asText()))),
            org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters(
                org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768,
                hex(entry["mlkem768PublicKey"]!!.asText())),
            org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters(
                org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768,
                hex(entry["mlkem768PrivateKey"]!!.asText())),
        )
    }

    private fun tripleKeyPairOf(entry: com.fasterxml.jackson.databind.JsonNode): MoneroPq.MoneroPqTripleKeyPair {
        val factory = java.security.KeyFactory.getInstance("XDH")
        return MoneroPq.MoneroPqTripleKeyPair(
            factory.generatePublic(java.security.spec.X509EncodedKeySpec(hex(entry["x25519PublicKey"]!!.asText()))),
            factory.generatePrivate(java.security.spec.PKCS8EncodedKeySpec(hex(entry["x25519PrivateKey"]!!.asText()))),
            org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters(
                org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768,
                hex(entry["mlkem768PublicKey"]!!.asText())),
            org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters(
                org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768,
                hex(entry["mlkem768PrivateKey"]!!.asText())),
            org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters(
                org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_1024,
                hex(entry["mlkem1024PublicKey"]!!.asText())),
            org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters(
                org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_1024,
                hex(entry["mlkem1024PrivateKey"]!!.asText())),
        )
    }
}
