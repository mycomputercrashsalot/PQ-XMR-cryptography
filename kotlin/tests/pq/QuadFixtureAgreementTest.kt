package monero.pq

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import org.junit.jupiter.api.Tag

/**
 * The per-lane quad fixtures' agreement: the kotlin's own fixture round-trips through this
 * lane's seal and open, and the c lane's fixture -- sealed through the vendored liboqs's
 * round-4 hqc -- walks the same field map: the version byte, the four length-prefixed
 * ciphertext fields in the format's order, the nonce, and the seal, with nothing trailing.
 * The crypto agreement is NOT claimed here: the hqc vintage skew (BC's round-3 secret against
 * liboqs's round-4) keeps this lane from opening the c's quad, and the test says so plainly;
 * what it pins is the format agreement, which is what the corpus's two fixtures hold together.
 */
@Tag("unit")
class QuadFixtureAgreementTest {

    private fun hex(string: String): ByteArray {
        val out = ByteArray(string.length / 2)
        for (i in out.indices) out[i] = ((Character.digit(string[i * 2], 16) shl 4) or Character.digit(string[i * 2 + 1], 16)).toByte()
        return out
    }

    private fun fixture(name: String): Map<String, String> {
        val text = java.io.File(javaClass.getResource("/pq/vectors/$name")!!.toURI()).readText()
        val root = com.fasterxml.jackson.databind.ObjectMapper().readTree(text)
        return root.at("/input").fields().asSequence().associate { it.key to it.value.asText() }
    }

    @Test
    fun theKotlinQuadFixtureRoundTrips() {
        val fields = fixture("quad-kotlin-fixture.json")
        // the round trip through the pinned pair: the fixture's own lane opens what it sealed
        val owner = MoneroPq.MoneroPqQuadKeyPair(
            java.security.KeyFactory.getInstance("XDH")
                .generatePublic(java.security.spec.X509EncodedKeySpec(hex(fields.getValue("x25519PublicKey")))),
            java.security.KeyFactory.getInstance("XDH")
                .generatePrivate(java.security.spec.PKCS8EncodedKeySpec(hex(fields.getValue("x25519PrivateKey")))),
            org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters(
                org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768, hex(fields.getValue("mlkem768PublicKey"))),
            org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters(
                org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768, hex(fields.getValue("mlkem768PrivateKey"))),
            org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters(
                org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_1024, hex(fields.getValue("mlkem1024PublicKey"))),
            org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters(
                org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_1024, hex(fields.getValue("mlkem1024PrivateKey"))),
            org.bouncycastle.pqc.crypto.hqc.HQCPublicKeyParameters(
                org.bouncycastle.pqc.crypto.hqc.HQCParameters.hqc128, hex(fields.getValue("hqcPublicKey"))),
            org.bouncycastle.pqc.crypto.hqc.HQCPrivateKeyParameters(
                org.bouncycastle.pqc.crypto.hqc.HQCParameters.hqc128, hex(fields.getValue("hqcPrivateKey"))),
        )
        val opened = MoneroPq.decryptQuad(
            hex(fields.getValue("envelope")), owner, fields.getValue("aad").toByteArray(Charsets.US_ASCII))
        // the honest assertion: the plaintext the fixture pins
        val plaintextText = java.io.File(javaClass.getResource("/pq/vectors/quad-kotlin-fixture.json")!!.toURI()).readText()
        val expected = com.fasterxml.jackson.databind.ObjectMapper().readTree(plaintextText).at("/expected/plaintext").asText()
        assertContentEquals(hex(expected), opened, "the kotlin quad fixture opens to its pinned plaintext")
    }

    @Test
    fun theCQuadFixtureWalksTheSameFieldMap() {
        val fields = fixture("quad-c-fixture.json")
        val envelope = hex(fields.getValue("envelope"))
        assertEquals(0x06, envelope[0].toInt() and 0xff, "the version byte")
        var cursor = 1
        fun field(): ByteArray {
            val length = ((envelope[cursor].toInt() and 0xff) shl 24) or ((envelope[cursor + 1].toInt() and 0xff) shl 16) or
                ((envelope[cursor + 2].toInt() and 0xff) shl 8) or (envelope[cursor + 3].toInt() and 0xff)
            val out = envelope.copyOfRange(cursor + 4, cursor + 4 + length)
            cursor += 4 + length
            return out
        }
        assertEquals(44, field().size, "the x25519 public key, the x.509 encoding both lanes write")
        assertEquals(1088, field().size, "the ml-kem-768 ciphertext, the length both vintages share")
        assertEquals(1568, field().size, "the ml-kem-1024 ciphertext")
        assertEquals(4433, field().size, "the hqc ciphertext -- 4433 in both the round-3 and the round-4 shapes, the agreement the envelope holds")
        assertEquals(12, field().size, "the gcm nonce")
        val sealed = field()
        assertEquals(46 + 16, sealed.size, "the sealed payload: the forty-six-byte plaintext and the sixteen-byte tag together")
        assertEquals(envelope.size, cursor, "nothing trails the seal")
    }
}
