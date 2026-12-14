package monero.pq

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import org.junit.jupiter.api.Tag

/**
 * The tests of the fourth registry entry: the SLH-DSA-SHA2-128s attestation, the hash-based
 * signature for the artifacts that outlive key rotations. The assumption is the hash function
 * alone, and every rejection answers the one uniform failure the registry promises.
 */
@Tag("unit")
class MoneroPqAttestationTest {

    @Test
    fun testTheAttestationRoundTrips() {
        val signer = MoneroPq.generateAttestationKeyPair()
        val artifact = "the artifact that outlives the key rotations".toByteArray(Charsets.US_ASCII)
        val signature = MoneroPq.signAttestation(artifact, signer)
        org.junit.jupiter.api.Assertions.assertEquals(7856, signature.size,
            "the signature is the fixed length the attestation pair names")
        MoneroPq.verifyAttestation(artifact, signature, signer.slhdsaPublic)
    }

    @Test
    fun testTheKeyPairCarriesTheLengthsTheFormatNames() {
        val signer = MoneroPq.generateAttestationKeyPair()
        org.junit.jupiter.api.Assertions.assertEquals(32, signer.slhdsaPublic.size,
            "the public key is the thirty-two bytes the attestation pair names")
        org.junit.jupiter.api.Assertions.assertEquals(64, signer.slhdsaPrivate.size,
            "the private key is the sixty-four bytes the attestation pair names")
    }

    @Test
    fun testTheTamperedSignatureAnswersTheUniformFailure() {
        val signer = MoneroPq.generateAttestationKeyPair()
        val artifact = "the artifact".toByteArray(Charsets.US_ASCII)
        val signature = MoneroPq.signAttestation(artifact, signer)
        signature[4000] = (signature[4000].toInt() xor 1).toByte()
        org.junit.jupiter.api.Assertions.assertEquals("the attestation did not hold", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPq.verifyAttestation(artifact, signature, signer.slhdsaPublic)
        }.message)
    }

    @Test
    fun testTheChangedArtifactAnswersTheUniformFailure() {
        val signer = MoneroPq.generateAttestationKeyPair()
        val artifact = "the artifact that did not change".toByteArray(Charsets.US_ASCII)
        val signature = MoneroPq.signAttestation(artifact, signer)
        val changed = "the artifact that changed".toByteArray(Charsets.US_ASCII)
        org.junit.jupiter.api.Assertions.assertEquals("the attestation did not hold", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPq.verifyAttestation(changed, signature, signer.slhdsaPublic)
        }.message)
    }

    @Test
    fun testAnotherSignerAnswersTheUniformFailure() {
        val signer = MoneroPq.generateAttestationKeyPair()
        val other = MoneroPq.generateAttestationKeyPair()
        val artifact = "the artifact".toByteArray(Charsets.US_ASCII)
        val signature = MoneroPq.signAttestation(artifact, signer)
        org.junit.jupiter.api.Assertions.assertEquals("the attestation did not hold", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPq.verifyAttestation(artifact, signature, other.slhdsaPublic)
        }.message)
    }

    @Test
    fun testTheTruncatedSignatureAnswersTheUniformFailure() {
        val signer = MoneroPq.generateAttestationKeyPair()
        val artifact = "the artifact".toByteArray(Charsets.US_ASCII)
        val signature = MoneroPq.signAttestation(artifact, signer)
        val truncated = signature.copyOf(7855)
        org.junit.jupiter.api.Assertions.assertEquals("the attestation did not hold", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPq.verifyAttestation(artifact, truncated, signer.slhdsaPublic)
        }.message)
    }

    @Test
    fun testTheWrongLengthPublicKeyAnswersTheUniformFailure() {
        val signer = MoneroPq.generateAttestationKeyPair()
        val artifact = "the artifact".toByteArray(Charsets.US_ASCII)
        val signature = MoneroPq.signAttestation(artifact, signer)
        org.junit.jupiter.api.Assertions.assertEquals("the attestation did not hold", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPq.verifyAttestation(artifact, signature, signer.slhdsaPublic.copyOf(31))
        }.message)
    }
}
