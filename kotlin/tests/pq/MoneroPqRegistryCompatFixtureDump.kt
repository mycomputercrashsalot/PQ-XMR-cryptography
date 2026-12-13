package monero.pq

import kotlin.test.Test
import org.junit.jupiter.api.Tag
import java.io.File

/**
 * Dumps the registry-compatibility fixture: envelopes sealed under fixed keys, pinned so a
 * future release's reader proves it still opens what this release sealed -- the
 * cross-release compatibility the rotation drill's red-team finding asked for. The dump runs
 * only when the environment names the output directory (the corpus regeneration path), the
 * same discipline the attestation dump holds.
 *
 *    REGISTRY_COMPAT_OUT=path/to/vectors ./gradlew test --tests "...FixtureDump" --rerun
 */
@Tag("unit")
class MoneroPqRegistryCompatFixtureDump {

    @Test
    fun testDumpTheRegistryCompatibilityFixture() {
        val outDir = System.getenv("REGISTRY_COMPAT_OUT") ?: return
        val payload = "the payload of the registry compatibility fixture".toByteArray(Charsets.US_ASCII)
        val aad = "the registry's binding".toByteArray(Charsets.US_ASCII)

        // the v1: a key pair from the fixture's fixed bytes, the envelope sealed to it
        val v1Keys = fixedKeyPair(
            "5f1d8a2c9b04e7f6a3c5d8e1f2a4b6c8d0e2f4a6b8c0d2e4f6a8b0c2d4e6f801")
        val v1Envelope = MoneroPq.encrypt(payload, v1Keys, aad)

        // the v3: the triple pair from the same discipline
        val v3Keys = fixedTripleKeyPair(
            "7a3e5c81b9d0f2a4c6e80123456789abcdef0123456789abcdef0123456789ff")
        val v3Envelope = MoneroPq.encryptTriple(payload, v3Keys, aad)

        val fixture = buildString {
            append("{\n")
            append("  \"algorithm\": \"registry-compatibility\",\n")
            append("  \"parameterSet\": \"v1+v3\",\n")
            append("  \"direction\": \"decrypt\",\n")
            append("  \"provenance\": {\n")
            append("    \"source\": \"the kotlin implementation of the pq-envelope registry\",\n")
            append("    \"note\": \"envelopes sealed under fixed keys, pinned so a future reader proves it opens what this release sealed\"\n")
            append("  },\n")
            append("  \"entries\": {\n")
            append("    \"first\": {\n")
            append("      \"x25519PublicKey\": \"${hex(v1Keys.x25519Public.encoded)}\",\n")
            append("      \"x25519PrivateKey\": \"${hex(v1Keys.x25519Private.encoded)}\",\n")
            append("      \"mlkem768PublicKey\": \"${hex(rawMlKemPublic(v1Keys))}\",\n")
            append("      \"mlkem768PrivateKey\": \"${hex(rawMlKemPrivate(v1Keys))}\",\n")
            append("      \"envelope\": \"${hex(v1Envelope)}\",\n")
            append("      \"aad\": \"the registry's binding\"\n")
            append("    },\n")
            append("    \"third\": {\n")
            append("      \"x25519PublicKey\": \"${hex(v3Keys.x25519Public.encoded)}\",\n")
            append("      \"x25519PrivateKey\": \"${hex(v3Keys.x25519Private.encoded)}\",\n")
            append("      \"mlkem768PublicKey\": \"${hex(rawTriplePublic768(v3Keys))}\",\n")
            append("      \"mlkem768PrivateKey\": \"${hex(rawTriplePrivate768(v3Keys))}\",\n")
            append("      \"mlkem1024PublicKey\": \"${hex(rawTriplePublic1024(v3Keys))}\",\n")
            append("      \"mlkem1024PrivateKey\": \"${hex(rawTriplePrivate1024(v3Keys))}\",\n")
            append("      \"envelope\": \"${hex(v3Envelope)}\",\n")
            append("      \"aad\": \"the registry's binding\"\n")
            append("    }\n")
            append("  },\n")
            append("  \"expected\": {\n")
            append("    \"plaintext\": \"${hex(payload)}\"\n")
            append("  }\n")
            append("}\n")
        }
        File(outDir).resolve("registry-compat-fixture.json").writeText(fixture)
    }

    @Test
    fun testDumpTheMultiRecipientFixture() {
        val outDir = System.getenv("REGISTRY_COMPAT_OUT") ?: return
        val payload = "the payload of the multi-recipient fixture".toByteArray(Charsets.US_ASCII)
        val aad = "the multi-recipient fixture's binding".toByteArray(Charsets.US_ASCII)

        // two fixed recipients, the envelope sealed to both, the vector holds each position
        val first = fixedKeyPair("1a2b3c4d5e6f70819a2b3c4d5e6f70819a2b3c4d5e6f70819a2b3c4d5e6f7081")
        val second = fixedKeyPair("9f8e7d6c5b4a392817f6e5d4c3b2a1908f7e6d5c4b3a29187f6e5d4c3b2a1908")
        val envelope = MoneroPq.encryptMultiRecipient(payload, listOf(first, second), aad)

        fun entry(pair: MoneroPq.MoneroPqKeyPair, position: Int): String = buildString {
            append("      {\n")
            append("        \"position\": $position,\n")
            append("        \"x25519PublicKey\": \"${hex(pair.x25519Public.encoded)}\",\n")
            append("        \"x25519PrivateKey\": \"${hex(pair.x25519Private.encoded)}\",\n")
            append("        \"mlkem768PublicKey\": \"${hex(rawEncoded(pair.mlkem768Public))}\",\n")
            append("        \"mlkem768PrivateKey\": \"${hex(rawEncodedPrivate(pair.mlkem768Private))}\",\n")
            append("        \"opens\": true\n")
            append("      }")
        }

        val fixture = buildString {
            append("{\n")
            append("  \"algorithm\": \"hybrid-multi-recipient-v4\",\n")
            append("  \"parameterSet\": \"768\",\n")
            append("  \"direction\": \"decrypt\",\n")
            append("  \"provenance\": {\n")
            append("    \"source\": \"the kotlin implementation of the multi-recipient envelope\",\n")
            append("    \"note\": \"one payload sealed to two fixed recipients, the position bound into each wrap's associated data\"\n")
            append("  },\n")
            append("  \"input\": {\n")
            append("    \"envelope\": \"${hex(envelope)}\",\n")
            append("    \"aad\": \"the multi-recipient fixture's binding\",\n")
            append("    \"recipients\": [\n")
            append(entry(first, 0) + ",\n")
            append(entry(second, 1) + "\n")
            append("    ]\n")
            append("  },\n")
            append("  \"expected\": {\n")
            append("    \"plaintext\": \"${hex(payload)}\",\n")
            append("    \"recipientCount\": 2\n")
            append("  }\n")
            append("}\n")
        }
        java.io.File(outDir).resolve("multi-recipient-fixture.json").writeText(fixture)
    }

    private fun rawEncoded(key: org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters): ByteArray =
        key.javaClass.getMethod("getEncoded").invoke(key) as ByteArray

    private fun rawEncodedPrivate(key: org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters): ByteArray =
        key.javaClass.getMethod("getEncoded").invoke(key) as ByteArray

    private fun hex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    private fun fixedKeyPair(seedHex: String): MoneroPq.MoneroPqKeyPair {
        // the pair from the seeded random: the same seed answers the same pair in any
        // conforming run, both halves drawn from the one source -- and the ML-KEM's public
        // and private from the ONE generation, never two
        val random = seeded(seedHex)
        val x25519Pair = java.security.KeyPairGenerator.getInstance("XDH").apply {
            initialize(java.security.spec.NamedParameterSpec.X25519, random)
        }.genKeyPair()
        val mlkemPair = mlkemPair("768", random)
        return MoneroPq.MoneroPqKeyPair(
            x25519Pair.public, x25519Pair.private,
            mlkemPair.public as org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters,
            mlkemPair.private as org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters)
    }

    private fun fixedTripleKeyPair(seedHex: String): MoneroPq.MoneroPqTripleKeyPair {
        val random = seeded(seedHex)
        val x25519Pair = java.security.KeyPairGenerator.getInstance("XDH").apply {
            initialize(java.security.spec.NamedParameterSpec.X25519, random)
        }.genKeyPair()
        val mlkem768Pair = mlkemPair("768", random)
        val mlkem1024Pair = mlkemPair("1024", random)
        return MoneroPq.MoneroPqTripleKeyPair(
            x25519Pair.public, x25519Pair.private,
            mlkem768Pair.public as org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters,
            mlkem768Pair.private as org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters,
            mlkem1024Pair.public as org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters,
            mlkem1024Pair.private as org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters)
    }

    private fun mlkemPair(set: String, random: java.security.SecureRandom):
        org.bouncycastle.crypto.AsymmetricCipherKeyPair {
        val generator = org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator()
        val params = if (set == "768") org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768
            else org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_1024
        generator.init(org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters(random, params))
        return generator.generateKeyPair()
    }

    private fun seeded(seedHex: String): java.security.SecureRandom {
        val seed = ByteArray(seedHex.length / 2) {
            seedHex.substring(it * 2, it * 2 + 2).toInt(16).toByte()
        }
        // the explicit prng, not the platform's native source: setSeed only supplements
        // there, so the fixtures' keys rotated on every re-dump -- the auditor's finding.
        // this instance's seed wholly controls its stream, which a test vector wants
        val random = java.security.SecureRandom.getInstance("SHA1PRNG")
        random.setSeed(seed)
        return random
    }

    private fun mlkemPublic(set: String, random: java.security.SecureRandom):
        org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters {
        val generator = org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator()
        val params = if (set == "768") org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768
            else org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_1024
        generator.init(org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters(random, params))
        return generator.generateKeyPair().public as org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
    }

    private fun mlkemPrivate(set: String, random: java.security.SecureRandom):
        org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters {
        val generator = org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator()
        val params = if (set == "768") org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768
            else org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_1024
        generator.init(org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters(random, params))
        return generator.generateKeyPair().private as org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
    }

    private fun rawMlKemPublic(pair: MoneroPq.MoneroPqKeyPair): ByteArray =
        org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters::class.java
            .getMethod("getEncoded").invoke(pair.mlkem768Public) as ByteArray

    private fun rawMlKemPrivate(pair: MoneroPq.MoneroPqKeyPair): ByteArray =
        org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters::class.java
            .getMethod("getEncoded").invoke(pair.mlkem768Private) as ByteArray

    private fun rawTriplePublic768(pair: MoneroPq.MoneroPqTripleKeyPair): ByteArray =
        org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters::class.java
            .getMethod("getEncoded").invoke(pair.mlkem768Public) as ByteArray

    private fun rawTriplePrivate768(pair: MoneroPq.MoneroPqTripleKeyPair): ByteArray =
        org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters::class.java
            .getMethod("getEncoded").invoke(pair.mlkem768Private) as ByteArray

    private fun rawTriplePublic1024(pair: MoneroPq.MoneroPqTripleKeyPair): ByteArray =
        org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters::class.java
            .getMethod("getEncoded").invoke(pair.mlkem1024Public) as ByteArray

    private fun rawTriplePrivate1024(pair: MoneroPq.MoneroPqTripleKeyPair): ByteArray =
        org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters::class.java
            .getMethod("getEncoded").invoke(pair.mlkem1024Private) as ByteArray
}
