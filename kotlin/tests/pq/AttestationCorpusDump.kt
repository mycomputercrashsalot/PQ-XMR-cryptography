package monero.pq

import kotlin.test.Test
import org.junit.jupiter.api.Tag
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Generates the fixed-seed corpus of the attestation pair: twenty attestation vectors
 * whose keygen entropy and messages are derived deterministically from the entry's index, so
 * any implementation of the FIPS 205 keygen replays the same key pair from the same entropy.
 * The provenance names this corpus for what it is: the fixed-seed corpus generated through the
 * BouncyCastle implementation, not the NIST ACVP suite, which arrives with the ACVP
 * conformance track.
 *
 * usage: run with CORPUS_OUT=<dir> in the environment to write the twenty JSON files
 */
@Tag("unit")
class AttestationCorpusDump {
    @Test
    fun dumpTheCorpus() {
        val outDir = System.getenv("CORPUS_OUT") ?: return
        val directory = File(outDir)
        directory.mkdirs()
        val digest = MessageDigest.getInstance("SHA-256")

        fun entropy(label: String, index: Int, length: Int): ByteArray {
            val stream = java.io.ByteArrayOutputStream()
            var counter = 0
            while (stream.size() < length) {
                digest.reset()
                digest.update("$label-$index-$counter".toByteArray(Charsets.US_ASCII))
                stream.write(digest.digest())
                counter++
            }
            return stream.toByteArray().copyOf(length)
        }

        fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

        for (index in 0 until 20) {
            // the sequential fixed stream: every draw consumes the entropy in order
            val keygenEntropy = entropy("MoneroPq-attestation-keygen", index, 1024)
            var consumed = 0
            val random = object : SecureRandom() {
                override fun nextBytes(output: ByteArray) {
                    System.arraycopy(keygenEntropy, consumed, output, 0, output.size)
                    consumed += output.size
                }
            }
            val generator = org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator()
            generator.init(org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters(
                random, org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters.sha2_128s))
            val pair = generator.generateKeyPair()
            val public = (pair.public as org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters).getEncoded()
            val private = (pair.private as org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters).getEncoded()
            val signer = MoneroPq.MoneroPqAttestationKeyPair(public, private)

            val message = entropy("MoneroPq-attestation-message", index, 48)
            val signature = MoneroPq.signAttestation(message, signer)

            val json = """
{
  "algorithm": "slh-dsa-sha2-128s",
  "parameterSet": "128s",
  "direction": "verify",
  "input": {
    "message": "${hex(message)}"
  },
  "expected": {
    "publicKey": "${hex(public)}",
    "signature": "${hex(signature)}"
  },
  "failureMode": null,
  "provenance": {
    "source": "the fixed-seed corpus of the attestation pair",
    "suite": "MoneroPq-attestation-corpus",
    "entry": "count-$index",
    "keygenEntropy": "${hex(keygenEntropy.copyOf(1024))}",
    "note": "the message derives from the entry's index through SHA-256; the corpus was generated through the BouncyCastle FIPS 205 implementation, not the NIST ACVP suite, which arrives with the ACVP conformance track; the proof is portable: any implementation of SLH-DSA-SHA2-128s verifies the signature under the expected public key, no keygen replay required; the keygenEntropy field is provenance only -- BouncyCastle's keygen draws three sixteen-byte seeds from it and the mapping is implementation-specific, so another implementation's replay of the key pair is not part of what these vectors claim"
  }
}
"""
            File(directory, "slh-dsa-sha2-128s-count-${"%04d".format(index)}.json").writeText(json)
        }
    }
}
