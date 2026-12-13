package monero.pq

import kotlin.test.Test
import org.junit.jupiter.api.Tag
import java.io.File
import java.security.MessageDigest

/**
 * Attests the conformance corpus with the attestation pair's own signature: the manifest of every
 * vector file under the corpus directory, hashed in order, signed under a fresh SLH-DSA key.
 * The private half never leaves this run; the attestation carries the public half, the
 * signature, and the manifest digest, and the runner recomputes the digest and verifies.
 * usage: CORPUS_DIR=<the vectors directory> ATTEST_OUT=<the attestation json> in the environment
 */
@Tag("unit")
class CorpusAttestationDump {
    @Test
    fun attestTheCorpus() {
        val corpusDir = System.getenv("CORPUS_DIR") ?: return
        val attestOut = System.getenv("ATTEST_OUT") ?: return
        val digest = MessageDigest.getInstance("SHA-256")

        // the manifest: every file under the corpus, sorted by path, the digest of each
        val files = File(corpusDir).walkTopDown().filter { it.isFile && it.extension == "json" && it.name != "CORPUS-ATTESTATION.json" }
            .map { it to digest.digest(it.readBytes()) }.sortedBy { (file, _) -> file.relativeTo(File(corpusDir)).path }
            .toList()
        check(files.isNotEmpty()) { "the corpus directory holds no vectors" }

        val manifest = java.io.ByteArrayOutputStream()
        val writer = java.io.DataOutputStream(manifest)
        writer.writeInt(files.size)
        for ((file, fileDigest) in files) {
            val path = file.relativeTo(File(corpusDir)).path.toByteArray(Charsets.US_ASCII)
            writer.writeInt(path.size)
            writer.write(path)
            writer.write(fileDigest)
        }
        // the domain separation: the manifest digest alone could arrive from any context that
        // hashes to it; the signed message names what it is, so no other digest-bearing
        // protocol's transcript substitutes for this one
        val theCorpusManifestOfThisProgram = "MoneroPq-conformance-corpus-manifest-v1".toByteArray(Charsets.US_ASCII)
        val signed = java.io.ByteArrayOutputStream().use {
            it.write(theCorpusManifestOfThisProgram)
            it.write(manifest.toByteArray())
            it.toByteArray()
        }
        val manifestDigest = digest.digest(signed)

        // the fresh attestation key: the private half of this run never persists
        val key = MoneroPq.generateAttestationKeyPair()
        val signature = MoneroPq.signAttestation(signed, key)

        fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
        val entries = files.joinToString(",\n") { (file, fileDigest) ->
            """      {"path": "${file.relativeTo(File(corpusDir)).path}", "sha256": "${hex(fileDigest)}"}"""
        }
        File(attestOut).writeText("""
{
  "algorithm": "slh-dsa-sha2-128s",
  "what": "the attestation of the conformance corpus by the program's own attestation pair",
  "manifest": {
    "entries": ${files.size},
    "digest": "${hex(manifestDigest)}"
  },
  "publicKey": "${hex(key.slhdsaPublic)}",
  "signature": "${hex(signature)}",
  "provenance": {
    "key": "a fresh attestation pair for this corpus state; the private half of the run never persists, so the next corpus release attests under a new key",
    "manifestRule": "every .json file under the corpus directory other than the attestation itself, sorted by the UTF-8 bytes of the path, then the entry count and each path and digest in order, prefixed by the domain string MoneroPq-conformance-corpus-manifest-v1 before the hashing",
    "note": "the program eats its own cooking: the attestation pair's signature is what carries the corpus's integrity"
  },
  "entries": [
$entries
  ]
}
""")
    }
}
