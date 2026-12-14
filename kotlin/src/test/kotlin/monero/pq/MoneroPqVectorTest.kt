package monero.pq

import java.security.SecureRandom
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.junit.jupiter.api.Tag

/**
 * The runner of the universal test-vector format: the vectors that
 * bin/pq_vectors.py compiles from the official suites, and the differential fixture that the c abi
 * holds too, load from the resources and run against this implementation, every vector a JSON file
 * whose schema docs/pq-conformance.md names. A vector written for any language of the conformance
 * program is the proof of this one too, which is the point of the format: the suite grows by
 * adding files, not by writing tests.
 */
@Tag("unit")
class MoneroPqVectorTest {

    /** the vectors of every algorithm the resources hold, loaded once for the suite */
    private val vectors: List<Vector> by lazy { loadVectors() }

    private class Vector(val algorithm: String, val direction: String, val input: Map<String, String>,
                         val expected: Map<String, String>, val failureMode: String?, val provenance: Map<String, String>)

    @Test
    fun testTheMlKemVectorsOfTheOfficialSuitePass() {
        val kem = vectors.filter { it.algorithm == "ml-kem-768" }
        check(kem.isNotEmpty()) { "the resources hold no ml-kem-768 vectors: run bin/pq_vectors.py" }
        for (vector in kem) {
            // the decapsulation: the suite's private key and ciphertext answer the suite's secret
            val privateKey = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, hex(vector.input.getValue("privateKey")))
            val secret = MLKEMExtractor(privateKey).extractSecret(hex(vector.expected.getValue("ciphertext")))
            assertContentEquals(hex(vector.expected.getValue("sharedSecret")), secret,
                "the decapsulation of ${vector.provenance.getValue("entry")} answers the suite's secret")

            // the encapsulation: the suite's message as the randomness answers the suite's ciphertext
            val publicKey = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, hex(vector.input.getValue("publicKey")))
            val encapsulation = MLKEMGenerator(FixedRandomness(hex(vector.input.getValue("message")))).generateEncapsulated(publicKey)
            assertContentEquals(hex(vector.expected.getValue("ciphertext")), encapsulation.encapsulation,
                "the encapsulation of ${vector.provenance.getValue("entry")} answers the suite's ciphertext")
            assertContentEquals(hex(vector.expected.getValue("sharedSecret")), encapsulation.secret,
                "the encapsulation of ${vector.provenance.getValue("entry")} answers the suite's secret")
        }
    }

    /**
     * The ML-KEM-1024 vectors of the official suite: the same known-answer discipline the 768
     * holds, for the third registry entry's second lattice. The suite's private key and
     * ciphertext answer the suite's secret, and the suite's message as the randomness answers
     * the suite's ciphertext, so a wrong-but-self-consistent implementation cannot pass.
     */
    @Test
    fun testTheMlKem1024VectorsOfTheOfficialSuitePass() {
        val kem = vectors.filter { it.algorithm == "ml-kem-1024" }
        check(kem.isNotEmpty()) { "the resources hold no ml-kem-1024 vectors: run bin/pq_vectors.py" }
        for (vector in kem) {
            val privateKey = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, hex(vector.input.getValue("privateKey")))
            val secret = MLKEMExtractor(privateKey).extractSecret(hex(vector.expected.getValue("ciphertext")))
            assertContentEquals(hex(vector.expected.getValue("sharedSecret")), secret,
                "the 1024 decapsulation of ${vector.provenance.getValue("entry")} answers the suite's secret")

            val publicKey = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, hex(vector.input.getValue("publicKey")))
            val encapsulation = MLKEMGenerator(FixedRandomness(hex(vector.input.getValue("message")))).generateEncapsulated(publicKey)
            assertContentEquals(hex(vector.expected.getValue("ciphertext")), encapsulation.encapsulation,
                "the 1024 encapsulation of ${vector.provenance.getValue("entry")} answers the suite's ciphertext")
            assertContentEquals(hex(vector.expected.getValue("sharedSecret")), encapsulation.secret,
                "the 1024 encapsulation of ${vector.provenance.getValue("entry")} answers the suite's secret")
        }
    }


    /**
     * The fixed-seed corpus of the fourth registry entry: the portable proof is that the
     * signature verifies under the expected public key -- any implementation of
     * SLH-DSA-SHA2-128s answers this, no keygen replay required, which is what makes the
     * corpus cross-implementation. The keygen replay is the BouncyCastle-specific extra,
     * drawn from the provenance's entropy with the mapping named as implementation-specific
     * there; the corpus is generated, not official, and the provenance of every entry says
     * so, and the NIST ACVP suite arrives with the ACVP conformance track.
     */
    @Test
    fun testTheAttestationCorpusVerifiesPortably() {
        val corpus = vectors.filter { it.algorithm == "slh-dsa-sha2-128s" }
        check(corpus.isNotEmpty()) { "the resources hold no slh-dsa-sha2-128s vectors: run AttestationCorpusDump with CORPUS_OUT" }
        check(corpus.size >= 20) { "the corpus holds fewer than the twenty entries the work order names" }
        for (vector in corpus) {
            MoneroPq.verifyAttestation(hex(vector.input.getValue("message")),
                hex(vector.expected.getValue("signature")), hex(vector.expected.getValue("publicKey")))
        }
    }

    /**
     * The BouncyCastle keygen replay: the same entropy through the same implementation
     * reproduces the same public key, the determinism the generator promises. This is the
     * implementation-specific half of the corpus's story; the portable half is the signature
     * verification above.
     */
    @Test
    fun testTheAttestationCorpusKeygenReplaysInBouncyCastle() {
        val corpus = vectors.filter { it.algorithm == "slh-dsa-sha2-128s" }
        for (vector in corpus) {
            val entropy = hex(vector.provenance.getValue("keygenEntropy"))
            var consumed = 0
            val random = object : java.security.SecureRandom() {
                override fun nextBytes(output: ByteArray) {
                    System.arraycopy(entropy, consumed, output, 0, output.size)
                    consumed += output.size
                }
            }
            val generator = org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator()
            generator.init(org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters(
                random, org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters.sha2_128s))
            val pair = generator.generateKeyPair()
            val replayed = (pair.public as org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters).getEncoded()
            assertContentEquals(hex(vector.expected.getValue("publicKey")), replayed,
                "the keygen of ${vector.provenance.getValue("entry")} replays the corpus's public key from the entropy")
        }
    }


    /**
     * The corpus attestation: the attestation pair's own signature carries the integrity of the
     * vector corpus the runner reads. The test rebuilds the manifest from the resources --
     * every .json file under pq/vectors, sorted, the count and each path and digest in order --
     * and the digest it derives must be the digest the attestation signed, and the signature
     * must verify under the attestation's public key. A corpus file changed, added, or removed
     * after the attestation changes the digest and the test fails; a forged attestation fails
     * the signature. The program eats its own cooking.
     */

    /**
     * The Monte Carlo chains of the ACVP style: one hundred iterations where each round's
     * decapsulated secret seeds the next round's keygen entropy, for both parameter sets.
     * The chain's value is what it catches that a KAT cannot: an implementation whose
     * decapsulation drifts on particular secret values -- a carry bug, a table misalignment --
     * passes twenty fixed vectors and fails somewhere along a hundred chained rounds, because
     * the chain walks a hundred different key pairs and a hundred different secrets, each
     * derived from the last. The chain is deterministic from its seed, so the expected final
     * state is a fixed value this test pins.
     */
    @Test
    fun testTheMonteCarloChainsHoldForBothParameterSets() {
        for ((parameters, name) in listOf(
                org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_768 to "768",
                org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters.ml_kem_1024 to "1024")) {
            var entropy = java.security.MessageDigest.getInstance("SHA-256")
                .digest("MoneroPq-monte-carlo-$name".toByteArray(Charsets.US_ASCII))
            for (round in 0 until 100) {
                // the keygen from this round's entropy, the sequential fixed stream
                var consumed = 0
                val keyEntropy = ByteArray(256) { ((entropy[it % 32].toInt() + it / 32) and 0xff).toByte() }
                val random = object : java.security.SecureRandom() {
                    override fun nextBytes(output: ByteArray) {
                        System.arraycopy(keyEntropy, consumed, output, 0, output.size)
                        consumed += output.size
                    }
                }
                val generator = org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator()
                generator.init(org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters(random, parameters))
                val pair = generator.generateKeyPair()
                val public = pair.public as org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
                val private = pair.private as org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters

                // the encapsulation from the round's message
                val message = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(entropy + byteArrayOf(round.toByte()))
                val encapsulation = org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator(FixedRandomness(message))
                    .generateEncapsulated(public)
                // the decapsulation answers the secret
                val secret = org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor(private)
                    .extractSecret(encapsulation.encapsulation)
                assertContentEquals(encapsulation.secret, secret,
                    "the $name chain's round $round decapsulation answers its own encapsulation")

                // the chain: this round's secret seeds the next round
                entropy = secret
            }
            // the deterministic final state, pinned: the same seed and the same rounds answer
            // the same final entropy in any conforming implementation
            val expected = when (name) {
                "768" -> "faf07b1e9aa12b412fad681fe96e4c0920414026a38ad59" +
                    "cfa198e400862ae2f"
                else -> "99001ca47d60f3349eb067aeaa6ec321607c3ad3b8e071" +
                    "b8dd3248851311f5fc"
            }
            org.junit.jupiter.api.Assertions.assertEquals(expected,
                entropy.joinToString("") { "%02x".format(it) },
                "the $name chain's final entropy answers the pinned value")
        }
    }

    @Test
    fun testTheCorpusAttestationHolds() {
        val loader = java.lang.Thread.currentThread().contextClassLoader ?: MoneroPqVectorTest::class.java.classLoader
        val urls = loader.getResources("pq/vectors")
        val files = mutableListOf<String>()
        while (urls.hasMoreElements()) {
            val dir = java.io.File(urls.nextElement().toURI())
            dir.walkTopDown().filter { it.isFile && it.extension == "json" && it.name != "CORPUS-ATTESTATION.json" }.forEach { files.add(it.absolutePath) }
        }
        check(files.isNotEmpty()) { "no vectors under pq/vectors" }

        // the attestation itself travels with the corpus
        val attestationFile = java.io.File(java.io.File(files.first()).parentFile, "CORPUS-ATTESTATION.json")
        val corpusFiles = files.filterNot { it.endsWith("CORPUS-ATTESTATION.json") }.sorted()
        val node = com.fasterxml.jackson.databind.ObjectMapper().readTree(attestationFile)

        val digest = java.security.MessageDigest.getInstance("SHA-256")
        val manifest = java.io.ByteArrayOutputStream()
        val writer = java.io.DataOutputStream(manifest)
        val ordered = corpusFiles.map { file ->
            val path = java.io.File(file).relativeTo(attestationFile.parentFile).path
            path to digest.digest(java.io.File(file).readBytes())
        }.sortedBy { (path, _) -> path }
        writer.writeInt(ordered.size)
        for ((path, fileDigest) in ordered) {
            val pathBytes = path.toByteArray(Charsets.US_ASCII)
            writer.writeInt(pathBytes.size)
            writer.write(pathBytes)
            writer.write(fileDigest)
        }
        // the domain separation, the same derivation the attestation signed under
        val theDomain = "MoneroPq-conformance-corpus-manifest-v1".toByteArray(Charsets.US_ASCII)
        val signedBytes = java.io.ByteArrayOutputStream().use {
            it.write(theDomain)
            it.write(manifest.toByteArray())
            it.toByteArray()
        }
        val derived = digest.digest(signedBytes)
        val signed = hex(node.get("manifest").get("digest").asText())
        assertContentEquals(signed, derived,
            "the corpus on disk answers the digest the attestation signed; a file changed after the attestation")

        // the entries array: the attestation lists every file it covers with its own digest;
        // the runner verifies each one, so the aggregate digest and the per-file record must
        // agree -- an attestation whose entries disagree with its own manifest is rejected
        val entries = node.get("entries")
        org.junit.jupiter.api.Assertions.assertEquals(ordered.size, entries.size(),
            "the attestation's entry count answers the corpus on disk")
        for (i in 0 until entries.size()) {
            val entry = entries.get(i)
            org.junit.jupiter.api.Assertions.assertEquals(ordered[i].first, entry.get("path").asText(),
                "the attestation's entry $i names the corpus's file at that position")
            assertContentEquals(hex(entry.get("sha256").asText()), ordered[i].second,
                "the attestation's digest for ${ordered[i].first} answers the file on disk")
        }

        MoneroPq.verifyAttestation(signedBytes, hex(node.get("signature").asText()), hex(node.get("publicKey").asText()))
    }


    /**
     * The negative of the corpus attestation, on the corpus itself: a corpus state the
     * attestation did not sign must fail the digest check. The test copies the corpus to a
     * temporary directory, flips one byte of one vector, rebuilds the manifest, and the
     * digest it derives must differ from the digest the attestation signed. This is the
     * enforcement the positive test demonstrates from the other side: the changed file
     * changes the digest, and the runner that compares them rejects.
     */
    @Test
    fun testTheCorpusAttestationRejectsTheStateItDidNotSign() {
        val loader = java.lang.Thread.currentThread().contextClassLoader ?: MoneroPqVectorTest::class.java.classLoader
        val urls = loader.getResources("pq/vectors")
        val files = mutableListOf<String>()
        while (urls.hasMoreElements()) {
            val dir = java.io.File(urls.nextElement().toURI())
            dir.walkTopDown().filter { it.isFile && it.extension == "json" && it.name != "CORPUS-ATTESTATION.json" }.forEach { files.add(it.absolutePath) }
        }
        check(files.isNotEmpty()) { "no vectors under pq/vectors" }
        val attestationFile = java.io.File(java.io.File(files.first()).parentFile, "CORPUS-ATTESTATION.json")
        val node = com.fasterxml.jackson.databind.ObjectMapper().readTree(attestationFile)

        // the copy: the corpus as the attestation signed it, before any mutation
        val temp = java.nio.file.Files.createTempDirectory("the-mutated-corpus")
        for (path in files) {
            val destination = temp.resolve(java.io.File(path).name)
            java.nio.file.Files.copy(java.io.File(path).toPath(), destination, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
        }
        val oneVector = java.io.File(files.first())

        // the manifest of the corpus, the same rule the attestation signed under: the
        // domain-prefixed derivation, the count, each path and digest in the sorted order.
        // the positive control comes first -- the unmutated rebuild must answer the signed
        // digest exactly, proving the rebuild is the same derivation and not a structure
        // that differs from the signed one by construction (which would make the mutation
        // vacuous, the finding the negative-battery review made)
        val theDomain = "MoneroPq-conformance-corpus-manifest-v1".toByteArray(Charsets.US_ASCII)
        fun manifestOf(directory: java.nio.file.Path): ByteArray {
            // the dump's own rule, exactly: the count and each length-prefixed path and
            // digest in the sorted order, the domain prepended raw before the hashing
            val digest = java.security.MessageDigest.getInstance("SHA-256")
            val manifest = java.io.ByteArrayOutputStream()
            val writer = java.io.DataOutputStream(manifest)
            val ordered: List<java.io.File> = java.nio.file.Files.list(directory).use { stream ->
                stream.filter { path -> path.toString().endsWith(".json") && !path.toString().endsWith("CORPUS-ATTESTATION.json") }
                    .map { path -> path.toFile() }.collect(java.util.stream.Collectors.toList())
            }.sortedBy { file -> file.name }
            writer.writeInt(ordered.size)
            for (file in ordered) {
                val pathBytes = file.name.toByteArray(Charsets.US_ASCII)
                writer.writeInt(pathBytes.size)
                writer.write(pathBytes)
                writer.write(digest.digest(java.nio.file.Files.readAllBytes(file.toPath())))
            }
            return theDomain + manifest.toByteArray()
        }
        val digestOf = { bytes: ByteArray -> java.security.MessageDigest.getInstance("SHA-256").digest(bytes) }
        val signed = hex(node.get("manifest").get("digest").asText())
        // the positive control FIRST, on the unmutated copy: the rebuild answers the signed
        // digest exactly, proving the derivation is the same one -- only then does the
        // mutation carry meaning, because a rebuild that differed by construction would
        // make the negative vacuous (the negative-battery review's finding)
        org.junit.jupiter.api.Assertions.assertArrayEquals(signed, digestOf(manifestOf(temp)),
            "the faithful rebuild answers the signed digest -- the derivation is the same one")

        // the mutation: one byte of one vector flipped, the digest must move
        val mutated = java.nio.file.Files.readAllBytes(oneVector.toPath())
        mutated[mutated.size / 2] = (mutated[mutated.size / 2].toInt() xor 1).toByte()
        java.nio.file.Files.write(temp.resolve(oneVector.name), mutated)
        val derived = digestOf(manifestOf(temp))
        check(!derived.contentEquals(signed)) { "the mutated corpus must not answer the signed digest" }

        // and the attestation's signature does not verify over the mutated digest
        assertFailsWith<java.security.GeneralSecurityException>("the attestation did not hold") {
            MoneroPq.verifyAttestation(derived, hex(node.get("signature").asText()), hex(node.get("publicKey").asText()))
        }
        temp.toFile().deleteRecursively()
    }

    @Test
    fun testTheMultiRecipientFixtureVectorPasses() {
        // the multi-recipient shape in the corpus at last: one payload sealed to two fixed
        // recipients, every position opening to the same plaintext
        val loader = java.lang.Thread.currentThread().contextClassLoader ?: MoneroPqVectorTest::class.java.classLoader
        val urls = loader.getResources("pq/vectors")
        val dir = java.io.File(urls.nextElement().toURI())
        val node = com.fasterxml.jackson.databind.ObjectMapper().readTree(
            java.io.File(dir, "multi-recipient-fixture.json"))
        val envelope = hex(node.get("input").get("envelope").asText())
        val aad = node.get("input").get("aad").asText().toByteArray(Charsets.US_ASCII)
        val expected = hex(node.get("expected").get("plaintext").asText())
        for (entry in node.get("input").get("recipients")) {
            val keypair = MoneroPq.MoneroPqKeyPair(
                java.security.KeyFactory.getInstance("XDH")
                    .generatePublic(java.security.spec.X509EncodedKeySpec(hex(entry.get("x25519PublicKey").asText()))),
                java.security.KeyFactory.getInstance("XDH")
                    .generatePrivate(java.security.spec.PKCS8EncodedKeySpec(hex(entry.get("x25519PrivateKey").asText()))),
                MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, hex(entry.get("mlkem768PublicKey").asText())),
                MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, hex(entry.get("mlkem768PrivateKey").asText())))
            val position = entry.get("position").asInt()
            val opened = MoneroPq.decryptMultiRecipient(envelope, keypair, position, aad)
            assertContentEquals(expected, opened, "the position $position opens to the payload")
        }
        // the position-bound binding: the first recipient's keys at the second position fail
        val first = node.get("input").get("recipients").get(0)
        val keypair = MoneroPq.MoneroPqKeyPair(
            java.security.KeyFactory.getInstance("XDH")
                .generatePublic(java.security.spec.X509EncodedKeySpec(hex(first.get("x25519PublicKey").asText()))),
            java.security.KeyFactory.getInstance("XDH")
                .generatePrivate(java.security.spec.PKCS8EncodedKeySpec(hex(first.get("x25519PrivateKey").asText()))),
            MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, hex(first.get("mlkem768PublicKey").asText())),
            MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, hex(first.get("mlkem768PrivateKey").asText())))
        org.junit.jupiter.api.Assertions.assertEquals("the envelope did not open",
            assertFailsWith<java.security.GeneralSecurityException> {
                MoneroPq.decryptMultiRecipient(envelope, keypair, 1, aad)
            }.message)
    }

    @Test
    fun testTheHybridFixtureVectorPasses() {
        val fixture = vectors.filter { it.algorithm == "hybrid-x25519-mlkem768-aes256gcm" && it.failureMode == null }
        check(fixture.isNotEmpty()) { "the resources hold no hybrid fixture vector" }
        for (vector in fixture) {
            val recipient = MoneroPq.MoneroPqKeyPair(
                java.security.KeyFactory.getInstance("XDH")
                    .generatePublic(java.security.spec.X509EncodedKeySpec(hex(vector.input.getValue("x25519PublicKey")))),
                java.security.KeyFactory.getInstance("XDH")
                    .generatePrivate(java.security.spec.PKCS8EncodedKeySpec(hex(vector.input.getValue("x25519PrivateKey")))),
                MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, hex(vector.input.getValue("mlkemPublicKey"))),
                MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, hex(vector.input.getValue("mlkemPrivateKey"))))
            val opened = MoneroPq.decrypt(hex(vector.input.getValue("envelope")), recipient,
                vector.input.getValue("aad").toByteArray(Charsets.US_ASCII))
            assertContentEquals(hex(vector.expected.getValue("plaintext")), opened,
                "the fixture of the c abi opens here byte for byte")
        }
    }

    @Test
    fun testTheNegativeVectorsAnswerTheUniformRejection() {
        val negative = vectors.filter { it.failureMode == "uniform-rejection" }
        check(negative.isNotEmpty()) { "the resources hold no negative vectors" }
        for (vector in negative) {
            // the dispatch on the algorithm: the newer entries' negatives open through their
            // own readers, so the failure the vector names is the failure the walker checks
            val envelope = hex(vector.input.getValue("envelope"))
            val aad = vector.input.getValue("aad").toByteArray(Charsets.US_ASCII)
            var failed = false
            try {
                when (vector.algorithm) {
                    "triple-x25519-mlkem768-mlkem1024-aes256gcm" -> {
                        val owner = MoneroPq.MoneroPqTripleKeyPair(
                            java.security.KeyFactory.getInstance("XDH")
                                .generatePublic(java.security.spec.X509EncodedKeySpec(hex(vector.input.getValue("x25519PublicKey")))),
                            java.security.KeyFactory.getInstance("XDH")
                                .generatePrivate(java.security.spec.PKCS8EncodedKeySpec(hex(vector.input.getValue("x25519PrivateKey")))),
                            MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, hex(vector.input.getValue("mlkem768PublicKey"))),
                            MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, hex(vector.input.getValue("mlkem768PrivateKey"))),
                            MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, hex(vector.input.getValue("mlkem1024PublicKey"))),
                            MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, hex(vector.input.getValue("mlkem1024PrivateKey"))))
                        MoneroPq.decryptTriple(envelope, owner, aad)
                    }
                    "quad-x25519-mlkem768-mlkem1024-hqc128-aes256gcm" -> {
                        val owner = MoneroPq.MoneroPqQuadKeyPair(
                            java.security.KeyFactory.getInstance("XDH")
                                .generatePublic(java.security.spec.X509EncodedKeySpec(hex(vector.input.getValue("x25519PublicKey")))),
                            java.security.KeyFactory.getInstance("XDH")
                                .generatePrivate(java.security.spec.PKCS8EncodedKeySpec(hex(vector.input.getValue("x25519PrivateKey")))),
                            MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, hex(vector.input.getValue("mlkem768PublicKey"))),
                            MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, hex(vector.input.getValue("mlkem768PrivateKey"))),
                            MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, hex(vector.input.getValue("mlkem1024PublicKey"))),
                            MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, hex(vector.input.getValue("mlkem1024PrivateKey"))),
                            org.bouncycastle.pqc.crypto.hqc.HQCPublicKeyParameters(
                                org.bouncycastle.pqc.crypto.hqc.HQCParameters.hqc128, hex(vector.input.getValue("hqcPublicKey"))),
                            org.bouncycastle.pqc.crypto.hqc.HQCPrivateKeyParameters(
                                org.bouncycastle.pqc.crypto.hqc.HQCParameters.hqc128, hex(vector.input.getValue("hqcPrivateKey"))))
                        MoneroPq.decryptQuad(envelope, owner, aad)
                    }
                    else -> {
                        val recipient = MoneroPq.MoneroPqKeyPair(
                            java.security.KeyFactory.getInstance("XDH")
                                .generatePublic(java.security.spec.X509EncodedKeySpec(hex(vector.input.getValue("x25519PublicKey")))),
                            java.security.KeyFactory.getInstance("XDH")
                                .generatePrivate(java.security.spec.PKCS8EncodedKeySpec(hex(vector.input.getValue("x25519PrivateKey")))),
                            MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, hex(vector.input.getValue("mlkemPublicKey"))),
                            MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, hex(vector.input.getValue("mlkemPrivateKey"))))
                        MoneroPq.decrypt(envelope, recipient, aad)
                    }
                }
            } catch (t: Throwable) {
                failed = true
            }
            check(failed) { "the tampered envelope of ${vector.provenance["note"] ?: "a negative vector"} opened, which no opener may let pass" }
        }
    }

    /** loads every vector of the resources, one JSON file per vector, the schema the doc names */
    private fun loadVectors(): List<Vector> {
        val loader = java.lang.Thread.currentThread().contextClassLoader ?: MoneroPqVectorTest::class.java.classLoader
        val urls = loader.getResources("pq/vectors")
        val files = mutableListOf<String>()
        while (urls.hasMoreElements()) {
            val url = urls.nextElement()
            val dir = java.io.File(url.toURI())
            dir.walkTopDown().filter { it.isFile && it.extension == "json" && it.name != "CORPUS-ATTESTATION.json" && it.name != "fuzz-regression-seeds.json" }.forEach { files.add(it.absolutePath) }
        }
        check(files.isNotEmpty()) { "no vectors under pq/vectors" }
        return files.sorted().map { path ->
            val node = com.fasterxml.jackson.databind.ObjectMapper().readTree(java.io.File(path))
            fun fields(name: String): Map<String, String> {
                val fields = mutableMapOf<String, String>()
                val container = node.get(name) ?: return fields
                val iterator = container.fields()
                while (iterator.hasNext()) {
                    val entry = iterator.next()
                    fields[entry.key] = entry.value.asText()
                }
                return fields
            }
            Vector(node.get("algorithm").asText(), node.get("direction").asText(), fields("input"), fields("expected"),
                node.get("failureMode")?.let { if (it.isNull) null else it.asText() }, fields("provenance"))
        }
    }

    /** A randomness whose every draw answers the same fixed bytes, which drives a deterministic encapsulation. */
    private class FixedRandomness(private val bytes: ByteArray) : SecureRandom() {
        override fun nextBytes(output: ByteArray) {
            require(output.size <= bytes.size) { "the fixed randomness answers only the draws of its own length" }
            System.arraycopy(bytes, 0, output, 0, output.size)
        }
    }

    private fun hex(string: String): ByteArray {
        val out = ByteArray(string.length / 2)
        for (i in out.indices) out[i] = ((Character.digit(string[i * 2], 16) shl 4) or Character.digit(string[i * 2 + 1], 16)).toByte()
        return out
    }
}
