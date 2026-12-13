package monero.pq

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.hqc.HQCKEMExtractor

/**
 * The red-team attacks against the four-way combiner, run inline after three dispatched
 * red teamers ran out of room without landing a report. Each test names the attack it
 * answers, and every one holds a finding or a proof the claim survived.
 */
class QuadRedTeamAttackTest {

    private val payload = "the payload of the red team".toByteArray()
    private val aad = "the red team binding".toByteArray()

    private fun expectUniform(block: () -> Unit) {
        val e = kotlin.test.assertFailsWith<GeneralSecurityException> { block() }
        assertEquals("the envelope did not open", e.message)
    }

    private fun readFour(input: java.io.ByteArrayInputStream): ByteArray {
        val length = (input.read() shl 24) or (input.read() shl 16) or (input.read() shl 8) or input.read()
        val bytes = ByteArray(length)
        check(input.read(bytes) == length)
        return bytes
    }

    private fun fields(envelope: ByteArray): List<ByteArray> {
        val input = java.io.ByteArrayInputStream(envelope)
        check(input.read() == 6)
        return (0 until 6).map { readFour(input) }
    }

    /** the salt-domain claim: the triple's derivation under the OLD shared salt cannot open
     *  a quad envelope even with every secret right -- the per-shape domain is the barrier */
    @Test
    fun theTripleSaltCannotOpenTheQuadEnvelope() {
        val recipient = MoneroPq.generateQuadKeyPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient, aad)
        val f = fields(envelope)
        val x25519PublicBytes = f[0]; val ct768 = f[1]; val ct1024 = f[2]; val ctHqc = f[3]; val nonce = f[4]; val sealed = f[5]

        // every secret right, the derivation deliberately wrong: the OLD shared salt
        val s768 = MLKEMExtractor(recipient.mlkem768Private).extractSecret(ct768)
        val s1024 = MLKEMExtractor(recipient.mlkem1024Private).extractSecret(ct1024)
        val shqc = HQCKEMExtractor(recipient.hqcPrivate).extractSecret(ctHqc)
        val ephemeralPublic = java.security.KeyFactory.getInstance("XDH")
            .generatePublic(java.security.spec.X509EncodedKeySpec(x25519PublicBytes))
        val agreement = KeyAgreement.getInstance("XDH")
        agreement.init(recipient.x25519Private)
        agreement.doPhase(ephemeralPublic, true)
        val classicalSecret = agreement.generateSecret()

        val all = s768 + s1024 + shqc + classicalSecret
        val generator = HKDFBytesGenerator(SHA256Digest())
        generator.init(HKDFParameters(all, "MoneroPq-Hybrid-Envelope-v1".toByteArray(Charsets.US_ASCII), aad))
        val wrongKey = ByteArray(32)
        generator.generateBytes(wrongKey, 0, 32)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(wrongKey, "AES"), GCMParameterSpec(128, nonce))
        // the version byte joins the authentication (phase 0.1): the attack rebuilds the
        // current binding, the quad's selector first
        cipher.updateAAD(byteArrayOf(0x06))
        cipher.updateAAD(aad)
        cipher.updateAAD(x25519PublicBytes)
        cipher.updateAAD(ct768)
        cipher.updateAAD(ct1024)
        cipher.updateAAD(ctHqc)
        assertFailsWith<Exception> { cipher.doFinal(sealed) }
    }

    /** the field splice: both lattice ciphertexts swapped in place -- the fixed lengths make
     *  the parse succeed, so the question is whether the secrets' fixed order in the ikm and
     *  the aad's binding catch the splice. the ikm would hold the 1024's secret where the
     *  768's belongs, so the tag must fail */
    @Test
    fun theSplicedLatticeCiphertextsRefuse() {
        val recipient = MoneroPq.generateQuadKeyPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient, aad)
        val f = fields(envelope)
        val x25519PublicBytes = f[0]; val ct768 = f[1]; val ct1024 = f[2]; val ctHqc = f[3]; val nonce = f[4]; val sealed = f[5]

        // rebuild with the two lattice fields swapped: same lengths, same total, the parse holds
        val out = java.io.ByteArrayOutputStream()
        out.write(6)
        fun write(b: ByteArray) {
            out.write((b.size ushr 24) and 0xff); out.write((b.size ushr 16) and 0xff)
            out.write((b.size ushr 8) and 0xff); out.write(b.size and 0xff); out.write(b)
        }
        write(x25519PublicBytes); write(ct1024); write(ct768); write(ctHqc); write(nonce); write(sealed)
        val spliced = out.toByteArray()
        expectUniform { MoneroPq.decryptQuad(spliced, recipient, aad) }
    }

    /** the inner-envelope splice: the sealed payload and nonce from another envelope of the
     *  same key -- the aad binds the envelope's public parts, so a cross-envelope paste fails */
    @Test
    fun theCrossEnvelopePasteRefuses() {
        val recipient = MoneroPq.generateQuadKeyPair()
        val first = MoneroPq.encryptQuad(payload, recipient, aad)
        val second = MoneroPq.encryptQuad("another payload".toByteArray(), recipient, aad)
        val f1 = fields(first)
        val f2 = fields(second)
        val out = java.io.ByteArrayOutputStream()
        out.write(6)
        fun write(b: ByteArray) {
            out.write((b.size ushr 24) and 0xff); out.write((b.size ushr 16) and 0xff)
            out.write((b.size ushr 8) and 0xff); out.write(b.size and 0xff); out.write(b)
        }
        // the second's everything, the first's sealed payload and nonce
        write(f2[0]); write(f2[1]); write(f2[2]); write(f2[3]); write(f1[4]); write(f1[5])
        val pasted = out.toByteArray()
        expectUniform { MoneroPq.decryptQuad(pasted, recipient, aad) }
    }

    /** the aad-less splice: an envelope sealed with the empty aad opened with the binding --
     *  the aad is in both the derivation's hkdf info and the gcm's aad, so it must refuse */
    @Test
    fun theAadSpliceRefuses() {
        val recipient = MoneroPq.generateQuadKeyPair()
        val envelope = MoneroPq.encryptQuad(payload, recipient)
        expectUniform { MoneroPq.decryptQuad(envelope, recipient, aad) }
        expectUniform { MoneroPq.decryptQuad(MoneroPq.encryptQuad(payload, recipient, aad), recipient) }
    }
}
