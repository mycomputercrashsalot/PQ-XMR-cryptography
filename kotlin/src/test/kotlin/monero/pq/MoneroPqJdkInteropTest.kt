package monero.pq

import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.spec.NamedParameterSpec
import java.security.spec.X509EncodedKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters

/**
 * The differential proof of the two implementations: the jdk's own ML-KEM of java 24 and Bouncy
 * Castle's, which the envelope uses. One side generates a key pair, the other encapsulates to its
 * public key through the standard X.509 encoding, and both decapsulate the same ciphertext — the
 * secrets they answer must be equal, since the spec leaves no freedom. The KEM api of the jdk
 * arrived with java 24, so this suite reaches it through reflection: it compiles on every version
 * the library builds for, skips itself below 24, and a reader that never runs java 24 still holds
 * the [MoneroPqKatTest] vectors, which pin the same answers against the spec itself.
 */
@org.junit.jupiter.api.Tag("unit")
@org.junit.jupiter.api.Tag("interop")
class MoneroPqJdkInteropTest {

    /** The object identifier that the X.509 encoding of an ML-KEM-768 public key carries. */
    private val mlkem768Oid = ASN1ObjectIdentifier("2.16.840.1.101.3.4.4.2")

    @Test
    fun testTheJdkOpensWhatBouncyCastleSealed() {
        assumeTrue(Runtime.version().feature() >= 24, "the jdk's ML-KEM needs java 24")
        assumeTrue(hasJdkMlkem(), "this jdk carries the ML-KEM algorithm")

        // the jdk generates the key pair, whose public half travels through the X.509 encoding
        val jdkPair = KeyPairGenerator.getInstance("ML-KEM").apply {
            initialize(NamedParameterSpec("ML-KEM-768"))
        }.generateKeyPair()
        val spki = SubjectPublicKeyInfo.getInstance(jdkPair.public.encoded)
        val bcPublic = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, spki.publicKeyData.bytes)

        // Bouncy Castle encapsulates to the jdk's public key, and the jdk decapsulates with its own
        // private key: the secret the encapsulator holds and the secret the decapsulator answers
        // must agree, since the spec leaves no freedom
        val encapsulation = MLKEMGenerator(SecureRandom()).generateEncapsulated(bcPublic)
        val jdkSecret = jdkDecapsulate(jdkPair.private, encapsulation.encapsulation)

        assertContentEquals(encapsulation.secret, jdkSecret)
    }

    @Test
    fun testTheJdkEncapsulatesToABouncyCastleKey() {
        assumeTrue(Runtime.version().feature() >= 24, "the jdk's ML-KEM needs java 24")
        assumeTrue(hasJdkMlkem(), "this jdk carries the ML-KEM algorithm")

        // Bouncy Castle generates the key pair
        val generator = MLKEMKeyPairGenerator()
        generator.init(MLKEMKeyGenerationParameters(SecureRandom(), MLKEMParameters.ml_kem_768))
        val bcPair = generator.generateKeyPair()
        val bcPublic = bcPair.public as MLKEMPublicKeyParameters
        val bcPrivate = bcPair.private as MLKEMPrivateKeyParameters

        // the public key travels through an X.509 encoding that the jdk's factory reads
        val spki = SubjectPublicKeyInfo(AlgorithmIdentifier(mlkem768Oid), DERBitString(bcPublic.encoded, 0))
        val jdkPublic = KeyFactory.getInstance("ML-KEM").generatePublic(X509EncodedKeySpec(spki.encoded))

        // the jdk encapsulates, Bouncy Castle decapsulates, and the secrets must agree
        val encapsulated = jdkEncapsulate(jdkPublic)
        val bcSecret = MLKEMExtractor(bcPrivate).extractSecret(encapsulated.ciphertext)

        assertContentEquals(bcSecret, encapsulated.secret)
    }

    /** Answers whether this jdk names the ML-KEM algorithm, which only java 24 and later do. */
    private fun hasJdkMlkem(): Boolean {
        return try {
            val kem = Class.forName("javax.crypto.KEM").getMethod("getInstance", String::class.java).invoke(null, "ML-KEM")
            kem != null
        } catch (t: Throwable) {
            false
        }
    }

    /** The result of the jdk's encapsulation: the ciphertext and the secret, out of the reflection. */
    private class JdkEncapsulation(val ciphertext: ByteArray, val secret: ByteArray)

    /** Drives the jdk's KEM api of java 24 through reflection, which is the only class this version gate needs. */
    private fun jdkEncapsulate(publicKey: java.security.PublicKey): JdkEncapsulation {
        val kem = Class.forName("javax.crypto.KEM").getMethod("getInstance", String::class.java).invoke(null, "ML-KEM")
        val encapsulator = kem.javaClass.getMethod("newEncapsulator", java.security.PublicKey::class.java).invoke(kem, publicKey)
        val encapsulated = encapsulator.javaClass.getMethod("encapsulate").invoke(encapsulator)
        val ciphertext = encapsulated.javaClass.getMethod("encapsulation").invoke(encapsulated) as ByteArray
        val secretKey = encapsulated.javaClass.getMethod("key").invoke(encapsulated) as java.security.Key
        return JdkEncapsulation(ciphertext, secretKey.encoded)
    }

    /** Drives the jdk's decapsulation through the same reflection. */
    private fun jdkDecapsulate(privateKey: java.security.PrivateKey, ciphertext: ByteArray): ByteArray {
        val kem = Class.forName("javax.crypto.KEM").getMethod("getInstance", String::class.java).invoke(null, "ML-KEM")
        val decapsulator = kem.javaClass.getMethod("newDecapsulator", java.security.PrivateKey::class.java).invoke(kem, privateKey)
        val secretKey = decapsulator.javaClass.getMethod("decapsulate", ByteArray::class.java).invoke(decapsulator, ciphertext) as java.security.Key
        return secretKey.encoded
    }
}
