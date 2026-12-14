package monero.pq

import kotlin.test.Test
import org.junit.jupiter.api.Assertions.assertEquals
import org.bouncycastle.pqc.crypto.hqc.HQCKeyPairGenerator
import org.bouncycastle.pqc.crypto.hqc.HQCParameters
import org.bouncycastle.pqc.crypto.hqc.HQCKeyGenerationParameters
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import java.security.SecureRandom

/** the probe: the build's bouncy castle holds the hqc classes the fourth leg needs, and the
 *  key lengths it answers tell the combiner which round's shapes it holds */
class HqcProbeTest {
    @Test
    fun testTheHqcClassesResolveAndAnswer() {
        val generator = HQCKeyPairGenerator()
        generator.init(HQCKeyGenerationParameters(SecureRandom(), HQCParameters.hqc128))
        val pair: AsymmetricCipherKeyPair = generator.generateKeyPair()
        val public = pair.public as org.bouncycastle.pqc.crypto.hqc.HQCPublicKeyParameters
        val private = pair.private as org.bouncycastle.pqc.crypto.hqc.HQCPrivateKeyParameters
        println("the bc hqc-128 public: ${public.publicKey.size} bytes, private: ${private.privateKey.size} bytes")
        // the classes resolve and the keygen answers: the canary holds
        assertEquals(true, public.publicKey.size > 2000, "the bc hqc public key is the round's size")
    }
}
