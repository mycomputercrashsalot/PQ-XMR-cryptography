package monero.pq

import kotlin.test.Test
import org.junit.jupiter.api.Tag

/** dumps the v2/v3 fixtures for the c differential: the keys and the envelopes as hex */
@Tag("unit")
class V2V3FixtureDump {
    @Test
    fun dumpTheFixtures() {
        val payload = "the payload of the registry's differential".toByteArray(Charsets.US_ASCII)
        val aad = "the registry's binding".toByteArray(Charsets.US_ASCII)

        val recipient = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        val v2 = MoneroPq.sealAuthenticated(payload, recipient, sender, aad)
        println("V2_X25519_PUBLIC=" + sender.ed25519Public.joinToString("") { "%02x".format(it) }.take(0) +
            recipient.x25519Public.encoded.joinToString("") { "%02x".format(it) })
        println("V2_X25519_PRIVATE=" + recipient.x25519Private.encoded.joinToString("") { "%02x".format(it) })
        println("V2_MLKEM_PUBLIC=" + (recipient.mlkem768Public.encoded ?: ByteArray(0)).joinToString("") { "%02x".format(it) }.take(0) + java.util.Base64.getEncoder().encodeToString(ByteArray(0)).take(0) + recipient.mlkem768Public.getEncoded().joinToString("") { "%02x".format(it) })
        println("V2_MLKEM_PRIVATE=" + recipient.mlkem768Private.getEncoded().joinToString("") { "%02x".format(it) })
        println("V2_ED_PUBLIC=" + sender.ed25519Public.joinToString("") { "%02x".format(it) })
        println("V2_ED_PRIVATE=" + sender.ed25519Private.joinToString("") { "%02x".format(it) })
        println("V2_MLDSA_PUBLIC=" + sender.mldsa65Public.joinToString("") { "%02x".format(it) })
        println("V2_MLDSA_PRIVATE=" + sender.mldsa65Private.joinToString("") { "%02x".format(it) })
        println("V2_ENVELOPE=" + v2.joinToString("") { "%02x".format(it) })

        val triple = MoneroPq.generateTripleKeyPair()
        val v3 = MoneroPq.encryptTriple(payload, triple, aad)
        println("V3_X25519_PUBLIC=" + triple.x25519Public.encoded.joinToString("") { "%02x".format(it) })
        println("V3_X25519_PRIVATE=" + triple.x25519Private.encoded.joinToString("") { "%02x".format(it) })
        println("V3_MLKEM768_PUBLIC=" + triple.mlkem768Public.getEncoded().joinToString("") { "%02x".format(it) })
        println("V3_MLKEM768_PRIVATE=" + triple.mlkem768Private.getEncoded().joinToString("") { "%02x".format(it) })
        println("V3_MLKEM1024_PUBLIC=" + triple.mlkem1024Public.getEncoded().joinToString("") { "%02x".format(it) })
        println("V3_MLKEM1024_PRIVATE=" + triple.mlkem1024Private.getEncoded().joinToString("") { "%02x".format(it) })
        println("V3_ENVELOPE=" + v3.joinToString("") { "%02x".format(it) })
    }
}
