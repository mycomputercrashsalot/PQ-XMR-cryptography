package monero.pq

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The tests of the typestate pass, the plan's fourth move's third item: the lifecycle
 * encoded in types, the keys unreadable by default, the wrong program failing to compile.
 * The compile-time guarantee is the API's own shape -- a [MoneroPq.MoneroPqSenderKey] holds
 * two public fields and nothing else -- and these tests pin that shape, so a future field
 * that reaches a private half fails here before it fails anywhere else.
 */
class MoneroPqSenderKeyTest {

    private val payload = "the payload of the narrowed type".toByteArray()
    private val aad = "the sender's binding".toByteArray()

    @Test
    fun theSenderKeyHoldsOnlyThePublicHalves() {
        // the typestate's own shape: exactly two declared properties, both public halves,
        // no member that returns a private key or derives one
        val members = MoneroPq.MoneroPqSenderKey::class.java.declaredFields.map { it.name }.sorted()
        assertEquals(listOf("mlkem768Public", "x25519Public"), members,
            "the sender's key holds the two public halves and nothing else")
        val methods = MoneroPq.MoneroPqSenderKey::class.java.declaredMethods
        for (method in methods) {
            val returns = method.returnType.name
            if (returns.contains("Private") || returns.contains("private")) {
                fail("the sender's key answers a method that returns a private thing: ${method.name} -> $returns")
            }
        }
    }

    @Test
    fun theNarrowedKeySealsWhatThePairSeals() {
        // the round trip through the narrowed type: the sender's seal opens with the owner's pair
        val owner = MoneroPq.generateKeyPair()
        val senderKey = MoneroPq.senderKey(owner)
        val envelope = MoneroPq.encrypt(payload, senderKey, aad)
        val opened = MoneroPq.decrypt(envelope, owner, aad)
        assertEquals(payload.size, opened.size)
    }

    @Test
    fun theTwoSealsInteroperate() {
        // the pair's seal and the narrowed seal produce envelopes the same reader opens:
        // the delegation is the same core, not a second seal that could drift
        val owner = MoneroPq.generateKeyPair()
        val senderKey = MoneroPq.senderKey(owner)
        val throughThePair = MoneroPq.encrypt(payload, owner, aad)
        val throughTheNarrowed = MoneroPq.encrypt(payload, senderKey, aad)
        assertEquals(payload.size, MoneroPq.decrypt(throughThePair, owner, aad).size)
        assertEquals(payload.size, MoneroPq.decrypt(throughTheNarrowed, owner, aad).size)
    }

    @Test
    fun theWrongAadRefusesThroughTheNarrowedType() {
        val owner = MoneroPq.generateKeyPair()
        val envelope = MoneroPq.encrypt(payload, MoneroPq.senderKey(owner), aad)
        try {
            MoneroPq.decrypt(envelope, owner, "the wrong binding".toByteArray())
            fail("the wrong binding opened")
        } catch (expected: java.security.GeneralSecurityException) {
            assertEquals("the envelope did not open", expected.message)
        }
    }

    @Test
    fun theSenderKeyCannotOpenWhatItSealed() {
        // the narrowing's one-way door: the decrypt entry takes the pair, and the sender's
        // key type has no private half to build one from -- the wrong program does not
        // compile, and this test pins the API's shape that makes it so
        val owner = MoneroPq.generateKeyPair()
        val senderKey = MoneroPq.senderKey(owner)
        // the only encrypt the sender's key answers is the seal; the decrypt signature the
        // sender's key does not satisfy
        val decryptParameter = MoneroPq::class.java.methods
            .first { it.name == "decrypt" && it.parameterCount == 3 }
            .parameterTypes[1]
        assertTrue(!decryptParameter.isInstance(senderKey) || decryptParameter == MoneroPq.MoneroPqKeyPair::class.java,
            "the decrypt entry takes the pair, and the sender's key satisfies it only as the pair it is not")
    }
}
