package monero.pq

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import java.security.GeneralSecurityException
import org.junit.jupiter.api.Tag

/**
 * The lws channel's own tests: the flag's refusal, the handshake's derivation agreeing on
 * both sides, the confirm label, the replay window's three answers, the rekey cadence's
 * counter, and the sequence binding. The channel is behind its flag; the tests raise it,
 * run, and lower it again -- the honest way to test a feature that ships dark.
 */
@Tag("unit")
class MoneroPqLwsChannelTest {

    private val payload = "the request the channel carries".toByteArray()
    private val binding = MoneroPqLwsChannel.channelBinding(
        ByteArray(32) { it.toByte() }, "the-lws-server".toByteArray())

    @Test
    fun theFlagGovernsEveryEntry() {
        val wasEnabled = MoneroPqLwsChannel.enabled
        MoneroPqLwsChannel.enabled = false
        try {
            // the family's uniform failure class: the flag's refusal matches every
            // other entry point's, the auditor's consistency note
            assertFailsWith<GeneralSecurityException> {
                MoneroPqLwsChannel.deriveChannelSessionKey(ByteArray(32), ByteArray(32), binding)
            }
        } finally {
            MoneroPqLwsChannel.enabled = wasEnabled
        }
    }

    @Test
    fun theHandshakeDerivationAgreesOnBothSides() {
        MoneroPqLwsChannel.enabled = true
        try {
            // the two secrets both sides hold after the exchange: the same bytes, the same key
            val classical = ByteArray(32) { (it * 7).toByte() }
            val pq = ByteArray(32) { (it * 11).toByte() }
            val clientKey = MoneroPqLwsChannel.deriveChannelSessionKey(classical, pq, binding)
            val serverKey = MoneroPqLwsChannel.deriveChannelSessionKey(classical, pq, binding)
            assertContentEquals(clientKey, serverKey)

            // the confirm label: both sides derive the same proof from the same key
            assertContentEquals(
                MoneroPqLwsChannel.confirmMessage(clientKey),
                MoneroPqLwsChannel.confirmMessage(serverKey))

            // a different binding derives a different key: the channel's salt holds
            val otherBinding = MoneroPqLwsChannel.channelBinding(
                ByteArray(32) { (it + 1).toByte() }, "the-lws-server".toByteArray())
            val otherKey = MoneroPqLwsChannel.deriveChannelSessionKey(classical, pq, otherBinding)
            assertFalse(clientKey.contentEquals(otherKey))
        } finally {
            MoneroPqLwsChannel.enabled = false
        }
    }

    @Test
    fun theReplayWindowAnswersThreeWays() {
        val window = MoneroPqLwsChannel.ReplayWindow()
        assertTrue(window.accept(100), "the first sequence establishes the floor")
        assertTrue(window.accept(101), "a sequence above advances the floor")
        assertFalse(window.accept(100), "the accepted floor's replay is the replay")
        assertTrue(window.accept(99), "an unseen reorder inside the window is accepted")
        assertFalse(window.accept(99), "and its repeat is the replay too")
        assertFalse(window.accept(20), "a sequence below the window is the recorded session's replay")
        assertTrue(window.accept(500), "a jump far above advances past everything")
        assertFalse(window.accept(101), "the old window is gone: the floor never slides back")
    }

    @Test
    fun theSessionBindsTheSequenceIntoTheTag() {
        MoneroPqLwsChannel.enabled = true
        try {
            val key = MoneroPqLwsChannel.deriveChannelSessionKey(ByteArray(32), ByteArray(32), binding)
            val client = MoneroPqLwsChannel.Session(key)
            val server = MoneroPqLwsChannel.Session(key)
            val window = MoneroPqLwsChannel.ReplayWindow()

            val first = client.seal(payload, binding)
            val opened = server.open(first, binding, window)
            assertContentEquals(payload, opened)

            // the replay: the same bytes again carry the same sequence, the window refuses
            assertFailsWith<GeneralSecurityException> {
                server.open(first, binding, window)
            }

            // the next message carries the next sequence and opens
            val second = client.seal("the second request".toByteArray(), binding)
            assertContentEquals("the second request".toByteArray(), server.open(second, binding, window))

            // a tampered sequence field fails the tag, not just the window
            val tampered = first.copyOf()
            tampered[0] = (tampered[0].toInt() xor 0x01).toByte()
            assertFailsWith<GeneralSecurityException> {
                server.open(tampered, binding, MoneroPqLwsChannel.ReplayWindow())
            }

            // the rekey cadence's counter: two messages sealed, the third would follow
            assertEquals(2L, client.messages)
        } finally {
            MoneroPqLwsChannel.enabled = false
        }
    }
}
