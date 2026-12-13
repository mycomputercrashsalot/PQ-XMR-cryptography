package monero.pq

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertEquals
import org.junit.jupiter.api.Tag

/**
 * The tests of the wallet file v2: the reader and the migration, judged against a fixture
 * wallet assembled from the specification's bytes -- and now the writer's own round trip,
 * which the reader judges through every entry, the fixture's bytes and the writer's
 * answering the same parse
 * work order's rule, so the fixture cannot share a writer's mistake. Every rejection answers
 * the one uniform failure that names the wallet file as the reason.
 */
@Tag("unit")
class MoneroPqWalletFileTest {

    /** Assembles one wallet file v2 from the specification: the magic, the version, the
     * registry byte, the length-prefixed envelope. The envelope's payload is the three
     * length-prefixed fields the format names. */
    private fun fixtureWallet(
        seed: ByteArray,
        spend: ByteArray,
        view: ByteArray,
        entry: Int,
        seal: (payload: ByteArray) -> ByteArray,
    ): ByteArray {
        val payload = java.io.ByteArrayOutputStream()
        fun field(bytes: ByteArray) {
            payload.write(bytes.size ushr 24)
            payload.write(bytes.size ushr 16)
            payload.write(bytes.size ushr 8)
            payload.write(bytes.size)
            payload.write(bytes)
        }
        field(seed)
        field(spend)
        field(view)

        val envelope = seal(payload.toByteArray())
        val file = java.io.ByteArrayOutputStream()
        file.write(MoneroPqWalletFile.MAGIC)
        file.write(MoneroPqWalletFile.VERSION)
        file.write(entry)
        file.write(envelope.size ushr 24)
        file.write(envelope.size ushr 16)
        file.write(envelope.size ushr 8)
        file.write(envelope.size)
        file.write(envelope)
        return file.toByteArray()
    }

    private fun theSeed() = ByteArray(32) { (it * 5 + 1).toByte() }
    private fun theSpend() = ByteArray(32) { (it * 7 + 3).toByte() }
    private fun theView() = ByteArray(32) { (it * 11 + 5).toByte() }


    @Test
    fun testTheAdversarialLengthPrefixesAnswerTheUniformFailure() {
        val owner = MoneroPq.generateKeyPair()
        // the prefixes near the integer maximum: the addition in a careless guard would wrap
        // negative and slip past, and the reader would crash outside its own contract
        val adversarial = intArrayOf(0x7FFFFFF0, 0x7FFFFFF6, 0x7FFFFFFF, 0x80000000.toInt(), 0xFFFFFFFF.toInt())
        for (prefix in adversarial) {
            val file = java.io.ByteArrayOutputStream()
            file.write(MoneroPqWalletFile.MAGIC)
            file.write(MoneroPqWalletFile.VERSION)
            file.write(MoneroPqWalletFile.FIRST_ENTRY)
            file.write(prefix ushr 24)
            file.write(prefix ushr 16)
            file.write(prefix ushr 8)
            file.write(prefix)
            org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
                MoneroPqWalletFile.openWalletFileV2(file.toByteArray(), owner)
            }.message)
        }
        // the same prefixes inside the payload's fields, behind a validly-sealed envelope
        for (prefix in adversarial) {
            val payload = java.io.ByteArrayOutputStream()
            payload.write(prefix ushr 24)
            payload.write(prefix ushr 16)
            payload.write(prefix ushr 8)
            payload.write(prefix)
            payload.write(ByteArray(32))
            val envelope = MoneroPq.encrypt(payload.toByteArray(), owner)
            val file = java.io.ByteArrayOutputStream()
            file.write(MoneroPqWalletFile.MAGIC)
            file.write(MoneroPqWalletFile.VERSION)
            file.write(MoneroPqWalletFile.FIRST_ENTRY)
            file.write(envelope.size ushr 24)
            file.write(envelope.size ushr 16)
            file.write(envelope.size ushr 8)
            file.write(envelope.size)
            file.write(envelope)
            org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
                MoneroPqWalletFile.openWalletFileV2(file.toByteArray(), owner)
            }.message)
        }
    }

    @Test
    fun testTheSenderPromiseRefusesTheEntryThatCannotHonorIt() {
        val owner = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        // the first entry's file, opened with a sender the caller expects: the promise the
        // reader cannot honor answers the uniform refusal, not a silent ignore
        val file = fixtureWallet(theSeed(), theSpend(), theView(), MoneroPqWalletFile.FIRST_ENTRY) { payload ->
            MoneroPq.encrypt(payload, owner)
        }
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(file, owner, sender)
        }.message)
        // and without the promise, the same file opens
        val contents = MoneroPqWalletFile.openWalletFileV2(file, owner)
        assertContentEquals(theSeed(), contents.seed)
    }

    @Test
    fun testTheFirstEntryWalletFileOpens() {
        val owner = MoneroPq.generateKeyPair()
        val file = fixtureWallet(theSeed(), theSpend(), theView(), MoneroPqWalletFile.FIRST_ENTRY) { payload ->
            MoneroPq.encrypt(payload, owner)
        }
        val contents = MoneroPqWalletFile.openWalletFileV2(file, owner)
        assertContentEquals(theSeed(), contents.seed)
        assertContentEquals(theSpend(), contents.spendSecretKey)
        assertContentEquals(theView(), contents.viewSecretKey)
    }

    @Test
    fun testTheSecondEntryWalletFileBindsItsSender() {
        val owner = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        val file = fixtureWallet(theSeed(), theSpend(), theView(), MoneroPqWalletFile.SECOND_ENTRY) { payload ->
            MoneroPq.sealAuthenticated(payload, owner, sender)
        }
        val contents = MoneroPqWalletFile.openWalletFileV2(file, owner, sender)
        assertContentEquals(theSeed(), contents.seed)

        // another sender's keys do not open the file the sender sealed
        val other = MoneroPq.generateSigningKeyPair()
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(file, owner, other)
        }.message)
        // no sender at all does not open the second entry's file
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(file, owner)
        }.message)
    }

    @Test
    fun testTheThirdEntryWalletFileOpens() {
        val owner = MoneroPq.generateTripleKeyPair()
        val file = fixtureWallet(theSeed(), theSpend(), theView(), MoneroPqWalletFile.THIRD_ENTRY) { payload ->
            MoneroPq.encryptTriple(payload, owner)
        }
        val contents = MoneroPqWalletFile.openWalletFileV2(file, owner)
        assertContentEquals(theSeed(), contents.seed)
        assertContentEquals(theSpend(), contents.spendSecretKey)
        assertContentEquals(theView(), contents.viewSecretKey)
    }

    @Test
    fun testTheVersionBoundaryAnswersTheUniformFailure() {
        val owner = MoneroPq.generateKeyPair()
        val file = fixtureWallet(theSeed(), theSpend(), theView(), MoneroPqWalletFile.FIRST_ENTRY) { payload ->
            MoneroPq.encrypt(payload, owner)
        }
        // the v3 file: this reader opens only the v2
        file[4] = 0x03.toByte()
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(file, owner)
        }.message)
        // the v1 file: the same uniform refusal, the version named as the reason
        file[4] = 0x01.toByte()
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(file, owner)
        }.message)
    }

    @Test
    fun testTheWrongMagicAnswersTheUniformFailure() {
        val owner = MoneroPq.generateKeyPair()
        val file = fixtureWallet(theSeed(), theSpend(), theView(), MoneroPqWalletFile.FIRST_ENTRY) { payload ->
            MoneroPq.encrypt(payload, owner)
        }
        file[0] = 0x00
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(file, owner)
        }.message)
    }

    @Test
    fun testTheRegistryByteDispatchesAndTheUnknownAnswersTheUniformFailure() {
        val owner = MoneroPq.generateKeyPair()
        val file = fixtureWallet(theSeed(), theSpend(), theView(), MoneroPqWalletFile.FIRST_ENTRY) { payload ->
            MoneroPq.encrypt(payload, owner)
        }
        // an entry the registry does not hold
        file[5] = 0x09.toByte()
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(file, owner)
        }.message)
        // the first entry's file under the third entry's byte: the envelope does not open
        file[5] = MoneroPqWalletFile.THIRD_ENTRY.toByte()
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(file, owner)
        }.message)
    }

    @Test
    fun testTheTamperedEnvelopeAnswersTheUniformFailure() {
        val owner = MoneroPq.generateKeyPair()
        val file = fixtureWallet(theSeed(), theSpend(), theView(), MoneroPqWalletFile.FIRST_ENTRY) { payload ->
            MoneroPq.encrypt(payload, owner)
        }
        file[file.size - 1] = (file[file.size - 1].toInt() xor 1).toByte()
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(file, owner)
        }.message)
    }

    @Test
    fun testTheWrongOwnerAnswersTheUniformFailure() {
        val owner = MoneroPq.generateKeyPair()
        val other = MoneroPq.generateKeyPair()
        val file = fixtureWallet(theSeed(), theSpend(), theView(), MoneroPqWalletFile.FIRST_ENTRY) { payload ->
            MoneroPq.encrypt(payload, owner)
        }
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(file, other)
        }.message)
    }

    @Test
    fun testTheTruncatedFileAnswersTheUniformFailure() {
        val owner = MoneroPq.generateKeyPair()
        val file = fixtureWallet(theSeed(), theSpend(), theView(), MoneroPqWalletFile.FIRST_ENTRY) { payload ->
            MoneroPq.encrypt(payload, owner)
        }
        for (length in intArrayOf(0, 1, 4, 5, 6, 9, 10)) {
            val truncated = file.copyOf(length)
            org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
                MoneroPqWalletFile.openWalletFileV2(truncated, owner)
            }.message)
        }
        // the trailing bytes after the envelope's length: the file that is longer than the
        // envelope names answers the same refusal
        val padded = file + ByteArray(4)
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(padded, owner)
        }.message)
    }

    @Test
    fun testThePayloadThatIsNotTheThreeFieldsAnswersTheUniformFailure() {
        val owner = MoneroPq.generateKeyPair()
        // the payload with a wrong seed length: the envelope opens, the payload does not
        val file = fixtureWallet(ByteArray(31), theSpend(), theView(), MoneroPqWalletFile.FIRST_ENTRY) { payload ->
            MoneroPq.encrypt(payload, owner)
        }
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(file, owner)
        }.message)
        // the payload with a fourth field: the format names three, the fourth answers the refusal
        val fourFields = java.io.ByteArrayOutputStream()
        fun field(bytes: ByteArray) {
            fourFields.write(bytes.size ushr 24)
            fourFields.write(bytes.size ushr 16)
            fourFields.write(bytes.size ushr 8)
            fourFields.write(bytes.size)
            fourFields.write(bytes)
        }
        field(theSeed()); field(theSpend()); field(theView()); field(ByteArray(32))
        val fileWithFour = java.io.ByteArrayOutputStream()
        fileWithFour.write(MoneroPqWalletFile.MAGIC)
        fileWithFour.write(MoneroPqWalletFile.VERSION)
        fileWithFour.write(MoneroPqWalletFile.FIRST_ENTRY)
        val envelope = MoneroPq.encrypt(fourFields.toByteArray(), owner)
        fileWithFour.write(envelope.size ushr 24)
        fileWithFour.write(envelope.size ushr 16)
        fileWithFour.write(envelope.size ushr 8)
        fileWithFour.write(envelope.size)
        fileWithFour.write(envelope)
        org.junit.jupiter.api.Assertions.assertEquals("the wallet file did not open", assertFailsWith<java.security.GeneralSecurityException> {
            MoneroPqWalletFile.openWalletFileV2(fileWithFour.toByteArray(), owner)
        }.message)
    }

    /** the writer, phase 2.4: a file this writer answers is a file the reader above opens,
     *  through every entry the format carries -- the round trip the reader-only state never
     *  exercised end to end */
    @Test
    fun theWriterRoundTripsThroughEveryEntry() {
        val contents = MoneroPqWalletFile.MoneroPqWalletContents(
            ByteArray(MoneroPqWalletFile.SEED_LENGTH) { it.toByte() },
            ByteArray(MoneroPqWalletFile.SECRET_KEY_LENGTH) { (it + 1).toByte() },
            ByteArray(MoneroPqWalletFile.SECRET_KEY_LENGTH) { (it + 2).toByte() })

        val firstOwner = MoneroPq.generateKeyPair()
        val firstFile = MoneroPqWalletFile.writeWalletFileV2(contents, firstOwner)
        val firstOpened = MoneroPqWalletFile.openWalletFileV2(firstFile, firstOwner)
        org.junit.jupiter.api.Assertions.assertNotNull(firstOpened)
        org.junit.jupiter.api.Assertions.assertTrue(firstOpened!!.seed.contentEquals(contents.seed))

        val sender = MoneroPq.generateSigningKeyPair()
        val secondFile = MoneroPqWalletFile.writeWalletFileV2(contents, firstOwner, sender)
        val secondOpened = MoneroPqWalletFile.openWalletFileV2(secondFile, firstOwner, sender)
        org.junit.jupiter.api.Assertions.assertNotNull(secondOpened)
        org.junit.jupiter.api.Assertions.assertTrue(secondOpened!!.spendSecretKey.contentEquals(contents.spendSecretKey))

        val tripleOwner = MoneroPq.generateTripleKeyPair()
        val thirdFile = MoneroPqWalletFile.writeWalletFileV2(contents, tripleOwner)
        val thirdOpened = MoneroPqWalletFile.openWalletFileV2(thirdFile, tripleOwner)
        org.junit.jupiter.api.Assertions.assertNotNull(thirdOpened)
        org.junit.jupiter.api.Assertions.assertTrue(thirdOpened!!.viewSecretKey.contentEquals(contents.viewSecretKey))
    }

    /** the writer's rejections: the wrong lengths refuse at the seal, not in the file */
    @Test
    fun theWriterRefusesTheWrongLengths() {
        val bad = MoneroPqWalletFile.MoneroPqWalletContents(
            ByteArray(31), ByteArray(32), ByteArray(32))
        val owner = MoneroPq.generateKeyPair()
        org.junit.jupiter.api.Assertions.assertNotNull(assertFailsWith<IllegalArgumentException> {
            MoneroPqWalletFile.writeWalletFileV2(bad, owner)
        }.message)
    }

    /** the seed backup, the 0x05 draft made real: the seed under the authenticated envelope,
     *  the envelope under the hash-based signature, the open verifying both */
    @Test
    fun theSeedBackupRoundTrips() {
        val seed = ByteArray(MoneroPqWalletFile.SEED_LENGTH) { (it * 3).toByte() }
        val owner = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        val attestationKey = MoneroPq.generateAttestationKeyPair()

        val backup = MoneroPqWalletFile.sealSeedBackup(seed, owner, sender, attestationKey)
        org.junit.jupiter.api.Assertions.assertEquals(0x05, backup[0].toInt() and 0xff)
        val opened = MoneroPqWalletFile.openSeedBackup(backup, owner, sender, attestationKey.slhdsaPublic)
        org.junit.jupiter.api.Assertions.assertNotNull(opened)
        org.junit.jupiter.api.Assertions.assertTrue(opened!!.contentEquals(seed))
    }

    /** the backup's rejections: a tampered envelope fails the attestation, a tampered
     *  attestation fails the same way -- the uniform rejection the format promises */
    @Test
    fun theSeedBackupRefusesTheTampered() {
        val seed = ByteArray(MoneroPqWalletFile.SEED_LENGTH) { (it * 5).toByte() }
        val owner = MoneroPq.generateKeyPair()
        val sender = MoneroPq.generateSigningKeyPair()
        val attestationKey = MoneroPq.generateAttestationKeyPair()

        val backup = MoneroPqWalletFile.sealSeedBackup(seed, owner, sender, attestationKey)
        val tampered = backup.copyOf()
        tampered[tampered.size / 2] = (tampered[tampered.size / 2] + 1).toByte()
        org.junit.jupiter.api.Assertions.assertNull(
            MoneroPqWalletFile.openSeedBackup(tampered, owner, sender, attestationKey.slhdsaPublic))

        val wrongKey = MoneroPq.generateAttestationKeyPair()
        org.junit.jupiter.api.Assertions.assertNull(
            MoneroPqWalletFile.openSeedBackup(backup, owner, sender, wrongKey.slhdsaPublic))
    }
}
