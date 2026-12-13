package monero.pq

import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.junit.jupiter.api.Tag

/**
 * The differential fixture of the two implementations: the envelope that this library sealed, with
 * a key pair that a fixed seed answers, which the c abi of monero-c opens in its own test suite
 * with the same bytes. A change here that moves the envelope format breaks the c side's fixture
 * test first, which is the point: the two implementations hold each other to one format, the way
 * every language of the conformance program will.
 */
@Tag("unit")
class MoneroPqDifferentialTest {

    /** the fixture's X25519 public key, the X.509 encoding that the envelope carries */
    private val x25519Public = KeyFactory.getInstance("XDH")
        .generatePublic(X509EncodedKeySpec(hex(
            "302a300506032b656e03210032151330e7f41dd6ccdcb15eae710820b5d830670ae3406c" +
            "db6222fa44d3192a"
        )))

    /** the fixture's X25519 private key, the PKCS#8 encoding that the c abi reads too */
    private val x25519Private = java.security.KeyFactory.getInstance("XDH")
        .generatePrivate(java.security.spec.PKCS8EncodedKeySpec(hex(
            "302e020100300506032b656e04220420c9cf8c18f6e2d21c5373ebdfe630183404c71332" +
            "edfad6748979bc26642a06c4"
        )))

    private val mlkemPublic = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, hex(
            "662b9cd5a96538b1467a3b6475e0265d4ca3347bc7a25a961e8315cb5c5d41b58fbc296e" +
            "9c2016ae7c0bbe987f6a194199823ac8dbcf61b8ab293a0c3fd9b3b6a89db4ba3364420d" +
            "c2f57bb8f450dc56674b342b134b6da24481735ac19a535873002cb1838869087cc80105" +
            "df4b488de50d6136678f2a801ee930147464135833bfdaa52b577bb098848ce2c3c43506" +
            "dab73c2d44927a843cef5965de9c44b5da277d1194c8f7a1eabba40f7a120250a9975519" +
            "524439614222ba582ec850254647b18c804c023282fe6b7516b40714cb9c37e8c70c8577" +
            "7295101ab63c21496647ca111e8107e6973ebc52c0241555f19cb4f661ae510a8b07cb08" +
            "ceea253cc6674f657116714000f1a77d73144d4428d76a4ec918ac4985c7d1c9cfbf0a17" +
            "0d1945a5bc1be0d3bb76eac3235646a3c9ce45030a53b0c3d139008f8a1464e30706abc5" +
            "d137692862ba50832641b668f166940232a02d2a77034a3ee664a71a1a4adcb77caa0926" +
            "8a4337ea1961926734c614bd50d327c7fcb87db0a9326195d56086b913402b222c17acb3" +
            "e9a870ebd7aa4032a74a2041eda841ed86c2ba036d335a9ed7894b9eb644bf701f9cdb0f" +
            "517045c2e17d3b49c562a199dc48c6c9b43c08340199e137a3ab05aa2bb4214293ed6514" +
            "980bba6c8a4743079fb441a21284a338809c5c9ac292c57d35740d53e56fdd36ca667426" +
            "3f5651cc50a3eabc96ba0bb921216079215e29e9a795910dd6e2168374204ff3c723a240" +
            "8ac052a7cb90c13b36e1324a30b4183f127acd2b8fc17a580c165782dab028b1555c0a71" +
            "5122b4e2fa1b3bb9a86654cad0eb80cf77c4e1822136482482538ea0b1953bfc05c17bcf" +
            "4605b91bbb5953bc5bb507a22ae21116ea9872e2bba4aa9a6461566de4c04f797a5f4553" +
            "f9c8ab5ae7c8f5837bd5a941d9357a9560981471785ce69a6147209c00539ec827aad646" +
            "b6654991e60511921de8695d70192085b9c63b7a86a675418ed7a8157003ea0c3f7fc1c1" +
            "0f57bb9e057d9f9cb3163a7305c244cc70360a2b29f460b27e7418ca5c5495f2af18953c" +
            "0a577a721a713cb92779d53d4a711326235e569738a274aaca233fa15870b57a16c7658a" +
            "2e45878dca937a1b6ebe40c1cbc97eeac433979071b898a6e8dc2358a8b416e9bb0f9728" +
            "a6e06ad187477c4a6b8f20b3b18aaf5073497a88cd27828de1a6ab0f9b2bbb93249b561a" +
            "aa27bbd43c9e96f361dd0aa2aa4c4d487b2b99a076c8d743152a7ebf5186a3b3324bb1b0" +
            "8ad16090fbc1e4e634fd0a74111139f00535de64c484c545004131680702d5505745777f" +
            "4712c20c88782cf0523b27654a91c8dec6275c19ab6e19b744c49e30827cb16b524eb924" +
            "39d71df4a9b1cd86a009d4c8a4a84ac31223c9e905b523cffe7c300cb2ce7d54ad7c2090" +
            "ea540f0db5022cf052c4e8a73ca75b707c5eac831ed6809f0f4ca089a35ff738cd2d7ca7" +
            "31db79195b157c1a4e760a931e933b41b48aa18a116e308ae22c512787cbc14149cc70c6" +
            "1771b775c76104f518e6b3be1485145eebc723344b62368fe806320fb5a291c0462bd247" +
            "c2392bddd0bae03a794698a5fda86f4a256ba088afd9dac93739a4400384d6eba25bb190" +
            "9724658abaa2e8f1bd673a91043a1cd843fe96570fd35ab6619e49b607dc6b56"
    ))

    private val mlkemPrivate = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, hex(
            "f4e66bc14345813466a7e516152805251477825b6c00d38ce74ac371145ef844b51d668a" +
            "b9d4679e943b4e7c245834961b99103668059ed38171551d66469e925962ac0a316f06c0" +
            "83689829f486c4c5ae6162669413c990190a9c8477b2e4280174708b827d213c5cefb073" +
            "0e07b8ffdb795c6c6e884152d3c50f86628f33e47f981b6435442886d538cc871cc63b01" +
            "c2962f5b872766bc943701ce230630f99666caf8ce75122292d3b547a4607b20825b484c" +
            "a20470005a7438c991ecbb32aa1b642849adce371b412ba4be3b08f544a6699b0e69a976" +
            "d5e1be19e0a4d86578b6b3825127bd66e78f3e1004d7393529fb04f9222a61634ff72a32" +
            "7ee7a4a7621883c7996e6928a9f31c362a5e6fc0a73e7620bf5c2fb111cf85cbc681d5b5" +
            "2149a44f37365928081bab29d28114709a69798b70a2a136d3b441cd1799317b2b0eba72" +
            "12a24eee186e28312b50d07387f466bdfc677af5cd64d9a8be92177c7360fda60a13981a" +
            "1c52337976963f879c6f11bf25c34c2c889674c877336021f32164de7b3897da13dc31b9" +
            "1ea23ae62469c2010fec83b237b4c2dcf49aa5eca68789c2426b88d1abc432b97ed70023" +
            "c5b952821650bbb7882d91454183468a24b91b2c26bd837d6c228d550619536a472a5544" +
            "49f13b5d95922e303fcb4b9c1db7bcc806aea5e053bab38830478958a0ad5e09c5ba180d" +
            "d6676787fa0c81d79b473b54dc753d03ec84679bafc6c7ce6aa3944be14e2c5674799b49" +
            "461ab96b5879d1d228c2f4b5c02c6c9d4a12f4f7c57686370c699a7a7713bfc26243c793" +
            "0a8874de31b5c31a383d10bbdf57c9bb40cfa530ae0fe111a7b4889b3acaa11c6a4a54c3" +
            "5b6cce38c88f807b29377647f3aacc2b138c6ca898e0f2b835296fb96c183e0763a682cb" +
            "0e3b67dea828e8d31b2f532070f62519c9750da42f05883d67908e3dc24987660b698639" +
            "a53042ef9552a4e1c72eeb82eb30cefd29c2b1540f02f705f755815013760ff0acd73a0c" +
            "37d692794694264a5b087c45813a1f8314242892a611ba4e340b2ce60b5e14191f096194" +
            "4b93627337bd68568c7de2996597cbe482c431405ad95acfec0c1bcad4b10df84b087b1b" +
            "46db0d87746245b46d6a52ad31730ab9019cab71c93bb44aeff5c016d20a7a9716afba5a" +
            "ff59287da38239d2cf9683103a5c6d900c4488914ef271866e74c99afa6842cc5f282ac5" +
            "64623d903c92520cc72bf0103f2bbe59b67a06d357284c870586c374970c1c64403fb24c" +
            "12696f69c48df3f84695a08552e58f8d56be8bb3064be40b0d3001ec81bcda679d2bdc73" +
            "780206d85676b99a13f33713924c6bb82bc35ec281037b2360874571378ad825a5887144" +
            "7c815b058040c7b21e023950a4d139cf7919567111ec308bb8e1c2d772a5e161680318ab" +
            "8cf640273ab06c58bc6913117437aac9aa734fea851621b217e736cbd3cb76094be12807" +
            "e1686310084bede00938f02da38070e825ba1dc1cea32812d292c139752adad72933d303" +
            "7890a2b35172c489b2043229aa2a0b9b9257f4eb5545da0ef007cb7f1a19dfccc9f3da96" +
            "b9019cd20aaca0b83044dc3187399c6945a646c0071d588ebc9802a1cc73ded0cc0e4537" +
            "662b9cd5a96538b1467a3b6475e0265d4ca3347bc7a25a961e8315cb5c5d41b58fbc296e" +
            "9c2016ae7c0bbe987f6a194199823ac8dbcf61b8ab293a0c3fd9b3b6a89db4ba3364420d" +
            "c2f57bb8f450dc56674b342b134b6da24481735ac19a535873002cb1838869087cc80105" +
            "df4b488de50d6136678f2a801ee930147464135833bfdaa52b577bb098848ce2c3c43506" +
            "dab73c2d44927a843cef5965de9c44b5da277d1194c8f7a1eabba40f7a120250a9975519" +
            "524439614222ba582ec850254647b18c804c023282fe6b7516b40714cb9c37e8c70c8577" +
            "7295101ab63c21496647ca111e8107e6973ebc52c0241555f19cb4f661ae510a8b07cb08" +
            "ceea253cc6674f657116714000f1a77d73144d4428d76a4ec918ac4985c7d1c9cfbf0a17" +
            "0d1945a5bc1be0d3bb76eac3235646a3c9ce45030a53b0c3d139008f8a1464e30706abc5" +
            "d137692862ba50832641b668f166940232a02d2a77034a3ee664a71a1a4adcb77caa0926" +
            "8a4337ea1961926734c614bd50d327c7fcb87db0a9326195d56086b913402b222c17acb3" +
            "e9a870ebd7aa4032a74a2041eda841ed86c2ba036d335a9ed7894b9eb644bf701f9cdb0f" +
            "517045c2e17d3b49c562a199dc48c6c9b43c08340199e137a3ab05aa2bb4214293ed6514" +
            "980bba6c8a4743079fb441a21284a338809c5c9ac292c57d35740d53e56fdd36ca667426" +
            "3f5651cc50a3eabc96ba0bb921216079215e29e9a795910dd6e2168374204ff3c723a240" +
            "8ac052a7cb90c13b36e1324a30b4183f127acd2b8fc17a580c165782dab028b1555c0a71" +
            "5122b4e2fa1b3bb9a86654cad0eb80cf77c4e1822136482482538ea0b1953bfc05c17bcf" +
            "4605b91bbb5953bc5bb507a22ae21116ea9872e2bba4aa9a6461566de4c04f797a5f4553" +
            "f9c8ab5ae7c8f5837bd5a941d9357a9560981471785ce69a6147209c00539ec827aad646" +
            "b6654991e60511921de8695d70192085b9c63b7a86a675418ed7a8157003ea0c3f7fc1c1" +
            "0f57bb9e057d9f9cb3163a7305c244cc70360a2b29f460b27e7418ca5c5495f2af18953c" +
            "0a577a721a713cb92779d53d4a711326235e569738a274aaca233fa15870b57a16c7658a" +
            "2e45878dca937a1b6ebe40c1cbc97eeac433979071b898a6e8dc2358a8b416e9bb0f9728" +
            "a6e06ad187477c4a6b8f20b3b18aaf5073497a88cd27828de1a6ab0f9b2bbb93249b561a" +
            "aa27bbd43c9e96f361dd0aa2aa4c4d487b2b99a076c8d743152a7ebf5186a3b3324bb1b0" +
            "8ad16090fbc1e4e634fd0a74111139f00535de64c484c545004131680702d5505745777f" +
            "4712c20c88782cf0523b27654a91c8dec6275c19ab6e19b744c49e30827cb16b524eb924" +
            "39d71df4a9b1cd86a009d4c8a4a84ac31223c9e905b523cffe7c300cb2ce7d54ad7c2090" +
            "ea540f0db5022cf052c4e8a73ca75b707c5eac831ed6809f0f4ca089a35ff738cd2d7ca7" +
            "31db79195b157c1a4e760a931e933b41b48aa18a116e308ae22c512787cbc14149cc70c6" +
            "1771b775c76104f518e6b3be1485145eebc723344b62368fe806320fb5a291c0462bd247" +
            "c2392bddd0bae03a794698a5fda86f4a256ba088afd9dac93739a4400384d6eba25bb190" +
            "9724658abaa2e8f1bd673a91043a1cd843fe96570fd35ab6619e49b607dc6b567ad1d645" +
            "a80ade5b1212f094dfa8435a91913d7fcaee3a703a8531c6b337fa93a7b4c1cedbe8f502" +
            "0f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a"
    ))

    private val envelope = hex(
        "010000002c302a300506032b656e032100e77630d4a70ac13fa6246c817c64c2cd78440d6ec37a653b269f77d7081d5d390000044025a2cc387eb9a4" +
        "f98851381f0af39d167fe09ec928c92cee3eb223ce9ffe161d08b708cf04aa90fcbe856b55dfdb6682940c8b969c480638fb2c6e0488c51ff8cd5458" +
        "fb653260a1f9f578b5e816226ff9bb799f0d18e6558fc407d336a75e1bdbb0d9792d09aa3382b3299c335bb6604d91057f8ea13e6bff26662282a00e" +
        "210ae023cfe950e1419997df4297295fd5ef76a613fa6bfe24df173458e518f35332e7f1b6d81925c3fd64e328565d6319c92d1e998fc2649409da58" +
        "511f8b2cc7e513d719e2517e2793a68c96b1ac1d391696b9531a337404b36c1f205cb48b1f504f5176a0b9fb407ad49240869147aa6ae927bfe7ebdf" +
        "0bf43175f4c7be1e48d008c10451575a8440446cbcb152bcc084e16d50caffaf5f0955971e8c432e7a01b1854aa83897e30ecd86499abf35d646d56f" +
        "e1f2d445faca9c588ea3b13c16300de33e610ab76896efa4450d9e5e12e83c36fca8c0591587c6dab1e37727132527daf6a2bbb329a22749a22f1c1d" +
        "4aabedf2bf41d0b088143ca1f01bbee941e9c3002226e84fa8aa0555805a2e54ed3184b8e9f2744669451e89e6b0e8136ca4548f5e11ebaf7afc1529" +
        "04fbc9093f5b366c525b00c01b907d425b86bd983f6043c55cdadeb85579856c6843546eecb0352bc6822f8431b55628180690bfd8b42e060610838c" +
        "985290772dea82d3a390b36ae4b3065fb0accd366956de8b9182be32a38e5feb3ba472de43289671bd1aee0c8c7fed469602b3918bd13f1f01eaca33" +
        "15fa5ed92eb7a83ee9b04d17344377a3b6eb767f6b93b411fe6910b0f4a7717441689569da6396678d97def327b1afa19d969efa8850de5a566e815c" +
        "60f8544239a0049438651bf2f40d5fef6351e754cea1988a4f8022090ff7e53e06e7628d431839202237fe3696eda6e8df195d50c91125021e1592a8" +
        "d061b3a360209f318627a484f3373e90c2965ecbc939b8abf426ed23a54b72a7ca2482a55432887941ee186bf6cc1ad92b1354bccae8f0c7f8205a39" +
        "632e8214df4565e9bf9c8b6eea7c5e8d3e862f5457266cd53039ff17c2e9a631dabc4b6bbff0c5e0be2cb6c89d59db284fecde221e348bee6f50b797" +
        "fee8f02a082abb4022c753b766a718a42e687c637dba5e56e457f86823060e501fbe900c22adcf37a8c185bc094c9fdaaa2f20dd3a2ec43db162eeac" +
        "b82202cd806a0ca628fe9455e7921f4dfdc89b3106f94319a48e15ddab7c6a8ee6c59207f289644f4778b6e8382bbb3a93f2ec8e89729b9d3b5124eb" +
        "ee150f01be65e6c517b7b90b86175f04e6f42e5c98aebac15386932710b4a464f7cb0e3ced35a0f48556092ac0b35713447c7cab8af917138cfbe5da" +
        "60e8fe0a8c8d1f0c3ad7bbf7b8e7cb8e07d421ed32949daa14b0679a83e7fb3ab5505fdd56946656a9e972ae4d9e6db6372813a0903816300de16202" +
        "eeb04afa357468ea4aa4a21d2157fadf962dc4833caa325f7efa8c9016bd4b7f6a136c7d55b315ae67a25b8504e0a07ab3b2e65f8e21a83e25009ba1" +
        "880000000c2c21e4e4492080b34ed9d4a80000004302a1a6bfb1d26330beab96d6b6e33b5920478641792d78373a217a6ca0df2d10b7e27eb4d266bd" +
        "4388c64b471f4b70f634af3a51a46b09e8676882ddd84610f1636f96"
    )

    private val plaintext = hex(
            "746865206c696768742077616c6c65742773206578706f72742c207365616c656420666f" +
            "7220746865206d6967726174696f6e"
    )

    @Test
    fun testTheFixtureThatTheCAbiOpensHoldsHereToo() {
        val recipient = MoneroPq.MoneroPqKeyPair(x25519Public, x25519Private, mlkemPublic, mlkemPrivate)
        val opened = MoneroPq.decrypt(envelope, recipient, "monero-pq-fixture-v1".toByteArray(Charsets.US_ASCII))
        assertContentEquals(plaintext, opened)
        assertEquals("the light wallet's export, sealed for the migration", String(opened, Charsets.US_ASCII))
    }

    /**
     * The envelopes that the RUST and the C implementations of the conformance program sealed
     * with the fixture's key pair, which this reader must open to the same payload: the third
     * voice of the differential, whose code base shares nothing with BouncyCastle, and the c
     * abi's own seal, which the differential holds in every direction.
     */
    @Test
    fun testTheRustAndTheCEnvelopesOpen() {
        val recipient = MoneroPq.MoneroPqKeyPair(x25519Public, x25519Private, mlkemPublic, mlkemPrivate)
        for (name in listOf("hybrid-envelope-rust-fixture.json", "hybrid-envelope-c-fixture.json")) {
            val vector = java.io.File(javaClass.getResource("/pq/vectors/$name")!!.toURI()).readText()
            val envelopeHex = Regex("\"envelope\": \"([0-9a-f]+)\"").find(vector)!!.groupValues[1]
            val opened = MoneroPq.decrypt(hex(envelopeHex), recipient, "monero-pq-fixture-v1".toByteArray(Charsets.US_ASCII))
            assertContentEquals(plaintext, opened)
        }
    }

    private fun hex(string: String): ByteArray {
        val out = ByteArray(string.length / 2)
        for (i in out.indices) out[i] = ((Character.digit(string[i * 2], 16) shl 4) or Character.digit(string[i * 2 + 1], 16)).toByte()
        return out
    }
}
