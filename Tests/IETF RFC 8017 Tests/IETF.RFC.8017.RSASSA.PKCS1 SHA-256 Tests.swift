import IETF_RFC_8017
import Testing

extension `IETF.RFC.8017 Tests`.Test.Unit {

    @Test
    func `Wycheproof RSASSA-PKCS1-v1_5 SHA-256 vectors for a 2048-bit key`() {
        var count = 0
        do {
            let key = IETF.RFC.`8017`.Key(
                modulus: hex(
                    """
                    00a2b451a07d0aa5f96e455671513550514a8a5b462ebef717094fa1fee82224
                    e637f9746d3f7cafd31878d80325b6ef5a1700f65903b469429e89d6eac88450
                    97b5ab393189db92512ed8a7711a1253facd20f79c15e8247f3d3e42e46e48c9
                    8e254a2fe9765313a03eff8f17e1a029397a1fa26a8dce26f490ed81299615d9
                    814c22da610428e09c7d9658594266f5c021d0fceca08d945a12be82de4d1ece
                    6b4c03145b5d3495d4ed5411eb878daf05fd7afc3e09ada0f1126422f590975a
                    1969816f48698bcbba1b4d9cae79d460d8f9f85e7975005d9bc22c4e5ac0f7c1
                    a45d12569a62807d3b9a02e5a530e773066f453d1f5b4c2e9cf7820283f742b9
                    d5
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(.sha256)
            let vectors: [Vector] = [
                Vector(
                    1,
                    message: hex(""),
                    signature: hex(
                        """
                        840f5dac53106dd1f9c57219224cf51289290c42f20466875ba8e830ac5690e5
                        41536fcc8ab03b731f82bf66d83f194e7e180b3963ec7a2f3f7904a7ce49aed4
                        7da4d4b79421eaf937d301b3e696169297b797c32c076a12be4de0b58e003c51
                        23051a84a10c62f8dac2f42a8640008eb3c7cccd6760ff5b51b6897639225828
                        45f048fb8150e5a7a6ca2eccc7bdc85349ad5b26c52137a79fa3fe5c29ab5cd7
                        615013219c1941b6708e9c3c23feff5febaf0c8ebca5750b54e3e6e99a3e876b
                        396f27860b7f3ec4e9191703c6332d944f6f69751167680c79c4f6b57f1cc875
                        5d24b6ec158ccdbacdb23107a33cb6b332516c13274d1f9dccc21dced869e486
                        """
                    ),
                    valid: true
                ),
                Vector(
                    2,
                    message: hex("0000000000000000000000000000000000000000"),
                    signature: hex(
                        """
                        8a1b220cb2ab415dc760eb7f5bb10335a3cca269d7dbbf7d0962ba79f9cf7b43
                        a5fc09c99a1584f07403473d6c189a836897a5b6f8ea9fa22d601e6ba5f7411f
                        e27c638b81b1a22363583a80fce8c7df3e40fb51bd0e60d0a6653f79f3bcb7ec
                        3e9dc14cfb5b31ab1735bca692d50ac03f979dda92747c6430f8045efa3513ba
                        6e0ce3e9e35570e1c30c8ebe589b44192e1344ca83dfa576fc6fdc7bf1cd7cee
                        875b001c8c02ce8d602769e4bd9d241c4857182a0089a8b67644e73eef105c55
                        0efa47a40874289395ac0c4e02fd4ba98e130a4c2d1b95521c6af4a002ac3bdc
                        6e52122ae4c08cc3da1c896e059acbddec574ac0432f6103dd97273d8803c102
                        """
                    ),
                    valid: true
                ),
                Vector(
                    3,
                    message: hex("54657374"),
                    signature: hex(
                        """
                        264491e844c119f14e425c03282139a558dcdaeb82a4628173cd407fd319f907
                        6eaebc0dd87a1c22e4d17839096886d58a9d5b7f7aeb63efec56c45ac7bead42
                        03b6886e1faa90e028ec0ae094d46bf3f97efdd19045cfbc25a1abda2432639f
                        9876405c0d68f8edbf047c12a454f7681d5d5a2b54bd3723d193dbad4338baad
                        753264006e2d08931c4b8bb79aa1c9cad10eb6605f87c5831f6e2b08e002f9c6
                        f21141f5841d92727dd3e1d99c36bc560da3c9067df99fcaf818941f72588be3
                        3032bad22caf6704223bb114d575b6d02d9d222b580005d930e8f40cce9f672e
                        ebb634a20177d84351627964b83f2053d736a84ab1a005f63bd5ba943de6205c
                        """
                    ),
                    valid: true
                ),
                Vector(
                    4,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        1758eb94588e6fc4f50c1be1afcaa41027869f304cad513b1fb12c2f446d63cd
                        c05c4830a7e3e630da7b2da4f7867cc173bf6420f9732277282596de41ded32e
                        21d0cc31441174da8765f57419c7764ea758f55bc17646eb100c435d1ac0eed6
                        fc7ba6de5f832094ee2f479979765e05ac9976788db3c241a9e32a0da864f001
                        9a87646ba623d63f4411af5dee1be9ec488c7e3e1b231479de70b9ac5f78a17b
                        1f4120aece45f26c07e7bb345fdfeb05e14bcaacc614672a465fc523624cb19f
                        66f9c6c3f642b832ca44cb25176d679f0e05606c3fed022cac24c2bf960a406d
                        48818e3eb7ed53b0446032469047dfed95fc18088c92d91d93722c47f88163a8
                        """
                    ),
                    valid: true
                ),
                Vector(
                    5,
                    message: hex("4d657373616765"),
                    signature: hex(
                        """
                        513a5abde16b5e0ecb8659d3ca0845800adf75cfc4437d42fa34e7aafbbe35fc
                        5984d3560cba938f9a622e932bb6162b7fbb6cd8c1cf8815f28c495995ac18cd
                        be8fabfdce29c17aa021df192ac02d080d7c5eda6bd4c99154178a9d5e1cf3ff
                        4177106315f4e6d74c991b601069acd60b55b3bb4dbf6316c35096a487d67561
                        81d3394944f1c742a2f4d608ce4f6abbfb72347ad7d342ae15dd6d1049fbd0ff
                        55f4d7c43ab805f81ff1fbe9256b5c78c2de6beb787f4b6d66d290a3d4c48573
                        68aea5f7ebaa1296020c8f9e3670441a08038bb810e853a654e44316a4e52428
                        745123ce2714020d00e55a9eb82f7fb41c73d852a82b003670246c6ca2045fc8
                        """
                    ),
                    valid: true
                ),
                Vector(
                    6,
                    message: hex("61"),
                    signature: hex(
                        """
                        38c042a00d6f27742a46f1f963a7b2e04f0eac637849631a491b8e4e58fc721c
                        6ce620d5e705dc8e73409c3909c1c68b6bdb2b30f882cf2797e65030b38c4e7d
                        af6fef9d1f115c890086cf54ca3e7c2b21dcbfd1250ed1d925810970f17dbf48
                        2d1784f296adee9ace6979075c1e12f5580cfb322e8737db9d127d38e1b99ed8
                        7ec49448a18a6fee650d3c27e4a2a86a3d6e3ce4fe64120be60872fa07a3f78a
                        112715c167fb6c900698ba1afd824087a4cf733335c4a6d5120e3b29bc42f3b3
                        d5db79973e4e321e0910a288d18cdba172d060283c4f4c6656e9175a18b756b7
                        d06251e9060bbfcab04978853eec6032850a0e757bc0c61ad38aa4eb6bb6d907
                        """
                    ),
                    valid: true
                ),
                Vector(
                    7,
                    message: hex("e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
                    signature: hex(
                        """
                        2ae8d95b19cbd64d0e343ff413fffb85d8e6713c06ac8a1ceba7f3924fa740f8
                        d2b3e120fd71f22711e795cd6468c5e263b1a5ba6ac6b8fa9e23d2d6e7243f51
                        0592a61d134e68b8ead00612dbf38c5b7302abc3bf33f23e6d4816a6e3ddcea6
                        482566e84f57464f7d56de4cef0b2256ef21874dda4c131a47292ff8ef853f93
                        804483c8e6373d39ca3a22552e75427b812b861de6a310ff4c366f6f6604116e
                        fd9770170aa423554c4ebbd2b5c0698950e66bb5b7c5c346285d9f5c35146255
                        736b6e818e8e77983c93b21e7f60b04a7a525598e7fd8049b181000bffc7f375
                        3a504370f6bb70617ac8e914deb05a198a5758a459c9fcd2fce1aede48e8a852
                        """
                    ),
                    valid: true
                ),
                Vector(
                    8,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        095dad1fd82bcd36652a381b7f4dd656bd89b40aa58b56da4f6aa8247874b935
                        e65d2b86752d537df7103884d39dd9ad3d65f87404526b09094c5615c6249979
                        b0dc58d2199ae8696a5b76b4bb03eaf08c2ab6aec686c6b1b289c9b44f648bd3
                        0cb1ac6a64a73d68e59cd05e7aa1b780f4bfd7b83dfe3b884ec11821a93dc5bb
                        b47a00eea4557b6b96b5656276001f1f295ddbbbc511a99b9a665b9c2674c8af
                        0d812286d0be3ce74817ba2cad283757de35dfb149f2835f60cb03ff155524a5
                        7f78b148feceb84cd20b0ae22e3e48f433fbd9bfd60be8afec93165ee0310be9
                        61d3695f309d031320c830aa6ba08b5a51d943797097c57630be391bd23736cc
                        """
                    ),
                    valid: false
                ),
                Vector(
                    9,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        8a0e82d4f334aca72a718b6f8f643f69c6048d619d5eba71263a5d2d3ac7a7af
                        133b780c7595ca2c982c006e861948f543cd0210c758691f9626842c25de2843
                        ea314ca8eff285d47e0cffa54180af416004017034962a80a5959c3d3f1bfc15
                        4a4824462a93c014f6dfe920824f414a6e30e0e5944d480b99949ec7bf64c4a7
                        461575933b17d7d6b0178b5192392ace3ed8469e8ac1dacae51ad5d3ad73dcb2
                        13e056d04596e64d8c0703def3110c7cecc93ba8ac8059f0f3d66b89d8712c62
                        b41d407e4b4a104f4569558b0290c213cad6d0653898b9df8f4a453ab07d13bf
                        b7598d505abbd0c4987e4f1ac66e1a523e113e370ab7cf990f0cc63f50f4f0a4
                        """
                    ),
                    valid: false
                ),
                Vector(
                    10,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        8d9c25235cdcdcc7ca2558c0be14f83afeb303f00c13106ac5affc952af527a0
                        585cf4801104a7d019fa2e63fd0b923c061a24b8be7c3105443c8eedf4a033d3
                        de802adfd80f872d3c505f41e3feb116f5d5f31f04df3e448bc7e7cbc2343f7d
                        d4f4c3d2670ed3d3c66f91d626bb12a2001160a123d03b77d2a6ec53445db517
                        147171e3ba3cd7dde902c486c74e8d8d33d4f7699791179d1df4fac78cda67da
                        9138c18f2cc8863018e1739fb309408c62051b715096512602c5c4c7e7c39428
                        2593ec087832fd48b4f353d8046600e4152c2092632a79bf05497a13840e1710
                        47d79c23a76896235e9d5f0f56a78d3fe472fded2899e228f714690b40b66ee7
                        """
                    ),
                    valid: false
                ),
                Vector(
                    11,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        9947c137ebf7013ea9e41f1ce93fd29022e340e6ade56c1119cd826430acf983
                        3bbc1ed05c1899757a79d3104c9b4133ff0aef7e1cbeaafc2ada2422bdf9e299
                        26626527f947124d5549d9f4fddb809f84923aa335d331c392a5ae5e29cb0f50
                        3e230ce7bff114206d5dfd51b812f9ed5448d9100125a8cc2324e560c69f4a49
                        2988045c97ab90a2806df900c3b95ab95bd634dd0a50edc5312eeef6463bc4b6
                        2e54261cc67e9cb9caa9a0a7550183c9e03f26bd5c8718dd77f54290b3a27a05
                        4d7d3e39e8cb45529d585ac0e507b8688219d2b8032268020b68d2284f9f743d
                        ebab5cd47fb3fbd77fdfe3a9d7984b11a37cce190ac89a472578a3332b150f5d
                        """
                    ),
                    valid: false
                ),
                Vector(
                    12,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        259cc7e43882850415f4d7f2321fde08212490f6e9929c37c6a60cf686eec1de
                        e385fc513f5e4105f19f2d63565b2d3762080634306b4ca87f857912bc062f31
                        de6cccae9b48213c1b661ec9874d426d74e4c23c0ca53abc8f7bfdfb9d32dc6b
                        5559f6aec33a5b9445ec4490302af6893890f57969de00287203d8df9a511b67
                        8caee2a7d666d9fca912826216ae3c62a37f12dac1412100c966ec7c8ff347eb
                        79566784ef86943e999d0d1aa46fc9e5b90e9b91f4d16bfc2d5b9ffd4515f1d2
                        3cd0ce9612d19c28079702e1bc96b98cd86a5708b9000a5d61777a92d7d03355
                        7492f9ab1a4aee6719dbb14e6c3b4998480a8d49013898a5418bc8c63c41c5f1
                        """
                    ),
                    valid: false
                ),
                Vector(
                    13,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        129990973396b70468d380897ccbe6930a485460bfc199c7c8efeedf81c7fc6a
                        98f47c0afc29546c92d3ac2d93d8b1c6909642757fa52de1375867a197dac0ee
                        58c5b62f12182a5b4e703ca981ad344411e2dc3aa6c456dc69651cde35bfe136
                        ca323753137b4a28571eccf8d1f0cc4cb4977238dc33827f1bf670d938f5b902
                        e6389c10b564608b396feb0cdca57f5bc3ad6bbb2cd324d531b0c5538de37482
                        a09ce103ef6399cdfb404021c836151c81adf6f852f9a96919e4e78ce76aec77
                        a48bc5eb224a3fc404373e28f07a1488ce2fb3181075b852a87941bd11735b3c
                        d6f5bc0b660031fbf7671d3bb4f8c9f653b8c36e89320f7532ac0fab23dfadb0
                        """
                    ),
                    valid: false
                ),
                Vector(
                    14,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        002faa1b204fd30ee0d3d6d79274f3b498f736bf6e6b34c0ec6eb418b7a4c105
                        c1a75669c092f52fb1d39b2247a8d5692aaa44d4a4d70b8f9e636dfef370db93
                        15fc1b35434af3ca21afd366c3295424bc1230a898186105a07788b92bd42c56
                        d5b66a336fca64fbe58a843f391fcb58588466e0ba484502aa26c50ae35585eb
                        95fe0ebf248b7a57782373cbac21a00928a091455347127910eb0b9ac35c1bac
                        4a99eee0b718550ad282b4210eabe0602823209902b2bfac9283baac38940800
                        515877366117a2d383e8f0cd09de7c946cff1eada4f1f97c44cbb3bf3562ce21
                        af7f499af8ff40e13b907e5f4d1696dd52e3726570228095b89d4ed958e618a4
                        """
                    ),
                    valid: false
                ),
                Vector(
                    15,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        4c698321f4342f64a87fe6b199d5800af12d39725e449c79706e9af98b51a2d0
                        d724663ab87618b06c49d3c1b98d97db35fbd8746c1d9a61f31ead8893ecc072
                        057ad4004a53009703f66bc2b4fa7fa6826f54e8b873c79bc19ef71fe61a182a
                        8be6cdb6dd35d87d1f46746022f98360f3870f49aceac4bb1a839977af209653
                        9a2d182dfc4bd97af34ea075ba96c39c4a85b3ca83002f97e992c110d40cb6c6
                        68eb9fd022a4ef89988095e8c513153f99e37d9cce75a7ffa0a55af6b7d8314d
                        e4690934d55895b99cb0882adb346feb8af0480a4fc46251649d6cb2e4358dba
                        decf27ac713dfda9b8f40cfecb642b39bc1cca681d5628f4fd30e8788635e937
                        """
                    ),
                    valid: false
                ),
                Vector(
                    16,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        64401a452e3b56bebb1d5f3cdcac3dbb0a6f6e81bf2fe938143b9df7e8f63806
                        87249a0c30a2bc5ba0fdb1e4d0fdecfdfc74064d365fb8dbca0cefeec0ba6fb4
                        f775b4650839f03dc681c1f78d298f6c789ef4734d0a3ceed09ba8850671911e
                        5e68af41ba2f37f3e56f7864fe4775ccc6af928876290ffcd20b988540c0146d
                        b97e333da0eadd4772cf15cb494e366f1f3bae740dbc69cd339a5d1f8a5e608c
                        d61eafed4e85886796520ec5ad7240d11f1ce25463b57d0723509fc368f8f81a
                        6c63ed2c61a216629dcdb9fd226215f8b248e2dbab5cd4f62600fbf921f4fb66
                        6384333d92251578dbdc5dcecfacc2c4435a211cc984346bf254b7cd52aa2bf5
                        """
                    ),
                    valid: false
                ),
                Vector(
                    17,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        09634aaa108980fb190dbaa425d9908a4237a2531c6471ad47dced90ff65e217
                        baa0d9a8b5167d1c07fb414c88214e6caeeb6a1809cbf28f9c6083bd54cb2fea
                        79296ad2dc1e27de2e96c056842ad7694391b40c6b6a6693c64fc1e3dab13185
                        f8c1406ad4d2c39a04c3f6437519489b3d6185d9415d97e9cc405dcafcd488cc
                        4b93a9df5100c1fa8dd31c60575dc64067f2fcd26d1f5c44919a4e28ae006884
                        87c279130d087161137d6fd480111d45b03057bfb7f79ae75362439775f28e84
                        839156b9f1fd1aac698f1b1874ca19964d30a725e92d4ab784b8da18258291f8
                        6e0116c9d3d4be6931568c109068ec52af3a26aed5ec136abadab1688f06488a
                        """
                    ),
                    valid: false
                ),
                Vector(
                    18,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        467e9fdad9a1f83ffaf7622a156384920eae46b89f63c3fa61c5066786c34108
                        ff73213ffc7ee9102f367726854aebdd9eaed49b32c88517e136778dcdd7e231
                        716bd618261615d029241a77f148c1e5e39777a9f85fc3d4e9320f2455cdfd32
                        80184ae17e35bd9be0a0a0d1c2a2d321a3bc86588fce12d929de1a2f473026e0
                        920b1cb8b6dbadbe3810af22a3e95dabc9553733afa026e0c7847493182aa1f3
                        057a3b227775a3d7ba139c1724b3196f6300ca4ef457c2bb3f09bb2be6fb4e7c
                        aee6d4502c962291da0e499213209a28cbf2c4adf5d559e44075631c3035990a
                        ceca49bf6161203390509a80bcec1d274f1e9a1bf26c9f59244a695adb2c5fb0
                        """
                    ),
                    valid: false
                ),
                Vector(
                    19,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5afcf0d327a427f6d51b87aec24789fd7ebaca9c4eebcc307664aa6e92b6acc2
                        2b112faa3918ea3ef24552665965842639a532a09b914bcb3b953a0726d5f88e
                        eac1bf65bbdec56d55bbdac534da0f83e182dc8cfd6e9a59095bc82b5f0f5f56
                        a1163f716ce722d80394a712bf0d5d24cc13961079082e4598c8df5510e20feb
                        b3d1a778fc5876c65a3e1d3700ea537c8d67f7534780fa8d1cb0ef9c39e439dc
                        b8a4c8b76a723ff8309e3f3cf39e6cdd6e52edca5308aa6be2628608d5206e82
                        251f9f7cd711183f3604d83e1c23ba71041b92d33a695225b1a3f61fc742f969
                        726d79504b224be259e9115f1988bca3c1e2b61541527227c3d629b22a95791a
                        """
                    ),
                    valid: false
                ),
                Vector(
                    20,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5f912ddc495c20f1975219b0b5cdf0629585a98d5565e8ef2c98fd945cd851d7
                        03be32da38e6a376c1269734de5e72734cc685cded8a31d430f526dc3788dc2b
                        54de838ce6514ef970afecb8bcc0b2cfe0c5e8de29d2a6c009813050114374e1
                        db8d7f4cb714ab291a6095b7e2713a28b5dffdbe3ef127307e10155e0386e3af
                        886cbc8e1b9b66086dc9c48d07e460fa4cf66197414a4e1a72f6bf09ca94964d
                        668666ec1daeffc52a3384cb61abe1a4ee0c26674df776c7769fd0c89667a421
                        855de0b060b169eeab02ce0005a1e7d7a126c8583da8a4900f14fbce7ec1b412
                        0994ebebd3e97e0d9465bfb53f2ebef725a10fccd0359a2724a9ca18b2b7f715
                        """
                    ),
                    valid: false
                ),
                Vector(
                    21,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        498209f59a0679a1f926eccf3056da2cba553d7ab3064e7c41ad1d739f038249
                        f02f5ad12ee246073d101bc3cdb563e8b6be61562056422b7e6c16ad53deb12a
                        f5de744197753a35859833f41bb59c6597f3980132b7478fd0b95fd27dfad64a
                        20fd5c25312bbd41a85286cd2a83c8df5efa0779158d01b0747ff165b055eb28
                        80ea27095700a295593196d8c5922cf6aa9d7e29b5056db5ded5eb20aeb31b89
                        42e26b15a5188a4934cd7e39cfe379a197f49a204343a493452deebca436ee61
                        4f4daf989e355544489f7e69ffa8ccc6a1e81cf0ab33c3e6d7591091485a6a31
                        bda3b33946490057b9a3003d3fd9daf7c4778b43fd46144d945d815f12628ff4
                        """
                    ),
                    valid: false
                ),
                Vector(
                    22,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        1aff9b9ad34e142421069661c71e35b98108a8f976191b45a97cf12e8ae8ebcc
                        d64c0fc6a795f4ed798fa4a2f79746c57a86f894110c1a5402dd72577c2bd981
                        7a9e7a1b0b7e389527428140d53f4918b305e154f7c143011dc27ddb874c52b5
                        7758a3f4ee4395108897f0cf7b4fd7136ebf991dd9758bd2cb85cdc6f9d96a40
                        f8e6a0c12970c18325d5742b80ae499da45655f972f33a80373a93572fe302dc
                        a03cf7e004690618c5b725e3b9be6e05dfd0ab8f28b8b994ea202875268837d3
                        876681a63e88a410a0bf4a4c41f7336be2799c6e62514a5ee0422cb6d5c57c2e
                        45e9f96d667f8629e0987421f01a9391a3334dc1e8a35425501bef6641f9e6de
                        """
                    ),
                    valid: false
                ),
                Vector(
                    23,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        7a1eca54a78ee1e92b8c29d667bc89e9ffbb404c5bf13a87a864e99c7d3089c4
                        58865a8e3ab714fd76ea4f01edf15e1f80fc9109cdc53184de1443efa533939f
                        498bac27b0f127beb07e4f788ac5d9390da29dc156aa156d342158df68b82573
                        2a8d8e852644afd1bf230bf01c15ebced9f710f062b5aba0ba0edb2c1bf9f4fb
                        453d6ba7cc9808d763930b6d8dabe8224db6004aab4a9ed4495fba8ddf371592
                        b05bc057aadeeb3d4b800dc849eefca86f7414b2ca3af53e04b524ec566f6469
                        74c17acc6c76e66f7689b9824cf4f98f75de9b3997233cdadc1a79679c47dafc
                        fcc107351f7e64084d67bb986dc2cf693f9e9af2d46c5f8a560b1c7ba2d3a202
                        """
                    ),
                    valid: false
                ),
                Vector(
                    24,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        0e6eb88e130cf0d79056bdcb87f016f99edd9f35519c44bb509a38cd346d996e
                        3d9b7b21a40fc976a935f2904a6423dc0f251d8a89c4e1424d3312b1e7e0c14f
                        057fa3a45841dcda2bfcf107c2103c0475cbb34d4c769e98b08cbd35964aefc3
                        a8dc4178725c16ed7da6b438107da2488af8fd5cb2c15a8849a531e1a955c40c
                        d6c147956fc3e8a15a1082e9e9a7878efab929c50d52fd6c14cad0987f667221
                        a0c8ab29a682de04e437b20c82e9a759291dabd22fb38e86121b71b3ab473ea0
                        977441db6b137d01b63e328412996ccb8dc27e57c8cd6cbeb31e321160df29ea
                        3151f34ba36846495b6e4bb766f0bcdba00062265ad7d01847e22c06a463dfeb
                        """
                    ),
                    valid: false
                ),
                Vector(
                    25,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        8083dde7cef1b018fab0e9aa58744a665c24dad0791dfa6e8fe3e95b320a9403
                        8926f6cbaaf19562fc53f3a69e0aca0d9780af9eb9267f19a081343294356fba
                        81518fdb961574a7ef38625c201036ae954238b889c8eeb3677f7f9df07badd5
                        f27ceb0ccbeaebedc41b977609f8b964f028454b4406e22e0034c3655ab499d0
                        1d1b6be0c19bfc9e4ee2e209dc033ba1a66b50ffececa532c2c806cd2ed25863
                        25d5bbc57f42840d8df88636b488ea363bb7f3ec35d65a635befe9d96ce2cb8c
                        4b7b0f90ae3eea677debde8c6b2f63a0bd6b694922ffcdbf8e54864f4a90202e
                        ff266678490e53923dc48d70e9fbb756536fe6196553c8492fb5ecbd0a5e66d1
                        """
                    ),
                    valid: false
                ),
                Vector(
                    26,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        51e52edd65ff6f2fb812d2fd4f3f9852eedd745630c9bf12e6f63347c2c80402
                        ab0da654155046e4831ea02fec6dafffe94e6c450a96cf56831a0bf8e48b9945
                        6da7e17b9f642e9d6e033153f740095a67c86f5fa4fb37eec9cffacd7dbc368b
                        f07ee00050606748dc887fe0778871ff64953c249244e78ceb4b62efffd2e9ca
                        e6803c25504a67fd94941eff1a320b1e0618eb9cc350d8241892adfc42790f24
                        745be12ecdc63f891bb6c0066ee28895c78a9f1773ca527e976eb29abf4f649f
                        83f0fdd7a7f72b7dd3343149b4c1b699588948e5508a58bbc481fbda5115cb58
                        22cb10834cc01989264c79794ba032967271a7d2af9c12a493d1bf3c070b7207
                        """
                    ),
                    valid: false
                ),
                Vector(
                    27,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        19ba81c3e688c41625d6714da91efb9bfc95a634409325f1cfab3dba44b807fe
                        063740fae7604a839efce051d254af50efe044bec96280a831ae8e4e93a0d061
                        1e0a43de6aeafeb3eebbe0d6ec74e84fdfbae3ac8cadf657fa342921274be801
                        d05e553f589e8f48d2af38b79404d965e0a4def7c0975d6d9b5351ea82451b6b
                        c26db3fc64729325b059f45089c90f5c8792933487d4c5317b62a02b9367a99e
                        8d5c4148faa1781ae21200f1c39be49353d0976502ff19e08f374ee685d58f14
                        dacf613fbb3a56ae3f1bff1afc060ba36aac11e2d038272c01c430bd463fcf55
                        b311024cd7ce10bf59c32ba3d9943f75f8f76870bf0a8dc3e786e0718df3c01b
                        """
                    ),
                    valid: false
                ),
                Vector(
                    28,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5e97f3122d202fc0c7688f28a0eba5f5ae8795438b09f6532a2bc3e75a164075
                        146f72e0b3397bf086ec8e7299b67f5c54e4263aa0111f4ff3c16de9aa06682d
                        63be4d8e82b5e2b3c15d913093e29ad844c70f9ff9b3a084d41648e322a22124
                        63ec758823591117e03d90997d6264e5bfcc15b834ce7ae785bf22399a85fc45
                        4f6fe9cacae568e0d9bfead7ba998cfa1f25a1b7392edda3115801eb31c9bd0e
                        af6b5c070224fed09fdb071f87266a6247cc4e3c72c591c5a88a6b41241c4912
                        15512a810efa993b0c77e9d3ea4fd78fe9ed4baae8cd8d41196efa3d5f2fa2b4
                        fa6c027f4c385f98c88a296cbc5c6459f91dee01bbdfa059c50b42639641b29f
                        """
                    ),
                    valid: false
                ),
                Vector(
                    29,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        8f32f73f3387f371465e3a75a0d1c7df7c52c11abecdb69ba83602c9f8980177
                        e7df76438f2e95ccbb031e0ab972c30279dd2641e5cb43a24ece04d7477879bf
                        989e504887513eaa197c0b5e6365ba62134eb51fcd3a713c69acce9332ca50ec
                        1796d88ac9921631a1fa182e6fddbeecaeb9ec468773cada71f908915259967f
                        d7932f41a3734f09d230b1dd487f3ba1df1ad1be8306096f3dcca684548bd458
                        b0211738c79a8104a17689bef8bb9050cf59df1b0efd3aa3f203b10cfdbd3dea
                        fa36d79802126de196c9bffa362b797ccf253af546c4751b68f7a0b819a5b634
                        a9baa6b981b1bc325ecf2b0c48c0463f85b02031589dd793eb682023cfdc7058
                        """
                    ),
                    valid: false
                ),
                Vector(
                    30,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        2f02de916b44a1aa31811b48ae20efdc26319f2569fffe23d0734dc4f4085352
                        945135b209d4609bace95f8b850146b35f703854d4435536d00c3fbd9e9fd938
                        12b4741f64c33271c01ded56a6c103121dba041b6fa1ca7f9f8e26fb98c6741f
                        fb9e2c7abb10d3581e8f0a8ebcefd386957daf36d0aed4861a2b480467eef8fe
                        5109012b765c6219dfb260a2aa016432dfe74ff2e71c2a748d9c99e1a6a9a986
                        59ad6b5934d7e538c7aceca9534e6a48d27469a6ad582ddd838f135a5fef309e
                        0efdf815485756e7d8046e0db84cf136a725f5defdd78935047dbba4dcca1ba1
                        53c68cca59844e1691dcfce73a4fb11cc915a4ee9549c26d08a86ec51a69e104
                        """
                    ),
                    valid: false
                ),
                Vector(
                    31,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        3e7d8ce9db20f4b8f3ce10a548544cadbd05f23a7d7c21233bd12641692a4cc1
                        53f17e890385b7047b0997f5368b3162078e4fb7fc12b250423ac365f0651c5b
                        a2d0e92f74886ef2f5624e6677679a64acac595c30d8bc3b0d1e838e18705373
                        124adb1f6f01aa816f871eaed99240d6e6d4a18088944ffb11da666b6fe5dbd1
                        ecda75dcb8b5ccee024b0ff9a4f1788fcef403af316d5b1d1611a1ad3f36f9a7
                        bafe1b209a7dfb091f7e63858a119dbcb793bdee7e68234acf06979c0dd5b869
                        dc4c92921422907f01bd3dcf2517b2ead3d1ccacc68da587531d773e1934d766
                        f9ff40566ab3757df02e20a5147e39c92d65534160cbd33d32036e4f7beab5ef
                        """
                    ),
                    valid: false
                ),
                Vector(
                    32,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        84b76f221b3b7d29be54cfaefd1d16d0ebcdd06f30fc49d9c432b7112039d99b
                        c8fd5bbd8e1e8b2ffc0d6adc9df34a7319ec33f86c39819b4ffbdb5de30e94ac
                        6b725690a4a3fae09aa91c0001f9e526b2315ea1e766c5685754101fcc1eeba2
                        0cc078f12f166191a5bac18045894d673cc6159738c6901f5edeec291243b42f
                        2390f13006d4f3a29e020744a7889139b7d4b1d8378a80da405e2ec7428ca751
                        ffc17e2186daf177b8762244e059abf697563728ea8fd6a1df30b4b390fb7b0b
                        cc1fa11503777ab66c589ac097e0be98f39a8a2e21ecdf5404ff9b17d092bee1
                        19e32001e10cdb11493498094423257291a0d835a1c1b90b87c521fb1c559e36
                        """
                    ),
                    valid: false
                ),
            ]
            for vector in vectors {
                #expect(scheme.verify(vector.signature, for: vector.message, key: key) == vector.valid, "case \(vector.id)")
                count += 1
            }
        }
        do {
            let key = IETF.RFC.`8017`.Key(
                modulus: hex(
                    """
                    0090a5d7aba2c8dc828e616fc1fc45c7c52130c8589dcbe2913da187572f6c23
                    217b89a5186b6f90cbe053abfb0885a91f141dbe106ce6ad303904a5941df26c
                    ed10478cb56a7bd6cf1313c4966d9cf7c4509d9dc63566aa323e110af219f339
                    8c04e79bb486de8703793473136f5c9051af24bd2c0208ea1bf9321a3e8f24af
                    00aaca1216842eab248d58cf46ac786c49fd3ca8557e9b53993a4b9718cdc5c4
                    74bf1cfe58c07ad97b2c5acb7d86accc0fc7bed147adb2e77b8697d801509481
                    17714b806ff76f9d88147d84e93987b724bf4870429e85a7a7b51486a78d8a88
                    f1688f60e215d43d06221e2b993b5c12a607b80e9e0122472b29945f76b55737
                    c1
                    """
                ),
                exponent: hex("03")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(.sha256)
            let vectors: [Vector] = [
                Vector(
                    258,
                    message: hex("33363730"),
                    signature: hex(
                        """
                        0000000000000000000000000000000000000000000000000000000000000000
                        0000000000000000000000000000000000000000000000000000000000000000
                        0000000000000000000000000000000000000000000000000000000000000000
                        0000000000000000000000000000000000000000000000000000000000000000
                        0000000000000000000000000000000000000000000000000000000000000000
                        000000000000000000000989e7ff72e67e680bd21d5f966e4ad8a48c3592dbac
                        c4a2f035b4ef4d17a2f25f8a9fef7e78eb99d76d68629ed02d67c43c4b7ec8c3
                        badc32e3d0a524c326537739b0fde156723b27c23ae2b09895e470c64d700f5c
                        """
                    ),
                    valid: true
                )
            ]
            for vector in vectors {
                #expect(scheme.verify(vector.signature, for: vector.message, key: key) == vector.valid, "case \(vector.id)")
                count += 1
            }
        }
        do {
            let key = IETF.RFC.`8017`.Key(
                modulus: hex(
                    """
                    0092bf17cdbffb42fa9957ce37826bb451708e7cdec8752b809c81a8d16fe5fe
                    4dab6a9db6d11dbb12086645db7546642b322e8331dd7f29eff68bf40b24f808
                    84f5152b1fda9b9f7ae2fce2721cdee0fc48f85a6e8e64f767ed9727fd2dc597
                    967e276a5e2e768528afdd9df4b6ddda4c174300e4da3c19a3c32299e1e78579
                    34c14dd6203d8c2671289bc392711597155364a59046b2b9f1905fe717ca7efe
                    bb4c1969b804118effa240c11ebf97cd68c2aa19c787b3be21e68c0e397c7f04
                    c6ef98950e27e0e19a40da92a3ea10800fe9252b77026d14c2fa1eb4ac102491
                    e5773279f07d856d446f45169b09bf60b8a2695f5e4864eaaf9590aec8c7c2f8
                    6d
                    """
                ),
                exponent: hex("03")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(.sha256)
            let vectors: [Vector] = [
                Vector(
                    259,
                    message: hex("32353934"),
                    signature: hex(
                        """
                        92bf17cdbffb42fa9957ce37826bb451708e7cdec8752b809c81a8d16fe5fe4d
                        ab6a9db6d11dbb12086645db7546642b322e8331dd7f29eff68bf40b24f80884
                        f5152b1fda9b9f7ae2fce2721cdee0fc48f85a6e8e64f767ed9727fd2dc59796
                        7e276a5e2e768528afdd9df4b6ddda4c174300e4da3c19a3c32299e1e7857934
                        c14dd6203d8c2671289bc392711597155364a59046b2b9f1905fe717ca7efebb
                        4c1969b804118effa240b8bf4bb1a6d0616fd5be2f081dc9ef741a9a4ae72744
                        18b791432de470c4556463108388e8e8ed5dcebf3558e4650c2ac97c86fa6821
                        76f09b5dd8cfbf15d19c3fe4f961f4607c12cb3dfad9b6a0e59c92faa1fc8622
                        """
                    ),
                    valid: true
                )
            ]
            for vector in vectors {
                #expect(scheme.verify(vector.signature, for: vector.message, key: key) == vector.valid, "case \(vector.id)")
                count += 1
            }
        }
        #expect(count == 34)
    }
}
