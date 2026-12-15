import IETF_RFC_8017
import Testing

extension `IETF.RFC.8017 Tests`.Test.Unit {

    @Test
    func `Wycheproof RSASSA-PSS SHA-256 vectors with no salt`() {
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
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: 0)
            let vectors: [Vector] = [
                Vector(
                    1,
                    message: hex(""),
                    signature: hex(
                        """
                        20081f8894a1330c4d503f642880e3c30e398fc6235c24f1be752e2d49cd9493
                        ac0cf999e275c4f89ff08f0d9ba4e264a332525a616d336bd9e822f41ab3f4fa
                        e2f48ec66c2e52642ed93b7cb944396fbaa727cbfdfc1f20aace99a6f2a74475
                        c338f8d9f22a38cb5bc51752076503b3aef1e65e5a8f8583d9ae7378ded038cf
                        516898ad06beb90a42b85764526fcea44f74258fa4efb1da253d337f65619181
                        ceb832dfe285ce78ae6b15f204e23bab274e87445d9f5df97f41dc8e3a97736b
                        62591d075744b2552f90bcf1b1393e1e7627ef1f985f2bbabd52e43a35d0ddf4
                        c67126e391f922ef7b1bb1911cd6e1b303cb2910dd70672bbfb62ea4eaad725c
                        """
                    ),
                    valid: true
                ),
                Vector(
                    2,
                    message: hex("0000000000000000000000000000000000000000"),
                    signature: hex(
                        """
                        4bf16f098701d340c438368e658ed8904d3a21f7714c02440d7476ead132766b
                        3d578b325ae752f906873af1b795585a2a0d0e6788fe903321b2080bd0dfb9de
                        42c3be41aeff37e32defdc0a75f12adb5b9de4d067a920a720cb16cfaf56d7c0
                        9d8ef384a8aa106545229b540c52b49ecc9d6d14ea70480642b9cd0330efc005
                        502e4c38b96a36456447ce2133df78854307010ec221305dc90570252321e06c
                        1bb01d75100e85e68326fe92488c0c5e58524b10f8ec7458d887cec254d39b0b
                        ef921ba31fd5a117977f1945fc04837727456949ffdc9886f21071186bf32dfb
                        d9c3cd6a2a00a1cdd5fc3c22f4bbaab92aa85116711f1c53754bdd2bc384f2a8
                        """
                    ),
                    valid: true
                ),
                Vector(
                    3,
                    message: hex("54657374"),
                    signature: hex(
                        """
                        2b3155b14971f79c9e3294723c7e41ded41af709f6edb2c19f3526584aaa1ef2
                        de2e7a8dcaf5d7c3239f604c421656dc58e8b0852f7a65cd557724a9b2a17cac
                        38d8020e939bfefec5dce0d8993e75615b974944e4c4a811e40db63f13d2b626
                        bf26257a706a7bedc863d0100b676ab70d4a4f6eaf4692e0b69ee4426cfe7cfc
                        3e92d93bb804569883cf31fb282efa5a81ce9f6d9f0ed79251ef2a0b596f80e0
                        eb96ede67e30457a07655d777928b898ed1679046673e489d9c6305dee05abfd
                        eba7357099f9cffd00735165ddc39aa7355b10a8b8612dfa2f836fb9f5f89f14
                        07365d6b39a39e89c6647ff9da5fc6f960306686a8ed8e2ce12cc7fd9870d576
                        """
                    ),
                    valid: true
                ),
                Vector(
                    4,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5e91b5dcbf02d6f19621d41a83dc8f15ea83c0edb83765ef029b0acac2e1ec89
                        18b1d2afe1fadf11c48d27594cb9c01fed79d90e5d5a8085c438450111aa7d9f
                        a39c2345b14fc3c2cb34128f86db5eb00bdf8dfe38d61f29a41fe31342e7aaef
                        cb4b122eb5d63c2f5c263c8df8450e9428ffef974d535818d51dc03a7d60c8b2
                        d16c999ae46d73ab40515fe601d9b89b1d09c6d60cd51639a97c1d211e097609
                        ba5e8c319c6fbd21b34a634ec8fb8971c5aae21c70b847a4539cc10dc314ddd8
                        a9629e8a0e51c66c0cb61fd1f7228c01c6769190abe9bac9a389780005001435
                        8594e0fb20dbb458b12aa1346826cc9f7e9c5352b073d62853dafe77c848cb1f
                        """
                    ),
                    valid: true
                ),
                Vector(
                    5,
                    message: hex("4d657373616765"),
                    signature: hex(
                        """
                        501c8119a0f8aa2139ef5e05adc65384fa389b9023532171d514651ff48677aa
                        d546326a2e3c02b39ed84e5b7e4630604f2979c1fd7bf37da8e0cedcaecfbea6
                        f9c715141a1d052529d0d0fcd71eb70867e2704377801a0ec721fc59fca9d8b1
                        b08cd9ae3ab094f5bbe2faaf3171dcf1712c534bbc7ea802a2a72d8cebefeeff
                        1530e4081b85a42ae38f630f38c1121199f2156e267ce2467f9b4853dbd29dd9
                        99aebfc402f2a0c33b8c1b8022941e754b7a187df4c59633dc6e76cb3200e34a
                        cfde53a386647833dc2accf244726fdbf440cd32503188a291e5b0678aa729b5
                        39c1f5f97e7b788c0c20b88d90c90a3bf33300d181b9ae797cbc76049b43be3d
                        """
                    ),
                    valid: true
                ),
                Vector(
                    6,
                    message: hex("61"),
                    signature: hex(
                        """
                        a17d67937354c7fcba18dd5383edbf2f0868ccbe0a316876fb1c4fb14e7f4c04
                        8ef5ded5d01d02556cff0c8bf081bd09c46ce4da156e9810df195c5b65ddbc30
                        25b84f91047049f205341ca8dc55e440bf8d9a3e98c231bb74e71be019cdf451
                        e962d8b7e8e6d766d3be430c7596ffcafbb785e5fe8987ce721ae228832c8b4f
                        e0b0071b0e5c652856f785695f70cbb3c62394a8291ba5f587d4fd7bb448649a
                        72261447aae6a2b750824d400ca402543c8bdbbb8e7c3b44cb7085a83392346a
                        be999ea2a5ea15e9eef6bf08a88096ee4e532369f0059285298b387a428e5e34
                        ed7296e0b53d34c5e23f0d3c12e8a2d3132672a655c7048bdc0c69b36cae602f
                        """
                    ),
                    valid: true
                ),
                Vector(
                    7,
                    message: hex("e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
                    signature: hex(
                        """
                        64c26d43b028f284e9667d5951e70c75e611ae2ab876f66ccfaf09bd54a26dd1
                        7983d993bd4f5270537f4c4b2e48695eda28c8c365486b5fc3bde4049dcf6fd7
                        22e634fdf5571d29b1e156a48b0c706d96155d86c20dbbb1a47c7e54efa15b25
                        d76f502b3069e2514f89d9bdfda9bcda02301c58e2173cf4f3dd49d8415802c1
                        1aed78f031e8e2e50197443e5fe9ab55afd8deeb7b5db8ba7a7b9fce6b7d9eea
                        b9ef25035742d076935c059d076b4714127d408c9428a90cb9891a151eee8de7
                        d0cea32b0ad2d8ca4abeb0521b296b5ac08f7c53d5c85e47ed828e0c11468d6c
                        b50bea89e4b455936376bde9f22eb98b3e2395eedd05d1def38fd5e082ade3b0
                        """
                    ),
                    valid: true
                ),
                Vector(
                    8,
                    message: hex("343236343739373234"),
                    signature: hex(
                        """
                        08a900c5c0cf38963b8d47682cc7dae9d3f0a78e571ee5bce658154248b0084a
                        b96a7ab0ca8c6ad8d6fc105040c9de8f8df61c1b6be59a5b899df586026e4b3a
                        c1531ab09b5fb5026cbd252c6a548fae9ee881fa382d98499fb88c2b061f560e
                        1daf98145705054fd0ce66d8fb2f64ab160f4bf1ed1a54cf69382afb75c71cf4
                        c38bfc1603653af35a7ab1ab7268cfbed88bd4e779a8811acc947a21b059ea43
                        c19786f370076360f4620a486d6e0572e5c6c796604736acc5b41c6da7ab2a40
                        630bb8bf572ae96c9bf293580021d5a0b42a196c74b80b552258397563803052
                        03b2bfd7525618b402d5288da288bb3d78deaeb26fdd432b2aac746c4fea8b0f
                        """
                    ),
                    valid: true
                ),
                Vector(
                    9,
                    message: hex("37313338363834383931"),
                    signature: hex(
                        """
                        29b1c67e4be642cd69e7f38115db51d963a54260a877781ddeba5fa6ff2fc0da
                        182f8923bb9257e92989438392f047943f5769ee057c7162c71cf2c0147ead67
                        0ab9ae2c1fdab604601a2dba88483b2d3b1dd530aaa17f7a056f1dee49e0b967
                        984506bd39f2df29a06d58f159465973a0fcf1eb5890464863aee92a4f393874
                        2c876164ef95cf34753e9926ef87004d207b9e496922bd00dfbaffd9ddfa216a
                        4b7bffad0d9608e0a2e8d22e41a514494683831e25c24f032d1bfac19d193c4b
                        343815747a254f026313a6b554085921c6a8d0b362a7e75f6419215a5b9d4b7b
                        872cd952f830426462a547a475ed3696bb977223c1fb5aefccaceef99689788f
                        """
                    ),
                    valid: true
                ),
                Vector(
                    10,
                    message: hex("3130333539333331363638"),
                    signature: hex(
                        """
                        12a1cb80d9ca2b229f85c7aa1705abaa6152b3fe1c6ddeadde2de56f49cb5d51
                        76c91bf9a12a12372753d0b657fced52a8c6ae88cf6e84a358b996fd06ed0846
                        dd685b800232177f17d72da5e817caba8ec9a1f08ec7e015aa2821a1f9777ba6
                        a7d0950449254e5bc5a0bc63f7a6c797fa5b2d30e81704735f8dbbe1a6c7c8db
                        18c142b0861f8525b66e4c55090377b08350001b18cd27f6e1be8d43b936883f
                        7e057016b78f6f810cfbc19d394909040844c9cdc9ff5c8b37327feced820f3d
                        abbc1f597b2ed353e7bbd3d315e9e02124f98b014be827c635e13f284c1dd5f5
                        457129d2ef249ad12659cfca95646314abbbe090e12ff4480a50e393a47a19be
                        """
                    ),
                    valid: true
                ),
                Vector(
                    11,
                    message: hex("33393439343031323135"),
                    signature: hex(
                        """
                        7bed5bb43826841053d23cb2f574c687be827e9968b37af248db451efcb818d0
                        bb8975ddf7407496603281c5719aab83afb418f496d8cf26e91c56974e65b382
                        f96a206995dff1b57839f7208e338e86358cccaa30cff9677ac0a7afa48e8ae3
                        e3942e36fa3fdfb47db4295027e0cc4e2b98ef1db49519b316ff4bfaac246391
                        691c7705acb89923d39981388286c5969bc42851788872659019a3bb05a72fe8
                        15ee17dd0bace92a934683e019049669ef285625b0bdf9935befca3a0bf6b415
                        4d65b62a83597abfdb0ec335c2cebfa627918ee28d64ef0debeab27e9efedfcc
                        557789f44d1e57127b066a221e11f4c0b146293d78d72a5f899f954b5dd37c1e
                        """
                    ),
                    valid: true
                ),
                Vector(
                    12,
                    message: hex("31333434323933303739"),
                    signature: hex(
                        """
                        38b09eb6acd2d2f0e083f0bf84523a475fb5519ebcb8a5fc2007cec2ca6f01b1
                        4e4332acd935b070140cb241b4255fa097db2781b572866b55aab5684d73181b
                        4c911ec6e72b3c267c09469737ea36eb2aeba743c29fc4ff0c82b3002ed8daea
                        c313d2ec4f7d9e707ec334f0228852eae8d58c27e1fdd1dbf8d15b8a7b0f824e
                        b4f2c0191924749e2af4adc0a0ed41978bbf390e31860068aa8db5d5c7c7e86b
                        0cbc9239fea65bf0d9b0a4d7a7058ce6e423858d3a0956c3ac3af7f408c7926e
                        bf86d47cd49de364f90671afb52bd7d17aad00833ec79e43401ea2437d0ef7a8
                        9ad35dcf884121bf91ac17df17163ae19f084398ca3abee47db7c111c81bdad9
                        """
                    ),
                    valid: true
                ),
                Vector(
                    13,
                    message: hex("33373036323131373132"),
                    signature: hex(
                        """
                        495254a0e2eb9ca9f0fa281cc7ee5031ccadd0ff52a1c77dc7fd027f54319258
                        dc0a4e4bf98d13711a4d9ab0c1ac8d67f98c04747ae6b9ef95e67c8671d7d9a2
                        a2bc5e58b1b863525bc10c6fe65388590b96f246c58d118f03bc673b87715db6
                        9385907b5ed7ad576b452361ac8164f9eadd250eb445d697ce7c0bb4360c6586
                        8a8fe06101b56f4f7cf82a9bc78254eff974366f2ca2f7a17096b05b9bae47ee
                        572eb60cceeaf1e7b484e90b5b0a8ee6f1517d1e694d23a2f9d33ff47a3acb7c
                        9e93a6fb9ed2e994773caf5a8ed3453554807124fc4a4a19fad88c70d5d5d909
                        69e19acd4c1f10b87629dcf5de6a7441f47ea4cc4b84ca6ff43e0905a73083fa
                        """
                    ),
                    valid: true
                ),
                Vector(
                    14,
                    message: hex("333433363838373132"),
                    signature: hex(
                        """
                        7d0aee24ec62cd2c6238e49dd589ddcc804b5122f57ca8c2d3f7ddcdf1503c3e
                        ae8ae192a0057fca6ebfb3231cb9aaa380bf4509df5c83204cc61b4870e42336
                        16ee7097507222c22010c3f34b6c75e4a341920dce40e4cfb72206f00dad39cd
                        0786427575cab19832b64ce9dd45bf8c0023b5b007544c4048eb06b0a73e1583
                        db64b9ae70ca88a7a169953cb207acca099876841c6f0ae9a4cecdee900d2ef1
                        e5559f8b496467733e44bdc6ce8f222fce5e99ae3bf2ee9f6821dee0f1a1fdb0
                        72e92404e325e06f813d70df6525e76f0ea5934e53ca6aa12160f6a92dd9d1f5
                        a4a61e47f3f01f297f0470c343df4167588b81c5223908b68c4e2380d95fadb6
                        """
                    ),
                    valid: true
                ),
                Vector(
                    15,
                    message: hex("31333531353330333730"),
                    signature: hex(
                        """
                        5d822177791faa3beb1493af760b50f62e78f14b3eb278679d59dbb8ff0eca8b
                        4f4f90124b830c8d635e90b86de97d92212b1e42aae57cead0650e7e9204d3d2
                        04b43d2e6376092d2b280acd18398295650dc94f74b7fa7198c0868890078422
                        e2ce12d375986ef387a82b188a231784c86e85ab0c630f7876c652e4f4ba9a4d
                        4dc3ca70316bbae3399f82c3e4e24983143baaf4e176c7c0ec1cf908eff9c15b
                        3468fc7a44f6bc077cc3467e4ec3a50ba51858ac9cf3cff0c99ce5c963ebe534
                        1752db2cb6ed5980544056d308c7c74fd14985a414ee61669bf4abf48767071c
                        fd0c1a1df84b8dd4dfca74b342ec820aeb73a5eba0df78b85a568dc36ceea5b8
                        """
                    ),
                    valid: true
                ),
                Vector(
                    16,
                    message: hex("36353533323033313236"),
                    signature: hex(
                        """
                        978c8852ab3a09c6e28f627cd917927353874cb7b2d6647f3f5889ff81b048f4
                        a4c6073ae6d99bc7354d9e45c805febe5be5dd3f95ad14513119169a6ac7a6a5
                        b88ead2171d999f199b324251566066f8d9a3bb51a5b59c799858d459136341a
                        b774480f059fee153bc03e37cf676b1db4abb2f7979554fb635200ce1c53448e
                        5dc397be13c4d8f8bc2cf2117a0c4ddcb08926fd5a1addd193d0c1f2167731c7
                        3affba2c7437443d8bce828540a3d42f03b590dded0958aa4fe48d66d3dedb06
                        97f366b3c7ef9bea8c2b5670a31c41df21828a3a481d9e42c93ef0b5cf43330e
                        6356021893078179fd857a14c437d8b8c66d4e4efce1369f6945c6bf878508a0
                        """
                    ),
                    valid: true
                ),
                Vector(
                    62,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        6b77fb8cd287c666cbc30f00bcfccd31f6dc01655c3c976d1b2a980d53be40d6
                        a4a7676024abeb1825ec47589365c07e5d4c3d34e249814126e32ba40aa81dde
                        a0f61fe4e3725aeb9751103fd034cf3fa516fdc1569aeb7b028d192c8ef4ef60
                        a5befb8a4de595bd4717462879f424e87286aec0bce6f9e763ee341765c24cef
                        24f916a52a777595879471e2f3188c1be77fdced941fe0cf739bd8d5a4ceed9f
                        a1e47f6f12dba68cbe7bb2eb81e46c2788b847d0ab6f55951f787db4ec736772
                        851c43534b7ebcf226c2540806d925bebec9d109915e466d08e2470b7e85b4fa
                        c66e089b1a535ba703dbc10f800f6bdd557370e9ce761e86466833903efe315c
                        """
                    ),
                    valid: false
                ),
                Vector(
                    63,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        4af6c02b1f3c2719fd1c84965658e36651ff891484f4c4177fce2185b7098c86
                        1939fcba677e8ad461577a666ac77653ac37fe61b5fc235ba76917e03c3419fa
                        3b055171f959edc7f9fd349209a23a4aba57ca80744f69be6ffd1a2252a182a3
                        a2c1a2c069dd4953dab9a6acb4c7047d7402584275cb726875c0858066f50cae
                        bdf7e9afb6d4f3270662afbc66ed14ce69a846fc0c54f9e57bd4f827c0b780c3
                        0dcf8661cf4bb678ee0396bf8e0a08d259593170dff3f93dfde9f4d9ced510e0
                        7a2736c8727d2f9e973e32524e072a92dba8edb2d1628da03741d22725591471
                        7445407111eefaaa889febfc6f4b0d42dd958937710ba5e94414a26e09cb3f5c
                        """
                    ),
                    valid: false
                ),
                Vector(
                    64,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        601f6431b0607c80d5c92c86a63d06fcd862bb35eda31a7f331a59abbb8ec18f
                        bc86ec95ad63723216e151b7bf73135c028a5ac3b45f30a7ff8ea43d5dfa6a52
                        f5fe1405e6f5d64abc4999f8c580701bd9e451bcf6d54bf0bd1c83c7e0399e78
                        05757cf436164f365ee76f29433861856b67b6cbd8b235365786c2de9b305e32
                        93792202e1848f9595265ed6fd4b1740bcbcc697d719ff70b9200e65d7711494
                        e18855fac36bf9487b54798f39d5a32b5d62dde3de2c3b5f8f7f4bbaf3ea04e1
                        1cc8a4f6247e25c8a3a4e05d831199d14cf44ecc8e66c8ca3883b5aaac3eb588
                        9b23dea6ba6649c8a69cfed547ca936a57b220c44b8eb8604c8dbd81a3500116
                        """
                    ),
                    valid: false
                ),
                Vector(
                    65,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        2a31524193054309ce7b6ae9c4bb053f5a5aed273d7a4a609496c7205f5077dd
                        c746e8a4ea376bb879556d4999e788fc8f82378f6281140663af2fe0995a1b73
                        eeef60341d0720ce47282eb87bb79908be8c3ffe86182d174afd0522a87fa56e
                        0d149ab4c32292ca1d1a8478ad4090006b32a147ffe4303487196d308dd59f81
                        eff956bd6ca87ee0246927e279bf80807ef45829824c80b82f7442021bccd8ce
                        4513cbd4d4150fff20ddc2ea942ef318455265b5667a74ebbeb83a05d15f3215
                        c04b113c8b55ec8be512e797a3ace15d2514c2bb74f50e0969eb1a2291fdb6fd
                        ea1af0cbea6f05937be614003c1569b648c2012ec5dcde806f68e247597bcce6
                        """
                    ),
                    valid: false
                ),
                Vector(
                    66,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        8291cbd81529c8f1e27a907dfef2de16dc6d382b112cc3d2d69f4c6915e7c699
                        2eeac6e4b82f5396a46eab562858835ab0c0aee63d2585dc7537dc0008a4b408
                        03467abd5fdca4114282265c2bd929a03c7892774a21ed6454e73684673d6448
                        b19555d0cba9e4c00c99af77b30f1daa4b15eef8489e15a276fed1553e617a64
                        dc58d5dff3c05853a7039047d243c52e53f7dcfc40641bb9acc33ed96c74c79c
                        93b79f32566cf553428cf85d2d36a070c89f1eceb4606fd285f7ba3ddef70ff1
                        51ed0fd3a5b6c5338eb2f812cb4cf4827caef0b896a1d49f49e2c3049462d07d
                        0e64d33f1e2c615c62a958abb6942d9ac8fdc39acc595cd381aead075ab7b51c
                        """
                    ),
                    valid: false
                ),
                Vector(
                    67,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        92ffe544edeba2213ed7d54488432dcd7cc1c71fd958acdc56c41fbbc8f1c16b
                        565b1595fd3b88c48ecce181f9cf6bcfef4636c2398ac06ef8088e14cbc97426
                        a501c05aa71a54a3329aa53a4f259c3299756a429a7baa7a50f78da8012e4fc2
                        32eec623145388d37c41e6cfbdb1afaabe38e31db381022a428b353d2c7f374c
                        58f10c551419b1c3bc455b6f66b75c26b5068861f8f96f3700ea37cbc0b4d3ff
                        6603a1c6308409d040aebeac2a661f94940122acef1771d44c5cab2455535421
                        451bb81d0656605f8df2d0ff29a07766092dff2fa20cf68ffee574bb4b2b0a3f
                        828670fe93d2de100ff0c9443319ec7283c242a617eab3d445b655ba674687e0
                        """
                    ),
                    valid: false
                ),
                Vector(
                    68,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        57e8cc1dc00c07383d89a79b5c8e4f5bde2a2ba55a3c7201b3291c4d805b1b2e
                        b36f8f326b542342da180abe508669bb6cc2dd54e327bc70c1e317ba93a0fd21
                        e7fce22a0c597c7420d1d5602ac43d9348ba3eba561f250e301ab955b0dc33e4
                        abde32946b9b3e86c8bf07a44646ca595960bb988fef04b2824967e9da8b0264
                        f1da0659373935313a574b5380f0b54ce1bc0dde423bd3a54f6ae5fafa772a55
                        c1c44eb6edffecf13e6e5e1edaf87a79e338577304141fbc44f0e9eeb286f553
                        f879addd6e12e436fa3af51ad53a72f2679f0ed102d504ee08706fe111eaee49
                        d880d1a0b91924b3b79968ed0f9bff446dac199ee89b158c074927d27b864498
                        """
                    ),
                    valid: false
                ),
                Vector(
                    69,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        68caf07e71ee654ffabf07d342fc4059deb4f7e5970746c423b1e8f668d53322
                        75cc35eb61270aebd27855b1e80d59def47fe8882867fd33c2308c91976baa0b
                        1df952caa78db4828ab81e79949bf145cbdfd1c4987ed036f81e8442081016f2
                        0fa4b587574884ca6f6045959ce3501ae7c02b1902ec1d241ef28dee356c0d30
                        d28a950f1fbc683ee7d9aad26b048c13426fe3975d5638afeb5b9c1a99d162d3
                        a5810e8b074d7a2eae2be52b577151f76e1f734b0a956ef4f22be64dc20a81ad
                        1316e4f79dff5fc41fc08a20bc612283a88415d41595bfea66d59de7ac12e230
                        f72244ad9905aef0ead3fa41ed70bf4218863d5f041292f2d14ce0a7271c6d36
                        """
                    ),
                    valid: false
                ),
                Vector(
                    70,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        09a166092799e0dcc9b4e758223012162cc0d8560b77833412c1bd37c8b0ee52
                        60fd79e25a5dd1fa6a78134b26c85b4643f8992a933990f1505d0309bdea2bc4
                        1418e32f9966163730d805fa688e93f3aa5a8f01dc1095556b612218932ee15f
                        72cb6033d3cdfb44d67fe53abf255180a521f7d5392c3b0ea864c4daed26ce90
                        03f1b62cfa8333ca201a5ab3b78958a4b706a45763152e2b7b7006991ea80a7f
                        06aa1b7ed23e72a9ea0f4d987588189124647318bee2a7f0a420a21d5c7763b5
                        0d2f1ffc6a3d692c840fe6004707a9990c29bb0e069b03702a8d25f4d4f54b95
                        68a7ff96d078d9c2ad9b51b625b968893c66b92d96031d4a10a95b98bbcdeaeb
                        """
                    ),
                    valid: false
                ),
                Vector(
                    71,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        1abb40f03dbe5b4f1365862d9f095a8d57e8922565372f0b34ef5e232441d577
                        b3c1f19a240ebda880a09cb41a7267732623b0faa414843f9ef063f93a92bfe5
                        f98f7c28da184f011aa787ebd0b5fda4aec1beab6757add32f7a35cb407779aa
                        cef43c0429280e5a040cf5943dfb579f86e0c63cc828fbcafc9c8a15ec98fb64
                        ecb5e295dc360f50230f415337aaac6fcac02fe625ef61744488eb7cd81a4e78
                        8a443f56b32bb3a7a344900806952f6f3f55f8d9e9217ddaf06a0ffe8b0bf555
                        1d87cc9251d839441cdb3c72ae9c6a5a3de7ab85f908ae7d04232c52143d272e
                        87a54c5b39d399b49ca7e96edd3b6e22c296de69e9e1848038025780e4f1ac29
                        """
                    ),
                    valid: false
                ),
                Vector(
                    72,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        a11bd4fdd30fb353314530d60b1cd921d6091658e0c775432b6b702b1563a9e5
                        b547f968ac13ac5b7027aeb53ea8987c9441fbcaf414bd04434445b2ce6a1d9d
                        ea2f2f179a6d40342a25b10300d45358f703f814917870f0a47f4b4ac4722857
                        4096ff240ab0966bb77ea9b5155c6a4fa0a185ce5d389c6ce28821262698bead
                        d0fbec4ba2b66389d610f290656b7a4f7ea1f4a3c44b3528bf62f72abf7935e0
                        d8b6cfc2db947e440752410a43a0ef77c0dc31b58be021b94118e5e0cab1d899
                        4e76ddffcc2e5d55fa59d1ba792fda9db2b5ba9ec6f6bac395c250e2b8ff245a
                        448b611797322bce637c0b1537c9765a8498e0e0371af2f8ec15f32e765ee234
                        """
                    ),
                    valid: false
                ),
                Vector(
                    73,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        83673bf6d178e873e986c9a9750befdf2d6a3f0128ec90b5a8059d32f9f95923
                        49095e24f88e9fc48ae549009f52b4d821fd40848a9aceaec252374b17d49502
                        96e30b3ff489d420b8daaef47488696762ae4cc55ade170c5e0d72e696af793d
                        5cfa04477c147732328e275999746c3680c3dca701592b17bb37dd8c5eeb3a92
                        9f932a3521a8004c10c9e3eed8d956835a700cabca21038a9d6dde44f888336c
                        167c04ac26e800a99130a6e1d3b3bd8061dafd2b462102249fd07dc50a2e57a8
                        c6cd52381fd4e1bfdbab18fd602c8890d51e8053c3c2ab5c96bae2847b5539ae
                        d3ad83953f47841f8f50fa28446d30c20b2b7dd8abf4e49c0636437c22833ba9
                        """
                    ),
                    valid: false
                ),
                Vector(
                    74,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        90c3cb3331e8b352c37db46283a1a66b647ecca43e3461ce1afc49d623045734
                        1a52b558496ff83053175a7bfb4755a1bef0e65f470d6139eaaa28cc1c083905
                        859c1475868ceb1e3829437f64a7ad757c9da3b6e8443e8f981f5c0724c5909b
                        d4ebcfa65eea4e4f7af5222dba64a51228759c69e26c44d9a528d75a5b968552
                        53da88f9b54744b1a8b02328394c452e62ef75cd69f7def67b80e4859ba3e73b
                        08a2a3ff931f44d1d524320a33416bf4fc744847d12e3e973cb870fdc3ac1bdb
                        acb677bcc63f927366f4d0d61ee3bc0d1a1b3d149672c6398f3409fe9e7c7c0a
                        150571573b87889b4f23ef49b6f5984412642e5b0abe7f5ec4b4cf12c46a38f4
                        """
                    ),
                    valid: false
                ),
                Vector(
                    75,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        7a7318799477eb6da55c7b5f6a0338071d981011e1a9bc6fa3a2258ca5caa039
                        fc7f768234cc08e425323f57691cbcf5f83d6a3439a639818c6b2bd3a860c9a6
                        b9a8e0728aa7ddffe18f82c02854ca07b17db0f166d2e521ada5c1f85d0c2f25
                        9301d3f4b4f1380f94bb819dcfac9adb764a198091e110f0d3c5fbe20a29366f
                        a52d246cc922bfd2b44a619b59b497a5379282ee30608f4243f7328ca8aec20f
                        61aa8b4083abd1c206fbc9ea598d163e52da1026ae349d26469e2244b8613989
                        5f80ec4e8b6f5965a28ac4e9636ec3b1e5d685483a0475fa645421ed6ee9633f
                        276aa4000eefb173b5ffe824d38a4d7e24146e4a6adedc3ffde4521dab879120
                        """
                    ),
                    valid: false
                ),
                Vector(
                    76,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        331756b92b346379e1c50dea5e05d92912eabc568905d7f290ed353e705671f0
                        f5a43921d71cef11fa2cc23c954ef27eebfbaec77a33147b5c6408b7fb8ba9d8
                        e3ccd5af541942a946bf057d39ac34e954ca3eb308449a9a8fed15f760d9392c
                        32618c289993b38875df412d460500ed0ac7d9b79b0c34e8a64310ad4cb0e7d6
                        dd1dd8ad6aa81683a3420618783a315b2643f7e8c8a95734aa1ea526752bca4d
                        443a18224ced3d2a07bbb734d01629483f5c8b91d94926916e86ee430f4f6f07
                        c40d5808f0f59b9f438723bcfb0a8f595e3da00d5f2c3bc9eba4e64cfc5edd9c
                        244eaa4aa8f7181fc0895c911305fb8dd3d404865f6ee2a4de8f5de7962cfa9e
                        """
                    ),
                    valid: false
                ),
                Vector(
                    77,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        28481a5bc8762ab8cfad8d7888e5db6b678b12554a244aebedbb4d83fe0fb676
                        d77411285484ec8b76843d4ebed1dc9dbc2039c3d0e7e5288de9602f7ee82793
                        e75d2320d8a7c254116ccb086573142cfd33e36cce3f830901dc734ef18364e1
                        c0125cd8fcc3c7f4f333d4b05386c3cbdf616d386a086862b591d80c34832767
                        feb83aebdace7d19269b0b5bf340499a9d530c15b19c68ce227364080b27e6f4
                        e017d6dfdf6ef05f4b73b92602a6249391812a286d8fc87204a477d14307aa2e
                        23f12f7452e15d4bfaa3deee56903ed66031304dac16f6393008a53496845079
                        af72e6c5d4781664ec757c741ea0dc9ba628df2dbfa591f16c352d5171b3a0c5
                        """
                    ),
                    valid: false
                ),
                Vector(
                    78,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        267cdb3f7ec390ac0910a3acd42893b3c445226413ce38d7fecd825e29d3a7c8
                        a2c361607b70b88f1ccedee4c9d3c8d109bc3e77ad749236f546352713b71581
                        ef0ed3b9a9d1a11035629c8f6cf912cca10eeb2b02d3bcbcb167f02ce43d0051
                        3999e4710cf5d4f4d730dffe9e52ac5a11d6453821298e66dd882fa7eeaa99d0
                        6d324a1436e2e2f3a8e78744cdb21d0070987a4895697f26d37f79e93f670261
                        9ddc4b6986450f84630717643224d134a922b5aebaa430444bb587079f925ba9
                        3a42bf847579b8bd7e72baa5eef82af83afde809ead8f810bf4441107a3095a4
                        f4f137a3a24bd5f21a18cfec809a164f4471c49091390d2fc1c6578dfbc2060a
                        """
                    ),
                    valid: false
                ),
                Vector(
                    79,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        7b9fb586f1455c9fd95db25ec66cc1b8e0237355177cf1c40df59ec1eb84a951
                        49fc4c06117e8301836a32aae7e9ed18b9eae67e5f76ced60e89b8e11d3467af
                        d71194b494f7062c15731a475586fc90ebbd1b382d5c55c0b319869b3d409b82
                        cec0afb19f6352efcd6f1ed949f27a0306a3fd1ec4722cd335c1169871c63796
                        bf3a933dee3f81f01fa8b6e710072fea562cd938fb2bb1053845555b07cda74f
                        144ac84d9557326cca799af501f9474cd8b18a2af4d1a12f93a5b6dfd1880e58
                        ea82e98fabe96fa76981a6243e8e4ca386f5ea4463f615ba1812e38842fd51c7
                        1e0b6a9da68a2b1432a7ce2686638e55129d4224c94513207ebf90e8c5f435ab
                        """
                    ),
                    valid: false
                ),
                Vector(
                    80,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        6bd414e877abc92b608b08a273946f90ba6c6c27de2448175638f67a6b14492f
                        c1415ece540be3e3df8c8ea7154211637d9b5144312e113bda2526b6fb2caf7b
                        07673332dfa605468e37f4026eadb4c0f84b7b482ba6752839fba46b765709c3
                        c6e54de13953245a3364bbf21222374eb63e61e68d73a126f40f115405fe9092
                        b00b60a7f0b995092061427454f6876ae2ab3b2757337349ff3ca3e2332888b9
                        616fcffb3b924977ef856553f55b2f1b115ef0ad7856f666a9863109c6498c52
                        271ea2e6854fe73e9e4d4ec666fe668f0ea1d1af19853e9a07066418697429cc
                        31fff107b6ba212b4a3cc19b59ada459efbc4ccb90da8a0bbb48280456de69d2
                        """
                    ),
                    valid: false
                ),
                Vector(
                    81,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        39220dabef40da1a502bf231bdd23d8d2cef5b85950b7ababa4ce63eb57283fa
                        cf1c50b567a0d272b6e59210bba6163735e0be82dbe4a4ed2dce3f3fd18eecee
                        047517a85a1e634337884f9ed6aed6c250d8f0453f3a103c8b684b8f452d0591
                        7b568cb2f82f6ec29c07e0d451307a3b54dcb03165da59611838f8b55d2e8cbc
                        020fc5b482e1f8f1ad4d778b93e648c1160b3cb43dd071b67339edbdacd7b668
                        ec92a3e2808185243f2921d502e0579432017b7afd9e983515b3d9b2ddef7afe
                        4ee5b3405e2c6617ce2acdb6243213d2dbf8c72cac4d4ac0e69265f20499a29c
                        f50a67ecf2cfa2df61c585f32b9f067f84baab8b88152b65b220898f91b9f506
                        """
                    ),
                    valid: false
                ),
                Vector(
                    82,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        487bc9021d8e95d05c1d3237c3e9f10df764e8f70a068fe6d93b865233f6ce80
                        88bfc117c9086a3bea29d86e6d75fd9c8700e871f6027bdd0b37c1b581dda807
                        a1401721f8a582a06309bfdfea5ef177cb7bff47179d9fee32bf545e3e451321
                        2b68fc3eaa43f9bf86ab066fea31018299f4401e3e0985c0d450f102162896e6
                        19a2083d5fd2f2a03fac6ad99d38eaade1c56a7996a35e5e657078547c43d13f
                        bf62a64a007c8f03b79b9c59d19697069344b7ab309b532a7449878d3c334720
                        98026917f99d07d4b24c39c67dac099d77c2c0313a557d8a5aeb896214211fdc
                        cb531f390d91848be459df01c014454c8c9fb390d6f759713e30128a9184e881
                        """
                    ),
                    valid: false
                ),
                Vector(
                    83,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5bc1e96ad536dee1b3d23e31f053b9b0e1439ce7c48ebb54f01a81de10133612
                        dd0c1b4dc0b60d6afcbd18e40123b40236bcd773b5ff473b5f35c6ed4294541e
                        7f028acbc29f5583e93331d4c03631afaf79bc683c187c7929d2f7db52d1a34d
                        88210ab50231219837e1b60d49ce8048e9ee4ef55c2218674f297158c711e4fb
                        a62351879e7d058e0cef25575cb0ab9f6d6961a4cb6d9ab0a68a301fa3bbb8d0
                        899f43bae40ec19758591e5e0cfa84dd08f7859ebf54c76e04e74748833313bf
                        15793b5bbc47494f3bf439d7fb5225640f3f3756d9d4452f7fbdd828fe844f75
                        7a0cc585ae0a6a5410065c8ce4e0319c356565ebdb1ba0fefe780c70a5135365
                        """
                    ),
                    valid: false
                ),
                Vector(
                    84,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        2b3be6997057ae17c749c435dbc68110204e95b3e127a230121e27c95aace90e
                        9f221e2763833024b3bb873368e3e992897d8767eba2479637ee9383796cbc10
                        455da3b52c7fac1d91131e3f78f5f616b3fd413b310fe8f50ef4f721fc026a62
                        22f0d9113624cf7d481e79e788587ee659e81296eaa438ff13454e36ea50e9f0
                        38ed2a7548a8d169635c3e15bc20cd83c8279d16e6b0edcac2e9c72b9048dd7f
                        d1d298e414c3832236d612af3841e426c74f20484ef408b19f22449e70146063
                        3fbc5155851e812e886cbfd6218bb27388e20547fb4a48d2e0f9a284f9bc1e93
                        91b28ab7f3f45ff5aeb6af12faae437361877d04e2df1a1057ac3a680e5123ef
                        """
                    ),
                    valid: false
                ),
                Vector(
                    85,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        4bb8fd79da58fd3217661938c90772eebde7bfe5d49fa597cf448019a56d710e
                        a126e8b94aacb45bed81df07ed4c89a9889bac0ad2abd506374d5ebed1477767
                        3fb1c51a3f844e9619bf707c9866b21721a75458c100d57b9ebf6ca58aaff1d4
                        7cb2d0f26074dc15d0900a11d681bcd76b111140500a51cf8c1b5ff4771176f1
                        dc0884d42b36a15690b991c77f9605ee9c4329fead40364f2b6372812319c0ed
                        4a6a15c0716da9426ddbbee79938bbf8dc3b459bad11ce79c0bae6080a06b6c8
                        c1c051fc37e0bf0546c7b55b2cb6d90bbf4961ccd1adc623c9b9b51912d6b788
                        43932ce04323f8a9159d10ac94c2d980e9b48fc143299d4c830050ace61f7238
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
        #expect(count == 40)
    }
}
