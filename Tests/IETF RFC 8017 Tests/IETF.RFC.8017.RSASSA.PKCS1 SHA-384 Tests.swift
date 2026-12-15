import IETF_RFC_8017
import Testing

extension `IETF.RFC.8017 Tests`.Test.Unit {

    @Test
    func `Wycheproof RSASSA-PKCS1-v1_5 SHA-384 vectors for a 3072-bit key`() {
        var count = 0
        do {
            let key = IETF.RFC.`8017`.Key(
                modulus: hex(
                    """
                    00a07887f373378196b0b748cdf31c14735ccfa0f117acafdaa21fde4b6e7559
                    390b834e7b92e9e1cc9d49fc0fe6cfb60429652b4bf9a7768f71fc4271ca6fef
                    4e431192ebdc98630bfb94c5baf18b4cf7881d84483e4c44c22db15a9627705a
                    0b42a26d6f3d6009aee0d2a71bedf4d4b0ee6b6fec2f16e1277ecaa3bdedba40
                    6473a476d1688df0fad1da795526c7e641981b4812b05b692d60c60b2bfa424c
                    8b620f40dc9dba59e2c710e7ee750b3e134c1f71f43210688aff17aaa41cdb56
                    68753f0006b1cf951bc5951f4d89a31196985ea55c0966c3662bcfe4e4cd34f1
                    2e4afd7e5c4a130739b1017d6a583882fd72db1a67418702c8b01353ccf75b7b
                    93faec0e0be36211d5f2bd910e1552323711bbeb73858f899cc1ec063ef67d88
                    e0c699d5a689c52106f06e960f09d2a3cf84f53bbea2a473edf2e6e0176801d3
                    fa1c2d358e1e5a26f646ac93796ec1fadc6991c0ec19c9dd90b25a2dd3bf73d2
                    cf1eea8867f96caa5a2df54973acb2a2da0a1367ec74afbb968f517765238d17
                    69
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(.sha384)
            let vectors: [Vector] = [
                Vector(
                    1,
                    message: hex(""),
                    signature: hex(
                        """
                        473432cf11b6f96b1dd41e1742ace21cd10e8dad89a3e00ec68f3b45411059d0
                        bbc6c8a3f077bfb4b12da60aca86dd856934061aa8e4c3221a019b7ed3d4e70e
                        d8bf53fa140d3c31877a135a6ae140e021bea9408ee61fe7f32e60cd18932282
                        b1aef1019f9a39789cb48991e535568b55eb26cf96e9bab35d03121f6be9f0d6
                        5079b064cff923edb5639cf08f48ecaec0670ab37b03e4cc2e604582e1cccef7
                        9f262c8b3d146887303c542ae7c455b0f68e882c5e2259ecd9f76cd3706e9894
                        766089b267ed3bdec29df5b57e6a6f8deff21e093ce611724ba1012cf63aa2c6
                        2e7267af4b1df5ef030e6cba7b217d46fe43fab255f41ce086bec5e4f604718c
                        95acdbd5c56bf8b68541ac0dde0a5e0f2336ea608864abdc5324b29b9f7bd35c
                        514373efde38bb593b8d4b249535984662bf4b397b2a584ca15624416537320f
                        def81133d6038edd99ee19af9567c9fa536474effa925555c9c2fcea525fe2da
                        935b791ec1d7d3bde33a58f80dd1e587e1c433239c65332e94d66d3c79bfd190
                        """
                    ),
                    valid: true
                ),
                Vector(
                    2,
                    message: hex("0000000000000000000000000000000000000000"),
                    signature: hex(
                        """
                        69d89aee9a1b9827228c40c3f3bdb9479ed36bedd2c77b3f5dca19917a5cde96
                        36b9f6ede29718a391224ab58f464c9052b5e6786178194a90ec04d2d2b7513b
                        19df2799b0e7a2d6d1ef2c49ec6870fb8cae45ee1103692da8d211bf61f656d3
                        04f69adf68c0227c7af5ceb8c2db4a3668bb6a1b8cc3a437b9df79bc0dd650d6
                        e3a42295b4a6e23d40b3a9b7548f3760e0faf69200df230d2c143807b2f35fa4
                        49cfa73792844dff5d2ae50adc272c0dbacacd60eb0b7964012a5c1981cb2f35
                        8ff53509f90b0ec41259fef321e9a306a08363ed194e51ab6dbc00ceee576c04
                        8c02704a19f8f357250adc70cdd2819157d71af04ab0cc63ac9c6fa4b5799eae
                        521e275f26ce53302017510826f96c4a2889deaef19fdedacc70a6598aa89e2b
                        cf373239bed98d1f2267fa7c2436add13df68d9ea296fab52fed0f5ee46874f4
                        8735fe32c61ed2b1c977ff1862ccce093bdf7d84a6b03c3007c4c926d1e52d81
                        dcc0bc2a553a12be363b764f6a322e41a8318ea7408c18e33c260aa05d039625
                        """
                    ),
                    valid: true
                ),
                Vector(
                    3,
                    message: hex("54657374"),
                    signature: hex(
                        """
                        259332bd5a274bc347ffa3e8a31c8b27f216cc865d32c917a5d7e4c06abd44b6
                        c024f44eba997862c812d8ebaf7caccbb234293178e44b2532478e8bebf6af5f
                        83318ebe398e0850e929a89cda860cd18ec94554e4e0d45a9ec2d9acd83fbef2
                        b5d31dd7b2f3c12e791afd3e39a9437fda7724c9426194bcfdc6bd52036f62ae
                        ea7853db2c8c498103eb60180281170aa0fae8139417974d917090dba8f90616
                        65e92d953827dff4d450f5566d2c5b753b65c9b522a0c4da868629569a666b7c
                        292b22060e92acf4ed65e51245403a4f162c8b504b85a810906ecaca2956d395
                        c163a7f6f23573156968ecf62ef46b72b9ce39303681e354e91c5d7944cd3288
                        b2a84a1ea28e7e6f260bc5f8d92be419ad649a8f55a2195ca46130922d82759f
                        9bc030c8b122211d952c3ee7851f09f30c2fecd1070656c69c2598584b55cbe6
                        567dd2719305dc52dfda03ea289a5db920fc2c777e7081cfd92864316d3fca9a
                        af8e2218ed8a5235e746e5cd9bcc856b0c615b901dc610f0193171869202e845
                        """
                    ),
                    valid: true
                ),
                Vector(
                    4,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        1f32b36eb43f87b18e569fcfe7021763bea0ca576cd273c0b20352906ed84844
                        28d250241709c825704518ff9e97103bb70cd26f437f87754bd40407034a9653
                        d00e868a759a190f3067ce5efce9ab17c8b46000d88e2d9e68b8dae0a0eaa4a3
                        1d3bb51c8c8d0fc839b0b273c83dad57016b1b5c1d8eccff1c753e5c6d189ed0
                        7b801f0a54a1144c142011fd3226451faea43d52597b003f9256cedb0d7d7f56
                        d86dfeef50179a794f0b0de97da1926e9491f025bb3c3e8e031661e0ead860c8
                        914f0b294bf8cfea2d5ccc726ad0743e192510732dc84301eee15eca3c6a5213
                        ba66d0871789315f8537a44b727bd8a10d6e54636b345715fc0b6f5b5116f225
                        57b0af9f948558b0ff4a3b0faf1de7da1965b977aaaf039c5b7b09b4f03efeea
                        b3189d2a09fddc3983e4815df35ddd1c2198b695cffc35aa6662839f82468cb6
                        76b677d53ee4857ab9be7bd99e1749c811e2d6584427cbce14d2ca15df061165
                        e85502420602666993463733b43c1c1ebae8d37780470b8cf5cae31cd7427799
                        """
                    ),
                    valid: true
                ),
                Vector(
                    5,
                    message: hex("4d657373616765"),
                    signature: hex(
                        """
                        7e3165358b5d09ab1ad1599935bbdab27abc32486910382a0ae630f725b5dca5
                        ffaa9e606e2e555122c1e0f3409d7d915ea00d8784b814a6721d0dd117297c95
                        1c8d225a484a549e488fb80f996ad65490a09defb0b46f9cfca2e952b04dfd54
                        18da920dfb2968e48dba8f0729b16fa32a832fd8b789bfebc63f01a1190813cf
                        d55ace949d802afffbe9a1ec1e6a5df196e5ffb241c918d712e466f30c66c0bd
                        dd48b57ba4d0baa0c2ba9bcf519c3a26140df6aa5efbdd5ac9beff48613f92d2
                        47b35efbd6014f3d714705933e47d582f4a5da05b15a79bcacba1aa15a5fd6dd
                        b228bbe4c5236f9ac607f41a492e6b1c92bd68ce30659eb5b27a5b2f76a5867d
                        afbf85a9dfddfdd476c383fd03e38e81f2e1434553643e652cc006e5df731327
                        2335f122a7fd9cae6f2f5a7da65865698d6d08d688000a730c90919e1826bfa1
                        db85d5607ff9d76cb100ea1649442cefc4251a8cc1d823215e0ad1abfb2976bc
                        4a6b2bbd793ebf9c7770957dba1e2a8583d9a82a072386d0957789b450993c77
                        """
                    ),
                    valid: true
                ),
                Vector(
                    6,
                    message: hex("61"),
                    signature: hex(
                        """
                        8bc948c5c16603ab63e75e18bc7f062ea4c675ebf98dcacc1a9826b0eeab0004
                        e2592b07525fca53bd288bb56b5961aea93b548771068f5b0cef467c387e2d62
                        c91e045872922b516dd6c5b8ac3615c986a9c8b5211a05f63e82387175e87497
                        09951273cd9d8b2eccf678284761c72285be5c189c4400629c26f87bf18ebfe5
                        e56f2057fd91fc9209ec48a872d6d23bc330f1c81ede7fc5a0e2b09c3a4735ef
                        f9c8adf73152b3406a62656897c1eef075c4fb02244ecd93912dd36fbe0d358a
                        71e02d2b302dbebd28ba50860e4a963071f0a890a2e400c18f530cf9440a897e
                        b2781ceb17bbc58f61828a6456b93c86df972c42d082b913c4d8807b7563aafb
                        7b330ec39dc988674a5c3b36f6bbdd096201f1c7c25ca9ea8f28e923ba46dbe9
                        3910268d6e35cfb605b92ecf98699ae9b09dd4634d1280586c5e6bb0b1a4b5e5
                        e22b225453f5c66f9a7ed7fff83ecb201eb157c76c9beff95227b495c8516bbc
                        7118f011cf9237b6e794bd7a9ba19e35d0a650dbf7c06a0c9ddc95f108a78246
                        """
                    ),
                    valid: true
                ),
                Vector(
                    7,
                    message: hex("e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
                    signature: hex(
                        """
                        09ee821221ce7bbeb4d66ea3ec88387bb5c5bfb055b8beb36ccba4c2ce9666b1
                        a09935689db1cc2312d797ac8b6f62643de736f38269a81f969308eb616cf419
                        60341fa8edd3501f4edf73736806b6fc1387df4ef3e1e26c03249f3db6471ed5
                        80699e8ac77d0fd9a78972347e8657b6cdfe172fda324eea00d60d38b47e066c
                        4a6fc0e33f75d1d4ecdf46efd966ca9aef80d22e43dfc2cd0af37fa70d6df7c6
                        37c3c18a219bf58dc1e7bfc941a235bfe81ee7101530a2c264527608d7148dd9
                        1325b7895817ae50d774e8dcd2def8a476a9592d55be743c62c1192f0ad69981
                        fdc8651c1db828097ff8088b720c637c60c771b5091f9d9e174bc823115a1f7d
                        bf086f9ad36a403c2d710c47af4753fe6e43c675c30219abc2b8560bd18c25aa
                        c719546ce7a74080fcf22bd4e6cffc270e57baedcf2739c5cf4fc5fac18f5dd0
                        23301caac1b1faf4dcc65327255ccf54f5fbd3cf82801a8685c2eef3c5e7f608
                        cf6f747b8307f617fce148347b76facf0e1f7895aeeb11e3225e3a6066a244ca
                        """
                    ),
                    valid: true
                ),
                Vector(
                    8,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        3b1a01f69afa77d96c1b7bfdff94d58e346746f3712b2bf2705d771b6ee082c7
                        dd9d2c8a87de6a684177edd8038ea1b9bfdd6722a1453d68204e4d6effa584a1
                        b9520561982f0181f102de2d62108418778b4976b4933a79c6a981bd48f84711
                        a3f7cc26ddbf06c59aa669d56d60a741407f86e6a645dbdb1f7927dbc0acf996
                        736899dd9aa367ec7bb157ed121da15f25bb21807293ccf6d3a66e18713d8076
                        3cd153cdef58b1e6e31b348cc514b8f2d357d14af7cbaae39993d7871bbd0cb9
                        c136936b292dd368ef1d826000d3ca13ab48b659d231c95c02163d2e11e33152
                        e69f6f3f08694918d89f9a04ad6a01c0887309654a4ea8a848422dc924f990cb
                        65ba2550ce166b6a001cce4767a3f1cce74649876624d2a1111436a9a6b06dfd
                        bafeaf329886d5e7482ce3e81a33b69a9fa7d82981aabd81c2650c3c2b34778f
                        99efa2d3843b386c24377fe17483c490a63c6896212f8beeeee04a3959eeef47
                        a00fec8061845d84fe7d7afa206074b41ff001be315a7e32c2cfabdc861eec45
                        """
                    ),
                    valid: false
                ),
                Vector(
                    9,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        7835e135188e97973f3cd0a05a102e888fa51ce232062c9856d134b30ff32b51
                        3093e07b7571b251f5b3618364b830b1af01169b0a19c203e079083c4ef85827
                        f1a4095f0a6cfb9ea0c6ea4ad1bcbe27188f90b8c66a9ba0258d3baa49b97d0f
                        8150370bbe9926e1471772f1f37dd85b37a5b9a4e15d32c02b427313407fa9ed
                        693e0f444fc6f10dc1564072c360f9e5433fe985fa699860d6c9fc528aa82cd7
                        b503854a975524b132eeed5f94015ed1b2d85d9dfc6b10b529e140bd611d316c
                        b54f31f9d7d06b6deef9b63519c14ffe3d9694077bd0bbb3482b09a490b10ca2
                        c6b510532f38dc2bfce51cfbf2ff8a43181fe2852e6876b760558129c3066a4f
                        2f6e0f2f4e95c85f40ccdd81e795d5d2987c92013d542d99764bd0cac97024ad
                        acefc81ce89b36311ec4ee304b2307cf1e10d1f171f0ce7413cc03d5bd2c2233
                        e0f80d98034e91d8b575e1ecab76d708c0899f27bfa1fee102e9a5f393ad1829
                        3d3ba93c7af3bb62e17311e79e02214dc9b62a85e6fe270be98a72391ba14e18
                        """
                    ),
                    valid: false
                ),
                Vector(
                    10,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        02e31b3b6f1200f93fbe8426cf433575cf01030fa1284ab8bf74428acef25759
                        df587be26a5260789cde2aae7b133d249783b1cae14796658d4b6a4aa24321f5
                        afe684788efaae848b693846a457737694d1a7af6985890ffa7384769864064e
                        ca91ece6c03298f5ebfa7a18bf731ec9a7cb23025b7072ad4c06bbbfe3365565
                        4422cd4b97a9be3aff016000a6c7303ccfc73cbd908e82c930dd410c3ab2ace2
                        58bcd05e91e94e4a616a6ded7a4c64b00dc5cf202689a0ef3583a31e066337b1
                        971cdd909c20a1ffc7c006944b81a89a5c96cf43a6def4d745134056becdb9c9
                        275b2f2a97cfe0163bea5ac8dc32d0fa7b24dda4ec0c88f61cae77fac4c19a67
                        c46fd26a03b990c5737ebeebde402879a02cde56728688394d577e5fc7c347a8
                        cf66702b3b255084eb224436ca5c861b6886db60590a783c2d32beacbcecdfac
                        fe6b6e520586856596b25cd918d586642db9acda72986078511bceddbea5239f
                        229f1aee80cfb9d851ef9e84056141d026ff50abe0c83d2eba6288722457f916
                        """
                    ),
                    valid: false
                ),
                Vector(
                    11,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        556a31f90b1879a1374cc4f2922dd41cb2313a61fc526e889fc9a20868458ad5
                        cd26d6b3d3a0106193d44be3a22d1384084a949e5d1388f1e671f638da0dd1ab
                        90d9d316ce66a25840a332bc2ca312dd9fde87ba57ca718f99f1851b36be9e02
                        3e24b9984062828211a581127b0d81e4b1bf5977f23d1c70da7887c09830c0e3
                        c5a4cb66bc8035da055596ee7cbc1ed4ea76d7712708330385e5a9359fa8e3a0
                        f6e63a569e5d2db4e867812b40da15d3015dcf31ffa887fa7faf478a0cfad312
                        5fad16d38a57fac2262e01217d6d7adc50a3af804d8881e61dedb535001d999b
                        82e2d9250ebaac07c4e695e946b5f42c86b546ff18f1a16a946963c9234d56d4
                        4a78c4b0ba0adea30b17528ae91fc326f1f976891de26e9320bdbca32f3709f7
                        31009da45b0b09ed5ee788278f18baa5a97d039448785a4751b77a7b061489ad
                        b289eb85459e663d85f3bb300be43a185283bbb94336c41e08f50ef7ba378e52
                        5e48a844e3a165bd484b882db08284e5a51b392727d54f913d4bb9b7c153b884
                        """
                    ),
                    valid: false
                ),
                Vector(
                    12,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        3e5d3c3c140ee9a1443428aa0612506da862e56b1add3a86b13f4a014b65ab0b
                        e390c5b6be0aa14caa77c0e0a9116c543f3ae0ecb927924833838993d02cde56
                        819fb5293b84b9a00ee84233c42cf993ca79a9af5dc7fb1d0074b9a9f895bf48
                        f8d9f79f5d8535748196734790ded7f5e1cff092ba949bb70756835d1ff2472c
                        82069aecb50ef4eb2078e59877ee8ebe42d90d8629580813f3ee4b9fe0896061
                        5c7b4c59acd071df543fdeb7440499ad473621dfcae3c14a2971f85e23392521
                        5ab08f7f2ee3cf70427e94be6c895cc11e2a3ba569d7a530d36e33f00cf76bb7
                        f60b4fe7349cad86f09225a5ce0092b8fa2162b3ed556a7eba89e48461d32a24
                        1c4fc7016ed77a097ffb289ed34b88bc471d35a931a75b0309021dcfde235169
                        d8b3f18de671444cc5a86acaccdaf62945fd39f71c833a58521f591c5ba04af3
                        287444d6975d128f090c1030ae4de3100094c24e262481de1ff346da67ea73c4
                        10b80758273dcbd83e127524eb93a703bb982930644297545ea36000df500e7d
                        """
                    ),
                    valid: false
                ),
                Vector(
                    13,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        135943bd12689bfe04cc1c0a8860d7c18f13b4bf0a82c334b44ada2c5e82fc32
                        b0ae99c048c94e3508f59855c53e6b42bcc041c219fd6465d21582f4f99cba4b
                        88ec1844ae5a89f3215caf458547f0d147c0fa1db67453465e593ad2bfbac8ea
                        9238d672368d32ccb681663fd8b023115c4f41345551d5f2bfd387117830323a
                        4d061fcbb6aa13f2dc0c5a317e6b7339f6cce5c543291154ed7b118fb8c55e89
                        42d0ee9acba4ec3c9106278c982a8cda67a2f3cf74eef8a37fef7a256e27ab43
                        f5b6f6a5645544bc7d766e4aeb439d255d144330fea4c10438d2b801b477da86
                        1f6f13eeaf61bf5ad0b79669dd1c795e03bb826627fc3797846005aa97555334
                        3c91deac0c777ba9e253da8f3b925abf5cbb0c317fc2ea6f8d750bdce9cf149e
                        bf623314de480daab1139f882af161750d3b74ca437df8bd7c9570c23d0d896d
                        4a70aa4e464d0a836c7bbc22306aae10058d1dfd81303dfe07b9231c651fe30e
                        0ceb328570802e30dfb5910cbb0739c6f74c6088b2ff20088b7b91fdbbe96068
                        """
                    ),
                    valid: false
                ),
                Vector(
                    14,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        62b1fd9511766e69a94d61d38e4b02f1c6b39a3c28e8e390175cd61df62001b1
                        89a0e44e7726cd8de44b0518dadd7aa360ebbffcf293c5ff749230066a63cc5e
                        393ac443e73a345d79e4b54637ab3d1625a3d1e7d3d0c5bbcedb65be1c853170
                        35cea9f73b282554f355350513a7f8564d5c2ebf93723f943d579878c89b63d2
                        5be92293538bb9d80793505b20c958da5ffde894c71c392453c506649b3891be
                        55d69c607b6e4179d5a91a332f84a44ed32767bb189fdb7145bc13f128a0790b
                        333be81288d4b52493cefb118d770aa5622a4318f5d37ba40cbea11d2433bf51
                        d10d6f0d48f856ac1a87376c6a008ad9507d64103cf2e12d4f903f9dc7bd08c1
                        c6e56a5710c01040a30575e755b8dabbdd83abbf53c9c0e53f184680a5d95526
                        252f9ec04b03ba99731ff15e07d8566366ec78d3eea0f723c6df1cc32e0f906c
                        f33b1967077f61ed045058f040746e4d414584d0c231cde7c28a108e15ccbf5e
                        89744e3ba1f7bd3ec92934101be8af0bc0705690043261e98692ef737ed78e5b
                        """
                    ),
                    valid: false
                ),
                Vector(
                    15,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        0d6c8e033994b6ecedf22c5f544f2e3b688db8b2235a00dfc8f1b2bfd1391faf
                        649be65815533d6ee94098a4382072beddc2a2f439837dc6df0c9826ec49c3c5
                        29b71e9cad2ce717fa047cebf81e0788ea71f8005a0c7ad1a8d59c27efc334c8
                        26b40c3f4ec0354633e7e6d71654509460e7d5eef7a44f4894f07e652d9d7860
                        c78ba7facd161b65e5b8c47fd3df85816ee5af4ed35c03f9bf08c2d95d56bce8
                        2954f17da0195e95558dfc49d7d545ba004afc59e8f17236cb6f0d8d7d288f8b
                        fc41122ac5e803ef855b3d02d11dd214a7f1e90617435b2840583acdee0feb14
                        5a37a8b8c9f5feef750d9a950a605b59841370a47f59a3aeaad2753f6b1ef1c4
                        327133fd59895b627b7da0dcf5f9bb7660cb9002692ab94711db9c15d3bc5fb4
                        cb0e62b36beff03bda7746a0161b4199366d3e2a3a9c7a762b6bf15ec1fa2758
                        5aa22d428e7c7ae7dfe8b8010a7df9f07a060d9115d235287ace863596e1e01f
                        bf3551d9995e5442de650953cd2951c561317d331df010d1c6fcace9f8b05145
                        """
                    ),
                    valid: false
                ),
                Vector(
                    16,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        7e13964d767f2f286807be50118481f2651e9da08d93d850bba4297890e79673
                        480d7dc10f5435b5e0e318adc9af3dd5d99e0339f9bbfe21891f2bee35b9462b
                        442ddd764fc278f77e7c17d017779888fd552537f8d7a9bee63dbddc10903c66
                        5e975cbb01cc1ddd0349afa100f325e3dad303b707f22ad2c120083e4e304eb1
                        d12abdcee41f6d1cb276f58eb09cba643444697e43a899c5bd3b1d10ac939e61
                        8db4bc12ce6d822a29c205ad748d3f632b147a7232f799c14678ebaa0124a9ec
                        16168e32df41d21fc31a2d87c3b6008b2cd90f51230e1dec00311faff09c2fc0
                        7acd78b57e39271a8912a0c5b76e3cdfd5915c6362f1559c28c95479750b72c4
                        f0b79ef5f9a25d9022051eb1d9de1ac764fe683958ca8a6980098939b473d2ba
                        58a4041ba3db8b5a6cd19b4a2212744e1e2179d6c94ddcfb770d55abe3e5d7a8
                        1032809767dda95683f1ea60054d19b61779f17346b7642a92b57da96c5d5421
                        bd77b49c0cc75e6294354e307453718335f5c1d87f5179c9fc74f0b10de00f9e
                        """
                    ),
                    valid: false
                ),
                Vector(
                    17,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        7b4bbdd6a446be7d5ff306171d91aad0f94e7996c01b12f2e402ef415b06ea24
                        83a39fc4db755f3e7667f474bfa282dfb8af30c26a561f499b506a9ac15500d8
                        b994e6ec5dd7c0b6963dea7f0bf1e5df5ede5740e41b8f71ba6ff56fea051e44
                        b441df0264d730514e3cb74e8e0ac5d4e0be7e3621be53a41a12c12d0966ce64
                        c524c16f4e1dd04dff3077b50ef54f2f4bb1da42fe79aa81d1604ef346e24321
                        a7d9355c7e3e64d83aedfdcc02038ee483d6c46fc9a2290a8d75c87ac56e04da
                        09e661df1f6adbb1ddc19087a3d7a96896cb803068c496ed93ab184d8377cb27
                        7032d627cb5f89aefc574d799445232292382d70e13234e4342825ce75dc0850
                        1878f4d3d219442cec45c5c6bcda2a70047d671aac7593c746850d8491a4fc9f
                        17ff16fda341ed97ce8fc9d3d8cfd889dd752eef198914c4dbb78646674a5c88
                        da0f6dbc3083dd5453a520a68ef79a97b580b87ddc7b7761277108eebab138b7
                        eb73fb6d73e8827f0d7b7f4411136cae3ee2f172adad6b5f3fe3acb478cf7ec2
                        """
                    ),
                    valid: false
                ),
                Vector(
                    18,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        9e374703a9e94e6d708fab0d94cba375bd294aee74b8b63ed6e0e8396c1908a0
                        284bf0b79b87189dda35b1851578b8026caaaaeebf879e0142ad1574d31f3f9b
                        de867f25f4b3cddb65a273242e08ec77698c8bd1d095f92a87f7777fb865703d
                        e7b11f92ddcf8d56a330e43e2bd575cce35aea05f7a17d6b2e7e420a7cb2f6f9
                        69076a6a96068b4611e1e2a04c17be333afa6216e7a68f9314307fe49a3faf89
                        0f64122c04df658af93e05261b537344baa336cbc0aab6ff1a73eb540eff4922
                        cdf6e0114161efee8178b5875c77f0c87ab5894d71d579f52044e13383d47478
                        29744f3d899fc2278f2ab1d946969790bf62f3d55f015a0e8c47a3ed27dce9a4
                        fae0d8523dee7eaf1703d1f2b1b5daa2bdf13a74fe6cceddab1c7e639df7883b
                        5787579af5429b358a8453a325a3ab5746190b7abeec6babc198d0c6121bc420
                        bc4192ec3cd79faccbf02a2b188d71a5fff9fff899be8101861193d2fd41d9fa
                        253ae243a6de65d25ff86de236ab674e13f5f5ebc795f95ca4415a30cd3a48e0
                        """
                    ),
                    valid: false
                ),
                Vector(
                    19,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        9d86754511daeeef9ff6b5a1828200670a1a1a9f7c60889644a24cb0664cb01f
                        ef5318237a568781c26f49cf9d0c094ae79df3baa9ea53486bd9910a57b3ffe7
                        165f9208bddfe0476a16eee73cd85fb41fd072708eb3484e295ae6dd1cfacf2d
                        63ac269e1dc6afd34d022030a85861d24d8fc73ecc5d9d6f510c2488bf00b311
                        d114f2c73f18d4244bb4ef868c2315734605f8ce5022d74200bf520cd040d899
                        dfa193367f07151ba0de412dbdcecf5cca924ae675631818a68c2b92a8a58d53
                        d168e12f84e5f1cbb087e974590689df361cb3f0243d5a3f325bdbf4456a4d59
                        91d245ff5ccf8d15c346f1f15eb8e6ae7ce4e427553982ba38005711443b4acb
                        99c595f7d3b7f465f4e3642a016b4fa5d1d4108f6fd7aeac9d12afffe7f90619
                        f56162e289a2646760c803f4246bf57bdfebe39aa7c563b8c25e68e35996a8a0
                        68fcd3e32ac4d34995cf8623e6d016c0d2ad22460f7a0e3ee8f608b027623e92
                        6c36a5b3502f38af59484b71ce68143755e1f2bcfb5b6ce7fc060fe48013a4a9
                        """
                    ),
                    valid: false
                ),
                Vector(
                    20,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5ecbd91f09531622a73bb696711c450ab91af58c953139dc81fd527875be35b8
                        ac7e377b5bdfc6f2cc502c0b6d3b1efbd5b74f2fcb49779a3c9ed716431aa0ec
                        bf349b1dee3e7285cdd3774db949d27dbed08ed18ecf12ac24f04865b7e11719
                        b9618bd77085106eb05cd994e769fe1f261f8b755d1d4702115638c060c1c5c4
                        30790250ca71bdcf10b3105dc3ed84be09ed12fe124495692b2ed841429dbe13
                        82bb513416a488fb4aa7956734ace455695a641dd99719bc2530cffd6e02bdb4
                        f8e0b391e70ab339b153653d9688f2beeb9046ea2ca41a11654978dd81552386
                        827b8dc8e35d5d401f79c3ca2bf2e1188c35b27aaf78a36e2f3c0245a3b5dd1e
                        0ab4bf60a3e5c18e883b4d8110914e08777e463932cdc5d01a4db721a27a99a3
                        c2cfb7a497609243887eb244f6fa276a0a28d53a77d28bb818706e72f9bf91eb
                        d99d3598761b3c38fb0ed0c4c5bb32831277574996fb1f46af34cf173c711fb8
                        1e0aec055dcf19a594a4cf5f667ff64166180ec8783d0e82716e57619a45f6ca
                        """
                    ),
                    valid: false
                ),
                Vector(
                    21,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        169a1d69376ce5e37f7ddb7996c66a6a0bcaefac6e41193cf6b1c15308ac9fcd
                        bb68bce602aabb18d94b458302c7f96110eddad9c61844428513f10d5b82fa8a
                        685b756bd2ae1e2c7a94da573f4bbdbcc49c965748bebbbd94fb0ee74944cd27
                        2da81ee3af6f747095d92562c0cb37eeeaeb24ccaab9bac22302c46c7846891f
                        5de1286a16a1bdf4dcf78b4f94795890ab84b5a232e5a21b74e72d5d88978588
                        97201d3db3a7f5a0c3da6eb6465975da790a8271619ecf2f8b14fe5ed986441f
                        c8c26e506f408699b8d100bb2d9dc7515c114d9845e6f29a306800307b50fb49
                        31a249f47dae58756e132684ae1ed6198f88179c5c97d3edfcf76d87931cc901
                        2b23d9efd4d2f330d549eb7b30ac7e00b67f39c8e35268df5f12f163e3f7c459
                        41fdf746a653144a3dc2fab365d527b2b270c185e020545eea07efc6baf00049
                        addcd83874787a3fc986a571c0c11a4c7232b54a438be0332589ecb598348d0a
                        1dc13fc931122cbfd8eb4d286beda183291e713ca1b872d8b831909fbc033b77
                        """
                    ),
                    valid: false
                ),
                Vector(
                    22,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5c102bb519d831ec8b3777861d8da6e59708411d6e278b264e97c0e4963b6e44
                        71175671fe27c64b00511d00fa7c8594405cdd0e8fd5c6fdc997a3f7867d5d6d
                        f13376955aa2cbe93120cbbec3f3121ec340d0c52b0b9ccc110d194dcc0154d8
                        ee0a3eb056633a1bb14593afae4c461928b2209013b7ff516c9f8b548490fc16
                        95b57361fdbb806962342652df898f297676b0a0bddc98ee4d35f2ed855205ae
                        00a3bae11bdc7dec322e69e629e7342008b6242199e5a90f550107957e2dd5e0
                        37776f3b679e479b8f3842efd6a35a32da5f20ea59ea209b3e4d9e52fef6c372
                        1fdf7caf5c8a52737b573b8e7222842c6b97623e38378d61dc46442ddd056cef
                        1e62528c7f586832a86b39f02c516b766ada35efd6a7a88567e618546ffb027c
                        a826343a9020491572b1b96ddbcc6aa3c34309a254adbf1112774b6ca0ba480f
                        4e9375185d2a12b428943c8d0aad7420857e7e9c8f364a7215b5f3f89c4b345c
                        a24ed6a4535867c7b8b5eed03e4ef02c3ad949522529c7893d4ca2d5e5cd52b9
                        """
                    ),
                    valid: false
                ),
                Vector(
                    23,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        4c8832f10a7fb51141c4f802bda680a69220ced808e5037933911b97f017ad73
                        9191d5f15514e9f42ad7adbfb62da4eef5564ed39806522fc7c7e09429fbafb7
                        f48c23bcfb6ace666fd764747e2b1bb8b3a408ad80983ca0b794a25a2ec4e967
                        b4d1f5cda3c7e708f1f90efeb068df2ab53b1ae279ae3850d8882a38ec2c9277
                        2a7a27d7411d50f768b3b99b8329339c5fb375ad513d24cf2ac0b300c4a901b4
                        86ae6606293d622fc6e76083a296d0eca5c0863301659d67714c95b48b93631e
                        7e6aa6561d8dd14c0195d382d7bb60e0511fd98b21040cac16f5788ce09671b4
                        9f7a0d9397d96969ef3edb12b957430a5325013aeb9fd73adfaf5ccf5d610e5f
                        b31d78a272583523adc899b24dabf8cf15b5c042a59fd87307914e61729eb72c
                        6c1611d4a99cb80cd43eb72fc4f5339be227d4afd682f9666468edcf8f6e7d2b
                        a57979289bc91bf8e2a5e114c7df98ff36d0e3c557917bfd9365f661fa417fc6
                        a75889f8ae639c8ca4f31d5f3d87e1f1711f7f3698f5107146cbcca4f58bd689
                        """
                    ),
                    valid: false
                ),
                Vector(
                    24,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        91cfec5f96441f0a05179b85502d8dfa2c41966cbf31694e258add869511d24f
                        1846bee404179747dd17b6e6a9524ce397fdcd078bdc93e8b4c75f56699332b8
                        ab06f3cbb868f1e6b2b410e4049cbd31c538e246c4f14f76e12bf230da74692a
                        e55bc019d24eb8cf445eded9a14d5aa2aba24592072ff3b9c801961b0c7cbf80
                        37290755879f2b5158fe133dc7023fd21ba4e21a39da7992b724ade2a5292138
                        5b6c359d9814b62b0494e5b1d436b17bf3d2fcc1e95b5f9556fcaee7d8088e80
                        8c3ba5d5a92cc1518f82ca24e9659e0435a362d4a1f1d033fecf855a3e6f05b6
                        791b2322d81f1298af5ccb4588d9a6c6d4f1a425c72f9d034f7c35d8f8103ee2
                        ca0ae7d4daee2d2929ce6f3f4ae04d8183427ea0b20f07870ac471503f5b9469
                        2ed809c5c6df9b95330baa3d13ae8a3ed21e7480f1f2a2bae1df9fec082ac154
                        276f1f142627bdbaf1abb64703c67d9761a02f88f0e18e9bffbcb7d4bed3db5b
                        ae8e6421d9c04fbc88e43a822495cb49d2d6244508f3102a732bfa4cc0bb970f
                        """
                    ),
                    valid: false
                ),
                Vector(
                    25,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        79f7076614b968d30136234124eb002100185aa41603b85530a87e56723e363e
                        866ec18b2bf7cd69750eac12aaed2f5d3cd8a174037d1b11e0fddbae8248b695
                        8047f4fb0836eacc7f63af9fe05c772b7fd84b6580f4160ab78239468aa9b763
                        8272eb3bd03135780cffe958085fe571cf872cd3e063faeac687d85c440fd8f9
                        f1b0284a4749ce22406f3d779318b0cf9820a226c54dc2387601a7b0ac8c4c75
                        79821fccb8e8caffb1c506ec3c3390b4308fa5f0d3ea4d0f596b258c4c414c47
                        f6ed143272df118d0759f707b50f4df9ccfac60f72a1eebe484bce46de29ab84
                        50f35852ff06ff860cac57caf20dc81b9f0e8c7cf31667e993c0c502a54f9128
                        7fc4d20dcd3cdae22c4fd73c957be77a065a8ff04098b6e7ae166bdb42594cdd
                        9c902e2d031d4ad421da7c4a7d89ff85aec4a05759fa207446f55408386ac9c3
                        c74a52bbd9bf73c094b7a5434dcfd3822ac554a852d3be1ceb966fa5923b917e
                        e4235aaf4624928d568d80f2155c2443c2138b0bfa5c63b7314c2073a72e7d3c
                        """
                    ),
                    valid: false
                ),
                Vector(
                    26,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        53785168755db72bcd3b7528e9ab4247f85c2425ee652334859ce25e1abdb262
                        77150db9aa3641cdacb950d8cb430b638ad16f9249f2a0db6a58d0d832e6901b
                        ecdf4e749bce08fece01d6c4ea7fe4293a66ae4ae39ceee5d0d12cc37b848193
                        9735f7a55524250a0618d39afb3645e1af91fbea02145f1431ca225f6d1c4a56
                        2fb4bfc8c59e64887370e548fd973d4c0b7fc0d8d3281ebf3054fe3584dee135
                        64a8818c6df1cd78838f4da2cbc2f447d673dead6a55b27bc8b028c8a9b212f9
                        473f361cd38e8b24be043cfd2a18b42f5b4446a71d4c74dce7b7371658c53371
                        26741eb70783512d2f91b9df8893e9f903183487353008495363e68a357108fc
                        41634830c67d69989d25b5d3b24273542ce78ca72dfda0373598e103b54962df
                        d29a823fa5c0149e9f2c2f80eadd02b2436b7872cc5f3834437d22a26717964d
                        da44cca259769bf852b378caa879a09718f36e352866f4e76346305319789d86
                        263de746f87c8789f44be6493648789fd7864c30bb089f6bf66ec669da8ccfe9
                        """
                    ),
                    valid: false
                ),
                Vector(
                    27,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        7a87067db25b9b113b66ebde982d6fb68cb5972a2354061a649fbfa6898ba6e3
                        9ed2a206ef0901a5fd2d04ac250e0b1182c0b4820a7d36cae82a17d849b6b483
                        c563192be8e3be5cded937b4a8ed348cad8b1612176f166fd64c4f9ad337494e
                        0602c6707bb9fb0d8bc98b12f4fc07dce28e1c9c3f797d1873f091d3244ff2d8
                        019f04dc5826aae36b3f146916fa1b4adff2c342c285108df07a92b2539fdbc5
                        68fb01b3110c465774bf1e7db1420fea6c2c59d9e1142a9ce2a3f14e36f30376
                        dd25ec55a66a16aa53e0410dca324de691728bd9a532e7a73d4466c45c5a3f2b
                        4cc9e79ba5965478f0519050422737703a54252da1c90e6344dad1b1f1100756
                        b421765cac73da14d84d857cf1130796bb97bacc57442ea2f25070b0bafce234
                        b86a5bc69f2ec29bee767a8afdb6e596eb2560b141fe29ecd7a111248662cbff
                        def2500b9e9c10ed4226811d99648e3a3f8ab0c9f2ef6f79fbe61d9f23cb2fe8
                        1e79043344808872e50d81d1bd1de211d431326fbcbcf5a36145f626e2ab021d
                        """
                    ),
                    valid: false
                ),
                Vector(
                    28,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        044d5b6a176c87f3b605e222bd9e2af0635396f73cd2db7560e842b28b5c956e
                        b74dd2aa46cdd9476acf3ff6edd02e0d1801a3e97f89c0611a3bed7732217ed7
                        c8fd890a8319be159dc1038b2df28997cc31edb08f64d9c5ff84e4cd63100859
                        afa5d6c54ada3d39363864e53ed16ebaa0d95df1a8af19c11b236420775bfd0c
                        1c63f25d71b08dd97a023469e84d265d17ce17caf143459f35e3d8f1801f64ba
                        8c97cdab77556c1f34ac570f1947a375f62fc6c4c3ddb04363c6455ff50717f8
                        cbdeff55087c836eca9edc79976d1f14c40b3c4c5dac0c579a64c40a26092d06
                        2e1a8c2b4fc63a03d21abcacae6a0faf274db6a1d82ffa55eb272354b7507e00
                        28eeb0bef2fadaae03b82d488ab450e1a7389de4b1f73fbe321d8de48c911868
                        9507ba3bdf6581907523222f7820b85f601cfbe6b6b29771146dae34dee3d7a7
                        bd6c78461c544c81dc1e962c7d78fe50df998de3308a4c2cfe68e3bf78083291
                        f044349bc1220a7b969e7a2e773a9bc57e359d0826d15ce8ec09ad22f03bf2c8
                        """
                    ),
                    valid: false
                ),
                Vector(
                    29,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        320e2b1791735625a7846cc56050ef8258ec4baef5e5ae8e69bebbeb4a777407
                        780a9be356687aa13c9f5c04f67044c5a5b10ffb17c9574360c697b72fd2f647
                        a33b0f55867fcbbed311bc5d76be998a92696f37e6b99f27ee448d10e0dd17ff
                        e6f5f7f07262f12a84bb8f539f63a85fbf530cfe1cd9b1be1c98da296e77bbaf
                        ad6cff34dd559e083a40ed12ff4839e7a118b8d3f1a2a884437272bd9472c56f
                        07fa8cc29f3e14d906c03622b55b0e9ccd7cf8dcfab4dc5ab2bfb158fc1667bb
                        82354c19883808dde6c72e995321413663dbd01b2fcce0f4ed1638aff672aeaf
                        2c82d37eca0dc5a4ec70c324952b71d37d08c7ef30f884c364c1c85524647010
                        aae11b6887e5f2c86aafc7a6c23432eb4c8f57e35f529eef806ad10c39a32f65
                        019a25e04252be1f795d174878cc9afcc4dcaedd73f8080dc3b812516b49a76d
                        7b6c5b2960ee44c6dd4e8ecdb0f15f999d9c457f6bca0083f38aad6a80a7af2f
                        46d89cf125e7f55c75511e4cd9d462d6c4a8c8248a03bb14a5f53987c1c9335b
                        """
                    ),
                    valid: false
                ),
                Vector(
                    30,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        08a48199ef7c23be30287fa4c8b6c63ef19365b4529f2079ec10303f8baa719a
                        f016532593336401f93b922a17a760798b11364abb463a9273936b4a0005b9ec
                        b9658630e8847c5e4ef785c44ff2ce0832c4ca25e1595a54eea621178c7dda27
                        032ffebf3dc9ee27759a0a01400e36b87249b58c854395ea5bf831c08d42b69a
                        57abbffbabea943c5d450dfaa05222f9a82062b103277ca751e99352c8561e7e
                        df01654bf57ebefd8a5a4deeafa9e2aa0055d02d73c3ce43b1c8694513e98b49
                        0ece9181e83da0fa9ae2c32e71e27dc95f6df5f5cb78d1ae297bc044b7315d2b
                        03d1df786ab0ac55022fae5c51bdefcd97efd4d5f0ccaa14c3f429d164077c23
                        320da2c47d936a0841f401eee0aa18d3677abc1970905edaa6845de62d8b5116
                        6fea8c149634c64b7e552e4304392921492d83b624d917f6da7441ec650c76d8
                        404a6851ba16cc691928b642354e91535ca5be6a636d524594abe1d532686521
                        64a0752fb6bd855ff0e2f16f073f948dfe1d687150cefccd17df8065bf1264e9
                        """
                    ),
                    valid: false
                ),
                Vector(
                    31,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        47eed8ea933bc0b1d22529cef51b0fde6c44ca18073b83165a81e417a16fc674
                        2e886ac977a37bc6dd26c8b9a45e86c424881096d34308f3d406260da35b1786
                        19cf327d920ffc891740f14882652f922d8501d9b0c0309aef765a769d985364
                        58e0a0e64b4a7b85d4403b66ece5a9778724c12d3d5701a73fa75e61d54ee7f2
                        d92595a626d7041342836b264a6ebcbdbcc30c4a74dd142d5d4b76609ca20e10
                        feb8348880f3848d72a9beeb02cbf9cc11c443ebe2a7dd786f4866e246f0b8b8
                        de911a5581637f11498e4b05b21195520ca1bfb3b08d1ac0a5bec68d4f63c2af
                        de1e31753f038954452145b6d27103d2f3e3852d4b1895e1c567557ec679bff1
                        5530638188853d4f0e48794544028d053294999a2068a81e408606373a8c7729
                        6a9cc3606c9b8a6fb7b598310371465668d1dd8c1eed0ce5a1b40058ef9b11a4
                        0e269168b5b403417c1e1a550dcfb466dee395d00b1e4d8eedbac1a01ee1653c
                        d60ef96e0b31d721a9d035d63708a5a88dd311a73c07fc03b5897c694297d9e1
                        """
                    ),
                    valid: false
                ),
                Vector(
                    32,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        6b873d87039fe496cd375aa3aa3901632a1efc96c527948f6d3f083ec041af91
                        83da0fb6d0934337be26fbf947d4fd986d2d0216f02bd994a1b2b052ea00f3d7
                        62a1516efe2b0b8c171c647c12b1d0de86f249f94462bb96ac3363e3a791fe68
                        eaf1f385e15260a391a8ba8764c411aac0f7d4f2f71a8856c04f10e5be31be75
                        8c0456a1dfa90c9f7bdb5fb03faa5bc128c81af05a56d25a2e8b0589b49823fa
                        fb775f8b846921f41f48d0cfaffc2ee5b039cb3f7f3c666bf1353ac34f77def4
                        8a33bb8eccb12b4d79bc5479836b17b47e251eb3d8f73eab0dc015d3d26bddd3
                        f2bc1433ba3e136a98f4354dee37a11c47d14ee1c3bb45b2000d4f937282eb0d
                        849c78ae16d5079472991791fefbe99d0aa47b2bcce6ed14d336acbd461dd39a
                        3cd2733352cbf120547b9fdca8418c3ad8a309989c3fa506d486d2dd07625106
                        5fd54876268c851d41cd72f28b1446c11b34043d5fe1478a63884a0b013c51c5
                        3adfa4a274a162c50d33d33bd58bb99cc978f69e0476a51577fd69678ea209d5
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
        #expect(count == 32)
    }
}
