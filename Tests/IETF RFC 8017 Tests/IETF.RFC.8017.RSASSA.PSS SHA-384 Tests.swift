import IETF_RFC_8017
import Testing

extension `IETF.RFC.8017 Tests`.Test.Unit {

    @Test
    func `Wycheproof RSASSA-PSS SHA-384 vectors with a 48-byte salt`() {
        var count = 0
        do {
            let key = IETF.RFC.`8017`.Key(
                modulus: hex(
                    """
                    00cda6fa5ca76bfe0492ec57e0a3bfff7272dc8d1e25ad1fb338aa050f02c104
                    e63133d6b5b7c4985ebbae9ac036a5b9c03074d60aec8e25baf392a0c430ff05
                    b88e948805d3dd74511d8885250a7b574215ada015c559076686e253ccc96c08
                    15b1291ee787cc3363b4f77d930eb998d7c582b24cea9ce21de9722791989863
                    a27ebc80a00de5bd2f9228775e5a4ceb054d58c9be36a054336971a13642dd95
                    10dd696aa268db3aab2299d5d88f8e562434d1427094d3df8e72d1ef69b4ed34
                    d12bac375223b2a25cf227f735f816e85e17239304769a6082154cd15899fc1e
                    aefb69b748a3e5ed24d38372597de3e4e2a27b951d6ac7db182d6809d8ff511b
                    7f
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha384, saltLength: 48)
            let vectors: [Vector] = [
                Vector(
                    1,
                    message: hex(""),
                    signature: hex(
                        """
                        0e899239050ab21c102394e6d22090f51a225112a73257413b7fbc9dc5c479aa
                        21537cbe2b126b69b7857d97c58b5425cbd67b41e8b17c37d6df0bb0d73bd468
                        103ac09a11ee5edaa42dad5080765b539921c031994cd02b367b586477ddf45a
                        280499cc31d5f2853874836c0ed0c220cd388e698d94f10d20f696030af751ba
                        9ebe44a19341a9f539ceebee0c0da6ec6333da9c7bfd44b6e48ef29bc07c43e9
                        f0d829a888b6b19dd282dbe29e93d80c46a6fd0416c912967319b5c967c85002
                        654f75ea03f5ad1e3c7e5c696c01d0bbfbfbe22d3a5ead904c8d810b655443da
                        34d76e2f71ff58401bc0d93adcd38175c94a2ae6a2b4b8066b53a9fc38fa5740
                        """
                    ),
                    valid: true
                ),
                Vector(
                    2,
                    message: hex("0000000000000000000000000000000000000000"),
                    signature: hex(
                        """
                        9b45517f6149764531b362d7c6b6261b77fc37ae0b97bc392ba27ecb9bbb0d2d
                        b931cd7118c86727202333558fcdbf84464595b31b28a526bf7df2582f40035a
                        b5e1c3896337ac20f137568a52f0b64bc544531f00791a4593ed2182b82bd713
                        66cbfb6cdc107c79fca7c3aae679e98e75b40b2034d9375ebf750b3153a97d82
                        9bfd5aa39c29246bae601c131238275503faa532f0ee75492b7d7b5b4f55d7be
                        619f269d80a3feb414aeb1f36487b0e46b870d4756f98cfa50d6834a7cdcb238
                        90821416cf0c8e82f688aa8e46ef8e3179e5ecd3cf157a8caaa70b0f40742947
                        46e41b906d0ce85e6f2485cacb71bd63bb365eed5e91c9af4589d74b3f9487c6
                        """
                    ),
                    valid: true
                ),
                Vector(
                    3,
                    message: hex("54657374"),
                    signature: hex(
                        """
                        1ad8f3e3e3327398960ed19275c2cdf187001516a6116b7ba2ce301ac4952f1d
                        180e08731eeb14e5e94d49ec6c79a31cae6d256e32f01980cdbfcb34feeda260
                        048c371358cbb70a73b5da7aa245a83372d543383a0eeb58e7602144f70e7858
                        dcfd04592b2bfc5b83ed58170bf692d00e546d8a734a726df499816d6e2829fc
                        7028850a2732a1261f2b8448b3020d29b27ed1fab22c932ddf85ea7ca9bab730
                        653cd59505e0bfc1344a46e6f9dfe6e68f98ae2cad303367f598b8845801c8b2
                        74117d28f8393504b7a32c9ffc64bd42c2759f64157c3f8033e67e5285e94ff9
                        92692424869ed0d24a9d003670532002da0c2f9df524b1bc3b23b9a78f5b53ef
                        """
                    ),
                    valid: true
                ),
                Vector(
                    4,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        9bc2fc58e6db83a04d327571189b835a63df65aa3a41918aebd7f97c069cd499
                        978370e4a4e46b1c27165b51f703beb3beb1c0a3a83ed6613dc840b58612a996
                        dee3a10e1907bbceb5960e4f7a0fa9cce69a3ac34cbbf10b404b685763ae3fba
                        fb42f125a060626e1136742d4ccdb469b3a6b58fbb4cacd3f5fe88da8838e2d2
                        645d11618067edc8eb6bf6f96e1055122cff85c423d113cb4e9e1303c268dd5c
                        eca5a201bc17d582a84ffc14f7f5e654a25a89486d54991f85bd24a6112849f3
                        8ccff768d1ca3c44e3e6e6a23e177426d26bb1173cba60a7938bde64b02432db
                        83fab73c3fd4f10578f826ac3cea04172aaf43d60455c2632ae06c7665ef4537
                        """
                    ),
                    valid: true
                ),
                Vector(
                    5,
                    message: hex("4d657373616765"),
                    signature: hex(
                        """
                        bdb7c473f439b9b67e0e0ea245958d20c5b0270a0440d1de803c45c23822a09a
                        b49a95394f9709d6ac70395a5438710c5881e645edfeeda27e2bb513382fbc86
                        348656126f039eda65a2f593fb911ecb93389f6127ccb7b4048afeffdbeb07f4
                        6a97e32c8d284947e115d266574551b557501374c9e47b93c3a0e7ac3920e493
                        6a9565a3354086a4849b256aeeff26a7c047c8e8e98562a9c466eeb05118de32
                        17f37b7199c6f332f69fd6d4b4ea4b50f158e591aaa45c2690c1692f84f82dae
                        5d8dc546fe6f0243f69068397cafbe13966fc5b291b153701088fc1185beedbf
                        5c60f088b277ef86f9e3b7c0c7e0faefefd7ee554a6f656111a8d67f9af8d063
                        """
                    ),
                    valid: true
                ),
                Vector(
                    6,
                    message: hex("61"),
                    signature: hex(
                        """
                        405b3418499192edb469565e94c668980e9fbc718b11159bb4d884a403bb0177
                        327633b2fa70a3bd127abafbc2efbea5504235592eb508452a11fe94eaf795af
                        6f8456e2dea9036c0a4ae2e89f26076b862d74346ae04cc6e88b002ace3cbb5c
                        0b28830bb437cf8d91dbe337d3c3e17b510f4c8a2c1d02042a7b03142b2e3fa1
                        d1b03a2945ea1694974d081688d865e685278d3ea017d7c638d69b32b4acb8bf
                        90fb0cc86156245826b1353c927db0847d775b710998535a64c8a4b1e805a783
                        733cb6fe31a0ac9087c2fcd157fa81a68b2f867a35d61d42f068197dfb137f59
                        5e0e2ee1edcf27740ce4a2d56dce68ae1344fca8b2fe29c80a9fdbfd5233449a
                        """
                    ),
                    valid: true
                ),
                Vector(
                    7,
                    message: hex("e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
                    signature: hex(
                        """
                        6bbc592d5c40c195e4191e0c02dea65d2cd261e6ded89907cd373eef029aae02
                        9ea71f2a2b7d4513939a309c1db2dc8453e1902aae4e65c3d00b112931873b73
                        ebb0cc6c2d8a6a7fbdd4185372423618f4b83a796d6585e1583f37bacd83626e
                        8f1d86f0147fcaa051642f04558a39d1c7d7fd62f33eb6c43a1009ea4e15863d
                        4c2366c6448b8e47046ee72d99173b5554a1c728e9503ec4c4a196e0f05ba891
                        bf92cb4535d65882a58f6dc7b5270fe78140d9fd1e849f9f7e591169d0e032db
                        c713931de5b4bebf54a16649b47fa4742f9d60c1f800f53fdb7e2c88c9a14d15
                        14c781b22a865bae5090ae3d73360567b15e51b3325e94183e253203fa367089
                        """
                    ),
                    valid: true
                ),
                Vector(
                    8,
                    message: hex("31373530353531383135"),
                    signature: hex(
                        """
                        8bb2f8775cef8652a9bd5f287327a971f4a705a913dc7eb7d80ae418679270a8
                        ebfb4a3ec56b575cd9800d238f7d04009b1f27ba522f11b21d1f92e6d94cd754
                        9a7bf9463d4c15fed8277b4c1c63235e91ac7ab45c8c7efe85802fbf6db3ec4b
                        32fef606bd43f4411cfa272e321c580c976b0b9f996cc874450d0e8dd8d4ba1f
                        f71478816b313d86266d21a621d35babd3f970bff8117c6ea6d1922b5bb6f0b0
                        928d0fcfd42e5066ccd8932c85dc3e674bad74b31ce69eda6037f4a0df98c882
                        613fc12da9bfe29e22b4deddb87deae2b7d8c7ca42f14c746521da7c6171f20b
                        091e5ffa2493ff9ecf3e4e30c188778b285bf1f2d4b10c537e371ef91f282520
                        """
                    ),
                    valid: true
                ),
                Vector(
                    9,
                    message: hex("3130333633303731"),
                    signature: hex(
                        """
                        71ee3cb4d03d59e51a043a226a4ee748f8d18fdcc0ecca2b1ec2dc06dfb1c733
                        cfc6872a4e821d4ffe2bff7c1d774dd92f9e68d5d51ad20caa1190cd2c961f97
                        d9d436ca7c7d86673b819c03ee5cc8a8a9f0e751df0fdd4c44d936eea42ec38d
                        f87bb675f7bc49bb70c7aa18784f8e5b8820390ac721c92bbb749e5964b86e73
                        d834c073b9ad28642755effb33d78cf6240a777819574e4ee97d3b396674feae
                        fcb1a67a3ec78aef914e51fc75014ed84441de04fc8f14a3a72c6bb03343b268
                        8594aa53566fd55f993cb761d5d6dbdfb6c44381c72e4bec68ebacf9a5a49044
                        e9796aba31bc1e45592b810f729abe30795fe5573ea654b3823a7b000d616382
                        """
                    ),
                    valid: true
                ),
                Vector(
                    10,
                    message: hex("32333632343231333231"),
                    signature: hex(
                        """
                        bc3a0af4e86072ce7cc60fa295e227fd124677b036eb6698c578db7eabe7623c
                        9c0c8cade95a39fa6a446a62767f16b2f00618615e5868d6235d2aea6cd89d20
                        2edf3b81a1acf688556944656fe15500039726cb799ee907cb9fee429caf734c
                        a515e79e50543decd6e06737934f402cb8c6bde0d6c52886bc40f7e13394e179
                        aa82bfd61de5ef71d2c5b98507d7ecbe6857d84861d3ff0166efbeb3f3859976
                        7de29002d34afdda00fd4e166e14a62e24efdf706795800178f075ade2485606
                        15cd4523672af092373dd3aa9e146cf4df09108d9954acf11f97eb414c801855
                        4cf3749aebd652fd0620b1bb385a12d9845dc77ad577c025f32501284827ab66
                        """
                    ),
                    valid: true
                ),
                Vector(
                    11,
                    message: hex("34353838303134363536"),
                    signature: hex(
                        """
                        5590b1979756b7743e70ed479ee9d344848d17b1293a9569596c727adf2f507c
                        701415a368f5e4ec25e4e90fdc0bc8df31e782ac749137ab62171fff56805585
                        c79d352b3712e72e86b337572239ce0feedebce28390dd52d51271bca8363dcc
                        b7e6318a18d93cc1664bfdb59b3996f0f03721a4a53139ccae1f7a11dc97e699
                        f64a58db75f013eab501a330b58ea4fa3986a4c6f01f718a88125ed9cd7114e2
                        d62cef8072e6fec67089e45034f72e2ace44814019a3c18daf00d2f0c2b23f7b
                        8f0712ecdb28d7f3dcff372917d1b2ec6ffa75fe6acfa563119f483d23c7d525
                        f65643d88568d3795eda41405d6d6fdd669d3227b04aec5be6497dba3c47324e
                        """
                    ),
                    valid: true
                ),
                Vector(
                    12,
                    message: hex("32313436363035363432"),
                    signature: hex(
                        """
                        43262534884f553a3ef1862dd03bce94dc59e1bf8df1aa83100c5892ddbb1777
                        542b71d1d3114c3caf86512876d3beba35d832ce5f98d5f6158f7a0ff6edcca4
                        7f18397a66ac597550829ca7372efb4116eab1af790d0beee54d065050648ad0
                        6823d628f61528621dd584bc29fa7a0190a54b73b2b42ea40490c272066b7392
                        531d047a68b9a38caaa85707cc563b04a6864d16d324d651d00782392a9d9f90
                        125755e76a9d6e20f906f7bffbca92978f1b8b0db1d8100f27b7c82620fda2f8
                        384cfbcc71a8f499b85873de23c13846f2981c07a4248196c6572f7d3f9e3a64
                        cf06880133334294600f35a0d824cf4e08008da7cbb8e41ee791fb23fdcae0fa
                        """
                    ),
                    valid: true
                ),
                Vector(
                    13,
                    message: hex("333335333030383230"),
                    signature: hex(
                        """
                        9c225901446e32b8e4d4cefa95225088cce82fa7a5c1966e342e3ae3f9d9011a
                        88c47878fc78cf58d592735c57fa58d015d2cbff3da6b8cab51fa70bd0bd15fc
                        9f2f9e99b0fb77f2c02d4379a3a634bb93856cc5e7c8e17c314efaed43fd858a
                        7791bd4b447e1e1af25ddcc0d5a9ea16732164195105feb1da479cbe87bb794c
                        e399b3dea473accab0a12dd437815908061fdce81dbab01e8e7b7c1c137bb48d
                        dca41ec66b3cfb1d8f171848e1983376435e47c0db8935f117accbd1c8a78d83
                        e51998e4a6818d7dba13ea3c9c7c67919e8f8919e87153af2413c8af0f6776e5
                        665a92fc22a614f65d0e6b95470fa3a88a68327d3a24f1c001d1081689161a9f
                        """
                    ),
                    valid: true
                ),
                Vector(
                    14,
                    message: hex("36333936363033363331"),
                    signature: hex(
                        """
                        368e96a72cd483dfd5b2bdadb2f7f37e22a1b43c7616e74b1e4f068addcb2bb7
                        e0a56e00ca749bcf1f10faef7c8b23ba1804b1b6a667910d3f33b4d2e9a92993
                        376db14f1d1719da419099f581afdad281ac965d88a96ecdcba7693cbd6e39f9
                        c07acf722c13d7392ff5aa6cd1732e3f129a0c6d4ccf1ed3b2ece1f3e226c6e7
                        3667f024c96db7bfb91f237ba825d6e42774c0dc1316873512c7978da8a613cf
                        c78fc76e0422b2578759aaac7a5f37142b312834291921898c913ba5856d916d
                        0b9906e17c452e24902f1382dff37a461edf8556168e21593ec448f5e0715e6f
                        04d553faca93e3566245d73d907e82e8332cd48c842b49208e9403bf49bbc464
                        """
                    ),
                    valid: true
                ),
                Vector(
                    15,
                    message: hex("33333931363630373935"),
                    signature: hex(
                        """
                        7ce56f2efc96f000cfd0807363f2e399bb2f2a3a925819ab22e36bce5cb5921b
                        9781c4175f4d719aa29b7feebb6a627ba02936795216966df6964a349b36f2f2
                        e5cde1715ed664d9c8f51fd5bafd83f64471f88156495d5158cb9132f53a012d
                        0c397ef0f8bcd3cc7fcc4201cc38dece4f6af65db29b2dd5d1bd164483b40ce3
                        bfd64100b509cd76ad28093c06c3827abd89c6767a3e5a89d7614f658aa2ee7f
                        b46ee59e5a77259c944e1ad9ff7091e193753c377557cf9d40d100ce0565a0d1
                        d9cd140698bdd1df4d92e60ceed46433834f571b9eec29326fe2b1aa40412641
                        9303d07cfee4f3e7fbecb215b94ae451daf9fb3c02c4c999e68996199ac11ccb
                        """
                    ),
                    valid: true
                ),
                Vector(
                    16,
                    message: hex("31343436393735393634"),
                    signature: hex(
                        """
                        c4b28c9fb75f97072b203df5691dbc2df7b592feeefc99e43147f8e36c3242fe
                        8bb4dc4bce262d5745d11cd9d8140f3a4932242d3010855976ae263e83c3553a
                        01be14a6dda43440ef5751577c31d3baf24ec4d0794f5d94536c3b5ca6bcf3e4
                        ec6a536765a5b8b0699328b3d78f3ee81ef581c6f665e8859152080a1836b3a0
                        41af03454353451773e3fddb994512cb3991f4fc773acb7a9c9807fbd2d811b6
                        554246666b5bf02dcd0cd4bd715708c3b3eeee37f4f3ae34bdd9b6f314c5b194
                        3794f6f79144802ff8467519e82923c3bbb8d5d41ff7b0eb3bc4b6020d19ca95
                        3248a25b5ee3fc68ffb48a18e6d482f2896d6767c31cb94c9c4190f41e3b1a67
                        """
                    ),
                    valid: true
                ),
                Vector(
                    94,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        243c6bba129527fcd13b07b335a5203cb3d54965f0ff9ff6bcb24d9b410f360a
                        bb6ac198d434da1e8071b18920540af6ee6ba3107557cb8c01ac00dd929c201b
                        62f89401131d3db209e8c238a9458f160d966343afe088a2e35d034d91992505
                        326ddf2d882cb1b26791fa13fd8756ff55efbb3ae800da65a7cf78ad88bce6a8
                        3c3f42de3da0738e0cb18ac979ef11d798e73b5e8a49dcf88a112115e319750a
                        c828287b1e500512c0997fe094aa0309671291b0767cceab19340d2ba225887c
                        afb8f4a772ffa82222228c220bf8a6e1f4ea44ffaeab73315e880a4696a7d11c
                        763e4b9d6c71aca3aecc27bde372c444071c3df971e2b22f9e7c937d57ae6ad5
                        """
                    ),
                    valid: false
                ),
                Vector(
                    95,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        7c0f2dd6a8193ab8a1c8c1c19f414f7565c26ce261a63d584be5acba8b63083a
                        10dccefbeb312e961d1acc422bf75c4cea57a75dbb8eec33ba38709668fff61e
                        8f9a8d37e8593c9931fb2271a5dfa168828d71268bd446f65e5abb7643a58ea6
                        ce97c464bacd035c183c374e61be750420cc1446a4f7ad509f82833d1bc2d44d
                        b57be7b632db3fd009145d02341de6b4bb89b7dcf42a225db864c3224cb78e04
                        87ef53f16f5c69b27d0a49f7d76c197be58306435879915d856b548ecf6c3666
                        6007f8032c4670096afe9c08fa760d49247db1cc0c91404ef2a4a90416ea67a1
                        1405ad3b1fc85a380b676d27106371f9dc98a4977c7de40c2238a9adee94b5fe
                        """
                    ),
                    valid: false
                ),
                Vector(
                    96,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        9c93f785b188cd2b0fdffda97a0f4ae789b70b37821c5d1dae0715be17065760
                        7d3d7cde3c79e615eef1d7af141a748533647339e9ade4b72d22f511de414e81
                        2821eacb905a4a33cdb37bfa89f6435145f91411359db90202fb64734f5331f2
                        dd2494ccc57f39f990ffebbc7b3c963e3b3065d7c4ac077ee2da7adc4bee6f7c
                        1a41df59da99d857d299fe13b862756dfc886a043fb958bc601329853b4501ef
                        cee5ca32f6dc71b0b29982a7485bb8e82f4e8e3a7dd28c27fed9a245f4ba1161
                        4a4f3410397617d6760ae52a4cd6cf7f9e382ff05752d1681649e86d19cbf231
                        f3ce7060890a3be4dc9d8e63087934f94aea8d2bb0c6ed60571136496886de10
                        """
                    ),
                    valid: false
                ),
                Vector(
                    97,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        ab1d4b1e95f86f2b811dadb25be46ce606ce2cd30a071cbe4ffa444ba4e14ec5
                        e7dbf43295dd6885c23cd7d41a4e58e2cb3081f2e5a4ace4ffa65f1eeaf9abaa
                        4b61b584292e8e05ec9efaa37464f24cd9ee40df12afb8803bc718a848754205
                        3597a13144193b614abdd81b10051fb32b3563cbf48eeebff04a250fbc7b298d
                        758f227a029859a1dc94baf2ffb7816b8d866c09af2fe6d0c81d185f17eae782
                        764302f4d14e3a0df7e67264d1768d03dc6e4a75e6c005ea8028f91b130fc17c
                        379bd73e3337b4bad49daecfea91defec4937ae51e808f042ff44792c7d292a4
                        37d7ae8b19b3b0ce2ab48df3f5ee7e79cdebd4185dbeb8cc6a9d9c5c39a6bc9d
                        """
                    ),
                    valid: false
                ),
                Vector(
                    98,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        275b90afd0379b1f3b50b60f8868deb782fce381bdd8b76518b735f4e2f4fac9
                        7d1ce31ddd3bb91e1ffb6ed5b227edf27ec5fe8532687c4907586fc2cecf4747
                        9bb63b33e2d1c421c7032e36e5e5a811d4c69c57da6410c8ff8d7cac0a2d61db
                        2dd69a71370ea7269d23599e1bcefb90727f275e5114444c5c450a58a60a35b3
                        8661a78221f3eda1dd726267251a259423da8a586448678dd64c786a4aebf9b6
                        102327ba5194fc42842f502b96d14b812667662b8af57fbe85fa53be328fda78
                        40f733d491672ed28564ce713571834b675c6e13c5771cbd69ac5af59cb5412c
                        fe0d609e69901d4ff530675bdaa288cb1272e9377d70543ba2e27875237ffca0
                        """
                    ),
                    valid: false
                ),
                Vector(
                    99,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        69a1af712699465ff84ed85dbb35323df339f7627310b2b3cf2b8b9fd4fa5cb0
                        f536680d7bf905347a642c1960c3e17495770bf939b7b3d426ed2209b5e47a60
                        29af076a8e95f9a7fc959041d2e221d433f3836e37b6075a8388a2a6aed17855
                        28cc79348d4dead276988f7f49d827c0ebbbfe7aae9d946f16c7a3598da58771
                        0a8d9fc72ca537534959c76a35c91ea90989dd0fce6bbb0d0f8c439188e51e0c
                        82debfab4ac1dd7df3c3e48627039a9d3829a7f08432da36b6ca6d9ba0f9a15f
                        6a61afa09c1ad305c3182e0a88e128192d8d064af7037950574cfd21b1ddb5f5
                        62ceecefed4e62c6d12f82135aab2c0a6dba9a181945f56943b4a81faa42fff0
                        """
                    ),
                    valid: false
                ),
                Vector(
                    100,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        370e3c05d706312a8aad07b7615d221a18fdafa4c15a7acb236fac8c0f1e8fb4
                        4fea421763abced0949a1eaddb178cc583073882d5243d2ddbe40a6ce61bf895
                        8e8c631202f120f5ed34c92a7a69abd17e3e54ab7d28f8efb43b845159f9c4be
                        0632cc35d7ca7dd3e4b15da1a89cb60f7b03c70dd898dd7d3a8b4404e6f28e79
                        41a720eb7db514cf1e6f4f81b8a9a3e25deae08877dfeafd9fb00fdc984b902f
                        62e8ad7b5159858aab2351f94e3f0664d0624d10990d3778ae2182de43bfc128
                        1e0188c48c4c84a4c7ddea5866e2bdd0d92ed0f9aa828d975b1373e3512d3d95
                        994dc3da81ca4ba5aa657fa13ca3ce3c3ed836a3be2f9770977b854b518de76c
                        """
                    ),
                    valid: false
                ),
                Vector(
                    101,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        8c8001352b612c2a8ce94e15aabcf7e077a4135a6cb9f128870ce3f7ed11b74d
                        f002a93e9c7929b504f9c33d6bb1c8193dfaab4a808057380c3a142cdad87629
                        0bd68472ab37133d50d3805b6037c855d145d75151c42b6fe5121ccb44c7a624
                        e897b298694566698f49289ae0ea09795450ab9d17dd30170b27fa65d54ca4a0
                        7835b3d772dc27ca21e8049dc5751522530169aed63009013091fa7621583d64
                        87029c45eaffcf0c9e7e9fea1cee27da0f623b3e4cb8f73db62ef1a818244a4d
                        00165e4328cb2b1af117eb8daa5cd808fe06e6e2058b7db69569e7db51b07238
                        1fa6acb7683e4ad9164b2e29bb3c72e99e0f585787a77c69f8a58084eec664e9
                        """
                    ),
                    valid: false
                ),
                Vector(
                    102,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5bec85b7d892bd8bf5452d477c53eab4c930828493ee9092e4abf42f90558041
                        3a6ad458f82e78a839a47016b2c6131899abffa563f54d49b07c3f56ba5e4975
                        d216be7a591c6466e472ae46edf2a15c72b649f7089f4f1147cdfbdd1334b073
                        03320a95c6bf8426cb9e6452d3f8695b4e376058db6805a7ad304462ede8d895
                        43a5360749e83ff7cdaa6379941d28a44a60bc36353cf8ed7cf1e3db091d1363
                        72d489602ebb1c4a41a6a15663a809e2fd3905a6e62f49a4df64594e0b13737d
                        e6c7e38bc16b349c9a71fa9d8c519b6aed9cbad2984e13a0d75a6d24854823e6
                        c8d64d891cbd64cfbbbab9157f4a015bcf9b6bd1465e5badfc462e51fdaaf698
                        """
                    ),
                    valid: false
                ),
                Vector(
                    103,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        715e5da4bac91cd3bcb85f2c017bf98d232f8ccc0bd01673ae81066f83e3c852
                        204dc7c203c24c3b3ca2b15e570698c842377ee04ecea3d983e3f416a74497ee
                        7d67d6bbfc2a4f41c49db3d8bb7463a1db38742823dc24a17813223c11ce540c
                        c2a87aaa80b9a6b23d0d4d86bc6820e914100f9a01936403c410fb1be5f2cd91
                        08504f3e9f9c79bbef1a925b0235e2043e89b6b602d9b1b1f9e4447d2adcba61
                        8d8ee5a01069e15023af60f8627227fd81c6fd708636a3fd36b5d5969d9a505f
                        d8e0bbc4e143748dfb2b815d7c66a3945d4ebe4c1c91ba3609ac3bcb1fa2d6d0
                        0af4a060139e1ed0439bc1bebadc2c5a21daf8b7e951b67cab8024fa17e5b8af
                        """
                    ),
                    valid: false
                ),
                Vector(
                    104,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        84f7ce7fd2dea710a2513ec4e326642eb8a467a4d94d2c35c50edb9623026ad4
                        0382b25a983d95bf6fcb8c13310deb1059f20f8fa8131480dd721842de05baeb
                        43ef689225837acea2af91d66814be312fe0b0408fe1e4268c79092e6c1e45b5
                        f9aa44615c0763bc76bf84272b8870259b2eb0660d841d6c45e11bcd521dccd7
                        db749b440aab67d831ddbcc228aec2e80f173e798fc413c2bb980cf520e878ae
                        4a1be675d187a799bb9aba6cd485aba6c0994ca0868116b12b192bb4f1b037b1
                        b255669b9dc3bd885d2ea2752ec2839d2a09005083c5256ccb29bbee416a05f8
                        d0128f27e018a943b52fc4890989ad18079ca24eeb22bcc7535167ccccf1037e
                        """
                    ),
                    valid: false
                ),
                Vector(
                    105,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        3f9e300715f310210801eacf20bd6a6ddd4eb1ee80eac0fa1047a69d63e6e15b
                        607918ac25de75d2e21a34cd6259c6a2d4484ddf130338a94290df40124628d2
                        24bd34255ca5ac22834cdcf64ee92be05dc23ffd19ce95755321e90dfd029f7c
                        0a4d1601b0eb0f8f8a9dd5223ab597bf74629dd571613a792008f23dfb8d99dd
                        efd3b753923a219986491cefc2a72ccefe6277d9c99bda215298f5e531217356
                        38866006808c744e99c35f79f2f35a56d07b8923fb558839d71604ea80bf98ab
                        11bf2e6f945cdff4504832c80c4401f573d41d2d5d0912aa182c8b1dd96f4aaf
                        4347397d2ccc0f9f63c75d8229f72812c440d7e9c3d09f134eaf9d3ec47f0e66
                        """
                    ),
                    valid: false
                ),
                Vector(
                    108,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        0311df808b08ed6a5f1190d36f8932e2db1cbc5194005dcba53a8bebb8798914
                        265d1c3b8bdca66b1212ab8f9957a9e333eed8ab4e7d0674b62a4c33af819f09
                        b7d1e7aebbd694a7ee3fda8a920d6041e7df7f1eb223d9beb468293eb335e2a2
                        607e24b8837b62d41391d159b09b5c34ba92cc74c843c7b1516b504e5612d619
                        f3207088c56c0eb40a2b28accaf7e7059cea8c70bec8ed59421e42df6551e3ff
                        309ad4a2236ea2874fbd89ae683f113a1b4c8682d59bfdd77387cdd4ea3d2895
                        b70706bf1af0d08dc1cb76657477c06eb1a3ab6600e62380714abb292334e599
                        50003c56f01057a6681d3543783db2765440c5c2f44634728217f1a10902010a
                        """
                    ),
                    valid: false
                ),
                Vector(
                    109,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        303c8abab7cbd142595120a922bca04b9fe346d11865aa1d5d6eac6f2bc024a6
                        577ef941d4fc4403132c5126c6dcc2cf9eeda27b58d2028db2cea33efb529bd1
                        4a216d48057d4aa194706a5adb7d9e6181b53416ae1a0f24b4095008716ea489
                        5bae467ae807a1acec2726f2245e9b394bc3e3e93c550dd4c15575309288bc11
                        a07a2a19cb2fc5a22e08137d9ccd3182ea7595f5bc062691e885e318ed592d98
                        c7b7ee6a33b8a02cb2cb45b6a9274659ede5c4bac5fbcd306b8f3131dbbead9f
                        c3c1741d3976b5dc62ca36217366f68ccd0e1fd2aac6554a2f08eed1d21dbce2
                        99a96dbc6712a35e542c9882d554684dcd781d5aa674e546498293e670ccc278
                        """
                    ),
                    valid: false
                ),
                Vector(
                    110,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        7d083d8dfd9d7f9c025ac87bcce1d412cae312c62d553bffd242478fb79fd022
                        9b5dc05cbbd13b30b96c5592afb54048a95297c9fc2a09a1a4522f557c8eeaab
                        6e83963b2ef5c8e2f0f313c03794b03d55d99f6b5f520f1b9b8f9a314358dd93
                        770ebe3e21e3a1e322dfd4ebbf59ea6248866ebf903db73e8a7242a6397ba78a
                        07c81b8e5b53b1b6ada9a57aa58bb92903fd4e6fa3bb4a1e363e11baae93fac4
                        76ed803116d9c273cb818583b8f4429b752d12bd46ff2aefdc62097ac7a34f66
                        188f69ae4352446f2071959fc9929417db398b653996fafe5e9efb656d68f971
                        fbb37b1b9923d7b9b2853abf02a4b007c77466c0975eb959082c2955cd0f2ccd
                        """
                    ),
                    valid: false
                ),
                Vector(
                    111,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        baa84bc0a1538d73ed27536fd361376cd460746fc3cee0ac5e1b2e974387e6f7
                        77f078db4416a6daf8830b996c732f1e2d4bf0e3ccc8b997244ef6df1f63b3aa
                        e80bdef214a5d84400ec4220f370af9ccb3a8a4ad64a72bc1a805aff670f0fe8
                        e19f572b3ac3783e0b6801a303cb79d5333699557e3e0caca2065607a65be018
                        04687b9857eed93c9cb0a53d4faa367de9760c67db81e3192551c9adc3b10460
                        0e6962aa2ddb2c710128571c107afb9e59f20ef608adbd255f65cc0914681443
                        c90c5c08a8d5dfe58929e213c0e8f98c58a8bcdddb6abdbb8b92a89dd6257859
                        7c273df393b5ac640b2ea04a52639e4bc0741fff484358114672b517d2e5cbd9
                        """
                    ),
                    valid: false
                ),
                Vector(
                    112,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        7a77bf1e514d7c9de864ef64c8588423f459a175e5354de858e19d5cbd709796
                        ffad275a9732aa534ad47b894ec153493bce8a5190eb833e280a528c5a5d5de8
                        c404679bd0f86d2ce05ad18f04216bce377e4cf0ae7c5e2c8d4325ee4a77c4ff
                        dc38afd2098a57f990ff041bfb5d7dd67511f65c8881f3f04808892fab013fa9
                        baa1052a0b8b590c75b527a51b111d9a00a91782c99c49ddfbbde18d30188fcd
                        44f5cfa151e52abe554ec10cdde25513ec88dab34d84c4835767771ff3a05f26
                        a432a7e492e5d8b1de786bfee65f58a7e876347c89e98076eb301860080dbd59
                        4b33ca37d581c8a9437bb1acb2ea069edbd8cddbfe74ebe917a54d56a475d441
                        """
                    ),
                    valid: false
                ),
                Vector(
                    113,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        953ede0dc0c366449743e174aa784c771248b73c0cbc759c05d555e43ea910dd
                        9b146878c44f6e373a0a660b9e2da39d4c52913f3ecb43f946bf7cd99d37f89f
                        b81fda7016442978b76bf11ef753b60f012be9fc54fa2c387d42bb9bf07505a8
                        d09e907c38e869306a7d37aea9418a572883c1534226f0f9975cacd420eb78ed
                        e74905c9406f7095d3aaf6a8ea0e1a7fbb423ba69a48db73821cfab6bd2686cb
                        149250eb0ff1ec0ea53c21dc5726bbb2d59d1e112333d95c93660cdbffd62f95
                        632c89aba586f51efa48f4a9c0cb41b8fb8f5ffdc6532bf3906cea8b99f626d8
                        de70034d5330bfa09d8afd66a190381ce7054acb0a7ade59347301c4045ce278
                        """
                    ),
                    valid: false
                ),
                Vector(
                    114,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        6e09140d55ac86a88eb1a85aee1e4f40dee345cb8db9477d2a3e2b4f8e326015
                        977f78482eabde5c4cd425fedbd9ffb8a766b4be517e4461b04e855cb44562a9
                        b1db0887c94ee4e83b61914c03285eed9d95794652ed3e27b447f56e9473e3b2
                        13622999eff62579de1f37004d41a4a21faef617282d8ea5fb50c7c365581849
                        344ffff8d09e991500a1c4f34614983915ec1aaac5e4023874607d915b8ddf2a
                        031a0d4185ac1d7049d4e69a7fcb342e3c4bb692a05353b6b3bbb1513093be70
                        fca24ea14cd1de23b77ec6aa0651ed53c979a313495da07e3fb436aeb8e0dc33
                        a85c573e94f5bafe0683c40f7389c29189b9b57977ed37cbd081fafd3ddabb76
                        """
                    ),
                    valid: false
                ),
                Vector(
                    115,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        b58a3cb33eaa7bed71644f42554cada409f38391e98244cdd24adb194233e011
                        72f0688f4c54e3dd05e88ae0c6cb4c872c4e0af02e50f4d37065d6f2ad4015ee
                        4eb6411e7e4944c957f5293739bfd441564ce9dc42a9a51bdfe08d66541e9e84
                        ec9acb65dd2cfefa2840e6908d184bd4d0fddccf04be21cce769108d48ce6a90
                        7af301af4ae5b9bada8554dcb961e8c069cc7a843c91292de9a0791f3c558b0f
                        84006d29c6cc19ae8ea43021400a8959f6c5e217a70eb76fd159cb7f6525d884
                        a42ec2e60248d0c5000afe787493796232b4459ebc421c042d247edbd9084688
                        05e359dcb357518b305a15763004ca22c3790016dc011c3cdb3d270a723ba44d
                        """
                    ),
                    valid: false
                ),
                Vector(
                    116,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        6113097e7310803dc1ab5c48b0b45f11816792c43c01b57be7d6d6f6c3f754ee
                        49bbe8b18650af6f2221d428f3a1a6d4eab3bcc8775964acd3baac5bdee98314
                        4aa80d8c92cc725a78e31b212bd211ebd6dab9594421dc02577761a99668ac87
                        a34b733dfa7dd5467a9c43fa1b487f2e2fc57edd744ee291520f6e76c7d4a3c4
                        e986e7659ecbd675bae3f5e8f867af4071060189f8e877a52021f2014e93e560
                        c3ed8cd89466cde155a39257303ceca3ea708e14e4591cb369c1005742fdf8d9
                        13f2f0b166689aeb1ac3d2780cd4bc5b8dd33b8a86379707dde29699eace7136
                        c164f5ad0645d16ba93c729fa65713318c337d079d56b23b5fd3333aa0dcaf5e
                        """
                    ),
                    valid: false
                ),
                Vector(
                    117,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5d1f4fd892a565b46ed9de8894b7035bde92986a587d02c430453e25e0e326b6
                        fffbad076fd81c0dc9d9bc4d87743cdb5cca6614b45df9d1b86be946aaf94db1
                        262e8ff0b735b05109f2fe40764c2f94232d22d08a06dd7902e09f7e4f71304f
                        3a8d9fe9c9cc655588cf4dd994759479bfb3d5fc3e3e12bcd14017a1957b2604
                        ed09c7098f12bf873576945a0891eb01404cd138aaa17a8407d7b83f754c7c07
                        168f34d3ea1c0d3728c77c48146540907409eb9cc3590868d1d3698b8ed10635
                        58b1fecc5173ea717c6b84863682f715fc100dc37bbcfe956e09bfad6d79035d
                        be1ede50ce6e002ee07e97c465b198d38c8905d8af135db180d794b9e43535c0
                        """
                    ),
                    valid: false
                ),
                Vector(
                    118,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        cae4073ac306a297dbe64f6d0b343c9d580754f82e27343ce6e0f7520a0e25b9
                        8a1c504322598c81768fe9a99f954352c39cfff7041e31011ef4fb3d9c1012f8
                        cb74211cdff6d76d0542541df77e2fbdb415e2b47e6717f8d9094d004a69e728
                        3da092c351e20f7397aa2e1409c076672ce6920a347632eae4c0bbbbcbb933bf
                        70f66d0d3b62ab95bfb1808445f5ed91f5325908bfc9eb4da33dc352654f6671
                        ec83f554eca4dbea1dcfe896d1dbecc521a8ade51c0e1bbc69b076682d9d4908
                        0def3564f88424719ce596be022114e21e077ebc97fdaea9f0c6ba1ec8179376
                        05c7e45261e45e6001694d1f6a85fdbd8df133bd14cc546a5755bef795ffc96b
                        """
                    ),
                    valid: false
                ),
                Vector(
                    119,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        980b9b0f09e2462fc6153905c07b6ce955b1748c4cac4dee4eac36b525d429aa
                        dbf2ba9cc29fe7797b8c8303d72f999c2e2c5847c25325699064ad5d769a6b0c
                        eaaeff84691ad2e6a6d9b7305bbefc8929afbd4b8121bd7dcb290ef9aac59bcb
                        bd45d6a3b33776131f26737e2f5b7d7ac7cce4f82646f40fb139d53a7740a3ef
                        7584c1120fb8171eb644d33051260012e060d3404a1158d1716b6f2b85a5a837
                        df705f9646d99fd71d519925776c5c09842cf40b135e83ea5a116c830537a438
                        043d31b8939ea45a1b50540aa68d6be146d5f69fd07915f2af4ee212d849feaf
                        33136cc703c00832bb195ff97a6ce4783993a56c681a62c290254d4ae9626591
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
