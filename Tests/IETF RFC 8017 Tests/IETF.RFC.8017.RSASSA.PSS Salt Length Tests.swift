import IETF_RFC_8017
import Testing

extension `IETF.RFC.8017 Tests`.Test.Unit {

    @Test
    func `Wycheproof RSASSA-PSS vectors over several salt lengths`() {
        var count = 0
        do {
            let key = IETF.RFC.`8017`.Key(
                modulus: hex(
                    """
                    00bb0d4124c20130688b8419fabecc427d946c5096dcf69ecb0eb69fcf5aed15
                    d7e1e5fe4e34fbe26f8b244aa3f088d546a00a531464ba4b8980bcc4d5e54bcc
                    20e1a51afa9044f7fdecbc6edb751b5a5fa7ab403a04e5f77ba7865dd6d211da
                    0afa71262a77a63d9c06e8b00b616ca15f11ea5b4948973864183f5703475705
                    53e3878376ca4f7536ad5afac10c0a7b34a5c11f8cf16115fbaeb4b323b1ad6f
                    75c7ec3b954891cab2611cf1768cec983c1717c57f67676d721a955bdbbc216a
                    3345bb31d7d63e06bdac96a6b991ba1e0113d01e48c77ab327d36b426c2f8fe4
                    825a37877425885c927e92423b6977fc304122a2c397cb74845fe9961dba22c1
                    a7
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: 0)
            let vectors: [Vector] = [
                Vector(
                    73,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        03f634b2c133e157c7955445082102a69228131ec6fdb9840af28ab45c62e20c
                        f832c055418b665a4958c02ead8ce77d62852dc77b8e427bf0326653df718ef8
                        4117af503868cc7aff3c4bcbbbe6e69c3e5b14de31095e3b3b43701329a574c7
                        e2c64ecbe08f3cffb0429ba429e83c206625b9be1185bc5df34ba5a58fb20e65
                        5972faf6c0f55a94db6cfe975e4506c6ce4572ae5bd196e2b108ca9622b9bbc3
                        15193697858094bb8007d8c007674034375cb1d4092e28262216aa44d12edadd
                        1262291cd085eb8d892ae461ae6c227ee91b7be1521f53b332e1c6bf7a3797c9
                        2cc86b738d306553bef975ee7fc6f0a968186de390046ce1f51fab68bdaf4ea0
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
                    00bb0d4124c20130688b8419fabecc427d946c5096dcf69ecb0eb69fcf5aed15
                    d7e1e5fe4e34fbe26f8b244aa3f088d546a00a531464ba4b8980bcc4d5e54bcc
                    20e1a51afa9044f7fdecbc6edb751b5a5fa7ab403a04e5f77ba7865dd6d211da
                    0afa71262a77a63d9c06e8b00b616ca15f11ea5b4948973864183f5703475705
                    53e3878376ca4f7536ad5afac10c0a7b34a5c11f8cf16115fbaeb4b323b1ad6f
                    75c7ec3b954891cab2611cf1768cec983c1717c57f67676d721a955bdbbc216a
                    3345bb31d7d63e06bdac96a6b991ba1e0113d01e48c77ab327d36b426c2f8fe4
                    825a37877425885c927e92423b6977fc304122a2c397cb74845fe9961dba22c1
                    a7
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: 20)
            let vectors: [Vector] = [
                Vector(
                    74,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        46dd15af9e3e221e85d682f4942a8c7e4d31a3bbaa909f48e041b3f582a9e799
                        e9125e6b5c6fc35716e73da6a707f8a2c59c49ac0f4f140715b9c51a6e07172c
                        5c9675f3abcc60a46dc671e866de78c238dba6f34e24c15578ce9d9869a91505
                        6c550bd632e49ee78067a7d20c597797c5628048d8286218d1291e759b49e6fd
                        bd617e78d00d8953741c261bc5ee0f27cc61719057c5494234e453aea6c086fc
                        6b63cd21d1da0d160db4a1b80e94f19f14f5d3e8c5291926bc815a378e8cf8b2
                        b3036b02549854bcc0ab0634d0b9e70570a8fc732ce0f12ad927e67356f9454e
                        f5f1e5f89766bc8867693beb4e852e6f2c19ad88e33a435548bd8e840dcf84e9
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
                    00bb0d4124c20130688b8419fabecc427d946c5096dcf69ecb0eb69fcf5aed15
                    d7e1e5fe4e34fbe26f8b244aa3f088d546a00a531464ba4b8980bcc4d5e54bcc
                    20e1a51afa9044f7fdecbc6edb751b5a5fa7ab403a04e5f77ba7865dd6d211da
                    0afa71262a77a63d9c06e8b00b616ca15f11ea5b4948973864183f5703475705
                    53e3878376ca4f7536ad5afac10c0a7b34a5c11f8cf16115fbaeb4b323b1ad6f
                    75c7ec3b954891cab2611cf1768cec983c1717c57f67676d721a955bdbbc216a
                    3345bb31d7d63e06bdac96a6b991ba1e0113d01e48c77ab327d36b426c2f8fe4
                    825a37877425885c927e92423b6977fc304122a2c397cb74845fe9961dba22c1
                    a7
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: 28)
            let vectors: [Vector] = [
                Vector(
                    75,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        a1f187aaa6f2c383b5b88fcd59d80a58475bffeb05049e71096b0e396ad6168b
                        4f98d2be393753469dd48107e119eda73bc7ddd7830a7772d19cb7d799201b53
                        4361ed52ae91909c2efb355ede49f16ca7648b21a0c4a1746ec5bb48cce5b11a
                        dca074d79f1252e906331eee3abafa6f985205f9c64dce2a954ade4e600f30d1
                        54494be677141e4efa12e5fa86e79cf939149bc30e73627407455622515064b5
                        b3a7e3f2816d67ef59eb499c9cf92b0f9f78a4b21ef7c32dde4cb89461f6c728
                        0dd9d90c403c0dad486c22f039a16524a31644b635f05bdb615ffab67df49178
                        3c5c85ca19d935294c6d458a65ffb065229f408596b0be0327d5af052845bd6b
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
                    00bb0d4124c20130688b8419fabecc427d946c5096dcf69ecb0eb69fcf5aed15
                    d7e1e5fe4e34fbe26f8b244aa3f088d546a00a531464ba4b8980bcc4d5e54bcc
                    20e1a51afa9044f7fdecbc6edb751b5a5fa7ab403a04e5f77ba7865dd6d211da
                    0afa71262a77a63d9c06e8b00b616ca15f11ea5b4948973864183f5703475705
                    53e3878376ca4f7536ad5afac10c0a7b34a5c11f8cf16115fbaeb4b323b1ad6f
                    75c7ec3b954891cab2611cf1768cec983c1717c57f67676d721a955bdbbc216a
                    3345bb31d7d63e06bdac96a6b991ba1e0113d01e48c77ab327d36b426c2f8fe4
                    825a37877425885c927e92423b6977fc304122a2c397cb74845fe9961dba22c1
                    a7
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: 32)
            let vectors: [Vector] = [
                Vector(
                    76,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        3eb30e9c91fe7f0c0da8041f7441bb3ffd542e63a8519705a9941883aa13cc5f
                        f4d5c14263605687778edbb8c9dddd4828524342879a6c8bfa6203d85e338de3
                        51608ddc987bcb510590276ea691728d5c94028e10fd47f209c4e4be369ffdad
                        3a0483cf6c8704af3288e1b4b7f4ff9deae00f54bcd068347ddfef7c3bd1e2d0
                        5be8e87b52c8f348806898f0cef7f494e2c2ad3fffc73a39d5531c629efc0a63
                        604c4173af03ad73cd71cf8ffa79a5cb8cc10efa66004237a342899bfa81f5a4
                        7e76776c9a626d49c6bcb051b168357d5ab4b7e51c1142c86ab4e52a6b3bdf85
                        cae768841396da036a733fc15857078ea563635ccf5b366499c550c63dbc449d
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
                    00bb0d4124c20130688b8419fabecc427d946c5096dcf69ecb0eb69fcf5aed15
                    d7e1e5fe4e34fbe26f8b244aa3f088d546a00a531464ba4b8980bcc4d5e54bcc
                    20e1a51afa9044f7fdecbc6edb751b5a5fa7ab403a04e5f77ba7865dd6d211da
                    0afa71262a77a63d9c06e8b00b616ca15f11ea5b4948973864183f5703475705
                    53e3878376ca4f7536ad5afac10c0a7b34a5c11f8cf16115fbaeb4b323b1ad6f
                    75c7ec3b954891cab2611cf1768cec983c1717c57f67676d721a955bdbbc216a
                    3345bb31d7d63e06bdac96a6b991ba1e0113d01e48c77ab327d36b426c2f8fe4
                    825a37877425885c927e92423b6977fc304122a2c397cb74845fe9961dba22c1
                    a7
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: 48)
            let vectors: [Vector] = [
                Vector(
                    77,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        b261dbd4e96d7508686709dec566282ca192a0bdd1f37aea4d0530e07734cdd6
                        64d933906ea5bbb8616d1ca5b8e893ea85c613e6ec6fc94f4fb500bae6b356af
                        8419f55ccc006781f6916190e50f411bd0c0bcfb729d2b271a4b1b30a80f53dc
                        d9393950e595a2116e27be9b2ca1465e0eb5dff2d8f9d524c70d06127d9bd160
                        eade8328452967739cd5e372e56ea098a662e8f5868614e0834cd380e7481952
                        428cffb9e15daa66406c025acac8a73d63863fe3192c1eb9806d42f4add9a2c9
                        c608c763efb64561c2178f90f46b34dd967fe6b0907bb13d2a13450128c43c8b
                        4569778a1016495ec317dc21475705d6f95843bfb5f8f1029d2f257905ad82b8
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
                    00bb0d4124c20130688b8419fabecc427d946c5096dcf69ecb0eb69fcf5aed15
                    d7e1e5fe4e34fbe26f8b244aa3f088d546a00a531464ba4b8980bcc4d5e54bcc
                    20e1a51afa9044f7fdecbc6edb751b5a5fa7ab403a04e5f77ba7865dd6d211da
                    0afa71262a77a63d9c06e8b00b616ca15f11ea5b4948973864183f5703475705
                    53e3878376ca4f7536ad5afac10c0a7b34a5c11f8cf16115fbaeb4b323b1ad6f
                    75c7ec3b954891cab2611cf1768cec983c1717c57f67676d721a955bdbbc216a
                    3345bb31d7d63e06bdac96a6b991ba1e0113d01e48c77ab327d36b426c2f8fe4
                    825a37877425885c927e92423b6977fc304122a2c397cb74845fe9961dba22c1
                    a7
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: 64)
            let vectors: [Vector] = [
                Vector(
                    78,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        af289127c72413c318120f8a55752cee713e81786ad2002fe51db89e18fa0ae9
                        8afbab320853da32aff8efd5d07c9e9edc8211c53d6cab61e4e02827cc80b0cc
                        db8ce3a5984bc7810b284384eb6afbbfbdae51ef15537893737a46a750b71a24
                        8a257d4e15080201837a69cffb5a1eaa2ba31549ab2737fcfbf8833db9692db5
                        0cac6d22d01379aebb00ee43505bcc4c151a84cd5b1da9d58122385d1aca9cbc
                        3cbd6e4568b8efb51f862d170315ab3172c40dc36e871a10f6cd88bfce13b384
                        653738875acc2ad47e5110fcd7702a1737ef459cb49d70d3df4e6f29d2bd6c80
                        20c4c77c3124fd5d53be435b0dbe8eab6a70fe120c5de89717290cb8052aa405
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
                    00bb0d4124c20130688b8419fabecc427d946c5096dcf69ecb0eb69fcf5aed15
                    d7e1e5fe4e34fbe26f8b244aa3f088d546a00a531464ba4b8980bcc4d5e54bcc
                    20e1a51afa9044f7fdecbc6edb751b5a5fa7ab403a04e5f77ba7865dd6d211da
                    0afa71262a77a63d9c06e8b00b616ca15f11ea5b4948973864183f5703475705
                    53e3878376ca4f7536ad5afac10c0a7b34a5c11f8cf16115fbaeb4b323b1ad6f
                    75c7ec3b954891cab2611cf1768cec983c1717c57f67676d721a955bdbbc216a
                    3345bb31d7d63e06bdac96a6b991ba1e0113d01e48c77ab327d36b426c2f8fe4
                    825a37877425885c927e92423b6977fc304122a2c397cb74845fe9961dba22c1
                    a7
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha384, saltLength: 0)
            let vectors: [Vector] = [
                Vector(
                    109,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        55e2a51a5399a3ec9ea0b4bec415f1c53fcfcc9e0b74cc27c80ba07463be541d
                        21e06b4b40b6bcc3e042bfe586ec9f036862be075d84956b0d326d92ad21a150
                        148c9def31a9004c19d888ca4b46a48532497793d9e2d61f305a14f95be6e4fa
                        99c1b9b1feea9cef980353006d71c2cc3105fa0f430e86dfa41743b118aaff6d
                        133d95c52f6795adb53fc0f18161f6740a240e73f8c85fc64d2e74e2338ace4d
                        13e11e02b0f3848038fcff8392a166c581e9dd1f7b8263dfabd5e20ca7dbf01c
                        ebd551a26d85199979a8b97c171951d604e9e009ac8d19965c079aa4f09c2eeb
                        6f1aed989260761965c4f9aa135f0ed728c684ff555b3dda4f136369d3fcb565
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
                    00bb0d4124c20130688b8419fabecc427d946c5096dcf69ecb0eb69fcf5aed15
                    d7e1e5fe4e34fbe26f8b244aa3f088d546a00a531464ba4b8980bcc4d5e54bcc
                    20e1a51afa9044f7fdecbc6edb751b5a5fa7ab403a04e5f77ba7865dd6d211da
                    0afa71262a77a63d9c06e8b00b616ca15f11ea5b4948973864183f5703475705
                    53e3878376ca4f7536ad5afac10c0a7b34a5c11f8cf16115fbaeb4b323b1ad6f
                    75c7ec3b954891cab2611cf1768cec983c1717c57f67676d721a955bdbbc216a
                    3345bb31d7d63e06bdac96a6b991ba1e0113d01e48c77ab327d36b426c2f8fe4
                    825a37877425885c927e92423b6977fc304122a2c397cb74845fe9961dba22c1
                    a7
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha384, saltLength: 20)
            let vectors: [Vector] = [
                Vector(
                    110,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        a9169a0553a8f0f904b0a4a00dcf5247f87bb8e930f180aa2a543cfcd17b07fc
                        1d627fdb061fc6b6fbdc2baf89d3bd8b2344f3c7c5469f88484517243d168a90
                        a963408b63a848ce9fbc8c12f358e553ed624b5ccdde8a941a4f64d29364f83b
                        bf7ebf10b60a85d73c346c7e462e7859e4b7728930472a0b2e67eb836b4d65b2
                        0c1cda68f54c9b7cc30840b1fe634176cb8e8be03ecd2b9f32ee3cbc981f8529
                        d5a205d0bb6d8aca576b69e6478f1c033b1bb16ef1522a7ca5ea1f7cb7123068
                        1556e3cd1ef488b42004236f9e7c0b421e04bf746670f9c1d515c23875bb9802
                        67fe66b17050304db258672b35bd552da1e4860af4f564df3056b543794cfecf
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
                    00bb0d4124c20130688b8419fabecc427d946c5096dcf69ecb0eb69fcf5aed15
                    d7e1e5fe4e34fbe26f8b244aa3f088d546a00a531464ba4b8980bcc4d5e54bcc
                    20e1a51afa9044f7fdecbc6edb751b5a5fa7ab403a04e5f77ba7865dd6d211da
                    0afa71262a77a63d9c06e8b00b616ca15f11ea5b4948973864183f5703475705
                    53e3878376ca4f7536ad5afac10c0a7b34a5c11f8cf16115fbaeb4b323b1ad6f
                    75c7ec3b954891cab2611cf1768cec983c1717c57f67676d721a955bdbbc216a
                    3345bb31d7d63e06bdac96a6b991ba1e0113d01e48c77ab327d36b426c2f8fe4
                    825a37877425885c927e92423b6977fc304122a2c397cb74845fe9961dba22c1
                    a7
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha384, saltLength: 28)
            let vectors: [Vector] = [
                Vector(
                    111,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        0bad39cd8a9987eb8c5af65c8491f5d975ec833311d1ae98d89a4ede949b93cf
                        cd7f45c2191f5a5def8371a2e7eb26e966374d21bd21e13c52ffa8ac4c45ecca
                        befd0bd372389ea6f857e2d44f7ce548f2b18a6993a3ca81ea14df494e4c1646
                        268b6e7dc3945a0618a5f4447a8309a5ccd45a8dc59bd3cac9348707355911ed
                        09f4e2d5472da0f343be1ed908bb4462c86446bb5fd227761391c367227645ca
                        51c4c4893735093fa508705a7157eab776a515a2e40360b50cdb273994b4e99e
                        a5fa203aafc35490651c6e5869ad9879f17bd6e5c8b6336d0f34db6af8fa0a62
                        bb01ab27b1d5eb5a7d18afa80b8ef3269f0849a99e0483757f3b8c93a27100b8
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
                    00bb0d4124c20130688b8419fabecc427d946c5096dcf69ecb0eb69fcf5aed15
                    d7e1e5fe4e34fbe26f8b244aa3f088d546a00a531464ba4b8980bcc4d5e54bcc
                    20e1a51afa9044f7fdecbc6edb751b5a5fa7ab403a04e5f77ba7865dd6d211da
                    0afa71262a77a63d9c06e8b00b616ca15f11ea5b4948973864183f5703475705
                    53e3878376ca4f7536ad5afac10c0a7b34a5c11f8cf16115fbaeb4b323b1ad6f
                    75c7ec3b954891cab2611cf1768cec983c1717c57f67676d721a955bdbbc216a
                    3345bb31d7d63e06bdac96a6b991ba1e0113d01e48c77ab327d36b426c2f8fe4
                    825a37877425885c927e92423b6977fc304122a2c397cb74845fe9961dba22c1
                    a7
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha384, saltLength: 32)
            let vectors: [Vector] = [
                Vector(
                    112,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        97618c022f53f7e687c6f2e631cdccd07be804873fc70e76ba77ea7131ea25f6
                        8d41e2adc6d8d4226a07ad915341a4c05cba2ec1707b14f5edb5b92a25dc39a6
                        418740fb47852add908f40ccc8baecc343fdfe54d222cb2f9fda5d8a64333393
                        707bd1cd2c4a88f13ddd7595aa4db6481115aaa5a5dbb41623c45d0a4d3e4638
                        a4bf05b86803ae607dd8f97260fc3cd9e6fe58e3dc24729cf2a797543742205b
                        93a0f92b32305eb3e52fc762f3333c26de543befc954051c79fe2f0dc2e2b1bb
                        855827b6c11b34141a7a9275083bd246b6174af1b758afee37216961b40e6f50
                        4a7525e99eec6c9e1012b5c4b73cf73ca10f993c6a0fcd9b07eb9053f69c1462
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
                    00bb0d4124c20130688b8419fabecc427d946c5096dcf69ecb0eb69fcf5aed15
                    d7e1e5fe4e34fbe26f8b244aa3f088d546a00a531464ba4b8980bcc4d5e54bcc
                    20e1a51afa9044f7fdecbc6edb751b5a5fa7ab403a04e5f77ba7865dd6d211da
                    0afa71262a77a63d9c06e8b00b616ca15f11ea5b4948973864183f5703475705
                    53e3878376ca4f7536ad5afac10c0a7b34a5c11f8cf16115fbaeb4b323b1ad6f
                    75c7ec3b954891cab2611cf1768cec983c1717c57f67676d721a955bdbbc216a
                    3345bb31d7d63e06bdac96a6b991ba1e0113d01e48c77ab327d36b426c2f8fe4
                    825a37877425885c927e92423b6977fc304122a2c397cb74845fe9961dba22c1
                    a7
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha384, saltLength: 48)
            let vectors: [Vector] = [
                Vector(
                    113,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        915bf230ab9b210ab7a6c648162badd5e56024dcc783ba9993d6d2e02afd2ee4
                        8e6624e8c536545c297468fe3e4e76c05c98753310a5df84c2f478ce53783f9b
                        61008b41c260c2b484c7daea7f67cc5f715d81b07bffaead0022419f2c085eeb
                        69807ca189b442300be8dd3b3a71e3ec7069156d214477074965a7d6f747c518
                        8f10ad7c26614fa48474ede7f7a8957eea89e5af57c59a615d52e0c16837cde7
                        ac198607c35726af9d9a8e4e91725d31f47a052dc9f4114dad4101d3b21d919e
                        c4e06fc8df0faf91eea595403927eaba5fbf3f9b6aeef4721aa9a2c899ebd6f3
                        821770863d1dd2de4e8dcfb09978f5c920382f0a843c0607f66a780d53436822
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
                    00bb0d4124c20130688b8419fabecc427d946c5096dcf69ecb0eb69fcf5aed15
                    d7e1e5fe4e34fbe26f8b244aa3f088d546a00a531464ba4b8980bcc4d5e54bcc
                    20e1a51afa9044f7fdecbc6edb751b5a5fa7ab403a04e5f77ba7865dd6d211da
                    0afa71262a77a63d9c06e8b00b616ca15f11ea5b4948973864183f5703475705
                    53e3878376ca4f7536ad5afac10c0a7b34a5c11f8cf16115fbaeb4b323b1ad6f
                    75c7ec3b954891cab2611cf1768cec983c1717c57f67676d721a955bdbbc216a
                    3345bb31d7d63e06bdac96a6b991ba1e0113d01e48c77ab327d36b426c2f8fe4
                    825a37877425885c927e92423b6977fc304122a2c397cb74845fe9961dba22c1
                    a7
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha384, saltLength: 64)
            let vectors: [Vector] = [
                Vector(
                    114,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        03487a274dccab65c76356abbaf1166a6b8e40bf41fc19362e609103d68b0da6
                        23ffa655cd222921deabcc783e32cd922d534c930b2012f03555698c9548b758
                        8094b578c20c1a740a54adfb86780366ed951d01b162d059832e251b38a10339
                        4dec291bc72c982c2309918629dc656d96a89b71f57520dbe8baa25b97e68be0
                        bbe8483c1a41cb59f027808ba22b82413c412594191c2293af570f02cc24cf3c
                        79962a46d063bc12d9da5c1b1f562141957d049536d491b50398d2cd8d968add
                        3fbfa8637afe36cfc0b1b4d953aaabc3f73e94fdf72ba8c06d405e224ee80c99
                        5ed7b32553dec80590f2787684e8dcd10962e3ed8280dbc2217d819b9de79aeb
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
        #expect(count == 12)
    }
}
