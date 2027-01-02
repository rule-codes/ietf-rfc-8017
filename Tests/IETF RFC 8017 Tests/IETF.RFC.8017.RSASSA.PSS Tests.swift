import Byte
import IETF_RFC_8017
import Testing

@Suite struct `IETF.RFC.8017.RSASSA.PSS Tests` {

    @Test
    func `RSASSA-PSS verifies an OpenSSL signature for each modulus length modulo eight`() throws {
        let vectors: [(bits: Int, modulus: [UInt8], signature: [UInt8])] = [
            (
                1025,
                hex(
                    """
                    015b54b2b27334a11f05c59d45bbfb6ad6b7adef87fa688282ce23e4b8001ac5b503b9f975e5f16f3d3799321490a872
                    9a81f562593348702da3cbcc33592131e2bd2451200177548d36c0a8021e95a35757e43526f9edb0b303b59e70a15ed0
                    d26cfc50aa14dc4c5a421598cce3df7a8f85b3fd670c69ca5dcb9b0b79ff15aed1
                    """
                ),
                hex(
                    """
                    004d4fdd8b58ae18e2a9fb53be58e394f71aa43b5bb3263432cc74d3631e7d0613710a6532dc8567c80150dacddcb32c
                    b8c94cd275c2960c507c9ce66bd910acd938393bce8414a1c64e46fca3e8a1b02cdd78b7a13cb26a6f0274f96c44b6e2
                    d3a76807ee090dd48aba59853919dc5dff69c1b4e054f307b7ca523edd12c20c8e
                    """
                )
            ),
            (
                1026,
                hex(
                    """
                    0307d32d21ab4fee4c4ec46ce1d2f314b28a8f2e75c50dc107d5c53452154153ecf5ec95eed3dd91af5d672e82068097
                    583e444b091682511d42a73206610394459ea4a2c4552b3bb148537471e973101ae7f61753b7deb23924f39ad19cea72
                    025390bda6928298851e31213bb7ffa07b07b53a9b4acfee0e9a793ae7e99f4085
                    """
                ),
                hex(
                    """
                    01548e56ad8e83d1ac77655f0413437929a6def23791730153548b56e094415292da3e86b467b3fa178cfa37ec25fc4a
                    a85a76536fb458ff1550caed8c2a38dba8d2118367b79183c9fe0eb7af0f87dd8617b10d572cd39563aeee80c130bbc7
                    cdadd23f164d517e545def8da50254d09b6a8d67531992d1bba77bae4835811805
                    """
                )
            ),
            (
                1027,
                hex(
                    """
                    0695cb590c9186c8712e30ca4db6efda6f4fc5f3997fd11d69a7bf17867d77ffddf5a093bd29a84de12a13397e7b60b4
                    777d8a0383bef889918bc62cc0eb00ff28876a0043fec0cab3254d82430a8dc750e5630e493e1674610e4d985e9ee886
                    6ec488f75f04b5db2b90aedba09d6482699f6063adb12349bf1c9482dd2a7b6699
                    """
                ),
                hex(
                    """
                    04172c430efa8991c12d77826977bbcc8cca6b504e234582e8d59fcbab68f8ac399141e83e40f02d6d32acbd8dd3909d
                    e9fcbace64597492f7386efaca67bf0b6edab14d39624f604fb3c2762364003f81ac92e208d1087797de0ef96cd0b2c9
                    8d667a34f9682b8c922f02acd1837b5639ad88acea33da9e087930fc4052d60078
                    """
                )
            ),
            (
                1028,
                hex(
                    """
                    0b0505dac7b2a1b3467f46dbb5cc93e506493f488490271848206bd561b03f077b6f6ef914a9033db770fd0a01584abb
                    848568e26da98592802058113df2464f30b3e90ed5bd86608dc2f4049479eefc2654b540626382e14cf617c99b1d0817
                    488f1a8a04874f8bbb461806377a737d537f9aac3adf0e5ad2026141d339383d67
                    """
                ),
                hex(
                    """
                    0975c086a301ec420f6cd1e2bd075c85383b8d09f9cc0b836ee9ad76c46494736309caa27ae40147999bc0c1f89ab095
                    92e188887e3030f25fafc7b169c8656b5efaa14133f073ecc6200054c5b1d693f1276af28a0060bda9822392c8362c59
                    b41723e800343e7ba90bae37922a36a4e0a918b41cfbca7baf5b7bb3bc452ab39e
                    """
                )
            ),
            (
                1029,
                hex(
                    """
                    1f92f53729349d432b32245746275feef64cda258494196ff64f0d31d2cadd3c7993e17e7831924037e5ac82b43fd3e3
                    c1b3c8c655537cac0bfbfb093fc66f15718020971f05d3e942027b115f1e8ae4726bc0a646a1b81d5d82d1e433246a22
                    3f87a9dbc42c631297d7a22d0fa8110c0a9f7705595fe58b97aa031f5b676220ff
                    """
                ),
                hex(
                    """
                    1a17794af87a8292081e5cd0b94b162904dfc44b7f50ef44d42dc49d4ef7786c12a96bee6caea6d1068fb3c76aa7e9ef
                    3c949796054af541a83539644aea3bbfcd8862b6918fa11890ed1e1d7a8cb8f707bfd2197b6bac34b0db8d0db6e1bf3d
                    c4616b46bdbda9d6009a80e4a22c4a62d5b9d2338555eefcda10b708fe48c093a1
                    """
                )
            ),
            (
                1030,
                hex(
                    """
                    34227771953d16376c08f32341b6b645a6570456f935cd27791c12c3a2e3635d761e10b24b5637de336f25f1bb680355
                    5ecdc47cd54b59677e79038d5989fa8b979172b6c61ff4333336f4d08ae4e802cecb6989bd3dd3fcd197d417ba3ef40e
                    4d0bd6481554079eab55061ff21e3d93a3e2b57390dcde897e08041e666ea1524d
                    """
                ),
                hex(
                    """
                    2999f6e984814ca4733571510b47635c81c2468cbb0be7a5b03c228b77645872c09a863e27d4c87ffa929645b55338f3
                    7074808367a3a400ec01a002e3f34823c6cffb80ab42fb0d1cb85945751ac4f703432b2abfaecc23f989d58d15e04331
                    38084583f2016051f027c640c15813baa6e72ea122cf38d3dfc529142173d6b36c
                    """
                )
            ),
            (
                1031,
                hex(
                    """
                    74fb20a9a158ff4516eedf2ffb64fe0e93717219942dca5e59bcd081a557890a63aa4063d7513137793ba95bc5ff4b88
                    fc5150704b32191b1f7494219ddb2175a1bc07a5cbb39d1b1430d3f0ea79edcabd62235b975f317a4d9ca89a6ef51614
                    b1042e1431345a5738742dd86cd97051872d5fa96c1d74450201581fee3957f4ff
                    """
                ),
                hex(
                    """
                    311eb922feffab7f5e7efa996b55deee108f33b890537e43fc0c472ca28cf56ec2422ea23eae8e4273842d6bb12948fa
                    b4a356433151884be58198251769b023861f19b2ec076d8140eddde31735e9f807c835a8b84f973198da6c3d0d9d652d
                    02da8fd44349637867b13ad92eb5db49d6c29cc24ef141835ccad85aed41e44837
                    """
                )
            ),
            (
                1032,
                hex(
                    """
                    a17d16cafb6f83040ad67e4b0e613768161756e30b1721eacc777b8e8a97507acecef5984a526e9550e81295b042d37a
                    2b18ef43c4c662731d3c2b098e32c2c5a09a19c3d04a61616f3bd3ddd200d17709a73d097cfd94ea58879c99630c108c
                    f3ba3ef3f22573f6fcfa74ae2d00895836d15b5737ef64d2fbf1887962cc701ba7
                    """
                ),
                hex(
                    """
                    57f3a16514318cee918dfb34ecf8a54c53f13b371a5f16b24bb34222039412523b7230312c7200ee61c7f766e48cbe26
                    f829d4ce7edb5c139d0c5e62dbe8ea0bc46f9c5e36b6810f72ae4a7034f48b27d28c6769bb8be7cee81b09d70711d177
                    31af3b339dadac4023e6b89ba8911bc27aba21a59ee54780cefd621760fc497154
                    """
                )
            ),
        ]
        for (bits, modulus, signature) in vectors {
            let key = try #require(IETF.RFC.`8017`.Key(modulus: modulus, exponent: [1, 0, 1]))
            #expect(key.bits == bits)
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256)
            #expect(scheme.verify(signature, for: Parts.message, key: key), "\(bits) bits")
            #expect(!scheme.verify(signature, for: Parts.message + [0], key: key), "\(bits) bits")
        }
    }

    @Test
    func `RSASSA-PSS takes the longest salt that fits the key and no longer one`() throws {
        let key = try #require(Parts().key)
        for (length, fits) in [(29, true), (30, true), (31, false), (32, false), (33, false)] as [(UInt, Bool)] {
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: Cardinal(length))
            let signature = scheme.sign(Parts.message, key: key)
            #expect((signature != nil) == fits, "\(length)")
            guard let signature else { continue }
            #expect(scheme.verify(signature, for: Parts.message, key: key.publicKey))
            let other = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: Cardinal(length - 1))
            #expect(!other.verify(signature, for: Parts.message, key: key.publicKey))
        }
    }

    @Test(arguments: [UInt(Int.max) - 34, UInt(Int.max), UInt(Int.max) + 1, .max])
    func `RSASSA-PSS with a salt length beyond any key neither signs nor verifies`(length: UInt) throws {
        let key = try #require(Parts().key)
        let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: Cardinal(length))
        let signature = try #require(IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: 16).sign(Parts.message, key: key))
        #expect(scheme.saltLength == Cardinal(length))
        #expect(!scheme.verify(signature, for: Parts.message, key: key.publicKey))
        #expect(scheme.sign(Parts.message, key: key) == nil)
    }

    @Test
    func `a signature is refused with another length, a value past the modulus or a set bit past the encoding`() throws {
        let parts = Parts()
        let key = try #require(parts.key)
        let modulus = Parts.number(parts.modulus)
        let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: 16)
        var (raised, forged) = (0, 0)
        for salt in 0..<64 as Range<UInt8> {
            var generator = Counter()
            let signature = try #require(
                scheme.sign(Parts.message, key: key, salt: [UInt8](repeating: salt, count: 16), using: &generator)
            )
            #expect(scheme.verify(signature, for: Parts.message, key: key.publicKey))
            #expect(!scheme.verify(Array(signature.dropLast()), for: Parts.message, key: key.publicKey))
            #expect(!scheme.verify([0] + signature, for: Parts.message, key: key.publicKey))
            let value = Parts.number(signature)
            if let above = (value + modulus).magnitude.bytes(count: 64)?.map(\.bitPattern) {
                #expect(!scheme.verify(above, for: Parts.message, key: key.publicKey))
                raised += 1
            }
            let encoded = try value.power(key.publicKey.exponent, modulo: modulus) + (.one << 511)
            if encoded < modulus {
                let bytes = try encoded.power(Parts.number(parts.privateExponent), modulo: modulus).magnitude.bytes(count: 64)?.map(\.bitPattern)
                #expect(!scheme.verify(try #require(bytes), for: Parts.message, key: key.publicKey))
                forged += 1
            }
            if raised > 0, forged > 0 { break }
        }
        #expect(raised > 0)
        #expect(forged > 0)
    }

    @Test
    func `RSASSA-PSS refuses a value longer than the encoding of a key of eight times n and one bits`() throws {
        let modulus: [UInt8] = [1] + [UInt8](repeating: 0, count: 126) + [1, 1]
        let key = try #require(IETF.RFC.`8017`.Key(modulus: modulus, exponent: [3]))
        #expect(key.bits == 1025)
        let last = Array(modulus.dropLast()) + [0]
        #expect(!IETF.RFC.`8017`.RSASSA.PSS(.sha256).verify(last, for: Parts.message, key: key))
    }

    @Test(
        arguments: [
            Wycheproof.Table("pss2048Sha256Mgf10Params", Wycheproof.PSS.pss2048Sha256Mgf10Params),
            Wycheproof.Table("pss2048Sha256Mgf10", Wycheproof.PSS.pss2048Sha256Mgf10),
            Wycheproof.Table("pss2048Sha256Mgf132Params", Wycheproof.PSS.pss2048Sha256Mgf132Params),
            Wycheproof.Table("pss2048Sha256Mgf132", Wycheproof.PSS.pss2048Sha256Mgf132),
            Wycheproof.Table("pss2048Sha384Mgf148", Wycheproof.PSS.pss2048Sha384Mgf148),
            Wycheproof.Table("pss3072Sha256Mgf132Params", Wycheproof.PSS.pss3072Sha256Mgf132Params),
            Wycheproof.Table("pss3072Sha256Mgf132", Wycheproof.PSS.pss3072Sha256Mgf132),
            Wycheproof.Table("pss4096Sha256Mgf132", Wycheproof.PSS.pss4096Sha256Mgf132),
            Wycheproof.Table("pss4096Sha384Mgf148", Wycheproof.PSS.pss4096Sha384Mgf148),
            Wycheproof.Table("pss4096Sha512Mgf132Params", Wycheproof.PSS.pss4096Sha512Mgf132Params),
            Wycheproof.Table("pss4096Sha512Mgf132", Wycheproof.PSS.pss4096Sha512Mgf132),
            Wycheproof.Table("pss4096Sha512Mgf164Params", Wycheproof.PSS.pss4096Sha512Mgf164Params),
            Wycheproof.Table("pss4096Sha512Mgf164", Wycheproof.PSS.pss4096Sha512Mgf164),
            Wycheproof.Table("pss2048Sha1Mgf120Params", Wycheproof.PSS.pss2048Sha1Mgf120Params),
            Wycheproof.Table("pss2048Sha1Mgf120", Wycheproof.PSS.pss2048Sha1Mgf120),
            Wycheproof.Table("pss2048Sha512_224Mgf128", Wycheproof.PSS.pss2048Sha512_224Mgf128),
            Wycheproof.Table("pss2048Sha512_256Mgf132", Wycheproof.PSS.pss2048Sha512_256Mgf132),
            Wycheproof.Table("pssMiscParams", Wycheproof.PSS.pssMiscParams),
            Wycheproof.Table("pssMisc", Wycheproof.PSS.pssMisc),
        ]
    )
    func `Wycheproof RSASSA-PSS verification vectors`(_ table: Wycheproof.Table) throws {
        for group in table.groups {
            var key = try #require(IETF.RFC.`8017`.Key(modulus: hex(group.modulus), exponent: hex(group.exponent)))
            var scheme = IETF.RFC.`8017`.RSASSA.PSS(group.hash, saltLength: Cardinal(group.saltLength))
            if !group.subjectPublicKeyInfo.isEmpty {
                let (algorithm, parsed) = try read(hex(group.subjectPublicKeyInfo))
                guard case .pss(let named) = algorithm else {
                    Issue.record("expected RSASSA-PSS, got \(algorithm)")
                    continue
                }
                #expect(named.hash.outputLength == scheme.hash.outputLength)
                #expect(named.saltLength == scheme.saltLength)
                #expect(parsed == key)
                key = parsed
                scheme = named
            }
            for test in group.tests {
                let verified = scheme.verify(hex(test.signature), for: hex(test.message), key: key)
                #expect(verified == test.valid, "\(test.id): \(test.comment)")
            }
        }
    }
}
