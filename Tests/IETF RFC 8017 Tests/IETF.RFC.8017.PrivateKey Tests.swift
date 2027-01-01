import CPU
import IETF_RFC_8017
import ISO_8825_1
import Testing

extension `IETF.RFC.8017 Tests`.Test.Unit {

    static let privateKey: [UInt8] = hex(
        """
                308204a30201000282010100af5d90620c003871232678f7c2e5a00d84cb047d
                8f9bfeb2a7c8a6fab46222134fa6d8f36ac32bc0ee9664d9b8c4e6d4c51f736b
                76f049854f9c7a6efd5274b469d35bf8ec6760f52ef1d84ea23153835588043b
                2641ea62d07db99c8585d9d620d2471a1634ccfcaa5f2f7a63b09e5a9c17c553
                9ba9deaa68400a1491e7b103ce77c7ebc08f0447170c29db975fe0ba18255d3f
                0e73f3bc6c5b377c60f593a6f21fa71623675d8a18dcc318f675593c27120f2b
                76b4f60942e66cdb7ba21c19d1b9717247c063d152470b1136dbc9d9514a81df
                db63f9eb2d45fbd4d8caa91078da3bad3ed00a563d2ddf161b1b4a920141ac6e
                b3f3de4700edaeba65faf02f0203010001028201002d42468b2771bf1f63e4ff
                ff61ab85bd377275fc39de16c3e10da61aba0741a81e3c7f6d83364fca81490b
                4a2da793b3821475e35c54f38496615a2fdeed32f5850269903ae30b60fbf6aa
                ced0894e766cd2a7d4e430cadf29d3e8dd7e9067021e82669b52f3d99bb414d0
                da137477ca06d313b85a4a630f33cca34d5fc29e2a61b7aac658d48d18188d28
                d870a7a9bf5901efc38cbe1f006bf8f41b4b79f09bbd669e99b1edebeb7b291b
                deda2ec8cb3f44c328bfaef3241c15995f0e45ad8c7c2447e0778b9c698db029
                2573e443ff6e77e7cea163c19172e4d05597c97b4533bb96c5bbbdd518662ddb
                65c9073fa522ae05715376dc57a8f7ab9e878634d102818100e29c68d38e4a0b
                57672af88f253cee17b795437c627de589232822310533afad4f919e68504f7e
                824da57685b2c6937dc559de536007a18a18efd025b4cd934838edd08cf100d4
                9532c8c271d26964d18ba41d391a069dcc6d16f9645dcd759ba4cac5fdc2301a
                79ff56daa916d3143191df957b4486dd97aea71756a4b5761302818100c61bc7
                bd8a960228b8f8df9a95114378e511a5dc83eafaf09d6c1cb4fac048eedbc2db
                3ce053cf44b6693af54f862a1f014e91cf0e1d70c8ac50500df5fb21e5470d7f
                5831e855bba6fd5909058d5e1a59ed21beae70897a5016427c773fdf1c92e7db
                9e12c63f41cf9ec014701f08b1390f53d5d8d3696233ae9f878c4950f5028180
                508e2b5171166f3badc7ffbddb0df2d169885d0a1d7505a09f67c7e7c7229d83
                ad72656e4d8644c18b5a936c69a5df8e69164e4b332ae348d51e82ceb49c138c
                2bf896175420e870f5319ab59d87abb835bcac4abd2eb6ef91a40619a0a2c5f9
                0336b5f5440f9789e0b3fe5cf76927978b74808de6494f0279aa9a48499adc13
                0281810085309628636d190481dfa88d881cf42cea6ce4030e99c39e53682520
                b3d8e4efd9c5f699c603f2bcb29aaaedd44a5235482ea7aefa4166db33a6473c
                2b9d6c9b761aa7fc0689ba6210121273134d88efd477ae1141bc1d61a34863e8
                c44fa7d3d11c9ab57acfd82589cda43bd969b3f15a786897c44fd6711468198f
                0b0d1ba502818062daaf4f30d190723c9bd927ff1fa67ed5082ee298c9e35415
                4d18f42b732ed9c802b62db72c1573b001ec92fb84f6d29fd5f90d847819724d
                8180ff60b30927d855f98dc433077a6212f00f0bcea8b3cd1f4306af4c056423
                9be17fa394d0b36bb04428477ea77cba799a3025d305ef4321c0ded24911ab3f
                c202765a85181e
        """
    )

    static let signedMessage = Array("rule.codes signs".utf8)

    @Test
    func `RSASSA-PKCS1-v1_5 signs byte for byte as OpenSSL does`() throws {
        let key = try IETF.RFC.`8017`.PrivateKey(derEncoded: Self.privateKey)
        let expected: [(IETF.RFC.`8017`.Hash, [UInt8])] = [
            (
                .sha256,
                hex(
                    """
                    782fcc1d0698fde9c6dbd1893312fba14b888f241d56e2f89824e40e2668bc92
                    9a7861ab9ae4a33082691ce7e92854fa54b4e2ab23bfb8c13b65e4bfa2922c84
                    343e80d20af2a8def4e1ad94bf8cf7060af5477e559489735ad6738c5836e3de
                    f87c2e7db1f83c6213923d910d98982f65ac48911a6962e403ba17f025ae5194
                    607b8b79bd7f28bdec737ec78e4c6bdbeec9c74640439339c85f5a5df44b2ef0
                    f22c0cfac4bb1e03422ba247b5a55ab0e32b92f4d68b67ee7191465e0a90bdbe
                    f94c694a7064d1cd8c4a5809085857da9719e78651ec3188d4b5af9a7a9488b0
                    030f9f88e1eb8eeef995a4e63856279f2079089be1fe726ad6235643815f82cd
                    """
                )
            ),
            (
                .sha384,
                hex(
                    """
                    3b48fedb69607bb99bad77b97ca2ec2c9b1faae8b226d91adee46e8bc8dc1e18
                    fcae25465746c4ee6dd3f7072ef2efa040936b314b67f0f8b1f2a83505c25de4
                    4656c25c63c094fb3a8ef5de57061745de5f5652e7e9fe95d359336b894b8ddb
                    8bfb090d5be43c183258e2596f9f3c1a7bd9e504ce8b8265e4a119cc1a97a1fe
                    bb429a07087f4803d8014131292210ba4a30c261fe63e12729a3d505c19db01a
                    396fcc5408613b961d896da3df9f43faa875e571aa0de1d000ad0d99c08e4556
                    dd6ff596f1176382b7943c6103e8ab8b8f40360ff9379797f526cf5f9f05315f
                    34992865f45fc037d112b8ea133c94af6b772e804501b7266a65e8faea0f3a7f
                    """
                )
            ),
            (
                .sha512,
                hex(
                    """
                    8546dabb6ee889b4e586037004e347d931b6c337cb9d64c78795daf65dfb9ad8
                    d5e945db25131f97141b4e905e0b5dc37f02eb2662e887ba0330c1f02c0a704f
                    f3d802ebfb76e0cdaa7dd163d6ef6a3fe4b958da7e8c77f7d911a3400c0632cf
                    6d51a2d2ba91fbef56716aecc2d666a38cc0912274216b23428acdb1e15272ea
                    d3783ad60c6c55b201596459215ba44b650d6d5d43ef16fe908c49244f13d875
                    88f894d1cb3ecfe932c88592275b956ace16cc5dcb1b97f39b0a5a25ed33e0df
                    cc4c06ec0dfc14073975dfec28b69e4edfbe8fff155d2b19153332de17b07a5e
                    d9b3b52c151fe12c6814f45bf6b9ddca5d9d549ff584160f16251bc73c9a7e9f
                    """
                )
            ),
        ]
        for (hash, signature) in expected {
            let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(hash)
            #expect(scheme.sign(Self.signedMessage, key: key) == signature)
            #expect(scheme.verify(signature, for: Self.signedMessage, key: key.publicKey))
        }
    }

    @Test
    func `RSASSA-PSS signatures verify with the existing verifier`() throws {
        let key = try IETF.RFC.`8017`.PrivateKey(derEncoded: Self.privateKey)
        var generator = SystemRandomNumberGenerator()
        for hash in [IETF.RFC.`8017`.Hash.sha256, .sha384, .sha512] {
            for salt in [0, 20, hash.outputLength] {
                let scheme = IETF.RFC.`8017`.RSASSA.PSS(hash, saltLength: Cardinal(UInt(salt)))
                let signature = try #require(scheme.sign(Self.signedMessage, key: key, using: &generator))
                #expect(signature.count == key.publicKey.length)
                #expect(scheme.verify(signature, for: Self.signedMessage, key: key.publicKey))
                #expect(!scheme.verify(signature, for: Self.signedMessage + [0], key: key.publicKey))
            }
        }
    }

    @Test
    func `RSASSA-PSS signatures with a drawn salt verify`() throws {
        let key = try IETF.RFC.`8017`.PrivateKey(derEncoded: Self.privateKey)
        let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256)
        let signature = try #require(scheme.sign(Self.signedMessage, key: key))
        #expect(scheme.verify(signature, for: Self.signedMessage, key: key.publicKey))
    }

    @Test
    func `RSASSA-PSS with a given salt is deterministic and refuses a salt of another length`() throws {
        let key = try IETF.RFC.`8017`.PrivateKey(derEncoded: Self.privateKey)
        var generator = SystemRandomNumberGenerator()
        let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256)
        let salt = [UInt8](0..<32)
        let first = try #require(scheme.sign(Self.signedMessage, key: key, salt: salt, using: &generator))
        let second = try #require(scheme.sign(Self.signedMessage, key: key, salt: salt, using: &generator))
        #expect(first == second)
        #expect(scheme.verify(first, for: Self.signedMessage, key: key.publicKey))
        #expect(scheme.sign(Self.signedMessage, key: key, salt: [0], using: &generator) == nil)
    }

    @Test
    func `a private key refuses parameters that do not belong together`() throws {
        let key = try IETF.RFC.`8017`.PrivateKey(derEncoded: Self.privateKey)
        var broken = Self.privateKey
        broken[broken.endIndex - 1] ^= 0x01
        #expect(throws: (any Swift.Error).self) { try IETF.RFC.`8017`.PrivateKey(derEncoded: broken) }
        var multiprime = Self.privateKey
        #expect(Array(multiprime[4..<7]) == [0x02, 0x01, 0x00])
        multiprime[6] = 0x01
        #expect(throws: (any Swift.Error).self) { try IETF.RFC.`8017`.PrivateKey(derEncoded: multiprime) }
        #expect(key.publicKey.bits == 2048)
    }
}

extension `IETF.RFC.8017 Tests`.Test.Unit {

    private static func part(_ range: Range<Int>) -> [UInt8] { Array(privateKey[range]) }

    private static func key(changing changed: Int? = nil) -> IETF.RFC.`8017`.PrivateKey? {
        var parts = [11..<268, 270..<273, 277..<533, 536..<665, 668..<797, 800..<928, 931..<1060, 1063..<1191].map(part)
        if let changed { parts[changed][parts[changed].endIndex - 1] ^= 0x02 }
        return IETF.RFC.`8017`.PrivateKey(
            modulus: parts[0],
            publicExponent: parts[1],
            privateExponent: parts[2],
            prime1: parts[3],
            prime2: parts[4],
            exponent1: parts[5],
            exponent2: parts[6],
            coefficient: parts[7]
        )
    }

    private static let bare = IETF.RFC.`8017`.PrivateKey(
        modulus: part(11..<268),
        publicExponent: part(270..<273),
        privateExponent: part(277..<533)
    )

    @Test
    func `a key without its primes signs as the key with them does`() throws {
        let whole = try #require(Self.key())
        let bare = try #require(Self.bare)
        #expect(whole != bare)
        #expect(whole.publicKey == bare.publicKey)
        let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(.sha256)
        let signature = try #require(scheme.sign(Self.signedMessage, key: bare))
        #expect(signature == scheme.sign(Self.signedMessage, key: whole))
        #expect(scheme.verify(signature, for: Self.signedMessage, key: bare.publicKey))
        var generator = Counter()
        let salted = IETF.RFC.`8017`.RSASSA.PSS(.sha256)
        let salt = [UInt8](0..<32)
        let first = try #require(salted.sign(Self.signedMessage, key: bare, salt: salt, using: &generator))
        #expect(first == salted.sign(Self.signedMessage, key: whole, salt: salt, using: &generator))
    }

    @Test(arguments: [0, 1, 3, 4, 5, 6, 7])
    func `a key with one changed part is refused`(changed: Int) {
        #expect(Self.key(changing: changed) == nil)
    }

    @Test
    func `a key without primes whose exponents do not belong together is refused`() {
        #expect(
            IETF.RFC.`8017`.PrivateKey(
                modulus: Self.part(11..<268),
                publicExponent: [3],
                privateExponent: Self.part(277..<533)
            ) == nil
        )
    }

    @Test
    func `equal keys are equal and hash alike`() throws {
        let key = try IETF.RFC.`8017`.PrivateKey(derEncoded: Self.privateKey)
        #expect(key == Self.key())
        #expect(key.hashValue == Self.key()?.hashValue)
    }

    @Test
    func `a signature with a faulty half is not given out`() throws {
        let modulus = hex("8c84d652b7042099dc04eed18c1fb5a2d93451a521ce7a722dd1d982fadf187555850f42729ae07ca6fe7b3db1e9f703a8aba3909ffd1d91568d8fcc74842923")
        let exponent = hex("0009458fe73ee3ab1859b6cef1a286e4085c0a207d8a74bca5dde6289d1f8cbf79d0b9f64a8c2d327f88e53c8a3d20a2c008c3f78d96ab3cbb1b7f2da2041861")
        let faulty = try #require(
            IETF.RFC.`8017`.PrivateKey(
                modulus: modulus,
                publicExponent: [1, 0, 1],
                privateExponent: exponent,
                prime1: hex("b32bd8832208de80bdea37b93b6e39535c5d0e1d87d9c06c32e6e510ac31877f"),
                prime2: hex("c8c601cd3aa5cfd3bab14e800757117724a3db39476235e0ea5ac57348f2105d"),
                exponent1: hex("2ad179a6ad058d971acbd49151e09f968a663aaf57fdf3fc6795c27c5f8a5ea5"),
                exponent2: hex("c4f01d424f7de80f3af8c314a89e8a5e410d8d737106efecb054db8b8b090e6d"),
                coefficient: hex("0d06b519deab76c3d5d060df6f3e30b4d396c69e86b04d8f2b0a0b0be0b26cff")
            ),
            "the first prime is a product of two, so the half made with it is wrong"
        )
        CPU.Secret.release(modulus.span.bytes)
        CPU.Secret.release(exponent.span.bytes)
        let whole = try #require(IETF.RFC.`8017`.PrivateKey(modulus: modulus, publicExponent: [1, 0, 1], privateExponent: exponent))
        let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(.sha256)
        #expect(scheme.sign(Self.signedMessage, key: faulty) == nil)
        #expect(scheme.sign(Self.signedMessage, key: whole) != nil)
    }
}

struct Counter: RandomNumberGenerator {

    var value: UInt64 = 0

    mutating func next() -> UInt64 {
        value += 1
        return value
    }
}
