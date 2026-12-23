import IETF_RFC_8017
import ISO_8824_1
import ISO_8825_1
import Testing

func read(_ info: [UInt8]) throws(ISO.`8824`.`1`.Error) -> (IETF.RFC.`8017`.Algorithm, IETF.RFC.`8017`.Key) {
    try ISO.`8825`.`1`.DER.sequence(ISO.`8825`.`1`.DER.parse(info), identifier: .sequence) {
        (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) in
        let algorithm = try IETF.RFC.`8017`.Algorithm(derEncoded: &nodes)
        let key = try IETF.RFC.`8017`.Key(derEncoded: ISO.`8824`.`1`.BitString(derEncoded: &nodes).bytes)
        return (algorithm, key)
    }
}

extension `IETF.RFC.8017 Tests`.Test.Unit {

    static let message = Array("rule.codes".utf8)

    @Test
    func `an rsaEncryption key read from a SubjectPublicKeyInfo verifies an OpenSSL signature`() throws {
        let info = hex(
            """
            30819f300d06092a864886f70d010101050003818d0030818902818100af057cdeae7c5c0d410a756d2a0097019bdb
            b167493b81ddf5f042546c800449d2d6f70a439f6d88d562ccd00c14090cf8c615e4c29ef106b344dab9f5bcc03d58
            438969ff8a7a347cd3d717b4b1672a5861bd96c748383a45a205b3fa754b00b4ec83068bf863607527b14fc915d7d0
            dfd4539f5b1c0d9e55e35c489cb4beb50203010001
            """
        )
        let signature = hex(
            """
            7e12e7374dd085b66ed7d3131b153695d8f1e864279dbb99a754b48b81fdebe5a92cf32bbfd6fd83b487f0b51eba7b
            ca0f726c7051a971bc974caaa4e4777bfa1265d533af47645156b4736d034f397d8a63ac5f4a60d9901286d072dd7a
            b83b7df5cdc1d73e04e5d961e83bcf6083038ce4f91c99e0e5031579011c3a47f3ac
            """
        )
        let (algorithm, key) = try read(info)
        guard case .encryption = algorithm else {
            Issue.record("expected rsaEncryption, got \(algorithm)")
            return
        }
        #expect(key.bits == 1024)
        #expect(key.exponent == Integer(65_537))
        #expect(IETF.RFC.`8017`.RSASSA.PKCS1(.sha256).verify(signature, for: Self.message, key: key))
        #expect(!IETF.RFC.`8017`.RSASSA.PKCS1(.sha256).verify(signature, for: Self.message + [0], key: key))
    }

    @Test
    func `an RSASSA-PSS key read from a SubjectPublicKeyInfo takes its hash and salt length and verifies`() throws {
        let info = hex(
            """
            3081d3304106092a864886f70d01010a3034a00f300d06096086480165030402010500a11c301a06092a864886f70d
            010108300d06096086480165030402010500a20302012003818d0030818902818100d197be00edea4e0536d714261b
            586901061707b12492d7927ca886baf51857fcc1566988b54c7a246cce4bdca4798dae645fdb0530949ebd3921627a
            f2ff5f723602e6894b55e3baa0ac2cc7a40c43d9751cf72a24306ae8a10d9e63027bfb6af418b1c2ab0126c3f86c26
            cc3cb1c4ce40ee5c39396616d17eb96aafd2596e2d0203010001
            """
        )
        let signature = hex(
            """
            bcee0f950271541b1371fb542d3cfd3be1819a17efa7e62186fe191fcfcdeeb663b64bc237dffba6450f001b805617
            1a7f6d020bb5ff3993585cbcfbfd6ec39be71791e06d58eb2596d6ba82fecc03f92c91c7212d705873e45c1220400e
            bb729112f5bad8038e13690d2ea554521f317ae11a62c4e68de0e74d16884599fdf6
            """
        )
        let (algorithm, key) = try read(info)
        guard case .pss(let scheme) = algorithm else {
            Issue.record("expected RSASSA-PSS, got \(algorithm)")
            return
        }
        #expect(scheme.hash.outputLength == 32)
        #expect(scheme.saltLength == 32)
        #expect(scheme.verify(signature, for: Self.message, key: key))
        #expect(!scheme.verify(signature, for: Self.message + [0], key: key))
    }

    @Test
    func `the PKCS #1 v1.5 signature identifiers name their hash`() throws {
        let sha256 = try IETF.RFC.`8017`.Algorithm(derEncoded: hex("300d06092a864886f70d01010b0500"))
        let sha384 = try IETF.RFC.`8017`.Algorithm(derEncoded: hex("300d06092a864886f70d01010c0500"))
        guard case .pkcs1(let first) = sha256, case .pkcs1(let second) = sha384 else {
            Issue.record("expected PKCS #1 v1.5 signature algorithms")
            return
        }
        #expect(first.hash.outputLength == 32)
        #expect(second.hash.outputLength == 48)
        #expect(IETF.RFC.`8017`.Identifier.sha256WithRSAEncryption.description == "1.2.840.113549.1.1.11")
    }

    @Test
    func `algorithm parameters that RFC 8017 does not allow are refused`() throws {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`8017`.Algorithm(derEncoded: hex("300b06092a864886f70d010101"))
        }
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`8017`.Algorithm(derEncoded: hex("300b06092a864886f70d01010a"))
        }
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`8017`.Algorithm(
                derEncoded: hex("301e06092a864886f70d01010a3011a00f300d06096086480165030402010500")
            )
        }
        let parameters = """
            304106092a864886f70d01010a3034a00f300d06096086480165030402010500a11c301a06092a864886f70d01
            0108300d06096086480165030402010500a2030201
            """
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`8017`.Algorithm(derEncoded: hex(parameters + "14"))
        }
        if case .pss(let scheme) = try IETF.RFC.`8017`.Algorithm(derEncoded: hex(parameters + "15")) {
            #expect(scheme.saltLength == 21)
        } else {
            Issue.record("expected RSASSA-PSS with a salt length of 21")
        }
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`8017`.Algorithm(derEncoded: hex("300906072a8648ce3d0201"))
        }
    }

    @Test
    func `RSASSA-PSS parameters that write the trailer field are refused`() throws {
        let parameters = """
            304606092a864886f70d01010a3039a00f300d06096086480165030402010500a11c301a06092a864886f70d01\
            0108300d06096086480165030402010500a203020120a3030201
            """
        for trailer in ["01", "02"] {
            #expect(throws: ISO.`8824`.`1`.Error.self) {
                try IETF.RFC.`8017`.Algorithm(derEncoded: hex(parameters + trailer))
            }
        }
    }

    @Test
    func `an RSAPublicKey with a negative or even modulus is refused`() throws {
        let modulus = [UInt8](repeating: 0xff, count: 64)
        let exponent: [UInt8] = [0x02, 0x03, 0x01, 0x00, 0x01]
        let positive = [0x30, 0x48, 0x02, 0x41, 0x00] + modulus + exponent
        let negative = [0x30, 0x47, 0x02, 0x40] + modulus + exponent
        let even = [0x30, 0x48, 0x02, 0x41, 0x00] + modulus.dropLast() + [0xfe] + exponent
        #expect(try IETF.RFC.`8017`.Key(derEncoded: positive).bits == 512)
        #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`8017`.Key(derEncoded: negative) }
        #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`8017`.Key(derEncoded: even) }
    }
}

extension `IETF.RFC.8017 Tests`.Test.Unit {

    @Test
    func `an RSAPublicKey written as DER is the RSAPublicKey it was read from`() throws {
        let encoded = hex(
            """
            30818902818100af057cdeae7c5c0d410a756d2a0097019bdbb167493b81ddf5f042546c800449d2d6f70a439f6d88
            d562ccd00c14090cf8c615e4c29ef106b344dab9f5bcc03d58438969ff8a7a347cd3d717b4b1672a5861bd96c74838
            3a45a205b3fa754b00b4ec83068bf863607527b14fc915d7d0dfd4539f5b1c0d9e55e35c489cb4beb50203010001
            """
        )
        let key = try IETF.RFC.`8017`.Key(derEncoded: encoded)
        #expect(key.der == encoded)
    }
}
