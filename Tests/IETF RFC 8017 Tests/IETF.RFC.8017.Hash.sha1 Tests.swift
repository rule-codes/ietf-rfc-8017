import IETF_RFC_8017
import Testing

@Suite struct `IETF.RFC.8017.Hash.sha1 Tests` {

    static let sha1Modulus = hex(
        """
        df077b836c250cf842b4574eaf0c8066e58484d1cddcae8d4956ba0c5ceb7e86
        ed0927ace23f83e8d2647cd09840c029155751933334ad421772bbc469a50657
        67d217ea497d1a9988f1591bb4985c8eef3e85a4db8b789bf50d30c4bb5e7df9
        d7350f093bb0207bfd4b39736a958a279a14531ce032065013518344c83c746d
        76aa1f572b3f3c811a5e424fd1ffead8bcb7ce82c11367868d5f8a1f7f89f6e5
        e260b54685c42551195a2e9bf2f9a7f76e8a0e74a6c9e159d3b7a7b66788e2da
        005b791e71fcfc6c9b47b35b0ae18f61e1b4e297982735e17cbdf8eb5228b5b4
        693bde80720030e6b93a28a9c60c13f416c57300acab2ec945a5461880bf0339
        """
    )

    static let sha1Signature = hex(
        """
        30ed5b32940339314f984dbe12f9b3b81cf7e89212a5c8f0def733377d2ad8cb
        9961874128c5a071f1efa6f07417396ab6e836ba15d35ac95cb127d3d6a4eb1c
        3477a44d2033745e5a40ea9cb23d1b919621f4d8fa89a9cbc65245c9a6bbdb11
        d362d3663e18dd5a387bcd0522c7848961bb6bd3ba6a21fd896c813f9fadc3c2
        a4d51276bd7dd99a043c23db5d9eaa82dac07a0a472e87355d43f810b2ca1eef
        c72f875b7dffe2d1a84f9c591b94799151c5d824b22e86be3740eecc383b4d02
        c3950514342ecae14ee1d4c12f71701cd67e20651c05147a2127eb58184636e9
        103c5362c04d750f24ba9ecf58a80c5c56f6bf674f37adbf403ca681ff209501
        """
    )

    @Test
    func `a PKCS #1 v1.5 SHA-1 signature made with OpenSSL is verified, and a flipped byte is refused`() throws {
        let key = try #require(IETF.RFC.`8017`.Key(modulus: Self.sha1Modulus, exponent: hex("010001")))
        let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(.sha1)
        #expect(scheme.hash.outputLength == 20)
        let message = Array("abc".utf8)
        #expect(scheme.verify(Self.sha1Signature, for: message, key: key))
        var flipped = Self.sha1Signature
        flipped[100] ^= 0x01
        #expect(!scheme.verify(flipped, for: message, key: key))
        #expect(!scheme.verify(Self.sha1Signature, for: message + [0], key: key))
        #expect(!IETF.RFC.`8017`.RSASSA.PKCS1(.sha256).verify(Self.sha1Signature, for: message, key: key))
    }
}
