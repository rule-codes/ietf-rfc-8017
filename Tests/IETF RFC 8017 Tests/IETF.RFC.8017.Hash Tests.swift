import IETF_RFC_8017
import Testing

@Suite struct `IETF.RFC.8017.Hash Tests` {

    private static func hash(length: UInt, wrongFor count: Int? = nil, giving wrong: Int = 0) -> IETF.RFC.`8017`.Hash? {
        IETF.RFC.`8017`.Hash(outputLength: Cardinal(length), prefix: [UInt8](repeating: 0x30, count: 19)) { bytes in
            let sum = bytes.reduce(into: 7 as UInt8) { $0 = $0 &* 31 &+ $1 }
            return [UInt8](repeating: sum, count: bytes.count == count ? wrong : Int(length))
        }
    }

    @Test
    func `a hash has an output of one octet or more`() {
        #expect(Self.hash(length: 1)?.outputLength == 1)
        for length in [0, UInt(Int.max) + 1, .max] {
            #expect(IETF.RFC.`8017`.Hash(outputLength: Cardinal(length), prefix: []) { $0 } == nil)
        }
    }

    @Test
    func `a hash gives no digest of another length than it states`() {
        #expect(Self.hash(length: 32)?([1, 2, 3])?.count == 32)
        #expect(Self.hash(length: 32, wrongFor: 3, giving: 31)?([1, 2, 3]) == nil)
        #expect(Self.hash(length: 32, wrongFor: 3, giving: 33)?([1, 2, 3]) == nil)
    }

    @Test
    func `RSASSA-PKCS1-v1_5 takes the longest digest that leaves eight octets of padding`() throws {
        let key = try #require(Parts().key)
        let longest = IETF.RFC.`8017`.RSASSA.PKCS1(try #require(Self.hash(length: 34)))
        let signature = try #require(longest.sign(Parts.message, key: key))
        #expect(longest.verify(signature, for: Parts.message, key: key.publicKey))
        for hash in [Self.hash(length: 35), Self.hash(length: 34, wrongFor: Parts.message.count)] {
            let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(try #require(hash))
            #expect(scheme.sign(Parts.message, key: key) == nil)
            #expect(!scheme.verify(signature, for: Parts.message, key: key.publicKey))
        }
    }

    @Test(arguments: [10, 56, 36], [0, 31, 33])
    func `RSASSA-PSS neither signs nor verifies with a hash that gives another length`(count: Int, wrong: Int) throws {
        let key = try #require(Parts().key)
        let right = IETF.RFC.`8017`.RSASSA.PSS(try #require(Self.hash(length: 32)), saltLength: 16)
        let signature = try #require(right.sign(Parts.message, key: key))
        #expect(right.verify(signature, for: Parts.message, key: key.publicKey))
        let hash = try #require(Self.hash(length: 32, wrongFor: count, giving: wrong))
        let scheme = IETF.RFC.`8017`.RSASSA.PSS(hash, saltLength: 16)
        #expect(scheme.sign(Parts.message, key: key) == nil)
        #expect(!scheme.verify(signature, for: Parts.message, key: key.publicKey))
    }

    @Test
    func `RSASSA-PSS neither signs nor verifies with an output longer than the key`() throws {
        let key = try #require(Parts().key)
        let hash = try #require(IETF.RFC.`8017`.Hash(outputLength: Cardinal(UInt(Int.max)), prefix: []) { $0 })
        let scheme = IETF.RFC.`8017`.RSASSA.PSS(hash)
        #expect(scheme.sign(Parts.message, key: key) == nil)
        #expect(!scheme.verify([UInt8](repeating: 1, count: 64), for: Parts.message, key: key.publicKey))
    }
}
