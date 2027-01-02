import Byte
import CPU
import IETF_RFC_8017
import ISO_8825_1
import Testing

struct Parts {

    static let message = Array("rule.codes".utf8)

    var modulus = hex("00d1586e910fdb7f0d0c24232977ab285eb5e9cdb1c240babc6e63b2a7c006187ebcd2d9d25eaccc172b1fd5eafbf4d4419eb017235ca6de0a9070e797ec54ee4f")
    var publicExponent = hex("010001")
    var privateExponent = hex("0082eb33d2424179961646af3aaa9cfe55249cbfc76ffcfd0b045a130b375a588c201e55f5ef9b1969859fb74ebbbc15b1e7712b0e159496af9f93e9434c8a2b59")
    var prime1 = hex("00efa79c0a65328e5c437989486cde0a8b23f33427d1f1f5eaf22026af1bf2c03b")
    var prime2 = hex("00df9f9eab99cdef06356cf74d92b350916d1bb35f607da055b23e626f3d4b9cfd")
    var exponent1 = hex("00959feabf5ec13aba85f21a711a6f62dbce3d2881f804fe098ad3e1f3101af643")
    var exponent2 = hex("0087d78be88c06d8133a73160b6e7935111269885e00dc6f807f457c403cc8e8f5")
    var coefficient = hex("00be476e0f09e7b63708eff22c855419ad951340a5f823e42174870c2c2e0a5a56")

    var key: IETF.RFC.`8017`.PrivateKey? {
        defer { release() }
        return IETF.RFC.`8017`.PrivateKey(
            modulus: modulus,
            publicExponent: publicExponent,
            privateExponent: privateExponent,
            prime1: prime1,
            prime2: prime2,
            exponent1: exponent1,
            exponent2: exponent2,
            coefficient: coefficient
        )
    }

    var bare: IETF.RFC.`8017`.PrivateKey? {
        defer { release() }
        return IETF.RFC.`8017`.PrivateKey(modulus: modulus, publicExponent: publicExponent, privateExponent: privateExponent)
    }

    func release() {
        for part in [modulus, publicExponent, privateExponent, prime1, prime2, exponent1, exponent2, coefficient] {
            CPU.Secret.release(part.span.bytes)
        }
    }

    static func number(_ bytes: some BidirectionalCollection<UInt8>) -> Integer { Integer(Integer.Natural(bigEndian: [Byte](bitPatterns: bytes))) }
}

@Suite struct `IETF.RFC.8017.PrivateKey.Check Tests` {

    @Test
    func `a private key takes exactly the CRT exponent that inverts the public exponent`() {
        let parts = Parts()
        #expect(parts.key != nil)
        let order = Parts.number(parts.prime1) - .one
        let exponent = Parts.number(parts.exponent1)
        for other in [.zero, .one, order - .one, order, order + .one, exponent - .one, exponent + .one, exponent + order] as [Integer] {
            var changed = parts
            changed.exponent1 = other.magnitude.bytes.map(\.bitPattern)
            #expect(changed.key == nil, "\(other)")
        }
        var padded = parts
        padded.exponent1 = [0, 0, 0] + parts.exponent1
        #expect(padded.key == parts.key)
    }

    @Test
    func `a private key refuses a private exponent that is not below the modulus`() {
        let parts = Parts()
        for exponent in [parts.modulus, [1] + [UInt8](repeating: 0, count: 65 - parts.privateExponent.count) + parts.privateExponent] {
            var changed = parts
            changed.privateExponent = exponent
            #expect(changed.key == nil)
            #expect(changed.bare == nil)
        }
        var padded = parts
        padded.privateExponent = [UInt8](repeating: 0, count: 70) + parts.privateExponent
        #expect(padded.key == parts.key)
    }

    @Test
    func `a private key takes a private exponent much shorter than the modulus`() throws {
        var changed = Parts()
        let period = Integer.lcm(Parts.number(changed.prime1) - .one, Parts.number(changed.prime2) - .one)
        let last = Parts.number(changed.modulus.suffix(3))
        let candidates = stride(from: 0xff_ffff, to: 0xff_0000, by: -2).lazy.map { Integer($0) }
        let exponent = try #require(candidates.first { Integer.gcd($0, period) == .one })
        #expect(exponent > last)
        changed.privateExponent = exponent.magnitude.bytes.map(\.bitPattern)
        changed.publicExponent = try #require(try exponent.inverse(modulo: period)).magnitude.bytes.map(\.bitPattern)
        let key = try #require(changed.bare)
        let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(.sha256)
        let signature = try #require(scheme.sign(Parts.message, key: key))
        #expect(scheme.verify(signature, for: Parts.message, key: key.publicKey))
    }

    @Test(arguments: [256, 264])
    func `a private key refuses primes whose product is the modulus only modulo a smaller number`(bits: Int) {
        var changed = Parts()
        let other = Parts.number(changed.modulus) - ((.one << bits) + .one) * Integer(2)
        changed.modulus = other.magnitude.bytes.map(\.bitPattern)
        #expect(IETF.RFC.`8017`.Key(modulus: changed.modulus, exponent: changed.publicExponent) != nil)
        #expect(changed.key == nil)
    }

    @Test
    func `a private key refuses primes that are too short, empty or one`() {
        for (prime1, prime2) in [([3], [5]), ([], []), ([1], Parts().modulus), (Parts().modulus, [1])] as [([UInt8], [UInt8])] {
            var changed = Parts()
            changed.prime1 = prime1
            changed.prime2 = prime2
            #expect(changed.key == nil)
        }
    }

    @Test(arguments: [0, 1, 9])
    func `zeros before a prime change nothing`(count: Int) {
        let parts = Parts()
        var padded = parts
        padded.prime1 = [UInt8](repeating: 0, count: count) + parts.prime1.drop { $0 == 0 }
        padded.prime2 = [UInt8](repeating: 0, count: count) + parts.prime2.drop { $0 == 0 }
        #expect(padded.key != nil)
        #expect(padded.key == parts.key)
    }

    @Test
    func `a private key refuses a modulus that is no public key`() {
        var changed = Parts()
        changed.modulus = []
        #expect(changed.key == nil)
        #expect(changed.bare == nil)
        #expect(IETF.RFC.`8017`.Key(modulus: [], exponent: [3]) == nil)
        #expect(IETF.RFC.`8017`.Key(modulus: [0, 0], exponent: [3]) == nil)
    }

    @Test
    func `private keys that differ in their modulus or their private exponent are not equal`() throws {
        let parts = Parts()
        let key = try #require(parts.bare)
        let period = Integer.lcm(Parts.number(parts.prime1) - .one, Parts.number(parts.prime2) - .one)
        var other = parts
        other.privateExponent = (Parts.number(parts.privateExponent) + period).magnitude.bytes.map(\.bitPattern)
        #expect(try #require(other.bare) != key)
        #expect(try #require(other.bare).publicKey == key.publicKey)
        #expect(try IETF.RFC.`8017`.PrivateKey(derEncoded: `IETF.RFC.8017 Tests`.Test.Unit.privateKey) != key)
    }
}
