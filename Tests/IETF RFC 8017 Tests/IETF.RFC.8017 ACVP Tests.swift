import Byte
import Cardinal
import NIST_FIPS_180
import Testing

@testable import IETF_RFC_8017

@Suite
struct `IETF.RFC.8017 ACVP Tests` {

    static let sha224 = IETF.RFC.`8017`.Hash(
        length: 28,
        prefix: [0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04, 0x05, 0x00, 0x04, 0x1c]
    ) { bytes in
        NIST.FIPS.`180`.SHA224.digest(bytes.map(Byte.init(_:))).bytes.map(\.underlying)
    }

    static func hash(_ hash: ACVP.Group.Hash) -> IETF.RFC.`8017`.Hash {
        switch hash {
        case .sha1: .sha1
        case .sha224: sha224
        case .sha256: .sha256
        }
    }

    static func expect(_ group: ACVP.Group) throws {
        let key = try #require(IETF.RFC.`8017`.Key(modulus: hex(group.modulus), exponent: hex(group.exponent)))
        let hash = hash(group.hash)
        for test in group.tests {
            let verified =
                switch group.scheme {
                case .pkcs1:
                    IETF.RFC.`8017`.RSASSA.PKCS1(hash).verify(hex(test.signature), for: hex(test.message), key: key)

                case .pss:
                    IETF.RFC.`8017`.RSASSA.PSS(hash, saltLength: Cardinal(group.saltLength))
                        .verify(hex(test.signature), for: hex(test.message), key: key)
                }
            #expect(verified == test.valid, "case \(test.id): \(test.reason)")
        }
    }

    @Test(arguments: ACVP.Signature.verification5)
    func `a FIPS 186-5 signature is accepted exactly when NIST states that it passes`(group: ACVP.Group) throws {
        try Self.expect(group)
    }

    @Test(arguments: ACVP.Signature.verification4)
    func `a FIPS 186-4 signature is accepted exactly when NIST states that it passes`(group: ACVP.Group) throws {
        try Self.expect(group)
    }

    @Test(arguments: ACVP.Signature.generation)
    func `NIST's sample signatures verify`(group: ACVP.Group) throws {
        try Self.expect(group)
    }

    static func key(_ test: ACVP.Primitive) -> IETF.RFC.`8017`.PrivateKey? {
        switch test.mode {
        case .standard:
            IETF.RFC.`8017`.PrivateKey(
                modulus: hex(test.modulus),
                publicExponent: hex(test.publicExponent),
                privateExponent: hex(test.privateExponent)
            )

        case .crt:
            IETF.RFC.`8017`.PrivateKey(
                modulus: hex(test.modulus),
                publicExponent: hex(test.publicExponent),
                privateExponent: hex(test.privateExponent),
                prime1: hex(test.prime1),
                prime2: hex(test.prime2),
                exponent1: hex(test.exponent1),
                exponent2: hex(test.exponent2),
                coefficient: hex(test.coefficient)
            )
        }
    }

    @Test(arguments: ACVP.Signature.primitive)
    func `the signature primitive gives NIST's signature, and none for a message of n or more`(
        test: ACVP.Primitive
    ) throws {
        let key = try #require(Self.key(test))
        var generator = SystemRandomNumberGenerator()
        let signature = IETF.RFC.`8017`.signing(hex(test.message), key: key, using: &generator)
        #expect(signature == (test.valid ? hex(test.signature) : nil))
    }
}
