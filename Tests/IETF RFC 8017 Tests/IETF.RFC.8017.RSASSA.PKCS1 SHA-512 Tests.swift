import IETF_RFC_8017
import ISO_8824_1
import ISO_8825_1
import Testing

extension `IETF.RFC.8017 Tests`.Test.Unit {

    static let sha512Modulus = hex(
        """
        b8080999a199b2948ff12d7516a0eb9d2baa66293416b0e87718b0697972d40c
        76f898a31bae863b121ece67a01c39f09aa2e7e32df34fc17286ade31d7b7e32
        ec6162b90cd6acc767748d40498139a6c2f696f4c6db23da85366b717494893d
        11989d0616b6c32ffa3a0c75e70883050a0080ccaf15c5c063453c4a367893ff
        3fc4ed5f92659e037076a85848e538667896e215455883206e60dff2149342f4
        85637c4e7cbec075c2061e8243754a9613a4b4de17a2ed75a7d4ec2fa6db18eb
        f56e630f51693fafbb69a5a6373436d4bb69ab0c8433e6929db6b512320c587a
        53340bee2eb7712112f2ec24c7754d86dfe80e837f6875d6559e20caa03892d7
        """
    )

    static let sha512Signature = hex(
        """
        7b54379fe43633a392ea60a3a9c500125845b733dce09755dafaa1dbcf39eec1
        5c769df8b6bd5488cc9560f6e8f25d1784e12db495ec237a986fc72f4f658e55
        30e334b3a82fa22e427f052c2ba667a52cfad6e4fd85d137da33f693dc18c259
        3a0b38265dceae9903ffaf148e390ff0a4c5836ca1febad1d3626837bb92676d
        392b49fd95f3e7cc89618f16cac1c58f84c3cb887367240f4a4ac00d001eb133
        47e5859874e80cb499c7a634c650e5a7db507b34ee0d0411691646e74e7ffb3e
        19b1c75e531891697689929876fa54a5395a800cf9de7afd3c6ed386509c2071
        881b682babdd9008ba818e5600b5d79b5d635552c86d6c2a9e98b514dfd15b37
        """
    )

    @Test
    func `a PKCS #1 v1.5 SHA-512 signature made with OpenSSL is verified, and a flipped byte is refused`() throws {
        let key = try #require(IETF.RFC.`8017`.Key(modulus: Self.sha512Modulus, exponent: hex("010001")))
        let algorithm = try IETF.RFC.`8017`.Algorithm(derEncoded: hex("300d06092a864886f70d01010d0500"))
        guard case .pkcs1(let scheme) = algorithm else {
            Issue.record("expected sha512WithRSAEncryption to be a PKCS #1 v1.5 algorithm")
            return
        }
        #expect(scheme.hash.outputLength == 64)
        let message = Array("sample".utf8)
        #expect(scheme.verify(Self.sha512Signature, for: message, key: key))
        var flipped = Self.sha512Signature
        flipped[100] ^= 0x01
        #expect(!scheme.verify(flipped, for: message, key: key))
        #expect(!scheme.verify(Self.sha512Signature, for: message + [0], key: key))
        #expect(IETF.RFC.`8017`.Identifier.sha512WithRSAEncryption.description == "1.2.840.113549.1.1.13")
    }
}
