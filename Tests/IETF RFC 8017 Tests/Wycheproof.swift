import IETF_RFC_8017
import Testing

enum Wycheproof {

    static let repository = "https://github.com/C2SP/wycheproof"
    static let commit = "cb2308fa39a7451e03405ef4796d62dc9924d82d"
    static let licence = "Apache-2.0, a copy in Fixtures/Wycheproof LICENSE"

    struct Group: Sendable {
        let modulus: String
        let exponent: String
        var privateExponent: String = ""
        var subjectPublicKeyInfo: String = ""
        var hash: IETF.RFC.`8017`.Hash = .sha256
        var saltLength: UInt = 0
        let tests: [Wycheproof.Test]
    }

    struct Test: Sendable {
        let id: Int
        let comment: String
        let message: String
        let signature: String
        let valid: Bool
    }

    struct Table: Sendable, CustomTestStringConvertible {
        let testDescription: String
        let groups: [Wycheproof.Group]

        init(_ testDescription: String, _ groups: [Wycheproof.Group]) {
            self.testDescription = testDescription
            self.groups = groups
        }
    }

    enum Signature {}

    enum PSS {}

    enum Generation {}
}
