import Testing

enum ACVP {

    static let repository = "https://github.com/usnistgov/ACVP-Server"
    static let commit = "3adf0837732eab0f801b387692b2db2166687208"
    static let licence = "the notice of NIST, the source, with a copy in Fixtures/ACVP LICENSE"

    struct Group: Sendable, CustomTestStringConvertible {
        enum Scheme: Sendable {
            case pkcs1
            case pss
        }

        enum Hash: Sendable {
            case sha1
            case sha224
            case sha256
        }

        let scheme: Scheme
        let hash: Hash
        let saltLength: UInt
        let modulus: String
        let exponent: String
        let tests: [ACVP.Signed]

        var testDescription: String {
            "\(scheme) \(hash) \(modulus.count * 4) bits, from case \(tests.first?.id ?? 0)"
        }
    }

    struct Signed: Sendable {
        let id: Int
        let reason: String
        let message: String
        let signature: String
        let valid: Bool
    }

    struct Primitive: Sendable, CustomTestStringConvertible {
        enum Mode: Sendable {
            case standard
            case crt
        }

        let id: Int
        let mode: Mode
        let modulus: String
        let publicExponent: String
        let privateExponent: String
        let prime1: String
        let prime2: String
        let exponent1: String
        let exponent2: String
        let coefficient: String
        let message: String
        let signature: String
        let valid: Bool

        var testDescription: String { "\(id): \(mode) \(modulus.count * 4) bits" }
    }

    enum Signature {}
}
