public import ISO_8824
public import ISO_8825

extension IETF.RFC.`8017` {

    @frozen public enum Algorithm: Sendable {

        case encryption

        case pkcs1(IETF.RFC.`8017`.RSASSA.PKCS1)

        case pss(IETF.RFC.`8017`.RSASSA.PSS)
    }
}

extension IETF.RFC.`8017`.Algorithm {

    public init(
        identifier: ISO.`8824`.ObjectIdentifier,
        parameters: ISO.`8825`.Node?
    ) throws(ISO.`8824`.Error) {
        switch identifier {
        case IETF.RFC.`8017`.Identifier.rsaEncryption:
            try Self.null(parameters)
            self = .encryption

        case IETF.RFC.`8017`.Identifier.sha256WithRSAEncryption:
            try Self.null(parameters)
            self = .pkcs1(.init(.sha256))

        case IETF.RFC.`8017`.Identifier.sha384WithRSAEncryption:
            try Self.null(parameters)
            self = .pkcs1(.init(.sha384))

        case IETF.RFC.`8017`.Identifier.sha512WithRSAEncryption:
            try Self.null(parameters)
            self = .pkcs1(.init(.sha512))

        case IETF.RFC.`8017`.Identifier.rsassaPSS:
            guard let parameters else {
                throw ISO.`8824`.Error.invalidASN1Object(reason: "RSASSA-PSS default parameters name SHA-1")
            }
            self = .pss(try IETF.RFC.`8017`.RSASSA.PSS(derEncoded: parameters))

        default:
            throw ISO.`8824`.Error.invalidASN1Object(reason: "Not an RSA algorithm of RFC 8017: \(identifier)")
        }
    }

    static func null(_ parameters: ISO.`8825`.Node?) throws(ISO.`8824`.Error) {
        guard let parameters else {
            throw ISO.`8824`.Error.invalidASN1Object(reason: "RSA algorithm parameters must be NULL")
        }
        _ = try ISO.`8824`.Null(derEncoded: parameters)
    }
}

extension IETF.RFC.`8017`.Algorithm: ISO.`8825`.DER.Parseable {

    public init(derEncoded node: ISO.`8825`.Node) throws(ISO.`8824`.Error) {
        self = try ISO.`8825`.DER.sequence(node, identifier: .sequence) {
            (nodes: inout ISO.`8825`.Node.Collection.Iterator) throws(ISO.`8824`.Error) -> Self in
            let identifier = try ISO.`8824`.ObjectIdentifier(derEncoded: &nodes)
            return try Self(identifier: identifier, parameters: nodes.next())
        }
    }
}
