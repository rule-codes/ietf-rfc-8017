public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`8017` {

    @frozen public enum Algorithm {

        case encryption

        case pkcs1(IETF.RFC.`8017`.RSASSA.PKCS1)

        case pss(IETF.RFC.`8017`.RSASSA.PSS)
    }
}

extension IETF.RFC.`8017`.Algorithm {

    public init(
        identifier: ISO.`8824`.`1`.ObjectIdentifier,
        parameters: ISO.`8825`.`1`.Node?
    ) throws(ISO.`8824`.`1`.Error) {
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

        case IETF.RFC.`8017`.Identifier.sha224WithRSAEncryption:
            try Self.null(parameters)
            self = .pkcs1(.init(.sha224))

        case IETF.RFC.`8017`.Identifier.sha512_224WithRSAEncryption:
            try Self.null(parameters)
            self = .pkcs1(.init(.sha512_224))

        case IETF.RFC.`8017`.Identifier.sha512_256WithRSAEncryption:
            try Self.null(parameters)
            self = .pkcs1(.init(.sha512_256))

        case IETF.RFC.`8017`.Identifier.rsassaPSS:
            guard let parameters else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "RSASSA-PSS parameters must be present")
            }
            self = .pss(try IETF.RFC.`8017`.RSASSA.PSS(derEncoded: parameters))

        default:
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "Not an RSA algorithm of RFC 8017: \(identifier)")
        }
    }

    static func null(_ parameters: ISO.`8825`.`1`.Node?) throws(ISO.`8824`.`1`.Error) {
        guard let parameters else {
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "RSA algorithm parameters must be NULL")
        }
        _ = try ISO.`8824`.`1`.Null(derEncoded: parameters)
    }
}

extension IETF.RFC.`8017`.Algorithm: ISO.`8825`.`1`.DER.Parseable {

    public init(derEncoded node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: .sequence) {
            (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            let identifier = try ISO.`8824`.`1`.ObjectIdentifier(derEncoded: &nodes)
            return try Self(identifier: identifier, parameters: nodes.next())
        }
    }
}
