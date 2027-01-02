public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`8017`.RSASSA.PSS: ISO.`8825`.`1`.DER.Parseable {

    public init(derEncoded node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: .sequence) {
            (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            let hash = try ISO.`8825`.`1`.DER.optionalExplicitlyTagged(&nodes, tagNumber: 0, tagClass: .contextSpecific) {
                (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) -> ISO.`8824`.`1`.ObjectIdentifier in
                try Self.hash(node)
            }
            let mask = try ISO.`8825`.`1`.DER.optionalExplicitlyTagged(&nodes, tagNumber: 1, tagClass: .contextSpecific) {
                (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) -> ISO.`8824`.`1`.ObjectIdentifier in
                try ISO.`8825`.`1`.DER.sequence(node, identifier: .sequence) {
                    (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> ISO.`8824`.`1`.ObjectIdentifier in
                    let identifier = try ISO.`8824`.`1`.ObjectIdentifier(derEncoded: &nodes)
                    guard identifier == IETF.RFC.`8017`.Identifier.mgf1, let parameters = nodes.next() else {
                        throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "RSASSA-PSS mask generation must be MGF1")
                    }
                    return try Self.hash(parameters)
                }
            }
            let salt = try ISO.`8825`.`1`.DER.decodeDefaultExplicitlyTagged(
                &nodes,
                tagNumber: 2,
                tagClass: .contextSpecific,
                defaultValue: 20
            ) { (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) -> Int in
                try Int(derEncoded: node)
            }
            _ = try ISO.`8825`.`1`.DER.decodeDefaultExplicitlyTagged(
                &nodes,
                tagNumber: 3,
                tagClass: .contextSpecific,
                defaultValue: 1
            ) { (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) -> Int in
                let trailer = try Int(derEncoded: node)
                guard trailer == 1 else {
                    throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "RSASSA-PSS trailer field must be 1")
                }
                return trailer
            }
            guard hash != IETF.RFC.`8017`.Identifier.sha1, mask != IETF.RFC.`8017`.Identifier.sha1 else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "DER leaves out the default RSASSA-PSS hash, SHA-1")
            }
            let named = hash ?? IETF.RFC.`8017`.Identifier.sha1
            guard (mask ?? IETF.RFC.`8017`.Identifier.sha1) == named else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "RSASSA-PSS MGF1 hash must be the message hash")
            }
            let function: IETF.RFC.`8017`.Hash
            switch named {
            case IETF.RFC.`8017`.Identifier.sha1: function = .sha1
            case IETF.RFC.`8017`.Identifier.sha224: function = .sha224
            case IETF.RFC.`8017`.Identifier.sha256: function = .sha256
            case IETF.RFC.`8017`.Identifier.sha384: function = .sha384
            case IETF.RFC.`8017`.Identifier.sha512: function = .sha512
            case IETF.RFC.`8017`.Identifier.sha512_224: function = .sha512_224
            case IETF.RFC.`8017`.Identifier.sha512_256: function = .sha512_256

            default:
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "RSASSA-PSS hash must be one of RFC 8017")
            }
            guard let salt = UInt(exactly: salt) else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "RSASSA-PSS salt length must not be negative")
            }
            return Self(function, saltLength: Cardinal(salt))
        }
    }

    static func hash(_ node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) -> ISO.`8824`.`1`.ObjectIdentifier {
        try ISO.`8825`.`1`.DER.sequence(node, identifier: .sequence) {
            (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> ISO.`8824`.`1`.ObjectIdentifier in
            let identifier = try ISO.`8824`.`1`.ObjectIdentifier(derEncoded: &nodes)
            if let parameters = nodes.next() {
                _ = try ISO.`8824`.`1`.Null(derEncoded: parameters)
            }
            return identifier
        }
    }
}
