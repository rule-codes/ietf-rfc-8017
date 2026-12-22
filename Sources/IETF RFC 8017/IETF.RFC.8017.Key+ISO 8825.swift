public import ISO_8824
public import ISO_8825

extension IETF.RFC.`8017`.Key: ISO.`8825`.DER.Parseable {

    public init(derEncoded node: ISO.`8825`.Node) throws(ISO.`8824`.Error) {
        self = try ISO.`8825`.DER.sequence(node, identifier: .sequence) {
            (nodes: inout ISO.`8825`.Node.Collection.Iterator) throws(ISO.`8824`.Error) -> Self in
            let modulus = try ArraySlice<UInt8>(derEncoded: &nodes)
            let exponent = try ArraySlice<UInt8>(derEncoded: &nodes)
            guard let key = Self(modulus: Array(modulus), exponent: Array(exponent)) else {
                throw ISO.`8824`.Error.invalidASN1Object(reason: "RSAPublicKey is not a valid RSA public key")
            }
            return key
        }
    }
}

extension IETF.RFC.`8017`.Key: ISO.`8825`.DER.Serializable {

    public func serialize(into coder: inout ISO.`8825`.DER.Serializer) throws(ISO.`8824`.Error) {
        guard let modulus = IETF.RFC.`8017`.octets(modulus, length: length),
            let exponent = IETF.RFC.`8017`.octets(exponent, length: IETF.RFC.`8017`.length(of: exponent))
        else {
            throw ISO.`8824`.Error.invalidASN1Object(reason: "RSAPublicKey has an integer that does not fit its length")
        }
        try coder.appendConstructedNode(identifier: .sequence) {
            (coder: inout ISO.`8825`.DER.Serializer) throws(ISO.`8824`.Error) in
            try coder.serialize(ArraySlice(modulus))
            try coder.serialize(ArraySlice(exponent))
        }
    }
}

extension IETF.RFC.`8017`.Key {

    public var der: [UInt8] {
        var coder = ISO.`8825`.DER.Serializer()
        do throws(ISO.`8824`.Error) {
            try coder.serialize(self)
        } catch {
            return []
        }
        return coder.serializedBytes
    }
}
