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
