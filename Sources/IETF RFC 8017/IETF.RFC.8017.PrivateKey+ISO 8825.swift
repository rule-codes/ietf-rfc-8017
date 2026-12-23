public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`8017`.PrivateKey: ISO.`8825`.`1`.DER.Parseable {

    public init(derEncoded node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: .sequence) {
            (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            let version = try ArraySlice<UInt8>(derEncoded: &nodes)
            guard version.isEmpty else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "RSAPrivateKey version must be two-prime")
            }
            let modulus = try ArraySlice<UInt8>(derEncoded: &nodes)
            let publicExponent = try ArraySlice<UInt8>(derEncoded: &nodes)
            let privateExponent = try ArraySlice<UInt8>(derEncoded: &nodes)
            let prime1 = try ArraySlice<UInt8>(derEncoded: &nodes)
            let prime2 = try ArraySlice<UInt8>(derEncoded: &nodes)
            let exponent1 = try ArraySlice<UInt8>(derEncoded: &nodes)
            let exponent2 = try ArraySlice<UInt8>(derEncoded: &nodes)
            let coefficient = try ArraySlice<UInt8>(derEncoded: &nodes)
            guard
                let key = Self(
                    modulus: Array(modulus),
                    publicExponent: Array(publicExponent),
                    privateExponent: Array(privateExponent),
                    prime1: Array(prime1),
                    prime2: Array(prime2),
                    exponent1: Array(exponent1),
                    exponent2: Array(exponent2),
                    coefficient: Array(coefficient)
                )
            else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "RSAPrivateKey is not a valid RSA private key")
            }
            return key
        }
    }
}
