internal import Byte
internal import CPU
internal import Cardinal
public import Residue

extension IETF.RFC.`8017` {

    @frozen public struct PrivateKey {

        public let publicKey: Key

        @usableFromInline
        let modulus: Residue.Modulus

        @usableFromInline
        let exponent: [UInt8]

        @usableFromInline
        let factors: Factors?

        public init?(modulus: [UInt8], publicExponent: [UInt8], privateExponent: [UInt8]) {
            guard let key = Key(modulus: modulus, exponent: publicExponent),
                let n = IETF.RFC.`8017`.modulus(key.octets),
                let d = IETF.RFC.`8017`.exponent(privateExponent, below: key.octets)
            else { return nil }
            let two = Residue(bigEndian: ([2] as [UInt8]).span, modulo: n)
            let exponent = key.exponent.magnitude.bytes.map({ $0.bitPattern })
            let restored = two.power(exponent.span).power(d.span)
            guard
                IETF.RFC.`8017`.matching({ () throws(Residue.Error) in try restored.equals(two).released }) == true
            else { return nil }
            self.publicKey = key
            self.modulus = n
            self.exponent = d
            self.factors = nil
        }

        public init?(
            modulus: [UInt8],
            publicExponent: [UInt8],
            privateExponent: [UInt8],
            prime1: [UInt8],
            prime2: [UInt8],
            exponent1: [UInt8],
            exponent2: [UInt8],
            coefficient: [UInt8]
        ) {
            guard let key = Key(modulus: modulus, exponent: publicExponent),
                let n = IETF.RFC.`8017`.modulus(key.octets),
                let d = IETF.RFC.`8017`.exponent(privateExponent, below: key.octets),
                IETF.RFC.`8017`.exponent([1], below: d) != nil,
                let factors = IETF.RFC.`8017`.matching({ () throws(Residue.Error) in
                    try Factors(
                        prime1,
                        prime2,
                        exponents: (exponent1, exponent2),
                        coefficient: coefficient,
                        key: key,
                        modulus: n
                    )
                })
            else { return nil }
            self.publicKey = key
            self.modulus = n
            self.exponent = d
            self.factors = factors
        }
    }
}

extension IETF.RFC.`8017` {

    static func signing(
        _ encoded: [UInt8],
        key: PrivateKey,
        using generator: inout some RandomNumberGenerator
    ) -> [UInt8]? {
        guard Integer(Integer.Natural(bigEndian: [Byte](bitPatterns: encoded))) < key.publicKey.modulus else { return nil }
        let blinding = [UInt8].random(count: 16, using: &generator)
        let exponent = key.publicKey.exponent.magnitude.bytes.map({ $0.bitPattern })
        let half = ((key.publicKey.modulus + .one) >> 1).magnitude.bytes.map({ $0.bitPattern })
        return matching { () throws(Residue.Error) in
            try signing(encoded, key: key, exponent: exponent, half: half, blinding: blinding)
        }
    }

    @inline(never)
    private static func signing(
        _ encoded: [UInt8],
        key: PrivateKey,
        exponent: [UInt8],
        half: [UInt8],
        blinding: [UInt8]
    ) throws(Residue.Error) -> [UInt8]? {
        let (secret, blinding) = (IETF.RFC.`8017`.secret(key.exponent), IETF.RFC.`8017`.secret(blinding))
        let message = Residue(bigEndian: encoded.span, modulo: key.modulus)
        let factor = Residue(bigEndian: ([2] as [UInt8]).span, modulo: key.modulus).power(blinding.span)
        let inverse = Residue(bigEndian: half.span, modulo: key.modulus).power(blinding.span)
        let blinded = try message * factor.power(exponent.span)
        let signed = try (key.factors?.power(blinded) ?? blinded.power(secret.span)) * inverse
        guard try signed.power(exponent.span).equals(message).released else { return nil }
        let signature = signed.bytes
        CPU.Secret.release(signature.span.bytes)
        return signature
    }
}

extension IETF.RFC.`8017`.PrivateKey: Swift.Equatable {

    public static func == (lhs: Self, rhs: Self) -> Bool {
        guard lhs.publicKey == rhs.publicKey, IETF.RFC.`8017`.equal(lhs.exponent, rhs.exponent) else { return false }
        return lhs.factors?.first.modulus == rhs.factors?.first.modulus
    }
}

extension IETF.RFC.`8017`.PrivateKey: Swift.Hashable {

    public func hash(into hasher: inout Hasher) {
        hasher.combine(publicKey)
    }
}
