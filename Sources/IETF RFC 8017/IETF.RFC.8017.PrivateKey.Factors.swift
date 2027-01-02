internal import CPU
public import Residue

extension IETF.RFC.`8017`.PrivateKey {

    @usableFromInline
    struct Factors: Sendable {

        let first: Half

        let second: Half

        let coefficient: Residue

        let prime: Residue

        init?(
            _ prime1: [UInt8],
            _ prime2: [UInt8],
            exponents: ([UInt8], [UInt8]),
            coefficient: [UInt8],
            key: IETF.RFC.`8017`.Key,
            modulus: Residue.Modulus
        ) throws(Residue.Error) {
            let p = IETF.RFC.`8017`.significant(prime1)
            let q = IETF.RFC.`8017`.significant(prime2)
            guard try IETF.RFC.`8017`.product(p, q, is: key.octets),
                let first = Half(prime: p, exponent: exponents.0, key: key),
                let second = Half(prime: q, exponent: exponents.1, key: key),
                let inverse = IETF.RFC.`8017`.exponent(coefficient, below: p)
            else { return nil }
            self.first = first
            self.second = second
            self.coefficient = Residue(bigEndian: inverse.span, modulo: first.modulus)
            self.prime = Residue(bigEndian: q.span, modulo: modulus)
            let product = try self.coefficient * Residue(bigEndian: q.span, modulo: first.modulus)
            guard try product.equals(.one(modulo: first.modulus)).released else { return nil }
        }
    }
}

extension IETF.RFC.`8017`.PrivateKey.Factors {

    func power(_ value: Residue) throws(Residue.Error) -> Residue {
        let bytes = value.bytes
        let m1 = first.power(bytes)
        let m2 = second.power(bytes).bytes
        let h = try (m1 - Residue(bigEndian: m2.span, modulo: first.modulus)) * coefficient
        return try Residue(bigEndian: m2.span, modulo: value.modulus)
            + prime * Residue(bigEndian: h.bytes.span, modulo: value.modulus)
    }
}
