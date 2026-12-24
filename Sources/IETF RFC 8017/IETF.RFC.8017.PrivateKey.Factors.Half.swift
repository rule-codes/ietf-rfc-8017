internal import CPU
internal import Residue

extension IETF.RFC.`8017`.PrivateKey.Factors {

    struct Half: Sendable {

        let modulus: Residue.Modulus

        let exponent: [UInt8]
    }
}

extension IETF.RFC.`8017`.PrivateKey.Factors.Half {

    init?(prime: [UInt8], exponent: [UInt8], key: IETF.RFC.`8017`.Key) {
        guard let modulus = IETF.RFC.`8017`.modulus(prime) else { return nil }
        var order = prime
        order[order.endIndex - 1] &= 0xfe
        guard let exponent = IETF.RFC.`8017`.exponent(exponent, below: order),
            IETF.RFC.`8017`.inverse(exponent, of: key.exponent.magnitude.bytes, modulo: order)
        else { return nil }
        self.modulus = modulus
        self.exponent = exponent
    }

    func power(_ value: [UInt8]) -> Residue {
        CPU.Secret.mark(exponent.span.bytes)
        return Residue(bigEndian: value.span, modulo: modulus).power(exponent.span)
    }
}
