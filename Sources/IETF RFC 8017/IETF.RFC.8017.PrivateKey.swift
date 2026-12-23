internal import Byte
internal import Cardinal

extension IETF.RFC.`8017` {

    @frozen public struct PrivateKey {

        public let publicKey: Key

        let privateExponent: Integer

        let prime1: Integer

        let prime2: Integer

        let exponent1: Integer

        let exponent2: Integer

        let coefficient: Integer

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
            guard let key = Key(modulus: modulus, exponent: publicExponent) else { return nil }
            let d = Integer(Integer.Natural(bigEndian: privateExponent))
            let p = Integer(Integer.Natural(bigEndian: prime1))
            let q = Integer(Integer.Natural(bigEndian: prime2))
            let dP = Integer(Integer.Natural(bigEndian: exponent1))
            let dQ = Integer(Integer.Natural(bigEndian: exponent2))
            let qInv = Integer(Integer.Natural(bigEndian: coefficient))
            let one = Integer.one
            guard p > one, q > one, p * q == key.modulus, p != q,
                d > one, d < key.modulus,
                dP > Integer.zero, dP < p, dQ > Integer.zero, dQ < q, qInv < p,
                let e1 = IETF.RFC.`8017`.reduced(key.exponent * dP, modulo: p - one), e1 == one,
                let e2 = IETF.RFC.`8017`.reduced(key.exponent * dQ, modulo: q - one), e2 == one,
                let inverse = IETF.RFC.`8017`.reduced(qInv * q, modulo: p), inverse == one
            else { return nil }
            self.publicKey = key
            self.privateExponent = d
            self.prime1 = p
            self.prime2 = q
            self.exponent1 = dP
            self.exponent2 = dQ
            self.coefficient = qInv
        }
    }
}

extension IETF.RFC.`8017` {

    static func reduced(_ value: Integer, modulo modulus: Integer) -> Integer? {
        do throws(Integer.Error) {
            let remainder = try value.quotientAndRemainder(dividingBy: modulus).remainder
            return remainder.isNegative ? remainder + modulus : remainder
        } catch {
            return nil
        }
    }

    static func inverse(_ value: Integer, modulo modulus: Integer) -> Integer? {
        guard var remainder = reduced(value, modulo: modulus) else { return nil }
        var previousRemainder = modulus
        var previous = Integer.zero
        var current = Integer.one
        while !remainder.isZero {
            let division: (quotient: Integer, remainder: Integer)
            do throws(Integer.Error) {
                division = try previousRemainder.quotientAndRemainder(dividingBy: remainder)
            } catch {
                return nil
            }
            (previousRemainder, remainder) = (remainder, division.remainder)
            (previous, current) = (current, previous - division.quotient * current)
        }
        guard previousRemainder == Integer.one else { return nil }
        return reduced(previous, modulo: modulus)
    }

    static func signing(
        _ message: Integer,
        key: PrivateKey,
        using generator: inout some RandomNumberGenerator
    ) -> Integer? {
        let public_ = key.publicKey
        let n = public_.modulus
        guard message < n else { return nil }
        var factor = Integer.zero
        var inverse = Integer.zero
        for _ in 0..<64 {
            let bytes = [UInt8].random(count: Cardinal(UInt(public_.length)), using: &generator)
            guard let candidate = reduced(Integer(Integer.Natural(bigEndian: bytes)), modulo: n), candidate > Integer.one,
                let found = Self.inverse(candidate, modulo: n)
            else { continue }
            factor = candidate
            inverse = found
            break
        }
        guard !factor.isZero else { return nil }
        do throws(Integer.Error) {
            let blinded = try reduced(message * factor.power(public_.exponent, modulo: n), modulo: n)
            guard let blinded else { return nil }
            let m1 = try blinded.power(key.exponent1, modulo: key.prime1)
            let m2 = try blinded.power(key.exponent2, modulo: key.prime2)
            guard let h = reduced(key.coefficient * (m1 - m2), modulo: key.prime1) else { return nil }
            let signed = m2 + key.prime2 * h
            guard let result = reduced(signed * inverse, modulo: n),
                try result.power(public_.exponent, modulo: n) == message
            else { return nil }
            return result
        } catch {
            return nil
        }
    }
}

extension IETF.RFC.`8017`.PrivateKey: Swift.Equatable {}
extension IETF.RFC.`8017`.PrivateKey: Swift.Hashable {}
