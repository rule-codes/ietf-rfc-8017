extension IETF.RFC.`8017` {

    static func integer(_ octets: some Swift.Collection<UInt8>) -> Integer {
        var value = Integer.zero
        var chunk: UInt128 = 0
        var radix: UInt128 = 1
        for octet in octets {
            chunk = chunk << 8 | UInt128(octet)
            radix <<= 8
            if radix == 1 << 120 {
                value = value * Integer(radix) + Integer(chunk)
                chunk = 0
                radix = 1
            }
        }
        return value * Integer(radix) + Integer(chunk)
    }

    static func octets(_ value: Integer, length: Int) -> [UInt8]? {
        var octets = [UInt8](repeating: 0, count: length)
        var rest = value
        let radix = Integer(256)
        for index in octets.indices.reversed() {
            let division: (quotient: Integer, remainder: Integer)
            do throws(Integer.Error) {
                division = try rest.quotientAndRemainder(dividingBy: radix)
            } catch {
                return nil
            }
            guard let octet = division.remainder.exactly(UInt8.self) else { return nil }
            octets[index] = octet
            rest = division.quotient
        }
        return rest.isZero ? octets : nil
    }

    static func length(of value: Integer) -> Int {
        var count = 1
        var rest = value
        let radix = Integer(256)
        while true {
            let division: (quotient: Integer, remainder: Integer)
            do throws(Integer.Error) {
                division = try rest.quotientAndRemainder(dividingBy: radix)
            } catch {
                return count
            }
            guard !division.quotient.isZero else { return count }
            rest = division.quotient
            count += 1
        }
    }

    static func verification(_ signature: [UInt8], key: Key) -> Integer? {
        guard signature.count == key.length else { return nil }
        let s = integer(signature)
        guard s < key.modulus else { return nil }
        do throws(Integer.Error) {
            return try s.power(key.exponent, modulo: key.modulus)
        } catch {
            return nil
        }
    }

    static func equal(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for index in lhs.indices {
            difference |= lhs[index] ^ rhs[index]
        }
        return difference == 0
    }
}
