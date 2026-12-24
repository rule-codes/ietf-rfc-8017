internal import CPU

extension IETF.RFC.`8017` {

    static func verification(_ signature: [UInt8], key: Key) -> Integer? {
        guard signature.count == key.length else { return nil }
        let s = Integer(Integer.Natural(bigEndian: signature))
        guard s < key.modulus else { return nil }
        do throws(Integer.Error) {
            return try s.power(key.exponent, modulo: key.modulus)
        } catch {
            return nil
        }
    }

    static func equal(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        guard lhs.count == rhs.count else { return false }
        CPU.Secret.mark(lhs.span.bytes)
        CPU.Secret.mark(rhs.span.bytes)
        var difference: UInt8 = 0
        for index in lhs.indices {
            difference |= lhs[index] ^ rhs[index]
        }
        return CPU.Secret.release(difference) == 0
    }
}
