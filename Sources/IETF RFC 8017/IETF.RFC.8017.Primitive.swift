internal import Byte
internal import CPU

extension IETF.RFC.`8017` {

    static func verification(_ signature: [UInt8], key: Key) -> Integer? {
        guard signature.count == key.length else { return nil }
        let s = Integer(Integer.Natural(bigEndian: [Byte](bitPatterns: signature)))
        guard s < key.modulus else { return nil }
        return matching { () throws(Integer.Error) in try s.power(key.exponent, modulo: key.modulus) }
    }

    @inline(__always)
    static func secret(_ bytes: [UInt8]) -> [UInt8] {
        CPU.Secret.mark(bytes.span.bytes)
        return bytes
    }

    static func equal(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        var difference: UInt8 = 0
        for (left, right) in zip(secret(lhs), secret(rhs)) { difference |= left ^ right }
        return CPU.Secret.release(difference) == 0 && lhs.count == rhs.count
    }
}
