internal import CPU
internal import Residue

extension IETF.RFC.`8017` {

    static func modulus(_ bytes: [UInt8]) -> Residue.Modulus? {
        do throws(Residue.Modulus.Error) {
            return try Residue.Modulus(bigEndian: bytes.span)
        } catch {
            return nil
        }
    }

    static func matching<Value>(_ body: () throws(Residue.Error) -> Value?) -> Value? {
        do throws(Residue.Error) {
            return try body()
        } catch {
            return nil
        }
    }

    static func exponent(_ value: [UInt8], below bound: [UInt8]) -> [UInt8]? {
        CPU.Secret.mark(value.span.bytes)
        CPU.Secret.mark(bound.span.bytes)
        var excess: UInt8 = 0
        for index in 0..<max(0, value.count - bound.count) { excess |= value[index] }
        var result = [UInt8](repeating: 0, count: bound.count)
        for index in 0..<min(value.count, bound.count) {
            result[bound.count - (index + 1)] = value[value.count - (index + 1)]
        }
        let borrow = borrow(result.span, bound.span)
        guard CPU.Secret.release(excess) == 0, CPU.Secret.release(borrow) == 1 else { return nil }
        return result
    }

    static func product(_ p: [UInt8], _ q: [UInt8], is n: [UInt8]) throws(Residue.Error) -> Bool {
        let count = p.count + q.count
        guard count >= n.count else { return false }
        var bound = [UInt8](repeating: 0, count: count + 1)
        bound[0] = 1
        bound[count] = 1
        guard let modulus = modulus(bound) else { return false }
        let product = try Residue(bigEndian: p.span, modulo: modulus) * Residue(bigEndian: q.span, modulo: modulus)
        return try product.equals(Residue(bigEndian: n.span, modulo: modulus)).released
    }

    static func inverse(_ value: [UInt8], of exponent: [UInt8], modulo modulus: [UInt8]) -> Bool {
        CPU.Secret.mark(value.span.bytes)
        CPU.Secret.mark(modulus.span.bytes)
        var product = [UInt8](repeating: 0, count: modulus.count)
        var result = product.mutableSpan
        for index in 0..<(8 * exponent.count) {
            var carry: UInt16 = 0
            for index in result.indices.reversed() { carry = add(UInt16(result[index]), carry, to: &result[index]) }
            reduce(&result, carry: carry, modulo: modulus.span)
            guard exponent[index / 8] >> UInt8(7 - index % 8) & 1 == 1 else { continue }
            carry = 0
            for index in result.indices.reversed() { carry = add(UInt16(value[index]), carry, to: &result[index]) }
            reduce(&result, carry: carry, modulo: modulus.span)
        }
        let last = result.indices.upperBound - 1
        var difference = result[last] ^ 1
        for index in 0..<last { difference |= result[index] }
        return CPU.Secret.release(difference) == 0
    }

    private static func add(_ value: UInt16, _ carry: UInt16, to byte: inout UInt8) -> UInt16 {
        let sum = UInt16(byte) + value + carry
        byte = UInt8(truncatingIfNeeded: sum)
        return sum >> 8
    }

    private static func reduce(_ value: inout MutableSpan<UInt8>, carry: UInt16, modulo modulus: Span<UInt8>) {
        let mask = CPU.Secret.mark((borrow(value.span, modulus) & (carry ^ 1)) &- 1)
        var borrow: UInt16 = 0
        for index in value.indices.reversed() {
            let difference = UInt16(value[index]) &- (UInt16(modulus[index]) & mask) &- borrow
            value[index] = UInt8(truncatingIfNeeded: difference)
            borrow = difference >> 15
        }
    }

    private static func borrow(_ value: Span<UInt8>, _ other: Span<UInt8>) -> UInt16 {
        var borrow: UInt16 = 0
        for index in value.indices.reversed() { borrow = (UInt16(value[index]) &- UInt16(other[index]) &- borrow) >> 15 }
        return borrow
    }
}
