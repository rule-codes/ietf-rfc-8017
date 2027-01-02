internal import CPU
internal import Residue

extension IETF.RFC.`8017` {

    static func modulus(_ bytes: [UInt8]) -> Residue.Modulus? {
        matching { () throws(Residue.Modulus.Error) in try Residue.Modulus(bigEndian: bytes.span) }
    }

    static func matching<Value, Failure>(_ body: () throws(Failure) -> Value?) -> Value? {
        do throws(Failure) {
            return try body()
        } catch {
            return nil
        }
    }

    static func significant(_ value: [UInt8]) -> [UInt8] {
        Array(value.drop { CPU.Secret.release((UInt16($0) &- 1) >> 8) != 0 })
    }

    static func exponent(_ value: [UInt8], below bound: [UInt8]) -> [UInt8]? {
        let (value, bound) = (secret(value), secret(bound))
        var excess: UInt8 = 0
        for byte in value.dropLast(bound.count) { excess |= byte }
        var result = [UInt8](repeating: 0, count: bound.count)
        var span = result.mutableSpan
        update(&span, with: value) { _, byte in byte }
        var borrow: UInt8 = 0
        for (byte, bound) in zip(result.reversed(), bound.reversed()) { _ = subtract(bound, from: byte, borrow: &borrow) }
        guard CPU.Secret.release(excess) == 0, CPU.Secret.release(borrow) == 1 else { return nil }
        return result
    }

    static func product(_ p: [UInt8], _ q: [UInt8], is n: [UInt8]) throws(Residue.Error) -> Bool {
        var bound: [UInt8] = []
        bound.reserveCapacity(p.count + q.count + 1)
        bound.append(1)
        for _ in p.dropFirst() { bound.append(0) }
        for _ in q { bound.append(0) }
        bound.append(1)
        guard p.count + q.count >= n.count, let modulus = modulus(bound) else { return false }
        let product = try Residue(bigEndian: p.span, modulo: modulus) * Residue(bigEndian: q.span, modulo: modulus)
        return try product.equals(Residue(bigEndian: n.span, modulo: modulus)).released
    }

    static func inverse(_ value: [UInt8], of exponent: [UInt8], modulo modulus: [UInt8]) -> Bool {
        let (value, modulus) = (secret(value), secret(modulus))
        var bytes = [UInt8](repeating: 0, count: modulus.count)
        var product = bytes.mutableSpan
        for byte in exponent {
            for shift in (0..<8 as Range<UInt8>).reversed() {
                add(modulus, to: &product, modulo: modulus) { byte, _ in byte }
                guard byte >> shift & 1 == 1 else { continue }
                add(value, to: &product, modulo: modulus) { _, value in value }
            }
        }
        var difference: UInt8 = 0
        var expected: UInt8 = 1
        for byte in bytes.reversed() {
            difference |= byte ^ expected
            expected = 0
        }
        return CPU.Secret.release(difference | expected) == 0
    }

    @inline(__always)
    private static func add(
        _ value: [UInt8],
        to product: inout MutableSpan<UInt8>,
        modulo modulus: [UInt8],
        _ term: (UInt8, UInt8) -> UInt8
    ) {
        var carry: UInt8 = 0
        update(&product, with: value) { byte, value in
            let sum = UInt16(byte) + UInt16(term(byte, value)) + UInt16(carry)
            carry = UInt8(truncatingIfNeeded: sum >> 8)
            return UInt8(truncatingIfNeeded: sum)
        }
        var smaller: UInt8 = 0
        update(&product, with: modulus) { byte, modulus in
            _ = subtract(modulus, from: byte, borrow: &smaller)
            return byte
        }
        let mask = CPU.Secret.mark((smaller & (carry ^ 1)) &- 1)
        var borrow: UInt8 = 0
        update(&product, with: modulus) { byte, modulus in subtract(modulus & mask, from: byte, borrow: &borrow) }
    }

    @inline(__always)
    static func update(_ product: inout MutableSpan<UInt8>, with other: [UInt8], _ step: (UInt8, UInt8) -> UInt8) {
        for (index, other) in zip(product.indices.reversed(), other.reversed()) {
            product[index] = step(product[index], other)
        }
    }

    @inline(__always)
    private static func subtract(_ other: UInt8, from byte: UInt8, borrow: inout UInt8) -> UInt8 {
        let difference = UInt16(byte) &- UInt16(other) &- UInt16(borrow)
        borrow = UInt8(truncatingIfNeeded: difference >> 15)
        return UInt8(truncatingIfNeeded: difference)
    }
}
