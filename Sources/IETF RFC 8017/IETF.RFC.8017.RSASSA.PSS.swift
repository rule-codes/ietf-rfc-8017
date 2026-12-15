extension IETF.RFC.`8017`.RSASSA {

    @frozen public struct PSS: Sendable {

        public let hash: IETF.RFC.`8017`.Hash

        public let saltLength: Int

        public init(_ hash: IETF.RFC.`8017`.Hash, saltLength: Cardinal) {
            self.hash = hash
            self.saltLength = Int(bitPattern: saltLength)
        }

        public init(_ hash: IETF.RFC.`8017`.Hash) {
            self.hash = hash
            self.saltLength = hash.outputLength
        }
    }
}

extension IETF.RFC.`8017`.RSASSA.PSS {

    public func verify(_ signature: [UInt8], for message: [UInt8], key: IETF.RFC.`8017`.Key) -> Bool {
        let bits = key.bits - 1
        guard let m = IETF.RFC.`8017`.verification(signature, key: key),
            let encoded = IETF.RFC.`8017`.octets(m, length: (bits + 7) / 8)
        else { return false }
        return consistent(message, encoded, bits: bits)
    }

    func consistent(_ message: [UInt8], _ encoded: [UInt8], bits: Int) -> Bool {
        let length = encoded.count
        let output = hash.outputLength
        guard length >= output + saltLength + 2, encoded[length - 1] == 0xbc else { return false }
        let masked = Array(encoded[0..<(length - output - 1)])
        let digest = Array(encoded[(length - output - 1)..<(length - 1)])
        let unused = 8 * length - bits
        let top = UInt8(truncatingIfNeeded: 0xff << (8 - unused))
        guard masked[0] & top == 0 else { return false }
        var block = hash.mask(digest, length: masked.count)
        for index in block.indices {
            block[index] ^= masked[index]
        }
        block[0] &= ~top
        let padding = length - output - saltLength - 2
        guard block[0..<padding].allSatisfy({ $0 == 0 }), block[padding] == 0x01 else { return false }
        var prime: [UInt8] = []
        prime.reserveCapacity(8 + output + saltLength)
        prime += repeatElement(0, count: 8)
        prime += hash(message)
        prime += block[(block.count - saltLength)...]
        return IETF.RFC.`8017`.equal(digest, hash(prime))
    }
}
