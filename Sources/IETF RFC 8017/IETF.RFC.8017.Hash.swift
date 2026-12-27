extension IETF.RFC.`8017` {

    @frozen public struct Hash {

        public let outputLength: Int

        public let prefix: [UInt8]

        @usableFromInline
        let function: @Sendable ([UInt8]) -> [UInt8]

        public init?(
            outputLength: Cardinal,
            prefix: [UInt8],
            _ function: @escaping @Sendable ([UInt8]) -> [UInt8]
        ) {
            guard let length = Int(exactly: UInt(outputLength)), length >= 1 else { return nil }
            self.outputLength = length
            self.prefix = prefix
            self.function = function
        }

        init(length: Int, prefix: [UInt8], _ function: @escaping @Sendable ([UInt8]) -> [UInt8]) {
            self.outputLength = max(1, length)
            self.prefix = prefix
            self.function = function
        }
    }
}

extension IETF.RFC.`8017`.Hash {

    @inlinable
    public func callAsFunction(_ bytes: [UInt8]) -> [UInt8]? {
        let digest = function(bytes)
        return digest.count == outputLength ? digest : nil
    }

    func masked(_ bytes: ArraySlice<UInt8>, by seed: [UInt8], keeping low: UInt8) -> [UInt8]? {
        var masked: [UInt8] = []
        masked.reserveCapacity(bytes.count)
        var input: [UInt8] = []
        input.reserveCapacity(seed.count + 4)
        var kept = low
        var counter: UInt64 = 0
        while masked.count < bytes.count {
            input.removeAll(keepingCapacity: true)
            input += seed
            for shift in [24, 16, 8, 0] as [UInt64] {
                input.append(UInt8(truncatingIfNeeded: counter >> shift))
            }
            guard UInt32(exactly: counter) != nil, let mask = self(input) else { return nil }
            for (byte, mask) in zip(bytes.dropFirst(masked.count), mask) {
                masked.append((byte ^ mask) & kept)
                kept = 0xff
            }
            counter += 1
        }
        return masked
    }
}
