extension IETF.RFC.`8017` {

    @frozen public struct Hash: Sendable {

        public let outputLength: Int

        public let prefix: [UInt8]

        @usableFromInline
        let function: @Sendable ([UInt8]) -> [UInt8]

        public init(
            outputLength: Cardinal,
            prefix: [UInt8],
            _ function: @escaping @Sendable ([UInt8]) -> [UInt8]
        ) {
            precondition(outputLength > .zero)
            self.outputLength = Int(bitPattern: outputLength)
            self.prefix = prefix
            self.function = function
        }
    }
}

extension IETF.RFC.`8017`.Hash {

    @inlinable
    public func callAsFunction(_ bytes: [UInt8]) -> [UInt8] {
        function(bytes)
    }

    func mask(_ seed: [UInt8], length: Int) -> [UInt8] {
        var mask: [UInt8] = []
        mask.reserveCapacity(length + outputLength)
        var input = seed
        input.reserveCapacity(seed.count + 4)
        var counter: UInt32 = 0
        while mask.count < length {
            input.removeLast(input.count - seed.count)
            for shift in [24, 16, 8, 0] as [UInt32] {
                input.append(UInt8(truncatingIfNeeded: counter >> shift))
            }
            mask += self(input)
            counter += 1
        }
        mask.removeLast(mask.count - length)
        return mask
    }
}
