extension IETF.RFC.`8017` {

    @frozen public struct Key {

        public let modulus: Integer

        public let exponent: Integer

        public let length: Int

        public let bits: Int

        public init?(modulus: [UInt8], exponent: [UInt8]) {
            let octets = modulus.drop { $0 == 0 }
            guard let top = octets.first else { return nil }
            let n = Integer(Integer.Natural(bigEndian: octets))
            let e = Integer(Integer.Natural(bigEndian: exponent))
            guard n.isOdd, e.isOdd, e > .one, e < n else { return nil }
            let bits = octets.count * 8 - top.leadingZeroBitCount
            guard bits >= 512 else { return nil }
            self.modulus = n
            self.exponent = e
            self.length = octets.count
            self.bits = bits
        }
    }
}

extension IETF.RFC.`8017`.Key {

    var octets: [UInt8] { modulus.magnitude.bytes }

    var encoding: (length: Int, low: UInt8) {
        let bits = bits - 1
        return ((bits - 1) / 8 + 1, 0xff >> ((8 - bits % 8) % 8))
    }
}

extension IETF.RFC.`8017`.Key: Swift.Equatable {}
extension IETF.RFC.`8017`.Key: Swift.Hashable {}
