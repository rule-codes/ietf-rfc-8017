internal import Byte
internal import Cardinal

extension IETF.RFC.`8017`.RSASSA {

    @frozen public struct PSS {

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

extension IETF.RFC.`8017`.RSASSA.PSS {

    public func sign(_ message: [UInt8], key: IETF.RFC.`8017`.PrivateKey) -> [UInt8]? {
        var generator = SystemRandomNumberGenerator()
        return sign(message, key: key, using: &generator)
    }

    public func sign(
        _ message: [UInt8],
        key: IETF.RFC.`8017`.PrivateKey,
        using generator: inout some RandomNumberGenerator
    ) -> [UInt8]? {
        let salt = [UInt8].random(count: Cardinal(UInt(saltLength)), using: &generator)
        return sign(message, key: key, salt: salt, using: &generator)
    }

    public func sign(
        _ message: [UInt8],
        key: IETF.RFC.`8017`.PrivateKey,
        salt: [UInt8],
        using generator: inout some RandomNumberGenerator
    ) -> [UInt8]? {
        let bits = key.publicKey.bits - 1
        guard salt.count == saltLength,
            let encoded = encoding(message, salt: salt, bits: bits),
            let s = IETF.RFC.`8017`.signing(IETF.RFC.`8017`.integer(encoded), key: key, using: &generator)
        else { return nil }
        return IETF.RFC.`8017`.octets(s, length: key.publicKey.length)
    }

    func encoding(_ message: [UInt8], salt: [UInt8], bits: Int) -> [UInt8]? {
        let length = (bits + 7) / 8
        let output = hash.outputLength
        guard length >= output + saltLength + 2 else { return nil }
        var prime: [UInt8] = []
        prime.reserveCapacity(8 + output + saltLength)
        prime += repeatElement(0, count: 8)
        prime += hash(message)
        prime += salt
        let digest = hash(prime)
        var block = [UInt8](repeating: 0, count: length - output - saltLength - 2)
        block.append(0x01)
        block += salt
        let mask = hash.mask(digest, length: block.count)
        for index in block.indices {
            block[index] ^= mask[index]
        }
        let unused = 8 * length - bits
        block[0] &= ~UInt8(truncatingIfNeeded: 0xff << (8 - unused))
        return block + digest + [0xbc]
    }
}
