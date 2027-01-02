internal import Byte
internal import Cardinal

extension IETF.RFC.`8017`.RSASSA {

    @frozen public struct PSS {

        public let hash: IETF.RFC.`8017`.Hash

        public let saltLength: Cardinal

        public init(_ hash: IETF.RFC.`8017`.Hash, saltLength: Cardinal) {
            self.hash = hash
            self.saltLength = saltLength
        }

        public init(_ hash: IETF.RFC.`8017`.Hash) {
            self.hash = hash
            self.saltLength = Cardinal(UInt(hash.outputLength))
        }
    }
}

extension IETF.RFC.`8017`.RSASSA.PSS {

    public func verify(_ signature: [UInt8], for message: [UInt8], key: IETF.RFC.`8017`.Key) -> Bool {
        let (length, low) = key.encoding
        guard let m = IETF.RFC.`8017`.verification(signature, key: key),
            let encoded = m.magnitude.bytes(count: length)?.map({ $0.bitPattern })
        else { return false }
        return consistent(message, encoded, low: low)
    }

    func consistent(_ message: [UInt8], _ encoded: [UInt8], low: UInt8) -> Bool {
        let body = encoded.dropLast()
        let masked = body.dropLast(hash.outputLength)
        let digest = Array(body.suffix(hash.outputLength))
        guard encoded.last == 0xbc, let top = masked.first, top & ~low == 0,
            let block = hash.masked(masked, by: digest, keeping: low)
        else { return false }
        let rest = block.drop { $0 == 0 }
        let salt = rest.dropFirst()
        guard rest.first == 0x01, Cardinal(UInt(salt.count)) == saltLength,
            let expected = self.digest(message, salt: salt)
        else { return false }
        return IETF.RFC.`8017`.equal(digest, expected)
    }

    func digest(_ message: [UInt8], salt: ArraySlice<UInt8>) -> [UInt8]? {
        guard let message = hash(message) else { return nil }
        var prime: [UInt8] = []
        prime.reserveCapacity(8 + message.count + salt.count)
        prime += [0, 0, 0, 0, 0, 0, 0, 0]
        prime += message
        prime += salt
        return hash(prime)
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
        guard padding(key.publicKey.encoding.length) != nil else { return nil }
        let salt = [UInt8].random(count: saltLength, using: &generator)
        return sign(message, key: key, salt: salt, using: &generator)
    }

    public func sign(
        _ message: [UInt8],
        key: IETF.RFC.`8017`.PrivateKey,
        salt: [UInt8],
        using generator: inout some RandomNumberGenerator
    ) -> [UInt8]? {
        guard Cardinal(counting: salt) == saltLength,
            let encoded = encoding(message, salt: salt, key: key.publicKey)
        else { return nil }
        return IETF.RFC.`8017`.signing(encoded, key: key, using: &generator)
    }

    func padding(_ length: Int) -> UInt? {
        UInt(exactly: Int128(length) - Int128(hash.outputLength) - Int128(UInt(saltLength)) - 2)
    }

    func encoding(_ message: [UInt8], salt: [UInt8], key: IETF.RFC.`8017`.Key) -> [UInt8]? {
        let (length, low) = key.encoding
        guard let padding = padding(length), let digest = digest(message, salt: salt[...]) else { return nil }
        var block: [UInt8] = []
        block.reserveCapacity(length)
        for _ in 0..<padding { block.append(0) }
        block.append(0x01)
        block += salt
        guard let masked = hash.masked(block[...], by: digest, keeping: low) else { return nil }
        return masked + digest + [0xbc]
    }
}
