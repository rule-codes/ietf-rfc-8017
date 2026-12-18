extension IETF.RFC.`8017`.RSASSA {

    @frozen public struct PKCS1: Sendable {

        public let hash: IETF.RFC.`8017`.Hash

        public init(_ hash: IETF.RFC.`8017`.Hash) {
            self.hash = hash
        }
    }
}

extension IETF.RFC.`8017`.RSASSA.PKCS1 {

    public func verify(_ signature: [UInt8], for message: [UInt8], key: IETF.RFC.`8017`.Key) -> Bool {
        guard let m = IETF.RFC.`8017`.verification(signature, key: key),
            let encoded = IETF.RFC.`8017`.octets(m, length: key.length),
            let expected = encoding(message, length: key.length)
        else { return false }
        return IETF.RFC.`8017`.equal(encoded, expected)
    }

    func encoding(_ message: [UInt8], length: Int) -> [UInt8]? {
        let digest = hash(message)
        let t = hash.prefix.count + digest.count
        guard length >= t + 11 else { return nil }
        var encoded: [UInt8] = []
        encoded.reserveCapacity(length)
        encoded += [0x00, 0x01]
        encoded += repeatElement(0xff, count: length - t - 3)
        encoded.append(0x00)
        encoded += hash.prefix
        encoded += digest
        return encoded
    }
}

extension IETF.RFC.`8017`.RSASSA.PKCS1 {

    public func sign(_ message: [UInt8], key: IETF.RFC.`8017`.PrivateKey) -> [UInt8]? {
        var generator = SystemRandomNumberGenerator()
        return sign(message, key: key, using: &generator)
    }

    public func sign(
        _ message: [UInt8],
        key: IETF.RFC.`8017`.PrivateKey,
        using generator: inout some RandomNumberGenerator
    ) -> [UInt8]? {
        let length = key.publicKey.length
        guard let encoded = encoding(message, length: length),
            let s = IETF.RFC.`8017`.signing(IETF.RFC.`8017`.integer(encoded), key: key, using: &generator)
        else { return nil }
        return IETF.RFC.`8017`.octets(s, length: length)
    }
}
