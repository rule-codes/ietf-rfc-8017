internal import Byte
extension IETF.RFC.`8017`.RSASSA {

    @frozen public struct PKCS1 {

        public let hash: IETF.RFC.`8017`.Hash

        public init(_ hash: IETF.RFC.`8017`.Hash) {
            self.hash = hash
        }
    }
}

extension IETF.RFC.`8017`.RSASSA.PKCS1 {

    public func verify(_ signature: [UInt8], for message: [UInt8], key: IETF.RFC.`8017`.Key) -> Bool {
        guard let m = IETF.RFC.`8017`.verification(signature, key: key),
            let encoded = m.magnitude.bytes(count: key.length)?.map({ $0.bitPattern }),
            let expected = encoding(message, length: key.length)
        else { return false }
        return IETF.RFC.`8017`.equal(encoded, expected)
    }

    func encoding(_ message: [UInt8], length: Int) -> [UInt8]? {
        guard let digest = hash(message) else { return nil }
        let padding = length - (hash.prefix.count + digest.count) - 3
        guard padding >= 8 else { return nil }
        var encoded: [UInt8] = []
        encoded.reserveCapacity(length)
        encoded += [0x00, 0x01]
        for _ in 0..<padding { encoded.append(0xff) }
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
        guard let encoded = encoding(message, length: length) else { return nil }
        return IETF.RFC.`8017`.signing(encoded, key: key, using: &generator)
    }
}
