import IETF_RFC_8017
import ISO_8824_1
import ISO_8825_1
import Testing

@Suite struct `IETF.RFC.8017.Algorithm Tests` {

    private static func parameters(hash: String, function: String = "08", mask: String? = nil, salt: String) -> [UInt8] {
        func tagged(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] { [tag, UInt8(content.count)] + content }
        func identifier(_ last: String) -> [UInt8] { tagged(0x30, hex("0609608648016503040" + last + "0500")) }
        let generation = tagged(0x30, hex("06092a864886f70d0101" + function) + identifier(mask ?? hash))
        let content = tagged(0xa0, identifier(hash)) + tagged(0xa1, generation) + tagged(0xa2, tagged(0x02, hex(salt)))
        return tagged(0x30, hex("06092a864886f70d01010a") + tagged(0x30, content))
    }

    @Test
    func `RSASSA-PSS parameters name a SHA-2 hash and MGF1 with the same hash`() throws {
        for (hash, length) in [("201", 32), ("202", 48), ("203", 64), ("204", 28), ("205", 28), ("206", 32)] {
            guard case .pss(let scheme) = try IETF.RFC.`8017`.Algorithm(derEncoded: Self.parameters(hash: hash, salt: "15")) else {
                Issue.record("expected RSASSA-PSS")
                continue
            }
            #expect(scheme.hash.outputLength == length)
            #expect(scheme.saltLength == 21)
        }
        for refused in [
            Self.parameters(hash: "207", salt: "15"),
            Self.parameters(hash: "201", function: "09", salt: "15"),
            Self.parameters(hash: "201", mask: "202", salt: "15"),
            Self.parameters(hash: "201", salt: "ff"),
        ] {
            #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`8017`.Algorithm(derEncoded: refused) }
        }
    }

    @Test
    func `RSASSA-PSS parameters left empty name SHA-1, and SHA-1 written out is refused`() throws {
        let name = "06092a864886f70d01010a"
        guard case .pss(let scheme) = try IETF.RFC.`8017`.Algorithm(derEncoded: hex("300d" + name + "3000")) else {
            Issue.record("expected RSASSA-PSS")
            return
        }
        #expect(scheme.hash.outputLength == 20)
        #expect(scheme.saltLength == 20)
        let written = hex("3018" + name + "300ba009300706052b0e03021a")
        #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`8017`.Algorithm(derEncoded: written) }
    }

    @Test(arguments: [("0e", 28), ("0f", 28), ("10", 32)])
    func `a PKCS #1 v1.5 signature algorithm names a SHA-224 or SHA-512 truncated hash`(identifier: String, length: Int) throws {
        let name = "06092a864886f70d0101" + identifier
        guard case .pkcs1(let scheme) = try IETF.RFC.`8017`.Algorithm(derEncoded: hex("300d" + name + "0500")) else {
            Issue.record("expected a PKCS #1 v1.5 signature algorithm")
            return
        }
        #expect(scheme.hash.outputLength == length)
    }

    @Test
    func `RSASSA-PSS parameters with the largest salt length verify nothing`() throws {
        let key = try #require(Parts().key)
        let encoded = Self.parameters(hash: "201", salt: "7fffffffffffffff")
        guard case .pss(let scheme) = try IETF.RFC.`8017`.Algorithm(derEncoded: encoded) else {
            Issue.record("expected RSASSA-PSS")
            return
        }
        #expect(!scheme.verify([UInt8](repeating: 1, count: 64), for: Parts.message, key: key.publicKey))
    }

    @Test(arguments: ["0b", "0c", "0d"])
    func `a PKCS #1 v1.5 signature algorithm without NULL parameters is refused`(identifier: String) throws {
        let name = "06092a864886f70d0101" + identifier
        #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`8017`.Algorithm(derEncoded: hex("300b" + name)) }
        guard case .pkcs1 = try IETF.RFC.`8017`.Algorithm(derEncoded: hex("300d" + name + "0500")) else {
            Issue.record("expected a PKCS #1 v1.5 signature algorithm")
            return
        }
    }
}
