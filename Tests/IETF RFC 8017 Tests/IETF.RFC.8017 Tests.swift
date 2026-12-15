import IETF_RFC_8017
import Testing

enum `IETF.RFC.8017 Tests` {}

extension `IETF.RFC.8017 Tests` {
    @Suite struct Test {
        @Suite struct Unit {}
    }
}

struct Vector {
    let id: Int
    let message: [UInt8]
    let signature: [UInt8]
    let valid: Bool

    init(_ id: Int, message: [UInt8], signature: [UInt8], valid: Bool) {
        self.id = id
        self.message = message
        self.signature = signature
        self.valid = valid
    }
}

extension `IETF.RFC.8017 Tests`.Test.Unit {

    @Test
    func `a key refuses an even modulus, a short modulus and an exponent out of range`() {
        let modulus = [UInt8](repeating: 0xff, count: 256)
        #expect(IETF.RFC.`8017`.Key(modulus: modulus, exponent: [0x01, 0x00, 0x01]) != nil)
        #expect(IETF.RFC.`8017`.Key(modulus: [0x00] + modulus, exponent: [0x01, 0x00, 0x01])?.length == 256)
        #expect(IETF.RFC.`8017`.Key(modulus: modulus.dropLast() + [0xfe], exponent: [0x01, 0x00, 0x01]) == nil)
        #expect(IETF.RFC.`8017`.Key(modulus: [UInt8](repeating: 0xff, count: 63), exponent: [0x03]) == nil)
        #expect(IETF.RFC.`8017`.Key(modulus: modulus, exponent: [0x01]) == nil)
        #expect(IETF.RFC.`8017`.Key(modulus: modulus, exponent: [0x01, 0x00, 0x00]) == nil)
        #expect(IETF.RFC.`8017`.Key(modulus: modulus, exponent: modulus) == nil)
    }
}
