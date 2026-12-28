internal import NIST_FIPS_180

extension IETF.RFC.`8017`.Hash {

    public static let sha1 = IETF.RFC.`8017`.Hash(
        length: 20,
        prefix: [0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14]
    ) { bytes in
        [UInt8](bitPatterns: NIST.FIPS.`180`.SHA1.digest(bytes.span.bytes))
    }
}
