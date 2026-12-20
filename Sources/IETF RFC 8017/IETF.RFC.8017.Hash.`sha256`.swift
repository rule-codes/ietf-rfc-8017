internal import Byte
internal import NIST_FIPS_180_4

extension IETF.RFC.`8017`.Hash {

    public static let sha256 = IETF.RFC.`8017`.Hash(
        outputLength: 32,
        prefix: [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20]
    ) { bytes in
        array(NIST.FIPS.`180`.`4`.SHA256.digest(bytes.span.bytes))
    }

    public static let sha384 = IETF.RFC.`8017`.Hash(
        outputLength: 48,
        prefix: [0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30]
    ) { bytes in
        array(NIST.FIPS.`180`.`4`.SHA384.digest(bytes.span.bytes))
    }

    public static let sha512 = IETF.RFC.`8017`.Hash(
        outputLength: 64,
        prefix: [0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40]
    ) { bytes in
        array(NIST.FIPS.`180`.`4`.SHA512.digest(bytes.span.bytes))
    }

    static func array(_ digest: NIST.FIPS.`180`.`4`.Digest) -> [UInt8] {
        let span = digest.span
        var result: [UInt8] = []
        result.reserveCapacity(span.count)
        for index in span.indices {
            result.append(span[index].underlying)
        }
        return result
    }
}
