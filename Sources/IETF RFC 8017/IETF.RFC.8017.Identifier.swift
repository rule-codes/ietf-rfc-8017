public import ISO_8824_1

extension IETF.RFC.`8017` {

    public enum Identifier {}
}

extension IETF.RFC.`8017`.Identifier {

    public static let rsaEncryption: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 113_549, 1, 1, 1]

    public static let rsassaPSS: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 113_549, 1, 1, 10]

    public static let mgf1: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 113_549, 1, 1, 8]

    public static let sha256WithRSAEncryption: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 113_549, 1, 1, 11]

    public static let sha384WithRSAEncryption: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 113_549, 1, 1, 12]

    public static let sha512WithRSAEncryption: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 113_549, 1, 1, 13]

    public static let sha224WithRSAEncryption: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 113_549, 1, 1, 14]

    public static let sha512_224WithRSAEncryption: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 113_549, 1, 1, 15]

    public static let sha512_256WithRSAEncryption: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 113_549, 1, 1, 16]

    public static let sha224: ISO.`8824`.`1`.ObjectIdentifier = [2, 16, 840, 1, 101, 3, 4, 2, 4]

    public static let sha512_224: ISO.`8824`.`1`.ObjectIdentifier = [2, 16, 840, 1, 101, 3, 4, 2, 5]

    public static let sha512_256: ISO.`8824`.`1`.ObjectIdentifier = [2, 16, 840, 1, 101, 3, 4, 2, 6]

    public static let sha256: ISO.`8824`.`1`.ObjectIdentifier = [2, 16, 840, 1, 101, 3, 4, 2, 1]

    public static let sha384: ISO.`8824`.`1`.ObjectIdentifier = [2, 16, 840, 1, 101, 3, 4, 2, 2]

    public static let sha512: ISO.`8824`.`1`.ObjectIdentifier = [2, 16, 840, 1, 101, 3, 4, 2, 3]

    public static let sha1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 14, 3, 2, 26]
}
