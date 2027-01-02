import IETF_RFC_8017
import Testing

@Suite struct `IETF.RFC.8017.RSASSA.PKCS1 Tests` {

    @Test(
        arguments: [
            (Wycheproof.Table("2048 sha256", Wycheproof.Signature.rsa2048sha256), IETF.RFC.`8017`.Hash.sha256),
            (Wycheproof.Table("2048 sha384", Wycheproof.Signature.rsa2048sha384), IETF.RFC.`8017`.Hash.sha384),
            (Wycheproof.Table("2048 sha512", Wycheproof.Signature.rsa2048sha512), IETF.RFC.`8017`.Hash.sha512),
            (Wycheproof.Table("2048 sha224", Wycheproof.Signature.rsa2048sha224), IETF.RFC.`8017`.Hash.sha224),
            (Wycheproof.Table("2048 sha512/224", Wycheproof.Signature.rsa2048sha512_224), IETF.RFC.`8017`.Hash.sha512_224),
            (Wycheproof.Table("2048 sha512/256", Wycheproof.Signature.rsa2048sha512_256), IETF.RFC.`8017`.Hash.sha512_256),
            (Wycheproof.Table("3072 sha512/256", Wycheproof.Signature.rsa3072sha512_256), IETF.RFC.`8017`.Hash.sha512_256),
            (Wycheproof.Table("4096 sha512/256", Wycheproof.Signature.rsa4096sha512_256), IETF.RFC.`8017`.Hash.sha512_256),
            (Wycheproof.Table("3072 sha256", Wycheproof.Signature.rsa3072sha256), IETF.RFC.`8017`.Hash.sha256),
            (Wycheproof.Table("3072 sha384", Wycheproof.Signature.rsa3072sha384), IETF.RFC.`8017`.Hash.sha384),
            (Wycheproof.Table("3072 sha512", Wycheproof.Signature.rsa3072sha512), IETF.RFC.`8017`.Hash.sha512),
            (Wycheproof.Table("4096 sha256", Wycheproof.Signature.rsa4096sha256), IETF.RFC.`8017`.Hash.sha256),
            (Wycheproof.Table("4096 sha384", Wycheproof.Signature.rsa4096sha384), IETF.RFC.`8017`.Hash.sha384),
            (Wycheproof.Table("4096 sha512", Wycheproof.Signature.rsa4096sha512), IETF.RFC.`8017`.Hash.sha512),
            (Wycheproof.Table("8192 sha256", Wycheproof.Signature.rsa8192sha256), IETF.RFC.`8017`.Hash.sha256),
            (Wycheproof.Table("8192 sha384", Wycheproof.Signature.rsa8192sha384), IETF.RFC.`8017`.Hash.sha384),
            (Wycheproof.Table("8192 sha512", Wycheproof.Signature.rsa8192sha512), IETF.RFC.`8017`.Hash.sha512),
        ]
    )
    func `Wycheproof RSASSA-PKCS1-v1_5 verification vectors`(
        _ table: Wycheproof.Table,
        _ hash: IETF.RFC.`8017`.Hash
    ) throws {
        let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(hash)
        for group in table.groups {
            let key = try #require(IETF.RFC.`8017`.Key(modulus: hex(group.modulus), exponent: hex(group.exponent)))
            for test in group.tests {
                let verified = scheme.verify(hex(test.signature), for: hex(test.message), key: key)
                #expect(verified == test.valid, "\(test.id): \(test.comment)")
            }
        }
    }

    @Test(
        arguments: [
            Wycheproof.Table("1024", Wycheproof.Generation.rsa1024),
            Wycheproof.Table("1536", Wycheproof.Generation.rsa1536),
            Wycheproof.Table("2048", Wycheproof.Generation.rsa2048),
            Wycheproof.Table("3072", Wycheproof.Generation.rsa3072),
            Wycheproof.Table("4096", Wycheproof.Generation.rsa4096),
        ]
    )
    func `Wycheproof RSASSA-PKCS1-v1_5 generation vectors`(_ table: Wycheproof.Table) throws {
        for group in table.groups {
            let key = try #require(
                IETF.RFC.`8017`.PrivateKey(
                    modulus: hex(group.modulus),
                    publicExponent: hex(group.exponent),
                    privateExponent: hex(group.privateExponent)
                )
            )
            let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(group.hash)
            for test in group.tests {
                let signature = scheme.sign(hex(test.message), key: key)
                #expect(signature == hex(test.signature), "\(test.id): \(test.comment)")
            }
        }
    }
}
