#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_8017
    import ISO_8824_1
    import ISO_8825_1
    import Testing

    private enum Fixture {
        static func made<Value, Failure: Swift.Error>(_ make: () throws(Failure) -> Value) -> Value {
            do throws(Failure) {
                return try make()
            } catch {
                preconditionFailure("the fixture is not valid: \(error)")
            }
        }

        static func octets(_ hex: Swift.String) -> [UInt8] {
            let digits = Array(hex.utf8)
            func value(_ digit: UInt8) -> UInt8 { digit <= 57 ? digit - 48 : digit - 87 }
            return stride(from: 0, to: digits.count, by: 2).map { value(digits[$0]) << 4 | value(digits[$0 + 1]) }
        }

        static let modulus = octets(
            "00c978161c1a7e1da44f7133bc3faf5d95535f5ce9b4ba6863edc90ba3b9c83f60a64c69722bb6902fa82b65bf3a758c85c3d0df956bb584722e44c6eb2576563d75e9000fa94a02a32b5a16be61183e5fd377840ba0009ea265df64809c4c784c5d6dd6fce9db00ea91512679b03e6178178ff9e55b8f762be445db9794457799"
        )
        static let publicExponent = octets("010001")
        static let privateExponent = octets(
            "2d20d1130a7c2577a0b3e2bad0291ff54aef9988600b4146e1049faed4f69dfbb0447d7a2d807f5bad77cb1ac2a5820c94883d0ce34b8d9765f5d1f8ea334fad9e9738c11b6ab7f5eada2adbca0f11caf4e1b34ebc00bc12f0809b14d2f2d0238873d423fb56e6af9bf75ee94594236091c3abc0970e2fb704e2b6ed146ff801"
        )
        static let prime1 = octets("00f74dc05ef47c183c7c419ad22f1fa91a19632c08ef6efb68ecd48653e622d042b8261732701f1776fbf864b5377c30a1d02df5658d70edc0cc0b3b4e3255b361")
        static let prime2 = octets("00d08dba503b80fcaa6fc1bfc2891d58b09d4260ee790da90513b25b385341bcda7b28d6650fa810f56ba6b14b4c944684b73211d15e88712b4230eef93ed4e739")
        static let exponent1 = octets("00d9bdfc9dde7790c358c84eafb74c1210e7bf78db192dc77097ed7ba44d61e3aa8b0706afa326ccfb37597a1a509329229ff0873b75f0b37568728f3207818ba1")
        static let exponent2 = octets("00c1dd4d7931a718b872849f75fdb18af53a6a2ee2df2284a0948bb2622c7aaa4c4a3a4ef9c8d1095aaa045d40cae1f69f7e100c221d072673f8e6b5ee79aabd79")
        static let coefficient = octets("00c0fc21f49c988d150fc55ab09d814742337d05ebc3f8e326544f16c6107749c80e38c9163a8220cd7e5968cc4894550059834de50f96f71a2c7ade9b7ce3fc74")
        static let privateDER = octets(
            "3082025e02010002818100c978161c1a7e1da44f7133bc3faf5d95535f5ce9b4ba6863edc90ba3b9c83f60a64c69722bb6902fa82b65bf3a758c85c3d0df956bb584722e44c6eb2576563d75e9000fa94a02a32b5a16be61183e5fd377840ba0009ea265df64809c4c784c5d6dd6fce9db00ea91512679b03e6178178ff9e55b8f762be445db979445779902030100010281802d20d1130a7c2577a0b3e2bad0291ff54aef9988600b4146e1049faed4f69dfbb0447d7a2d807f5bad77cb1ac2a5820c94883d0ce34b8d9765f5d1f8ea334fad9e9738c11b6ab7f5eada2adbca0f11caf4e1b34ebc00bc12f0809b14d2f2d0238873d423fb56e6af9bf75ee94594236091c3abc0970e2fb704e2b6ed146ff801024100f74dc05ef47c183c7c419ad22f1fa91a19632c08ef6efb68ecd48653e622d042b8261732701f1776fbf864b5377c30a1d02df5658d70edc0cc0b3b4e3255b361024100d08dba503b80fcaa6fc1bfc2891d58b09d4260ee790da90513b25b385341bcda7b28d6650fa810f56ba6b14b4c944684b73211d15e88712b4230eef93ed4e739024100d9bdfc9dde7790c358c84eafb74c1210e7bf78db192dc77097ed7ba44d61e3aa8b0706afa326ccfb37597a1a509329229ff0873b75f0b37568728f3207818ba1024100c1dd4d7931a718b872849f75fdb18af53a6a2ee2df2284a0948bb2622c7aaa4c4a3a4ef9c8d1095aaa045d40cae1f69f7e100c221d072673f8e6b5ee79aabd79024100c0fc21f49c988d150fc55ab09d814742337d05ebc3f8e326544f16c6107749c80e38c9163a8220cd7e5968cc4894550059834de50f96f71a2c7ade9b7ce3fc74"
        )
        static let publicDER = octets(
            "30818902818100c978161c1a7e1da44f7133bc3faf5d95535f5ce9b4ba6863edc90ba3b9c83f60a64c69722bb6902fa82b65bf3a758c85c3d0df956bb584722e44c6eb2576563d75e9000fa94a02a32b5a16be61183e5fd377840ba0009ea265df64809c4c784c5d6dd6fce9db00ea91512679b03e6178178ff9e55b8f762be445db97944577990203010001"
        )
        static let pssDER = octets(
            "3034a00f300d06096086480165030402010500a11c301a06092a864886f70d010108300d06096086480165030402010500a203020120"
        )
        static let algorithmDER = octets("300d06092a864886f70d0101010500")
        static let message = Array("rule.codes counts".utf8)
        static let salt = [UInt8](repeating: 7, count: 32)

        static let privateNode = made { try ISO.`8825`.`1`.DER.parse(privateDER) }
        static let publicNode = made { try ISO.`8825`.`1`.DER.parse(publicDER) }
        static let pssNode = made { try ISO.`8825`.`1`.DER.parse(pssDER) }
        static let algorithmNode = made { try ISO.`8825`.`1`.DER.parse(algorithmDER) }
        static let nullNode = made { try ISO.`8825`.`1`.DER.parse([0x05, 0x00]) }
        static let privateKey = IETF.RFC.`8017`.PrivateKey(
            modulus: modulus,
            publicExponent: publicExponent,
            privateExponent: privateExponent,
            prime1: prime1,
            prime2: prime2,
            exponent1: exponent1,
            exponent2: exponent2,
            coefficient: coefficient
        )!
        static let publicKey = privateKey.publicKey
        static let pkcs1 = IETF.RFC.`8017`.RSASSA.PKCS1(.sha256)
        static let pss = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: 32)
        static let pkcs1Signature = pkcs1.sign(message, key: privateKey)!
        static let pssSignature = pss.sign(message, key: privateKey)!
    }

    extension Allocations {
        @Test
        func `Key init by hand`() {
            Self.record("IETF.RFC.`8017`.Key.init(modulus:exponent:)", expected: 5) {
                Benchmark.consume(IETF.RFC.`8017`.Key(modulus: Fixture.modulus, exponent: Fixture.publicExponent))
            }
        }

        @Test
        func `PrivateKey init by hand`() {
            Self.record(
                "IETF.RFC.`8017`.PrivateKey.init(modulus:publicExponent:privateExponent:prime1:prime2:exponent1:exponent2:coefficient:)",
                expected: 80
            ) {
                Benchmark.consume(
                    IETF.RFC.`8017`.PrivateKey(
                        modulus: Fixture.modulus,
                        publicExponent: Fixture.publicExponent,
                        privateExponent: Fixture.privateExponent,
                        prime1: Fixture.prime1,
                        prime2: Fixture.prime2,
                        exponent1: Fixture.exponent1,
                        exponent2: Fixture.exponent2,
                        coefficient: Fixture.coefficient
                    )
                )
            }
        }

        @Test
        func `PrivateKey init without primes by hand`() {
            Self.record("IETF.RFC.`8017`.PrivateKey.init(modulus:publicExponent:privateExponent:)", expected: 40) {
                Benchmark.consume(
                    IETF.RFC.`8017`.PrivateKey(
                        modulus: Fixture.modulus,
                        publicExponent: Fixture.publicExponent,
                        privateExponent: Fixture.privateExponent
                    )
                )
            }
        }

        @Test
        func `Key init derEncoded by hand`() {
            Self.record("IETF.RFC.`8017`.Key.init(derEncoded:)", expected: 5) {
                do throws(ISO.`8824`.`1`.Error) {
                    Benchmark.consume(try IETF.RFC.`8017`.Key(derEncoded: Fixture.publicNode))
                } catch {
                    Issue.record(error)
                }
            }
        }

        @Test
        func `PrivateKey init derEncoded by hand`() {
            Self.record("IETF.RFC.`8017`.PrivateKey.init(derEncoded:)", expected: 80) {
                do throws(ISO.`8824`.`1`.Error) {
                    Benchmark.consume(try IETF.RFC.`8017`.PrivateKey(derEncoded: Fixture.privateNode))
                } catch {
                    Issue.record(error)
                }
            }
        }

        @Test
        func `PSS init derEncoded by hand`() {
            Self.record("IETF.RFC.`8017`.RSASSA.PSS.init(derEncoded:)", expected: 0) {
                do throws(ISO.`8824`.`1`.Error) {
                    Benchmark.consume(try IETF.RFC.`8017`.RSASSA.PSS(derEncoded: Fixture.pssNode))
                } catch {
                    Issue.record(error)
                }
            }
        }

        @Test
        func `Algorithm init derEncoded by hand`() {
            Self.record("IETF.RFC.`8017`.Algorithm.init(derEncoded:)", expected: 0) {
                do throws(ISO.`8824`.`1`.Error) {
                    Benchmark.consume(try IETF.RFC.`8017`.Algorithm(derEncoded: Fixture.algorithmNode))
                } catch {
                    Issue.record(error)
                }
            }
        }

        @Test
        func `Algorithm init identifier by hand`() {
            Self.record("IETF.RFC.`8017`.Algorithm.init(identifier:parameters:)", expected: 0) {
                do throws(ISO.`8824`.`1`.Error) {
                    Benchmark.consume(
                        try IETF.RFC.`8017`.Algorithm(
                            identifier: IETF.RFC.`8017`.Identifier.rsaEncryption,
                            parameters: Fixture.nullNode
                        )
                    )
                } catch {
                    Issue.record(error)
                }
            }
        }

        @Test
        func `PrivateKey equality by hand`() {
            Self.record("IETF.RFC.`8017`.PrivateKey.==(_:_:)", expected: 0) {
                Benchmark.consume(Fixture.privateKey == Fixture.privateKey)
            }
        }

        @Test
        func `PrivateKey hash into by hand`() {
            Self.record("IETF.RFC.`8017`.PrivateKey.hash(into:)", expected: 0) {
                var hasher = Hasher()
                Fixture.privateKey.hash(into: &hasher)
                Benchmark.consume(hasher)
            }
        }

        @Test
        func `Key serialize by hand`() {
            Self.record("IETF.RFC.`8017`.Key.serialize(into:)", expected: 10) {
                var coder = ISO.`8825`.`1`.DER.Serializer()
                do throws(ISO.`8824`.`1`.Error) {
                    Benchmark.consume(try Fixture.publicKey.serialize(into: &coder))
                } catch {
                    Issue.record(error)
                }
            }
        }

        @Test
        func `Key der by hand`() {
            Self.record("IETF.RFC.`8017`.Key.der", expected: 10) { Benchmark.consume(Fixture.publicKey.der) }
        }

        @Test
        func `PKCS1 verify by hand`() {
            Self.record("IETF.RFC.`8017`.RSASSA.PKCS1.verify(_:for:key:)", expected: 120) {
                Benchmark.consume(Fixture.pkcs1.verify(Fixture.pkcs1Signature, for: Fixture.message, key: Fixture.publicKey))
            }
        }

        @Test
        func `PSS verify by hand`() {
            Self.record("IETF.RFC.`8017`.RSASSA.PSS.verify(_:for:key:)", expected: 120) {
                Benchmark.consume(Fixture.pss.verify(Fixture.pssSignature, for: Fixture.message, key: Fixture.publicKey))
            }
        }

        @Test
        func `PKCS1 sign by hand`() {
            Self.record("IETF.RFC.`8017`.RSASSA.PKCS1.sign(_:key:)", expected: 100) {
                Benchmark.consume(Fixture.pkcs1.sign(Fixture.message, key: Fixture.privateKey))
            }
        }

        @Test
        func `PKCS1 sign using by hand`() {
            Self.record("IETF.RFC.`8017`.RSASSA.PKCS1.sign(_:key:using:)", expected: 100) {
                var generator = SystemRandomNumberGenerator()
                Benchmark.consume(Fixture.pkcs1.sign(Fixture.message, key: Fixture.privateKey, using: &generator))
            }
        }

        @Test
        func `PSS sign by hand`() {
            Self.record("IETF.RFC.`8017`.RSASSA.PSS.sign(_:key:)", expected: 100) {
                Benchmark.consume(Fixture.pss.sign(Fixture.message, key: Fixture.privateKey))
            }
        }

        @Test
        func `PSS sign using by hand`() {
            Self.record("IETF.RFC.`8017`.RSASSA.PSS.sign(_:key:using:)", expected: 100) {
                var generator = SystemRandomNumberGenerator()
                Benchmark.consume(Fixture.pss.sign(Fixture.message, key: Fixture.privateKey, using: &generator))
            }
        }

        @Test
        func `PSS sign salt by hand`() {
            Self.record("IETF.RFC.`8017`.RSASSA.PSS.sign(_:key:salt:using:)", expected: 100) {
                var generator = SystemRandomNumberGenerator()
                Benchmark.consume(
                    Fixture.pss.sign(Fixture.message, key: Fixture.privateKey, salt: Fixture.salt, using: &generator)
                )
            }
        }
    }
#endif
