#if os(Linux)
    import Byte
    import Cardinal
    import Foundation
    import IETF_RFC_8017
    import Test_Differential
    import Testing

    @Suite
    struct `IETF.RFC.8017 Differential Tests` {
        static let count = ProcessInfo.processInfo.environment["DIFFERENTIAL_INPUTS"].flatMap(UInt.init) ?? 10_000

        /// Signing costs hundreds of times what verifying costs, so it runs on one input in fifty, and on a
        /// hundred at the least.
        static let signatures = max(100, count / 50)

        static let seed =
            ProcessInfo.processInfo.environment["DIFFERENTIAL_SEED"].flatMap(UInt64.init)
            ?? .random(in: .min ... .max)

        /// 2049 bits leaves the encoded message of PSS one octet short of the modulus.
        static let sizes: [Cardinal] = [1024, 2048, 2049, 3072, 4096]

        static let digests: [Test::Test.Differential.Libcrypto.Algorithm] = [.sha1, .sha256, .sha384, .sha512]

        /// The key is libcrypto's own draw, which no seed repeats, so a difference names it.
        enum Difference: Swift.Error {
            case bytes(mine: [Byte], reference: [Byte], modulus: [Byte], privateExponent: [Byte])
            case ourSignature(signature: [Byte], modulus: [Byte], privateExponent: [Byte])
            case theirSignature(signature: [Byte], modulus: [Byte])
            case changed(signature: [Byte], mine: Bool, reference: Bool, modulus: [Byte])
            case unsigned(modulus: [Byte], privateExponent: [Byte])
            case hash
        }

        struct Pair {
            let theirs: Test::Test.Differential.Libcrypto.RSA.Key
            let mine: IETF.RFC.`8017`.PrivateKey
        }

        static func raw(_ bytes: [Byte]) -> [UInt8] { bytes.map(\.bitPattern) }

        static func bytes(_ raw: [UInt8]) -> [Byte] { raw.map { Byte(bitPattern: $0) } }

        static func hash(_ algorithm: Test::Test.Differential.Libcrypto.Algorithm) throws -> IETF.RFC.`8017`.Hash {
            switch algorithm {
            case .sha1: .sha1
            case .sha256: .sha256
            case .sha384: .sha384
            case .sha512: .sha512
            case .md5, .sha224: throw Difference.hash
            }
        }

        static func pairs(_ rsa: Test::Test.Differential.Libcrypto.RSA) throws -> [Pair] {
            try sizes.map { bits in
                let theirs = try rsa.key(bits: bits)
                let mine = try #require(
                    IETF.RFC.`8017`.PrivateKey(
                        modulus: raw(theirs.modulus),
                        publicExponent: raw(theirs.exponent.public),
                        privateExponent: raw(theirs.exponent.private),
                        prime1: raw(theirs.prime1),
                        prime2: raw(theirs.prime2),
                        exponent1: raw(theirs.exponent1),
                        exponent2: raw(theirs.exponent2),
                        coefficient: raw(theirs.coefficient)
                    )
                )
                return Pair(theirs: theirs, mine: mine)
            }
        }

        /// The salt is as long as the digest where the key has room for it, and empty for one input in four.
        static func saltLength(_ pair: Pair, hash: IETF.RFC.`8017`.Hash, choice: UInt8) -> Cardinal {
            let room = (pair.mine.publicKey.bits + 6) / 8 - hash.outputLength - 2
            return choice % 4 == 0 ? 0 : Cardinal(UInt(min(hash.outputLength, room)))
        }

        /// One signature of a message, by both sides: each verifies what the other signs.
        static func signed(
            _ input: [Byte],
            pair: Pair,
            algorithm: Test::Test.Differential.Libcrypto.Algorithm,
            saltLength: Cardinal?,
            rsa: Test::Test.Differential.Libcrypto.RSA,
            digest: Test::Test.Differential.Libcrypto
        ) throws -> [Byte] {
            let hash = try hash(algorithm)
            let message = raw(input)
            let digested = try digest(input)
            let modulus = pair.theirs.modulus
            let secret = pair.theirs.exponent.private
            let padding: Test::Test.Differential.Libcrypto.RSA.Padding =
                saltLength.map { .pss(saltLength: $0) } ?? .pkcs1
            let reference = try rsa.signature(of: digested, key: pair.theirs, algorithm, padding)
            let mine: [UInt8]?
            if let saltLength {
                mine = IETF.RFC.`8017`.RSASSA.PSS(hash, saltLength: saltLength).sign(message, key: pair.mine)
            } else {
                mine = IETF.RFC.`8017`.RSASSA.PKCS1(hash).sign(message, key: pair.mine)
            }
            guard let mine else { throw Difference.unsigned(modulus: modulus, privateExponent: secret) }
            let signature = bytes(mine)
            if saltLength == nil, signature != reference {
                throw Difference.bytes(mine: signature, reference: reference, modulus: modulus, privateExponent: secret)
            }
            guard try rsa.verifies(signature, of: digested, key: pair.theirs, algorithm, padding) else {
                throw Difference.ourSignature(signature: signature, modulus: modulus, privateExponent: secret)
            }
            guard verifies(reference, message: message, key: pair.mine.publicKey, hash: hash, saltLength: saltLength)
            else { throw Difference.theirSignature(signature: reference, modulus: modulus) }
            return reference
        }

        static func verifies(
            _ signature: [Byte],
            message: [UInt8],
            key: IETF.RFC.`8017`.Key,
            hash: IETF.RFC.`8017`.Hash,
            saltLength: Cardinal?
        ) -> Bool {
            if let saltLength {
                IETF.RFC.`8017`.RSASSA.PSS(hash, saltLength: saltLength).verify(raw(signature), for: message, key: key)
            } else {
                IETF.RFC.`8017`.RSASSA.PKCS1(hash).verify(raw(signature), for: message, key: key)
            }
        }

        static func compare(_ algorithm: Test::Test.Differential.Libcrypto.Algorithm, probabilistic: Bool) throws {
            let rsa = try Test::Test.Differential.Libcrypto.RSA()
            let digest = try Test::Test.Differential.Libcrypto(algorithm)
            let wide = try Test::Test.Differential.Libcrypto(.sha512)
            let hash = try hash(algorithm)
            let pairs = try pairs(rsa)
            let name = probabilistic ? "PSS" : "PKCS1 v1.5"
            print("RSA \(name) \(algorithm): \(signatures) signatures, \(count) changed signatures, seed \(seed)")

            try Test::Test.Property(count: Cardinal(signatures), seed: seed).check(
                Test::Test.Differential.inputs(block: 128)
            ) { (input: [Byte]) in
                let drawn = try wide(input + [Byte(bitPattern: 1)])
                let pair = pairs[Int(drawn[0].bitPattern) % pairs.count]
                let salt = probabilistic ? saltLength(pair, hash: hash, choice: drawn[1].bitPattern) : nil
                _ = try signed(
                    input,
                    pair: pair,
                    algorithm: algorithm,
                    saltLength: salt,
                    rsa: rsa,
                    digest: digest
                )
            }

            // Signatures to change: eight under each key, each with its message.
            var made: [(pair: Pair, message: [Byte], salt: Cardinal?, signature: [Byte])] = []
            for (index, pair) in pairs.enumerated() {
                for round in 0..<8 {
                    let message = try wide([Byte(bitPattern: UInt8(index)), Byte(bitPattern: UInt8(round))])
                    let salt = probabilistic ? saltLength(pair, hash: hash, choice: UInt8(round)) : nil
                    let signature = try signed(
                        message,
                        pair: pair,
                        algorithm: algorithm,
                        saltLength: salt,
                        rsa: rsa,
                        digest: digest
                    )
                    made.append((pair, message, salt, signature))
                }
            }

            try Test::Test.Property(count: Cardinal(count), seed: seed).check(
                Test::Test.Differential.inputs(length: 8)
            ) { (input: [Byte]) in
                let drawn = input.map { Int($0.bitPattern) }
                let chosen = made[drawn[0] % made.count]
                var changed = chosen.signature
                // The first octet and its neighbours decide whether the value is below the modulus, so they are
                // changed more often than the rest.
                let position =
                    drawn[1] % 8 == 0 ? drawn[2] % 2 : (drawn[3] << 8 | drawn[4]) % changed.count
                changed[position] = Byte(bitPattern: changed[position].bitPattern ^ UInt8(max(1, drawn[5])))
                let padding: Test::Test.Differential.Libcrypto.RSA.Padding =
                    chosen.salt.map { .pss(saltLength: $0) } ?? .pkcs1
                let mine = verifies(
                    changed,
                    message: raw(chosen.message),
                    key: chosen.pair.mine.publicKey,
                    hash: hash,
                    saltLength: chosen.salt
                )
                let reference = try rsa.verifies(
                    changed,
                    of: try digest(chosen.message),
                    key: chosen.pair.theirs,
                    algorithm,
                    padding
                )
                guard mine == reference else {
                    throw Difference.changed(
                        signature: changed,
                        mine: mine,
                        reference: reference,
                        modulus: chosen.pair.theirs.modulus
                    )
                }
            }
        }

        @Test(arguments: digests)
        func `RSASSA-PKCS1-v1_5 signs and verifies as libcrypto does`(
            _ algorithm: Test::Test.Differential.Libcrypto.Algorithm
        ) throws {
            try Self.compare(algorithm, probabilistic: false)
        }

        @Test(arguments: digests)
        func `RSASSA-PSS signs and verifies as libcrypto does`(
            _ algorithm: Test::Test.Differential.Libcrypto.Algorithm
        ) throws {
            try Self.compare(algorithm, probabilistic: true)
        }
    }
#endif
