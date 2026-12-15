# ietf-rfc-8017

Use this package to verify an RSA signature under RFC 8017 (PKCS #1 v2.2), for example the RS256, RS384, PS256 or PS384 signature of a JSON Web Token. Build an `IETF.RFC.`8017`.Key` from the big-endian octets of the modulus and the public exponent, pick a scheme, `IETF.RFC.`8017`.RSASSA.PKCS1` or `IETF.RFC.`8017`.RSASSA.PSS`, over `.sha256`, `.sha384` or `.sha512` from FIPS 180-4, and call `verify(_:for:key:)`.

To read a key from an X.509 `SubjectPublicKeyInfo`, decode its algorithm with `IETF.RFC.`8017`.Algorithm(derEncoded:)` and the content of its bit string, an `RSAPublicKey`, with `IETF.RFC.`8017`.Key(derEncoded:)`. The algorithm is `.encryption` for `rsaEncryption`, `.pkcs1` for `sha256WithRSAEncryption`, `sha384WithRSAEncryption` and `sha512WithRSAEncryption`, and `.pss` with its scheme for `id-RSASSA-PSS`. The object identifiers of Appendix A.2 are in `IETF.RFC.`8017`.Identifier`.

## Laws

- Verification matches the Wycheproof test vectors for RSASSA-PKCS1-v1_5 with SHA-256 and SHA-384, and for RSASSA-PSS with SHA-256 and SHA-384 at several salt lengths.
- A PKCS #1 v1.5 SHA-512 signature made with OpenSSL verifies, and the same signature with one flipped byte is refused.
- `verify(_:for:key:)` returns `false`, and never traps, for a signature of the wrong length, a signature not below the modulus, and any encoding the scheme does not produce.
- RSASSA-PKCS1-v1_5 compares the whole encoded message with the one it builds, so only the DER DigestInfo with its NULL parameters is accepted. A DigestInfo without NULL is refused.
- RSASSA-PSS uses MGF1 over the same hash, and the salt length is fixed by the scheme: the hash's output length unless you give one.
- A key needs an odd modulus of at least 512 bits and an odd public exponent with 3 <= e < n; otherwise `Key.init(modulus:exponent:)` returns `nil`. Leading zero octets of the modulus are ignored.
- An `RSAPublicKey` must hold two positive integers that meet the conditions of `Key.init(modulus:exponent:)`; otherwise decoding throws.
- `rsaEncryption` and the PKCS #1 v1.5 signature identifiers need NULL parameters. `id-RSASSA-PSS` needs its parameters, over SHA-256, SHA-384 or SHA-512, with MGF1 over the same hash and a trailer field of 1. Absent parameters name SHA-1 and are refused, and a field written at its DEFAULT value is refused, as DER requires.
- This package verifies; it does not sign, and holds no private key.
