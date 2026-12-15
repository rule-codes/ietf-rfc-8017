# ietf-rfc-8017

Use this package to verify an RSA signature under RFC 8017 (PKCS #1 v2.2), for example the RS256, RS384, PS256 or PS384 signature of a JSON Web Token. Build an `IETF.RFC.`8017`.Key` from the big-endian octets of the modulus and the public exponent, pick a scheme, `IETF.RFC.`8017`.RSASSA.PKCS1` or `IETF.RFC.`8017`.RSASSA.PSS`, over `.sha256` or `.sha384` from FIPS 180-4, and call `verify(_:for:key:)`.

## Laws

- Verification matches the Wycheproof test vectors for RSASSA-PKCS1-v1_5 with SHA-256 and SHA-384, and for RSASSA-PSS with SHA-256 and SHA-384 at several salt lengths.
- `verify(_:for:key:)` returns `false`, and never traps, for a signature of the wrong length, a signature not below the modulus, and any encoding the scheme does not produce.
- RSASSA-PKCS1-v1_5 compares the whole encoded message with the one it builds, so only the DER DigestInfo with its NULL parameters is accepted. A DigestInfo without NULL is refused.
- RSASSA-PSS uses MGF1 over the same hash, and the salt length is fixed by the scheme: the hash's output length unless you give one.
- A key needs an odd modulus of at least 512 bits and an odd public exponent with 3 <= e < n; otherwise `Key.init(modulus:exponent:)` returns `nil`. Leading zero octets of the modulus are ignored.
- This package verifies; it does not sign, and holds no private key.
