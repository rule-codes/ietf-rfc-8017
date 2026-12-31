# ietf-rfc-8017

An independent implementation of IETF RFC 8017. Not affiliated with, endorsed by or certified by the IETF.

RSA signature verification, RFC 8017

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

Besides its own tests, this package is covered by the public test data of ACVP and Wycheproof.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-8017", branch: "main")`
- `.product(name: "IETF RFC 8017", package: "ietf-rfc-8017")`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 8017` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_8017

- `IETF.RFC.8017` (enum)
- `IETF.RFC.8017.Algorithm` (enum)
- `IETF.RFC.8017.Hash` (struct)
- `IETF.RFC.8017.Identifier` (enum)
- `IETF.RFC.8017.Key` (struct)
- `IETF.RFC.8017.PrivateKey` (struct)
- `IETF.RFC.8017.RSASSA` (enum)
- `IETF.RFC.8017.RSASSA.PKCS1` (struct)
- `IETF.RFC.8017.RSASSA.PSS` (struct)
