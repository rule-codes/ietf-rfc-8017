import IETF_RFC_8017
import ISO_8824_1
import ISO_8825_1

/// Reads an RSAPrivateKey. A key that was read has a public key that reads back from its DER, and a signature it
/// makes verifies under that public key.
@c(LLVMFuzzerTestOneInput)
public func fuzz(_ data: UnsafePointer<UInt8>?, _ size: Int) -> CInt {
    // SAFETY: libFuzzer gives `size` bytes at `data`, alive for this call.
    let bytes = unsafe [UInt8](UnsafeBufferPointer(start: data, count: size))

    let key: IETF.RFC.`8017`.PrivateKey
    do throws(ISO.`8824`.`1`.Error) {
        key = try IETF.RFC.`8017`.PrivateKey(derEncoded: bytes)
    } catch {
        return 0
    }

    do throws(ISO.`8824`.`1`.Error) {
        let again = try IETF.RFC.`8017`.Key(derEncoded: key.publicKey.der)
        precondition(again == key.publicKey, "the public key reads back as another key")
    } catch {
        preconditionFailure("the public key of a key that was read is refused: \(error)")
    }

    let scheme = IETF.RFC.`8017`.RSASSA.PKCS1(.sha256)
    if let signature = scheme.sign(bytes, key: key) {
        precondition(scheme.verify(signature, for: bytes, key: key.publicKey), "a signature does not verify")
    }
    return 0
}
