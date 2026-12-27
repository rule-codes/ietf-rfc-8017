import IETF_RFC_8017
import ISO_8824_1
import ISO_8825_1

/// Reads an RSA AlgorithmIdentifier.
@c(LLVMFuzzerTestOneInput)
public func fuzz(_ data: UnsafePointer<UInt8>?, _ size: Int) -> CInt {
    // SAFETY: libFuzzer gives `size` bytes at `data`, alive for this call.
    let bytes = unsafe [UInt8](UnsafeBufferPointer(start: data, count: size))

    do throws(ISO.`8824`.`1`.Error) {
        _ = try IETF.RFC.`8017`.Algorithm(derEncoded: bytes)
    } catch {
        return 0
    }
    return 0
}
