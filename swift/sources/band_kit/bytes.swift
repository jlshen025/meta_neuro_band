import Security

typealias Bytes = [UInt8]

extension FixedWidthInteger {
    var littleEndianBytes: Bytes { withUnsafeBytes(of: littleEndian) { Bytes($0) } }
    var bigEndianBytes: Bytes { withUnsafeBytes(of: bigEndian) { Bytes($0) } }

    init<C: Collection>(littleEndianBytes bytes: C) where C.Element == UInt8 {
        self = bytes.reversed().reduce(0) { $0 << 8 | Self($1) }
    }

    init<C: Collection>(bigEndianBytes bytes: C) where C.Element == UInt8 {
        self = bytes.reduce(0) { $0 << 8 | Self($1) }
    }
}

func randomBytes(_ count: Int) -> Bytes {
    var bytes = Bytes(repeating: 0, count: count)
    precondition(SecRandomCopyBytes(kSecRandomDefault, count, &bytes) == errSecSuccess, "No system randomness")
    return bytes
}
