/// Minimal protobuf wire codec. The band's schemas are not public, so fields are addressed by number.
enum Protobuf {
    static func varint(_ value: UInt64) -> [UInt8] {
        var value = value, out = [UInt8]()
        while value >= 0x80 {
            out.append(UInt8(value & 0x7F) | 0x80)
            value >>= 7
        }
        return out + [UInt8(value)]
    }

    static func int(_ number: Int, _ value: UInt64) -> [UInt8] {
        varint(UInt64(number) << 3) + varint(value)
    }

    static func bytes(_ number: Int, _ value: [UInt8]) -> [UInt8] {
        varint(UInt64(number) << 3 | 2) + varint(UInt64(value.count)) + value
    }
}

public struct Fields: Equatable, Sendable {
    public enum Value: Equatable, Sendable {
        case varint(UInt64), fixed64([UInt8]), bytes([UInt8]), fixed32([UInt8])
    }

    public private(set) var values: [Int: [Value]] = [:]

    public init(_ data: [UInt8]) throws(BandError) {
        var offset = 0

        func varint() throws(BandError) -> UInt64 {
            var value: UInt64 = 0
            for shift in stride(from: UInt64(0), to: 70, by: 7) {
                guard offset < data.count else { throw .protocolViolation("Truncated protobuf varint") }
                let byte = data[offset]
                offset += 1
                if shift == 63, byte > 1 { throw .protocolViolation("Protobuf varint overflow") }
                value |= UInt64(byte & 0x7F) << shift
                if byte < 0x80 { return value }
            }
            throw .protocolViolation("Unterminated protobuf varint")
        }

        func take(_ size: UInt64) throws(BandError) -> [UInt8] {
            guard size <= UInt64(data.count - offset) else { throw .protocolViolation("Truncated protobuf field") }
            defer { offset += Int(size) }
            return Array(data[offset ..< offset + Int(size)])
        }

        while offset < data.count {
            let tag = try varint()
            guard (1 ..< 1 << 29).contains(tag >> 3) else { throw .protocolViolation("Invalid protobuf field number") }
            let value: Value = switch tag & 7 {
            case 0: .varint(try varint())
            case 1: .fixed64(try take(8))
            case 2: .bytes(try take(try varint()))
            case 5: .fixed32(try take(4))
            default: throw .protocolViolation("Unsupported protobuf wire type \(tag & 7)")
            }
            values[Int(tag >> 3), default: []].append(value)
        }
    }

    /// The message again, ordered by field number.
    public func encoded() -> [UInt8] {
        values.sorted { $0.key < $1.key }.flatMap { number, entries in
            entries.flatMap { entry in
                switch entry {
                case .varint(let value): Protobuf.int(number, value)
                case .fixed64(let raw): Protobuf.varint(UInt64(number) << 3 | 1) + raw
                case .bytes(let raw): Protobuf.bytes(number, raw)
                case .fixed32(let raw): Protobuf.varint(UInt64(number) << 3 | 5) + raw
                }
            }
        }
    }

    public func removing(_ number: Int) -> Fields {
        var rest = self
        rest.values[number] = nil
        return rest
    }

    public func contains(_ number: Int) -> Bool { values[number] != nil }

    private func one(_ number: Int) throws(BandError) -> Value? {
        guard let entries = values[number] else { return nil }
        guard entries.count == 1 else { throw .protocolViolation("Field \(number): repeated") }
        return entries[0]
    }

    public func int(_ number: Int, default fallback: UInt64? = nil) throws(BandError) -> UInt64 {
        switch try one(number) {
        case .varint(let value): return value
        case nil:
            if let fallback { return fallback }
            fallthrough
        default: throw .protocolViolation("Field \(number): expected an integer")
        }
    }

    public func bytes(_ number: Int, count: Int? = nil) throws(BandError) -> [UInt8] {
        guard case .bytes(let value) = try one(number), count == nil || value.count == count else {
            throw .protocolViolation("Field \(number): expected \(count.map(String.init) ?? "some") bytes")
        }
        return value
    }

    public func message(_ number: Int) throws(BandError) -> Fields { try Fields(try bytes(number)) }

    public func float(_ number: Int) throws(BandError) -> Float? {
        switch try one(number) {
        case nil: return nil
        case .fixed32(let raw): return Float(bitPattern: UInt32(littleEndianBytes: raw))
        default: throw .protocolViolation("Field \(number): expected a float")
        }
    }
}
