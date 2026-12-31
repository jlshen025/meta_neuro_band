/// One of the band's named settings (its "Uniband" service).
public struct NamedSetting: Equatable, Sendable {
    /// Differs between firmwares; go by the name.
    public let id: UInt64
    public let name: String
    public let description: String
    /// nil if it cannot be read; several numbers for a list.
    public let value: [Int64]?
}

extension Band {
    private static let internalAccess = Protobuf.int(1, 2) // list internal settings too
    private static let read: UInt8 = 0 // operation; the others are in docs/protocol.md

    /// Lists and reads them, and changes nothing. Asks only for ids 1 to count: the band seems to have
    /// crashed when asked for id 0.
    public func namedSettings() async throws -> [NamedSetting] {
        let count = try await call(.namedSettings, Protobuf.bytes(1, Self.internalAccess)).message(1).int(1, default: 0)
        var settings: [NamedSetting] = []
        var id: UInt64 = 1
        while id <= count {
            let about = try await call(.namedSettings, Protobuf.bytes(2, Self.internalAccess + Protobuf.int(2, id))).message(2)
            var value: [Int64]?
            if about.contains(6), try about.bytes(6).contains(Self.read) {
                let request = Protobuf.bytes(3, Protobuf.int(1, id) + Protobuf.int(2, UInt64(Self.read)))
                value = try Self.value(try await call(.namedSettings, request).message(3))
            }
            settings.append(NamedSetting(
                id: id, name: String(decoding: try about.bytes(3), as: UTF8.self),
                description: about.contains(2) ? String(decoding: try about.bytes(2), as: UTF8.self) : "", value: value
            ))
            id += 1
        }
        return settings
    }

    /// Number (4), list of numbers (5) or yes/no (8, 11); zeros are left out on the wire.
    private static func value(_ f: Fields) throws(BandError) -> [Int64]? {
        if f.contains(5) {
            var numbers: [Int64] = []
            for case .bytes(let raw) in try f.message(5).values[1] ?? [] {
                numbers.append(Int64(bitPattern: try Fields(raw).int(1, default: 0)))
            }
            return numbers
        }
        for number in [4, 8, 11] where f.contains(number) {
            return [Int64(bitPattern: try f.message(number).int(1, default: 0))]
        }
        return nil
    }
}
