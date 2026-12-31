import BandKit
import Foundation

extension RecordedEvent {
    /// Early recordings have none; a crash may leave half a last line.
    public static func all(in recording: URL) -> [RecordedEvent] {
        let lines = (try? String(contentsOf: recording.appending(path: "events.jsonl"), encoding: .utf8))?.split(separator: "\n") ?? []
        return lines.compactMap { try? JSONDecoder().decode(RecordedEvent.self, from: Data($0.utf8)) }
    }
}

extension Message {
    /// A recording's messages.bin, decoded with what we know today. A crash may leave half a last record.
    public static func all(in recording: URL) throws -> [Message] {
        let data = try Data(contentsOf: recording.appending(path: "messages.bin"))
        func number<T: FixedWidthInteger>(_ type: T.Type, at offset: Int) -> T {
            data[offset ..< offset + MemoryLayout<T>.size].reversed().reduce(0) { $0 << 8 | T($1) }
        }
        var out: [Message] = [], offset = 0
        while offset + 16 <= data.count {
            let start = offset + 16, end = start + Int(number(UInt32.self, at: offset + 12))
            guard end <= data.count else { break }
            out.append(Message(hostTime: Double(bitPattern: number(UInt64.self, at: offset)), kind: number(UInt32.self, at: offset + 8), payload: Array(data[start ..< end])))
            offset = end
        }
        return out
    }
}
