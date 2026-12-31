/// DataX framing: u16 BE length|typed-bit, u16 BE channel, u32 BE type words, payload.
struct Frame: Equatable, Sendable {
    static let more: UInt32 = 0x8000_0000

    enum Tag: UInt32 { case service = 1, message, result, messageClose }

    var channel: UInt16
    var words: [UInt32] = []
    var payload: [UInt8] = []

    static func tag(_ word: UInt32) -> Tag? { Tag(rawValue: word >> 24 & 0x7F) }

    /// Newer firmware sets per-connection bits in the channel; only these identify it.
    var route: UInt16 { channel & 0x80FF }

    /// The message or result word, if the frame carries one.
    var kind: UInt32? {
        words.last { [.message, .result, .messageClose].contains(Self.tag($0)) }.map { $0 & ~Self.more }
    }

    func encoded() throws(BandError) -> [UInt8] {
        for (i, word) in words.enumerated() {
            precondition((word & Self.more != 0) == (i < words.count - 1), "Every type word but the last carries the MORE bit")
        }
        let body = words.flatMap(\.bigEndianBytes) + payload
        guard body.count <= 0x7FFF else { throw .protocolViolation("DataX frame too large") }
        return (UInt16(body.count) | (words.isEmpty ? 0 : 0x8000)).bigEndianBytes + channel.bigEndianBytes + body
    }

    /// Removes one frame from the start of buffer; nil if incomplete.
    static func take(from buffer: inout [UInt8]) throws(BandError) -> Frame? {
        guard buffer.count >= 4 else { return nil }
        let length = UInt16(bigEndianBytes: buffer[0 ..< 2])
        let size = Int(length & 0x7FFF) + 4
        guard buffer.count >= size else { return nil }
        var frame = Frame(channel: UInt16(bigEndianBytes: buffer[2 ..< 4])), offset = 4
        if length & 0x8000 != 0 {
            var word = more
            while word & more != 0 {
                guard offset + 4 <= size else { throw .protocolViolation("Truncated DataX type words") }
                word = UInt32(bigEndianBytes: buffer[offset ..< offset + 4])
                frame.words.append(word)
                offset += 4
            }
        }
        frame.payload = Array(buffer[offset ..< size])
        buffer.removeFirst(size)
        return frame
    }
}

/// Reassembles frames from decrypted AirShield records (a frame may span records).
///
/// alwaysPadded: the sender's scheme pads every record with n bytes of 0xC0+n, n in 1...16.
/// Scheme 3 pads only unaligned records, so a padding-like tail is kept when the frames end
/// exactly at the record boundary without stripping it.
struct FrameReceiver: Sendable {
    let alwaysPadded: Bool
    private var pending: [UInt8] = []

    init(alwaysPadded: Bool) { self.alwaysPadded = alwaysPadded }

    mutating func feed(_ record: [UInt8]) throws(BandError) -> [Frame] {
        guard let last = record.last, record.count % 16 == 0 else {
            throw .protocolViolation("AirShield plaintext is not block aligned")
        }
        let n = Int(last) - 0xC0
        let looksPadded = (1 ... 16).contains(n) && record.suffix(n).allSatisfy { $0 == last }
        if alwaysPadded, !looksPadded { throw .protocolViolation("Record lacks the padding its scheme requires") }
        let strip = alwaysPadded || (looksPadded && n < 16 && !Self.tiles(pending + record))
        pending += strip ? record.dropLast(n) : record[...]
        var frames: [Frame] = []
        while let frame = try Frame.take(from: &pending) { frames.append(frame) }
        return frames
    }

    private static func tiles(_ data: [UInt8]) -> Bool {
        var offset = 0
        while offset + 4 <= data.count {
            offset += Int(UInt16(bigEndianBytes: data[offset ..< offset + 2]) & 0x7FFF) + 4
            if offset == data.count { return true }
        }
        return false
    }
}
