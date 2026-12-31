import BandKit
import Foundation

public struct RecordingInfo: Codable, Equatable, Sendable {
    public var hand: String
    public var note: String
    public var firmware: String
    public var build: String
    public var microvoltsPerCount: Double?
    /// °/s to subtract from the gyro, x y z; the recorded counts are left as sent.
    public var gyroBias: [Double]?
    /// The band's complete replies as protobuf, in hex, without its serial number.
    public var settings, deviceInfo: String?

    enum CodingKeys: String, CodingKey {
        case hand, note, firmware, build, microvoltsPerCount = "emg_uv_per_count", gyroBias = "gyro_bias_dps"
        case settings = "band_settings", deviceInfo = "band_device_info"
    }

    public init(hand: String, note: String, firmware: String, build: String, microvoltsPerCount: Double? = nil, gyroBias: [Double]? = nil) {
        (self.hand, self.note, self.firmware, self.build) = (hand, note, firmware, build)
        (self.microvoltsPerCount, self.gyroBias) = (microvoltsPerCount, gyroBias)
    }

    public init(_ band: Band, hand: String, note: String, gyroBias: [Double]? = nil) {
        self.init(hand: hand, note: note, firmware: band.info.firmware, build: band.info.build,
                  microvoltsPerCount: band.emgConfig?.microvoltsPerCount, gyroBias: gyroBias)
        settings = band.settings.encoded().hex
        deviceInfo = band.deviceInfo.removing(6).encoded().hex
    }
}

public struct RecordingSummary: Codable, Equatable, Sendable {
    public var received: UInt64 = 0
    public var missing: UInt64 = 0
    public var lossFraction: Double { missing == 0 ? 0 : Double(missing) / Double(received + missing) }
}

/// A line of events.jsonl. Gestures carry the band's clock, the same as the EMG's, which lines them
/// up with the signal exactly. Prompts happen on this Mac and have only host time.
public struct RecordedEvent: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable { case promptStart = "prompt_start", promptEnd = "prompt_end", gesture, contact }

    public let hostTime: Double
    public let kind: Kind
    public var movement: Movement?
    public var finger, action, derived: String?
    public var bandMicros: UInt64?
    /// Raw finger, action and derived codes.
    public var codes: [UInt64]?
    public var synthetic: Bool?
    /// Channels with poor contact from the second before this moment until the next contact event.
    public var channels: [Int]?

    enum CodingKeys: String, CodingKey {
        case hostTime = "host_s", kind, movement, finger, action, derived, codes, synthetic, channels, bandMicros = "band_us"
    }

    public init(prompt movement: Movement, started: Bool, at hostTime: Double) {
        (self.hostTime, kind, self.movement) = (hostTime, started ? .promptStart : .promptEnd, movement)
    }

    public init(poorContact channels: [Int], at hostTime: Double) {
        (self.hostTime, kind, self.channels) = (hostTime, .contact, channels)
    }

    /// What the band's own model recognized.
    public init(_ gesture: BandGesture, at hostTime: Double) {
        (self.hostTime, kind, bandMicros, codes) = (hostTime, .gesture, gesture.stamp.bandMicros, gesture.codes)
        synthetic = gesture.synthetic
        (finger, action, derived) = ("\(gesture.finger)", "\(gesture.action)", "\(gesture.derived)")
    }
}

struct RecordingMeta: Codable {
    let info: RecordingInfo
    let started: Double
    var summary: RecordingSummary?
}

/// One recording is a directory (read it with meta_emg.recorder.load):
///   emg.bin    fixed records, little endian: u64 sequence, u64 band µs, f64 host s, u16[16][8] raw counts
///   motion.bin  the motion paired with each batch, row for row with emg.bin: accelerometer, then gyro,
///              each u64 sequence, u64 band µs, i16[3] raw counts
///   messages.bin  every message added with `add(_: Message)` except those in emg.bin, as sent: f64 host s, u32 kind,
///              u32 size, payload
///   events.jsonl  one RecordedEvent per line, as they arrived
///   meta.json  RecordingInfo, start time and, once finished, the loss summary
/// Batches are appended as they arrive, so a crash loses nothing already received.
public struct RecordingWriter {
    static let recordSize = 24 + EMGBatch.frames * EMGBatch.channels * 2

    public let directory: URL
    public private(set) var summary = RecordingSummary()
    private let emg, motion, events: FileHandle
    private var messages: FileHandle?
    private var meta: RecordingMeta
    private var last: Stamp?

    public init(in parent: URL, info: RecordingInfo, now: Date = .now) throws {
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX")
        format.dateFormat = "yyyyMMdd_HHmmss"
        directory = parent.appending(path: "emg_" + format.string(from: now), directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false) // never reuse one
        meta = RecordingMeta(info: info, started: now.timeIntervalSince1970)
        emg = try Self.create(directory.appending(path: "emg.bin"))
        motion = try Self.create(directory.appending(path: "motion.bin"))
        events = try Self.create(directory.appending(path: "events.jsonl"))
        try writeMeta()
    }

    public mutating func add(_ batch: EMGBatch, accelerometer: Motion, gyro: Motion, hostTime: Double) throws {
        var record = Data(capacity: Self.recordSize)
        for word in [batch.stamp.sequence, batch.stamp.bandMicros, hostTime.bitPattern] { record.append(littleEndian: word) }
        for value in batch.values { record.append(littleEndian: value) }
        try emg.write(contentsOf: record)
        var paired = Data(capacity: 44)
        for sample in [accelerometer, gyro] {
            for word in [sample.stamp.sequence, sample.stamp.bandMicros] { paired.append(littleEndian: word) }
            for axis in 0 ..< 3 { paired.append(littleEndian: sample.xyz[axis]) }
        }
        try motion.write(contentsOf: paired)
        summary.missing += last.map(batch.missed) ?? 0
        last = batch.stamp
        summary.received += 1
    }

    /// Keeps a message as sent, understood or not. EMG bundled with motion belongs in `add(_:accelerometer:gyro:hostTime:)`.
    public mutating func add(_ message: Message) throws {
        if case .emgMotion = message.sample { return }
        let handle = try messages ?? Self.create(directory.appending(path: "messages.bin"))
        messages = handle
        var record = Data(capacity: 16 + message.payload.count)
        record.append(littleEndian: message.hostTime.bitPattern)
        for word in [message.kind, UInt32(message.payload.count)] { record.append(littleEndian: word) }
        try handle.write(contentsOf: record + message.payload)
    }

    public func add(_ event: RecordedEvent) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        try events.write(contentsOf: try encoder.encode(event) + Data("\n".utf8))
    }

    public mutating func finish() throws -> RecordingSummary {
        for handle in [emg, motion, events, messages].compactMap({ $0 }) {
            try handle.synchronize()
            try handle.close()
        }
        meta.summary = summary
        try writeMeta()
        return summary
    }

    private static func create(_ url: URL) throws -> FileHandle {
        try Data().write(to: url, options: .withoutOverwriting)
        return try FileHandle(forWritingTo: url)
    }

    private func writeMeta() throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(meta).write(to: directory.appending(path: "meta.json"), options: .atomic)
    }
}

private extension Data {
    mutating func append(littleEndian value: some FixedWidthInteger) {
        Swift.withUnsafeBytes(of: value.littleEndian) { append(contentsOf: $0) }
    }
}

extension [UInt8] {
    var hex: String { map { String(format: "%02x", $0) }.joined() }
}
