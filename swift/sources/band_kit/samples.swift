/// Decoded sensor streams and replies. Field numbers: docs/protocol.md.
public struct StreamSet: OptionSet, Sendable, Hashable {
    public let rawValue: Int
    public init(rawValue: Int) { self.rawValue = rawValue }

    /// Raw EMG.
    public static let emg = StreamSet(rawValue: 1 << 2)
    public static let gestures = StreamSet(rawValue: 1 << 3)
    public static let scores = StreamSet(rawValue: 1 << 4)
    // The band powers its sensors only while emg, gestures or scores is on. The streams below send
    // nothing by themselves; add gestures, the cheapest of the three.
    public static let accelerometer = StreamSet(rawValue: 1 << 5)
    public static let gyro = StreamSet(rawValue: 1 << 6)
    public static let orientation = StreamSet(rawValue: 1 << 8)
    /// Raw EMG with accelerometer and gyro in one message; replaces `emg`.
    public static let emgMotion = StreamSet(rawValue: 1 << 17)
    public static let csa = StreamSet(rawValue: 1 << 18)

    // Messages about the band itself; these do not need the sensors.
    public static let log = StreamSet(rawValue: 1 << 10)
    public static let battery = StreamSet(rawValue: 1 << 12)
    /// Reports on the band's own parts, its energy use among them.
    public static let telemetry = StreamSet(rawValue: 1 << 13)
    public static let deviceState = StreamSet(rawValue: 1 << 16)
    public static let pipelineCounts = StreamSet(rawValue: 1 << 23)

    static let flags = [2, 3, 4, 5, 6, 8, 10, 12, 13, 16, 17, 18, 23]
}

public struct EMGConfig: Equatable, Sendable {
    public let rate, channels, bits, batch, encoding: UInt64
    /// At the electrode. Inferred from the band's own gain and range settings, not checked against a known signal.
    public var microvoltsPerCount: Double?

    static let supported = EMGConfig(rate: 2048, channels: 8, bits: 16, batch: 16, encoding: 0)

    /// The only layout we decode.
    var isSupported: Bool { (rate, channels, bits, batch, encoding) == (2048, 8, 16, 16, 0) }
}

/// Position of a sample in its stream. bandMicros is the band's clock, shared by all streams: time
/// since the band started.
public struct Stamp: Equatable, Sendable {
    public let sequence: UInt64
    public let bandMicros: UInt64

    public init(sequence: UInt64, bandMicros: UInt64) { (self.sequence, self.bandMicros) = (sequence, bandMicros) }
}

public struct EMGBatch: Equatable, Sendable {
    public static let channels = 8, frames = 16, rate = 2048

    public let stamp: Stamp
    /// Raw ADC counts with a fixed offset, frame by frame: values[frame * channels + channel].
    public let values: [UInt16]

    public init(stamp: Stamp, values: [UInt16]) {
        precondition(values.count == Self.frames * Self.channels)
        (self.stamp, self.values) = (stamp, values)
    }

    /// Batches absent between this one and the one that arrived before it. The bundled stream's sequence wraps
    /// at 2^16, and it starts again when the band powers its sensors anew; then only the clock tells the gap.
    public func missed(since earlier: Stamp) -> UInt64 {
        let bySequence = Int64(UInt16(truncatingIfNeeded: stamp.sequence &- earlier.sequence &- 1))
        let elapsed = Double(Int64(bitPattern: stamp.bandMicros &- earlier.bandMicros)) / 1e6
        let perSecond = Self.rate / Self.frames
        let byClock = max(0, Int64((elapsed * Double(perSecond)).rounded()) - 1)
        return UInt64(abs(bySequence - byClock) > perSecond ? byClock : bySequence)
    }
}

/// The band reports a movement (action) and what it amounts to (derived, e.g. a hold) in separate
/// events; the field an event does not use is `unknown`.
public struct BandGesture: Equatable, Sendable {
    public enum Finger: UInt64, Sendable { case unknown, thumb, index, middle, notApplicable }
    public enum Action: UInt64, Sendable {
        case unknown, press, release, tap, doubleTap, click, up, down, left, right, wake, swipeIn, swipeOut, ia
        case partialPress, partialRelease, partialClick, partialUp, partialDown, partialLeft, partialRight
    }
    public enum Derived: UInt64, Sendable {
        case unknown, singleTap, doubleTap, hold, release, up, down, left, right, press, holdRelease
    }

    public let stamp: Stamp
    public let finger: Finger
    public let action: Action
    public let derived: Derived
    /// The band tidying up its own state, not something the user did.
    public let synthetic: Bool
    /// Finger, action and derived as sent: tells codes we have no name for from unused fields (0).
    public let codes: [UInt64]

    public init(stamp: Stamp, codes: [UInt64], synthetic: Bool = false) {
        precondition(codes.count == 3)
        (self.stamp, self.codes, self.synthetic) = (stamp, codes, synthetic)
        finger = Finger(rawValue: codes[0]) ?? .unknown
        action = Action(rawValue: codes[1]) ?? .unknown
        derived = Derived(rawValue: codes[2]) ?? .unknown
    }

    public init(stamp: Stamp, finger: Finger, action: Action = .unknown, derived: Derived = .unknown) {
        self.init(stamp: stamp, codes: [finger.rawValue, action.rawValue, derived.rawValue])
    }
}

public struct Motion: Equatable, Sendable {
    public let stamp: Stamp
    /// Raw counts: 0.000244 g for the accelerometer, about 0.07 °/s for the gyro.
    public let xyz: SIMD3<Int16>

    public init(stamp: Stamp, xyz: SIMD3<Int16>) { (self.stamp, self.xyz) = (stamp, xyz) }
}

public enum Sample: Equatable, Sendable {
    case emg(EMGBatch)
    /// EMG and the motion samples the band paired with it, all on the band's clock.
    case emgMotion(EMGBatch, accelerometer: Motion, gyro: Motion)
    case gesture(BandGesture)
    case accelerometer(Motion)
    case gyro(Motion)
    /// Quaternion, w first.
    case orientation(Stamp, SIMD4<Float>)
    case scores(Stamp, pipeline: UInt64, [Float])
    /// 100 per second; what the band's wear detection reads. Settles over about 0.3 s after the sensors power up.
    case csa(Stamp, value: UInt64, flag: UInt64)
    /// A line of the band's own log.
    case log(String)
    case battery(Battery)
    case telemetry(Telemetry)
    /// Sent on subscribing and on change. 2: active; 3 seen with no sensor stream on.
    case deviceState(UInt64)
    /// Running totals of the band's own gesture model, every 200 inferences.
    case pipelineCounts(inferences: UInt64, emgBatches: UInt64)
}

/// One message from the band, as it came. Keep these and nothing is lost that we cannot decode yet.
public struct Message: Equatable, Sendable {
    /// Arrival, in seconds since 1970.
    public let hostTime: Double
    public let kind: UInt32
    public let payload: [UInt8]
    /// nil if we do not know the message or could not decode it.
    public let sample: Sample?

    public init(hostTime: Double, kind: UInt32, payload: [UInt8], sample: Sample?) {
        (self.hostTime, self.kind, self.payload, self.sample) = (hostTime, kind, payload, sample)
    }

    /// Decodes a stored message; EMG needs the settings of its connection and is left undecoded.
    public init(hostTime: Double, kind: UInt32, payload: [UInt8]) {
        self.init(hostTime: hostTime, kind: kind, payload: payload, sample: try? Sample(kind: kind, payload: payload, config: nil))
    }

    /// Only broken EMG is an error: a surprise in any other message must not cost the connection.
    init(kind: UInt32, payload: [UInt8], at hostTime: Double, config: EMGConfig?) throws(BandError) {
        let sample: Sample?
        do { sample = try Sample(kind: kind, payload: payload, config: config) } catch {
            guard kind != Sample.emgKind, kind != Sample.emgMotionKind else { throw error }
            sample = nil
        }
        self.init(hostTime: hostTime, kind: kind, payload: payload, sample: sample)
    }
}

public struct Battery: Equatable, Sendable {
    public let percent: Int
    /// While charging the band accepts stream requests but sends no EMG, scores or gestures.
    public let charging: Bool?
    public let celsius: Float?

    public init(percent: Int, charging: Bool?, celsius: Float?) {
        (self.percent, self.charging, self.celsius) = (percent, charging, celsius)
    }
}

/// Kept as sent, because most of its contents are not understood.
public struct Telemetry: Equatable, Sendable {
    public let kind: UInt64
    public let bandMicros: UInt64
    public let payload: [UInt8]

    public init(kind: UInt64, bandMicros: UInt64, payload: [UInt8]) {
        (self.kind, self.bandMicros, self.payload) = (kind, bandMicros, payload)
    }

    /// The band's energy counter when the reported state ended; nil for other reports.
    public var energy: EnergyReading? {
        guard kind == 4102, let report = try? Fields(payload).message(207), let end = try? report.int(2),
              let state = try? report.message(3).message(1), let total = try? state.int(9)
        else { return nil }
        return EnergyReading(bandMilliseconds: end, microjoules: total)
    }
}

/// Everything the band has used since it started, at a moment of its own clock.
public struct EnergyReading: Equatable, Sendable {
    public let bandMilliseconds: UInt64
    public let microjoules: UInt64

    public init(bandMilliseconds: UInt64, microjoules: UInt64) {
        (self.bandMilliseconds, self.microjoules) = (bandMilliseconds, microjoules)
    }
}

public struct DeviceInfo: Equatable, Sendable {
    public let firmware: String
    public let build: String
}

extension EMGConfig {
    init(settings: Fields) throws(BandError) {
        let emg = try settings.message(42)
        self.init(rate: try emg.int(1), channels: try emg.int(2), bits: try emg.int(4), batch: try emg.int(5), encoding: try emg.int(10))
        if let gain = try emg.float(3), let volts = try emg.float(7), gain > 0, volts > 0, bits <= 32 {
            microvoltsPerCount = Double(volts) / Double(gain) / Double(1 << bits) * 1e6
        }
    }
}

extension Battery {
    init(reply: Fields) throws(BandError) {
        let status = try reply.message(1), percent = try status.int(1), charging = try status.int(2, default: 2)
        guard percent <= 100, charging <= 1 || !status.contains(2) else { throw .protocolViolation("Invalid battery status") }
        self.init(percent: Int(percent), charging: charging == 2 ? nil : charging == 1, celsius: try status.float(3))
    }
}

extension DeviceInfo {
    init(reply: Fields) throws(BandError) {
        self.init(firmware: String(decoding: try reply.bytes(2), as: UTF8.self), build: String(decoding: try reply.bytes(3), as: UTF8.self))
    }
}

private extension Stamp {
    init(_ f: Fields) throws(BandError) { self.init(sequence: try f.int(1), bandMicros: try f.int(2)) }
}

private extension EMGBatch {
    init(_ f: Fields, _ config: EMGConfig?) throws(BandError) {
        guard config?.isSupported == true else { throw .protocolViolation("EMG arrived before a supported EMG config was read") }
        let raw = try f.bytes(3, count: Self.frames * Self.channels * 2)
        self.init(stamp: try Stamp(f), values: stride(from: 0, to: raw.count, by: 2).map { UInt16(raw[$0]) | UInt16(raw[$0 + 1]) << 8 })
    }
}

private extension Motion {
    init(_ f: Fields) throws(BandError) {
        let raw = try f.bytes(3, count: 6)
        let axis = { (i: Int) in Int16(bitPattern: UInt16(raw[i]) | UInt16(raw[i + 1]) << 8) }
        self.init(stamp: try Stamp(f), xyz: SIMD3(axis(0), axis(2), axis(4)))
    }
}

extension Sample {
    static let emgKind: UInt32 = 0x0200_020A, emgMotionKind: UInt32 = 0x0200_0229

    /// nil for a stream type we don't decode.
    init?(kind: UInt32, payload: [UInt8], config: EMGConfig?) throws(BandError) {
        if kind == 0x0200_0316 {
            guard let update = try Self.update(try Fields(payload)) else { return nil }
            self = update
            return
        }
        guard [Self.emgKind, 0x0200_020C, 0x0200_020D, 0x0200_020F, 0x0200_0210, 0x0200_0212, 0x0200_0228, Self.emgMotionKind].contains(kind)
        else { return nil }
        let f = try Fields(payload)
        if kind == Self.emgMotionKind { // field 1 counts the bundles
            self = .emgMotion(try EMGBatch(try f.message(2), config), accelerometer: try Motion(try f.message(3)), gyro: try Motion(try f.message(4)))
            return
        }
        let stamp = try Stamp(f)
        switch kind {
        case Self.emgKind: self = .emg(try EMGBatch(f, config))
        case 0x0200_020F: self = .gyro(try Motion(f))
        case 0x0200_0210: self = .accelerometer(try Motion(f))
        case 0x0200_0228: self = .csa(stamp, value: try f.int(3, default: 0), flag: try f.int(4, default: 0))
        case 0x0200_020C:
            let raw = try f.bytes(3)
            guard raw.count % 4 == 0 else { throw .protocolViolation("Scores are not float32-aligned") }
            self = .scores(stamp, pipeline: try f.int(10, default: 0), Self.floats(raw))
        case 0x0200_020D:
            let synthetic = try f.int(12, default: 0)
            guard synthetic <= 1 else { throw .protocolViolation("Invalid gesture synthetic flag") }
            self = .gesture(BandGesture(
                stamp: stamp, codes: [try f.int(3, default: 0), try f.int(4, default: 0), try f.int(5, default: 0)],
                synthetic: synthetic == 1
            ))
        default:
            let q = Self.floats(try f.bytes(3, count: 16))
            guard q.allSatisfy(\.isFinite) else { throw .protocolViolation("Non-finite orientation") }
            self = .orientation(stamp, SIMD4(q[0], q[1], q[2], q[3]))
        }
    }

    /// An unrequested message; nil for changed settings and unknown ones.
    private static func update(_ f: Fields) throws(BandError) -> Sample? {
        if f.contains(3) {
            let line = String(decoding: try f.message(3).bytes(1), as: UTF8.self)
            return .log(String(line.reversed().drop(while: \.isWhitespace).reversed()))
        }
        if f.contains(2) { return .battery(try Battery(reply: try f.message(2))) }
        if f.contains(10) {
            let report = try f.message(10).message(1)
            return .telemetry(Telemetry(
                kind: try report.int(3, default: 0), bandMicros: try report.int(5, default: 0),
                payload: report.contains(4) ? try report.bytes(4) : []
            ))
        }
        if f.contains(1) { return .deviceState(try f.message(1).int(1, default: 0)) }
        guard f.contains(20) else { return nil }
        let event = try f.message(20).message(1)
        guard event.contains(1) else { return nil }
        let counts = try event.message(1)
        return .pipelineCounts(inferences: try counts.int(1, default: 0), emgBatches: try counts.int(2, default: 0))
    }

    private static func floats(_ raw: [UInt8]) -> [Float] {
        stride(from: 0, to: raw.count, by: 4).map { Float(bitPattern: UInt32(littleEndianBytes: raw[$0 ..< $0 + 4])) }
    }
}
