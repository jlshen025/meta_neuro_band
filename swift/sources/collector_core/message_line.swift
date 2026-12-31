import BandKit
import Foundation

/// A message as one line of JSON, for programs in other languages. Units and codes: docs/protocol.md.
public struct MessageLine: Encodable, Sendable {
    /// Streams by the name their lines carry in `kind`. The rest are `unknown`.
    public static let streams: KeyValuePairs<String, StreamSet> = [
        "emg": .emg, "emg_motion": .emgMotion, "gesture": .gestures, "scores": .scores, "accelerometer": .accelerometer, "gyro": .gyro,
        "orientation": .orientation, "csa": .csa, "battery": .battery, "telemetry": .telemetry, "device_state": .deviceState,
        "pipeline_counts": .pipelineCounts, "log": .log,
    ]

    struct Reading: Encodable, Sendable {
        let sequence, bandMicros: UInt64
        let xyz: [Int16]

        enum CodingKeys: String, CodingKey { case sequence, bandMicros = "band_us", xyz }

        init(_ motion: Motion) {
            (sequence, bandMicros, xyz) = (motion.stamp.sequence, motion.stamp.bandMicros, [motion.xyz.x, motion.xyz.y, motion.xyz.z])
        }
    }

    let hostTime: Double
    let kind: String
    var sequence, bandMicros: UInt64?
    /// 16 frames of 8 channels, raw counts.
    var emg: [[UInt16]]?
    var accelerometer, gyro: Reading?
    var xyz: [Int16]?
    var wxyz, scores: [Float]?
    var finger, action, derived, text: String?
    var synthetic, charging: Bool?
    var codes: [UInt64]?
    var pipeline, value, flag, state, inferences, emgBatches, report, microjoules: UInt64?
    var percent: Int?
    var celsius: Float?
    /// The message as sent, in hex.
    var type: UInt32?
    var payload: String?

    enum CodingKeys: String, CodingKey {
        case hostTime = "host_s", kind, sequence, bandMicros = "band_us", emg, accelerometer, gyro, xyz, wxyz, scores, finger, action, derived
        case text, synthetic, charging, codes, pipeline, value, flag, state, inferences, emgBatches = "emg_batches", report
        case microjoules = "energy_uj", percent, celsius, type, payload
    }

    /// raw: add the message as sent. Those we do not fully understand always have it.
    public init(_ message: Message, raw: Bool = false) {
        hostTime = message.hostTime
        var at: Stamp?
        switch message.sample {
        case .emg(let batch): (kind, at, emg) = ("emg", batch.stamp, Self.frames(batch))
        case .emgMotion(let batch, let accelerometer, let gyro):
            (kind, at, emg) = ("emg_motion", batch.stamp, Self.frames(batch))
            (self.accelerometer, self.gyro) = (Reading(accelerometer), Reading(gyro))
        case .gesture(let g):
            (kind, at, codes, synthetic) = ("gesture", g.stamp, g.codes, g.synthetic)
            (finger, action, derived) = ("\(g.finger)", "\(g.action)", "\(g.derived)")
        case .accelerometer(let motion): (kind, at, xyz) = ("accelerometer", motion.stamp, Reading(motion).xyz)
        case .gyro(let motion): (kind, at, xyz) = ("gyro", motion.stamp, Reading(motion).xyz)
        case .orientation(let stamp, let q): (kind, at, wxyz) = ("orientation", stamp, [q.x, q.y, q.z, q.w])
        case .scores(let stamp, let pipeline, let scores): (kind, at, self.pipeline, self.scores) = ("scores", stamp, pipeline, scores)
        case .csa(let stamp, let value, let flag): (kind, at, self.value, self.flag) = ("csa", stamp, value, flag)
        case .log(let line): (kind, text) = ("log", line)
        case .battery(let battery): (kind, percent, charging, celsius) = ("battery", battery.percent, battery.charging, battery.celsius)
        case .telemetry(let t):
            (kind, bandMicros, report, microjoules) = ("telemetry", t.bandMicros, t.kind, t.energy?.microjoules)
        case .deviceState(let state): (kind, self.state) = ("device_state", state)
        case .pipelineCounts(let inferences, let batches): (kind, self.inferences, emgBatches) = ("pipeline_counts", inferences, batches)
        case nil: kind = "unknown"
        }
        if let at { (sequence, bandMicros) = (at.sequence, at.bandMicros) }
        let isUnderstood = switch message.sample { case nil, .telemetry: false; default: true }
        if raw || !isUnderstood { (type, payload) = (message.kind, message.payload.hex) }
    }

    public func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        encoder.nonConformingFloatEncodingStrategy = .convertToString(positiveInfinity: "inf", negativeInfinity: "-inf", nan: "nan")
        return try encoder.encode(self) + Data("\n".utf8)
    }

    private static func frames(_ batch: EMGBatch) -> [[UInt16]] {
        stride(from: 0, to: batch.values.count, by: EMGBatch.channels).map { Array(batch.values[$0 ..< $0 + EMGBatch.channels]) }
    }
}
