import BandKit
import Foundation

extension StreamSet {
    /// What a recording keeps: everything the band can tell without costing EMG. Not its log, which was on when EMG
    /// was lost, nor the orientation, which follows from the motion.
    public static let recording: StreamSet = [.emgMotion, .gestures, .scores, .csa, .battery, .telemetry, .deviceState, .pipelineCounts]
}

/// Consumes the band's samples off the main actor: feeds the monitor and, while recording, the disk.
public actor CaptureEngine {
    public struct Snapshot: Sendable {
        public let monitor: SignalMonitor
        public let motion: MotionMonitor
        /// Runs from `startCalibration` until `endCalibration`.
        public let calibration: GyroCalibration?
        /// Time since the last batch. Loss only shows once data resumes; a stall shows here at once.
        public let silence: Duration
        public let recording: RecordingSummary?
        public let gestures: GestureBoard
        /// The current cue, or the last one once it is over.
        public let cue: CueProgress?
    }

    private var monitor = SignalMonitor()
    private var motion = MotionMonitor()
    private var calibration: GyroCalibration?
    private var writer: RecordingWriter?
    private var lastArrival = ContinuousClock.now
    private var gestures = GestureBoard()
    private var cue: CueProgress?
    private var cueLit = false
    /// Poor channels as last written to the recording.
    private var notedContact: [Int] = []

    public init() {}

    /// Runs until the stream ends; throws if the link or the disk fails. An open recording is kept
    /// open so the caller can finish it.
    public func consume(_ messages: AsyncThrowingStream<Message, any Error>) async throws {
        resetSignal()
        gestures = GestureBoard()
        for try await message in messages {
            try writer?.add(message)
            if let sample = message.sample { try receive(sample, at: message.hostTime) }
        }
    }

    func receive(_ sample: Sample, at now: Double = Date.now.timeIntervalSince1970) throws {
        switch sample {
        case .emgMotion(let batch, let accelerometer, let gyro):
            lastArrival = .now
            monitor.add(batch)
            motion.add(gyro)
            calibration?.add(gyro)
            try writer?.add(batch, accelerometer: accelerometer, gyro: gyro, hostTime: now)
            let poor = monitor.contact.poor ?? []
            if cueLit, !poor.isEmpty { cue?.poorContact = true }
            if let writer, poor != notedContact {
                try writer.add(RecordedEvent(poorContact: poor, at: now))
                notedContact = poor
            }
        case .gesture(let gesture):
            gestures.add(gesture)
            if cueLit { cue?.add(gesture) }
            try writer?.add(RecordedEvent(gesture, at: now))
        default: break
        }
    }

    /// Call before turning EMG on again: batches not sent while it was off are not loss.
    public func resetSignal() {
        monitor = SignalMonitor()
        motion = MotionMonitor()
        lastArrival = .now
    }

    public func startCalibration() { calibration = GyroCalibration() }
    public func endCalibration() { calibration = nil }

    /// Notes that a cue was shown or removed just now. Returns what was recognized under it so far.
    @discardableResult
    public func markPrompt(_ movement: Movement, started: Bool) throws -> CueProgress {
        let progress = started ? CueProgress(movement: movement) : cue ?? CueProgress(movement: movement)
        (cue, cueLit) = (progress, started)
        try writer?.add(RecordedEvent(prompt: movement, started: started, at: Date.now.timeIntervalSince1970))
        return progress
    }

    public func startRecording(in directory: URL, info: RecordingInfo) throws {
        guard writer == nil else { return }
        writer = try RecordingWriter(in: directory, info: info)
        notedContact = []
    }

    /// nil when nothing was being recorded.
    public func stopRecording() throws -> (directory: URL, summary: RecordingSummary)? {
        guard var finished = writer else { return nil }
        writer = nil
        return (finished.directory, try finished.finish())
    }

    public func snapshot() -> Snapshot {
        Snapshot(monitor: monitor, motion: motion, calibration: calibration, silence: .now - lastArrival,
                 recording: writer?.summary, gestures: gestures, cue: cue)
    }
}
