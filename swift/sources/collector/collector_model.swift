import AppKit
import BandKit
import CollectorCore
import Foundation
import Observation

@MainActor @Observable
final class CollectorModel {
    enum Phase { case idle, connecting, streaming }

    /// Raw EMG costs the band far more radio traffic than gestures, so it runs only in capture mode.
    enum Mode: CaseIterable {
        case recognize, capture

        var streams: StreamSet { self == .capture ? .recording : .gestures }
    }

    private(set) var phase = Phase.idle
    private(set) var mode = Mode.recognize
    private(set) var snapshot: CaptureEngine.Snapshot?
    private(set) var info: DeviceInfo?
    private(set) var battery: Battery?
    private(set) var microvoltsPerCount: Double?
    private(set) var recordingSince: Date?
    private(set) var message: String?
    private(set) var failed = false
    private(set) var cue: Cue?
    private(set) var verified = false
    private(set) var library: [RecordingEntry] = []
    /// Set when a prompted session ran to its end.
    var result: SessionResult?
    var note = ""

    // Remembered between launches.
    var hand = Saved.string("hand") ?? "right" { didSet { Saved.set(hand, "hand") } }
    var repetitions = Saved.int("repetitions") ?? 5 { didSet { Saved.set(repetitions, "repetitions") } }
    var pace = Saved.string("pace").flatMap(Pace.init) ?? .slow { didSet { Saved.set(pace.rawValue, "pace") } }
    var sounds = Saved.bool("sounds") ?? true { didSet { Saved.set(sounds, "sounds") } }
    private(set) var gyroBias = GyroBias.saved

    /// °/s the gyro reads at rest.
    struct GyroBias {
        let value: SIMD3<Double>
        let date: Date

        static var saved: GyroBias? {
            guard let v = Saved.defaults.array(forKey: "gyro_bias") as? [Double], v.count == 4 else { return nil }
            return GyroBias(value: SIMD3(v[0], v[1], v[2]), date: Date(timeIntervalSince1970: v[3]))
        }
    }

    /// Live counts from a session; meta_emg.labels decides what is used for training.
    struct SessionResult: Identifiable {
        struct Tally { var repetitions = 0, missed = 0 }
        let id = UUID()
        var recording = ""
        var tallies: [Movement: Tally] = [:]
    }

    private enum Saved {
        static var defaults: UserDefaults { .standard }
        static func string(_ key: String) -> String? { defaults.string(forKey: key) }
        static func int(_ key: String) -> Int? { defaults.object(forKey: key) as? Int }
        static func bool(_ key: String) -> Bool? { defaults.object(forKey: key) as? Bool }
        static func set(_ value: Any, _ key: String) { defaults.set(value, forKey: key) }
    }

    /// The prompt on screen and its place in the session.
    struct Cue {
        enum Step { case prepare, act, relax }
        let movement: Movement
        let next: Movement?
        let step: Step
        let time: ClosedRange<Date>
        let index, count: Int
    }

    private let engine = CaptureEngine()
    private var band: Band?
    private var work: [Task<Void, Never>] = []
    private var prompting: Task<Void, Never>?
    private var awake: (any NSObjectProtocol)?

    private static let recordings = URL(filePath: Bundle.main.object(forInfoDictionaryKey: "RecordingsDirectory") as? String ?? "recordings")

    func connect() async {
        guard phase == .idle else { return }
        guard let id = Identity.claimedBands().first else { return report("这台 Mac 还没有认领手环，请先运行 bandctl claim", failed: true) }
        phase = .connecting
        message = nil
        do {
            let band = try await Band.connect(to: id)
            self.band = band
            (info, verified, microvoltsPerCount) = (band.info, band.verified, band.emgConfig?.microvoltsPerCount)
            battery = try await band.battery()
            let messages = await band.messages()
            try await band.setStreams(mode.streams)
            phase = .streaming
            work = [
                Task {
                    do {
                        try await engine.consume(messages)
                    } catch { await disconnect(because: error) }
                },
                Task {
                    while !Task.isCancelled {
                        snapshot = await engine.snapshot()
                        try? await Task.sleep(for: .milliseconds(33))
                    }
                },
                Task {
                    while (try? await Task.sleep(for: .seconds(30))) != nil { battery = (try? await band.battery()) ?? battery }
                },
            ]
        } catch { await disconnect(because: error) }
    }

    func setMode(_ new: Mode) async {
        guard recordingSince == nil, phase != .connecting, new != mode else { return }
        let old = mode
        mode = new
        guard let band, phase == .streaming else { return } // used by the next connect
        do {
            await engine.resetSignal()
            try await band.setStreams(new.streams)
        } catch {
            mode = old
            report(Self.describe(error), failed: true)
        }
    }

    func disconnect(because error: (any Error)? = nil) async {
        guard phase != .idle else { return }
        await stopRecording()
        work.forEach { $0.cancel() }
        work = []
        await band?.close()
        (band, snapshot, phase) = (nil, nil, .idle)
        if let error { report(Self.describe(error), failed: true) }
    }

    /// Records one prompted session, start to finish.
    func startPrompts() async {
        await startRecording()
        guard recordingSince != nil, prompting == nil else { return }
        var generator = SystemRandomNumberGenerator()
        var plan = Prompt.plan(repetitions: repetitions, pace: pace, using: &generator)
        let planned = plan.count
        var result = SessionResult()
        prompting = Task {
            do {
                var index = 0
                while index < plan.count {
                    let prompt = plan[index]
                    let show = { (step: Cue.Step, length: Duration) in
                        let next = index + 1 < plan.count ? plan[index + 1].movement : nil
                        self.cue = Cue(movement: prompt.movement, next: next, step: step, time: .now ... .now + length / .seconds(1),
                                       index: index + 1, count: plan.count)
                    }
                    show(.prepare, prompt.prepare)
                    try await Task.sleep(for: prompt.prepare)
                    show(.act, prompt.act)
                    play("Tink")
                    try await engine.markPrompt(prompt.movement, started: true)
                    try await Task.sleep(for: prompt.act)
                    let progress = try await engine.markPrompt(prompt.movement, started: false)
                    play("Pop")
                    if !progress.poorContact { result.tallies[prompt.movement, default: .init()].repetitions += progress.repetitions }
                    if progress.repetitions == 0 || progress.poorContact {
                        if index < planned { plan.append(prompt) } // ask again at the end, once
                        else { result.tallies[prompt.movement, default: .init()].missed += 1 }
                    }
                    show(.relax, prompt.relax)
                    try await Task.sleep(for: prompt.relax)
                    index += 1
                }
            } catch is CancellationError {
                return // stopRecording is already finishing the file
            } catch {
                prompting = nil
                await stopRecording()
                return report("动作采集出错：\(error.localizedDescription)", failed: true)
            }
            prompting = nil
            result.recording = await stopRecording() ?? ""
            self.result = result
        }
    }

    func startRecording() async {
        guard let band, phase == .streaming, mode == .capture, recordingSince == nil else { return }
        do {
            try await engine.startRecording(in: Self.recordings, info: RecordingInfo(
                band, hand: hand, note: note, gyroBias: gyroBias.map { [$0.value.x, $0.value.y, $0.value.z] }
            ))
            recordingSince = .now
            message = nil
            awake = ProcessInfo.processInfo.beginActivity(options: [.userInitiated, .idleSystemSleepDisabled], reason: "Recording EMG")
        } catch { report("无法开始录制：\(error.localizedDescription)", failed: true) }
    }

    /// The saved recording's name.
    @discardableResult
    func stopRecording() async -> String? {
        guard recordingSince != nil else { return nil }
        recordingSince = nil
        prompting?.cancel()
        (prompting, cue) = (nil, nil)
        if let awake { ProcessInfo.processInfo.endActivity(awake) }
        awake = nil
        do {
            guard let (directory, summary) = try await engine.stopRecording() else { return nil }
            report("已保存 \(directory.lastPathComponent)，丢包 \(summary.lossFraction.formatted(.percent.precision(.fractionLength(2))))", failed: false)
            return directory.lastPathComponent
        } catch { report("录制没有完整保存：\(error.localizedDescription)", failed: true) }
        return nil
    }

    func loadLibrary() {
        Task { library = await Task.detached { [parent = Self.recordings] in RecordingEntry.all(in: parent) }.value }
    }

    // MARK: Gyro

    func startCalibration() async {
        await setMode(.capture)
        await engine.startCalibration()
    }
    func endCalibration() async { await engine.endCalibration() }

    func saveCalibration() {
        guard let bias = snapshot?.calibration?.bias else { return }
        gyroBias = GyroBias(value: bias, date: .now)
        Saved.set([bias.x, bias.y, bias.z, Date.now.timeIntervalSince1970], "gyro_bias")
        report("陀螺仪已校准", failed: false)
    }

    private func play(_ sound: String) { if sounds { NSSound(named: sound)?.play() } }

    private func report(_ text: String, failed: Bool) { (message, self.failed) = (text, failed) }

    private static func describe(_ error: any Error) -> String {
        switch error as? BandError {
        case .busy: "手环正被其他程序占用"
        case .unreachable: "找不到手环。按住手环按钮 1–2 秒，看到白灯慢闪就松手，再点连接"
        case .notClaimed: "这台 Mac 还没有认领手环"
        case .timeout: "手环没有响应，请靠近一些，并确认没有其他程序连着它"
        case .disconnected: "手环断开了"
        case .trust: "手环拒绝了这台 Mac 的密钥，可能已被重置"
        case .keychain(let status): "读不到钥匙串里的手环密钥（\(status)）；重新连接，并在弹窗里点“始终允许”"
        case .unresponsive: "手环没有回应登录。请重启手环：按住按钮约 8 秒后松开（不要超过 10 秒），再按 1–2 秒，白灯慢闪即可"
        case .bluetoothOff: "蓝牙没有打开"
        case .bluetoothDenied: "没有蓝牙权限，请在系统设置的“隐私与安全性 › 蓝牙”里允许"
        case .bluetooth(let reason): "蓝牙出错：\(reason)"
        case let other?: "手环通信出错：\(other)"
        case nil: error.localizedDescription
        }
    }
}
