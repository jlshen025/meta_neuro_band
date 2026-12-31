import BandKit
@testable import CollectorCore
import Foundation
import Testing

private func batch(_ sequence: UInt64, _ value: (Int) -> UInt16 = { _ in 32768 }) -> EMGBatch {
    EMGBatch(stamp: Stamp(sequence: sequence, bandMicros: sequence * 7812), values: (0 ..< 128).map(value))
}

private func bundle(_ sequence: UInt64, _ value: (Int) -> UInt16 = { _ in 32768 }) -> Sample {
    let motion = { (first: Int16) in Motion(stamp: Stamp(sequence: sequence * 2, bandMicros: sequence * 7812 + 5), xyz: SIMD3(first, -2, .min)) }
    return .emgMotion(batch(sequence, value), accelerometer: motion(1), gyro: motion(4))
}

/// With the bundled stream's 16-bit sequence.
private func wrapped(_ number: UInt64) -> EMGBatch {
    EMGBatch(stamp: Stamp(sequence: number & 0xFFFF, bandMicros: number * 15625 / 2), values: [UInt16](repeating: 32768, count: 128))
}

private func hex(_ text: String) -> [UInt8] {
    let digits = Array(text)
    return stride(from: 0, to: digits.count, by: 2).map { UInt8(String(digits[$0 ... $0 + 1]), radix: 16)! }
}

struct SignalMonitorTests {
    /// As recorded from the band: 4 s without data, then the sequence starts low again.
    @Test func measuresTheGapByTheClockWhenTheSensorsStartAgain() {
        func at(_ sequence: UInt64, _ micros: UInt64) -> EMGBatch {
            EMGBatch(stamp: Stamp(sequence: sequence, bandMicros: micros), values: [UInt16](repeating: 32768, count: 128))
        }
        #expect(at(24, 14_019_074).missed(since: at(97, 10_000_000).stamp) == 513)
        #expect(at(24, 5).missed(since: at(97, 10_000_000).stamp) == 0, "the band itself restarted")
    }

    @Test func countsLossAndShowsItAsGaps() {
        var monitor = SignalMonitor()
        for sequence: UInt64 in [10, 11, 14] { monitor.add(batch(sequence)) }
        #expect(monitor.received == 3 && monitor.missing == 2 && monitor.recentLoss == 0.4)
        #expect(monitor.traces[0].map { $0 == nil } == [false, false, true, true, false])
        for sequence: UInt64 in 15 ..< 3000 { monitor.add(batch(sequence)) }
        #expect(monitor.recentLoss == 0 && monitor.missing == 2, "old loss leaves the recent window but not the total")

        monitor = SignalMonitor()
        for number: UInt64 in [65533, 65535, 65536, 65538] { monitor.add(wrapped(number)) } // the band's counter wraps
        #expect(monitor.received == 4 && monitor.missing == 2)
        for number: UInt64 in 65539 ..< 68539 { monitor.add(wrapped(number)) }
        #expect(monitor.recentLoss == 0)
        #expect(monitor.traces.allSatisfy { $0.count == SignalMonitor.columns })
    }

    @Test func separatesChannelsAndFlagsClipping() {
        var monitor = SignalMonitor()
        // Channel 2 swings ±1000, channel 5 hits the ADC limit, the rest are flat.
        monitor.add(batch(1) { i in
            switch i % 8 {
            case 2: (i / 8).isMultiple(of: 2) ? 31768 : 33768
            case 5: i / 8 == 3 ? 65535 : 32768
            default: 32768
            }
        })
        #expect(monitor.levels[2] == 1000 && monitor.levels[0] == 0)
        #expect(monitor.traces[2] == [.init(low: -1000, high: 1000, clipped: false)])
        #expect(monitor.traces.map { $0[0]!.clipped } == (0 ..< 8).map { $0 == 5 })
    }
}

struct ContactTests {
    private func judge(_ value: @escaping (_ batch: Int, _ frame: Int) -> UInt16) -> [Int]? {
        var monitor = SignalMonitor()
        for b in 0 ..< ContactCheck.window { monitor.add(batch(UInt64(b)) { $0 % 8 == 3 ? value(b, $0 / 8) : 32768 }) }
        return monitor.contact.poor
    }

    @Test func contractionsAreNotPoorContact() {
        // Strong bursts half of the time, quiet in between.
        #expect(judge { b, f in b % 32 < 16 ? (f.isMultiple(of: 2) ? 31000 : 34000) : 32768 } == [])
    }

    @Test func findsConstantNoiseOffsetAndClipping() {
        #expect(judge { _, f in f.isMultiple(of: 2) ? 32368 : 33168 } == [3])
        #expect(judge { _, _ in 34500 } == [3])
        #expect(judge { b, f in b < 2 && f == 0 ? 65535 : 32768 } == [3])
    }

    @Test func waitsForAFullSecond() {
        var monitor = SignalMonitor()
        for b in 0 ..< UInt64(ContactCheck.window - 1) { monitor.add(batch(b)) }
        #expect(monitor.contact.poor == nil)
    }
}

struct GestureBoardTests {
    @Test func countsOneMovementReportedTwiceOnce() {
        var board = GestureBoard()
        let stamp = Stamp(sequence: 0, bandMicros: 0)
        for _ in 0 ..< 2 {
            board.add(BandGesture(stamp: stamp, finger: .thumb, action: .up))
            board.add(BandGesture(stamp: stamp, finger: .thumb, derived: .up))
        }
        board.add(BandGesture(stamp: stamp, finger: .index, derived: .hold))
        board.add(BandGesture(stamp: stamp, codes: [2, 2, 0], synthetic: true)) // a release the user never made
        board.add(BandGesture(stamp: stamp, finger: .thumb, action: .click))
        board.add(BandGesture(stamp: stamp, finger: .thumb, derived: .singleTap))
        #expect(board.known.mapValues(\.count) == [GestureKind(.thumb, .up): 2, GestureKind(.index, .hold): 1, GestureKind(.thumb, .tap): 1])
        #expect(board.others.isEmpty)
    }

    @Test func keepsEventsOutsideTheKnownList() {
        var board = GestureBoard()
        for codes: [UInt64] in [[2, 99, 0], [2, 99, 0], [1, 0, 3], [1, 1, 0]] { board.add(BandGesture(stamp: Stamp(sequence: 0, bandMicros: 0), codes: codes)) }
        #expect(board.known.keys.map(\.self) == [GestureKind(.thumb, .press)] && board.others.map(\.gesture.codes) == [[2, 99, 0], [1, 0, 3]] && board.others[0].entry.count == 2)
    }
}

struct PromptTests {
    @Test func everyBlockHoldsEachMovementOnce() {
        var generator = SystemRandomNumberGenerator()
        let plan = Prompt.plan(repetitions: 5, pace: .slow, using: &generator).map(\.movement), size = Movement.allCases.count
        #expect(plan.count == 5 * size)
        for start in stride(from: 0, to: plan.count, by: size) { #expect(Set(plan[start ..< start + size]).count == size) }
    }
}

struct CaptureEngineTests {
    @Test func cueProgressCountsRepetitionsAndNoticesMistakes() async throws {
        let engine = CaptureEngine(), stamp = Stamp(sequence: 0, bandMicros: 0)
        func tap(_ finger: BandGesture.Finger) async throws {
            for gesture in [BandGesture(stamp: stamp, finger: finger, action: .press), BandGesture(stamp: stamp, finger: finger, action: .release),
                            BandGesture(stamp: stamp, finger: finger, derived: .singleTap)] { try await engine.receive(.gesture(gesture)) }
        }
        try await engine.markPrompt(.indexTap, started: true)
        try await tap(.index)
        try await tap(.middle)
        var cue = try #require(await engine.snapshot().cue)
        #expect(cue.repetitions == 1 && cue.mistaken == .middleTap)
        try await tap(.index)
        cue = try await engine.markPrompt(.indexTap, started: false)
        #expect(cue.repetitions == 2 && cue.mistaken == nil)
        try await tap(.index) // already following the next cue
        #expect(await engine.snapshot().cue == cue)
        #expect(try await engine.markPrompt(.thumbUp, started: true).repetitions == 0)
    }

    @Test func poorContactSpoilsTheCueAndIsRecordedOnce() async throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let engine = CaptureEngine(), window = UInt64(ContactCheck.window)
        try await engine.startRecording(in: root, info: RecordingInfo(hand: "right", note: "", firmware: "", build: ""))
        try await engine.markPrompt(.indexTap, started: true)
        for i in 0 ..< window * 2 { try await engine.receive(bundle(i) { $0 % 8 == 6 ? 65535 : 32768 }) }
        #expect(try await engine.markPrompt(.indexTap, started: false).poorContact)
        for i in window * 2 ..< window * 4 { try await engine.receive(bundle(i)) }
        let (directory, _) = try #require(try await engine.stopRecording())
        let lines = try String(contentsOf: directory.appending(path: "events.jsonl"), encoding: .utf8).split(separator: "\n")
        let events = try lines.map { try JSONDecoder().decode(RecordedEvent.self, from: Data($0.utf8)) }
        #expect(events.filter { $0.kind == .contact }.map(\.channels) == [[6], []])
    }

    @Test func turningEMGOffAndOnIsNotLoss() async throws {
        let engine = CaptureEngine()
        for sequence: UInt64 in [5, 900] {
            await engine.resetSignal()
            try await engine.receive(bundle(sequence))
        }
        let monitor = await engine.snapshot().monitor
        #expect(monitor.received == 1 && monitor.missing == 0)
    }
}

struct RecordingTests {
    private let info = RecordingInfo(hand: "right", note: "测试", firmware: "f", build: "b", gyroBias: [0.08, 0, 0])

    /// Written by Swift, read back by the Python loader that training uses.
    @Test func pythonReadsWhatSwiftRecords() async throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let (messages, input) = AsyncThrowingStream<Message, any Error>.makeStream()
        func yield(_ sample: Sample) { input.yield(Message(hostTime: Date.now.timeIntervalSince1970, kind: 0, payload: [], sample: sample)) }
        let engine = CaptureEngine()
        try await engine.startRecording(in: root, info: info)
        try await engine.markPrompt(.indexTap, started: true)
        for sequence: UInt64 in [5, 6, 8] { yield(bundle(sequence) { UInt16($0) + UInt16(sequence) }) }
        yield(.gesture(BandGesture(stamp: Stamp(sequence: 1, bandMicros: 77), finger: .index, action: .press)))
        input.finish()
        try await engine.consume(messages)
        try await engine.markPrompt(.indexTap, started: false)
        let (directory, summary) = try #require(try await engine.stopRecording())
        #expect(summary.received == 3 && summary.missing == 1)
        #expect(try await engine.stopRecording() == nil)

        let project = URL(filePath: #filePath).appending(path: "../../../..").standardized
        let python = Process(), output = Pipe()
        python.executableURL = project.appending(path: ".venv/bin/python")
        python.arguments = ["-c", """
        import sys
        from meta_emg.recorder import load
        r = load(sys.argv[1])
        print(r.emg.shape, r.emg[17, 3], list(map(int, r.sequence)), int(r.t_us[2]), r.loss.missing, r.meta["info"]["note"])
        print(r.accel["xyz"][2].tolist(), r.gyro["xyz"][0].tolist(), r.gyro["sequence"].tolist(), int(r.accel["t_us"][0]), r.gyro_dps[0].round(2).tolist())
        a, g, b = r.events
        print(a["kind"], a["movement"], g["kind"], g["finger"], g["action"], g["codes"], g["band_us"], b["kind"], a["host_s"] <= g["host_s"] <= b["host_s"])
        """, directory.path]
        python.environment = ["PYTHONIOENCODING": "utf-8"]
        python.standardOutput = output
        try python.run()
        let printed = String(decoding: try output.fileHandleForReading.readToEnd() ?? Data(), as: UTF8.self)
        #expect(printed == "(48, 8) 17 [5, 6, 8] 62496 1 测试\n[1, -2, -32768] [4, -2, -32768] [10, 12, 16] 39065 [0.2, -0.14, -2293.76]\nprompt_start index_tap gesture index press [2, 1, 0] 77 prompt_end True\n")
    }

    @Test func listsRecordings() async throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        var writer = try RecordingWriter(in: root, info: info, now: Date(timeIntervalSince1970: 1000))
        let still = Motion(stamp: Stamp(sequence: 0, bandMicros: 0), xyz: .zero)
        for sequence: UInt64 in 0 ..< 256 where sequence != 7 { try writer.add(batch(sequence), accelerometer: still, gyro: still, hostTime: 0) }
        try writer.add(RecordedEvent(prompt: .indexTap, started: true, at: 1000.2))
        try writer.add(RecordedEvent(poorContact: [2], at: 1000.5))
        try writer.add(RecordedEvent(poorContact: [2, 3], at: 1000.7))
        try writer.add(RecordedEvent(poorContact: [], at: 1001))
        _ = try writer.finish()
        _ = try RecordingWriter(in: root, info: info, now: Date(timeIntervalSince1970: 2000)) // never finished
        try FileManager.default.createDirectory(at: root.appending(path: "other"), withIntermediateDirectories: false)
        let all = RecordingEntry.all(in: root)
        #expect(all.map(\.started.timeIntervalSince1970) == [2000, 1000] && all[0].summary == nil)
        #expect(all[1].duration == .seconds(2) && all[1].cues == 1 && all[1].summary?.missing == 1 && all[1].hasMotion)
        #expect(abs(all[1].poorContact / .seconds(1) - 0.5) < 1e-6)
    }

    @Test func whatWeWriteReadsBack() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        var writer = try RecordingWriter(in: root, info: info)
        let motion = Motion(stamp: Stamp(sequence: 5, bandMicros: 6), xyz: SIMD3(1, -2, 3))
        try writer.add(batch(7), accelerometer: motion, gyro: motion, hostTime: 1.5)
        try writer.add(Message(hostTime: 2.5, kind: 0x0200_02FF, payload: [1, 2, 3], sample: nil))
        try writer.add(Message(hostTime: 3.5, kind: 0x0200_0316, payload: hex("0a020802"), sample: .deviceState(2)))
        try writer.add(Message(hostTime: 4, kind: 0x0200_0229, payload: [9], sample: bundle(8))) // is in emg.bin
        _ = try writer.finish()
        let file = try FileHandle(forWritingTo: writer.directory.appending(path: "messages.bin"))
        try file.seekToEnd()
        try file.write(contentsOf: Data(repeating: 1, count: 20)) // cut off by a crash
        let back = try Message.all(in: writer.directory)
        #expect(back.map(\.payload) == [[1, 2, 3], hex("0a020802")] && back.map(\.hostTime) == [2.5, 3.5])
        #expect(back.map(\.sample) == [nil, .deviceState(2)])

        let python = Process(), output = Pipe(), project = URL(filePath: #filePath).appending(path: "../../../..").standardized
        python.executableURL = project.appending(path: ".venv/bin/python")
        python.arguments = ["-c", """
        import sys
        from meta_emg.recorder import load
        r = load(sys.argv[1])
        print(r.sequence.tolist(), r.gyro["xyz"].tolist())
        """, writer.directory.path]
        python.standardOutput = output
        try python.run()
        let read = String(decoding: try output.fileHandleForReading.readToEnd() ?? Data(), as: UTF8.self)
        #expect(read == """
        [7] [[1, -2, 3]]

        """)
    }

    @Test func aLineCarriesTheSampleAndWhatWeCannotDecode() throws {
        func line(_ message: Message, raw: Bool = false) throws -> NSDictionary {
            try #require(try JSONSerialization.jsonObject(with: MessageLine(message, raw: raw).encoded()) as? NSDictionary)
        }
        #expect(try line(Message(hostTime: 1, kind: 9, payload: [0xAB], sample: nil)) == ["host_s": 1, "kind": "unknown", "type": 9, "payload": "ab"])
        let state = Message(hostTime: 1, kind: 9, payload: [0xAB], sample: .deviceState(2))
        #expect(try line(state) == ["host_s": 1, "kind": "device_state", "state": 2])
        #expect(try line(state, raw: true)["payload"] as? String == "ab")
        let emg = try line(Message(hostTime: 1, kind: 9, payload: [], sample: bundle(3) { UInt16($0) }))
        #expect((emg["emg"] as? [[Int]])?[1] == Array(8 ..< 16) && (emg["gyro"] as? [String: Any])?["xyz"] as? [Int] == [4, -2, -32768])
    }

    @Test func neverReusesARecordingDirectory() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let now = Date.now
        _ = try RecordingWriter(in: root, info: info, now: now)
        #expect(throws: (any Error).self) { _ = try RecordingWriter(in: root, info: info, now: now) }
    }
}
