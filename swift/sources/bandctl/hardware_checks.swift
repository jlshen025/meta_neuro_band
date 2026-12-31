import BandKit
import CollectorCore
import Foundation

func check(_ id: UUID, _ seconds: Double) async throws {
    let connection = Connection()
    try await withBand(id, on: connection) { band in
        print("firmware \(band.info.firmware), build \(band.info.build), band key verified: \(band.verified), µV per count: \(band.emgConfig?.microvoltsPerCount ?? .nan)")
        print("battery:", try await band.battery())
        note("Four sets of streams, \(seconds.formatted()) s each…")
        for streams in [StreamSet.emg, [.gestures, .accelerometer, .gyro], .recording,
                        [.emgMotion, .gestures, .scores, .orientation, .csa, .log, .battery, .deviceState, .pipelineCounts]] {
            try await count(band, streams, seconds)
        }
        try await band.vibrate()
    }
    for _ in 1 ... 3 { // straight after closing, in the same process
        let start = ContinuousClock.now
        try await withBand(id, on: connection) { _ in }
        print("reconnected and closed in", ContinuousClock.now - start)
    }
}

private func count(_ band: Band, _ streams: StreamSet, _ seconds: Double) async throws {
    let messages = await band.messages()
    try await band.setStreams(streams)
    try await limited(to: seconds) {
        var counts: [String: Int] = [:], last: Stamp?, missing: UInt64 = 0
        for try await message in messages {
            let name = message.sample.map { String(String(describing: $0).prefix { $0 != "(" }) } ?? "not decoded"
            counts[name, default: 0] += 1
            let batch: EMGBatch? = switch message.sample {
            case .emg(let batch), .emgMotion(let batch, _, _): batch
            default: nil
            }
            if let batch {
                missing += last.map(batch.missed) ?? 0
                last = batch.stamp
            }
        }
        print("\(counts.sorted { $0.key < $1.key }.map { "\($0.key) \($0.value)" }.joined(separator: ", ")) in \(seconds) s, EMG batches missing: \(missing)")
    }
    try Task.checkCancellation()
}

/// Runs until the time is up or Ctrl-C.
private func follow(_ id: UUID, _ streams: StreamSet, _ seconds: Double, _ body: (BandKeeper, BandKeeper.Update) -> Void) async {
    let keeper = BandKeeper(id, streams: streams)
    let timer = Task {
        try? await Task.sleep(for: .seconds(seconds))
        await keeper.stop()
    }
    await withTaskCancellationHandler {
        for await update in keeper.updates { body(keeper, update) }
    } onCancel: { timer.cancel() }
    timer.cancel()
    await keeper.stop()
}

/// Prints states and whether samples arrive.
func keep(_ id: UUID, _ seconds: Double) async {
    let start = ContinuousClock.now
    var second: Int64 = 0, samples = 0, silent: Bool?
    await follow(id, [.gestures, .gyro], seconds) { _, update in
        let now = (.now - start).components.seconds
        switch update {
        case .state(let state): print(now, "s", state)
        case .message(let message): if case .gyro = message.sample { samples += 1 }
        }
        if now > second {
            if silent != (samples == 0) { print(now, "s", samples == 0 ? "no gyro data" : "gyro data"); silent = samples == 0 }
            (second, samples) = (now, 0)
        }
    }
}

func dial(_ id: UUID, _ seconds: Double) async {
    var detector = GestureDetector(), dial = PinchDial(), position = 0, range = 0 ... 0, clicks = 0
    await follow(id, [.scores, .gestures, .gyro], seconds) { keeper, update in
        var events: [PinchDial.Event] = []
        guard case .message(let message) = update else { return print(update) }
        switch message.sample {
        case .gyro(let motion):
            detector.add(gyro: motion)
            events = dial.add(gyro: motion)
        case .scores(let stamp, pipeline: 2, let scores):
            for gesture in detector.add(scores: scores, at: stamp) { events += dial.add(gesture, at: stamp) }
        default: break
        }
        for event in events {
            switch event {
            case .began: (position, range, clicks) = (0, 0 ... 0, 0)
            case .moved(let steps, let click):
                position += steps
                range = min(range.lowerBound, position) ... max(range.upperBound, position)
                if click {
                    clicks += 1
                    Task { try? await keeper.band?.click() }
                }
            case .ended: print("turned from \(range.lowerBound) to \(range.upperBound), let go at \(position), \(clicks) clicks")
            }
        }
    }
}
