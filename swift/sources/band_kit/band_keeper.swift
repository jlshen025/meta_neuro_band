import Foundation

/// Keeps a band connected for as long as an app runs: reconnects after a lost link, the band being
/// switched off or Bluetooth going away, and restores the streams.
public actor BandKeeper {
    public enum State: Equatable, Sendable {
        /// The first attempt.
        case connecting
        /// While charging the band sends no sensor data.
        case connected(charging: Bool)
        /// Trying again by itself. `unreachable`: out of range or off; `busy`: another program has the band;
        /// `unresponsive`: ask the user to restart it.
        case waiting(BandError)
        /// Only the user can fix this; make a new keeper afterwards. The last update.
        case failed(BandError)
    }

    public enum Update: Equatable, Sendable {
        case state(State)
        /// Everything the band sends, decoded or not.
        case message(Message)
    }

    struct Timing: Sendable {
        /// Between attempts; the last one repeats.
        var retry: [Duration] = [.seconds(1), .seconds(2), .seconds(5), .seconds(10)]
        /// Without any message for this long, ask the band whether it is still there.
        var silence: Duration = .seconds(10)
    }

    /// For one consumer, in order. Ends after `failed` or `stop`. Includes the battery about once a second.
    public nonisolated let updates: AsyncStream<Update>

    /// The current connection, for `click`, `vibrate` and so on.
    public private(set) var band: Band?

    private let output: AsyncStream<Update>.Continuation
    private let connect: @Sendable () async throws -> Band
    private let timing: Timing
    private var streams: StreamSet
    private var state: State?
    private var heard = ContinuousClock.now
    private var work: Task<Void, Never>?

    /// Starts at once and runs until `stop`.
    public init(_ id: UUID, streams: StreamSet) {
        self.init(streams: streams, timing: Timing()) { try await Band.connect(to: id) }
    }

    init(streams: StreamSet, timing: Timing, connect: @escaping @Sendable () async throws -> Band) {
        (updates, output) = AsyncStream.makeStream()
        (self.streams, self.timing, self.connect) = (streams, timing, connect)
        Task { await start() }
    }

    public func setStreams(_ streams: StreamSet) async throws {
        self.streams = streams
        try await band?.setStreams(streams.union(.battery))
    }

    /// Releases the band for other programs. Takes a few seconds during a login; do not quit before it returns.
    public func stop() async {
        let running = work ?? Task {}
        work = running
        running.cancel()
        await running.value
        output.finish()
    }

    private func start() {
        guard work == nil else { return } // stopped already
        work = Task { await run() }
    }

    private func run() async {
        var failures = 0
        show(.connecting)
        while !Task.isCancelled {
            do {
                let band = try await connect()
                self.band = band
                let result = await Task.isCancelled ? .success(()) : follow(band) { failures = 0 }
                self.band = nil
                await band.close()
                try result.get()
            } catch {
                guard !Task.isCancelled else { break }
                let error = error as? BandError ?? .bluetooth(error.localizedDescription)
                guard Self.passes(error) else {
                    show(.failed(error))
                    break
                }
                show(.waiting(error))
                if error == .bluetoothOff { failures = 0 } // asking costs nothing, so notice soon when it is back on
                try? await Task.sleep(for: timing.retry[min(failures, timing.retry.count - 1)])
                failures += 1
            }
        }
        output.finish()
    }

    /// Returns when the connection is lost or the keeper is stopped.
    private func follow(_ band: Band, connected: () -> Void) async -> Result<Void, any Error> {
        do {
            let messages = await band.messages()
            try await band.setStreams(streams.union(.battery))
            show(.connected(charging: try await band.battery().charging == true))
            connected()
            heard = .now
            try await withThrowingTaskGroup(of: Void.self) { group in
                group.addTask {
                    for try await message in messages { try await self.receive(message, from: band) }
                    throw BandError.disconnected
                }
                group.addTask { try await self.watch(band) }
                defer { group.cancelAll() }
                try await group.next()
            }
            return .success(())
        } catch { return .failure(error) }
    }

    private func receive(_ message: Message, from band: Band) async throws {
        heard = .now
        output.yield(.message(message))
        if case .battery(let battery) = message.sample { try await update(battery, from: band) }
    }

    private func update(_ battery: Battery, from band: Band) async throws {
        let charging = battery.charging == true
        guard state != .connected(charging: charging) else { return }
        show(.connected(charging: charging))
        if !charging { try await band.setStreams(streams.union(.battery)) } // the sensors were off
    }

    /// A band that has gone may leave the link standing, so ask when it falls silent.
    private func watch(_ band: Band) async throws {
        while true {
            try await Task.sleep(for: timing.silence / 4)
            guard .now - heard > timing.silence else { continue }
            let battery = try await band.battery()
            heard = .now
            try await update(battery, from: band)
        }
    }

    private func show(_ new: State) {
        guard new != state else { return }
        state = new
        output.yield(.state(new))
    }

    private static func passes(_ error: BandError) -> Bool {
        switch error {
        case .notClaimed, .trust, .bluetoothDenied, .keychain: false
        default: true
        }
    }
}
