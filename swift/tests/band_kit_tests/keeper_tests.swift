import CryptoKit
import Foundation
import Testing
@testable import BandKit

/// A band that accepts the connection but never answers.
private final class MuteLink: BandLink, @unchecked Sendable {
    let incoming: AsyncThrowingStream<[UInt8], any Error>
    private let end: AsyncThrowingStream<[UInt8], any Error>.Continuation
    private(set) var closed = false

    init() { (incoming, end) = AsyncThrowingStream.makeStream() }
    func send(_ data: [UInt8]) {}
    func close() {
        closed = true
        end.finish()
    }
}

struct BandKeeperTests {
    @Test func aStalledLoginReleasesTheLink() async {
        let link = MuteLink()
        await #expect(throws: BandError.unresponsive) {
            _ = try await Band.connect(over: link, identity: Identity(ownerKey: P256.Signing.PrivateKey()), timeout: .milliseconds(20))
        }
        #expect(link.closed)
    }

    /// Answers each connection attempt from a script; the last entry repeats.
    private actor Script {
        private let owner = P256.Signing.PrivateKey()
        private var steps: [BandError?]
        private(set) var links: [SimLink] = []
        private(set) var attempts = 0, logins = 0

        init(_ steps: [BandError?]) { self.steps = steps }

        func connect() async throws -> Band {
            attempts += 1
            if let error = steps.count > 1 ? steps.removeFirst() : steps[0] { throw error }
            let link = SimLink(owner: owner.publicKey)
            links.append(link)
            let band = try await Band.connect(over: link, identity: Identity(ownerKey: owner), timeout: .seconds(5))
            logins += 1
            return band
        }
    }

    private func keeper(_ script: Script, silence: Duration = .seconds(10)) -> BandKeeper {
        BandKeeper(streams: .emg, timing: .init(retry: [.milliseconds(1)], silence: silence)) { try await script.connect() }
    }

    @Test(.timeLimit(.minutes(1))) func passesOnEverythingAsSent() async throws {
        let script = Script([nil]), keeper = keeper(script)
        var first: Message?
        for await update in keeper.updates {
            if case .state(.connected) = update { await script.links.last?.emitEMG() }
            if case .message(let message) = update {
                first = message
                break
            }
        }
        #expect(first?.kind == 0x0200_020A && first.map { abs($0.hostTime - Date.now.timeIntervalSince1970) < 60 } == true)
        #expect(try Sample(kind: 0x0200_020A, payload: first?.payload ?? [], config: .supported) == first?.sample)
        await keeper.stop()
    }

    // The simulated band always says it is charging.
    @Test(.timeLimit(.minutes(1))) func reconnectsAndRestoresTheStreams() async throws {
        let script = Script([.unreachable, nil]), keeper = keeper(script)
        var states: [BandKeeper.State] = [], batches = 0
        for await update in keeper.updates {
            switch update {
            case .state(let state):
                states.append(state)
                if case .connected = state { await script.links.last?.emitEMG() }
            case .message(let message):
                guard case .emg = message.sample else { continue }
                batches += 1
                if batches == 1 { await script.links.last?.close() } else { await keeper.stop() }
            }
        }
        #expect(states == [.connecting, .waiting(.unreachable), .connected(charging: true),
                           .waiting(.disconnected), .connected(charging: true)])
        #expect(await keeper.band == nil)
    }

    @Test(.timeLimit(.minutes(1)), arguments: [BandError.trust("reset", code: nil), .keychain(errSecAuthFailed)])
    func givesUpWhenOnlyTheUserCanHelp(error: BandError) async {
        let script = Script([.busy, error])
        var last: BandKeeper.Update?
        for await update in keeper(script).updates { last = update }
        #expect(last == .state(.failed(error)))
        #expect(await script.attempts == 2)
    }

    @Test(.timeLimit(.minutes(1))) func stoppingFinishesALoginFirst() async throws {
        let script = Script([nil]), keeper = keeper(script)
        while await script.links.isEmpty { try await Task.sleep(for: .milliseconds(1)) }
        await keeper.stop()
        #expect(await script.logins == 1)
    }

    @Test(.timeLimit(.minutes(1))) func stopsWhileWaiting() async {
        let script = Script([.unreachable]), keeper = keeper(script)
        for await update in keeper.updates where update == .state(.waiting(.unreachable)) { await keeper.stop() }
        let attempts = await script.attempts
        try? await Task.sleep(for: .milliseconds(30))
        #expect(await script.attempts == attempts)
    }

    @Test(.timeLimit(.minutes(1))) func aSilentButLivingBandStaysConnected() async throws {
        let script = Script([nil]), keeper = keeper(script, silence: .milliseconds(40))
        let stopper = Task {
            try await Task.sleep(for: .seconds(2))
            await keeper.stop()
        }
        var states: [BandKeeper.State] = []
        for await case .state(let state) in keeper.updates { states.append(state) }
        try await stopper.value
        #expect(states == [.connecting, .connected(charging: true)])
    }
}
