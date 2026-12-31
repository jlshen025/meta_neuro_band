import CryptoKit
import Foundation

/// A byte link to a band. `incoming` ends, or throws, when the link closes.
public protocol BandLink: Sendable {
    var incoming: AsyncThrowingStream<[UInt8], any Error> { get }
    func send(_ data: [UInt8])
    func close()
}

/// A connected band. Obtain one with `Band.connect`; it stays usable until `close` or a link failure.
public actor Band {
    public nonisolated let info: DeviceInfo
    public nonisolated let emgConfig: EMGConfig?
    /// The complete replies read on connecting. `deviceInfo` holds the band's serial number (field 6).
    public nonisolated let deviceInfo, settings: Fields
    /// False when this Mac never learned the band's public key.
    public nonisolated let verified: Bool

    private let core: Core

    nonisolated let proof: (signature: [UInt8], digest: SHA256Digest)?

    private init(core: Core, session: Session, deviceInfo: Fields, settings: Fields) throws(BandError) {
        (self.core, self.deviceInfo, self.settings) = (core, deviceInfo, settings)
        info = try DeviceInfo(reply: deviceInfo)
        (emgConfig, verified, proof) = (session.emgConfig, session.bandVerified, session.bandProof)
    }

    /// A dropped band must not stay held: only one host can use it.
    deinit { Task { [core] in await core.finish(nil) } }

    /// Connects to a band this Mac has claimed. Cancelling does not interrupt a login, and an app should not
    /// quit during one: a login that is cut off can leave the band deaf until it is restarted.
    public static func connect(to id: UUID) async throws -> Band {
        let identity = try Identity.load(for: id)
        return try await connect(identity: identity) { try await BluetoothCentral.shared.open(id) }
    }

    /// A band that was just switched on drops the first connection during login, and one whose last login was
    /// cut off ignores the next, so those are tried once more.
    static func connect(identity: Identity, pause: Duration = .seconds(1), open: () async throws -> any BandLink) async throws -> Band {
        do {
            return try await connect(over: try await open(), identity: identity)
        } catch let error as BandError where error == .disconnected || error == .unresponsive {
            try await Task.sleep(for: pause)
            return try await connect(over: try await open(), identity: identity)
        }
    }

    static func connect(over link: any BandLink, identity: Identity, timeout: Duration = .seconds(10)) async throws -> Band {
        try await finishConnecting(Core(link: link, session: Session(identity: identity), timeout: timeout))
    }

    static func finishConnecting(_ core: Core) async throws -> Band {
        do {
            try await core.start()
            _ = try await core.call(.settings, Protobuf.int(6, 2)) // deviceState = active; the only setting we write
            let settings = try await core.call(.settings) // the session needs the EMG config to decode EMG
            let deviceInfo = try await core.call(.deviceInfo)
            return try Band(core: core, session: await core.session, deviceInfo: deviceInfo, settings: settings)
        } catch {
            await core.finish(.disconnected)
            throw error
        }
    }

    /// Everything the band sends from now on, decoded or not. Each call returns an independent subscription, so a recorder and a
    /// view can listen at once. Nothing is dropped: a subscriber must keep up. Throws if the link fails.
    public func messages() async -> AsyncThrowingStream<Message, any Error> { await core.subscribe() }

    /// Replaces the set of enabled streams.
    public func setStreams(_ streams: StreamSet) async throws {
        _ = try await core.call(.streams, StreamSet.flags.flatMap { Protobuf.int($0, streams.rawValue >> $0 & 1 == 1 ? 1 : 0) })
    }

    public func battery() async throws -> Battery { try Battery(reply: try await core.call(.battery)) }

    func call(_ operation: Operation, _ body: [UInt8]) async throws -> Fields { try await core.call(operation, body) }

    public func vibrate(milliseconds: Int = 200, strength: UInt8 = 180) async throws {
        _ = try await core.call(.vibrate, Protobuf.bytes(1, Protobuf.int(1, UInt64(max(0, milliseconds))) + Protobuf.int(3, UInt64(strength))))
    }

    /// The shortest vibration that is easy to feel; up to ten a second can be told apart.
    public func click() async throws { try await vibrate(milliseconds: 40, strength: 255) }

    /// Turns the streams off and releases the band for other apps.
    public func close() async {
        try? await setStreams([])
        await core.finish(nil)
    }
}

/// Owns the session and link; matches replies to callers and fans samples out.
actor Core {
    private(set) var session: Session
    private let link: any BandLink
    private let timeout: Duration
    private var ready: CheckedContinuation<Void, any Error>?
    private var calls: [UInt64: CheckedContinuation<Fields, any Error>] = [:]
    private var subscribers: [UUID: AsyncThrowingStream<Message, any Error>.Continuation] = [:]
    private var reader: Task<Void, Never>?
    private var ended: BandError?

    /// What a claim needs from outside.
    struct Claimant: Sendable {
        let server: any OwnershipServer
        /// For the whole claim: a server is asked twice.
        let patience: Duration
        let store: @Sendable (Identity) throws -> Void
    }

    struct ClaimFailure: Error {
        let error: any Error
        /// The new owner key has replaced the old one.
        let stored: Bool
        /// The band said no, so it still has its old owner.
        let refused: Bool
    }

    private let claimant: Claimant?
    private var storedOwner = false, serverError: (any Error)?

    init(link: any BandLink, session: Session, timeout: Duration, claimant: Claimant? = nil) {
        (self.session, self.link, self.timeout, self.claimant) = (session, link, timeout, claimant)
    }

    func start() async throws {
        link.send(try session.start())
        reader = Task { [weak self, incoming = link.incoming] in
            do {
                for try await data in incoming { await self?.receive(data) }
                await self?.finish(.disconnected)
            } catch { await self?.finish(error as? BandError ?? .bluetooth(error.localizedDescription)) }
        }
        let timer = expire(after: claimant?.patience) { await $0.failStartup() }
        let answer = expire(after: min(timeout, .seconds(claimant == nil ? 3 : 10))) { await $0.failUnanswered() } // usually takes 0.1 s
        defer {
            timer.cancel()
            answer.cancel()
        }
        try await withCheckedThrowingContinuation { ready = $0 }
    }

    func call(_ operation: Operation, _ body: [UInt8] = []) async throws -> Fields {
        if let ended { throw ended }
        let (id, data) = try session.request(operation, body)
        link.send(data)
        let timer = expire { await $0.failCall(id, operation) }
        defer { timer.cancel() }
        return try await withCheckedThrowingContinuation { calls[id] = $0 }
    }

    func subscribe() -> AsyncThrowingStream<Message, any Error> {
        let (stream, continuation) = AsyncThrowingStream<Message, any Error>.makeStream()
        guard ended == nil else {
            continuation.finish(throwing: ended)
            return stream
        }
        let id = UUID()
        subscribers[id] = continuation
        continuation.onTermination = { [weak self] _ in Task { await self?.unsubscribe(id) } }
        return stream
    }

    /// Ends everything once; nil means the caller closed the band on purpose.
    func finish(_ error: BandError?) {
        guard ended == nil else { return }
        ended = error ?? .disconnected
        reader?.cancel()
        link.close()
        ready?.resume(throwing: ended!)
        ready = nil
        calls.values.forEach { $0.resume(throwing: ended!) }
        calls = [:]
        subscribers.values.forEach { $0.finish(throwing: error) }
        subscribers = [:]
    }

    private func receive(_ data: [UInt8]) {
        guard ended == nil else { return }
        do {
            let (send, events) = try session.feed(data, at: Date.now.timeIntervalSince1970)
            if !send.isEmpty { link.send(send) }
            for event in events {
                switch event {
                case .ready:
                    ready?.resume()
                    ready = nil
                case .requestPairing(let request): askServer(storing: false) { try await $0.requestPairing(request) }
                case .pair(let pending): askServer(storing: true) { try await $0.pair(pending) }
                case .reply(let id, _, let result): calls.removeValue(forKey: id)?.resume(with: result.mapError { $0 })
                case .message(let message): subscribers.values.forEach { $0.yield(message) }
                }
            }
        } catch { finish(error) }
    }

    private func askServer(storing: Bool, _ ask: @escaping @Sendable (any OwnershipServer) async throws -> ServerReceipt) {
        guard let claimant else { return }
        Task {
            do {
                let answer = try await ask(claimant.server)
                guard ended == nil else { return }
                let data = try session.resumeClaim(answer)
                if storing {
                    try claimant.store(session.claim!.identity)
                    storedOwner = true
                }
                link.send(data)
            } catch {
                serverError = error
                finish(error as? BandError ?? .disconnected)
            }
        }
    }

    /// What `error`, which ended a claim, means for the owner key.
    func claimFailure(_ error: any Error) -> ClaimFailure {
        let refused = if case .trust? = error as? BandError { session.stage == .claim } else { false }
        return ClaimFailure(error: serverError ?? error, stored: storedOwner, refused: refused)
    }

    private func unsubscribe(_ id: UUID) { subscribers[id] = nil }

    private func failUnanswered() {
        if ready != nil, session.stage == .encryption { finish(.unresponsive) }
    }

    private func failStartup() {
        guard ready != nil else { return }
        finish(session.stage == .encryption ? .unresponsive : .timeout("startup stalled at \(session.stage)\(session.stage == .claim ? " (\(session.claim!.stage))" : "")")) // also releases the link, or the next attempt fails too
    }

    private func failCall(_ id: UInt64, _ operation: Operation) {
        calls.removeValue(forKey: id)?.resume(throwing: BandError.timeout("no reply to \(operation)"))
    }

    private func expire(after limit: Duration? = nil, _ action: @escaping @Sendable (Core) async -> Void) -> Task<Void, Never> {
        Task { [weak self, limit = limit ?? timeout] in
            guard (try? await Task.sleep(for: limit)) != nil, let self else { return }
            await action(self)
        }
    }
}
