import CryptoKit
import Foundation

public enum Operation: Sendable, CaseIterable {
    case battery, deviceInfo, streams, settings, namedSettings, vibrate

    /// Request channel, request field and reply field.
    var route: (channel: UInt16, request: Int, reply: Int) {
        switch self {
        case .battery: (0x8008, 2, 3)
        case .deviceInfo: (0x8003, 3, 4)
        case .streams: (0x8005, 4, 5)
        case .settings: (0x8006, 5, 6)
        case .namedSettings: (0x8001, 14, 14)
        case .vibrate: (0x8006, 17, 18)
        }
    }
}

/// Sans-IO host session: bytes in, bytes and events out.
///   1. Both sides send RequestEncryption (clear, channel 0x8001) and answer the other's with EnableEncryption
///      (clear, channel 1). Each direction then has its own AirShield keys.
///   2. Only with a claim: the ownership claim (claim.swift).
///   3. The host sends EnableTrust, its owner proof. The band answers with a result on channel 2 and sends its own
///      proof, EnableTrustEC, which the host acknowledges.
///   4. The host sends EndLinkSetup; the band's reply means the link is ready.
/// Then requests go to the input service on channels the host chooses.
struct Session: Sendable {
    enum Stage: Equatable, Sendable { case idle, encryption, claim, trust, link, ready }

    enum Event: Sendable {
        case ready
        /// Ask the server, then call `resumeClaim`.
        case requestPairing(PairingRequest), pair(PendingReceipt)
        case reply(id: UInt64, Operation, Result<Fields, BandError>)
        case message(Message)
    }

    private enum Word {
        static let linkSetupService: UInt32 = 0x8100_0005, identityService: UInt32 = 0x8100_0024, inputService: UInt32 = 0x8100_CE56
        static let requestEncryption: UInt32 = 0x0200_0001, enableEncryption: UInt32 = 0x0200_0002
        static let enableTrust: UInt32 = 0x0200_1000, enableTrustEC: UInt32 = 0x0200_1001, endLinkSetup: UInt32 = 0x0200_1000
        static let request: UInt32 = 0x0200_0314, reply: UInt32 = 0x0200_0315
        static let success: UInt32 = 0x0300_1000
    }

    /// DataX bytes per record, leaving room for a whole padding block.
    private static let chunk = RecordCipher.maxPlaintext - 16

    private(set) var stage = Stage.idle
    /// False when the band's public key is unknown: the band's proof was then accepted unchecked.
    private(set) var bandVerified = false
    /// What the band signed to prove itself on this connection.
    private(set) var bandProof: (signature: [UInt8], digest: SHA256Digest)?
    private(set) var emgConfig: EMGConfig?

    private(set) var claim: Claim?
    private var identity: Identity
    private let key = P256.KeyAgreement.PrivateKey()
    private let challenge = randomBytes(16), seed = randomBytes(32), iv = randomBytes(16)
    private let counter = UInt32.random(in: .min ... .max)
    private var clear: [UInt8] = []
    private var peerPoint: [UInt8] = [], peerChallenge: [UInt8] = [], peerSeed: [UInt8] = []
    private var tx: RecordCipher?
    private var rx: RecordReader?
    private var frames = FrameReceiver(alwaysPadded: true)
    private var types: [UInt16: UInt32] = [:]
    private var hostTrusted = false, bandTrusted = false
    private var opened: Set<UInt16> = []
    private var pending: [UInt64: Operation] = [:]
    private var nextID: UInt64 = 0

    init(identity: Identity) { self.identity = identity }

    init(claim: Claim) { (self.claim, identity) = (claim, claim.identity) }

    private var point: [UInt8] { Array(key.publicKey.rawRepresentation) }

    // MARK: Startup

    mutating func start() throws(BandError) -> [UInt8] {
        guard stage == .idle else { throw .protocolViolation("Session already started") }
        stage = .encryption
        let payload = Protobuf.bytes(1, point) + Protobuf.bytes(2, challenge) + Protobuf.int(3, 0)
            + Protobuf.int(4, 31) + Protobuf.int(7, 16) // supported schemes mask, AirShield version
        return try Frame(channel: 0x8001, words: [Word.linkSetupService, Word.requestEncryption], payload: payload).encoded()
    }

    mutating func feed(_ data: [UInt8], at hostTime: Double = 0) throws(BandError) -> (send: [UInt8], events: [Event]) {
        var send: [UInt8] = [], events: [Event] = [], data = data
        if rx == nil {
            // The band's EnableEncryption may share a read with its first encrypted record,
            // which must not enter the clear parser.
            clear += data
            while rx == nil, let frame = try Frame.take(from: &clear) { send += try handshake(frame) }
            guard rx != nil else { return (send, events) }
            data = clear
            clear = []
        }
        for record in try rx!.feed(data) {
            for frame in try frames.feed(record) { send += try receive(frame, at: hostTime, &events) }
        }
        return (send, events)
    }

    private mutating func handshake(_ frame: Frame) throws(BandError) -> [UInt8] {
        let f = try Fields(frame.payload), peer = try f.bytes(1, count: 64)
        guard peerPoint.isEmpty || peerPoint == peer else {
            throw .protocolViolation("Band changed its temporary key during the handshake")
        }
        peerPoint = peer
        let secret: [UInt8]
        do {
            secret = try key.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: peer)).withUnsafeBytes { Array($0) }
        } catch { throw .protocolViolation("Invalid band temporary key") }

        var out: [UInt8] = []
        switch (frame.kind, frame.route) {
        case (Word.requestEncryption, 0x8001) where tx == nil:
            guard try f.int(3, default: 0) == 0 else { throw .protocolViolation("Band asked for a curve other than P-256") }
            let scheme = Scheme(try f.int(4) & 0b11000 != 0 ? 26 : 3)!
            peerChallenge = try f.bytes(2, count: 16)
            tx = try RecordCipher(
                keys: RecordKeys(scheme: scheme, secret: secret, challenge: peerChallenge, seed: seed), iv: iv, counter: counter
            )
            let payload = Protobuf.bytes(1, point) + Protobuf.bytes(2, seed) + Protobuf.bytes(3, iv)
                + Protobuf.int(4, UInt64(counter)) + Protobuf.int(5, scheme.number)
            out = try Frame(channel: 1, words: [Word.enableEncryption], payload: payload).encoded()
        case (Word.enableEncryption, 0x0001) where rx == nil:
            guard let scheme = Scheme(try f.int(5)), let start = UInt32(exactly: try f.int(4)) else {
                throw .protocolViolation("Band chose unsupported encryption parameters")
            }
            peerSeed = try f.bytes(2, count: 32)
            let keys = try RecordKeys(scheme: scheme, secret: secret, challenge: challenge, seed: peerSeed)
            rx = RecordReader(cipher: try RecordCipher(keys: keys, iv: try f.bytes(3), counter: start))
            frames = FrameReceiver(alwaysPadded: scheme.alwaysPad)
        default: throw .protocolViolation("Unexpected setup frame on channel \(frame.channel)")
        }
        if tx != nil, rx != nil {
            if claim == nil {
                stage = .trust
                out += try enableTrust(opening: [Word.identityService])
            } else {
                stage = .claim
                out += try encrypt(Claim.start(service: Word.identityService))
            }
        }
        return out
    }

    /// After sending what this returns the band may have a new owner, so store `claim.identity` first.
    mutating func resumeClaim(_ answer: ServerReceipt) throws(BandError) -> [UInt8] {
        guard stage == .claim, let frame = try claim?.resume(answer) else { throw .protocolViolation("No claim is waiting for the server") }
        return try encrypt(frame)
    }

    /// opening: the service word, unless a claim has opened the service already.
    private mutating func enableTrust(opening: [UInt32]) throws(BandError) -> [UInt8] {
        let digest = trustDigest(receiverChallenge: peerChallenge, receiverPoint: peerPoint, senderSeed: seed, senderPoint: point)
        guard let signature = try? identity.ownerKey.signature(for: digest) else { throw .trust("Could not sign the owner proof", code: nil) }
        return try encrypt(Frame(channel: 0x8002, words: opening + [Word.enableTrust],
                                 payload: Protobuf.bytes(1, identity.keyHash) + Protobuf.bytes(2, Array(signature.rawRepresentation))))
    }

    private mutating func acceptBandProof(_ frame: Frame) throws(BandError) -> [UInt8] {
        guard !bandTrusted else { throw .trust("The band sent a second proof", code: nil) }
        let proof = try Fields(frame.payload).bytes(2, count: 64)
        let digest = trustDigest(receiverChallenge: challenge, receiverPoint: point, senderSeed: peerSeed, senderPoint: peerPoint)
        bandProof = (proof, digest)
        if let bandKey = identity.bandKey {
            guard let signature = try? P256.Signing.ECDSASignature(rawRepresentation: proof),
                  bandKey.isValidSignature(signature, for: digest)
            else { throw .trust("The band's proof does not match its saved key", code: nil) }
            bandVerified = true
        }
        bandTrusted = true
        return try encrypt(Frame(channel: frame.channel & 0x7FFF, words: [Word.success])) + endLinkSetupIfTrusted()
    }

    private mutating func endLinkSetupIfTrusted() throws(BandError) -> [UInt8] {
        guard hostTrusted, bandTrusted, stage == .trust else { return [] }
        stage = .link
        return try encrypt(Frame(channel: 0x8001, words: [Word.endLinkSetup],
                                 payload: Protobuf.int(1, 1) + Protobuf.bytes(2, randomBytes(16))))
    }

    // MARK: Encrypted traffic

    private mutating func encrypt(_ frame: Frame) throws(BandError) -> [UInt8] {
        let data = try frame.encoded()
        var out: [UInt8] = []
        for start in stride(from: 0, to: data.count, by: Self.chunk) {
            out += try tx!.encrypt(Array(data[start ..< min(start + Self.chunk, data.count)]))
        }
        return out
    }

    private mutating func receive(_ frame: Frame, at hostTime: Double, _ events: inout [Event]) throws(BandError) -> [UInt8] {
        let route = frame.route
        if frame.kind == nil, !frame.words.isEmpty { // service words only: channel opened or closed
            types[route] = nil
            return []
        }
        if let kind = frame.kind, Frame.tag(kind) == .result {
            types[route] = nil
            return try receiveResult(route, UInt16(kind & 0xFFFF), &events)
        }
        if let kind = frame.kind { types[route] = kind }
        guard let kind = types[route] else { return [] }

        switch stage {
        case .claim where route == 0x0002:
            switch try claim!.receive(kind, frame.payload) {
            case .send(let next): return try encrypt(next)
            case .requestPairing(let request): events.append(.requestPairing(request))
            case .pair(let pending): events.append(.pair(pending))
            case .done:
                (identity, stage) = (claim!.identity, .trust)
                return try enableTrust(opening: [])
            }
        case .trust where kind == Word.enableTrustEC && route & 0x8000 != 0:
            return try acceptBandProof(frame)
        case .link where kind == Word.endLinkSetup && route == 0x8001:
            guard try Fields(frame.payload).contains(1) else { throw .busy }
            stage = .ready
            events.append(.ready)
        case .ready where kind == Word.reply && route & 0x8000 == 0:
            try receiveReply(Fields(frame.payload), &events)
        case .ready:
            events.append(.message(try Message(kind: kind, payload: frame.payload, at: hostTime, config: emgConfig)))
        default: break
        }
        return []
    }

    private mutating func receiveResult(_ route: UInt16, _ code: UInt16, _ events: inout [Event]) throws(BandError) -> [UInt8] {
        if stage == .claim, route == 0x0002 {
            throw .trust("The band refused the claim at '\(claim!.stage.rawValue)': \(Claim.reason(code))", code: code)
        }
        if stage == .trust, route == 0x0002 {
            guard code == 0x1000 else {
                throw .trust(code == 0x1043 ? "The band belongs to a different owner key" : "The band rejected our owner proof", code: code)
            }
            hostTrusted = true
            return try endLinkSetupIfTrusted()
        }
        for (id, operation) in pending where operation.route.channel & 0x7FFF == route & 0x7FFF {
            pending[id] = nil
            events.append(.reply(id: id, operation, .failure(.refused(operation, result: UInt64(code)))))
        }
        return []
    }

    private mutating func receiveReply(_ f: Fields, _ events: inout [Event]) throws(BandError) {
        let id = try f.int(1), result = try f.int(2, default: 0)
        guard let operation = pending.removeValue(forKey: id) else { return }
        guard result == 1 else {
            events.append(.reply(id: id, operation, .failure(.refused(operation, result: result))))
            return
        }
        let fields = f.contains(operation.route.reply) ? try f.message(operation.route.reply) : try Fields([])
        if operation == .settings, fields.contains(42) { emgConfig = try EMGConfig(settings: fields) }
        events.append(.reply(id: id, operation, .success(fields)))
    }

    // MARK: Requests

    mutating func request(_ operation: Operation, _ body: [UInt8] = []) throws(BandError) -> (id: UInt64, send: [UInt8]) {
        guard stage == .ready else { throw .protocolViolation("The band is not ready for requests") }
        let route = operation.route
        nextID += 1
        pending[nextID] = operation
        let words = opened.insert(route.channel).inserted ? [Word.inputService, Word.request] : []
        return (nextID, try encrypt(Frame(channel: route.channel, words: words,
                                          payload: Protobuf.int(1, nextID) + Protobuf.bytes(route.request, body))))
    }
}
