import CryptoKit
import Foundation
@testable import BandKit

func hex(_ string: String) -> [UInt8] {
    let digits = Array(string)
    return stride(from: 0, to: digits.count, by: 2).map { UInt8(String(digits[$0 ... $0 + 1]), radix: 16)! }
}

struct SimError: Error, CustomStringConvertible {
    let description: String
    init(_ text: String) { description = text }
}

/// A band built from docs/protocol.md. It shares BandKit's codecs, so it proves that the session follows the documented
/// message flow; the crypto itself is checked against published vectors. What the docs do not say is not modelled.
struct SimBand {
    var offered: UInt64 = 27, scheme: UInt64 = 26
    /// Per-connection bits that newer firmware sets in the channel.
    var channelBits: UInt16 = 0
    /// Split into records of this size.
    var recordSize: Int?
    /// The first encrypted record comes in the same read as the clear EnableEncryption.
    var coalesces = false
    var heldByAnother = false
    /// Claim messages to refuse with "another Meta account", or to leave unanswered.
    var refuses: UInt32?, ignores: UInt32?
    var identity = P256.Signing.PrivateKey()
    var owner: P256.Signing.PublicKey?

    private let key = P256.KeyAgreement.PrivateKey()
    private let challenge = randomBytes(16), seed = randomBytes(32), iv = randomBytes(16), nonce = randomBytes(16)
    private var clear: [UInt8] = [], hostPoint: [UInt8] = [], hostChallenge: [UInt8] = [], hostSeed: [UInt8] = []
    private var tx: RecordCipher?, rx: RecordReader?, frames: FrameReceiver?
    private var claimed = false, pendingOwner: [UInt8] = []
    private(set) var streams: Fields?

    init(owner: P256.Signing.PublicKey?) { self.owner = owner }

    private var point: [UInt8] { Array(key.publicKey.rawRepresentation) }

    mutating func feed(_ data: [UInt8]) throws -> [UInt8] {
        var data = data, out: [UInt8] = []
        if rx == nil {
            clear += data
            while rx == nil, let frame = try Frame.take(from: &clear) { out += try setUp(frame) }
            (data, clear) = rx == nil ? ([], clear) : (clear, [])
        }
        guard rx != nil else { return out }
        for record in try rx!.feed(data) {
            for frame in try frames!.feed(record) { out += try answer(frame) }
        }
        return out
    }

    private mutating func setUp(_ frame: Frame) throws -> [UInt8] {
        let f = try Fields(frame.payload)
        hostPoint = try f.bytes(1, count: 64)
        let secret = try key.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: hostPoint)).withUnsafeBytes { Array($0) }
        if frame.kind == 0x0200_0001 {
            guard frame.words == [0x8100_0005, 0x0200_0001], frame.channel == 0x8001, try f.int(4) == 31, try f.int(7) == 16 else { throw SimError("bad RequestEncryption") }
            hostChallenge = try f.bytes(2, count: 16)
            tx = try RecordCipher(keys: RecordKeys(scheme: Scheme(scheme)!, secret: secret, challenge: hostChallenge, seed: seed), iv: iv, counter: 7)
            let request = Frame(channel: 0x8001, words: [0x8100_0005, 0x0200_0001],
                                payload: Protobuf.bytes(1, point) + Protobuf.bytes(2, challenge) + Protobuf.int(3, 0) + Protobuf.int(4, offered))
            let enable = Frame(channel: 1, words: [0x0200_0002], payload: Protobuf.bytes(1, point) + Protobuf.bytes(2, seed)
                + Protobuf.bytes(3, iv) + Protobuf.int(4, 7) + Protobuf.int(5, scheme))
            let log = Frame(channel: 0x0007 | channelBits, words: [0x0200_0316], payload: Protobuf.bytes(3, Protobuf.bytes(1, Array("boot".utf8))))
            return try request.encoded() + enable.encoded() + (coalesces ? send(log) : [])
        }
        guard frame.kind == 0x0200_0002, frame.channel == 1 else { throw SimError("bad EnableEncryption") }
        hostSeed = try f.bytes(2, count: 32)
        let hostScheme = Scheme(try f.int(5))!
        let keys = try RecordKeys(scheme: hostScheme, secret: secret, challenge: challenge, seed: hostSeed)
        rx = RecordReader(cipher: try RecordCipher(keys: keys, iv: try f.bytes(3), counter: UInt32(try f.int(4))))
        frames = FrameReceiver(alwaysPadded: hostScheme.alwaysPad)
        return []
    }

    mutating func send(_ messages: Frame...) throws -> [UInt8] {
        let data = try messages.flatMap { try $0.encoded() }, size = recordSize ?? data.count
        return try stride(from: 0, to: data.count, by: size).flatMap { try tx!.encrypt(Array(data[$0 ..< min($0 + size, data.count)])) }
    }

    mutating func emg() throws -> [UInt8] {
        let values = (0 ..< 128).flatMap { UInt16(30000 + $0).littleEndianBytes }
        return try send(Frame(channel: 5 | channelBits, words: [0x0200_020A],
                              payload: Protobuf.int(1, 41) + Protobuf.int(2, 123_456) + Protobuf.bytes(3, values)))
    }

    private mutating func answer(_ frame: Frame) throws -> [UInt8] {
        let f = try Fields(frame.payload)
        switch (frame.channel, frame.kind) {
        case (0x8002, let kind?) where [0x0200_3000, 0x0200_2000, 0x0200_2002, 0x0200_2004].contains(kind):
            if kind == ignores { return [] }
            if kind == refuses { return try send(Frame(channel: 2 | channelBits, words: [0x0300_1042])) }
            return try send(Frame(channel: 2 | channelBits, words: [kind + 1], payload: claim(kind, f)))
        case (0x8002, 0x0200_1000):
            // A claim has opened the identity service already.
            guard frame.words == (claimed ? [0x0200_1000] : [0x8100_0024, 0x0200_1000]) else { throw SimError("bad EnableTrust words") }
            guard let owner, try f.bytes(1, count: 32) == sha256(Array(owner.rawRepresentation)) else {
                return try send(Frame(channel: 2 | channelBits, words: [0x0300_1043]))
            }
            let digest = trustDigest(receiverChallenge: challenge, receiverPoint: point, senderSeed: hostSeed, senderPoint: hostPoint)
            guard owner.isValidSignature(try .init(rawRepresentation: f.bytes(2, count: 64)), for: digest) else { throw SimError("bad owner proof") }
            let proof = try identity.signature(for: trustDigest(receiverChallenge: hostChallenge, receiverPoint: hostPoint, senderSeed: seed, senderPoint: point))
            return try send(
                Frame(channel: 2 | channelBits, words: [0x0300_1000]),
                Frame(channel: 0x8009 | channelBits, words: [0x8100_0024, 0x0200_1001],
                      payload: Protobuf.bytes(1, Array("h".utf8)) + Protobuf.bytes(2, Array(proof.rawRepresentation)) + Protobuf.int(3, 1))
            )
        case (0x0009 | channelBits, 0x0300_1000): return []
        case (0x8001, 0x0200_1000):
            return try send(Frame(channel: 0x8001 | channelBits, words: [0x0200_1000],
                                  payload: heldByAnother ? [] : Protobuf.int(1, 1) + Protobuf.bytes(2, [UInt8](repeating: 0, count: 16))))
        default:
            let reply = try Protobuf.int(1, f.int(1)) + Protobuf.int(2, 1) + reply(f)
            return try send(Frame(channel: (frame.channel & 0x7FFF) | channelBits, words: [0x0200_0315], payload: reply))
        }
    }

    /// Receipts here are "text|public key"; see `FakeServer`.
    private mutating func claim(_ kind: UInt32, _ f: Fields) throws -> [UInt8] {
        switch kind {
        case 0x0200_3000:
            return Protobuf.bytes(1, [UInt8](repeating: 1, count: 967)) + Protobuf.bytes(2, Array("SIM00000000001".utf8)) + Protobuf.bytes(5, [UInt8](repeating: 2, count: 889))
        case 0x0200_2000: return Protobuf.bytes(1, nonce)
        case 0x0200_2002:
            let receipt = String(decoding: try f.bytes(2), as: UTF8.self).split(separator: "|").map(String.init)
            guard receipt[0] == FakeServer.text, hex(receipt[1]) == nonce else { throw SimError("the receipt was changed or is not for this band") }
            pendingOwner = hex(receipt[2])
            return Protobuf.bytes(1, Array("band-signature".utf8)) + Protobuf.bytes(2, Array("\(FakeServer.text)|\(receipt[2])".utf8))
        default:
            let receipt = String(decoding: try f.bytes(2), as: UTF8.self).split(separator: "|").map(String.init)
            guard receipt[0] == FakeServer.text, hex(receipt[1]) == pendingOwner else { throw SimError("bad final receipt") }
            (owner, claimed) = (try .init(rawRepresentation: pendingOwner), true)
            return []
        }
    }

    private mutating func reply(_ f: Fields) throws -> [UInt8] {
        func float(_ number: UInt64, _ value: Float) -> [UInt8] { Protobuf.varint(number << 3 | 5) + value.bitPattern.littleEndianBytes }
        if f.contains(2) {
            return Protobuf.bytes(3, Protobuf.bytes(1, Protobuf.int(1, 87) + Protobuf.int(2, 1) + float(3, 31.05)))
        } else if f.contains(3) {
            return Protobuf.bytes(4, Protobuf.bytes(2, Array("1182cad10349+".utf8)) + Protobuf.bytes(3, Array("1107599527".utf8)))
        } else if f.contains(4) {
            streams = try f.message(4)
            return Protobuf.bytes(5, try f.bytes(4))
        } else if f.contains(5) {
            let emg = [(1, 2048), (2, 8), (4, 16), (5, 16), (10, 0)].flatMap { Protobuf.int($0.0, $0.1) } + float(3, 380) + float(7, 5)
            return Protobuf.bytes(6, Protobuf.bytes(42, emg))
        } else if f.contains(14) {
            return Protobuf.bytes(14, try namedSetting(f.message(14)))
        } else if f.contains(17) {
            return Protobuf.bytes(18, [])
        }
        throw SimError("unexpected request")
    }

    private func namedSetting(_ f: Fields) throws -> [UInt8] {
        if f.contains(1) { return Protobuf.bytes(1, Protobuf.int(1, 3)) }
        if f.contains(2) {
            let id = try f.message(2).int(2)
            guard let (name, operations) = [1: ("tight-threshold", [0]), 2: ("check", [2, 3, 4]), 3: ("bias", [0, 1])][id] as (String, [UInt8])? else {
                throw SimError("only ids 1 to count may be asked for")
            }
            return Protobuf.bytes(2, Protobuf.bytes(2, Array("about".utf8)) + Protobuf.bytes(3, Array(name.utf8)) + Protobuf.int(4, id) + Protobuf.bytes(6, operations))
        }
        let request = try f.message(3), id = try request.int(1)
        guard id != 2, try request.int(2, default: 0) == 0 else { throw SimError("only readable settings may be read") }
        let numbers = Protobuf.bytes(1, Protobuf.int(1, 5)) + Protobuf.bytes(1, Protobuf.int(1, UInt64(bitPattern: -50))) + Protobuf.bytes(1, [])
        return Protobuf.bytes(3, Protobuf.int(1, id) + (id == 1 ? Protobuf.bytes(4, Protobuf.int(1, 20)) : Protobuf.bytes(5, numbers)))
    }
}

/// Meta's side of a claim with a simulated band.
struct FakeServer: OwnershipServer {
    static let text = #"{"b": 1,  "a":"é"}"# // receipts must pass through byte for byte, odd spacing included
    let bandPoint: [UInt8]?

    func requestPairing(_ request: PairingRequest) async throws -> ServerReceipt {
        guard request.certificate.count == 967, request.secondaryCertificate.count == 889, request.serial == "SIM00000000001" else { throw SimError("bad identity") }
        let hex = [request.nonce, request.ownerPoint].map { $0.map { String(format: "%02x", $0) }.joined() }
        return ServerReceipt(receipt: "\(Self.text)|\(hex[0])|\(hex[1])", signature: [1])
    }

    func pair(_ pending: PendingReceipt) async throws -> ServerReceipt {
        guard pending.signature == Array("band-signature".utf8) else { throw SimError("bad band signature") }
        return ServerReceipt(receipt: pending.receipt, signature: [2], bandPoint: bandPoint)
    }
}

/// A SimBand as a BandLink.
final class SimLink: BandLink, @unchecked Sendable {
    let incoming: AsyncThrowingStream<[UInt8], any Error>

    private let received: AsyncThrowingStream<[UInt8], any Error>.Continuation
    private let queue = DispatchQueue(label: "SimLink")
    private var sim: SimBand

    init(_ sim: SimBand) {
        self.sim = sim
        (incoming, received) = AsyncThrowingStream.makeStream()
    }

    convenience init(owner: P256.Signing.PublicKey) { self.init(SimBand(owner: owner)) }

    var band: SimBand { queue.sync { sim } }
    var bandPoint: [UInt8] { Array(band.identity.publicKey.rawRepresentation) }

    func send(_ data: [UInt8]) { reply { try $0.feed(data) } }
    func emitEMG() { reply { try $0.emg() } }
    func close() { queue.async { [received] in received.finish() } }

    private func reply(_ answer: @escaping @Sendable (inout SimBand) throws -> [UInt8]) {
        queue.async { [self] in
            do {
                let data = try answer(&sim)
                if !data.isEmpty { received.yield(data) }
            } catch { received.finish(throwing: error) }
        }
    }
}
