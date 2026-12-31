import CryptoKit
import Foundation

/// Meta's side of a claim. Receipts are signed text: pass them on byte for byte.
public protocol OwnershipServer: Sendable {
    func requestPairing(_ request: PairingRequest) async throws -> ServerReceipt
    func pair(_ pending: PendingReceipt) async throws -> ServerReceipt
}

public struct PairingRequest: Sendable {
    public let certificate: [UInt8]
    public let serial: String
    public let secondaryCertificate, nonce: [UInt8]
    /// The new owner key's public point, 64 bytes.
    public let ownerPoint: [UInt8]
}

/// What the band is ready to agree to.
public struct PendingReceipt: Sendable {
    public let receipt: String
    public let signature: [UInt8]
}

public struct ServerReceipt: Sendable {
    let receipt: String
    let signature: [UInt8]
    /// With the final receipt: the band's own public key, 64 bytes, if the server tells.
    let bandPoint: [UInt8]?

    public init(receipt: String, signature: [UInt8], bandPoint: [UInt8]? = nil) {
        (self.receipt, self.signature, self.bandPoint) = (receipt, signature, bandPoint)
    }
}

/// The band's side of the one-time ownership claim, on the identity service; docs/protocol.md lists the steps.
struct Claim: Sendable {
    enum Stage: String, Sendable { case identity, challenge, pairingRequest, start, pair, finish, done }

    enum Step: Sendable {
        case send(Frame)
        case requestPairing(PairingRequest)
        case pair(PendingReceipt)
        case done
    }

    private enum Word {
        static let readIdentity: UInt32 = 0x0200_3000, identity: UInt32 = 0x0200_3001
        static let skipChallenge: UInt32 = 0x0200_2000, challenge: UInt32 = 0x0200_2001
        static let startChange: UInt32 = 0x0200_2002, pending: UInt32 = 0x0200_2003
        static let finishChange: UInt32 = 0x0200_2004, finished: UInt32 = 0x0200_2005
    }

    private(set) var stage = Stage.identity
    /// The new owner. Complete, and to be stored, before the frame that `resume` returns at stage `pair` is sent:
    /// the band may accept it even if its confirmation never arrives.
    private(set) var identity = Identity(ownerKey: P256.Signing.PrivateKey())
    private var certificate: [UInt8] = [], secondaryCertificate: [UInt8] = [], serial = ""

    static func start(service: UInt32) -> Frame { Frame(channel: 0x8002, words: [service, Word.readIdentity]) }

    mutating func receive(_ kind: UInt32, _ payload: [UInt8]) throws(BandError) -> Step {
        let f = try Fields(payload)
        switch (stage, kind) {
        case (.identity, Word.identity):
            (certificate, secondaryCertificate) = (try f.bytes(1), try f.bytes(5))
            let name = try f.bytes(2)
            guard certificate.count > 256, secondaryCertificate.count > 256, !name.isEmpty, name.allSatisfy({ $0 < 0x80 }) else {
                throw .protocolViolation("The band did not report a usable identity")
            }
            serial = String(decoding: name, as: UTF8.self)
            stage = .challenge
            return .send(Frame(channel: 0x8002, words: [Word.skipChallenge]))
        case (.challenge, Word.challenge):
            let nonce = try f.bytes(1, count: 16)
            stage = .pairingRequest
            return .requestPairing(PairingRequest(
                certificate: certificate, serial: serial, secondaryCertificate: secondaryCertificate, nonce: nonce,
                ownerPoint: Array(identity.ownerKey.publicKey.rawRepresentation)
            ))
        case (.start, Word.pending):
            let signature = try f.bytes(1)
            guard !signature.isEmpty, let receipt = String(bytes: try f.bytes(2), encoding: .utf8), !receipt.isEmpty else {
                throw .protocolViolation("The band returned an unusable pending receipt")
            }
            stage = .pair
            return .pair(PendingReceipt(receipt: receipt, signature: signature))
        case (.finish, Word.finished) where payload.isEmpty:
            stage = .done
            return .done
        default: throw .protocolViolation("Unexpected claim message \(String(kind, radix: 16)) at '\(stage.rawValue)'")
        }
    }

    /// The next frame once the server has answered.
    mutating func resume(_ answer: ServerReceipt) throws(BandError) -> Frame {
        guard !answer.receipt.isEmpty, !answer.signature.isEmpty else { throw .protocolViolation("The server returned an empty receipt or signature") }
        let word: UInt32
        switch stage {
        case .pairingRequest: (stage, word) = (.start, Word.startChange)
        case .pair:
            if let point = answer.bandPoint {
                guard let key = try? P256.Signing.PublicKey(rawRepresentation: point) else { throw .protocolViolation("The server returned an invalid band key") }
                identity = Identity(ownerKey: identity.ownerKey, bandKey: key)
            }
            (stage, word) = (.finish, Word.finishChange)
        default: throw .protocolViolation("The claim is not waiting for the server at '\(stage.rawValue)'")
        }
        return Frame(channel: 0x8002, words: [word], payload: Protobuf.bytes(1, answer.signature) + Protobuf.bytes(2, Array(answer.receipt.utf8)))
    }

    static func reason(_ code: UInt16) -> String {
        switch code {
        case 0x1040: "invalid receipt"
        case 0x1041: "invalid nonce"
        case 0x1042: "it belongs to another Meta account"
        case 0x1043: "invalid app identity"
        case 0x1044: "invalid signature"
        case 0x1045: "invalid time"
        default: "code 0x" + String(code, radix: 16)
        }
    }
}

extension Band {
    /// Makes this Mac the owner of a band in pairing mode; the band is unlinked from whatever it belonged to.
    /// The new owner key is in the Keychain before the band is asked to commit to it.
    public static func claim(_ id: UUID, server: any OwnershipServer) async throws -> Band {
        var previous: Identity?
        do { previous = try Identity.load(for: id) } catch BandError.notClaimed {}
        return try await claim(server: server, store: { try $0.save(for: id) }, restore: { try previous?.save(for: id) }) {
            try await BluetoothCentral.shared.open(id, timeout: .seconds(60)) // macOS asks the user to pair
        }
    }

    /// restore: called if the band refused after `store`.
    static func claim(server: any OwnershipServer, store: @escaping @Sendable (Identity) throws -> Void, restore: () throws -> Void,
                      pause: Duration = .seconds(1), timeout: Duration = .seconds(10), patience: Duration = .seconds(120), open: () async throws -> any BandLink) async throws -> Band {
        func attempt() async throws -> Band {
            let core = Core(link: try await open(), session: Session(claim: Claim()), timeout: timeout, claimant: .init(server: server, patience: patience, store: store))
            do { return try await finishConnecting(core) } catch { throw await core.claimFailure(error) }
        }
        do {
            do { return try await attempt() } catch let failure as Core.ClaimFailure {
                // As when connecting: a band that was just switched on may drop the first connection.
                let error = failure.error as? BandError
                guard !failure.stored, error == .disconnected || error == .unresponsive else { throw failure }
                try await Task.sleep(for: pause)
                return try await attempt()
            }
        } catch let failure as Core.ClaimFailure {
            if failure.stored, failure.refused { try restore() }
            throw failure.error
        }
    }
}
