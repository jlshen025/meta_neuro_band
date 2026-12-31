import CommonCrypto
import CryptoKit
import Foundation

/// AirShield record encryption. A record is 0x40, an 8-byte MAC, the number of 16-byte blocks less one, and AES-256-CBC
/// ciphertext whose IV is the end of the previous record. The MAC is HMAC-SHA256 over prefix, message counter (u32 LE),
/// block count and ciphertext. Padding: n bytes of 0xC0 + n.
struct Scheme: Equatable, Sendable {
    let number: UInt64
    let hashedSecret: Bool
    let separateMAC: Bool
    let macPrefix: [UInt8]
    let alwaysPad: Bool

    init?(_ number: UInt64) {
        guard [3, 26, 31].contains(number) else { return nil }
        self.number = number
        hashedSecret = number == 3
        separateMAC = number == 31
        macPrefix = number == 3 ? [] : [2, 2, 0, 0]
        alwaysPad = number != 3
    }
}

struct RecordKeys: Sendable {
    let scheme: Scheme
    let encryption: [UInt8]
    let mac: [UInt8]
}

extension RecordKeys {
    /// The receiver's challenge and the sender's seed give each direction its own keys.
    init(scheme: Scheme, secret: [UInt8], challenge: [UInt8], seed: [UInt8]) throws(BandError) {
        guard (secret.count, challenge.count, seed.count) == (32, 16, 32) else {
            throw .protocolViolation("Invalid AirShield key material")
        }
        let ikm = scheme.hashedSecret ? sha256(secret) : secret
        let encryption = Self.hkdf(ikm, salt: sha256((scheme.hashedSecret ? ikm : []) + challenge + seed))
        self.init(
            scheme: scheme, encryption: encryption,
            mac: scheme.separateMAC ? Self.hkdf(secret, salt: sha256(seed + challenge + Array("hmac_derive".utf8))) : encryption
        )
    }

    private static func hkdf(_ ikm: [UInt8], salt: [UInt8]) -> [UInt8] {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: .init(data: ikm), salt: salt, info: Data("AirShield".utf8), outputByteCount: 32)
            .withUnsafeBytes { Array($0) }
    }
}

func sha256(_ data: [UInt8]) -> [UInt8] { Array(SHA256.hash(data: data)) }

/// One direction of AirShield. State only advances on success.
struct RecordCipher: Sendable {
    static let maxPlaintext = 4096
    let keys: RecordKeys
    private(set) var iv: [UInt8]
    private(set) var counter: UInt32

    init(keys: RecordKeys, iv: [UInt8], counter: UInt32) throws(BandError) {
        guard iv.count == 16 else { throw .protocolViolation("Invalid AirShield IV") }
        (self.keys, self.iv, self.counter) = (keys, iv, counter)
    }

    private func tag(_ body: [UInt8]) -> [UInt8] {
        let data = keys.scheme.macPrefix + counter.littleEndianBytes + body
        return Array(HMAC<SHA256>.authenticationCode(for: data, using: .init(data: keys.mac)).prefix(8))
    }

    private mutating func advance(_ ciphertext: [UInt8]) {
        iv = Array(ciphertext.suffix(16))
        counter &+= 1
    }

    mutating func encrypt(_ plaintext: [UInt8]) throws(BandError) -> [UInt8] {
        var n = (16 - plaintext.count % 16) % 16
        if n == 0, keys.scheme.alwaysPad { n = 16 }
        let padded = plaintext + [UInt8](repeating: UInt8(0xC0 + n), count: n)
        guard !plaintext.isEmpty, padded.count <= Self.maxPlaintext else {
            throw .protocolViolation("AirShield plaintext must be 1...4096 bytes after padding")
        }
        let ciphertext = try cbc(CCOperation(kCCEncrypt), padded)
        let body = [UInt8(ciphertext.count / 16 - 1)] + ciphertext
        defer { advance(ciphertext) }
        return [0x40] + tag(body) + body
    }

    /// Returns the padded plaintext; padding is stripped by FrameReceiver.
    mutating func decrypt(_ record: [UInt8]) throws(BandError) -> [UInt8] {
        guard record.count >= 26, record.count == 10 + (Int(record[9]) + 1) * 16 else {
            throw .protocolViolation("Invalid AirShield record shape")
        }
        let difference = zip(record[1 ..< 9], tag(Array(record[9...]))).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) }
        guard difference == 0 else { throw .authentication }
        let ciphertext = Array(record[10...])
        let plaintext = try cbc(CCOperation(kCCDecrypt), ciphertext)
        advance(ciphertext)
        return plaintext
    }

    private func cbc(_ operation: CCOperation, _ input: [UInt8]) throws(BandError) -> [UInt8] {
        var output = [UInt8](repeating: 0, count: input.count), moved = 0
        let status = CCCrypt(operation, CCAlgorithm(kCCAlgorithmAES), 0, keys.encryption, keys.encryption.count, iv,
                             input, input.count, &output, output.count, &moved)
        guard status == kCCSuccess, moved == input.count else { throw .protocolViolation("AES failed (\(status))") }
        return output
    }
}

/// Splits the byte stream into records and decrypts ours (0x40); relay traffic for other devices is skipped.
struct RecordReader: Sendable {
    private(set) var cipher: RecordCipher
    private(set) var pending: [UInt8] = []

    init(cipher: RecordCipher) { self.cipher = cipher }

    mutating func feed(_ data: [UInt8]) throws(BandError) -> [[UInt8]] {
        pending += data
        var out: [[UInt8]] = [], start = 0
        defer { pending.removeFirst(start) }
        while start < pending.count {
            let available = pending.count - start, size: Int
            switch pending[start] {
            case 0x81, 0x82:
                guard available >= 2 else { return out }
                guard pending[start + 1] <= 1 else { throw .protocolViolation("Unsupported relay control code") }
                size = 2
            case 0x01, 0x02:
                guard available >= 2 else { return out }
                size = 3 + Int(pending[start + 1])
            case 0x40, 0x41, 0x42:
                guard available >= 10 else { return out }
                size = 10 + (Int(pending[start + 9]) + 1) * 16
            default: throw .protocolViolation("Unknown transport marker \(pending[start])")
            }
            guard available >= size else { return out }
            if pending[start] == 0x40 { out.append(try cipher.decrypt(Array(pending[start ..< start + size]))) }
            start += size
        }
        return out
    }
}
