import CryptoKit
import Foundation
import Security

/// The owner key the band was claimed with, plus the band's own public key when known.
/// The owner key is the band's ownership: never log, export or commit it.
public struct Identity: Sendable {
    let ownerKey: P256.Signing.PrivateKey
    let bandKey: P256.Signing.PublicKey?

    init(ownerKey: P256.Signing.PrivateKey, bandKey: P256.Signing.PublicKey? = nil) {
        (self.ownerKey, self.bandKey) = (ownerKey, bandKey)
    }

    /// 32-byte private scalar, optionally followed by the band's 65-byte public key.
    init(stored raw: Data) throws(BandError) {
        guard raw.count == 32 || raw.count == 97 else { throw .protocolViolation("Unexpected owner key format") }
        do {
            try self.init(ownerKey: .init(rawRepresentation: raw.prefix(32)),
                          bandKey: raw.count == 97 ? .init(x963Representation: raw.suffix(65)) : nil)
        } catch { throw .protocolViolation("Invalid owner key") }
    }

    var stored: Data { ownerKey.rawRepresentation + (bandKey?.x963Representation ?? Data()) }

    // One Keychain item per band, named by its UUID.
    private static func item(_ band: UUID, _ service: String = "meta_emg.owner") -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: band.uuidString]
    }

    /// Reads the owner key from the login Keychain. macOS may ask the user to allow this app.
    static func load(for band: UUID) throws(BandError) -> Identity { try load(item(band)) }

    private static func load(_ item: [CFString: Any]) throws(BandError) -> Identity {
        var found: CFTypeRef?
        let status = SecItemCopyMatching(item.merging([kSecReturnData: true]) { $1 } as CFDictionary, &found)
        if status == errSecItemNotFound { throw .notClaimed }
        guard status == errSecSuccess, let raw = found as? Data else { throw .keychain(status) }
        return try Identity(stored: raw)
    }

    /// Replaces a stored identity in one step, so there is never none, and keeps the apps the user has allowed.
    func save(for band: UUID) throws(BandError) { try save(Self.item(band)) }

    private func save(_ item: [CFString: Any]) throws(BandError) {
        var status = SecItemUpdate(item as CFDictionary, [kSecValueData: stored] as CFDictionary)
        if status == errSecItemNotFound { status = SecItemAdd(item.merging([kSecValueData: stored]) { $1 } as CFDictionary, nil) }
        guard status == errSecSuccess else { throw .keychain(status) }
    }

    /// Forgets the band. Without its owner key the band must be factory reset and claimed again.
    public static func remove(for band: UUID) throws(BandError) {
        let status = SecItemDelete(item(band) as CFDictionary)
        if status == errSecItemNotFound { throw .notClaimed }
        guard status == errSecSuccess else { throw .keychain(status) }
    }

    /// Throws unless owner keys can be stored, replaced and read back. Uses an item of its own. Ask before a claim:
    /// afterwards the key is all there is.
    public static func checkStorage() throws(BandError) {
        let item = item(UUID(), "meta_emg.check")
        defer { SecItemDelete(item as CFDictionary) }
        for _ in 0 ..< 2 { // add, then replace
            let identity = Identity(ownerKey: P256.Signing.PrivateKey())
            try identity.save(item)
            guard try load(item).stored == identity.stored else { throw .keychain(errSecDecode) }
        }
    }

    /// Bands this Mac holds an owner key for. Reads no key, so it never prompts.
    public static func claimedBands() -> [UUID] {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: "meta_emg.owner",
            kSecReturnAttributes: true, kSecMatchLimit: kSecMatchLimitAll,
        ]
        var items: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &items) == errSecSuccess else { return [] }
        return (items as? [[CFString: Any]] ?? []).compactMap { ($0[kSecAttrAccount] as? String).flatMap(UUID.init) }
    }

    var keyHash: [UInt8] { sha256(Array(ownerKey.publicKey.rawRepresentation)) }
}

/// EnableTrust transcript, signed directly without a second hash.
func trustDigest(receiverChallenge: [UInt8], receiverPoint: [UInt8], senderSeed: [UInt8], senderPoint: [UInt8]) -> SHA256Digest {
    SHA256.hash(data: sha256(receiverChallenge + receiverPoint) + sha256(senderSeed + senderPoint))
}
