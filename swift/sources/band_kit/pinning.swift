import CryptoKit
import Foundation

extension Band {
    /// Learns the band's public key and saves it beside the owner key; from then on only this band is accepted.
    /// Does nothing if the key is known already. Takes three logins.
    public static func pin(_ id: UUID) async throws {
        let identity = try Identity.load(for: id)
        guard identity.bandKey == nil else { return }
        let key = try await learnKey { try await connect(to: id) }
        try Identity(ownerKey: identity.ownerKey, bandKey: key).save(for: id)
    }

    /// Two logins single out the key; the third confirms it.
    static func learnKey(connect: () async throws -> Band) async throws -> P256.Signing.PublicKey {
        var candidates: Set<Data>?
        for _ in 0 ..< 3 {
            let band = try await connect()
            await band.close()
            let found = band.proof.map(signerCandidates) ?? []
            candidates = candidates?.intersection(found) ?? found
        }
        guard let key = candidates?.first, candidates?.count == 1 else {
            throw BandError.trust("The band's proofs do not agree on one key", code: nil)
        }
        return try P256.Signing.PublicKey(rawRepresentation: key)
    }
}
