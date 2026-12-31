import CryptoKit
import Foundation
import Testing
@testable import BandKit

struct BandTests {
    private let owner = P256.Signing.PrivateKey()

    private func connect(_ link: SimLink, bandKey: P256.Signing.PublicKey? = nil) async throws -> Band {
        try await Band.connect(over: link, identity: Identity(ownerKey: owner, bandKey: bandKey), timeout: .seconds(5))
    }

    /// Ways in which bands differ.
    enum Firmware: CaseIterable {
        case old, new, smallRecords, coalescing

        func band(owner: P256.Signing.PublicKey?) -> SimBand {
            var band = SimBand(owner: owner)
            switch self {
            case .old: (band.offered, band.scheme) = (3, 3)
            case .new: band.channelBits = 0x1C00
            case .smallRecords: band.recordSize = 20
            case .coalescing: band.coalesces = true
            }
            return band
        }
    }

    @Test(arguments: Firmware.allCases) func connectsRequestsAndStreams(firmware: Firmware) async throws {
        let link = SimLink(firmware.band(owner: owner.publicKey))
        let band = try await connect(link, bandKey: .init(rawRepresentation: link.bandPoint))
        #expect(band.verified && band.info == DeviceInfo(firmware: "1182cad10349+", build: "1107599527"))
        let battery = try await band.battery()
        #expect(battery.percent == 87 && battery.charging == true)
        #expect(abs(try #require(band.emgConfig?.microvoltsPerCount) - 0.20077) < 1e-5)
        try await band.vibrate()

        let recorder = await band.messages(), view = await band.messages()
        try await band.setStreams(.emg)
        link.emitEMG()
        let expected = Sample.emg(EMGBatch(stamp: Stamp(sequence: 41, bandMicros: 123_456), values: (0 ..< 128).map { 30000 + $0 }))
        for messages in [recorder, view] {
            var iterator = messages.makeAsyncIterator()
            #expect(try await iterator.next()?.sample == expected)
        }

        await band.close()
        let off = try #require(link.band.streams)
        #expect(try off.int(2) == 0 && off.int(3) == 0, "closing turns the streams off")
        var iterator = recorder.makeAsyncIterator()
        #expect(try await iterator.next() == nil, "closing on purpose ends the samples without an error")
        await #expect(throws: BandError.disconnected) { try await band.battery() }
    }

    @Test func acceptsButFlagsABandWithoutASavedKey() async throws {
        let band = try await connect(SimLink(owner: owner.publicKey))
        #expect(!band.verified)
        await band.close()
    }

    @Test func rejectsABandWithTheWrongKey() async throws {
        let link = SimLink(owner: owner.publicKey)
        await #expect(throws: BandError.trust("The band's proof does not match its saved key", code: nil)) {
            _ = try await connect(link, bandKey: P256.Signing.PrivateKey().publicKey)
        }
    }

    @Test func listsNamedSettings() async throws {
        let band = try await connect(SimLink(owner: owner.publicKey))
        #expect(try await band.namedSettings() == [
            NamedSetting(id: 1, name: "tight-threshold", description: "about", value: [20]),
            NamedSetting(id: 2, name: "check", description: "about", value: nil),
            NamedSetting(id: 3, name: "bias", description: "about", value: [5, -50, 0]),
        ])
        await band.close()
    }

    @Test func signaturesSingleOutTheirSigner() {
        for _ in 0 ..< 3 {
            let signer = P256.Signing.PrivateKey()
            let found = ["a", "b"].map { text in
                let digest = SHA256.hash(data: Data(text.utf8))
                return signerCandidates(signature: Array(try! signer.signature(for: digest).rawRepresentation), digest: digest)
            }
            #expect(found.allSatisfy { $0.count == 2 })
            #expect(found[0].intersection(found[1]) == [signer.publicKey.rawRepresentation])
        }
    }

    @Test func learnsOnlyAKeyEveryLoginAgreesOn() async throws {
        // Each simulated band has a key of its own.
        await #expect(throws: BandError.self) { _ = try await Band.learnKey { try await connect(SimLink(owner: owner.publicKey)) } }
        let sim = SimBand(owner: owner.publicKey)
        let key = try await Band.learnKey { try await connect(SimLink(sim)) }
        #expect(key.rawRepresentation == sim.identity.publicKey.rawRepresentation)
    }

    @Test func reportsADifferentOwner() async throws {
        let link = SimLink(owner: P256.Signing.PrivateKey().publicKey)
        await #expect(throws: BandError.trust("The band belongs to a different owner key", code: 0x1043)) { _ = try await connect(link) }
    }

    @Test func reportsABusyBand() async throws {
        var sim = SimBand(owner: owner.publicKey)
        sim.heldByAnother = true
        let link = SimLink(sim)
        await #expect(throws: BandError.busy) { _ = try await connect(link) }
    }

    @Test func aFailedLinkEndsSamplesWithAnError() async throws {
        let link = SimLink(owner: owner.publicKey)
        let band = try await connect(link)
        var iterator = await band.messages().makeAsyncIterator()
        link.close()
        await #expect(throws: BandError.disconnected) { _ = try await iterator.next() }
    }

    @Test func retriesOnceWhenTheBandDropsTheLogin() async throws {
        struct Dropped: BandLink {
            let incoming = AsyncThrowingStream<[UInt8], any Error> { $0.finish() }
            func send(_ data: [UInt8]) {}
            func close() {}
        }
        let identity = Identity(ownerKey: owner)
        var links: [any BandLink] = [Dropped(), SimLink(owner: owner.publicKey)]
        let band = try await Band.connect(identity: identity, pause: .zero) { links.removeFirst() }
        #expect(links.isEmpty)
        await band.close()

        links = [Dropped(), Dropped(), Dropped()]
        await #expect(throws: BandError.disconnected) { _ = try await Band.connect(identity: identity, pause: .zero) { links.removeFirst() } }
        #expect(links.count == 1)
    }

    @Test func aSilentBandTimesOut() async throws {
        struct Silence: BandLink {
            let incoming = AsyncThrowingStream<[UInt8], any Error> { _ in }
            func send(_ data: [UInt8]) {}
            func close() {}
        }
        await #expect(throws: BandError.unresponsive) {
            _ = try await Band.connect(over: Silence(), identity: Identity(ownerKey: owner), timeout: .milliseconds(50))
        }
    }

    /// What a claim stored, and whether the band had a new owner by then.
    private final class Store: @unchecked Sendable {
        var identities: [Identity] = [], ownedBefore = false, restored = 0
    }

    private func claim(_ links: [SimLink], _ server: FakeServer, _ store: Store, patience: Duration = .seconds(5)) async throws -> Band {
        var links = links
        return try await Band.claim(server: server, store: { [link = links.last!] identity in
            store.identities.append(identity)
            store.ownedBefore = link.band.owner != nil
        }, restore: { store.restored += 1 }, pause: .zero, patience: patience) { links.removeFirst() }
    }

    @Test(arguments: Firmware.allCases) func claimsThenReconnects(firmware: Firmware) async throws {
        let link = SimLink(firmware.band(owner: nil)), store = Store()
        let band = try await claim([link], FakeServer(bandPoint: link.bandPoint), store)
        #expect(band.verified && band.info.build == "1107599527")
        let identity = try #require(store.identities.first)
        #expect(store.identities.count == 1 && !store.ownedBefore && store.restored == 0, "stored before the band commits to it")
        #expect(link.band.owner?.rawRepresentation == identity.ownerKey.publicKey.rawRepresentation)
        await band.close()

        var again = firmware.band(owner: link.band.owner)
        again.identity = link.band.identity
        let reconnected = try await Band.connect(over: SimLink(again), identity: Identity(stored: identity.stored), timeout: .seconds(5))
        #expect(reconnected.verified)
        await reconnected.close()
    }

    @Test func aClaimWithoutTheBandsKeyLeavesItUnverified() async throws {
        let store = Store(), band = try await claim([SimLink(SimBand(owner: nil))], FakeServer(bandPoint: nil), store)
        #expect(!band.verified && store.identities[0].bandKey == nil)
        await band.close()
    }

    /// The old key comes back only if the band refused after the new one was stored.
    @Test(arguments: [(UInt32(0x0200_2002), 0, 0), (0x0200_2004, 1, 1)]) func aRefusedClaimKeepsTheOldKey(step: UInt32, stored: Int, restored: Int) async throws {
        var sim = SimBand(owner: nil)
        sim.refuses = step
        let link = SimLink(sim), store = Store()
        await #expect { _ = try await claim([link], FakeServer(bandPoint: link.bandPoint), store) } throws: {
            if case .trust(_, code: 0x1042)? = $0 as? BandError { true } else { false }
        }
        #expect(store.identities.count == stored && store.restored == restored)
    }

    /// Without an answer to the last step the band may have accepted, so the new key must stay.
    @Test func anUnansweredClaimKeepsTheNewKey() async throws {
        var sim = SimBand(owner: nil)
        sim.ignores = 0x0200_2004
        let link = SimLink(sim), store = Store()
        await #expect(throws: BandError.timeout("startup stalled at claim (finish)")) {
            _ = try await claim([link], FakeServer(bandPoint: link.bandPoint), store, patience: .milliseconds(300))
        }
        #expect(store.identities.count == 1 && store.restored == 0)
    }

    @Test func aClaimReportsTheServersErrorAndStoresNothing() async throws {
        struct Refusing: OwnershipServer {
            func requestPairing(_ request: PairingRequest) async throws -> ServerReceipt { throw SimError("no") }
            func pair(_ pending: PendingReceipt) async throws -> ServerReceipt { throw SimError("never asked") }
        }
        let store = Store()
        await #expect(throws: SimError.self) {
            _ = try await Band.claim(server: Refusing(), store: { store.identities.append($0) }, restore: {}) { SimLink(SimBand(owner: nil)) }
        }
        #expect(store.identities.isEmpty)
    }

    @Test func aClaimWhoseKeyCannotBeStoredNeverReachesTheBand() async throws {
        let link = SimLink(SimBand(owner: nil))
        await #expect(throws: BandError.keychain(-1)) {
            _ = try await Band.claim(server: FakeServer(bandPoint: nil), store: { _ in throw BandError.keychain(-1) }, restore: {}) { link }
        }
        #expect(link.band.owner == nil)
    }

    @Test func aClaimTriesAgainWhenTheBandDropsTheLogin() async throws {
        let dropped = SimLink(SimBand(owner: nil)), link = SimLink(SimBand(owner: nil)), store = Store()
        dropped.close()
        await (try await claim([dropped, link], FakeServer(bandPoint: link.bandPoint), store)).close()
        #expect(store.identities.count == 1)
    }

    @Test func readsTheStoredOwnerKey() throws {
        let bandKey = P256.Signing.PrivateKey().publicKey
        let known = try Identity(stored: owner.rawRepresentation + bandKey.x963Representation)
        #expect(known.ownerKey.rawRepresentation == owner.rawRepresentation && known.bandKey?.rawRepresentation == bandKey.rawRepresentation)
        #expect(try Identity(stored: owner.rawRepresentation).bandKey == nil)
        #expect(throws: BandError.self) { try Identity(stored: Data(count: 31)) }
    }
}
