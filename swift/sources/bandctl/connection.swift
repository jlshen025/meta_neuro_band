import BandKit
import Foundation

/// The band the commands use. Logging in takes about 4 s, nearly all of it the band's own, so a shell keeps it connected.
actor Connection {
    private let keeps: Bool
    private var current: (id: UUID, band: Band)?

    init(keeps: Bool = false) { self.keeps = keeps }

    func open(_ id: UUID) async throws -> Band {
        if let current {
            if current.id == id, (try? await current.band.battery()) != nil { return current.band }
            await release()
        }
        note("Connecting to the band, about 4 s…")
        let band = try await Band.connect(to: id)
        current = (id, band)
        return band
    }

    /// After a command: frees the band, or only turns its streams off.
    fileprivate func rest() async {
        if keeps { try? await current?.band.setStreams([]) } else { await release() }
    }

    /// Other programs can use the band after this.
    func release() async {
        let band = current?.band
        current = nil
        await band?.close()
    }
}

/// Cancelling waits for a login to finish: one that is cut off can leave the band deaf.
func withBand<T: Sendable>(_ id: UUID, on connection: Connection, _ body: (Band) async throws -> T) async throws -> T {
    let band = try await connection.open(id)
    do {
        try Task.checkCancellation()
        let result = try await body(band)
        await connection.rest()
        return result
    } catch {
        await connection.rest()
        throw error
    }
}
