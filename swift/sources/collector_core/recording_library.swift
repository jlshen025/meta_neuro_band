import BandKit
import Foundation

/// A finished or interrupted recording on disk, as listed in the app.
public struct RecordingEntry: Identifiable, Equatable, Sendable {
    public let directory: URL
    public let info: RecordingInfo
    public let started: Date
    public let duration: Duration
    /// nil if the recording was cut off before it could be finished.
    public let summary: RecordingSummary?
    public let cues: Int
    public let poorContact: Duration
    public let hasMotion: Bool
    public var id: URL { directory }

    init(_ directory: URL) throws {
        let meta = try JSONDecoder().decode(RecordingMeta.self, from: Data(contentsOf: directory.appending(path: "meta.json")))
        let size = try directory.appending(path: "emg.bin").resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        let batches = size / RecordingWriter.recordSize + Int(meta.summary?.missing ?? 0)
        let end = meta.started + Double(batches * EMGBatch.frames) / Double(EMGBatch.rate)
        let events = RecordedEvent.all(in: directory)
        var poor = 0.0, since: Double?
        for event in events where event.kind == .contact {
            if event.channels?.isEmpty == false { since = since ?? event.hostTime } else if let from = since { (poor, since) = (poor + event.hostTime - from, nil) }
        }
        if let since { poor += max(0, end - since) }
        self.directory = directory
        info = meta.info
        started = Date(timeIntervalSince1970: meta.started)
        duration = .seconds(end - meta.started)
        summary = meta.summary
        cues = events.count { $0.kind == .promptStart }
        poorContact = .seconds(poor)
        hasMotion = FileManager.default.fileExists(atPath: directory.appending(path: "motion.bin").path)
    }

    /// Newest first; directories that are not recordings are left out.
    public static func all(in parent: URL) -> [RecordingEntry] {
        let directories = (try? FileManager.default.contentsOfDirectory(at: parent, includingPropertiesForKeys: nil)) ?? []
        return directories.compactMap { try? RecordingEntry($0) }.sorted { $0.started > $1.started }
    }
}
