import BandKit

/// Finds channels whose electrodes do not sit well, from the last second of EMG. It looks at the
/// quiet moments between contractions, so moving the hand does not set it off.
public struct ContactCheck: Sendable {
    public static let window = 128 // batches, 1 s
    // Counts. A band worn well stays below about 230 (noise) and 500 (offset) even while tapping and
    // swiping, and never clips; a loose one goes far beyond.
    static let maxNoise: Float = 250, maxOffset: Float = 1000, maxClipped = 1

    /// Channels with poor contact, counted from 0; nil until a full second has been seen.
    public private(set) var poor: [Int]?

    private struct Entry { let noise, offset: Float, clipped: Bool }
    private var recent = [[Entry]](repeating: [], count: EMGBatch.channels)
    private var added = 0

    mutating func add(_ batch: EMGBatch) {
        for c in recent.indices {
            let values = stride(from: c, to: batch.values.count, by: EMGBatch.channels).map { Float(batch.values[$0]) }
            let steps = zip(values.dropFirst(), values).map { ($0 - $1) * ($0 - $1) }
            recent[c].append(Entry(
                noise: (steps.reduce(0, +) / Float(steps.count)).squareRoot(),
                offset: abs(values.reduce(0, +) / Float(values.count) - 32768),
                clipped: values.contains(where: SignalMonitor.isClipped)
            ))
            if recent[c].count > Self.window { recent[c].removeFirst() }
        }
        added += 1
        guard added >= Self.window, added.isMultiple(of: 8) else { return }
        poor = recent.indices.filter { c in
            let noise = recent[c].map(\.noise).sorted(), offset = recent[c].map(\.offset).sorted()
            return noise[noise.count / 5] > Self.maxNoise || offset[offset.count / 2] > Self.maxOffset
                || recent[c].count { $0.clipped } > Self.maxClipped
        }
    }
}
