import BandKit

/// Live view of the EMG stream: per-batch envelopes for drawing, clipping, level and loss.
public struct SignalMonitor: Sendable {
    /// Envelope of one channel over one batch (7.8 ms), relative to that channel's slow mean.
    public struct Column: Equatable, Sendable {
        public let low, high: Float
        public let clipped: Bool
    }

    public static let columns = 512 // 4 s
    private static let lossWindow: UInt64 = 1280 // 10 s of batches

    /// Per channel, oldest first; nil where batches were lost.
    public private(set) var traces = [[Column?]](repeating: [], count: EMGBatch.channels)
    /// RMS around the slow mean over the last second, in ADC counts.
    public var levels: [Float] {
        power.map { p in p.isEmpty ? 0 : (p.reduce(0, +) / Float(p.count)).squareRoot() }
    }
    public private(set) var received: UInt64 = 0
    public private(set) var missing: UInt64 = 0
    public private(set) var contact = ContactCheck()

    private var power = [[Float]](repeating: [], count: EMGBatch.channels)
    private var means: [Float] = []
    private var last: Stamp?
    private var gaps: [(at: UInt64, missing: UInt64)] = []

    public init() {}

    public var recentLoss: Double {
        guard last != nil else { return 0 }
        let window = min(Self.lossWindow, received + missing)
        return min(1, Double(gaps.reduce(0) { $0 + $1.missing }) / Double(max(1, window)))
    }

    public mutating func add(_ batch: EMGBatch) {
        if let lost = last.map(batch.missed), lost > 0 {
            missing += lost
            gaps.append((received + missing, lost))
            for c in traces.indices { traces[c] += [Column?](repeating: nil, count: Int(min(lost, UInt64(Self.columns)))) }
        }
        last = batch.stamp
        received += 1
        contact.add(batch)
        gaps.removeAll { $0.at + Self.lossWindow < received + missing }

        let seeding = means.isEmpty
        if seeding { means = [Float](repeating: 0, count: EMGBatch.channels) }
        for c in 0 ..< EMGBatch.channels {
            let values = stride(from: c, to: batch.values.count, by: EMGBatch.channels).map { batch.values[$0] }
            let low = values.min()!, high = values.max()!
            let mean = values.reduce(Float(0)) { $0 + Float($1) } / Float(values.count)
            means[c] = seeding ? mean : means[c] + (mean - means[c]) / 128 // settles in about 1 s
            let center = means[c]
            traces[c].append(Column(low: Float(low) - center, high: Float(high) - center, clipped: Self.isClipped(Float(low)) || Self.isClipped(Float(high))))
            traces[c].removeFirst(max(0, traces[c].count - Self.columns))
            power[c].append(values.reduce(Float(0)) { $0 + (Float($1) - center) * (Float($1) - center) } / Float(values.count))
            power[c].removeFirst(max(0, power[c].count - 128))
        }
    }

    /// At the edge of the ADC range: the electrode lifted or moved.
    static func isClipped(_ value: Float) -> Bool { value <= 100 || value >= 65435 }
}
