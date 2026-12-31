extension Motion {
    /// Of a gyro sample, uncorrected.
    public var degreesPerSecond: SIMD3<Double> { scaled(by: 0.07) }
    /// Of an accelerometer sample.
    public var g: SIMD3<Double> { scaled(by: 0.000244) }

    private func scaled(by scale: Double) -> SIMD3<Double> { SIMD3(Double(xyz.x), Double(xyz.y), Double(xyz.z)) * scale }
}

/// Finds what the gyro reads when nothing moves. Any resting position works, but the band must lie on
/// something: on a relaxed arm it is never still enough.
public struct GyroCalibration: Sendable {
    static let blocks = 12, blockSize = 32 // 3 s
    // °/s within a block. On a table: about 0.06; on the calmest arm: 0.27.
    static let maxDeviation = 0.15, maxBias = 5.0

    /// °/s to subtract from the gyro; nil until the band lay still for three seconds.
    public private(set) var bias: SIMD3<Double>?
    public private(set) var moving = false
    public var progress: Double { bias == nil ? Double(means.count) / Double(Self.blocks) : 1 }

    private var block: [SIMD3<Double>] = []
    private var means: [SIMD3<Double>] = []

    public init() {}

    public mutating func add(_ gyro: Motion) {
        guard bias == nil else { return }
        block.append(gyro.degreesPerSecond)
        guard block.count == Self.blockSize else { return }
        let mean = block.reduce(.zero, +) / Double(block.count)
        let variance = block.reduce(.zero) { $0 + ($1 - mean) * ($1 - mean) } / Double(block.count)
        block = []
        moving = variance.max() > Self.maxDeviation * Self.maxDeviation || max(mean.max(), -mean.min()) > Self.maxBias
        if moving { means = [] } else { means.append(mean) }
        if means.count == Self.blocks { bias = means.reduce(.zero, +) / Double(means.count) }
    }
}

/// How far the wrist has turned about the forearm (the band's y axis), in degrees.
public struct WristTurn: Sendable {
    /// Since the start or the last `reset`. The sign depends on which wrist the band is on.
    public private(set) var degrees = 0.0

    private let bias: Double
    private var last: Motion?

    /// bias: from `GyroCalibration`. Without it the angle can drift about 1 °/s.
    public init(bias: SIMD3<Double> = .zero) { self.bias = bias.y }

    public mutating func reset() { degrees = 0 }

    public mutating func add(_ gyro: Motion) {
        defer { last = gyro }
        // Bridge short gaps; a longer one says nothing about the angle.
        guard let last, gyro.stamp.bandMicros > last.stamp.bandMicros else { return }
        let seconds = Double(gyro.stamp.bandMicros - last.stamp.bandMicros) / 1e6
        guard seconds < 0.25 else { return }
        degrees += ((gyro.degreesPerSecond.y + last.degreesPerSecond.y) / 2 - bias) * seconds
    }
}
