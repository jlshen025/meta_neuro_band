import BandKit

/// The last seconds of the gyro.
public struct MotionMonitor: Sendable {
    /// °/s per message, oldest first.
    public private(set) var gyro: [SIMD3<Double>] = []

    mutating func add(_ sample: Motion) {
        gyro.append(sample.degreesPerSecond)
        if gyro.count > SignalMonitor.columns { gyro.removeFirst() }
    }
}
