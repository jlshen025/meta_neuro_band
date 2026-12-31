/// A dial in the air: pinch, turn the wrist, let go. Feed it every gyro sample and everything
/// `GestureDetector` reports. Index and middle finger count alike, because the band mixes them up.
public struct PinchDial: Sendable {
    public enum Event: Equatable, Sendable {
        case began
        /// Steps since the last event; the sign depends on which wrist the band is on. click: the last
        /// click is long enough ago for `Band.click` to be felt as a separate one.
        case moved(steps: Int, click: Bool)
        /// Reported `grace` after letting go.
        case ended
    }

    public static let degreesPerStep = 12.0
    static let grace: UInt64 = 300_000, clickInterval: UInt64 = 100_000 // µs

    private var turn: WristTurn
    private var pressed: Set<GestureDetector.Pinch> = []
    private var active = false
    private var position = 0
    private var released: UInt64?
    private var clicked: UInt64?

    /// bias: from `GyroCalibration`.
    public init(bias: SIMD3<Double> = .zero) { turn = WristTurn(bias: bias) }

    public mutating func add(_ gesture: GestureDetector.Event, at stamp: Stamp) -> [Event] {
        switch gesture {
        case .press(let pinch):
            if !active, pressed.isEmpty { (position, _) = (0, turn.reset()) }
            pressed.insert(pinch)
            released = nil
        case .hold where !active: // a tap must not turn anything
            active = true
            return [.began] + steps(at: stamp)
        case .release(let pinch):
            pressed.remove(pinch)
            if pressed.isEmpty { released = stamp.bandMicros }
        default: break
        }
        return []
    }

    public mutating func add(gyro: Motion) -> [Event] {
        turn.add(gyro)
        guard active else { return [] }
        if let released {
            guard gyro.stamp.bandMicros > released + Self.grace else { return [] }
            (active, self.released) = (false, nil)
            return [.ended]
        }
        return steps(at: gyro.stamp)
    }

    private mutating func steps(at stamp: Stamp) -> [Event] {
        let exact = turn.degrees / Self.degreesPerStep
        guard abs(exact - Double(position)) > 0.6 else { return [] } // over half, so that it does not flutter between two steps
        let new = Int(exact.rounded()), moved = new - position
        position = new
        let click = clicked.map { stamp.bandMicros >= $0 + Self.clickInterval } ?? true
        if click { clicked = stamp.bandMicros }
        return [.moved(steps: moved, click: click)]
    }
}
