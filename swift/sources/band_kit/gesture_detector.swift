/// Gestures from the band's own scores (`StreamSet.scores`). Compared with the band's gesture events:
/// thumb swipes need a clearer score, turning the wrist does not drop a held pinch, and a double tap
/// is not announced as a tap first. How the thresholds were found: docs/protocol.md.
public struct GestureDetector: Sendable {
    public enum Pinch: Int, Sendable, CaseIterable { case index, middle }
    public enum Swipe: Int, Sendable, CaseIterable { case up, down, left, right }

    public enum Event: Equatable, Sendable {
        /// At once; every press is followed by a release.
        case press(Pinch), release(Pinch)
        /// Reported `doubleTapWindow` after the release, when no second tap can follow any more.
        case tap(Pinch)
        case doubleTap(Pinch)
        /// Still pressed after `holdTime`.
        case hold(Pinch)
        case swipe(Swipe)
        case thumbTap
    }

    static let holdTime: UInt64 = 312_000, doubleTapWindow: UInt64 = 300_000 // µs
    private static let pressAbove: [Float] = [0.8, 1.1] // index, middle
    private static let releaseAbove: Float = -2.2, releaseAboveTurning: Float = 1, thumbAbove: Float = 0.8
    private static let turning = 50.0 // °/s
    private static let turnMemory: UInt64 = 150_000 // µs; scores trail the movement
    private static let stall: UInt64 = 500_000 // µs without scores: whatever was pressed is unknown

    private struct Finger {
        var pressed: UInt64?
        var held = false
        /// Release of a tap that may still become a double tap.
        var tapped: UInt64?
    }

    private var fingers = [Finger](repeating: Finger(), count: Pinch.allCases.count)
    private var thumbActive = false
    private var last: UInt64?
    private var turned: UInt64?

    public init() {}

    /// Optional: lets a pinch be held while the wrist turns.
    public mutating func add(gyro: Motion) {
        let rate = gyro.degreesPerSecond
        if (rate * rate).sum() > Self.turning * Self.turning { turned = gyro.stamp.bandMicros }
    }

    /// The nine scores of one inference: `Sample.scores` with pipeline 2.
    public mutating func add(scores: [Float], at stamp: Stamp) -> [Event] {
        guard scores.count == 9 else { return [] }
        let now = stamp.bandMicros
        var events: [Event] = []
        if let last, now < last || now - last > Self.stall {
            for pinch in Pinch.allCases where fingers[pinch.rawValue].pressed != nil { events.append(.release(pinch)) }
            self = GestureDetector()
        }
        last = now
        let isTurning = turned.map { now < $0 + Self.turnMemory } ?? false
        for pinch in Pinch.allCases {
            let press = scores[pinch.rawValue * 2], release = scores[pinch.rawValue * 2 + 1]
            events += update(pinch, press: press > Self.pressAbove[pinch.rawValue],
                             release: release > (isTurning ? Self.releaseAboveTurning : Self.releaseAbove) && release > press, now)
        }
        let thumb = scores[4...].indices.max { scores[$0] < scores[$1] }!
        let active = scores[thumb] > Self.thumbAbove
        if active, !thumbActive, fingers.allSatisfy({ $0.pressed == nil }) {
            events.append(thumb == 4 ? .thumbTap : .swipe(Swipe(rawValue: thumb - 5)!))
        }
        thumbActive = active
        return events
    }

    private mutating func update(_ pinch: Pinch, press: Bool, release: Bool, _ now: UInt64) -> [Event] {
        var finger = fingers[pinch.rawValue]
        defer { fingers[pinch.rawValue] = finger }
        guard let since = finger.pressed else {
            if press {
                (finger.pressed, finger.held) = (now, false)
                return [.press(pinch)]
            }
            guard let tapped = finger.tapped, now > tapped + Self.doubleTapWindow else { return [] }
            finger.tapped = nil
            return [.tap(pinch)]
        }
        if !finger.held, now >= since + Self.holdTime {
            finger.held = true
            defer { finger.tapped = nil }
            return finger.tapped == nil ? [.hold(pinch)] : [.tap(pinch), .hold(pinch)]
        }
        guard release else { return [] }
        finger.pressed = nil
        if finger.held { return [.release(pinch)] }
        defer { finger.tapped = finger.tapped == nil ? now : nil }
        return finger.tapped == nil ? [.release(pinch)] : [.release(pinch), .doubleTap(pinch)]
    }
}
