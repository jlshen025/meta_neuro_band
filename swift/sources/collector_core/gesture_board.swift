import BandKit

/// Gestures the band's own model is known to report, for one finger.
public struct GestureKind: Hashable, Sendable, Identifiable {
    public enum Move: CaseIterable, Sendable {
        case tap, doubleTap, hold, up, down, left, right
        case press, release, holdRelease

        /// A step of a gesture rather than a whole one: every tap also sends a press and a release.
        public var isStep: Bool { [.press, .release, .holdRelease].contains(self) }
    }

    public let finger: BandGesture.Finger
    public let move: Move
    public var id: Self { self }

    public init(_ finger: BandGesture.Finger, _ move: Move) { (self.finger, self.move) = (finger, move) }

    /// Pinches with two fingers, and the thumb as a direction pad.
    public static let known: [GestureKind] =
        [.index, .middle].flatMap { finger in [Move.tap, .doubleTap, .hold, .press, .release, .holdRelease].map { GestureKind(finger, $0) } }
        + [.tap, .doubleTap, .up, .down, .left, .right, .press, .release].map { GestureKind(.thumb, $0) }

    /// nil for events outside `known`.
    init?(_ gesture: BandGesture) {
        let move: Move
        switch (gesture.action, gesture.derived) {
        case (.press, _), (.unknown, .press): move = .press
        case (.release, _), (.unknown, .release): move = .release
        case (.tap, _), (.click, _), (.unknown, .singleTap): move = .tap // a thumb tap arrives as click
        case (.doubleTap, _), (.unknown, .doubleTap): move = .doubleTap
        case (.unknown, .hold): move = .hold
        case (.unknown, .holdRelease): move = .holdRelease
        case (.up, _), (.unknown, .up): move = .up
        case (.down, _), (.unknown, .down): move = .down
        case (.left, _), (.unknown, .left): move = .left
        case (.right, _), (.unknown, .right): move = .right
        default: return nil
        }
        self.init(gesture.finger, move)
        guard Self.known.contains(self) else { return nil }
    }
}

/// How often, and how recently, each gesture was recognized.
public struct GestureBoard: Sendable {
    public struct Entry: Sendable {
        public fileprivate(set) var last: ContinuousClock.Instant
        fileprivate var counts: [[UInt64]: Int] = [:]
        /// The band may report one movement as both an action and a derived event; count it once.
        public var count: Int { counts.values.max() ?? 0 }
    }

    public private(set) var known: [GestureKind: Entry] = [:]
    /// Events outside the known list, in order of first appearance.
    public private(set) var others: [(gesture: BandGesture, entry: Entry)] = []

    public init() {}

    public mutating func add(_ gesture: BandGesture, at now: ContinuousClock.Instant = .now) {
        guard !gesture.synthetic else { return }
        func bump(_ entry: Entry?) -> Entry {
            var entry = entry ?? Entry(last: now)
            entry.last = now
            entry.counts[gesture.codes, default: 0] += 1
            return entry
        }
        if let kind = GestureKind(gesture) {
            known[kind] = bump(known[kind])
        } else if let i = others.firstIndex(where: { $0.gesture.codes == gesture.codes }) {
            others[i].entry = bump(others[i].entry)
        } else {
            others.append((gesture, bump(nil)))
        }
    }
}
