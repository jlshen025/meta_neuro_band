import BandKit
import Foundation

/// A movement the user is asked to make. Raw values are the labels stored in recordings.
public enum Movement: String, CaseIterable, Codable, Sendable {
    case indexTap = "index_tap", middleTap = "middle_tap", thumbTap = "thumb_tap"
    case thumbUp = "thumb_up", thumbDown = "thumb_down", thumbLeft = "thumb_left", thumbRight = "thumb_right"
}

public enum Pace: String, CaseIterable, Sendable {
    case slow, medium, fast

    /// Milliseconds to get ready, to move, and the range of the pause after it.
    fileprivate var timing: (prepare: Int, act: Int, relax: ClosedRange<Int>) {
        switch self {
        case .slow: (2000, 2000, 1500 ... 2500)
        case .medium: (1500, 1500, 1000 ... 2000)
        case .fast: (1000, 1000, 700 ... 1500)
        }
    }

    /// Average length of a session.
    public func duration(repetitions: Int) -> Duration {
        let each = timing.prepare + timing.act + (timing.relax.lowerBound + timing.relax.upperBound) / 2
        return .milliseconds(each * repetitions * Movement.allCases.count)
    }
}

extension Movement {
    /// The movement a recognized gesture completes; nil for steps, holds and double taps.
    init?(_ kind: GestureKind) {
        switch (kind.finger, kind.move) {
        case (.index, .tap): self = .indexTap
        case (.middle, .tap): self = .middleTap
        case (.thumb, .tap): self = .thumbTap
        case (.thumb, .up): self = .thumbUp
        case (.thumb, .down): self = .thumbDown
        case (.thumb, .left): self = .thumbLeft
        case (.thumb, .right): self = .thumbRight
        default: return nil
        }
    }
}

/// What the band recognized while one cue was lit. Only guides the user during the session;
/// `Labels` decides afterwards what counts as training data.
public struct CueProgress: Equatable, Sendable {
    public let movement: Movement
    public private(set) var repetitions = 0
    /// The last different movement, until the right one is recognized again.
    public private(set) var mistaken: Movement?
    /// An electrode sat badly while the cue was lit, so its signal is not usable.
    public internal(set) var poorContact = false

    init(movement: Movement) { self.movement = movement }

    mutating func add(_ gesture: BandGesture) {
        // Taps and swipes arrive as an action and as a derived event; count only the derived one.
        guard !gesture.synthetic, gesture.action == .unknown, let kind = GestureKind(gesture), let seen = Movement(kind) else { return }
        if seen == movement { (repetitions, mistaken) = (repetitions + 1, nil) } else { mistaken = seen }
    }
}

/// One cue: get ready, repeat the movement while the cue is lit, then relax.
public struct Prompt: Equatable, Sendable {
    public let movement: Movement
    public let prepare: Duration
    public let act: Duration
    public let relax: Duration

    /// Every movement `repetitions` times, in blocks that each hold all movements in random order,
    /// so fatigue and drift spread evenly. Pauses vary so the user cannot settle into a rhythm.
    public static func plan(repetitions: Int, pace: Pace, using generator: inout some RandomNumberGenerator) -> [Prompt] {
        let timing = pace.timing
        return (0 ..< repetitions).flatMap { _ in
            Movement.allCases.shuffled(using: &generator).map {
                Prompt(movement: $0, prepare: .milliseconds(timing.prepare), act: .milliseconds(timing.act),
                       relax: .milliseconds(Int.random(in: timing.relax, using: &generator)))
            }
        }
    }
}
