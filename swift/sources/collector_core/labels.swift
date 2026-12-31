import Foundation

/// Labels for a prompted recording: what the user did, not what they were asked to do.
///
/// People repeat a movement, start before the cue, or make the wrong one. So each repetition the band recognized is one
/// label, and it is trusted only if it agrees with a cue that was on screen. Cues without an agreed repetition are
/// missed: the user skipped it or the band did not see it. Neither conflicts nor missed cues are examples of rest, so
/// keep their time out of the negatives, and the poor contact spans out of everything. Labels are derived; recompute
/// them from the recording instead of storing them.
///
/// The band's model picks the repetitions, so its blind spots are missing from the agreed ones. A model trained on them
/// must be compared with the band on hand-checked data, missed cues included.
public struct Labels: Equatable, Sendable {
    public struct Cue: Equatable, Sendable {
        public let movement: Movement
        public let start, end: Double
    }

    /// One movement the band recognized. Swipes and thumb taps are reported once: start == end.
    public struct Detection: Equatable, Sendable {
        /// A `Movement`, or `index_hold` or `middle_hold`.
        public let movement: String
        /// Host time, as the cues.
        public let start, end: Double
        /// Band clock, as the EMG: use this to cut the signal.
        public let startMicros, endMicros: UInt64
    }

    public enum Status: String, Codable, CaseIterable, Sendable {
        /// Band and cue say the same: usable for training.
        case agreed
        /// They differ: the user or the band was wrong, and we cannot tell which.
        case conflict
        /// No cue was on screen.
        case unprompted
        /// An electrode sat badly meanwhile, so the signal is not usable whatever the movement was.
        case poorContact = "poor_contact"
    }

    public struct Label: Equatable, Sendable {
        public let detection: Detection
        public let status: Status
        /// Index of the agreeing cue.
        public let cue: Int?
    }

    private static let earlyFirst = 3.0 // s before its start that the first cue may already be followed
    private static let contactLookback = 1.0 // s; contact is judged over the past second (contact_check.swift)
    private static let late = 1.0 // s after a cue that a repetition begun under it may still be reported

    public private(set) var cues: [Cue] = []
    public private(set) var labels: [Label] = []
    /// Spans of poor contact, host time; the end is infinite if it never recovered.
    public private(set) var poor: [ClosedRange<Double>] = []

    public var missed: [Int] {
        let followed = Set(labels.compactMap(\.cue))
        return cues.indices.filter { !followed.contains($0) }
    }

    /// events: in order of time.
    public init(_ events: [RecordedEvent]) {
        cues = Self.cues(events)
        poor = Self.poorContact(events)
        labels = Self.detections(events).map { d in
            if poor.contains(where: { $0.overlaps(d.start ... d.end) }) { return Label(detection: d, status: .poorContact, cue: nil) }
            // A cue can be followed from the moment it is announced, when the previous one ends.
            let active = cues.indices.filter { i in
                (i > 0 ? cues[i - 1].end : cues[i].start - Self.earlyFirst) <= d.start && d.start <= cues[i].end + Self.late
            }
            let match = active.first { cues[$0].movement.rawValue == d.movement }
            return Label(detection: d, status: match != nil ? .agreed : active.isEmpty ? .unprompted : .conflict, cue: match)
        }
    }

    /// Finished cues; one cut off by stopping the session is dropped.
    private static func cues(_ events: [RecordedEvent]) -> [Cue] {
        var out: [Cue] = [], started: RecordedEvent?
        for event in events {
            if event.kind == .promptStart { started = event }
            guard event.kind == .promptEnd, let start = started, let movement = start.movement else { continue }
            out.append(Cue(movement: movement, start: start.hostTime, end: event.hostTime))
            started = nil
        }
        return out
    }

    /// The band sends each movement as an action and again as a derived event, and may drop either.
    static func detections(_ events: [RecordedEvent]) -> [Detection] {
        var out: [Detection] = [], pressed: [String: (time: Double, micros: UInt64)] = [:], held: Set<String> = []
        for event in events where event.kind == .gesture {
            guard let finger = event.finger, let micros = event.bandMicros, let action = event.action, let derived = event.derived else { continue }
            let isAction = action != "unknown", what = isAction ? action : derived
            switch (finger, what) {
            // A synthetic release closes the press too: the band gave up on it.
            case ("index", "press"), ("middle", "press"): if pressed[finger] == nil { pressed[finger] = (event.hostTime, micros) }
            case ("index", "hold"), ("middle", "hold"): held.insert(finger)
            case ("index", "release"), ("middle", "release"):
                guard let start = pressed.removeValue(forKey: finger) else { continue }
                out.append(Detection(movement: finger + (held.remove(finger) == nil ? "_tap" : "_hold"), start: start.time, end: event.hostTime,
                                     startMicros: start.micros, endMicros: micros))
            case ("thumb", "up"), ("thumb", "down"), ("thumb", "left"), ("thumb", "right"), ("thumb", "click"):
                guard isAction, event.synthetic != true else { continue }
                out.append(Detection(movement: "thumb_" + (what == "click" ? "tap" : what), start: event.hostTime, end: event.hostTime,
                                     startMicros: micros, endMicros: micros))
            default: break
            }
        }
        return out.sorted { $0.start < $1.start }
    }

    private static func poorContact(_ events: [RecordedEvent]) -> [ClosedRange<Double>] {
        var out: [ClosedRange<Double>] = [], since: Double?
        for event in events where event.kind == .contact {
            if event.channels?.isEmpty == false { since = since ?? event.hostTime - contactLookback } else if let start = since {
                out.append(start ... event.hostTime)
                since = nil
            }
        }
        return since.map { out + [$0 ... .infinity] } ?? out
    }

    // MARK: Output

    public var summary: String {
        func count(_ status: Status) -> Int { labels.count { $0.status == status } }
        let missed = missed
        var lines = Movement.allCases.compactMap { movement -> String? in
            let asked = cues.indices.filter { cues[$0].movement == movement }
            guard !asked.isEmpty else { return nil }
            let made = labels.count { $0.status == .agreed && $0.detection.movement == movement.rawValue }
            return "\(movement.rawValue): \(made) repetitions from \(asked.count) cues, \(asked.count { missed.contains($0) }) missed"
        }
        lines.append(Status.allCases.map { "\($0.rawValue) \(count($0))" }.joined(separator: ", "))
        for label in labels where label.status == .conflict {
            let near = cues.indices.min { abs(cues[$0].start - label.detection.start) < abs(cues[$1].start - label.detection.start) }!
            lines.append("  conflict near cue \(near + 1) (\(cues[near].movement.rawValue)): band saw \(label.detection.movement)")
        }
        return lines.joined(separator: "\n")
    }

    private struct Line: Encodable {
        let kind: String
        var movement, status: String?
        var cue: Int?
        let start: Double
        /// Absent: poor contact until the end of the recording.
        let end: Double?
        var startMicros, endMicros: UInt64?
        var missed: Bool?

        enum CodingKeys: String, CodingKey {
            case kind, movement, status, cue, start = "start_s", end = "end_s", startMicros = "start_us", endMicros = "end_us", missed
        }
    }

    /// One JSON object per line, of kind `cue` (in order, numbered from 0), `label` or `poor_contact`.
    public func jsonLines() throws -> Data {
        let missed = Set(missed)
        let lines = cues.enumerated().map { Line(kind: "cue", movement: $1.movement.rawValue, cue: $0, start: $1.start, end: $1.end, missed: missed.contains($0)) }
            + labels.map { Line(kind: "label", movement: $0.detection.movement, status: $0.status.rawValue, cue: $0.cue, start: $0.detection.start,
                                end: $0.detection.end, startMicros: $0.detection.startMicros, endMicros: $0.detection.endMicros) }
            + poor.map { Line(kind: "poor_contact", start: $0.lowerBound, end: $0.upperBound.isFinite ? $0.upperBound : nil) }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try lines.reduce(into: Data()) { $0 += try encoder.encode($1) + Data("\n".utf8) }
    }
}
