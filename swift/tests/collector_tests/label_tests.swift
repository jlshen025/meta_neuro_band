@testable import CollectorCore
import BandKit
import Foundation
import Testing

struct LabelTests {
    private func cue(_ movement: Movement, _ start: Double, _ end: Double) -> [RecordedEvent] {
        [RecordedEvent(prompt: movement, started: true, at: start), RecordedEvent(prompt: movement, started: false, at: end)]
    }

    private func gesture(_ t: Double, _ finger: BandGesture.Finger, _ action: BandGesture.Action = .unknown, _ derived: BandGesture.Derived = .unknown,
                         synthetic: Bool = false) -> RecordedEvent {
        let stamp = Stamp(sequence: 0, bandMicros: UInt64((t * 1e6).rounded()) + 7)
        return RecordedEvent(BandGesture(stamp: stamp, codes: [finger.rawValue, action.rawValue, derived.rawValue], synthetic: synthetic), at: t)
    }

    /// As the band sends it: every step as an action and again as a derived event.
    private func tap(_ finger: BandGesture.Finger, _ t: Double) -> [RecordedEvent] {
        [gesture(t, finger, .press), gesture(t, finger, .unknown, .press), gesture(t + 0.1, finger, .release),
         gesture(t + 0.1, finger, .unknown, .release), gesture(t + 0.1, finger, .unknown, .singleTap)]
    }

    private func label(_ parts: [RecordedEvent]...) -> Labels { Labels(parts.flatMap { $0 }.sorted { $0.hostTime < $1.hostTime }) }

    @Test func everyRepetitionCountsIncludingEarlyAndLateOnes() {
        let r = label(cue(.indexTap, 10, 12), cue(.thumbUp, 16, 18), tap(.index, 9), tap(.index, 10.5), tap(.index, 12.4),
                      [gesture(14.5, .thumb, .up), gesture(14.5, .thumb, .unknown, .up)], [gesture(17, .thumb, .up)])
        #expect(r.labels.map(\.status) == [.agreed, .agreed, .agreed, .agreed, .agreed] && r.labels.map(\.cue) == [0, 0, 0, 1, 1] && r.missed.isEmpty)
    }

    @Test func aWrongMovementIsAConflictAndLeavesTheCueMissed() {
        let r = label(cue(.indexTap, 10, 12), tap(.middle, 10.5), tap(.middle, 11.2))
        #expect(r.labels.map(\.status) == [.conflict, .conflict] && r.missed == [0])
    }

    @Test func movementsOutsideAnyCueAreUnprompted() {
        #expect(label(cue(.indexTap, 10, 12), tap(.index, 1), tap(.index, 14)).labels.map(\.status) == [.unprompted, .unprompted])
        #expect(label(cue(.indexTap, 10, 12).dropLast(), tap(.index, 10.5)).cues.isEmpty, "a cue cut off by stopping is dropped")
    }

    @Test func aHoldIsNotATapAndHalfAReportIsEnough() {
        let r = label([gesture(1, .index, .press), gesture(1.4, .index, .unknown, .hold), gesture(2, .index, .release, synthetic: true),
                       gesture(3, .middle, .unknown, .press), gesture(3.5, .middle, .release), gesture(3.5, .middle, .unknown, .release)])
        #expect(r.labels.map(\.detection) == [
            .init(movement: "index_hold", start: 1, end: 2, startMicros: 1_000_007, endMicros: 2_000_007),
            .init(movement: "middle_tap", start: 3, end: 3.5, startMicros: 3_000_007, endMicros: 3_500_007),
        ])
    }

    @Test func theThumbReportsOnce() {
        let r = label([gesture(1, .thumb, .unknown, .press), gesture(1, .thumb, .click), gesture(1, .thumb, .unknown, .singleTap), gesture(2, .thumb, .left)])
        #expect(r.labels.map(\.detection.movement) == ["thumb_tap", "thumb_left"])
    }

    @Test func repetitionsDuringPoorContactAreNotTrusted() throws {
        func contact(_ t: Double, _ channels: Int...) -> [RecordedEvent] { [RecordedEvent(poorContact: channels, at: t)] }
        let r = label(cue(.indexTap, 10, 20), tap(.index, 10.5), contact(13, 4), contact(14, 3, 4), contact(15), tap(.index, 12.5), tap(.index, 14.5), tap(.index, 17))
        #expect(r.labels.map(\.status) == [.agreed, .poorContact, .poorContact, .agreed] && r.poor == [12 ... 15])
        let never = label(cue(.indexTap, 10, 12), contact(9, 0), tap(.index, 11))
        #expect(never.missed == [0] && never.poor == [8 ... .infinity])

        let lines = try String(decoding: never.jsonLines(), as: UTF8.self).split(separator: "\n").map {
            try #require(try JSONSerialization.jsonObject(with: Data($0.utf8)) as? NSDictionary)
        }
        #expect(lines == [
            ["kind": "cue", "movement": "index_tap", "cue": 0, "start_s": 10, "end_s": 12, "missed": true],
            ["kind": "label", "movement": "index_tap", "status": "poor_contact", "start_s": 11, "end_s": 11.1, "start_us": 11_000_007, "end_us": 11_100_007],
            ["kind": "poor_contact", "start_s": 8],
        ])
    }
}
