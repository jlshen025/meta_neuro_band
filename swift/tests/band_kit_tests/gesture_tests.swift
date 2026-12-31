import BandKit
import Testing

struct GestureDetectorTests {
    private typealias Event = GestureDetector.Event

    /// Feeds one inference per 15.6 ms; each step raises the named scores for a number of inferences.
    private func run(_ steps: [(raised: [Int: Float], inferences: Int)], turning: Bool = false) -> [Event] {
        var detector = GestureDetector(), events: [Event] = [], n: UInt64 = 0
        for step in steps {
            for _ in 0 ..< step.inferences {
                n += 1
                let stamp = Stamp(sequence: n, bandMicros: n * 15625)
                if turning { detector.add(gyro: Motion(stamp: stamp, xyz: SIMD3(0, 2000, 0))) }
                events += detector.add(scores: (0 ..< 9).map { step.raised[$0] ?? -10 }, at: stamp)
            }
        }
        return events
    }

    private let press: (raised: [Int: Float], inferences: Int) = ([0: 3], 3), release: (raised: [Int: Float], inferences: Int) = ([1: 3], 3)

    @Test func aTapIsReportedOnceNoSecondCanFollow() {
        #expect(run([press, release, ([:], 10)]) == [.press(.index), .release(.index)])
        #expect(run([press, release, ([:], 30)]) == [.press(.index), .release(.index), .tap(.index)])
    }

    @Test func aDoubleTapIsNotAlsoATap() {
        #expect(run([press, release, ([:], 4), press, release, ([:], 60)])
            == [.press(.index), .release(.index), .press(.index), .release(.index), .doubleTap(.index)])
    }

    @Test func aHoldIsNotATap() {
        #expect(run([([2: 3], 3), ([:], 40), ([3: 3], 3), ([:], 60)]) == [.press(.middle), .hold(.middle), .release(.middle)])
        #expect(run([press, release, ([:], 4), press, ([:], 40), release, ([:], 60)])
            == [.press(.index), .release(.index), .press(.index), .tap(.index), .hold(.index), .release(.index)])
    }

    @Test func turningTheWristDoesNotDropAPinch() {
        let steps: [(raised: [Int: Float], inferences: Int)] = [press, ([:], 40), ([1: -0.5], 3), ([:], 40)]
        #expect(run(steps, turning: true) == [.press(.index), .hold(.index)])
        #expect(run(steps) == [.press(.index), .hold(.index), .release(.index)])
        #expect(run(steps + [release], turning: true).last == .release(.index))
    }

    @Test func thumbNeedsAClearScoreAndFreeFingers() {
        #expect(run([([5: 0.5], 3), ([:], 5), ([5: 2, 7: 1], 4), ([:], 5), ([8: 2], 2), ([:], 5), ([4: 2], 2)]) == [.swipe(.up), .swipe(.right), .thumbTap])
        #expect(run([press, ([4: 2], 3)]) == [.press(.index)])
    }

    @Test func aStallReleasesWhatWasPressed() {
        var detector = GestureDetector()
        let quiet = [Float](repeating: -10, count: 9)
        #expect(detector.add(scores: [3] + quiet.dropFirst(), at: Stamp(sequence: 1, bandMicros: 0)) == [.press(.index)])
        #expect(detector.add(scores: quiet, at: Stamp(sequence: 2, bandMicros: 2_000_000)) == [.release(.index)])
    }
}

struct PinchDialTests {
    private var dial = PinchDial()
    private var micros: UInt64 = 0

    /// 100 °/s for this long.
    private mutating func turn(milliseconds: Int, direction: Int16 = 1) -> [PinchDial.Event] {
        (0 ..< milliseconds / 5).flatMap { _ in
            micros += 5000
            return dial.add(gyro: Motion(stamp: Stamp(sequence: 0, bandMicros: micros), xyz: SIMD3(0, 1429 * direction, 0)))
        }
    }
    private mutating func gesture(_ event: GestureDetector.Event) -> [PinchDial.Event] { dial.add(event, at: Stamp(sequence: 0, bandMicros: micros)) }
    private func steps(_ events: [PinchDial.Event]) -> Int {
        events.reduce(0) { if case .moved(let steps, _) = $1 { $0 + steps } else { $0 } }
    }

    @Test mutating func turnsWhilePinchedAndIgnoresTaps() {
        _ = turn(milliseconds: 500)
        #expect(gesture(.press(.index)) == [] && turn(milliseconds: 100) == [] && gesture(.release(.index)) == [] && turn(milliseconds: 500) == [])

        _ = gesture(.press(.index))
        #expect(turn(milliseconds: 300) == [], "not a hold yet")
        #expect(gesture(.hold(.index)) == [.began, .moved(steps: 3, click: true)], "30° so far, a little over two and a half steps")
        #expect(steps(turn(milliseconds: 900)) == 7) // 120° in all
        #expect(steps(turn(milliseconds: 1200, direction: -1)) == -10)
        _ = gesture(.release(.index))
        #expect(turn(milliseconds: 600) == [.ended])
    }

    @Test mutating func survivesTheBandSwitchingFingers() {
        _ = gesture(.press(.middle))
        _ = gesture(.hold(.middle))
        _ = turn(milliseconds: 600)
        _ = gesture(.release(.middle))
        #expect(turn(milliseconds: 100) == [])
        _ = gesture(.press(.index))
        let events = turn(milliseconds: 500) + gesture(.hold(.index))
        #expect(steps(events) == 5 && !events.contains(.began) && !events.contains(.ended)) // 60° to 120°
    }

    @Test mutating func clicksAtMostTenTimesASecond() {
        _ = gesture(.press(.index))
        _ = gesture(.hold(.index))
        let fast = (0 ..< 200).flatMap { _ in // 300 °/s for a second
            micros += 5000
            return dial.add(gyro: Motion(stamp: Stamp(sequence: 0, bandMicros: micros), xyz: SIMD3(0, 4286, 0)))
        }
        #expect(steps(fast) == 25)
        #expect((5 ... 10).contains(fast.count { if case .moved(_, true) = $0 { true } else { false } }))
    }
}

struct WristTurnTests {
    @Test func integratesLessTheBiasAcrossLostSamples() {
        var turn = WristTurn(bias: SIMD3(0, 0.7, 0))
        for n: UInt64 in 0 ... 128 where n % 10 != 5 { turn.add(Motion(stamp: Stamp(sequence: n, bandMicros: n * 7812), xyz: SIMD3(500, 1010, 0))) }
        #expect(abs(turn.degrees - 70) < 0.01) // 70 °/s for a second
        turn.reset()
        turn.add(Motion(stamp: Stamp(sequence: 900, bandMicros: 9_000_000), xyz: SIMD3(0, 1010, 0)))
        #expect(turn.degrees == 0, "a long gap adds nothing")
    }
}

struct GyroCalibrationTests {
    private func motion(_ x: Int16) -> Motion { Motion(stamp: Stamp(sequence: 0, bandMicros: 0), xyz: SIMD3(x, 3, -2)) }

    @Test func measuresTheBiasOnceTheBandLiesStill() throws {
        var calibration = GyroCalibration()
        for i in 0 ..< 256 { calibration.add(motion(i.isMultiple(of: 2) ? -9 : -8)) } // still, but not for long enough
        #expect(calibration.bias == nil && calibration.progress > 0.5)
        for i in 0 ..< 32 { calibration.add(motion(i.isMultiple(of: 2) ? -12 : 3)) } // picked up: start over
        #expect(calibration.moving && calibration.progress == 0)
        for i in 0 ..< 384 { calibration.add(motion(i.isMultiple(of: 2) ? -9 : -8)) }
        let bias = try #require(calibration.bias)
        #expect(abs(bias.x + 0.595) < 1e-9 && abs(bias.y - 0.21) < 1e-9 && abs(bias.z + 0.14) < 1e-9)
    }

    @Test func aSteadyTurnIsNotABias() {
        var calibration = GyroCalibration()
        for _ in 0 ..< 1000 { calibration.add(motion(200)) }
        #expect(calibration.bias == nil && calibration.moving)
    }
}
