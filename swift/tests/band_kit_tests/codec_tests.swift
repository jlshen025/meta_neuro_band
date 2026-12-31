import Foundation
import Testing
@testable import BandKit

private struct Vectors: Decodable {
    struct Derivation: Decodable { let secret: String?, challenge, seed, key: String, record: String?, recordCounter: UInt32? }
    struct Records: Decodable { let key, iv: String, counter: UInt32, plaintexts, records: [String], relayBetween: String }
    struct Scheme31: Decodable { let secret: String, rx, tx: Derivation }
    let scheme3: Derivation, scheme3Records: Records, scheme31: Scheme31

    static let shared: Vectors = {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try! decoder.decode(Vectors.self, from: Data(contentsOf: URL(filePath: #filePath).deletingLastPathComponent().appending(path: "crypto_vectors.json")))
    }()
}

private func derive(_ scheme: UInt64, _ secret: String, _ v: Vectors.Derivation) throws -> RecordKeys {
    try RecordKeys(scheme: Scheme(scheme)!, secret: hex(secret), challenge: hex(v.challenge), seed: hex(v.seed))
}

struct AirShieldTests {
    private let v = Vectors.shared

    @Test func derivesPublishedKeys() throws {
        #expect(try derive(3, v.scheme3.secret!, v.scheme3).encryption == hex(v.scheme3.key))
        #expect(try derive(31, v.scheme31.secret, v.scheme31.rx).encryption == hex(v.scheme31.rx.key))
        let tx31 = try derive(31, v.scheme31.secret, v.scheme31.tx), tx26 = try derive(26, v.scheme31.secret, v.scheme31.tx)
        #expect(tx31.encryption == hex(v.scheme31.tx.key) && tx31.mac != tx31.encryption)
        #expect(tx26.encryption == tx31.encryption && tx26.mac == tx26.encryption)
        // The published record's IV is unknown; decrypting without an error means its MAC verified.
        var cipher = try RecordCipher(keys: tx31, iv: .init(repeating: 0, count: 16), counter: v.scheme31.tx.recordCounter!)
        _ = try cipher.decrypt(hex(v.scheme31.tx.record!))
    }

    private func recordCipher() throws -> RecordCipher {
        let r = v.scheme3Records
        return try RecordCipher(keys: RecordKeys(scheme: Scheme(3)!, encryption: hex(r.key), mac: hex(r.key)), iv: hex(r.iv), counter: r.counter)
    }

    @Test func matchesPublishedRecordsByteByByteAcrossCounterWrap() throws {
        let r = v.scheme3Records, plaintexts = r.plaintexts.map { Array($0.utf8) }
        var reader = RecordReader(cipher: try recordCipher()), out: [[UInt8]] = []
        for byte in hex(r.records[0] + r.relayBetween + r.records[1]) { out += try reader.feed([byte]) }
        #expect(out == plaintexts && reader.cipher.counter == 1 && reader.pending.isEmpty)
        var sender = try recordCipher()
        #expect(try plaintexts.map { try sender.encrypt($0) } == r.records.map(hex))
    }

    @Test(arguments: [1, 12]) func rejectsTamperedRecordWithoutAdvancing(index: Int) throws {
        var bad = hex(v.scheme3Records.records[0]), cipher = try recordCipher()
        bad[index] ^= 1
        #expect(throws: BandError.authentication) { try cipher.decrypt(bad) }
        #expect(cipher.counter == v.scheme3Records.counter && cipher.iv == hex(v.scheme3Records.iv))
    }
}

struct WireTests {
    @Test func protobufRoundTrip() throws {
        let f = try Fields(Protobuf.int(1, 300) + Protobuf.bytes(2, [1, 2]) + [3 << 3 | 5] + Float(31.5).bitPattern.littleEndianBytes + Protobuf.int(4, .max))
        #expect(try f.int(1) == 300 && f.bytes(2, count: 2) == [1, 2] && f.float(3) == 31.5 && f.int(4) == .max)
        #expect(try f.int(9, default: 7) == 7 && !f.contains(9))
        #expect(throws: BandError.self) { try f.int(2) }
    }

    @Test(arguments: [[0x08], [0x12, 5, 1, 2], [0x0B], [0x08] + [UInt8](repeating: 0xFF, count: 11)])
    func protobufRejectsMalformed(bad: [UInt8]) {
        #expect(throws: BandError.self) { try Fields(bad) }
    }

    @Test func frameLayout() throws {
        let frame = Frame(channel: 0x8003, words: [0x8100_CE56, 0x0200_0314], payload: [8, 1])
        var bytes = hex("800a80038100ce56020003140801")
        #expect(try frame.encoded() == bytes)
        #expect(try Frame.take(from: &bytes) == frame && bytes.isEmpty)
        #expect(frame.kind == 0x0200_0314 && Frame(channel: 0x9C01).route == 0x8001)
    }

    private func pad(_ data: [UInt8], always: Bool) -> [UInt8] {
        let n = (16 - data.count % 16) % 16, count = n == 0 && always ? 16 : n
        return data + [UInt8](repeating: UInt8(0xC0 + count), count: count)
    }

    @Test func reassemblesFramesAcrossPaddedRecords() throws {
        let frames = [Frame(channel: 5, words: [0x0200_020F], payload: Array(0 ..< 40)), Frame(channel: 5, words: [0x0200_020F], payload: [7])]
        let stream = try frames.flatMap { try $0.encoded() }
        var receiver = FrameReceiver(alwaysPadded: true), out: [Frame] = []
        for start in stride(from: 0, to: stream.count, by: 20) {
            out += try receiver.feed(pad(Array(stream[start ..< min(start + 20, stream.count)]), always: true))
        }
        #expect(out == frames)
        #expect(throws: BandError.self) { try receiver.feed(frames[0].encoded()) } // aligned but unpadded
    }

    @Test(arguments: 1 ... 24) func schemeThreePaddingIsUnambiguous(count: Int) throws {
        for payload in [(0 ..< count).map { UInt8($0) ^ 0xC1 }, [UInt8](repeating: 0, count: count - 1) + [0xC1]] {
            let frame = Frame(channel: 5, words: [0x0200_020D], payload: payload)
            var receiver = FrameReceiver(alwaysPadded: false)
            #expect(try receiver.feed(pad(frame.encoded(), always: false)) == [frame])
        }
    }
}

struct SampleTests {
    private let head = Protobuf.int(1, 9) + Protobuf.int(2, 1000)

    @Test func decodesGestureAndMotion() throws {
        let gesture = try Sample(kind: 0x0200_020D, payload: head + Protobuf.int(3, 2) + Protobuf.int(4, 1) + Protobuf.int(5, 9), config: nil)
        let stamp = Stamp(sequence: 9, bandMicros: 1000)
        #expect(gesture == .gesture(BandGesture(stamp: stamp, finger: .index, action: .press, derived: .press)))
        let unnamed = try Sample(kind: 0x0200_020D, payload: head + Protobuf.int(3, 2) + Protobuf.int(4, 99), config: nil)
        guard case .gesture(let g) = unnamed else { throw BandError.disconnected }
        #expect(g.action == .unknown && g.codes == [2, 99, 0])
        let gyro = try Sample(kind: 0x0200_020F, payload: head + Protobuf.bytes(3, [1, 0, 0xFF, 0xFF, 0, 0x80]), config: nil)
        #expect(gyro == .gyro(Motion(stamp: stamp, xyz: SIMD3(1, -1, .min))))
        #expect(try Sample(kind: 0x0200_02FF, payload: [], config: nil) == nil)
    }

    @Test func unpacksEMGBundledWithMotion() throws {
        func part(_ sequence: UInt64, _ data: [UInt8]) -> [UInt8] { Protobuf.int(1, sequence) + Protobuf.int(2, sequence * 10) + Protobuf.bytes(3, data) }
        let payload = Protobuf.int(1, 7) + Protobuf.bytes(2, part(1, (0 ..< 256).map { UInt8($0) }))
            + Protobuf.bytes(3, part(2, [1, 0, 2, 0, 3, 0])) + Protobuf.bytes(4, part(3, [4, 0, 5, 0, 6, 0]))
        let sample = try Sample(kind: 0x0200_0229, payload: payload, config: .supported)
        #expect(sample == .emgMotion(
            EMGBatch(stamp: Stamp(sequence: 1, bandMicros: 10), values: (0 ..< 128).map { UInt16($0 * 2) | UInt16($0 * 2 + 1) << 8 }),
            accelerometer: Motion(stamp: Stamp(sequence: 2, bandMicros: 20), xyz: SIMD3(1, 2, 3)),
            gyro: Motion(stamp: Stamp(sequence: 3, bandMicros: 30), xyz: SIMD3(4, 5, 6))
        ))
    }

    /// Payloads the band sent.
    @Test func decodesUpdates() throws {
        func update(_ sent: String) throws -> Sample? { try Sample(kind: 0x0200_0316, payload: hex(sent), config: nil) }
        #expect(try update("120b0a09084110001d16a5d941") == .battery(Battery(percent: 65, charging: false, celsius: Float(bitPattern: 0x41D9_A516))))
        #expect(try update("0a0408023004") == .deviceState(2))
        #expect(try update("1a050a036f6b0a") == .log("ok"))
        #expect(try update("a2010b0a090a0708e0a80210c951") == .pipelineCounts(inferences: 37984, emgBatches: 10441))
        #expect(try update("3a00") == nil)
    }

    /// A report the band sent.
    @Test func readsTheEnergyCounter() throws {
        let sent = "fa0c4608e50910ad4d1a330a310800105f1a190a0768617074696373120c0a07656e61626c656410bd251802280438ef8dfba990cfbfd75d40004888cc20209bd98ccff2fdef8ed401"
        let report = Protobuf.int(3, 4102) + Protobuf.bytes(4, hex(sent)) + Protobuf.int(5, 9_908_844)
        let sample = try Sample(kind: 0x0200_0316, payload: Protobuf.bytes(10, Protobuf.bytes(1, report)), config: nil)
        guard case .telemetry(let telemetry) = sample else { throw BandError.disconnected }
        #expect(telemetry.bandMicros == 9_908_844 && telemetry.payload == hex(sent))
        #expect(telemetry.energy == EnergyReading(bandMilliseconds: 9901, microjoules: 534_024))
        #expect(Telemetry(kind: 101, bandMicros: 0, payload: hex("1a030a0103")).energy == nil)
    }

    @Test func onlyBrokenEMGIsAnError() throws {
        func message(_ kind: UInt32, _ payload: [UInt8]) throws -> Message { try Message(kind: kind, payload: payload, at: 1, config: .supported) }
        // Broken protobuf, a telemetry report without its body, an unknown update, an unknown stream.
        for (kind, payload) in [(0x0200_0316, [0x0B]), (0x0200_0316, hex("5200")), (0x0200_0316, hex("3a00")), (0x0200_02FF, [1])] as [(UInt32, [UInt8])] {
            #expect(try message(kind, payload) == Message(hostTime: 1, kind: kind, payload: payload, sample: nil))
        }
        #expect(throws: BandError.self) { try message(0x0200_020A, head) }
        #expect(throws: BandError.self) { try message(0x0200_0229, head) }
    }

    @Test func fieldsSurviveEncoding() throws {
        let sent = Protobuf.int(1, 300) + Protobuf.bytes(2, [1]) + Protobuf.bytes(2, []) + [3 << 3 | 5, 1, 2, 3, 4] + [4 << 3 | 1, 1, 2, 3, 4, 5, 6, 7, 8]
        #expect(try Fields(sent).encoded() == sent)
        #expect(try Fields(sent + Protobuf.bytes(6, [7])).removing(6).encoded() == sent)
    }

    @Test func refusesEMGWithoutAKnownLayout() {
        #expect(throws: BandError.self) { try Sample(kind: 0x0200_020A, payload: head + Protobuf.bytes(3, .init(repeating: 0, count: 256)), config: nil) }
    }
}
