import BandKit
import CollectorCore
import Foundation
import Security
import MetaAccount

let usage = """
usage: bandctl <command> [UUID] [options]      UUID: only needed when this Mac has claimed several bands

  claim                                        make this Mac the band's owner (band in pairing mode, one Meta sign-in)
  forget   UUID                                delete the band's owner key from the Keychain
  shell                                        connect once, then type any of these commands without waiting again;
                                               frees the band after 10 idle minutes
  scan                                         list nearby bands
  info                                         firmware, EMG config and battery
  settings                                     the band's named settings; changes nothing
  pin                                          learn the band's public key, then refuse any other device
  buzz     [--ms 200] [--strength 180]         vibrate
  record   [--seconds N] [--out recordings]    record EMG, motion, gestures and battery until Ctrl-C
           [--hand right] [--note TEXT]
  stream   [--streams emg_motion,gesture]      print messages as JSON Lines until Ctrl-C; --raw adds them as sent
           [--seconds N] [--raw]
  labels   RECORDING [--json]                  a prompted recording: repetitions, conflicts, missed cues
  decode   RECORDING [--raw]                   print a recording's messages as stream does
  firmware [--out firmware] [--list]           download the firmware Meta offers the band; never installs
  check    [--seconds 5]                       hardware check: every stream, a vibration, reconnecting
  keep     [--seconds 60]                      hardware check: stay connected whatever happens to the band
  dial     [--seconds 40]                      hardware check: pinch and turn the wrist, every step clicks
"""

func note(_ text: String) { FileHandle.standardError.write(Data((text + "\n").utf8)) }

/// band: which one, if the command names none and this Mac has claimed several.
func run(_ words: [String], on connection: Connection, band: UUID? = nil) async throws {
    var arguments = try Arguments(words, band: band)
    switch arguments.command {
    case "claim":
        let id = try arguments.namedBand()
        try arguments.end()
        await connection.release()
        try await claim(id)
    case "forget":
        guard let id = try arguments.namedBand() else { throw Failure("Name the band to forget") }
        try arguments.end()
        await connection.release()
        try confirm("Without its owner key the band must be factory reset and claimed again.", word: "forget")
        try Identity.remove(for: id)
        print("Owner key for \(id) removed from the Keychain.")
    case "scan":
        try arguments.end()
        note("Looking for 5 s…")
        let bands = try await BluetoothCentral.shared.scan { print($0.id, $0.name ?? "(no name)", $0.rssi == 0 ? "connected" : "\($0.rssi) dBm") }
        if bands.isEmpty { note("No band found. Hold its button 1–2 s to switch it on.") }
    case "info":
        let id = try arguments.band()
        try arguments.end()
        try await withBand(id, on: connection, info)
    case "settings":
        let id = try arguments.band()
        try arguments.end()
        for s in try await withBand(id, on: connection, { try await $0.namedSettings() }) {
            print("\(s.id)\t\(s.name)\t\(s.value.map { $0.map(String.init).joined(separator: ",") } ?? "-")\t\(s.description)")
        }
    case "pin":
        let id = try arguments.band()
        try arguments.end()
        await connection.release()
        note("Learning the band's public key takes three connections, about 15 s…")
        try await Band.pin(id)
        guard try await withBand(id, on: connection, { $0.verified }) else { throw Failure("The band's key was not verified") }
        print("From now on this Mac only connects if the band proves it holds this key.")
    case "buzz":
        let id = try arguments.band(), milliseconds = try arguments.number("ms") ?? 200, strength = try arguments.number("strength") ?? 180
        try arguments.end()
        guard strength <= 255 else { throw Failure("--strength goes up to 255") }
        try await withBand(id, on: connection) { try await $0.vibrate(milliseconds: Int(milliseconds), strength: UInt8(strength)) }
    case "record":
        let id = try arguments.band(), seconds = try arguments.number("seconds")
        let parent = URL(filePath: arguments.text("out") ?? "recordings", directoryHint: .isDirectory)
        let hand = arguments.text("hand") ?? "right", remark = arguments.text("note") ?? ""
        try arguments.end()
        guard ["left", "right"].contains(hand) else { throw Failure("--hand is left or right") }
        try await withBand(id, on: connection) { try await record($0, seconds, in: parent, RecordingInfo($0, hand: hand, note: remark)) }
    case "stream":
        let id = try arguments.band(), seconds = try arguments.number("seconds"), raw = arguments.flag("raw")
        let streams = try streams(named: arguments.text("streams") ?? "emg_motion,gesture")
        try arguments.end()
        try await withBand(id, on: connection) { band in
            let messages = await band.messages()
            try await band.setStreams(streams)
            note("Waiting for data; sensors take about 2 s to start. Ctrl-C to stop")
            try await limited(to: seconds) {
                for try await message in messages { try FileHandle.standardOutput.write(contentsOf: MessageLine(message, raw: raw).encoded()) }
            }
        }
    case "labels":
        let recording = try arguments.recording(), json = arguments.flag("json")
        try arguments.end()
        let labels = Labels(RecordedEvent.all(in: recording))
        if json { try FileHandle.standardOutput.write(contentsOf: labels.jsonLines()) } else { print(labels.summary) }
    case "decode":
        let recording = try arguments.recording(), raw = arguments.flag("raw")
        try arguments.end()
        for message in try Message.all(in: recording) { try FileHandle.standardOutput.write(contentsOf: MessageLine(message, raw: raw).encoded()) }
    case "firmware":
        let id = try arguments.band(), directory = URL(filePath: arguments.text("out") ?? "firmware", directoryHint: .isDirectory)
        let listOnly = arguments.flag("list")
        try arguments.end()
        try await firmware(id, on: connection, to: listOnly ? nil : directory)
    case "check":
        let id = try arguments.band(), seconds = try arguments.number("seconds") ?? 5
        try arguments.end()
        await connection.release()
        try await check(id, seconds)
    case "keep":
        let id = try arguments.band(), seconds = try arguments.number("seconds") ?? 60
        try arguments.end()
        await connection.release()
        await keep(id, seconds)
    case "dial":
        let id = try arguments.band(), seconds = try arguments.number("seconds") ?? 40
        try arguments.end()
        await connection.release()
        await dial(id, seconds)
    case "shell":
        let id = try arguments.band()
        try arguments.end()
        try await shell(id)
    case nil, "help", "--help", "-h": print(usage)
    case let other?: throw Failure("Unknown command \(other)\n\n\(usage)")
    }
}

/// Runs work that ends when cancelled; nil: until Ctrl-C.
func limited(to seconds: Double?, _ work: @escaping @Sendable () async throws -> Void) async throws {
    try await withThrowingTaskGroup(of: Void.self) { group in
        group.addTask(operation: work)
        if let seconds { group.addTask { try? await Task.sleep(for: .seconds(seconds)) } }
        defer { group.cancelAll() }
        try await group.next()
    }
}

func streams(named names: String) throws -> StreamSet {
    var streams: StreamSet = []
    for name in names.split(separator: ",") {
        guard let stream = MessageLine.streams.first(where: { $0.key == name })?.value else {
            throw Failure("Unknown stream \(name). Known: \(MessageLine.streams.map(\.key).joined(separator: ", "))")
        }
        streams.formUnion(stream)
    }
    let motion: StreamSet = [.accelerometer, .gyro, .orientation, .emgMotion, .csa]
    if !streams.isDisjoint(with: motion), streams.isDisjoint(with: [.emg, .gestures, .scores]) {
        note("Adding gesture: without it the band does not power these sensors.")
        streams.insert(.gestures)
    }
    return streams
}

private func confirm(_ text: String, word: String) throws {
    note("\(text)\nType '\(word)' to continue:")
    signal(SIGINT, SIG_DFL) // nothing is connected yet, and reading a line cannot be cancelled
    defer { signal(SIGINT, SIG_IGN) }
    guard readLine()?.trimmingCharacters(in: .whitespaces) == word else { throw Failure("Cancelled") }
}

/// Everything that can fail without the band comes first: once it is reset there is no way back to its old owner.
private func claim(_ named: UUID?) async throws {
    try confirm("""
    Claiming makes this Mac the band's only owner. The band is unlinked from Meta glasses and the
    Meta AI app until it is factory reset and set up there again.
    You sign in once on Meta's own page; the password goes only to Meta. Meta's account terms may
    not cover unofficial clients. Afterwards connections need neither Meta nor the internet.
    Leave the band alone until you are asked to reset it.
    """, word: "claim")
    try Identity.checkStorage()
    _ = try await BluetoothCentral.shared.scan(for: .zero) // asks for the permission
    note("Opening Meta sign-in…")
    let account = try await MetaAccount.signIn()
    try confirm("""
    Signed in. Now factory reset the band: hold its button about 16 s. Then hold it 3 s, until it flashes.
    """, word: "ready")
    let bands = try await BluetoothCentral.shared.scan(for: .seconds(8))
    try Task.checkCancellation()
    let nearby = bands.map { "\($0.id) \($0.name ?? "(no name)") \($0.rssi) dBm" }.joined(separator: "\n")
    guard let id = named ?? (bands.count == 1 ? bands[0].id : nil) else {
        throw bands.isEmpty ? BandError.unreachable : Failure("Several bands are near, name one:\n\(nearby)")
    }
    guard bands.contains(where: { $0.id == id }) else { throw Failure("That band is not near. Found:\n\(nearby)") }
    note("Claiming \(id)… (up to a minute; macOS may ask to pair)")
    let band: Band
    do { band = try await Band.claim(id, server: account) } catch {
        note("If the connection broke near the end, the band may have accepted all the same: try `bandctl info \(id)`.")
        throw error
    }
    try? await band.vibrate(milliseconds: 300, strength: 200)
    await band.close()
    print("Claimed \(id). Its owner key is in the login Keychain.")
    if !band.verified {
        note("Learning the band's public key…")
        try await Band.pin(id)
    }
    for other in Identity.claimedBands() where other != id {
        note("There is also a key for \(other). If that is the same band before its reset: bandctl forget \(other)")
    }
}

private func firmware(_ id: UUID, on connection: Connection, to directory: URL?) async throws {
    let (serial, build) = try await withBand(id, on: connection) { (String(decoding: try $0.deviceInfo.bytes(6), as: UTF8.self), $0.info.build) }
    note("The band runs build \(build). Opening Meta sign-in…")
    let offers = try await MetaAccount.signIn().firmwareOffers(serial: serial, build: build)
    if offers.isEmpty { print("Meta offers no firmware for this band.") }
    for offer in offers {
        print("build \(offer.build), version \(offer.version), from \(offer.base), \(offer.size) bytes")
        if let directory { print("  saved \(try await MetaAccount.download(offer, to: directory).path)") }
    }
}

private func info(_ band: Band) async throws {
    for (number, name) in [(2, "firmware"), (3, "build"), (4, "hardware"), (5, "model in use"), (10, "models"), (15, "input protocol")] {
        let values = (band.deviceInfo.values[number] ?? []).map { value in
            switch value {
            case .varint(let number): String(number)
            case .bytes(let raw), .fixed32(let raw), .fixed64(let raw): String(bytes: raw, encoding: .utf8) ?? "\(raw)"
            }
        }
        if values.contains(where: { !$0.isEmpty }) { print("\(name): \(values.joined(separator: ", "))") }
    }
    if let emg = band.emgConfig {
        print("emg: \(emg.rate) Hz, \(emg.channels) channels, \(emg.bits) bits, \(emg.microvoltsPerCount.map { String(format: "%.4f", $0) } ?? "unknown") µV per count")
    }
    let battery = try await band.battery()
    print("battery: \(battery.percent)%\(battery.charging == true ? ", charging" : "")\(battery.celsius.map { String(format: ", %.1f °C", $0) } ?? "")")
    print("band key verified: \(band.verified ? "yes" : "no; run `bandctl pin`")")
}

private func record(_ band: Band, _ seconds: Double?, in parent: URL, _ info: RecordingInfo) async throws {
    let engine = CaptureEngine(), messages = await band.messages()
    try await band.setStreams(.recording)
    try await engine.startRecording(in: parent, info: info)
    note("Waiting for signal, about 2 s…")
    var failure: (any Error)?
    do {
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask { try await engine.consume(messages) }
            group.addTask {
                // The band checks that it is worn first, so the signal takes about 2 s.
                let start = ContinuousClock.now
                while await engine.snapshot().recording?.received == 0 {
                    guard .now - start < .seconds(15) else { throw Failure("No signal: wear the band, and take it off the charger") }
                    try await Task.sleep(for: .milliseconds(50))
                }
                note("recording \(info.hand) hand, " + (seconds.map { "\($0.formatted()) s, " } ?? "") + "Ctrl-C to stop")
                try await Task.sleep(for: .seconds(seconds ?? 1e9))
            }
            defer { group.cancelAll() }
            try await group.next()
        }
    } catch is CancellationError {} catch { failure = error }
    // Whatever went wrong, the EMG that has arrived is kept.
    if let (directory, summary) = try await engine.stopRecording() {
        if summary.received == 0 { try FileManager.default.removeItem(at: directory) } // made just now, and without EMG
        else { print("\(directory.path): \(summary.received) batches, \(summary.missing) missing (\(String(format: "%.2f", summary.lossFraction * 100))%)") }
    }
    if let failure { throw failure }
}

func describe(_ error: any Error) -> String {
    switch error {
    case BandError.notClaimed: "This Mac has not claimed the band: bandctl claim"
    case BandError.unreachable: "The band did not show up: bring it near, or hold its button 1–2 s to switch it on"
    case BandError.unresponsive: "The band does not answer: hold its button about 8 s, let go, then hold it 1–2 s"
    case BandError.busy: "Another program holds the band"
    case BandError.bluetoothOff: "Bluetooth is off"
    case BandError.bluetoothDenied: "Bluetooth is not allowed for this terminal: System Settings › Privacy & Security › Bluetooth"
    case BandError.keychain(let status):
        """
        The Keychain said: \(SecCopyErrorMessageString(status, nil) as String? ?? "code \(status)")
        New keys go to the default Keychain. If `security default-keychain` does not name login.keychain-db, repair it:
        security default-keychain -s login.keychain-db
        """
    case let error as any LocalizedError: error.errorDescription ?? "\(error)"
    default: "\(error)"
    }
}
