@preconcurrency import CoreBluetooth
import Foundation

public struct DiscoveredBand: Identifiable, Equatable, Sendable {
    /// CoreBluetooth's identifier for this band on this Mac; also names its owner key in the Keychain.
    public let id: UUID
    public let name: String?
    /// dBm; 0 if macOS is connected to the band already.
    public let rssi: Int
}

/// CoreBluetooth access. An app using it needs NSBluetoothAlwaysUsageDescription in its Info.plist.
/// All state is confined to `queue`, which also serves the delegate callbacks and L2CAP streams.
public final class BluetoothCentral: NSObject, @unchecked Sendable {
    public static let shared = BluetoothCentral()

    private static let service = CBUUID(string: "FEB8")
    private static let psm = CBUUID(string: "2D41DA7C-82B6-42AA-B34E-E2E01DF8CC1A")
    private static let claimedService = CBUUID(string: "FD5F") // a claimed band may advertise without a name

    private struct Opening {
        let peripheral: CBPeripheral
        let continuation: CheckedContinuation<any BandLink, any Error>
    }

    private let queue = DispatchQueue(label: "BandKit.bluetooth")
    private lazy var manager = CBCentralManager(delegate: self, queue: queue) // created on first use: it triggers the permission prompt
    private var powerWaiters: [CheckedContinuation<Void, any Error>] = []
    private var found: [UUID: DiscoveredBand] = [:]
    private var unreported: Set<UUID> = [], onFound: (@Sendable (DiscoveredBand) -> Void)?
    private var opening: Opening?
    private var link: L2CAPLink?
    /// Being disconnected. The next connection waits, or it would take this one's late disconnect for its own.
    private var leaving: CBPeripheral?

    /// Bands seen within the duration, plus those macOS already holds a connection to; strongest first.
    /// `onFound` gets each once, as soon as its name is known, on a queue of this class.
    public func scan(for duration: Duration = .seconds(5), onFound: (@Sendable (DiscoveredBand) -> Void)? = nil) async throws -> [DiscoveredBand] {
        try await powerOn()
        queue.async { [self] in
            (found, unreported, self.onFound) = ([:], [], onFound)
            for p in manager.retrieveConnectedPeripherals(withServices: [Self.service]) { // these do not advertise
                note(DiscoveredBand(id: p.identifier, name: p.name, rssi: 0))
            }
            manager.scanForPeripherals(withServices: nil)
        }
        try? await Task.sleep(for: duration)
        return await withCheckedContinuation { continuation in
            queue.async { [self] in
                manager.stopScan()
                for id in unreported { found[id].map { onFound?($0) } }
                self.onFound = nil
                continuation.resume(returning: found.values.sorted { $0.rssi > $1.rssi })
            }
        }
    }

    /// Connects, reads the L2CAP port and opens the channel. The first time, macOS asks the user to pair.
    func open(_ id: UUID, timeout: Duration = .seconds(30)) async throws -> any BandLink {
        try await powerOn()
        let timer = Task { [self] in
            guard (try? await Task.sleep(for: timeout)) != nil else { return }
            queue.async { self.failOpening(id, .unreachable) }
        }
        defer { timer.cancel() }
        return try await withTaskCancellationHandler {
            try await connect(id)
        } onCancel: {
            queue.async {
                // From here on the band may be starting a login, which must not be cut off.
                guard self.opening?.peripheral.state != .connected else { return }
                self.failOpening(id, .disconnected)
            }
        }
    }

    private func connect(_ id: UUID) async throws -> any BandLink {
        try await withCheckedThrowingContinuation { continuation in
            let cancelled = Task.isCancelled
            queue.async { [self] in
                guard !cancelled else { return continuation.resume(throwing: CancellationError()) }
                guard opening == nil, link == nil else { return continuation.resume(throwing: BandError.busy) }
                guard let peripheral = manager.retrievePeripherals(withIdentifiers: [id]).first else {
                    return continuation.resume(throwing: BandError.bluetooth("This Mac has never seen that band; scan first"))
                }
                opening = Opening(peripheral: peripheral, continuation: continuation)
                peripheral.delegate = self
                if leaving == nil { manager.connect(peripheral) }
            }
        }
    }

    private func powerOn() async throws {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { [self] in
                powerWaiters.append(continuation)
                settlePower(manager.state)
            }
        }
    }

    private func settlePower(_ state: CBManagerState) {
        let result: Result<Void, any Error>
        switch state {
        case .unknown, .resetting: return
        case .poweredOn: result = .success(())
        case .unauthorized: result = .failure(BandError.bluetoothDenied)
        case .poweredOff: result = .failure(BandError.bluetoothOff)
        default: result = .failure(BandError.bluetooth("Bluetooth is unavailable"))
        }
        powerWaiters.forEach { $0.resume(with: result) }
        powerWaiters = []
    }

    /// After a factory reset the band no longer knows this Mac, but macOS still remembers the band.
    private static func stalePairing(_ error: (any Error)?) -> BandError? {
        guard (error as? CBError)?.code == .peerRemovedPairingInformation else { return nil }
        return .bluetooth("The band has forgotten its pairing with this Mac: remove it in System Settings › Bluetooth, then try again")
    }

    private func failOpening(_ id: UUID, _ error: BandError) {
        guard let current = opening, current.peripheral.identifier == id else { return }
        opening = nil
        drop(current.peripheral)
        current.continuation.resume(throwing: error)
    }

    fileprivate func release(_ closed: L2CAPLink) {
        queue.async { [self] in
            closed.shutDown(nil)
            guard link === closed else { return }
            link = nil
            drop(closed.peripheral)
        }
    }

    private func drop(_ peripheral: CBPeripheral) {
        // A connection that was never made ends without a callback.
        leaving = peripheral.state == .connected || peripheral.state == .disconnecting ? peripheral : nil
        manager.cancelPeripheralConnection(peripheral)
    }
}

extension BluetoothCentral: CBCentralManagerDelegate {
    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        settlePower(central.state)
        if central.state != .poweredOn {
            link?.shutDown(.disconnected)
            (link, leaving) = (nil, nil)
            if let id = opening?.peripheral.identifier { failOpening(id, .disconnected) }
        }
    }

    public func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                               advertisementData: [String: Any], rssi: NSNumber) {
        let name = advertisementData[CBAdvertisementDataLocalNameKey] as? String ?? peripheral.name
        let services = advertisementData[CBAdvertisementDataServiceUUIDsKey] as? [CBUUID] ?? []
        let maker = advertisementData[CBAdvertisementDataManufacturerDataKey] as? Data ?? Data()
        guard name?.hasPrefix("Meta Band") == true || services.contains(Self.claimedService) || maker.starts(with: [0xAB, 0x01])
        else { return }
        note(DiscoveredBand(id: peripheral.identifier, name: name, rssi: rssi.intValue))
    }

    private func note(_ band: DiscoveredBand) {
        let isNew = found.updateValue(band, forKey: band.id) == nil
        if band.name == nil { if isNew { unreported.insert(band.id) } } else if isNew || unreported.remove(band.id) != nil { onFound?(band) }
    }

    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        peripheral.discoverServices([Self.service])
    }

    public func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: (any Error)?) {
        failOpening(peripheral.identifier, Self.stalePairing(error) ?? .bluetooth("Connection failed: \(error?.localizedDescription ?? "unknown")"))
    }

    public func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: (any Error)?) {
        if leaving?.identifier == peripheral.identifier {
            leaving = nil
            if let opening { manager.connect(opening.peripheral) }
            return
        }
        failOpening(peripheral.identifier, Self.stalePairing(error) ?? .disconnected)
        guard let link, link.peripheral.identifier == peripheral.identifier else { return }
        link.shutDown(.disconnected)
        self.link = nil
    }
}

extension BluetoothCentral: CBPeripheralDelegate {
    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: (any Error)?) {
        guard let service = peripheral.services?.first(where: { $0.uuid == Self.service }) else {
            return failOpening(peripheral.identifier, .bluetooth("The band has no input service"))
        }
        peripheral.discoverCharacteristics([Self.psm], for: service)
    }

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: (any Error)?) {
        guard let characteristic = service.characteristics?.first(where: { $0.uuid == Self.psm }) else {
            return failOpening(peripheral.identifier, .bluetooth("The band has no L2CAP port"))
        }
        peripheral.readValue(for: characteristic) // may start macOS pairing
    }

    public func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: (any Error)?) {
        guard error == nil, let value = characteristic.value, value.count >= 2 else {
            return failOpening(peripheral.identifier, Self.stalePairing(error) ?? .bluetooth("Could not read the L2CAP port; was pairing refused?"))
        }
        peripheral.openL2CAPChannel(CBL2CAPPSM(littleEndianBytes: value.prefix(2)))
    }

    public func peripheral(_ peripheral: CBPeripheral, didOpen channel: CBL2CAPChannel?, error: (any Error)?) {
        guard let channel else { // what a band does after ignoring several logins
            return failOpening(peripheral.identifier, .unresponsive)
        }
        guard let current = opening, current.peripheral.identifier == peripheral.identifier else { return }
        opening = nil
        let link = L2CAPLink(channel: channel, peripheral: peripheral, queue: queue) { [weak self] in self?.release($0) }
        self.link = link
        current.continuation.resume(returning: link)
    }
}

/// The band's byte stream. Mutable state is confined to `queue`.
private final class L2CAPLink: NSObject, BandLink, StreamDelegate, @unchecked Sendable {
    let incoming: AsyncThrowingStream<[UInt8], any Error>
    let peripheral: CBPeripheral

    private let channel: CBL2CAPChannel // keeps the streams alive
    private let input: InputStream, output: OutputStream
    private let queue: DispatchQueue
    private let release: (L2CAPLink) -> Void
    private let received: AsyncThrowingStream<[UInt8], any Error>.Continuation
    private var outbox: [UInt8] = []
    private var buffer = [UInt8](repeating: 0, count: 65536)
    private var closed = false

    init(channel: CBL2CAPChannel, peripheral: CBPeripheral, queue: DispatchQueue, release: @escaping (L2CAPLink) -> Void) {
        (self.channel, self.peripheral, self.queue, self.release) = (channel, peripheral, queue, release)
        (input, output) = (channel.inputStream, channel.outputStream)
        (incoming, received) = AsyncThrowingStream.makeStream()
        super.init()
        input.delegate = self
        output.delegate = self
        CFReadStreamSetDispatchQueue(input, queue)
        CFWriteStreamSetDispatchQueue(output, queue)
        input.open()
        output.open()
    }

    func send(_ data: [UInt8]) {
        queue.async { [self] in
            outbox += data
            flush()
        }
    }

    func close() { release(self) }

    func shutDown(_ error: BandError?) {
        guard !closed else { return }
        closed = true
        for stream in [input, output] as [Stream] {
            stream.delegate = nil
            stream.close()
        }
        received.finish(throwing: error)
    }

    func stream(_ stream: Stream, handle event: Stream.Event) {
        guard !closed else { return }
        switch event {
        case .hasBytesAvailable:
            while !closed, input.hasBytesAvailable {
                let count = input.read(&buffer, maxLength: buffer.count)
                guard count > 0 else { break }
                received.yield(Array(buffer[..<count]))
            }
        case .hasSpaceAvailable: flush()
        case .errorOccurred: shutDown(.bluetooth("L2CAP stream error: \(stream.streamError?.localizedDescription ?? "unknown")"))
        case .endEncountered: shutDown(.disconnected)
        default: break
        }
    }

    private func flush() {
        while !closed, !outbox.isEmpty, output.hasSpaceAvailable {
            let count = output.write(outbox, maxLength: outbox.count)
            guard count > 0 else { return }
            outbox.removeFirst(count)
        }
    }
}
