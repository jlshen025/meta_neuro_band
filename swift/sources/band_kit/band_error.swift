import Foundation

public enum BandError: Error, Equatable, Sendable {
    /// Something outside the known protocol was received, or was about to be sent.
    case protocolViolation(String)
    /// A record failed its MAC; the link can no longer be trusted.
    case authentication
    /// The band rejected our owner proof (with its code), or its own proof did not verify.
    case trust(String, code: UInt16?)
    /// Another host holds the band.
    case busy
    /// The band answered a request with this error result.
    case refused(Operation, result: UInt64)
    /// This Mac holds no owner key for the band; claim it first.
    case notClaimed
    case bluetooth(String)
    case bluetoothOff
    /// The user has not allowed Bluetooth for this app.
    case bluetoothDenied
    /// An owner key could not be read or stored, for example because the user refused.
    case keychain(OSStatus)
    /// The band did not show up: out of range, or off. An hour without motion turns it off; holding its button 1–2 s turns it on.
    case unreachable
    /// Connected, but the band does not answer the login or refuses the channel. If it happens again, only restarting the band
    /// helps: hold its button for about 8 s, let go, then hold it for 1–2 s.
    case unresponsive
    case timeout(String)
    case disconnected
}
