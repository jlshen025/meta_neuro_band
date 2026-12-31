import BandKit
import Foundation

struct Failure: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

/// `command [UUID] [--option value | --flag]…`; options not taken by the command are refused.
struct Arguments {
    let command: String?
    private var positional: [String] = []
    private var options: [String: String] = [:]
    private static let flags: Set<String> = ["raw", "json", "list"]

    private let usual: UUID?

    /// band: stands in when the words name none.
    init(_ words: [String], band: UUID? = nil) throws {
        usual = band
        var words = words[...]
        command = words.popFirst()
        while let word = words.popFirst() {
            guard word.hasPrefix("--") else {
                positional.append(word)
                continue
            }
            let name = String(word.dropFirst(2))
            if Self.flags.contains(name) { options[name] = "" } else {
                guard let value = words.popFirst() else { throw Failure("\(word) needs a value") }
                options[name] = value
            }
        }
    }

    mutating func text(_ name: String) -> String? { options.removeValue(forKey: name) }
    mutating func flag(_ name: String) -> Bool { options.removeValue(forKey: name) != nil }

    mutating func number(_ name: String) throws -> Double? {
        guard let text = text(name) else { return nil }
        guard let value = Double(text), value > 0, value < 1e6 else { throw Failure("--\(name) needs a positive number") }
        return value
    }

    mutating func recording() throws -> URL {
        guard !positional.isEmpty else { throw Failure("Name a recording, such as recordings/emg_…") }
        let directory = URL(filePath: positional.removeFirst(), directoryHint: .isDirectory)
        guard FileManager.default.fileExists(atPath: directory.appending(path: "meta.json").path) else { throw Failure("\(directory.path) is not a recording") }
        return directory
    }

    mutating func namedBand() throws -> UUID? {
        guard !positional.isEmpty else { return nil }
        guard let id = UUID(uuidString: positional.removeFirst()) else { throw Failure("Not a band's UUID; `bandctl scan` lists them") }
        return id
    }

    /// The band named, or the only one this Mac has claimed.
    mutating func band() throws -> UUID {
        if let named = try namedBand() ?? usual { return named }
        let claimed = Identity.claimedBands()
        guard let only = claimed.first, claimed.count == 1 else {
            throw claimed.isEmpty ? BandError.notClaimed : Failure("Several bands are claimed, name one: \(claimed.map(\.uuidString).joined(separator: ", "))")
        }
        return only
    }

    func end() throws {
        if let extra = positional.first ?? options.keys.first.map({ "--" + $0 }) { throw Failure("Unexpected \(extra)") }
    }
}
