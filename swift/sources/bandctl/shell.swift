import BandKit
import EditLine.readline
import Foundation

/// What Ctrl-C stops: a shell's running command, otherwise the program.
final class Interrupt: @unchecked Sendable {
    static let shared = Interrupt()
    private let lock = NSLock()
    private var action: (@Sendable () -> Void)?

    func stops(_ action: (@Sendable () -> Void)?) { lock.withLock { self.action = action } }
    /// False if there is no command to stop.
    func fire() -> Bool {
        let action = lock.withLock { self.action }
        action?()
        return action != nil
    }
}

/// Left open, a shell would keep the band from the sleep recorder's alarm.
private let idleLimit: Duration = .seconds(600)

/// Runs commands on one connection until `exit`, Ctrl-D or Ctrl-C at the prompt.
func shell(_ id: UUID) async throws {
    let connection = Connection(keeps: true)
    _ = try await connection.open(id)
    note("Connected. Type commands without `bandctl`; Ctrl-C stops one, `exit` or Ctrl-D leaves.")
    setlocale(LC_CTYPE, "")
    while !Task.isCancelled {
        let idle = Task {
            try await Task.sleep(for: idleLimit)
            await connection.release()
        }
        let line = await nextLine()
        idle.cancel()
        _ = await idle.result
        guard let line else { break }
        do {
            let words = try split(line)
            guard let command = words.first else { continue }
            if ["exit", "quit"].contains(command) { break }
            guard command != "shell" else { throw Failure("This is the shell") }
            let work = Task { try await run(words, on: connection, band: id) }
            Interrupt.shared.stops { work.cancel() }
            defer { Interrupt.shared.stops(nil) }
            try await withTaskCancellationHandler { try await work.value } onCancel: { work.cancel() }
        } catch is CancellationError {} catch { note(describe(error)) }
    }
    if isatty(STDIN_FILENO) == 1 { rl_deprep_terminal() } // Ctrl-C leaves the prompt's terminal mode on
    await connection.release()
}

/// nil at the end of the input, or when cancelled.
private func nextLine() async -> String? {
    let lines = AsyncStream<String> { output in
        DispatchQueue.global().async { // blocks until Return
            if let line = readCommand() { output.yield(line) }
            output.finish()
        }
    }
    for await line in lines { return line }
    return nil
}

private func readCommand() -> String? {
    guard isatty(STDIN_FILENO) == 1 else { return readLine() }
    guard let raw = readline("band> ") else {
        note("")
        return nil
    }
    defer { free(raw) }
    if raw.pointee != 0 { add_history(raw) }
    return String(cString: raw)
}

/// Words as a shell splits them: spaces separate, quotes keep them.
private func split(_ line: String) throws -> [String] {
    var words: [String] = [], word: String?, quote: Character?
    for character in line {
        if character == quote { quote = nil } else if quote == nil, character == "\"" || character == "'" {
            (quote, word) = (character, word ?? "")
        } else if quote == nil, character.isWhitespace {
            if let done = word { words.append(done) }
            word = nil
        } else { word = (word ?? "") + String(character) }
    }
    guard quote == nil else { throw Failure("A quote is not closed") }
    return words + (word.map { [$0] } ?? [])
}
