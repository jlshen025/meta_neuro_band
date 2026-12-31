// The command line for a claimed band; `bandctl help` lists the commands.
import Foundation

setlinebuf(stdout)
let work = Task {
    do { try await run(Array(CommandLine.arguments.dropFirst()), on: Connection()) } catch is CancellationError { exit(130) } catch {
        note("bandctl: \(describe(error))")
        exit(1)
    }
    exit(0)
}
// A signal ends the work in order, which finishes a login and releases the band.
let signals = [SIGINT, SIGTERM, SIGHUP].map { number in
    signal(number, SIG_IGN)
    let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
    source.setEventHandler { if number != SIGINT || !Interrupt.shared.fire() { work.cancel() } }
    source.resume()
    return source
}
// Not `await`: that ends the process when the run loop stops, which handling a window's events can cause.
while true { CFRunLoopRun() }
