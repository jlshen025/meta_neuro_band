import AppKit
import SwiftUI

@main
struct CollectorApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        Window("EMG 采集", id: "main") { CollectorView(model: delegate.model) }
            .defaultSize(width: 1200, height: 800)
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let model = CollectorModel()

    func applicationDidFinishLaunching(_ notification: Notification) { NSApp.activate() }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    /// Finish the recording and release the band before exiting.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard model.phase != .idle else { return .terminateNow }
        Task {
            // Cutting off a login can leave the band deaf until it is restarted.
            while model.phase == .connecting { try? await Task.sleep(for: .milliseconds(50)) }
            await model.disconnect()
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
}
