import AppKit
import WebKit

/// Meta's sign-in page. Its custom-scheme callback is caught here, so it never reaches another app, and the web view
/// keeps nothing on disk.
@MainActor
final class LoginWindow: NSObject, WKNavigationDelegate, WKURLSchemeHandler, NSWindowDelegate {
    private var result: Result<URL, MetaError>?

    static func open(_ url: URL) async throws -> URL {
        guard url.scheme == "https", url.host() == "auth.meta.com" else { throw MetaError("Refusing to open a non-Meta sign-in page") }
        return try await LoginWindow().run(url, visible: true)
    }

    /// Returns the callback; throws if the window is closed or the task cancelled.
    func run(_ url: URL, visible: Bool) async throws -> URL {
        let app = NSApplication.shared
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        for scheme in MetaAccount.callbackSchemes { configuration.setURLSchemeHandler(self, forURLScheme: scheme) }
        let frame = NSRect(x: 0, y: 0, width: 520, height: 760), view = WKWebView(frame: frame, configuration: configuration)
        view.navigationDelegate = self
        let window = NSWindow(contentRect: frame, styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.title = "Meta sign-in (bandctl)"
        window.contentView = view
        window.delegate = self
        if visible {
            app.setActivationPolicy(.regular)
            app.mainMenu = Self.editMenu()
            app.finishLaunching()
            window.center()
            window.makeKeyAndOrderFront(nil)
            app.activate(ignoringOtherApps: true)
        }
        defer {
            window.delegate = nil
            window.close()
            if visible { app.setActivationPolicy(.prohibited) }
        }
        view.load(URLRequest(url: url))
        // A command line tool has no running NSApplication, so hand on its events until the page is done.
        // This can stop the main run loop, which ends a process whose entry point is async.
        while result == nil {
            while visible, let event = app.nextEvent(matching: .any, until: nil, inMode: .default, dequeue: true) { app.sendEvent(event) }
            try await Task.sleep(for: .milliseconds(10))
        }
        return try result!.get()
    }

    /// For pasting a password.
    private static func editMenu() -> NSMenu {
        let edit = NSMenu(title: "Edit")
        for (title, action, key) in [("Cut", #selector(NSText.cut(_:)), "x"), ("Copy", #selector(NSText.copy(_:)), "c"),
                                     ("Paste", #selector(NSText.paste(_:)), "v"), ("Select All", #selector(NSText.selectAll(_:)), "a")] {
            edit.addItem(withTitle: title, action: action, keyEquivalent: key)
        }
        let bar = NSMenu()
        bar.addItem(NSMenuItem()) // the application menu
        let item = NSMenuItem()
        item.submenu = edit
        bar.addItem(item)
        return bar
    }

    private func finish(_ new: Result<URL, MetaError>) { result = result ?? new }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        finish(.failure(MetaError("Sign-in window closed")))
        return true
    }

    func webView(_ webView: WKWebView, start task: any WKURLSchemeTask) {
        if let url = task.request.url, url.host() == "frl_login" { finish(.success(url)) } else {
            finish(.failure(MetaError("Unexpected sign-in callback")))
        }
        task.didFailWithError(URLError(.cancelled))
    }

    func webView(_ webView: WKWebView, stop task: any WKURLSchemeTask) {}

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: any Error) {
        if (error as? URLError)?.code == .cancelled { return } // the page went elsewhere first
        finish(.failure(MetaError("Sign-in page failed to load: \(error.localizedDescription)")))
    }
}
