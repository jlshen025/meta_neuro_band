import BandKit
import CryptoKit
import Foundation
@testable import MetaAccount
import Testing

/// Answers by path and remembers what was sent.
private actor FakeMeta {
    private let answers: [String: String]
    private(set) var calls: [(url: URL, fields: [String: String], headers: [String: String], multipart: Bool)] = []

    init(_ answers: [String: String]) { self.answers = answers }

    nonisolated var post: MetaAccount.Post { { try await self.answer($0, $1, $2, $3) } }

    private func answer(_ url: URL, _ fields: [String: String], _ headers: [String: String], _ multipart: Bool) throws -> Data {
        calls.append((url, fields, headers, multipart))
        return Data(try #require(answers[url.path]).utf8)
    }
}

struct MetaAccountTests {
    private func callback(_ native: String) -> String {
        SHA256.hash(data: Data(native.utf8)).map { String(format: "%02x", $0) }.joined().prefix(16).description
    }

    @Test func signsInThroughTheTokenChain() async throws {
        let meta = FakeMeta([
            "/webview_tokens_query": #"{"native_sso_token": "native", "native_sso_etoken": "e+t/k="}"#,
            "/webview_blobs_decrypt": #"{"access_token": "frl-token"}"#, "/login": #"{"access_token": "ar-token", "user_id": 42}"#,
        ])
        let account = try await MetaAccount.signIn(post: meta.post) { page in
            #expect(page.host() == "auth.meta.com" && page.query()?.contains("native_sso_etoken=e%2Bt%2Fk%3D") == true)
            return URL(string: "fb-viewapp://frl_login/?token=\(callback("native"))&blob=B%2BLOB")!
        }
        #expect(account.accessToken == "ar-token" && !"\(account)".contains("ar-token"))
        var dumped = ""
        dump(account, to: &dumped)
        #expect(!dumped.contains("ar-token"))
        let calls = await meta.calls
        #expect(calls.map(\.multipart) == [true, true, false])
        #expect(calls[1].fields["blob"] == "B+LOB" && calls[1].fields["request_token"] == "native")
        #expect(calls[2].fields["frl_access_token"] == "frl-token" && calls[2].headers["Authorization"]?.hasPrefix("OAuth AR|") == true)
    }

    @Test(arguments: ["fb-viewapp://frl_login/?token=wrong&blob=B", "https://frl_login/?token=TOKEN&blob=B", "oculus://elsewhere/?token=TOKEN&blob=B",
                      "oculus://frl_login/?token=TOKEN&token=TOKEN&blob=B", "oculus://frl_login/?token=TOKEN&blob="])
    func refusesForeignCallbacks(url: String) throws {
        let url = try #require(URL(string: url.replacingOccurrences(of: "TOKEN", with: callback("native"))))
        #expect(throws: MetaError.self) { try MetaAccount.blob(from: url, nativeToken: "native") }
    }

    @Test func reportsMetasRefusalWithoutItsText() async {
        let meta = FakeMeta(["/webview_tokens_query": #"{"error": {"code": 190, "message": "secret"}}"#])
        await #expect(throws: MetaError("Meta rejected the request (code 190)")) { _ = try await MetaAccount.signIn(post: meta.post) { $0 } }
    }

    @Test(.timeLimit(.minutes(1))) @MainActor func theWindowCatchesTheCallback() async throws {
        let url = URL(string: "fb-viewapp://frl_login/?token=a&blob=b")!
        #expect(try await LoginWindow().run(url, visible: false) == url)
        await #expect(throws: MetaError.self) { _ = try await LoginWindow.open(URL(string: "https://example.com")!) }
    }

    @Test func listsEachOfferedFirmwareOnce() async throws {
        actor Graph {
            var hosts: Set<String> = []
            func answer(_ url: URL, _ fields: [String: String]) -> Data {
                hosts.insert(url.host()!)
                func offer(_ version: String, _ build: String) -> String {
                    #"{"file_uri": "https://x/f.zip", "target_version": "\#(version)", "base_version": "1", "build_number_display_name": "\#(build)", "file_size": 100, "file_checksum": "AB"}"#
                }
                #expect(fields["variables"]?.contains("SERIAL") == true)
                return Data((fields["fb_api_req_friendly_name"] == "FetchSystemUpdates"
                    ? #"for (;;);{"data": {"fetch": {"response": [\#(offer("1003366292", "64"))]}}}"#
                    : #"{"data": {"list": [{"device_serial": "S", "info": \#(offer("/../1107599527", "75"))}]}}"#).utf8)
            }
        }
        let graph = Graph()
        let account = MetaAccount(accessToken: "t") { url, fields, _, _ in await graph.answer(url, fields) }
        let offers = try await account.firmwareOffers(serial: "SERIAL", build: "770435744")
        #expect(offers.map(\.fileName) == ["build_64_1003366292.zip", "build_75_..1107599527.zip"] && offers[0].checksum == "ab" && offers[0].size == 100)
        #expect(await graph.hosts.count == 2)
        let nothing = MetaAccount(accessToken: "t") { _, _, _, _ in Data(#"{"data": {"nothing": []}}"#.utf8) }
        #expect(try await nothing.firmwareOffers(serial: "S", build: "1").isEmpty)
    }

    @Test func savesOnlyFirmwareWithTheRightChecksum() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString), data = Data("zip".utf8)
        defer { try? FileManager.default.removeItem(at: root) }
        func offer(_ checksum: String) -> FirmwareOffer {
            FirmwareOffer(build: "75", version: "1", base: "1", size: 3, checksum: checksum, link: URL(string: "https://x")!)
        }
        #expect(throws: MetaError.self) { try MetaAccount.save(data, offer("00"), to: root) }
        #expect(!FileManager.default.fileExists(atPath: root.path))
        let right = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        #expect(try Data(contentsOf: MetaAccount.save(data, offer(right), to: root)) == data)
    }
}
