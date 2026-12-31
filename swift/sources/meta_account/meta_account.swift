import BandKit
import CryptoKit
import Foundation

public struct MetaError: LocalizedError, Equatable {
    public let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

/// A signed-in Meta account, for the claim and firmware. Endpoints, client identifiers and field names are the ones Meta's own app
/// uses, as documented by callbacked/neural-band-poc (docs/enrollment-flow.md). Tokens never reach logs or errors.
public struct MetaAccount: OwnershipServer, CustomStringConvertible, CustomReflectable {
    /// (url, form fields, headers, as multipart) → the response's JSON.
    typealias Post = @Sendable (URL, [String: String], [String: String], Bool) async throws -> Data

    private enum Client {
        static let frl = "FRL|388177446008673|083800dd7efbbd42eab18c9886d79c18"
        static let ar = "AR|306760944872162|a919421a55a8ea18080ab2f10f57f1be"
        static let hardware = "HW|1312539125771114|98588f106d5d542adbf590619ca071fe"
        static let app = "388177446008673"
    }

    static let callbackSchemes = ["fb-viewapp", "oculus"]

    let accessToken: String
    let post: Post

    public var description: String { "MetaAccount" }
    public var customMirror: Mirror { Mirror(self, children: []) }

    /// Shows Meta's sign-in page in a window.
    public static func signIn() async throws -> MetaAccount { try await signIn(post: send) { try await LoginWindow.open($0) } }

    /// showPage returns the URL that the page calls back.
    static func signIn(post: @escaping Post, showPage: (URL) async throws -> URL) async throws -> MetaAccount {
        let origin = ["Origin": "https://auth.meta.com"]
        var answer = try object(await post(URL(string: "https://meta.graph.meta.com/webview_tokens_query")!,
                                           antiForgery().merging(["access_token": Client.frl]) { $1 }, origin, true))
        let native = try text(answer, "native_sso_token")
        var page = URLComponents(string: "https://auth.meta.com/")!
        page.percentEncodedQuery = String(decoding: form([
            "native_app_id": Client.app, "source_app_id": Client.app, "native_sso_etoken": try text(answer, "native_sso_etoken"),
        ]), as: UTF8.self)
        let blob = try blob(from: try await showPage(page.url!), nativeToken: native)
        answer = try object(await post(URL(string: "https://meta.graph.meta.com/webview_blobs_decrypt")!, antiForgery().merging([
            "blob": blob, "request_token": native, "access_token": Client.frl,
        ]) { $1 }, origin, true))
        answer = try object(await post(URL(string: "https://ar-genai.graph.meta.com/login")!, [
            "frl_access_token": try text(answer, "access_token"), "logging_session_id": UUID().uuidString.lowercased(), "format": "json",
            "device_id": UUID().uuidString.lowercased(), "generate_session_cookies": "1", "generate_analytics_claim": "1", "method": "POST",
        ], ["Authorization": "OAuth " + Client.ar], false))
        return MetaAccount(accessToken: try text(answer, "access_token"), post: post)
    }

    /// Checks that the callback belongs to this sign-in.
    static func blob(from callback: URL, nativeToken: String) throws -> String {
        guard let parts = URLComponents(url: callback, resolvingAgainstBaseURL: false), callbackSchemes.contains(parts.scheme ?? ""),
              parts.host == "frl_login", ["", "/"].contains(parts.path) else { throw MetaError("Unexpected sign-in callback destination") }
        func only(_ name: String) -> String? {
            let values = (parts.queryItems ?? []).filter { $0.name == name }
            return values.count == 1 ? values[0].value : nil
        }
        let expected = SHA256.hash(data: Data(nativeToken.utf8)).map { String(format: "%02x", $0) }.joined().prefix(16)
        guard let token = only("token"), token == expected, let blob = only("blob"), !blob.isEmpty else {
            throw MetaError("The sign-in callback does not match this sign-in")
        }
        return blob
    }

    // MARK: Ownership

    public func requestPairing(_ request: PairingRequest) async throws -> ServerReceipt {
        let extra = try JSONSerialization.data(withJSONObject: [
            "device_nonce": Self.base64(request.nonce), "app_pubkey": Self.base64(request.ownerPoint),
            "secondary_cert": Self.base64(request.secondaryCertificate),
        ], options: [.sortedKeys, .withoutEscapingSlashes])
        let answer = try await own("pair_request", [
            "device_cert": Self.base64(request.certificate), "serial_number": request.serial, "additional_data": String(decoding: extra, as: UTF8.self),
        ])
        return ServerReceipt(receipt: try Self.text(answer, "pending_ownership_receipt"), signature: try Self.signature(answer))
    }

    public func pair(_ pending: PendingReceipt) async throws -> ServerReceipt {
        let answer = try await own("pair", [
            "device_pending_ownership_receipt": pending.receipt, "device_pending_ownership_receipt_signature": Self.base64(pending.signature),
        ])
        let receipt = try Self.text(answer, "final_ownership_receipt")
        return ServerReceipt(receipt: receipt, signature: try Self.signature(answer), bandPoint: try Self.bandPoint(answer, receipt))
    }

    private func own(_ endpoint: String, _ fields: [String: String]) async throws -> [String: Any] {
        try Self.object(await post(URL(string: "https://graph.facebook-hardware.com/" + endpoint)!, fields.merging([
            "access_token": Client.hardware, "user_access_token": accessToken, "user_token_universe": "ar",
            "pair_protocol_version": "3", "method": "post",
        ]) { $1 }, [:], false))
    }

    private static func signature(_ answer: [String: Any]) throws -> [UInt8] {
        guard let raw = Data(base64Encoded: try text(answer, "receipt_signature")) else { throw MetaError("Invalid receipt signature encoding") }
        return Array(raw)
    }

    /// Beside the receipt or inside it.
    private static func bandPoint(_ answer: [String: Any], _ receipt: String) throws -> [UInt8]? {
        let inside = try? JSONSerialization.jsonObject(with: Data(receipt.utf8)) as? [String: Any]
        for source in [answer, inside ?? [:]] {
            guard let value = (source["additional_data"] as? [String: Any])?["device_ec_public_key"] else { continue }
            guard let raw = (value as? String).flatMap({ Data(base64Encoded: $0) }), raw.count == 64 || raw.count == 65 && raw.first == 4 else {
                throw MetaError("The band key from Meta is not a P-256 point")
            }
            return Array(raw.suffix(64))
        }
        return nil
    }

    // MARK: HTTP

    private static func base64(_ bytes: [UInt8]) -> String { Data(bytes).base64EncodedString() }

    private static func antiForgery() -> [String: String] {
        let lsd = "S0." + (0 ..< 6).map { _ in String(Int.random(in: 0 ... 9)) }.joined()
        return ["lsd": lsd, "jazoest": "2\(lsd.utf8.reduce(0) { $0 + Int($1) })"]
    }

    private static func text(_ answer: [String: Any], _ key: String) throws -> String {
        guard let value = answer[key] as? String, !value.isEmpty else { throw MetaError("Meta's response lacks '\(key)'") }
        return value
    }

    static func object(_ data: Data) throws -> [String: Any] {
        guard let answer = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw MetaError("Unexpected response from Meta") }
        if let error = answer["error"] {
            throw MetaError("Meta rejected the request (code \((error as? [String: Any])?["code"].map { "\($0)" } ?? "unknown"))")
        }
        return answer
    }

    static func form(_ fields: [String: String]) -> Data {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        return Data(fields.map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: allowed)!)" }.joined(separator: "&").utf8)
    }

    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? { nil } // it would carry the tokens elsewhere
    }

    private static let send: Post = { url, fields, headers, multipart in
        var request = URLRequest(url: url, timeoutInterval: 30)
        request.httpMethod = "POST"
        for (name, value) in headers.merging(["Accept": "application/json", "User-Agent": "claim-client/1.0"], uniquingKeysWith: { given, _ in given }) {
            request.setValue(value, forHTTPHeaderField: name)
        }
        if multipart {
            let boundary = UUID().uuidString
            request.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
            request.httpBody = Data((fields.map { "--\(boundary)\r\nContent-Disposition: form-data; name=\"\($0.key)\"\r\n\r\n\($0.value)\r\n" }.joined()
                    + "--\(boundary)--\r\n").utf8)
        } else {
            request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            request.httpBody = form(fields)
        }
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }
        let data: Data, response: URLResponse
        do { (data, response) = try await session.data(for: request, delegate: NoRedirects()) } catch let error as URLError {
            throw MetaError("\(url.path): network error \(error.code.rawValue)")
        }
        guard let status = (response as? HTTPURLResponse)?.statusCode, 200 ..< 300 ~= status else {
            throw MetaError("\(url.path): HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)")
        }
        return data
    }
}
