import CryptoKit
import Foundation

/// Firmware Meta offers a band. The package is the same for every band and mostly encrypted: docs/protocol.md.
public struct FirmwareOffer: Equatable, Sendable {
    public let build, version, base: String
    public let size: Int
    /// SHA-256, in hex.
    let checksum: String
    /// Short-lived.
    let link: URL

    public var fileName: String { "build_\(build)_\(version).zip" }
}

extension MetaAccount {
    // Hosts, persisted query ids and user agent of Meta AI 295.0.0.37.164, from 896kb/air-gestures-android (MIT).
    private static let hosts = ["ar-genai.graph.meta.com", "ar.graph.meta.com"]
    private static let agent = "Dalvik/2.1.0 (Linux; U; Android 14) [FBAN/StellaForAndroid;FBAV/295.0.0.37.164;FBPN/com.facebook.stella;FBLC/en_US;FBSN/Android]"

    /// Only asks; nothing is installed. serial and build: device info fields 6 and 3.
    public func firmwareOffers(serial: String, build: String) async throws -> [FirmwareOffer] {
        let legacy: [String: Any] = ["topology_fetch_update_info": [[
            "custom_ota_fetch_type": "CERES_USER_INSIGHTS_NO_DEVICE_IDENTITY", "full_update_only": true,
            "device_serial_number": serial, "device_type": "ota.ceres_p1.user", "fw_version": build,
        ] as [String: Any]]]
        let unified: [String: Any] = ["constellation_updates_request_info": [[
            "device_type": "ota.ceres.user", "device_serial": serial, "device_ota_session_id": UUID().uuidString.lowercased(),
            "device_firmware_version": build, "device_feature_list": [String](), "device_artifact_list": [String](),
            "device_firmware_full_update_only": true, "device_firmware_rollout_token": NSNull(), "device_manage_mode": NSNull(),
            "constellation_device_type": NSNull(), "constellation_device_firmware_version": NSNull(), "constellation_device_serial": NSNull(),
            "supports_firmware_manifest_v1": true,
        ] as [String: Any]]]
        var offers: [FirmwareOffer] = []
        for host in Self.hosts {
            for (name, id, request) in [("FetchSystemUpdates", "29744781653741296994778085945", legacy),
                                        ("FetchConstellationUpdates", "155904535318377635033579516369", unified)] {
                let variables = try JSONSerialization.data(withJSONObject: ["fetch_request": request], options: [.sortedKeys, .withoutEscapingSlashes])
                var answer = try await post(URL(string: "https://\(host)/graphql")!, [
                    "method": "post", "pretty": "false", "format": "json", "server_timestamps": "true", "locale": "en_US", "purpose": "fetch",
                    "fb_api_req_friendly_name": name, "client_doc_id": id, "variables": String(decoding: variables, as: UTF8.self),
                ], ["Authorization": "OAuth " + accessToken, "X-FB-Friendly-Name": name, "User-Agent": Self.agent], false)
                let guardPrefix = Data("for (;;);".utf8)
                if answer.starts(with: guardPrefix) { answer = answer.dropFirst(guardPrefix.count) }
                if let offer = Self.offer(in: try Self.object(Data(answer))), !offers.contains(where: { $0.version == offer.version }) { offers.append(offer) }
            }
        }
        return offers
    }

    /// The object that carries a download link, wherever the answer keeps it.
    private static func offer(in node: Any) -> FirmwareOffer? {
        if let list = node as? [Any] { return list.lazy.compactMap(offer).first }
        guard let object = node as? [String: Any] else { return nil }
        guard let link = (object["file_uri"] as? String).flatMap(URL.init), link.scheme == "https" else {
            return object.sorted { $0.key < $1.key }.lazy.compactMap { offer(in: $0.value) }.first
        }
        // These name the file, so no path may pass.
        func plain(_ key: String) -> String { String((object[key].map { "\($0)" } ?? "").filter { $0.isASCII && ($0.isLetter || $0.isNumber || "._-".contains($0)) }) }
        return FirmwareOffer(build: plain("build_number_display_name"), version: plain("target_version"), base: plain("base_version"),
                             size: Int("\(object["file_size"] ?? 0)") ?? 0, checksum: (object["file_checksum"] as? String ?? "").lowercased(), link: link)
    }

    /// Returns the saved file, whose checksum was right.
    public static func download(_ offer: FirmwareOffer, to directory: URL) async throws -> URL {
        var request = URLRequest(url: offer.link, timeoutInterval: 60)
        request.setValue(agent, forHTTPHeaderField: "User-Agent")
        let (data, response) = try await URLSession(configuration: .ephemeral).data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw MetaError("The download failed") }
        return try save(data, offer, to: directory)
    }

    static func save(_ data: Data, _ offer: FirmwareOffer, to directory: URL) throws -> URL {
        guard SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == offer.checksum else { throw MetaError("The download failed its checksum") }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let file = directory.appending(path: offer.fileName)
        try data.write(to: file, options: .atomic)
        return file
    }
}
