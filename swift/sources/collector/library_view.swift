import AppKit
import CollectorCore
import SwiftUI

/// Everything recorded so far, newest first.
struct LibraryView: View {
    let entries: [RecordingEntry]

    var body: some View {
        if entries.isEmpty {
            ContentUnavailableView("还没有录制", systemImage: "tray", description: Text("在「采集」里录制后会出现在这里。"))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            List(entries) { entry in
                HStack(spacing: 16) {
                    Image(systemName: entry.cues > 0 ? "hand.tap" : "waveform").font(.title2).frame(width: 32).foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 8) {
                            Text(entry.started.formatted(.dateTime.month().day().weekday().hour().minute().locale(Locale(identifier: "zh_CN")))).font(.headline)
                            Text(entry.info.note).foregroundStyle(.secondary).lineLimit(1)
                        }
                        Text(facts(entry)).font(.callout).monospacedDigit().foregroundStyle(.secondary)
                    }
                    Spacer()
                    ForEach(problems(entry), id: \.self) { Text($0).font(.callout).foregroundStyle(.orange) }
                    Button("在 Finder 中显示", systemImage: "folder") { NSWorkspace.shared.activateFileViewerSelecting([entry.directory]) }
                        .labelStyle(.iconOnly).buttonStyle(.borderless).help("在 Finder 中显示")
                }
                .padding(.vertical, 5)
            }
        }
    }

    private func facts(_ entry: RecordingEntry) -> String {
        let kind = entry.cues > 0 ? "动作采集，\(entry.cues) 个提示" : "自由录制"
        return [entry.duration.formatted(.time(pattern: .minuteSecond)), kind, entry.info.hand == "left" ? "左手" : "右手", entry.hasMotion ? "EMG + IMU" : "仅 EMG"]
            .joined(separator: " · ")
    }

    private func problems(_ entry: RecordingEntry) -> [String] {
        var out: [String] = []
        if let summary = entry.summary {
            if summary.lossFraction > 0.001 { out.append("丢包 " + summary.lossFraction.formatted(.percent.precision(.fractionLength(1)))) }
        } else { out.append("录制中断") }
        if entry.poorContact > .zero { out.append("接触不良 \(max(1, Int(entry.poorContact / .seconds(1)))) 秒") }
        return out
    }
}
