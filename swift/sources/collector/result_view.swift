import CollectorCore
import SwiftUI

/// How a prompted session went, shown when it ends.
struct ResultView: View {
    let result: CollectorModel.SessionResult
    @Environment(\.dismiss) private var dismiss

    private var total: Int { result.tallies.values.reduce(0) { $0 + $1.repetitions } }
    private var missed: Int { result.tallies.values.reduce(0) { $0 + $1.missed } }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("采集完成，识别到 \(total) 次动作", systemImage: "checkmark.circle.fill").font(.title2.bold())
            Grid(alignment: .leading, horizontalSpacing: 24, verticalSpacing: 8) {
                ForEach(Movement.allCases, id: \.self) { movement in
                    let tally = result.tallies[movement] ?? .init()
                    GridRow {
                        Label(movement.title, systemImage: movement.symbol)
                        Text("\(tally.repetitions) 次").monospacedDigit().gridColumnAlignment(.trailing)
                        Text(tally.missed > 0 ? "\(tally.missed) 个提示补做后仍不可用" : "").foregroundStyle(.orange)
                    }
                }
            }
            Text(missed == 0 ? "每个提示都有可用的动作。" : "不可用是指没识别到，或者电极接触不良。这些时段不会用于训练。")
                .foregroundStyle(.secondary)
            HStack {
                Text(result.recording).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                Spacer()
                Button("好") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 460)
    }
}
