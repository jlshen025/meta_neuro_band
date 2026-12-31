import BandKit
import CollectorCore
import SwiftUI

/// Every gesture the band can report; a tile lights up when its gesture is recognized. The steps
/// gestures are made of are folded away.
struct GestureBoardView: View {
    let board: GestureBoard
    var now = ContinuousClock.now
    @State private var showsSteps = false

    private static let fingers = [BandGesture.Finger.index, .middle, .thumb]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                ForEach(Self.fingers, id: \.self) { finger in
                    section(finger.title + (finger == .thumb ? "" : "捏合")) {
                        ForEach(GestureKind.known.filter { $0.finger == finger && !$0.move.isStep }) { tile($0.move.title, board.known[$0]) }
                    }
                }
                DisclosureGroup("底层步骤", isExpanded: $showsSteps) {
                    grid {
                        ForEach(GestureKind.known.filter(\.move.isStep)) { tile($0.finger.title + $0.move.title, board.known[$0]) }
                    }
                    .padding(.top, 6)
                }
                .help("一次单击由按下和松开两步组成，手环会分别上报。")
                if !board.others.isEmpty {
                    section("其他") {
                        ForEach(board.others.indices, id: \.self) { tile(board.others[$0].gesture.title, board.others[$0].entry) }
                    }
                }
            }
            .padding()
        }
    }

    private func section(_ title: String, @ViewBuilder tiles: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.headline)
            grid(tiles)
        }
    }

    private func grid(@ViewBuilder _ tiles: () -> some View) -> some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 92), spacing: 6)], spacing: 6, content: tiles)
    }

    private func tile(_ title: String, _ entry: GestureBoard.Entry?) -> some View {
        let lit = entry.map { now - $0.last < .milliseconds(600) } ?? false
        return HStack {
            Text(title).lineLimit(1).minimumScaleFactor(0.7)
            Spacer(minLength: 2)
            Text("\(entry?.count ?? 0)").monospacedDigit().foregroundStyle(lit ? .white : .secondary)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .foregroundStyle(lit ? .white : entry == nil ? .secondary : .primary)
        .background(lit ? AnyShapeStyle(.green) : AnyShapeStyle(.quaternary.opacity(0.5)), in: .rect(cornerRadius: 6))
    }
}

extension GestureKind.Move {
    var title: String {
        switch self {
        case .press: "按下"
        case .release: "松开"
        case .tap: "单击"
        case .doubleTap: "双击"
        case .hold: "长按"
        case .up: "上滑"
        case .down: "下滑"
        case .left: "左滑"
        case .right: "右滑"
        case .holdRelease: "长按结束"
        }
    }
}

extension BandGesture.Finger {
    var title: String {
        switch self {
        case .thumb: "拇指"
        case .index: "食指"
        case .middle: "中指"
        case .unknown, .notApplicable: ""
        }
    }
}

extension BandGesture {
    /// For events outside the known list: Chinese where we have a word, else the protocol's name or raw codes.
    var title: String {
        let what = switch (action, derived) {
        case (.wake, _): "唤醒"
        case (.unknown, .unknown): "未知 " + codes.map(String.init).joined(separator: "/")
        case (.unknown, _): "\(derived)"
        default: "\(action)"
        }
        return finger.title + what
    }
}
