import CollectorCore
import SwiftUI

struct CueView: View {
    let cue: CollectorModel.Cue
    var progress: CueProgress?

    var body: some View {
        VStack(spacing: 0) {
            card
            ProgressView(timerInterval: cue.time, countsDown: true, label: EmptyView.init, currentValueLabel: EmptyView.init)
                .progressViewStyle(.linear)
                .tint(cue.step == .act ? .green : .accentColor)
                .opacity(cue.step == .relax ? 0 : 1)
                .id(cue.time)
                .padding(.horizontal)
        }
        .padding(.bottom, 8)
        .background(cue.step == .act ? Color.green.opacity(0.35) : .clear)
    }

    /// While relaxing it already announces the next movement.
    private var movement: Movement { cue.step == .relax ? cue.next ?? cue.movement : cue.movement }

    /// What the band recognized under the lit cue; stays through the pause that follows it.
    @ViewBuilder private var feedback: some View {
        if cue.step != .prepare, let progress, progress.movement == cue.movement {
            if let mistaken = progress.mistaken {
                Label("识别成了\(mistaken.title)", systemImage: "exclamationmark.triangle.fill").font(.title2).foregroundStyle(.orange)
            } else if progress.repetitions > 0 {
                Label("\(progress.repetitions) 次", systemImage: "checkmark.circle.fill").font(.title2).monospacedDigit().foregroundStyle(.green)
            } else if cue.step == .relax {
                Label("没识别到", systemImage: "questionmark.circle").font(.title2).foregroundStyle(.orange)
            }
        }
    }

    private var card: some View {
        HStack(spacing: 20) {
            Image(systemName: movement.symbol).font(.system(size: 52)).frame(width: 80)
            VStack(alignment: .leading, spacing: 4) {
                Text((cue.step == .relax ? cue.next == nil ? "刚才：" : "下一个：" : "") + movement.title).font(.largeTitle.bold())
                Text(movement.detail).foregroundStyle(.secondary)
            }
            Spacer()
            feedback
            Spacer()
            VStack(alignment: .trailing, spacing: 4) {
                Text(cue.step == .prepare ? "准备" : cue.step == .act ? "反复做" : "放松").font(.largeTitle.bold())
                Text("\(cue.index) / \(cue.count)").monospacedDigit().foregroundStyle(.secondary)
            }
        }
        .padding()
        .frame(height: 110)
        .opacity(cue.step == .relax ? 0.45 : 1)
    }
}

extension Movement {
    var title: String {
        switch self {
        case .indexTap: "食指捏合"
        case .middleTap: "中指捏合"
        case .thumbTap: "拇指单击"
        case .thumbUp: "拇指上滑"
        case .thumbDown: "拇指下滑"
        case .thumbLeft: "拇指左滑"
        case .thumbRight: "拇指右滑"
        }
    }

    var detail: String {
        switch self {
        case .indexTap: "拇指和食指轻碰，碰到就松开"
        case .middleTap: "拇指和中指轻碰，碰到就松开"
        case .thumbTap: "手握成松拳、拇指在上，拇指在食指侧面轻点"
        default: "手握成松拳、拇指在上，拇指在食指侧面滑动"
        }
    }

    var symbol: String {
        switch self {
        case .indexTap: "hand.pinch"
        case .middleTap: "hand.pinch.fill"
        case .thumbTap: "hand.tap"
        case .thumbUp: "arrow.up"
        case .thumbDown: "arrow.down"
        case .thumbLeft: "arrow.left"
        case .thumbRight: "arrow.right"
        }
    }
}
