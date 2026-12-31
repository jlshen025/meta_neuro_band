import CollectorCore
import SwiftUI

/// Eight channels on one shared scale, newest on the right; red marks clipping, gaps are lost data.
struct WaveformView: View {
    let monitor: SignalMonitor
    let microvoltsPerCount: Double?

    private var scale: Float {
        let peaks = monitor.traces.joined().compactMap { $0.map { max(-$0.low, $0.high) } }.sorted()
        let typical = peaks.isEmpty ? 0 : peaks[peaks.count * 98 / 100] // one spike must not flatten the rest
        return max(200, typical * 1.2)
    }

    var body: some View {
        let scale = scale, levels = monitor.levels
        VStack(spacing: 4) {
            ForEach(monitor.traces.indices, id: \.self) { channel in
                let clipped = monitor.traces[channel].suffix(128).contains { $0?.clipped == true }
                HStack(spacing: 12) {
                    VStack(alignment: .leading) {
                        Text("通道 \(channel + 1)").font(.callout)
                        let poor = monitor.contact.poor?.contains(channel) == true
                        Text(clipped ? "打满量程" : poor ? "接触不良" : level(levels[channel])).font(.caption).monospacedDigit()
                            .foregroundStyle(clipped || poor ? .red : .secondary)
                    }
                    .frame(width: 76, alignment: .leading)
                    Canvas { context, size in draw(monitor.traces[channel], scale, &context, size) }
                        .background(.quaternary.opacity(0.4), in: .rect(cornerRadius: 4))
                }
            }
        }
    }

    private func level(_ counts: Float) -> String {
        guard let microvoltsPerCount else { return "RMS \(Int(counts))" }
        return "\(Int((Double(counts) * microvoltsPerCount).rounded())) µV"
    }

    private func draw(_ trace: [SignalMonitor.Column?], _ scale: Float, _ context: inout GraphicsContext, _ size: CGSize) {
        let width = size.width / CGFloat(SignalMonitor.columns), start = SignalMonitor.columns - trace.count
        let y = { (value: Float) in size.height / 2 * (1 - CGFloat(max(-1, min(1, value / scale)))) }
        var normal = Path(), clipped = Path()
        for (i, column) in trace.enumerated() {
            guard let column else { continue }
            let top = y(column.high)
            let bar = CGRect(x: CGFloat(start + i) * width, y: top, width: width, height: max(1, y(column.low) - top))
            if column.clipped { clipped.addRect(bar) } else { normal.addRect(bar) }
        }
        context.fill(normal, with: .color(.accentColor))
        context.fill(clipped, with: .color(.red))
    }
}

/// The gyro over the same four seconds as the EMG: x red, y green, z blue. y is the forearm.
struct MotionView: View {
    let motion: MotionMonitor
    let bias: SIMD3<Double>

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading) {
                Text("转动").font(.callout)
                Text("\(Int(speed)) °/s").font(.caption).monospacedDigit().foregroundStyle(.secondary)
            }
            .frame(width: 76, alignment: .leading)
            Canvas { context, size in draw(&context, size) }
                .background(.quaternary.opacity(0.4), in: .rect(cornerRadius: 4))
        }
        .help("手腕转动的角速度：红 x、绿 y（沿前臂）、蓝 z")
    }

    private var speed: Double {
        guard let last = motion.gyro.last else { return 0 }
        let v = last - bias
        return (v * v).sum().squareRoot()
    }

    private func draw(_ context: inout GraphicsContext, _ size: CGSize) {
        let values = motion.gyro.map { $0 - bias }
        let scale = max(30, values.reduce(0) { max($0, $1.max(), -$1.min()) } * 1.1)
        let step = size.width / CGFloat(SignalMonitor.columns), start = SignalMonitor.columns - values.count
        for (axis, color) in [Color.red, .green, .blue].enumerated() {
            var path = Path()
            path.addLines(values.enumerated().map {
                CGPoint(x: CGFloat(start + $0.offset) * step, y: size.height / 2 * (1 - $0.element[axis] / scale))
            })
            context.stroke(path, with: .color(color), lineWidth: 1)
        }
    }
}
