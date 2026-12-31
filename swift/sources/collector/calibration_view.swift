import BandKit
import CollectorCore
import SwiftUI

/// Walks the user through measuring the gyro's resting reading.
struct CalibrationView: View {
    @Bindable var model: CollectorModel
    @Environment(\.dismiss) private var dismiss

    private var calibration: GyroCalibration? { model.snapshot?.calibration }

    var body: some View {
        VStack(spacing: 18) {
            Text("陀螺仪校准").font(.title2.bold())
            HStack(spacing: 28) {
                PlacementDrawing(onTable: true)
                PlacementDrawing(onTable: false)
            }
            Text("摘下手环，像左图那样放在桌上，松手等 3 秒。\n朝哪边都行，只要手环和桌子都不动。戴着时手会微微抖动，测不准。")
                .multilineTextAlignment(.center).foregroundStyle(.secondary)
            status.frame(height: 48)
            HStack {
                if model.phase != .streaming {
                    Button("取消", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                    Button("连接手环") { Task { await model.connect() } }
                        .keyboardShortcut(.defaultAction).disabled(model.phase == .connecting)
                } else if calibration?.bias != nil {
                    Button("重新测量") { Task { await model.startCalibration() } }
                    Button("保存") {
                        model.saveCalibration()
                        dismiss()
                    }
                    .keyboardShortcut(.defaultAction)
                } else {
                    Button("取消", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                }
            }
        }
        .padding(28)
        .frame(width: 560)
        .task(id: model.phase) { if model.phase == .streaming { await model.startCalibration() } }
        .onDisappear { Task { await model.endCalibration() } }
    }

    @ViewBuilder private var status: some View {
        if model.phase == .connecting {
            HStack {
                ProgressView().controlSize(.small)
                Text("正在连接手环…").foregroundStyle(.secondary)
            }
        } else if model.phase == .idle {
            if model.failed, let message = model.message {
                Label(message, systemImage: "exclamationmark.triangle").foregroundStyle(.red)
            } else {
                Text("先连接手环，连上后会自动开始测量").foregroundStyle(.secondary)
            }
        } else if model.battery?.charging == true {
            Label("充电时手环不发送数据，请先取下充电器", systemImage: "bolt.fill").foregroundStyle(.orange)
        } else if let bias = calibration?.bias {
            VStack(spacing: 4) {
                Label("测好了，可以戴回手环", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                Text("静止读数 " + Self.text(bias)).font(.caption).monospacedDigit().foregroundStyle(.secondary)
            }
        } else {
            VStack(spacing: 6) {
                ProgressView(value: calibration?.progress ?? 0).frame(width: 260)
                Text(calibration?.moving == true ? "手环还在动，放稳后会自动开始" : "正在测量，请不要碰手环").foregroundStyle(.secondary)
            }
        }
    }

    static func text(_ bias: SIMD3<Double>) -> String {
        let number = FloatingPointFormatStyle<Double>.number.precision(.fractionLength(2))
        return "x \(bias.x.formatted(number))，y \(bias.y.formatted(number))，z \(bias.z.formatted(number)) °/s"
    }
}

/// The band lying on a table (right), or still on the wrist (wrong).
struct PlacementDrawing: View {
    let onTable: Bool

    private static let strap = Color(white: 0.24), skin = Color(red: 0.93, green: 0.76, blue: 0.64)
    private static let wood = Color(red: 0.84, green: 0.68, blue: 0.48), darkWood = Color(red: 0.66, green: 0.49, blue: 0.31)

    var body: some View {
        VStack(spacing: 8) {
            Canvas { context, _ in if onTable { Self.table(context) } else { Self.wrist(context) } }
                .frame(width: 220, height: 160)
                .overlay(alignment: .top) { if onTable { BandDrawing().frame(height: 88).padding(.top, 9) } }
                .background(.quaternary.opacity(0.4), in: .rect(cornerRadius: 10))
            Label(onTable ? "摘下来，放在桌上" : "不要戴在手上", systemImage: onTable ? "checkmark.circle.fill" : "xmark.circle.fill")
                .foregroundStyle(onTable ? .green : .red)
        }
        .accessibilityElement(children: .combine)
    }

    private static func table(_ context: GraphicsContext) {
        for x in [26.0, 182] { context.fill(Path(CGRect(x: x, y: 118, width: 12, height: 36)), with: .color(darkWood)) }
        var top = Path()
        top.addLines([CGPoint(x: 46, y: 56), CGPoint(x: 174, y: 56), CGPoint(x: 210, y: 112), CGPoint(x: 10, y: 112)])
        top.closeSubpath()
        context.fill(top, with: .color(wood))
        context.fill(Path(CGRect(x: 10, y: 112, width: 200, height: 9)), with: .color(darkWood))

        context.fill(Path(ellipseIn: CGRect(x: 66, y: 84, width: 92, height: 17)), with: .color(.black.opacity(0.22)))
    }

    private static func wrist(_ context: GraphicsContext) {
        // A hand reaching right: forearm, palm, thumb and four fingers.
        var hand = Path(CGRect(x: 0, y: 66, width: 112, height: 42))
        hand.addPath(Path(roundedRect: CGRect(x: 98, y: 58, width: 58, height: 58), cornerRadius: 16))
        for (i, length) in [50.0, 58, 54, 42].enumerated() {
            hand.addPath(Path(roundedRect: CGRect(x: 142, y: 59 + Double(i) * 14.3, width: length, height: 12.5), cornerRadius: 6))
        }
        context.fill(hand, with: .color(skin))
        var thumb = Path()
        thumb.move(to: CGPoint(x: 116, y: 68))
        thumb.addLine(to: CGPoint(x: 150, y: 42))
        context.stroke(thumb, with: .color(skin), style: StrokeStyle(lineWidth: 15, lineCap: .round))
        // The strap: its edges curve round the wrist; a tiny light, and the clasp at the far side.
        var band = Path()
        band.move(to: CGPoint(x: 58, y: 64))
        band.addQuadCurve(to: CGPoint(x: 58, y: 110), control: CGPoint(x: 64, y: 87))
        band.addQuadCurve(to: CGPoint(x: 86, y: 110), control: CGPoint(x: 72, y: 115))
        band.addQuadCurve(to: CGPoint(x: 86, y: 64), control: CGPoint(x: 92, y: 87))
        band.addQuadCurve(to: CGPoint(x: 58, y: 64), control: CGPoint(x: 72, y: 59))
        context.fill(band, with: .color(strap))
        var weave = context
        weave.clip(to: band)
        for x in stride(from: 60.0, to: 92, by: 3) {
            var line = Path()
            line.move(to: CGPoint(x: x, y: 58))
            line.addQuadCurve(to: CGPoint(x: x, y: 116), control: CGPoint(x: x + 6, y: 87))
            weave.stroke(line, with: .color(.white.opacity(0.14)), style: StrokeStyle(lineWidth: 1, dash: [1.5, 2]))
        }
        weave.fill(Path(CGRect(x: 56, y: 60, width: 36, height: 7)), with: .color(Color(white: 0.1)))
        context.fill(Path(ellipseIn: CGRect(x: 74, y: 85.5, width: 3, height: 3)), with: .color(.white))
        // Shaking, on both sides of the band.
        for (y, direction) in [(50.0, -1.0), (124, 1)] {
            for ring in 0 ..< 2 {
                var arc = Path()
                let width = 14 + Double(ring) * 8, base = y + direction * Double(ring) * 9
                arc.move(to: CGPoint(x: 72.5 - width, y: base))
                arc.addQuadCurve(to: CGPoint(x: 72.5 + width, y: base), control: CGPoint(x: 72.5, y: base + direction * 10))
                context.stroke(arc, with: .color(.orange), style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
            }
        }
    }
}
