import BandKit
import CollectorCore
import SwiftUI

struct CollectorView: View {
    @Bindable var model: CollectorModel
    @State var page = Page.recognize
    @State private var calibrating = false
    /// What the user tried to start with poor contact; shows the confirmation.
    @State private var doubtful: Start?

    enum Page { case recognize, capture, library }
    private enum Start { case prompts, free }

    var body: some View {
        VStack(spacing: 0) {
            header.padding(.horizontal).padding(.vertical, 10)
            Divider()
            if page == .capture, !poor.isEmpty, !calibrating {
                Label("\(poorTitle)。请放松手，调整手环，让电极贴紧皮肤。", systemImage: "exclamationmark.triangle.fill")
                    .font(.title3).padding(10).frame(maxWidth: .infinity).foregroundStyle(.white).background(.red)
            }
            if let cue = model.cue {
                CueView(cue: cue, progress: model.snapshot?.cue)
                Divider()
            }
            content.frame(maxWidth: .infinity, maxHeight: .infinity)
            if let message = model.message {
                Divider()
                Label(message, systemImage: model.failed ? "exclamationmark.triangle.fill" : "checkmark.circle")
                    .foregroundStyle(model.failed ? .red : .secondary).lineLimit(2)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal).padding(.vertical, 8)
            }
            if page == .capture, model.phase == .streaming {
                Divider()
                controls.padding()
            }
        }
        .frame(minWidth: 940, minHeight: 640)
        .sheet(isPresented: $calibrating, onDismiss: {
            if page != .capture { Task { await model.setMode(.recognize) } } // calibrating needs the motion stream
        }) { CalibrationView(model: model) }
        .sheet(item: $model.result) { ResultView(result: $0) }
        .confirmationDialog("手环没有戴好", isPresented: Binding(get: { doubtful != nil }, set: { if !$0 { doubtful = nil } }), presenting: doubtful) { start in
            Button("仍然录制") { run(start) }
            Button("先调整手环", role: .cancel) {}
        } message: { _ in Text("\(poorTitle)。接触不良的时段不会用于训练。") }
    }

    // MARK: Header

    private var header: some View {
        HStack(spacing: 20) {
            Picker("页面", selection: Binding(get: { page }, set: open)) {
                Text("识别").tag(Page.recognize)
                Text("采集").tag(Page.capture)
                Text("录制记录").tag(Page.library)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            .disabled(model.recordingSince != nil || model.phase == .connecting)
            .help("识别：只接收手势，省电。采集：同时接收 EMG 和 IMU，可以录制。")
            if page == .capture, let monitor = model.snapshot?.monitor, monitor.received > 0 {
                metric("佩戴", contact == nil ? "检查中" : poor.isEmpty ? "良好" : "接触不良", bad: !poor.isEmpty)
                metric("近 10 秒丢包", stalled ? "数据中断" : monitor.recentLoss.formatted(.percent.precision(.fractionLength(2))),
                       bad: stalled || monitor.recentLoss > 0.01)
            }
            Spacer()
            Button(model.gyroBias == nil ? "校准陀螺仪" : "重新校准", systemImage: "gyroscope") { calibrating = true }
                .disabled(model.recordingSince != nil || model.phase == .connecting)
                .help(model.gyroBias.map { "上次校准：\($0.date.formatted(.dateTime.month().day().hour().minute().locale(Locale(identifier: "zh_CN"))))" } ?? "还没有校准，录制时会用原始读数")
            if model.phase == .streaming {
                if let battery = model.battery {
                    Label("\(battery.percent)%", systemImage: battery.charging == true ? "battery.100percent.bolt" : batterySymbol(battery.percent))
                        .monospacedDigit().foregroundStyle(battery.percent < 20 ? .red : .secondary).help("手环电量")
                }
                Image(systemName: model.verified ? "checkmark.shield" : "exclamationmark.shield")
                    .foregroundStyle(model.verified ? Color.secondary : .orange)
                    .help(model.verified ? "已验证是你的手环，固件 \(model.info?.firmware ?? "")" : "无法验证手环身份，请运行 bandctl pin")
            }
            switch model.phase {
            case .idle: if page == .library { Button("连接", action: connect) }
            case .connecting: ProgressView().controlSize(.small)
            case .streaming: Button("断开") { Task { await model.disconnect() } }
            }
        }
        .frame(minHeight: 36)
    }

    private func batterySymbol(_ percent: Int) -> String {
        "battery.\([0, 25, 50, 75, 100].min { abs($0 - percent) < abs($1 - percent) }!)percent"
    }

    private func metric(_ title: String, _ value: String, bad: Bool) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(value).monospacedDigit().foregroundStyle(bad ? .red : .primary)
        }
    }

    private func open(_ new: Page) {
        page = new
        if new == .library { model.loadLibrary() } else {
            Task {
                await model.setMode(new == .capture ? .capture : .recognize)
                if page == new { page = model.mode == .capture ? .capture : .recognize } // the switch may have failed
            }
        }
    }

    // MARK: Content

    @ViewBuilder private var content: some View {
        if page == .library {
            LibraryView(entries: model.library)
        } else if model.phase != .streaming {
            welcome
        } else if model.battery?.charging == true {
            ContentUnavailableView("手环正在充电", systemImage: "bolt.fill", description: Text("充电时手环不发送数据，请取下充电器并戴好。"))
        } else if page == .recognize {
            GestureBoardView(board: model.snapshot?.gestures ?? GestureBoard()).frame(maxWidth: 640)
        } else if let snapshot = model.snapshot, snapshot.monitor.received > 0 {
            HStack(spacing: 0) {
                VStack(spacing: 4) {
                    WaveformView(monitor: snapshot.monitor, microvoltsPerCount: model.microvoltsPerCount)
                    MotionView(motion: snapshot.motion, bias: model.gyroBias?.value ?? .zero).frame(maxHeight: 90)
                }
                .padding()
                Divider()
                GestureBoardView(board: snapshot.gestures).frame(width: 230)
            }
        } else {
            ContentUnavailableView("正在等待数据", systemImage: "waveform", description: Text("请确认手环已经戴好。"))
        }
    }

    private var welcome: some View {
        VStack(spacing: 16) {
            BandDrawing().frame(height: 150)
            Text(model.phase == .connecting ? "正在连接手环…" : "连接手环").font(.title.bold())
            Text("戴好手环，让它靠近这台 Mac。\n同一时间只有一个程序能连接它；macOS 询问钥匙串权限时，请选择允许。")
                .multilineTextAlignment(.center).foregroundStyle(.secondary)
            Label("手环放着不动约 1 小时会自动关机。按住按钮 1–2 秒，看到白灯慢闪就松手，不要一直按。", systemImage: "power")
                .font(.callout).foregroundStyle(.secondary)
            Button("连接", action: connect).controlSize(.large).buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction).disabled(model.phase == .connecting)
        }
    }

    private func connect() { Task { await model.connect() } }

    // MARK: Capture

    /// nil until a second of EMG has been judged.
    private var contact: [Int]? { model.phase == .streaming ? model.snapshot?.monitor.contact.poor : nil }
    private var poor: [Int] { contact ?? [] }
    private var poorTitle: String { "通道 " + poor.map { "\($0 + 1)" }.joined(separator: "、") + " 接触不良" }
    private var stalled: Bool { (model.snapshot?.silence ?? .zero) > .milliseconds(500) }

    private func start(_ start: Start) { if poor.isEmpty { run(start) } else { doubtful = start } }

    private func run(_ start: Start) {
        Task {
            switch start {
            case .prompts: await model.startPrompts()
            case .free: await model.startRecording()
            }
        }
    }

    private var minutes: String {
        (model.pace.duration(repetitions: model.repetitions) / .seconds(60)).formatted(.number.precision(.fractionLength(0 ... 1)))
    }

    @ViewBuilder private var controls: some View {
        if let since = model.recordingSince {
            HStack(spacing: 12) {
                Image(systemName: "record.circle").foregroundStyle(.red)
                Text(since, style: .timer).monospacedDigit()
                if let summary = model.snapshot?.recording {
                    Text("本次丢包 \(summary.lossFraction.formatted(.percent.precision(.fractionLength(2))))").monospacedDigit().foregroundStyle(.secondary)
                }
                Spacer()
                Button("停止", systemImage: "stop.fill") { Task { await model.stopRecording() } }
                    .tint(.red).buttonStyle(.borderedProminent).keyboardShortcut(.cancelAction).help("按 Esc 也可以停止")
            }
        } else {
            HStack(spacing: 14) {
                TextField("备注，例如佩戴位置", text: $model.note).frame(minWidth: 120, maxWidth: 220)
                Picker("戴在", selection: $model.hand) {
                    Text("左手").tag("left")
                    Text("右手").tag("right")
                }
                .fixedSize()
                Spacer()
                Group {
                    Toggle("提示音", isOn: $model.sounds)
                    Picker("速度", selection: $model.pace) {
                        Text("慢").tag(Pace.slow)
                        Text("中").tag(Pace.medium)
                        Text("快").tag(Pace.fast)
                    }
                    .fixedSize()
                    Stepper("每个动作 \(model.repetitions) 轮", value: $model.repetitions, in: 2 ... 30).fixedSize()
                    Button("动作采集（约 \(minutes) 分钟）", systemImage: "hand.tap") { start(.prompts) }.buttonStyle(.borderedProminent)
                    Button("自由录制", systemImage: "record.circle") { start(.free) }
                }
                .disabled(contact == nil)
            }
        }
    }
}
