import SwiftUI

/// The Neural Band standing on its strap: thick at the top where the electronics are, electrodes inside, clasp on the right.
struct BandDrawing: View {
    var body: some View {
        Canvas { context, size in
            var context = context
            let scale = min(size.width / 200, size.height / 184)
            context.translateBy(x: (size.width - 200 * scale) / 2, y: (size.height - 184 * scale) / 2)
            context.scaleBy(x: scale, y: scale)
            context.drawLayer { Self.draw(&$0) }
        }
        .aspectRatio(200 / 184, contentMode: .fit)
        .accessibilityHidden(true)
    }

    private static let outer = CGRect(x: 10, y: 22, width: 180, height: 158), hole = CGRect(x: 25, y: 50, width: 150, height: 118)
    private static let depth = 18.0 // how far the strap reaches back, seen from slightly above

    private static func draw(_ context: inout GraphicsContext) {
        // The outside of the strap, front to back.
        var strap = Path()
        for step in 0 ... 9 { strap.addPath(Path(ellipseIn: outer.offsetBy(dx: 0, dy: -depth * Double(step) / 9))) }
        context.fill(strap, with: .linearGradient(
            Gradient(colors: [Color(red: 0.55, green: 0.43, blue: 0.36), Color(white: 0.27), Color(white: 0.17)]),
            startPoint: CGPoint(x: 100, y: 4), endPoint: CGPoint(x: 100, y: 95)))
        // The weave, on the part that faces up.
        var weave = context
        weave.clip(to: strap)
        for row in 1 ... 5 {
            weave.stroke(Path(ellipseIn: outer.offsetBy(dx: 0, dy: -depth * Double(row) / 6)), with: .color(.white.opacity(0.13)),
                         style: StrokeStyle(lineWidth: 1.4, dash: [1.6, 2.2], dashPhase: Double(row % 2) * 1.9))
        }
        // The near edge.
        context.fill(Path(ellipseIn: outer), with: .color(Color(white: 0.27)))
        context.stroke(Path(ellipseIn: outer.insetBy(dx: 1, dy: 1)), with: .color(Color(white: 0.52)), lineWidth: 1.5)

        // The inside, then the opening behind it.
        context.fill(Path(ellipseIn: hole), with: .linearGradient(Gradient(colors: [Color(white: 0.12), Color(white: 0.33)]),
                                                                  startPoint: CGPoint(x: 100, y: 110), endPoint: CGPoint(x: 100, y: 168)))
        var opening = context
        opening.clip(to: Path(ellipseIn: hole))
        opening.blendMode = .destinationOut
        opening.fill(Path(ellipseIn: hole.offsetBy(dx: 0, dy: -depth)), with: .color(.black))

        // Electrodes, in pairs along the bottom.
        for angle in [28.0, 41, 64, 77, 103, 116, 139, 152] {
            let a = angle * .pi / 180
            let near = CGPoint(x: hole.midX + 73 * cos(a), y: hole.midY + 56 * sin(a) - 3), far = CGPoint(x: near.x - 3 * cos(a), y: near.y - 11)
            var bar = Path()
            bar.move(to: near)
            bar.addLine(to: far)
            context.stroke(bar, with: .color(Color(white: 0.5)), style: StrokeStyle(lineWidth: 7.5, lineCap: .round))
            context.stroke(bar, with: .color(Color(white: 0.86)), style: StrokeStyle(lineWidth: 5, lineCap: .round))
        }

        // The electronics bulge into the opening at the top.
        var pod = Path()
        pod.move(to: CGPoint(x: 48, y: 65))
        pod.addQuadCurve(to: CGPoint(x: 152, y: 65), control: CGPoint(x: 100, y: 34))
        pod.addQuadCurve(to: CGPoint(x: 48, y: 65), control: CGPoint(x: 100, y: 82))
        context.fill(pod, with: .color(Color(white: 0.13)))
        context.fill(Path(ellipseIn: CGRect(x: 76, y: 60, width: 48, height: 11)), with: .color(Color(white: 0.72)))
        context.fill(Path(ellipseIn: CGRect(x: 80, y: 61.5, width: 40, height: 7)), with: .color(Color(white: 0.5)))

        // The clasp.
        var clasp = context
        clasp.translateBy(x: 184, y: 78)
        clasp.rotate(by: .degrees(-10))
        clasp.fill(Path(roundedRect: CGRect(x: -7, y: -17, width: 14, height: 34), cornerRadius: 4), with: .color(Color(white: 0.1)))
        clasp.stroke(Path(roundedRect: CGRect(x: -6, y: -16, width: 12, height: 32), cornerRadius: 3.5), with: .color(Color(white: 0.5)), lineWidth: 1.5)
    }
}
