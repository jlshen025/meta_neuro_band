import CryptoKit
import Foundation

/// The public keys that could have made this signature: two, of which one is the signer. Two signatures
/// over different digests single it out. Not constant time; use on public values only.
func signerCandidates(signature: [UInt8], digest: SHA256Digest) -> Set<Data> {
    guard signature.count == 64, let proof = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return [] }
    let p = P256Curve.field, n = P256Curve.order
    let r = PrimeField.number(signature[..<32]), s = PrimeField.number(signature[32...]), z = PrimeField.number(Array(digest)[...])
    // The signer's one-time point R has x = r. Its y is one of two, hence two keys: (s·R − z·G) / r.
    let x = p.enter(r)
    guard let y = p.squareRoot(p.add(p.multiply(p.subtract(p.multiply(x, x), P256Curve.three), x), P256Curve.b)) else { return [] }
    let inverse = n.inverse(n.enter(r))
    let sR = P256Curve.multiply(n.leave(n.multiply(n.enter(s), inverse)), (x, y))
    let zG = P256Curve.multiply(n.leave(n.multiply(n.enter(z), inverse)), P256Curve.generator).map { ($0.x, p.subtract(.zero, $0.y)) }
    var keys: Set<Data> = []
    for candidate in [sR, sR.map { ($0.x, p.subtract(.zero, $0.y)) }] {
        guard let q = P256Curve.add(candidate, zG) else { continue }
        let raw = Data(PrimeField.bytes(p.leave(q.x)) + PrimeField.bytes(p.leave(q.y)))
        // CryptoKit has the last word.
        if (try? P256.Signing.PublicKey(rawRepresentation: raw))?.isValidSignature(proof, for: digest) == true { keys.insert(raw) }
    }
    return keys
}

/// CryptoKit does not offer point arithmetic. Coordinates are in Montgomery form; nil is the point at infinity.
private enum P256Curve {
    typealias Point = (x: SIMD4<UInt64>, y: SIMD4<UInt64>)

    static let field = PrimeField(SIMD4(0xFFFF_FFFF_FFFF_FFFF, 0x0000_0000_FFFF_FFFF, 0, 0xFFFF_FFFF_0000_0001))
    static let order = PrimeField(SIMD4(0xF3B9_CAC2_FC63_2551, 0xBCE6_FAAD_A717_9E84, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_0000_0000))
    static let b = field.enter(SIMD4(0x3BCE_3C3E_27D2_604B, 0x651D_06B0_CC53_B0F6, 0xB3EB_BD55_7698_86BC, 0x5AC6_35D8_AA3A_93E7))
    static let three = field.enter(SIMD4(3, 0, 0, 0))
    static let generator: Point = (
        field.enter(SIMD4(0xF4A1_3945_D898_C296, 0x7703_7D81_2DEB_33A0, 0xF8BC_E6E5_63A4_40F2, 0x6B17_D1F2_E12C_4247)),
        field.enter(SIMD4(0xCBB6_4068_37BF_51F5, 0x2BCE_3357_6B31_5ECE, 0x8EE7_EB4A_7C0F_9E16, 0x4FE3_42E2_FE1A_7F9B))
    )

    static func add(_ p: Point?, _ q: Point?) -> Point? {
        guard let p, let q else { return p ?? q }
        let f = field, slope: SIMD4<UInt64>
        if p.x == q.x {
            guard p.y == q.y, p.y != .zero else { return nil }
            let square = f.multiply(p.x, p.x)
            slope = f.multiply(f.subtract(f.add(f.add(square, square), square), three), f.inverse(f.add(p.y, p.y)))
        } else {
            slope = f.multiply(f.subtract(q.y, p.y), f.inverse(f.subtract(q.x, p.x)))
        }
        let x = f.subtract(f.subtract(f.multiply(slope, slope), p.x), q.x)
        return (x, f.subtract(f.multiply(slope, f.subtract(p.x, x)), p.y))
    }

    static func multiply(_ k: SIMD4<UInt64>, _ point: Point) -> Point? {
        var sum: Point?, power: Point? = point
        for bit in 0 ..< 256 {
            if k[bit / 64] >> UInt64(bit % 64) & 1 == 1 { sum = add(sum, power) }
            power = add(power, power)
        }
        return sum
    }
}

/// Arithmetic modulo a 256-bit prime above 2^255. Numbers are four 64-bit limbs, lowest first; `multiply` takes and
/// returns Montgomery form (x·2^256), which `enter` and `leave` convert.
private struct PrimeField: Sendable {
    typealias Number = SIMD4<UInt64>

    private let modulus: Number
    private let negatedInverse: UInt64 // −1/modulus mod 2^64
    private let one, square: Number // 2^256 and 2^512

    init(_ modulus: Number) {
        self.modulus = modulus
        var inverse: UInt64 = 1
        for _ in 0 ..< 6 { inverse = inverse &* (2 &- modulus[0] &* inverse) }
        negatedInverse = 0 &- inverse
        one = Self.difference(.zero, modulus).value
        var power = one
        for _ in 0 ..< 256 { power = Self.sum(power, power, modulus) }
        square = power
    }

    static func number(_ bigEndian: ArraySlice<UInt8>) -> Number {
        var out = Number.zero
        for (i, byte) in bigEndian.reversed().enumerated() { out[i / 8] |= UInt64(byte) << UInt64(i % 8 * 8) }
        return out
    }

    static func bytes(_ number: Number) -> [UInt8] {
        (0 ..< 32).reversed().map { UInt8(truncatingIfNeeded: number[$0 / 8] >> UInt64($0 % 8 * 8)) }
    }

    func enter(_ x: Number) -> Number { multiply(x, square) }
    func leave(_ x: Number) -> Number { multiply(x, Number(1, 0, 0, 0)) }
    func add(_ a: Number, _ b: Number) -> Number { Self.sum(a, b, modulus) }

    func subtract(_ a: Number, _ b: Number) -> Number {
        let (value, borrowed) = Self.difference(a, b)
        return borrowed ? Self.carryingSum(value, modulus).value : value
    }

    func inverse(_ x: Number) -> Number { power(x, Self.difference(modulus, Number(2, 0, 0, 0)).value) }

    /// For a modulus of the form 4k + 3.
    func squareRoot(_ x: Number) -> Number? {
        let next = Self.carryingSum(modulus, Number(1, 0, 0, 0)).value
        let root = power(x, Number(next[0] >> 2 | next[1] << 62, next[1] >> 2 | next[2] << 62, next[2] >> 2 | next[3] << 62, next[3] >> 2))
        return multiply(root, root) == x ? root : nil
    }

    func multiply(_ a: Number, _ b: Number) -> Number {
        var t = Number.zero, top: UInt64 = 0
        for i in 0 ..< 4 {
            var carry: UInt64 = 0
            for j in 0 ..< 4 { (t[j], carry) = Self.step(a[j], b[i], t[j], carry) }
            let (high, over) = top.addingReportingOverflow(carry)
            let factor = t[0] &* negatedInverse
            (_, carry) = Self.step(factor, modulus[0], t[0], 0)
            for j in 1 ..< 4 { (t[j - 1], carry) = Self.step(factor, modulus[j], t[j], carry) }
            let (last, overAgain) = high.addingReportingOverflow(carry)
            t[3] = last
            top = (over ? 1 : 0) + (overAgain ? 1 : 0)
        }
        let (reduced, borrowed) = Self.difference(t, modulus)
        return top == 0 && borrowed ? t : reduced
    }

    private func power(_ x: Number, _ exponent: Number) -> Number {
        var out = one
        for bit in (0 ..< 256).reversed() {
            out = multiply(out, out)
            if exponent[bit / 64] >> UInt64(bit % 64) & 1 == 1 { out = multiply(out, x) }
        }
        return out
    }

    /// a·b + c + d, which always fits.
    private static func step(_ a: UInt64, _ b: UInt64, _ c: UInt64, _ d: UInt64) -> (low: UInt64, high: UInt64) {
        let product = a.multipliedFullWidth(by: b)
        let (first, o1) = product.low.addingReportingOverflow(c)
        let (low, o2) = first.addingReportingOverflow(d)
        return (low, product.high + (o1 ? 1 : 0) + (o2 ? 1 : 0))
    }

    private static func sum(_ a: Number, _ b: Number, _ modulus: Number) -> Number {
        let (value, carried) = carryingSum(a, b), (reduced, borrowed) = difference(value, modulus)
        return !carried && borrowed ? value : reduced
    }

    private static func carryingSum(_ a: Number, _ b: Number) -> (value: Number, carried: Bool) {
        var out = Number.zero, carry = false
        for i in 0 ..< 4 {
            let (x, o1) = a[i].addingReportingOverflow(b[i]), (y, o2) = x.addingReportingOverflow(carry ? 1 : 0)
            (out[i], carry) = (y, o1 || o2)
        }
        return (out, carry)
    }

    private static func difference(_ a: Number, _ b: Number) -> (value: Number, borrowed: Bool) {
        var out = Number.zero, borrow = false
        for i in 0 ..< 4 {
            let (x, o1) = a[i].subtractingReportingOverflow(b[i]), (y, o2) = x.subtractingReportingOverflow(borrow ? 1 : 0)
            (out[i], borrow) = (y, o1 || o2)
        }
        return (out, borrow)
    }
}
