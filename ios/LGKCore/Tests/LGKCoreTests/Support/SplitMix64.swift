/// A small seeded generator for deterministic randomized tests (SplitMix64). Every helper draws from `next()` only,
/// so a seed gives the same sequence on every Swift version (the standard library's `random(in:using:)` algorithm
/// is not promised to stay the same).
struct SplitMix64 {
    private var state: UInt64

    init(seed: UInt64) { state = seed }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }

    /// A value in `range` (both ends included).
    mutating func int(_ range: ClosedRange<Int>) -> Int {
        let span = UInt64(range.upperBound - range.lowerBound) + 1
        return range.lowerBound + Int(next() % span)
    }

    /// A value in 0..<1.
    mutating func unit() -> Double { Double(next() >> 11) / Double(UInt64(1) << 53) }

    mutating func chance(_ p: Double) -> Bool { unit() < p }

    mutating func pick<T>(_ values: [T]) -> T { values[int(0...(values.count - 1))] }

    /// `count` distinct elements of `values`, in draw order.
    mutating func sample<T>(_ values: [T], _ count: Int) -> [T] {
        var pool = values
        var out: [T] = []
        for _ in 0..<Swift.min(count, pool.count) { out.append(pool.remove(at: int(0...(pool.count - 1)))) }
        return out
    }
}
