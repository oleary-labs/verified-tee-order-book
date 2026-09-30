//! Deterministic randomness for workloads and fault plans.
//!
//! Everything here is integer-only and frozen: the same seed yields the same
//! sequence on every platform, compiler version and build profile. We avoid
//! `rand` (its value stability is not guaranteed across releases) and floating
//! point (`f64::ln` and friends come from the platform libm and can differ
//! between machines).
//!
//! Changing any algorithm in this crate changes every generated workload, so
//! doing so requires bumping `workload::GENERATOR_VERSION`.

/// xoshiro256** seeded through SplitMix64.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rng {
    s: [u64; 4],
}

impl Rng {
    pub fn new(seed: u64) -> Self {
        let mut sm = seed;
        let mut next = || {
            sm = sm.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = sm;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        Rng {
            s: [next(), next(), next(), next()],
        }
    }

    /// Derives an independent stream, so one consumer's draws don't shift another's.
    pub fn fork(&mut self, stream: u64) -> Rng {
        Rng::new(self.next_u64() ^ stream.wrapping_mul(0xD6E8_FEB8_6659_FD93))
    }

    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Uniform in `[0, n)`, using Lemire's multiply-shift with rejection. `n` must be > 0.
    pub fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0, "below(0)");
        let threshold = n.wrapping_neg() % n;
        loop {
            let m = (self.next_u64() as u128) * (n as u128);
            if (m as u64) >= threshold {
                return (m >> 64) as u64;
            }
        }
    }

    /// Uniform in `[lo, hi]`.
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        assert!(lo <= hi, "range({lo}, {hi})");
        match (hi - lo).checked_add(1) {
            Some(span) => lo + self.below(span),
            None => self.next_u64(),
        }
    }

    /// True with probability `ppm / 1_000_000`.
    pub fn chance_ppm(&mut self, ppm: u32) -> bool {
        self.below(1_000_000) < ppm as u64
    }

    /// `-ln(U)` for `U` uniform on `(0, 1]`, in Q32 fixed point. Mean is `1 << 32`.
    pub fn exp_q32(&mut self) -> u64 {
        neg_ln_q32(self.next_u64())
    }
}

/// `ln(2)` in Q32, rounded to nearest.
pub const LN2_Q32: u64 = 2_977_044_472;

/// `-log2(x / 2^64)` in Q32, for `x` in `[1, 2^64)`; `x == 0` is treated as 1.
///
/// Integer part from the leading-zero count, 32 fractional bits by repeated
/// squaring of the mantissa. Exact and platform-independent.
pub fn neg_log2_q32(x: u64) -> u64 {
    let x = x.max(1);
    let n = 63 - x.leading_zeros() as u64;
    // Mantissa in [1, 2) as Q63; squares stay below 2^128.
    let mut y: u128 = (x as u128) << (63 - n);
    let mut frac: u64 = 0;
    for i in 1..=32 {
        y = (y * y) >> 63;
        if y >= 1u128 << 64 {
            y >>= 1;
            frac |= 1u64 << (32 - i);
        }
    }
    ((64 - n) << 32) - frac
}

/// `-ln(x / 2^64)` in Q32.
pub fn neg_ln_q32(x: u64) -> u64 {
    ((neg_log2_q32(x) as u128 * LN2_Q32 as u128) >> 32) as u64
}

/// Zipf (s = 1) sampler over `[0, n)` with integer weights `W / (i + 1)`.
#[derive(Clone, Debug)]
pub struct Zipf {
    cumulative: Vec<u64>,
}

impl Zipf {
    const WEIGHT_SCALE: u64 = 1 << 40;

    pub fn new(n: usize) -> Self {
        assert!(n > 0, "Zipf over an empty set");
        let mut total = 0u64;
        let cumulative = (0..n as u64)
            .map(|i| {
                total += Self::WEIGHT_SCALE / (i + 1);
                total
            })
            .collect();
        Zipf { cumulative }
    }

    pub fn len(&self) -> usize {
        self.cumulative.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cumulative.is_empty()
    }

    pub fn sample(&self, rng: &mut Rng) -> usize {
        let total = *self.cumulative.last().expect("non-empty");
        let r = rng.below(total);
        self.cumulative.partition_point(|&c| c <= r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_is_frozen() {
        // Golden values: if these change, every workload changes.
        let mut rng = Rng::new(42);
        let got: Vec<u64> = (0..4).map(|_| rng.next_u64()).collect();
        assert_eq!(got, GOLDEN_SEED_42);
    }

    const GOLDEN_SEED_42: [u64; 4] = [
        1_546_998_764_402_558_742,
        6_990_951_692_964_543_102,
        12_544_586_762_248_559_009,
        17_057_574_109_182_124_193,
    ];

    #[test]
    fn below_is_in_range_and_covers() {
        let mut rng = Rng::new(1);
        let mut seen = [false; 7];
        for _ in 0..10_000 {
            let v = rng.below(7);
            assert!(v < 7);
            seen[v as usize] = true;
        }
        assert!(seen.iter().all(|&s| s));
        assert_eq!(rng.range(5, 5), 5);
        let _ = rng.range(0, u64::MAX);
    }

    #[test]
    fn neg_ln_matches_float_reference() {
        let mut rng = Rng::new(7);
        for _ in 0..100_000 {
            let x = rng.next_u64().max(1);
            let got = neg_ln_q32(x) as f64 / (1u64 << 32) as f64;
            let want = -((x as f64) / 2f64.powi(64)).ln();
            assert!((got - want).abs() < 1e-8 + want * 1e-8, "x={x} got={got} want={want}");
        }
        assert_eq!(neg_log2_q32(1u64 << 63), 1 << 32);
        assert_eq!(neg_log2_q32(1), 64 << 32);
    }

    #[test]
    fn exp_mean_is_one() {
        let mut rng = Rng::new(9);
        let n = 200_000u64;
        let sum: u128 = (0..n).map(|_| rng.exp_q32() as u128).sum();
        let mean = sum as f64 / n as f64 / (1u64 << 32) as f64;
        assert!((mean - 1.0).abs() < 0.01, "mean {mean}");
    }

    #[test]
    fn zipf_prefers_low_ranks() {
        let z = Zipf::new(100);
        let mut rng = Rng::new(3);
        let mut counts = [0u32; 100];
        for _ in 0..100_000 {
            counts[z.sample(&mut rng)] += 1;
        }
        assert!(counts[0] > counts[1] && counts[1] > counts[9] && counts[9] > counts[99]);
        // Rank 0 should get about 1 / H(100) ~ 19% of draws.
        assert!((17_000..21_000).contains(&counts[0]), "{}", counts[0]);
    }
}
