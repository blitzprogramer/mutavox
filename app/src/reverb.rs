// MUTAVOX - FDN-8 reverb.
//
// A feedback delay network: 8 delay lines with prime-ish lengths
// (~30-80 ms), a one-pole damper inside each loop, and an 8x8 Hadamard
// matrix as the feedback matrix. Hadamard is orthogonal, so the loop
// gain is exactly the per-line feedback - stability is trivial to
// reason about and diffusion is maximal (no metallic modes).
//
//     input --(+)--> [Hadamard] --> delays --> damp --+--> out (sum)
//              ^                                        |
//              +--------------- g * ---------------------+
//
// Output is dry + wet*tail. The dry path is bit-exact; at wet = 0 the
// effect is numerically transparent (the network still runs, so the
// tail is always fresh - no stale blurts when the knob comes up).
//
// Everything runs on the audio thread: fixed buffers, no allocation.

const DELAYS: [usize; 8] = [1427, 1787, 2099, 2437, 2749, 3121, 3413, 3779];
const MAX_DELAY: usize = 4096;
const FEEDBACK: f32 = 0.90; // RT60 ~ 1.4 s at 48 kHz
const DAMP: f32 = 0.30; // per-sample damper mix (higher = darker)
const IN_GAIN: f32 = 0.35;
const WET_GAIN: f32 = 0.28;
const SMOOTH: f32 = 0.0005; // wet knob smoothing, no zipper

/// Added tail character when active; no throughput latency (parallel dry).
pub const REVERB_CHARACTER: &str = "parallel wet";

pub struct Reverb {
    buf: Vec<f32>, // line i lives at [i * MAX_DELAY, i * MAX_DELAY + DELAYS[i])
    pos: usize,
    lp: [f32; 8],
    wet: f32,
}

impl Reverb {
    pub fn new() -> Self {
        Self {
            buf: vec![0.0; MAX_DELAY * 8],
            pos: 0,
            lp: [0.0; 8],
            wet: 0.0,
        }
    }

    #[inline]
    fn hadamard8(v: &mut [f32; 8]) {
        // Three butterfly stages, then scale by (1/sqrt(2))^3.
        let mut b = |i: usize, j: usize| {
            let (a, c) = (v[i], v[j]);
            v[i] = a + c;
            v[j] = a - c;
        };
        b(0, 1);
        b(2, 3);
        b(4, 5);
        b(6, 7);
        b(0, 2);
        b(1, 3);
        b(4, 6);
        b(5, 7);
        b(0, 4);
        b(1, 5);
        b(2, 6);
        b(3, 7);
        let s = std::f32::consts::FRAC_1_SQRT_2
            * std::f32::consts::FRAC_1_SQRT_2
            * std::f32::consts::FRAC_1_SQRT_2;
        for x in v.iter_mut() {
            *x *= s;
        }
    }

    #[inline]
    pub fn process(&mut self, input: f32, wet_target: f32) -> f32 {
        self.wet += (wet_target.clamp(0.0, 1.0) - self.wet) * SMOOTH;

        // Read each line's oldest sample.
        let mut v = [0.0f32; 8];
        let mut wet_out = 0.0f32;
        for (i, d) in DELAYS.iter().enumerate() {
            let idx = i * MAX_DELAY + self.pos % d;
            let s = self.buf[idx];
            // One-pole damper inside the loop.
            self.lp[i] += (s - self.lp[i]) * DAMP;
            v[i] = self.lp[i];
            wet_out += self.lp[i];
        }

        // Mix, feedback, and write the new sample into each line.
        Self::hadamard8(&mut v);
        for (i, d) in DELAYS.iter().enumerate() {
            let idx = i * MAX_DELAY + self.pos % d;
            self.buf[idx] = v[i] * FEEDBACK + input * IN_GAIN;
        }
        self.pos = self.pos.wrapping_add(1);

        input + self.wet * wet_out * WET_GAIN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_is_bit_exact_at_zero_wet() {
        let mut r = Reverb::new();
        let mut lcg = 0xfeed_u64;
        for _ in 0..20_000 {
            lcg = lcg.wrapping_mul(6364136223846793005).wrapping_add(1);
            let x = ((lcg >> 33) as f32 / 2147483648.0) - 1.0;
            let y = r.process(x, 0.0);
            assert_eq!(x, y, "wet 0 must be transparent");
        }
    }

    #[test]
    fn impulse_tail_decays_and_stays_finite() {
        let mut r = Reverb::new();
        let mut energy = |samples: &[f32]| samples.iter().map(|s| s * s).sum::<f32>();

        let mut out = vec![0.0f32; 48_000 * 2];
        for (i, o) in out.iter_mut().enumerate() {
            let x = if i == 0 { 1.0 } else { 0.0 };
            *o = r.process(x, 1.0);
        }
        assert!(out.iter().all(|s| s.is_finite()));

        let e1 = energy(&out[0..48_000]);
        let e2 = energy(&out[48_000..]);
        assert!(e2 < e1 * 0.2, "tail must decay: {e2:.3} vs {e1:.3}");
        assert!(e1 > 1e-4, "there must be a tail at all");
    }

    #[test]
    fn continuous_tone_stays_bounded() {
        let mut r = Reverb::new();
        let mut max = 0.0f32;
        for i in 0..96_000 {
            let x = (std::f32::consts::TAU * 220.0 * i as f32 / 48_000.0).sin() * 0.8;
            let y = r.process(x, 1.0);
            assert!(y.is_finite());
            max = max.max(y.abs());
        }
        assert!(max < 8.0, "bounded output expected, got {max}");
    }
}
