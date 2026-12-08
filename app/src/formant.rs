// MUTAVOX - LPC formant shifter.
//
// Shifts the spectral envelope (formants - the resonances of the vocal
// tract) independently of pitch, so pitch can move without the chipmunk
// effect and "bigger head" voices become possible.
//
// Method, per 512-sample Hann-windowed frame (50% overlap, WOLA):
//   1. LPC analysis of the frame            -> envelope A (the throat)
//   2. LPC analysis of the frame read back
//      at rate r (tape-speed trick)         -> envelope A_r, formants x r
//   3. whiten the frame through A           -> excitation only
//   4. synthesize through A_r               -> same pitch, new throat
//
// Everything runs on the audio thread: fixed-size stack buffers, no
// allocation, no locks. Assumes the engine's 48 kHz mono bus.

pub const FRAME: usize = 512;
pub const HOP: usize = 256;
const ORDER: usize = 14;
const HIST: usize = 8192;
const MAX_REFLECTION: f32 = 0.98;

/// Added latency when active (not bypassed). ~10.7 ms at 48 kHz.
pub const FORMANT_LATENCY_MS: f32 = FRAME as f32 / 48_000.0 * 1000.0;

/// Hann squared at 50% overlap sums to 0.75 - normalize to unity.
const OLA_SCALE: f32 = 4.0 / 3.0;


/// Levinson-Durbin on the autocorrelation of a windowed frame.
/// Returns reflection coefficients, clamped for guaranteed-stable
/// synthesis. Allocation-free for the fixed sizes used here.
fn lpc_reflections(frame: &[f32]) -> [f32; ORDER] {
    let mut k = [0.0f32; ORDER];

    // Autocorrelation r[0..=ORDER].
    let mut r = [0.0f32; ORDER + 1];
    for (lag, r_lag) in r.iter_mut().enumerate() {
        let mut acc = 0.0f32;
        for i in lag..FRAME {
            acc += frame[i] * frame[i - lag];
        }
        *r_lag = acc;
    }

    let mut e = r[0];
    if e <= 1e-10 {
        return k; // silence: neutral filter
    }

    // a holds predictor coefficients of the growing order.
    let mut a = [0.0f32; ORDER];
    for m in 0..ORDER {
        // Reflection: (r[m+1] - sum a_j r[m-j]) / E
        let mut acc = r[m + 1];
        for j in 0..m {
            acc -= a[j] * r[m - j];
        }
        let km = (acc / e).clamp(-MAX_REFLECTION, MAX_REFLECTION);
        k[m] = km;
        a[m] = km;
        // Update the previous coefficients (mirror pairs (j, m-1-j);
        // for odd m the middle pairs with itself, so round the bound UP).
        for j in 0..(m + 1) / 2 {
            let aj = a[j];
            let am = a[m - 1 - j];
            a[j] = aj - km * am;
            a[m - 1 - j] = am - km * aj;
        }
        e *= 1.0 - km * km;
        if e <= 1e-10 {
            break;
        }
    }
    k
}

//
// Stage m (0-based) implements order m+1 with reflection k[m]:
//   E_{m+1}[n] = E_m[n]  - k[m] * B_m[n-1]
//   B_{m+1}[n] = B_m[n-1] - k[m] * E_m[n]
// State b[m] = B_m[n-1]; new backward errors go to a scratch array so a
// value is never read after being overwritten (an earlier version got
// that wrong and diverged to 1e16 - the tests caught it).

/// Reversible lattice: run `analysis` to whiten, `synthesis` to shape.
struct Lattice {
    b: [f32; ORDER + 1], // B_m[n-1], m = 0..=ORDER
}

impl Lattice {
    fn new() -> Self {
        Self { b: [0.0; ORDER + 1] }
    }

    #[inline]
    fn analysis(&mut self, x: f32, k: &[f32; ORDER]) -> f32 {
        let mut next_b = [0.0f32; ORDER + 1];
        let mut e = x; // E_0[n]
        for m in 0..ORDER {
            let new_e = e - k[m] * self.b[m];
            let new_b = self.b[m] - k[m] * e;
            next_b[m + 1] = new_b;
            e = new_e;
        }
        next_b[0] = x; // B_0[n] = x
        self.b = next_b;
        e // E_ORDER: residual
    }

    #[inline]
    fn synthesis(&mut self, e_in: f32, k: &[f32; ORDER]) -> f32 {
        let mut next_b = [0.0f32; ORDER + 1];
        let mut e = e_in; // E_ORDER[n]
        for m in (0..ORDER).rev() {
            let e_prev = e + k[m] * self.b[m];
            let new_b = self.b[m] - k[m] * e_prev;
            next_b[m + 1] = new_b;
            e = e_prev;
        }
        next_b[0] = e; // B_0[n] = E_0[n] = output sample
        self.b = next_b;
        e
    }
}


pub struct FormantShifter {
    hist: Vec<f32>,   // ring input history
    write_abs: f64,   // absolute sample count
    warm: usize,      // samples seen (startup)
    phase: usize,     // 0..HOP position within the current hop
    ratio: f32,       // smoothed formant ratio
    win: Vec<f32>,    // Hann(FRAME)
    out_acc: Vec<f32>, // FRAME-length WOLA accumulator
}

impl FormantShifter {
    pub fn new() -> Self {
        let mut win = vec![0.0f32; FRAME];
        for (n, w) in win.iter_mut().enumerate() {
            *w = 0.5 - 0.5 * (std::f32::consts::TAU * n as f32 / FRAME as f32).cos();
        }
        Self {
            hist: vec![0.0; HIST],
            write_abs: HIST as f64 * 2.0,
            warm: 0,
            phase: 0,
            ratio: 1.0,
            win,
            out_acc: vec![0.0; FRAME],
        }
    }

    #[inline]
    fn read(&self, abs: f64) -> f32 {
        let i0 = abs.floor() as usize % HIST;
        let i1 = (i0 + 1) % HIST;
        let frac = (abs - abs.floor()) as f32;
        self.hist[i0] * (1.0 - frac) + self.hist[i1] * frac
    }

    /// One frame of analysis + resynthesis, mixed into the accumulator.
    fn run_frame(&mut self) {
        let r = self.ratio as f64;

        // 1. The frame, windowed.
        let mut xw = [0.0f32; FRAME];
        for (i, xw_i) in xw.iter_mut().enumerate() {
            let pos = self.write_abs - FRAME as f64 + i as f64;
            *xw_i = self.read(pos) * self.win[i];
        }
        let k1 = lpc_reflections(&xw);

        // 2. The same span read back at rate r, anchored to end at "now":
        //    the resampled frame must stay entirely behind the write
        //    pointer, or it reads ring garbage (future != past).
        let mut xrw = [0.0f32; FRAME];
        for (i, xr_i) in xrw.iter_mut().enumerate() {
            let pos = self.write_abs - FRAME as f64 * r + i as f64 * r;
            *xr_i = self.read(pos) * self.win[i];
        }
        let k2 = lpc_reflections(&xrw);

        // 3+4. Whiten through own throat, speak through the shifted one.
        // Frame energy is matched to the input so a resonant synthesis
        // filter cannot ring up (and a dull one cannot drop out).
        let mut whitener = Lattice::new();
        let mut shaper = Lattice::new();
        let mut y = [0.0f32; FRAME];
        let (mut energy_in, mut energy_out) = (0.0f32, 0.0f32);
        for i in 0..FRAME {
            let e = whitener.analysis(xw[i], &k1);
            let s = shaper.synthesis(e, &k2);
            y[i] = s;
            energy_in += xw[i] * xw[i];
            energy_out += s * s;
        }
        let gain = (energy_in.sqrt() / energy_out.sqrt().max(1e-9)).clamp(0.05, 4.0);
        for i in 0..FRAME {
            self.out_acc[i] += y[i] * self.win[i] * gain;
        }
    }

    #[inline]
    pub fn process(&mut self, input: f32, target_st: f32) -> f32 {
        let target = (target_st / 12.0).exp2();
        self.ratio += (target - self.ratio) * 0.0003;

        // Write into history.
        let wi = self.write_abs as usize % HIST;
        self.hist[wi] = input;
        self.write_abs += 1.0;

        // Bypass at unity: bit-exact passthrough, zero latency.
        if (target - 1.0).abs() < 1e-4 && (self.ratio - 1.0).abs() < 1e-4 {
            self.warm += 1;
            self.phase = 0;
            for v in self.out_acc.iter_mut() {
                *v = 0.0;
            }
            return input;
        }

        if self.warm < FRAME {
            self.warm += 1;
            return 0.0; // one frame of startup silence
        }

        if self.phase == 0 {
            self.run_frame();
        }

        let out = self.out_acc[self.phase] * OLA_SCALE;
        self.phase += 1;
        if self.phase == HOP {
            self.out_acc.copy_within(HOP..FRAME, 0);
            for v in self.out_acc[FRAME - HOP..].iter_mut() {
                *v = 0.0;
            }
            self.phase = 0;
        }
        out
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic LCG noise so runs are comparable.
    struct Lcg(u64);
    impl Lcg {
        fn next_f32(&mut self) -> f32 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((self.0 >> 33) as f32 / (u32::MAX >> 1) as f32) - 1.0
        }
    }

    #[test]
    fn bypass_is_bit_exact() {
        let mut f = FormantShifter::new();
        let mut lcg = Lcg(42);
        for _ in 0..20_000 {
            let x = lcg.next_f32();
            let y = f.process(x, 0.0);
            assert_eq!(x, y, "unity formant must pass through untouched");
        }
    }

    #[test]
    fn stays_finite_and_bounded() {
        // Aggressive setting on loud noise: must not explode or NaN.
        let mut f = FormantShifter::new();
        let mut lcg = Lcg(7);
        let mut max = 0.0f32;
        for _ in 0..100_000 {
            let x = lcg.next_f32() * 0.8;
            let y = f.process(x, 9.0);
            assert!(y.is_finite(), "output must stay finite");
            max = max.max(y.abs());
        }
        assert!(max < 32.0, "bounded output expected, got {max}");
    }

    #[test]
    fn pitch_survives_formant_shift() {
        // A 220 Hz sine, formants shifted +6 st: the output's fundamental
        // should stay 220 Hz (zero crossings ~ 440/s), not slide up.
        let mut f = FormantShifter::new();
        let sr = 48_000.0f32;
        let freq = 220.0f32;
        let mut crossings = 0usize;
        let mut prev = 0.0f32;
        let n = sr as usize * 2; // 2 s, ignore the first 0.25 s (settle)
        for i in 0..n {
            let x = (std::f32::consts::TAU * freq * i as f32 / sr).sin() * 0.5;
            let y = f.process(x, 6.0);
            if i > (sr / 4.0) as usize {
                if (y >= 0.0 && prev < 0.0) || (y < 0.0 && prev >= 0.0) {
                    crossings += 1;
                }
            }
            prev = y;
        }
        let zcr = crossings as f32 / 1.75; // per second over the counted span
        let est = zcr / 2.0;
        assert!(
            (est - freq).abs() < freq * 0.08,
            "fundamental drifted: {est:.1} Hz (want ~{freq} Hz)"
        );
    }
}
