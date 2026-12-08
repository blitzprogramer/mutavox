// MUTAVOX - YIN pitch detector + chromatic snap.
//
// Autotune here is a controller, not a processor: this module measures
// the voice's fundamental, snaps it to the nearest chromatic note and
// publishes the correction in semitones; the pitch shifter applies
// it. Detection runs on its own thread (fed by a SPSC ring) so the
// audio callback never pays for the O(N*tau) search.
//
// YIN (de CheveignA- & Kawahara 2002):
//   1. difference      d(tau) = -L (x[j] - x[j+tau])~
//   2. CMND            d'(tau) = d(tau)*tau / -L_{t<=tau} d(t)
//   3. first minimum under a threshold (with fallback to global min)
//   4. parabolic interpolation for sub-sample period precision
// Voicing: if the best d' stays above a clarity threshold, the frame is
// treated as unvoiced and the correction decays to zero - consonants
// and silence are never retuned.

/// Analysis window. 1024 samples @ 48 kHz ~ 21 ms.
pub const WINDOW: usize = 1024;
/// Total samples a detector buffer must hold (window + max period).
pub const NEEDED: usize = WINDOW + 800;
/// Period search range: 60 Hz .. 1000 Hz at 48 kHz.
const TAU_MIN: usize = 48;
const TAU_MAX: usize = 800;
/// d'(tau) below this counts as a clean period (YIN's absolute threshold).
const YIN_THRESHOLD: f32 = 0.15;
/// Best d' above this means "unvoiced".
const CLARITY_GATE: f32 = 0.45;

/// A reading from one analysis frame.
#[derive(Clone, Copy, PartialEq)]
pub struct PitchReading {
    /// Fundamental in Hz; None when unvoiced.
    pub f0: Option<f32>,
    /// YIN clarity: 0 = perfectly periodic, 1 = noise.
    pub clarity: f32,
}

/// Plain YIN on the last WINDOW+TAU_MAX samples of `buf` (most recent
/// last); the comparison length is WINDOW for every candidate period.
pub fn detect(buf: &[f32], sample_rate: u32) -> PitchReading {
    const ANALYSIS: usize = WINDOW + TAU_MAX;
    if buf.len() < ANALYSIS {
        return PitchReading {
            f0: None,
            clarity: 1.0,
        };
    }
    let x = &buf[buf.len() - ANALYSIS..];

    // Difference function + cumulative sum in one pass.
    let mut d = [0.0f32; TAU_MAX + 1];
    let mut cum = [0.0f32; TAU_MAX + 1];
    let n = WINDOW;
    for tau in 1..=TAU_MAX {
        let mut s = 0.0f32;
        for j in 0..n {
            let diff = x[j] - x[j + tau];
            s += diff * diff;
        }
        d[tau] = s;
        cum[tau] = cum[tau - 1] + s;
    }

    // Cumulative mean normalized difference.
    let mut d_cmnd = [1.0f32; TAU_MAX + 1];
    for tau in TAU_MIN..=TAU_MAX {
        if cum[tau] > 1e-12 {
            d_cmnd[tau] = d[tau] * tau as f32 / cum[tau];
        }
    }

    // First dip under the threshold after TAU_MIN; else the global min.
    let mut best = TAU_MIN;
    let mut best_val = f32::MAX;
    let mut threshold_tau = None;
    for tau in TAU_MIN..=TAU_MAX {
        if d_cmnd[tau] < best_val {
            best_val = d_cmnd[tau];
            best = tau;
        }
        if threshold_tau.is_none() && d_cmnd[tau] < YIN_THRESHOLD {
            // Must be a local minimum: wait for the curve to turn.
            if tau + 1 > TAU_MAX || d_cmnd[tau + 1] >= d_cmnd[tau] {
                threshold_tau = Some(tau);
            }
        }
    }
    let tau = threshold_tau.unwrap_or(best);
    let clarity = d_cmnd[tau];

    if clarity > CLARITY_GATE {
        return PitchReading {
            f0: None,
            clarity,
        };
    }

    // Parabolic interpolation around the minimum.
    let (t0, t2) = (tau.saturating_sub(1), (tau + 1).min(TAU_MAX));
    let y0 = d_cmnd[t0];
    let y1 = d_cmnd[tau];
    let y2 = d_cmnd[t2];
    let denom = y0 + y2 - 2.0 * y1;
    let shift = if denom.abs() > 1e-12 {
        0.5 * (y0 - y2) / denom
    } else {
        0.0
    };
    let period = tau as f32 + shift.clamp(-1.0, 1.0);

    PitchReading {
        f0: Some(sample_rate as f32 / period),
        clarity,
    }
}

/// Semitone correction that snaps `f0` to the nearest chromatic note
/// (A4 = 440 Hz reference). Always within +-0.5 st by construction.
pub fn chromatic_correction(f0: f32) -> f32 {
    let st = 12.0 * (f0 / 440.0).log2();
    st.round() - st
}


#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    Major,
    Minor,
}

#[derive(Clone, Copy, PartialEq)]
pub struct Scale {
    pub root: u8, // 0 = C .. 11 = B
    pub mode: Mode,
}

pub const CHROMATIC: u32 = 0; // packed sentinel

const MAJOR_STEPS: [i8; 7] = [0, 2, 4, 5, 7, 9, 11];
const MINOR_STEPS: [i8; 7] = [0, 2, 3, 5, 7, 8, 10];

/// Pack a scale into a u32 for the atomic hand-off: 0 = chromatic,
/// 1 + root + 12*mode (mode: 0 major, 1 minor).
pub fn pack_scale(root: u8, minor: bool) -> u32 {
    1 + root as u32 + if minor { 12 } else { 0 }
}

/// Unpack; None means chromatic (snap to any note).
pub fn unpack_scale(packed: u32) -> Option<Scale> {
    if packed == 0 || packed > 24 {
        return None;
    }
    let v = packed - 1;
    Some(Scale {
        root: (v % 12) as u8,
        mode: if v / 12 == 1 {
            Mode::Minor
        } else {
            Mode::Major
        },
    })
}

/// Correction snapping `f0` to the nearest note of the scale; within
/// +-1.5 st (the widest minor-third gap between allowed notes).
pub fn scale_correction(f0: f32, scale: Scale) -> f32 {
    let st = 12.0 * (f0 / 440.0).log2();
    let n = st + 69.0; // MIDI note number, A4 = 69
    let steps = match scale.mode {
        Mode::Major => &MAJOR_STEPS,
        Mode::Minor => &MINOR_STEPS,
    };
    let root = scale.root as i32;
    let lo = n.floor() as i32 - 2;
    let mut best: Option<i32> = None;
    for k in lo..lo + 6 {
        let pc = (((k - root).rem_euclid(12)) % 12) as i8;
        if !steps.contains(&pc) {
            continue;
        }
        let better = match best {
            None => true,
            Some(b) => {
                (k as f32 - n).abs() < (b as f32 - n).abs()
            }
        };
        if better {
            best = Some(k);
        }
    }
    let k = best.unwrap_or_else(|| n.round() as i32) as f32;
    (k - n).clamp(-2.0, 2.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sine_buf(freq: f32, sr: u32, secs: f32) -> Vec<f32> {
        let n = (sr as f32 * secs) as usize;
        (0..n)
            .map(|i| (std::f32::consts::TAU * freq * i as f32 / sr as f32).sin() * 0.6)
            .collect()
    }

    #[test]
    fn detects_clean_sine() {
        let sr = 48_000u32;
        let buf = sine_buf(220.0, sr, 0.1);
        let r = detect(&buf, sr);
        let f0 = r.f0.expect("220 Hz sine must be voiced");
        assert!((f0 - 220.0).abs() < 2.0, "detected {f0:.1} Hz");
    }

    #[test]
    fn noise_is_unvoiced() {
        let sr = 48_000u32;
        let mut lcg = 0x1234_5678_9abc_u64;
        let buf: Vec<f32> = (0..WINDOW * 4)
            .map(|_| {
                lcg = lcg.wrapping_mul(6364136223846793005).wrapping_add(1);
                ((lcg >> 33) as f32 / 2147483648.0) - 1.0
            })
            .collect();
        let r = detect(&buf, sr);
        assert!(r.f0.is_none(), "white noise must read as unvoiced");
    }

    #[test]
    fn silence_is_unvoiced() {
        let sr = 48_000u32;
        let buf = vec![0.0f32; WINDOW * 2];
        let r = detect(&buf, sr);
        assert!(r.f0.is_none());
    }

    #[test]
    fn correction_snaps_to_nearest_note() {
        // 442 Hz is 0.0788 st above A4 -> correction pulls down by ~0.0788.
        let c = chromatic_correction(442.0);
        assert!((c + 0.0788).abs() < 0.005, "got {c}");
        // 460 Hz: 0.768 st above A4, nearer to A#4 (+1 st) -> +0.232 st.
        let c = chromatic_correction(460.0);
        assert!((c - 0.2322).abs() < 0.005, "got {c}");
        // Exactly in tune: no correction.
        assert!(chromatic_correction(440.0).abs() < 1e-6);
        assert!(chromatic_correction(220.0).abs() < 1e-6);
    }

    #[test]
    fn scale_packing_round_trips() {
        assert!(unpack_scale(CHROMATIC).is_none());
        for root in 0u8..12 {
            for minor in [false, true] {
                let p = pack_scale(root, minor);
                let s = unpack_scale(p).expect("valid packed scale");
                assert_eq!(s.root, root);
                assert_eq!(s.mode == Mode::Minor, minor);
            }
        }
        assert!(unpack_scale(25).is_none());
    }

    #[test]
    fn scale_snapping_respects_the_key() {
        // A minor (root 9): A, B, C, D, E, F, G.
        let a_minor = unpack_scale(pack_scale(9, true)).unwrap();
        // 466.16 Hz = A#4, not in A minor -> nearest is A (-1 st) or B (+1);
        // equidistant, the search keeps the first (lower) -> -1.0 st.
        let c = scale_correction(466.16, a_minor);
        assert!((c + 1.0).abs() < 0.01, "got {c}");
        // 442 Hz = slightly above A -> snap down onto A.
        let c = scale_correction(442.0, a_minor);
        assert!((c + 0.0788).abs() < 0.01, "got {c}");
        // C5 = 523.25 Hz is in A minor: nearly zero correction (0.16 st
        // because of the MIDI-centred maths? no: exact note -> ~0).
        let c = scale_correction(523.25, a_minor);
        assert!(c.abs() < 0.02, "got {c}");
        // 375 Hz sits between F#4 (not in scale) and G4; G is nearer ->
        // pulled up onto G by ~0.77 st.
        let c = scale_correction(375.0, a_minor);
        assert!((c - 0.767).abs() < 0.02, "got {c}");
    }
}
