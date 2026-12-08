// MUTAVOX audio engine
//
// Duplex pass-through: input device -> mono f32 SPSC ring buffer -> output
// device. Everything running on the audio callbacks is allocation-free and
// lock-free; that is what keeps the signal click-free.
//
// Layout:
//   [input callback]  --push-->  ring buffer  --pop-->  [output callback]
//        |                                                  |
//        +--------- shared atomics: peaks, xrun counters ----+
//                        (read by the UI)
//
// Threading: cpal::Stream is !Send - streams must never cross a thread
// boundary. They are created, played and dropped on one dedicated engine
// thread; the app talks to that thread through a command channel and reads
// meters through atomics. The audio path itself never waits on any lock.
//
// This module is UI-agnostic: it compiled unchanged under Tauri and now
// serves the GPUI app (same core, third shell - by design).

use std::sync::{
    atomic::{AtomicBool, AtomicU32, Ordering},
    mpsc, Arc, Mutex,
};
use std::time::Duration;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use ringbuf::traits::{Consumer, Producer, Split};

use crate::formant::FormantShifter;
use crate::reverb::Reverb;
use crate::tune;


#[derive(Clone, PartialEq)]
pub struct DeviceInfo {
    pub name: String,
    pub is_default: bool,
}

#[derive(Clone, PartialEq)]
pub struct DeviceList {
    pub inputs: Vec<DeviceInfo>,
    pub outputs: Vec<DeviceInfo>,
}

#[derive(Clone, Copy, PartialEq)]
pub struct EngineStatus {
    pub running: bool,
    pub sample_rate: u32,
    pub buffer_frames: u32,
    pub latency_ms: f32,
    pub peak_in: f32,
    pub peak_out: f32,
    pub underruns: u32,
    pub overruns: u32,
}


struct Shared {
    // Peak levels stored as f32 bit patterns in atomics: lock-free metering.
    // The audio threads keep the max; the UI resets it after reading.
    peak_in: AtomicU32,
    peak_out: AtomicU32,
    underruns: AtomicU32,
    overruns: AtomicU32,
}

impl Shared {
    fn new() -> Self {
        Self {
            peak_in: AtomicU32::new(0),
            peak_out: AtomicU32::new(0),
            underruns: AtomicU32::new(0),
            overruns: AtomicU32::new(0),
        }
    }
}

enum Cmd {
    Stop,
}

/// Handle to the engine thread. Send + Sync, unlike the streams themselves.
struct EngineHandle {
    cmd_tx: mpsc::Sender<Cmd>,
    shared: Arc<Shared>,
    sample_rate: u32,
    buffer_frames: u32,
}

#[derive(Default)]
pub struct EngineState {
    running: Mutex<Option<EngineHandle>>,
    /// Pitch shift in semitones, as f32 bits; read by the audio thread.
    pitch_st: Arc<AtomicU32>,
    /// Formant shift in semitones, as f32 bits; read by the audio thread.
    form_st: Arc<AtomicU32>,
    /// Autotune amount 0..1, as f32 bits; read by the detector thread.
    tune_amt: Arc<AtomicU32>,
    /// Packed scale (0 = chromatic); read by the detector thread.
    tune_scale: Arc<AtomicU32>,
    /// Reverb wet mix 0..1, as f32 bits; read by the audio thread.
    reverb_wet: Arc<AtomicU32>,
    /// Monitor toggle: also play the processed voice on the default
    /// output, so the operator hears what the cable hears.
    monitor_on: Arc<AtomicBool>,
}


/// Keep the highest value seen since the UI last read the slot.
fn store_peak(slot: &AtomicU32, value: f32) {
    let mut cur = slot.load(Ordering::Relaxed);
    loop {
        if value <= f32::from_bits(cur) {
            return;
        }
        match slot.compare_exchange_weak(
            cur,
            value.to_bits(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}

/// Read the peak and reset it to zero for the next window.
fn take_peak(slot: &AtomicU32) -> f32 {
    f32::from_bits(slot.swap(0, Ordering::Relaxed))
}


/// Index of the VB-Audio Virtual Cable output ("CABLE Input") if present.
/// That is the device Discord/OBS users pick to receive the forged voice.
pub fn find_cable_output(devices: &DeviceList) -> Option<usize> {
    devices
        .outputs
        .iter()
        .position(|d| d.name.to_lowercase().contains("cable input"))
}

pub fn list_audio_devices() -> Result<DeviceList, String> {
    let host = cpal::default_host();

    let default_in = host.default_input_device().and_then(|d| d.name().ok());
    let default_out = host.default_output_device().and_then(|d| d.name().ok());

    let mut inputs = Vec::new();
    if let Ok(iter) = host.input_devices() {
        for device in iter {
            if let Ok(name) = device.name() {
                let is_default = Some(name.clone()) == default_in;
                inputs.push(DeviceInfo { name, is_default });
            }
        }
    }

    let mut outputs = Vec::new();
    if let Ok(iter) = host.output_devices() {
        for device in iter {
            if let Ok(name) = device.name() {
                let is_default = Some(name.clone()) == default_out;
                outputs.push(DeviceInfo { name, is_default });
            }
        }
    }

    Ok(DeviceList { inputs, outputs })
}

fn find_device(is_input: bool, name: &str) -> Result<cpal::Device, String> {
    let host = cpal::default_host();
    if name.is_empty() {
        let dev = if is_input {
            host.default_input_device()
        } else {
            host.default_output_device()
        };
        return dev.ok_or_else(|| {
            format!(
                "no default {} device found",
                if is_input { "input" } else { "output" }
            )
        });
    }

    let iter = if is_input {
        host.input_devices()
    } else {
        host.output_devices()
    }
    .map_err(|e| format!("cannot enumerate devices: {e}"))?;

    for device in iter {
        if device.name().map(|n| n == name).unwrap_or(false) {
            return Ok(device);
        }
    }
    Err(format!("device not found: {name}"))
}

//
// We want: 48 kHz, f32, 256-frame buffers (~5.3 ms per side). Windows WASAPI
// in shared mode usually accepts this thanks to automatic format conversion.
// Devices are moody, so we probe a fallback chain with throwaway callbacks
// first, then build the real stream once with a config we know works.

const TARGET_RATE: u32 = 48_000;
const TARGET_BUFFER: u32 = 256;

fn candidate_configs() -> Vec<cpal::StreamConfig> {
    let mut configs = Vec::new();
    for &channels in &[1u16, 2] {
        configs.push(cpal::StreamConfig {
            channels,
            sample_rate: cpal::SampleRate(TARGET_RATE),
            buffer_size: cpal::BufferSize::Fixed(TARGET_BUFFER),
        });
        configs.push(cpal::StreamConfig {
            channels,
            sample_rate: cpal::SampleRate(TARGET_RATE),
            buffer_size: cpal::BufferSize::Default,
        });
    }
    configs
}

fn pick_input_config(device: &cpal::Device) -> Result<cpal::StreamConfig, String> {
    for cfg in candidate_configs() {
        let works = device
            .build_input_stream::<f32, _, _>(&cfg, |_d, _i| {}, |_e| {}, None)
            .is_ok();
        if works {
            return Ok(cfg);
        }
    }
    let fallback = device
        .default_input_config()
        .map_err(|e| format!("input device exposes no usable config: {e}"))?;
    Ok(cpal::StreamConfig {
        channels: fallback.channels(),
        sample_rate: fallback.sample_rate(),
        buffer_size: cpal::BufferSize::Default,
    })
}

fn pick_output_config(device: &cpal::Device) -> Result<cpal::StreamConfig, String> {
    for cfg in candidate_configs() {
        let works = device
            .build_output_stream::<f32, _, _>(&cfg, |_d, _i| {}, |_e| {}, None)
            .is_ok();
        if works {
            return Ok(cfg);
        }
    }
    let fallback = device
        .default_output_config()
        .map_err(|e| format!("output device exposes no usable config: {e}"))?;
    Ok(cpal::StreamConfig {
        channels: fallback.channels(),
        sample_rate: fallback.sample_rate(),
        buffer_size: cpal::BufferSize::Default,
    })
}

//
// Two grain readers drift through a delay line at `ratio` = 2^(st/12)
// while the write pointer advances at 1x. The readers are staggered by
// half a grain and shaped by Hann windows, whose half-period offset sums
// to exactly 1.0 - constant amplitude, no pumping. At each grain wrap the
// reader snaps back behind the writer; the snap lands where its own
// window is at zero, so it is inaudible. Near unity the shifter bypasses
// entirely: no extra latency when you are not using it.
//
// Everything here runs on the audio thread: allocation-free, lock-free.

const GRAIN: usize = 1536; // grain length in output samples (~32 ms @ 48k)
const DELAY_SIZE: usize = 8192; // must hold GRAIN * max_ratio + margin

/// Added latency when the shifter is active (not bypassed).
pub const PITCH_LATENCY_MS: f32 = GRAIN as f32 / TARGET_RATE as f32 * 1000.0;

struct PitchShifter {
    delay: Vec<f32>,
    write_abs: f64,   // absolute sample count since start
    readers: [f64; 2], // absolute read positions
    phases: [f32; 2], // grain phases, staggered by half
    ratio: f32,       // smoothed playback ratio
}

impl PitchShifter {
    fn new() -> Self {
        let write_abs = DELAY_SIZE as f64 * 4.0; // room behind for anchoring
        Self {
            delay: vec![0.0; DELAY_SIZE],
            write_abs,
            readers: [write_abs - GRAIN as f64, write_abs - GRAIN as f64],
            phases: [0.0, 0.5],
            ratio: 1.0,
        }
    }

    #[inline]
    fn read(&self, abs: f64) -> f32 {
        let i0 = abs.floor() as usize % DELAY_SIZE;
        let i1 = (i0 + 1) % DELAY_SIZE;
        let frac = (abs - abs.floor()) as f32;
        self.delay[i0] * (1.0 - frac) + self.delay[i1] * frac
    }

    #[inline]
    fn process(&mut self, input: f32, target_st: f32) -> f32 {
        // Write the incoming sample.
        let wi = self.write_abs as usize % DELAY_SIZE;
        self.delay[wi] = input;

        let target_ratio = (target_st / 12.0).exp2();

        // Hard bypass at unity: transparent pass-through, zero latency.
        if (target_ratio - 1.0).abs() < 1e-4 && (self.ratio - 1.0).abs() < 1e-4 {
            self.write_abs += 1.0;
            // Keep the readers anchored so leaving bypass is seamless.
            let anchor = self.write_abs - GRAIN as f64;
            self.readers = [anchor, anchor];
            return input;
        }

        // One-pole smoothing: no zipper noise while the knob turns.
        self.ratio += (target_ratio - self.ratio) * 0.0005;

        let mut out = 0.0f32;
        for i in 0..2 {
            let env = 0.5 - 0.5 * (std::f32::consts::TAU * self.phases[i]).cos();
            out += env * self.read(self.readers[i]);

            self.readers[i] += self.ratio as f64;
            self.phases[i] += 1.0 / GRAIN as f32;
            if self.phases[i] >= 1.0 {
                self.phases[i] -= 1.0;
                // Snap back behind the writer, masked by env == 0.
                self.readers[i] = self.write_abs - GRAIN as f64 * self.ratio as f64;
            }
        }

        self.write_abs += 1.0;
        out
    }
}

//
// Called on the engine thread; the returned streams never leave it.

fn build_duplex(
    input_name: &str,
    output_name: &str,
    shared: &Arc<Shared>,
    pitch_st: Arc<AtomicU32>,
    form_st: Arc<AtomicU32>,
    tune_amt: Arc<AtomicU32>,
    tune_scale: Arc<AtomicU32>,
    reverb_wet: Arc<AtomicU32>,
    monitor_on: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
) -> Result<(cpal::Stream, cpal::Stream, Option<cpal::Stream>, u32), String> {
    let input = find_device(true, input_name)?;
    let output = find_device(false, output_name)?;

    let in_cfg = pick_input_config(&input)?;
    let out_cfg = pick_output_config(&output)?;

    // ~2 seconds of mono headroom between the two clocks.
    let ring = ringbuf::HeapRb::<f32>::new(TARGET_RATE as usize * 2);
    let (mut producer, mut consumer) = ring.split();

    // -- input side: downmix to mono, push into the ring, track peak -----
    let in_shared = Arc::clone(shared);
    let in_channels = in_cfg.channels as usize;
    let input_stream = input
        .build_input_stream(
            &in_cfg,
            move |data: &[f32], _info: &cpal::InputCallbackInfo| {
                let mut peak = 0.0f32;
                for frame in data.chunks(in_channels) {
                    let v = frame.first().copied().unwrap_or(0.0);
                    peak = peak.max(v.abs());
                    if producer.push_slice(&[v]) == 0 {
                        in_shared.overruns.fetch_add(1, Ordering::Relaxed);
                    }
                }
                store_peak(&in_shared.peak_in, peak);
            },
            |err| eprintln!("[mutavox] input stream error: {err}"),
            None,
        )
        .map_err(|e| format!("failed to open input stream: {e}"))?;

    // -- autotune: a YIN detector on its own thread, fed by a ring tap --
    // The audio callback only pushes samples and reads the correction;
    // the O(N*tau) search never touches the audio thread.
    let corr = Arc::new(AtomicU32::new(0.0f32.to_bits()));
    let tune_ring = ringbuf::HeapRb::<f32>::new(tune::NEEDED * 4);
    let (mut tune_prod, mut tune_cons) = tune_ring.split();
    {
        let det_corr = Arc::clone(&corr);
        let det_amt = Arc::clone(&tune_amt);
        let det_scale = Arc::clone(&tune_scale);
        let det_alive = Arc::clone(&alive);
        std::thread::spawn(move || {
            let mut hist: Vec<f32> = Vec::with_capacity(tune::NEEDED);
            let mut chunk = [0.0f32; 512];
            loop {
                if !det_alive.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
                loop {
                    let n = tune_cons.pop_slice(&mut chunk);
                    if n == 0 {
                        break;
                    }
                    hist.extend_from_slice(&chunk[..n]);
                }
                let excess = hist.len().saturating_sub(tune::NEEDED);
                if excess > 0 {
                    hist.drain(..excess);
                }
                if hist.len() < tune::NEEDED {
                    continue;
                }
                let amt = f32::from_bits(det_amt.load(Ordering::Relaxed));
                if amt <= 1e-3 {
                    det_corr.store(0.0f32.to_bits(), Ordering::Relaxed);
                    continue; // tuned off: spend no CPU on detection
                }
                let reading = tune::detect(&hist, TARGET_RATE);
                let scale = tune::unpack_scale(det_scale.load(Ordering::Relaxed));
                let c = reading
                    .f0
                    .map(|f0| match scale {
                        Some(s) => tune::scale_correction(f0, s),
                        None => tune::chromatic_correction(f0),
                    })
                    .unwrap_or(0.0);
                det_corr.store(c.to_bits(), Ordering::Relaxed);
            }
        });
    }

    // -- output side: pop -> pitch(+tune) -> formants -> reverb -> out ---
    // Plus a monitor ring: a tap of PROCESSED voice for the headphones.
    let out_shared = Arc::clone(shared);
    let out_channels = out_cfg.channels as usize;
    let out_corr = Arc::clone(&corr);
    let out_tune = Arc::clone(&tune_amt);
    let out_wet = Arc::clone(&reverb_wet);
    let mon_ring = ringbuf::HeapRb::<f32>::new(16384);
    let (mut mon_prod, mut mon_cons) = mon_ring.split();
    let mut shifter = PitchShifter::new();
    let mut formant = FormantShifter::new();
    let mut reverb = Reverb::new();
    let output_stream = output
        .build_output_stream(
            &out_cfg,
            move |data: &mut [f32], _info: &cpal::OutputCallbackInfo| {
                let frames = data.len() / out_channels;
                let st = f32::from_bits(pitch_st.load(Ordering::Relaxed));
                let fst = f32::from_bits(form_st.load(Ordering::Relaxed));
                let amt = f32::from_bits(out_tune.load(Ordering::Relaxed));
                let corr = f32::from_bits(out_corr.load(Ordering::Relaxed));
                let wet = f32::from_bits(out_wet.load(Ordering::Relaxed));
                let tuned_st = st + amt * corr;
                let mut peak = 0.0f32;
                for i in 0..frames {
                    let mut frame = [0.0f32];
                    if consumer.pop_slice(&mut frame) == 0 {
                        out_shared.underruns.fetch_add(1, Ordering::Relaxed);
                    }
                    let v_raw = frame[0];
                    tune_prod.push_slice(&[v_raw]); // tap for the detector
                    let v = shifter.process(v_raw, tuned_st);
                    let v = formant.process(v, fst);
                    let v = reverb.process(v, wet);
                    mon_prod.push_slice(&[v]); // headphones hear the cable
                    peak = peak.max(v.abs());
                    for c in 0..out_channels {
                        data[i * out_channels + c] = v;
                    }
                }
                store_peak(&out_shared.peak_out, peak);
            },
            |err| eprintln!("[mutavox] output stream error: {err}"),
            None,
        )
        .map_err(|e| format!("failed to open output stream: {e}"))?;

    let buffer_frames = match (in_cfg.buffer_size, out_cfg.buffer_size) {
        (cpal::BufferSize::Fixed(a), cpal::BufferSize::Fixed(b)) => a.max(b),
        _ => TARGET_BUFFER, // Default size is decided by the driver; show our ask
    };

    // -- monitor tap: a second stream on the DEFAULT output (usually  --
    // -- headphones) playing the processed-voice ring, gated by a     --
    // -- smoothed atomic so toggling never clicks.                    --
    let mon_gate = Arc::clone(&monitor_on);
    let mon_stream: Option<cpal::Stream> = cpal::default_host()
        .default_output_device()
        .and_then(|dev| {
            let cfg = pick_output_config(&dev).ok()?;
            let ch = cfg.channels as usize;
            let mut gain = 0.0f32; // FnMut state: the fade
            dev.build_output_stream(
                &cfg,
                move |data: &mut [f32], _info: &cpal::OutputCallbackInfo| {
                    let target = if mon_gate.load(Ordering::Relaxed) {
                        1.0f32
                    } else {
                        0.0f32
                    };
                    gain += (target - gain) * 0.002;
                    let frames = data.len() / ch;
                    for i in 0..frames {
                        let mut s = [0.0f32];
                        mon_cons.pop_slice(&mut s);
                        let v = s[0] * gain;
                        for c in 0..ch {
                            data[i * ch + c] = v;
                        }
                    }
                },
                |_err| {},
                None,
            )
            .ok()
            .map(|s| {
                let _ = s.play();
                s
            })
        });

    Ok((input_stream, output_stream, mon_stream, buffer_frames))
}


impl EngineState {
    pub fn start(&self, input_name: &str, output_name: &str) -> Result<EngineStatus, String> {
        // Stop any previous session first.
        {
            let mut slot = self.running.lock().unwrap();
            if let Some(old) = slot.take() {
                let _ = old.cmd_tx.send(Cmd::Stop);
            }
        }

        let shared = Arc::new(Shared::new());
        let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<u32, String>>();

        let thread_shared = Arc::clone(&shared);
        let thread_pitch = Arc::clone(&self.pitch_st);
        let thread_form = Arc::clone(&self.form_st);
        let thread_tune = Arc::clone(&self.tune_amt);
        let thread_scale = Arc::clone(&self.tune_scale);
        let thread_wet = Arc::clone(&self.reverb_wet);
        let thread_mon = Arc::clone(&self.monitor_on);
        let alive = Arc::new(AtomicBool::new(true));
        let thread_alive = Arc::clone(&alive);
        let input_name = input_name.to_string();
        let output_name = output_name.to_string();
        std::thread::spawn(move || {
            match build_duplex(
                &input_name,
                &output_name,
                &thread_shared,
                thread_pitch,
                thread_form,
                thread_tune,
                thread_scale,
                thread_wet,
                thread_mon,
                thread_alive,
            ) {
                Ok((input_stream, output_stream, mon_stream, buffer_frames)) => {
                    let played = input_stream
                        .play()
                        .map_err(|e| format!("failed to start input: {e}"))
                        .and_then(|_| {
                            output_stream
                                .play()
                                .map_err(|e| format!("failed to start output: {e}"))
                        });
                    match played {
                        Ok(()) => {
                            let _ = ready_tx.send(Ok(buffer_frames));
                            // Park until told to stop; all streams live and
                            // die here, monitor included.
                            for cmd in cmd_rx {
                                match cmd {
                                    Cmd::Stop => break,
                                }
                            }
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(e));
                        }
                    }
                    drop((input_stream, output_stream, mon_stream));
                    alive.store(false, Ordering::Relaxed); // retire detector
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                }
            }
        });

        let buffer_frames = ready_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "engine thread did not report back".to_string())?
            .map_err(|e| format!("engine failed to start: {e}"))?;

        let handle = EngineHandle {
            cmd_tx,
            shared,
            sample_rate: TARGET_RATE,
            buffer_frames,
        };

        let status = EngineStatus {
            running: true,
            sample_rate: handle.sample_rate,
            buffer_frames: handle.buffer_frames,
            latency_ms: handle.buffer_frames as f32 * 2.0 * 1000.0 / handle.sample_rate as f32,
            peak_in: 0.0,
            peak_out: 0.0,
            underruns: 0,
            overruns: 0,
        };

        *self.running.lock().unwrap() = Some(handle);

        Ok(status)
    }

    pub fn stop(&self) {
        let mut slot = self.running.lock().unwrap();
        if let Some(handle) = slot.take() {
            let _ = handle.cmd_tx.send(Cmd::Stop);
        }
    }

    /// Set the pitch shift in semitones; takes effect on the audio thread
    /// within one buffer, smoothed (no zipper).
    pub fn set_pitch(&self, semitones: f32) {
        self.pitch_st
            .store(semitones.to_bits(), Ordering::Relaxed);
    }

    /// Set the formant shift in semitones.
    pub fn set_formant(&self, semitones: f32) {
        self.form_st
            .store(semitones.to_bits(), Ordering::Relaxed);
    }

    /// Set the autotune amount (0..1).
    pub fn set_tune(&self, amount: f32) {
        self.tune_amt.store(amount.to_bits(), Ordering::Relaxed);
    }

    /// Set the tune scale (packed; 0 = chromatic).
    pub fn set_scale(&self, packed: u32) {
        self.tune_scale.store(packed, Ordering::Relaxed);
    }

    /// Set the reverb wet mix (0..1).
    pub fn set_reverb(&self, wet: f32) {
        self.reverb_wet.store(wet.to_bits(), Ordering::Relaxed);
    }

    /// Monitor on/off (hear what the cable hears, on default output).
    pub fn set_monitor(&self, on: bool) {
        self.monitor_on.store(on, Ordering::Relaxed);
    }

    #[allow(dead_code)] // kept for future callers that sync from the engine side
    pub fn pitch(&self) -> f32 {
        f32::from_bits(self.pitch_st.load(Ordering::Relaxed))
    }

    pub fn status(&self) -> EngineStatus {
        let slot = self.running.lock().unwrap();
        match slot.as_ref() {
            Some(h) => EngineStatus {
                running: true,
                sample_rate: h.sample_rate,
                buffer_frames: h.buffer_frames,
                latency_ms: h.buffer_frames as f32 * 2.0 * 1000.0 / h.sample_rate as f32,
                peak_in: take_peak(&h.shared.peak_in),
                peak_out: take_peak(&h.shared.peak_out),
                underruns: h.shared.underruns.load(Ordering::Relaxed),
                overruns: h.shared.overruns.load(Ordering::Relaxed),
            },
            None => EngineStatus {
                running: false,
                sample_rate: 0,
                buffer_frames: 0,
                latency_ms: 0.0,
                peak_in: 0.0,
                peak_out: 0.0,
                underruns: 0,
                overruns: 0,
            },
        }
    }
}
