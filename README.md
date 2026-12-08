<div align="center">

<img src="app-icon.png" width="128" alt="Mutavox logo">

# MUTAVOX

**Mutate your voice.**<br>
A live voice mutator with the soul of an analog studio rack — speak, turn the knobs,
become someone else. One small native program: no browser engine, no accounts.
Pure real-time DSP today; AI voice conversion is on the roadmap.

<a href="#highlights">⚡ Highlights</a> •
<a href="#benchmarks">📊 Benchmarks</a> •
<a href="#quick-start">🛠️ Quick Start</a> •
<a href="#signal-path">🎚️ Signal Path</a> •
<a href="#faq">❓ FAQ</a> •
<a href="#roadmap">🗺️ Roadmap</a> •
<a href="#license">📜 License</a>

![Rust](https://img.shields.io/badge/rust-1.96%2B-dea584?logo=rust)
![UI](https://img.shields.io/badge/ui-GPUI%20%2F%20GPU--native-A855F7)
![Platform](https://img.shields.io/badge/platform-Windows-0078d6)
![RAM](https://img.shields.io/badge/RAM-%7E50%20MB%20%2F%201%20process-3ba55c)
![Binary](https://img.shields.io/badge/binary-%7E9%20MB-5865F2)
![Tests](https://img.shields.io/badge/tests-12%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)

<img src="docs/screenshots/ye-mode.png" width="820" alt="MUTAVOX with the YE preset armed: pitch and formant down, hard-tune at 100% in A minor, a touch of room">

</div>

> [!NOTE]
> Wear headphones while testing. Routing your mic straight to speakers will feed back.

<a id="highlights"></a>
## ⚡ Highlights

- 🪶 **Light:** one native process, ~50 MB of RAM, a ~9 MB binary. No Electron, no WebView, no browser engine anywhere.
- 🧮 **Real DSP, built from scratch:** granular pitch shifting, LPC formant control, a YIN hard-tune autotune and an FDN-8 reverb — all hand-written Rust, all covered by offline tests. Pure math that runs on any machine, and the stage for the AI voice conversion to come.
- 🎛️ **A rack, not a form:** custom-drawn ivory knobs with detents and fine mode, scrolling level meters, typed value entry, one-click voice presets.
- 😈 **Independent formant control:** pitch down *and* keep (or reshape) the vocal tract — a demon that sounds like a demon, not a slowed-down human.
- 🎼 **Autotune with a musical key:** snap to any of 25 scales, from chromatic to A minor, with a clarity gate that never retunes consonants or silence.
- 🔌 **One-click Discord routing:** the ROUTE row installs VB-Audio's free virtual cable for you — downloaded from the official source, verified signatures, and the app watches for the device to appear. Plus a **MON** button to hear exactly what Discord hears.
- 🔓 **Open and honest:** MIT license, OFL fonts with attribution, xrun and latency telemetry always on screen.

<a id="benchmarks"></a>
## 📊 Benchmarks

Measured on the release build, Windows 11, idle after start:

| | MUTAVOX |
| --- | --- |
| Processes | **1** |
| RAM, working set | **~51 MB** (60 MB with the monitor stream on) |
| RAM, private | **~50 MB** |
| Binary | **8.8 MB** |
| Round-trip latency, clean | **~11 ms** (256-frame buffers) |
| Round-trip latency, pitch on | **+ ~32 ms** (grain) |
| Round-trip latency, formants on | **+ ~11 ms** (analysis frame) |
| Round-trip latency, reverb | **+0 ms** (parallel wet) |

Electron-style voice changers carry a whole browser: several processes and hundreds of MB.
MUTAVOX draws its own pixels on the GPU and keeps the audio path free of garbage-collection
pauses entirely — the DSP thread never allocates and never locks.

<a id="quick-start"></a>
## 🛠️ Quick Start (build from source)

You need Rust 1.96+ with the MSVC toolchain (the default on Windows).

```powershell
git clone https://github.com/blitzprogramer/mutavox.git
cd mutavox
cargo run --release -p mutavox
```

The first build compiles about 712 crates — around ten minutes. Later builds are seconds.
The binary lands in `target\release\mutavox.exe`.

Then:

1. Put headphones on. Really.
2. Pick your mic under **INPUT** and your headphones under **OUTPUT** (devices hot-plug — the
   list refreshes on its own).
3. Press **STANDBY** → **LIVE** and talk. You should hear yourself, ~11 ms later.
4. Turn knobs. Try **DEMON**, then arm **YE** and sing something you know is out of tune.

<details>
<summary><b>Running the tests</b></summary>

```powershell
cargo test -p mutavox
```

Twelve tests cover the DSP kernels: bypass transparency, bounded output on noise, pitch
preservation under formant shifts, YIN voicing decisions, scale snapping and packing, reverb
tail decay. They have caught real bugs before any ear had to.

</details>

<details>
<summary><b>Using it with Discord or OBS</b></summary>

**Discord:** the **ROUTE** row installs the free
[VB-Audio Virtual Cable](https://vb-audio.com/Cable/) in one click. MUTAVOX downloads the
official driver pack straight from `download.vb-audio.com` (verified TLS, EV certificate),
unpacks its signed setup and runs it on your confirmation — Windows shows the UAC prompt, and
the device shows up by itself within seconds. Then **USE** points the output at **CABLE
Input**, and Discord takes **CABLE Output** as the microphone. Press **MON** to hear exactly
what Discord hears, on your own headphones.

**OBS only, no cable at all:** add an *Application Audio Capture* source and pick **mutavox**.
OBS grabs the mutated voice straight from the process — no virtual device, no setup.

</details>

<a id="signal-path"></a>
## 🎚️ Signal Path

```
 mic ──▶ duplex engine ──▶ mono bus ──▶ pitch ◀── autotune (YIN, keyed)
                                │           (controller)
                                ▼
                            formants ──▶ reverb ──┬─▶ meters ──▶ output (cable)
                                                 └─▶ MON (headphones)
```

| Module | File | How it works |
| --- | --- | --- |
| Pitch | `app/src/audio.rs` | Granular: two Hann-windowed grain readers staggered half a grain over a delay line; their envelopes sum to exactly 1. Bypasses bit-exact at 0. |
| Formants | `app/src/formant.rs` | LPC per frame: whiten through the frame's own envelope, resynthesize through the envelope of the tape-rate reread. Pitch stays, throat size moves. |
| Autotune | `app/src/tune.rs` | YIN detector on its own thread (fed by a lock-free ring) snaps to the nearest note of the chosen scale and steers the pitch shifter. Unvoiced frames are left alone. |
| Reverb | `app/src/reverb.rs` | Feedback delay network: 8 lines, Hadamard feedback matrix, per-line dampers. RT60 ≈ 1.4 s, dry path bit-exact. |
| Routing | `app/src/cable.rs` | One-click VB-Cable: guided download from the vendor, signature-verified, watchdog-closed. |
| UI | `app/src/main.rs` | GPUI: knobs, meters and typography drawn on the GPU, no DOM, no webview. |

<a id="faq"></a>
## ❓ FAQ

<details>
<summary><b>Why no Electron / Tauri webview?</b></summary>

Measured on the same machine: a Tauri build idled at ~370 MB across 7 processes (WebView2's
floor), the GPUI build at ~51 MB in one. Discord's own rewrite ("Phoenix") took the same
direction for the same reason.

</details>

<details>
<summary><b>Is this AI voice cloning?</b></summary>

Not yet — v1 is deterministic, real-time DSP that runs on any machine. AI voice conversion
(speak *as* a specific voice) is the v2 goal, targeting local inference on consumer AMD GPUs
via DirectML, plugged into the same rack.

</details>

<details>
<summary><b>Does it need a powerful GPU?</b></summary>

No. The only GPU work is drawing the panel. The audio runs on the CPU and idles near 0%.

</details>

<details>
<summary><b>Why does pitch alone sound "chipmunked"?</b></summary>

Because shifting pitch shifts formants too. That's what the FORMANT knob is for: bring it down
along with pitch and the voice stays human. This is also the fix for the classic
"sped-up recording" feeling of cheap shifters.

</details>

<details>
<summary><b>What exactly does the one-click installer download?</b></summary>

The official VB-Cable driver pack, straight from `download.vb-audio.com` over verified HTTPS.
The server holds an EV certificate for Burel Vincent Entreprise individuelle (the author of
VB-Cable), and every executable in the pack carries his Authenticode signature — the same
identity on both ends. Nothing is mirrored, bundled or run silently: Windows shows you the UAC
prompt, and the vendor's own installer does the work.

</details>

<details>
<summary><b>Latency numbers — why do they change?</b></summary>

The readout is honest: each active module contributes its real cost, shown live. Clean pass is
~11 ms; pitch adds one grain (~32 ms), formants one frame (~11 ms), reverb nothing (parallel).

</details>

<a id="roadmap"></a>
## 🗺️ Roadmap

- 🤖 **v2 research:** local AI voice conversion (ONNX / DirectML benchmark on consumer AMD cards)
- 📻 More rack: echo, radio/telephone filter, ring modulator, output compressor
- ⌨️ Global hotkeys for presets (change voice mid-game)
- 🔊 Built-in clip recorder
- 🐧 Linux support (GPUI is cross-platform; the audio engine needs a PipeAudio/ALSA backend)

<a id="contributing"></a>
## 🤝 Contributing

Bug reports, ideas and pull requests are welcome - see
[CONTRIBUTING](.github/CONTRIBUTING.md) for the house rules (the audio path
never allocates, never locks), the [code of conduct](.github/CODE_OF_CONDUCT.md)
and the [security policy](.github/SECURITY.md). Every file is in English and
Polish.

<a id="license"></a>
## 📜 License

MUTAVOX is released under the [MIT License](LICENSE).

The bundled fonts — Barlow Semi Condensed and JetBrains Mono — are licensed under the
SIL Open Font License 1.1 (see `app/assets/fonts/LICENSES.txt`).

<div align="center">
<sub>Made with 🦀 and a soldering iron.</sub>
</div>
