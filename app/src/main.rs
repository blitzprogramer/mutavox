// MUTAVOX - panel (GPUI): patch & knobs left, listen & switch right.
//
// Direction (studio-rack world): charcoal chassis, ivory silkscreen,
// one warm orange that only appears where signal lives. The meters are
// the moment; everything else is quiet chrome.
//
// Structure:
//   [brand strip]
//   [input/output rows]
//   [pitch knob row]
//   [power bar]
//   [scope: IN/OUT meters + readouts + status]
//   [footnote]

// No console window in release; debug keeps it for audio error logs.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai;
mod audio;
mod cable;
mod formant;
mod pickle;
mod reverb;
mod tune;

use std::time::Duration;

use std::sync::Arc;

use gpui::{
    App, Application, Bounds, Context, CursorStyle, FocusHandle, Focusable, Pixels, Rgba, Render,
    SharedString, TitlebarOptions, Window, WindowBounds, WindowOptions, canvas, div, point,
    prelude::*, px, rgb, size,
};

// Chassis -> panel -> inset -> hairline, ivory text roles, warm orange.
// (rgb() is not const in gpui 0.2, so the palette lives in tiny fns.)

fn chassis() -> Rgba {
    rgb(0x16130E)
}
fn panel() -> Rgba {
    rgb(0x1D1913)
}
fn inset() -> Rgba {
    rgb(0x14110C)
}
fn hairline() -> Rgba {
    rgb(0x322A1A)
}
fn hairline_lit() -> Rgba {
    rgb(0x4A4128)
}
fn ivory() -> Rgba {
    rgb(0xE8DFC9)
}
fn dim() -> Rgba {
    rgb(0x9A8F77)
}
fn muted() -> Rgba {
    rgb(0x6A6150)
}
fn accent() -> Rgba {
    // Mutagen violet - the one accent, same discipline the orange had:
    // flat color, no gradients, it only ever marks where signal lives.
    rgb(0xA855F7)
}
fn error_red() -> Rgba {
    rgb(0xD84A3A)
}

const SANS: &str = "Barlow Semi Condensed";
const MONO: &str = "JetBrains Mono";

const HIST: usize = 110; // columns of meter history


struct SignalPath {
    engine: audio::EngineState,
    devices: audio::DeviceList,
    sel_in: usize,
    sel_out: usize,
    running: bool,
    xruns: u32,
    latency_ms: f32,
    sample_rate: u32,
    buffer_frames: u32,
    hist_in: Vec<f32>,
    hist_out: Vec<f32>,
    message: String,
    message_is_error: bool,
    pitch_st: f32,
    form_st: f32,
    tune_st: f32,
    reverb_st: f32,
    scale_idx: usize,
    knob_dragging: Option<KnobKind>,
    last_x: f32,
    last_y: f32,
    focus: FocusHandle,
    editing: Option<KnobKind>,
    edit_buf: String,
    /// Set by a readout click so the root click-away handler (which runs
    /// later, in the bubble phase) does not immediately commit that edit.
    edit_guard: bool,
    /// One-click VB-Cable flow state.
    cable_flow: Arc<cable::CableShared>,
    /// True while the user is inside the guided install flow, so the
    /// watchdog auto-selects the fresh cable as the output.
    cable_armed: bool,
    /// Previous detection result, for transitions.
    cable_was: Option<usize>,
    /// Monitor: also hear the processed voice on the default output.
    monitor: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum KnobKind {
    Pitch,
    Formant,
    Tune,
    Reverb,
}

// (name, pitch, formant, tune, reverb, scale idx) - one click, one voice.
// YE sings in A minor with a room around it.
const PRESETS: [(&str, f32, f32, f32, f32, usize); 4] = [
    ("CLEAN", 0.0, 0.0, 0.0, 0.0, 0),
    ("DEMON", -5.0, -2.0, 0.0, 0.15, 0),
    ("CHIPMUNK", 7.0, 2.0, 0.0, 0.0, 0),
    ("YE", -2.0, -1.0, 1.0, 0.25, 22),
];

const NOTE_NAMES: [&str; 12] = [
    "C", "C#", "D", "D#", "E", "F", "F#", "G", "G#", "A", "A#", "B",
];

/// 25 scale options: chromatic, 12 majors, 12 minors.
const SCALE_COUNT: usize = 25;

fn scale_label(idx: usize) -> String {
    match idx {
        0 => "Chromatic".into(),
        n if n < 13 => format!("{} major", NOTE_NAMES[n - 1]),
        n => format!("{} minor", NOTE_NAMES[n - 13]),
    }
}

fn scale_pack(idx: usize) -> u32 {
    match idx {
        0 => tune::CHROMATIC,
        n => tune::pack_scale(((n - 1) % 12) as u8, n > 12),
    }
}

fn to_meter(peak: f32) -> f32 {
    // -60..0 dB mapped to 0..1, like every real meter.
    let db = 20.0 * peak.max(1e-6).log10();
    ((db + 60.0) / 60.0).clamp(0.0, 1.0)
}

impl SignalPath {
    fn knob_get(&self, kind: KnobKind) -> f32 {
        match kind {
            KnobKind::Pitch => self.pitch_st,
            KnobKind::Formant => self.form_st,
            KnobKind::Tune => self.tune_st,
            KnobKind::Reverb => self.reverb_st,
        }
    }

    fn knob_apply(&mut self, kind: KnobKind, v: f32, cx: &mut Context<Self>) {
        match kind {
            KnobKind::Pitch => {
                let v = v.clamp(-12.0, 12.0);
                self.pitch_st = v;
                self.engine.set_pitch(v);
            }
            KnobKind::Formant => {
                let v = v.clamp(-12.0, 12.0);
                self.form_st = v;
                self.engine.set_formant(v);
            }
            KnobKind::Tune => {
                let v = v.clamp(0.0, 1.0);
                self.tune_st = v;
                self.engine.set_tune(v);
            }
            KnobKind::Reverb => {
                let v = v.clamp(0.0, 1.0);
                self.reverb_st = v;
                self.engine.set_reverb(v);
            }
        }
        cx.notify();
    }

    fn cycle_scale(&mut self, delta: isize, cx: &mut Context<Self>) {
        self.scale_idx =
            ((self.scale_idx as isize + delta).rem_euclid(SCALE_COUNT as isize)) as usize;
        self.engine.set_scale(scale_pack(self.scale_idx));
        cx.notify();
    }

    /// One-click Discord/OBS routing: point the output at the VB-Cable
    /// input. The device watchdog picks a freshly installed cable up on
    /// its own, so SET UP -> install -> USE needs no restart.
    fn use_cable_output(&mut self, cx: &mut Context<Self>) {
        if let Some(idx) = audio::find_cable_output(&self.devices) {
            if self.sel_out != idx {
                self.sel_out = idx;
                if self.running {
                    self.engine.stop();
                    self.running = false;
                    self.message = "Device changed - press Live".into();
                    self.message_is_error = false;
                }
            }
            cx.notify();
        }
    }

    // ---- typed value entry on the readouts ----

    fn edit_begin(&mut self, kind: KnobKind, cx: &mut Context<Self>) {
        self.knob_dragging = None;
        self.editing = Some(kind);
        // Tune edits in percent (0..100); the others in semitones.
        self.edit_buf = match kind {
            KnobKind::Tune | KnobKind::Reverb => {
                format!("{:.0}", self.knob_get(kind) * 100.0)
            }
            _ => format!("{:.1}", self.knob_get(kind)),
        };
        cx.notify();
    }

    fn edit_commit(&mut self, cx: &mut Context<Self>) {
        if let Some(kind) = self.editing.take() {
            let scale = match kind {
                KnobKind::Tune | KnobKind::Reverb => 1.0 / 100.0,
                _ => 1.0,
            };
            if let Ok(v) = self.edit_buf.trim().parse::<f32>() {
                self.knob_apply(kind, v * scale, cx);
            } else {
                cx.notify();
            }
        }
    }

    fn edit_cancel(&mut self, cx: &mut Context<Self>) {
        if self.editing.take().is_some() {
            cx.notify();
        }
    }

    fn edit_key(&mut self, ks: &gpui::Keystroke, cx: &mut Context<Self>) {
        let Some(_kind) = self.editing else { return };
        match ks.key.as_ref() {
            "enter" => self.edit_commit(cx),
            "escape" => self.edit_cancel(cx),
            "backspace" => {
                self.edit_buf.pop();
                cx.notify();
            }
            _ => {
                if let Some(c) = ks.key_char.as_deref() {
                    let ch = c.chars().next().unwrap_or('\0');
                    let ok = ch.is_ascii_digit()
                        || ((ch == '-' || ch == '+') && self.edit_buf.is_empty())
                        || (ch == '.' && !self.edit_buf.contains('.'));
                    if ok {
                        self.edit_buf.push(ch);
                        cx.notify();
                    }
                }
            }
        }
    }

    fn apply_preset(&mut self, idx: usize, cx: &mut Context<Self>) {
        let (_, pitch, form, tune, reverb, scale) = PRESETS[idx];
        self.edit_cancel(cx);
        self.knob_apply(KnobKind::Pitch, pitch, cx);
        self.knob_apply(KnobKind::Formant, form, cx);
        self.knob_apply(KnobKind::Tune, tune, cx);
        self.knob_apply(KnobKind::Reverb, reverb, cx);
        self.scale_idx = scale;
        self.engine.set_scale(scale_pack(scale));
        cx.notify();
    }

    fn selected_input(&self) -> String {
        self.devices
            .inputs
            .get(self.sel_in)
            .map(|d| d.name.clone())
            .unwrap_or_default()
    }

    fn selected_output(&self) -> String {
        self.devices
            .outputs
            .get(self.sel_out)
            .map(|d| d.name.clone())
            .unwrap_or_default()
    }

    /// Blocking re-enumeration; fine on a click, not on the UI tick.
    fn refresh_devices(&mut self) {
        if let Ok(list) = audio::list_audio_devices() {
            self.apply_devices(list);
        }
    }

    /// Swap in a fresh device list, keeping the current selection pointed
    /// at the same device (by name) when it still exists. Falls back to
    /// the system default, then to the first device.
    fn apply_devices(&mut self, list: audio::DeviceList) {
        if list == self.devices {
            return; // nothing changed, nothing to do
        }
        let old_in = self
            .devices
            .inputs
            .get(self.sel_in)
            .map(|d| d.name.clone());
        let old_out = self
            .devices
            .outputs
            .get(self.sel_out)
            .map(|d| d.name.clone());

        self.sel_in = old_in
            .and_then(|n| list.inputs.iter().position(|d| d.name == n))
            .or_else(|| list.inputs.iter().position(|d| d.is_default))
            .unwrap_or(0)
            .min(list.inputs.len().saturating_sub(1));
        self.sel_out = old_out
            .and_then(|n| list.outputs.iter().position(|d| d.name == n))
            .or_else(|| list.outputs.iter().position(|d| d.is_default))
            .unwrap_or(0)
            .min(list.outputs.len().saturating_sub(1));

        self.devices = list;
    }

    fn tick(&mut self, cx: &mut Context<Self>) {
        // Watch for the cable appearing mid-flow: auto-select it.
        let now = audio::find_cable_output(&self.devices);
        if now.is_some() && self.cable_was.is_none() && self.cable_armed {
            self.cable_armed = false;
            self.sel_out = now.unwrap();
            if self.running {
                self.engine.stop();
                self.running = false;
            }
            self.message = "Cable ready - output set, press Live".into();
            self.message_is_error = false;
            cx.notify();
        }
        self.cable_was = now;

        if self.running {
            let s = self.engine.status();
            self.xruns = s.underruns + s.overruns;
            self.hist_in.remove(0);
            self.hist_in.push(to_meter(s.peak_in));
            self.hist_out.remove(0);
            self.hist_out.push(to_meter(s.peak_out));
            cx.notify();
        }
    }

    fn toggle_power(&mut self, cx: &mut Context<Self>) {
        if self.running {
            self.engine.stop();
            self.running = false;
            self.hist_in.iter_mut().for_each(|v| *v = 0.0);
            self.hist_out.iter_mut().for_each(|v| *v = 0.0);
            self.message = "Standby".into();
            self.message_is_error = false;
        } else {
            match self.engine.start(&self.selected_input(), &self.selected_output()) {
                Ok(s) => {
                    self.running = true;
                    self.engine.set_pitch(self.pitch_st);
                    self.engine.set_formant(self.form_st);
                    self.engine.set_tune(self.tune_st);
                    self.engine.set_reverb(self.reverb_st);
                    self.engine.set_scale(scale_pack(self.scale_idx));
                    self.engine.set_monitor(self.monitor);
                    self.sample_rate = s.sample_rate;
                    self.buffer_frames = s.buffer_frames;
                    self.latency_ms = s.latency_ms;
                    self.message = "Live - talk, you should hear yourself".into();
                    self.message_is_error = false;
                }
                Err(e) => {
                    self.message = format!("Start failed: {e}");
                    self.message_is_error = true;
                }
            }
        }
        cx.notify();
    }

    fn cycle_device(&mut self, is_input: bool, delta: isize, cx: &mut Context<Self>) {
        // A click is also a natural "I just plugged something in" moment -
        // re-enumerate first so freshly connected devices show up.
        self.refresh_devices();
        let (sel, len) = if is_input {
            (self.sel_in, self.devices.inputs.len())
        } else {
            (self.sel_out, self.devices.outputs.len())
        };
        if len == 0 {
            return;
        }
        let next = ((sel as isize + delta).rem_euclid(len as isize)) as usize;
        if is_input {
            self.sel_in = next;
        } else {
            self.sel_out = next;
        }
        if self.running {
            // Routing change means re-patching: stop, let the operator re-arm.
            self.engine.stop();
            self.running = false;
            self.message = "Device changed - press Live".into();
            self.message_is_error = false;
        }
        cx.notify();
    }
}


fn circle(cx: f32, cy: f32, r: f32) -> gpui::Path<Pixels> {
    // Full circle via two half-arcs - the pattern from gpui's own examples.
    let mut b = gpui::PathBuilder::fill();
    b.move_to(point(px(cx + r), px(cy)));
    b.arc_to(
        point(px(r), px(r)),
        px(0.0),
        false,
        false,
        point(px(cx - r), px(cy)),
    );
    b.arc_to(
        point(px(r), px(r)),
        px(0.0),
        false,
        false,
        point(px(cx + r), px(cy)),
    );
    b.close();
    b.build().unwrap()
}

fn paint_knob(
    bounds: Bounds<Pixels>,
    window: &mut Window,
    pos: f32,
    dragging: bool,
    unipolar: bool,
) {
    let cx = f32::from(bounds.origin.x) + f32::from(bounds.size.width) / 2.0;
    let cy = f32::from(bounds.origin.y) + f32::from(bounds.size.height) / 2.0;
    let r = 26.0;
    let pt = |radius: f32, ang: f32| {
        let a = ang.to_radians();
        point(px(cx + radius * a.sin()), px(cy - radius * a.cos()))
    };

    window.paint_path(circle(cx, cy, r + 3.0), rgb(0x0D0B07));
    window.paint_path(circle(cx, cy, r), if dragging { rgb(0xF6EEDC) } else { ivory() });

    // Engagement ring: a quiet ivory hairline while the hand is on the knob.
    if dragging {
        let mut b = gpui::PathBuilder::stroke(px(1.5));
        b.move_to(point(px(cx + r + 6.0), px(cy)));
        b.arc_to(
            point(px(r + 6.0), px(r + 6.0)),
            px(0.0),
            false,
            false,
            point(px(cx - r - 6.0), px(cy)),
        );
        b.arc_to(
            point(px(r + 6.0), px(r + 6.0)),
            px(0.0),
            false,
            false,
            point(px(cx + r + 6.0), px(cy)),
        );
        if let Ok(p) = b.build() {
            let mut c = ivory();
            c.a = 0.35;
            window.paint_path(p, c);
        }
    }

    let angle = pos * 135.0;
    {
        let mut b = gpui::PathBuilder::stroke(px(4.0));
        b.move_to(pt(r * 0.30, angle));
        b.line_to(pt(r * 0.85, angle));
        if let Ok(p) = b.build() {
            window.paint_path(p, chassis());
        }
    }

    for i in 0..=8 {
        let a = -135.0 + i as f32 * 33.75;
        let mut b = gpui::PathBuilder::stroke(px(1.4));
        b.move_to(pt(r + 7.0, a));
        b.line_to(pt(r + 12.0, a));
        if let Ok(p) = b.build() {
            window.paint_path(p, dim());
        }
    }

    // Value arc: bipolar knobs grow from the top (12 o'clock) toward the
    // pointer; unipolar ones grow from the left end of the span. Gone at
    // rest either way. The accent lives where the signal lives.
    let (a0, a1) = if unipolar {
        (-135.0, angle)
    } else if angle > 0.0 {
        (0.0, angle)
    } else {
        (angle, 0.0)
    };
    if a1 - a0 > 0.75 {
        let steps = 24;
        let mut b = gpui::PathBuilder::stroke(px(2.5));
        for i in 0..=steps {
            let a = a0 + (i as f32 / steps as f32) * (a1 - a0);
            let p = pt(r + 15.0, a);
            if i == 0 {
                b.move_to(p);
            } else {
                b.line_to(p);
            }
        }
        if let Ok(p) = b.build() {
            window.paint_path(p, accent());
        }
    }
}


fn paint_scope(bounds: Bounds<Pixels>, window: &mut Window, hist_in: &[f32], hist_out: &[f32]) {
    let pad = 6.0;
    let plot_w = f32::from(bounds.size.width) - pad * 2.0;
    let lane_h = 30.0;
    let lane_gap = 14.0;
    let top = f32::from(bounds.origin.y) + pad;
    let left = f32::from(bounds.origin.x) + pad;
    let col_w = plot_w / HIST as f32;

    for (lane_idx, hist) in [hist_in, hist_out].iter().enumerate() {
        let lane_top = top + lane_idx as f32 * (lane_h + lane_gap);
        let mid = lane_top + lane_h / 2.0;

        // Baseline hairline.
        let mut b = gpui::PathBuilder::stroke(px(1.0));
        b.move_to(point(px(left), px(mid)));
        b.line_to(point(px(left + plot_w), px(mid)));
        if let Ok(p) = b.build() {
            let mut c = ivory();
            c.a = 0.10;
            window.paint_path(p, c);
        }

        // Scrolling level bars, newest on the right. Ivory normally;
        // the top of the scale (above ~-9 dB) carries the accent.
        for (i, &v) in hist.iter().enumerate() {
            if v <= 0.005 {
                continue;
            }
            let h = (v * lane_h).max(1.0);
            let x = left + i as f32 * col_w;
            let mut b = gpui::PathBuilder::fill();
            b.move_to(point(px(x), px(mid - h / 2.0)));
            b.line_to(point(px(x + col_w - 1.0), px(mid - h / 2.0)));
            b.line_to(point(px(x + col_w - 1.0), px(mid + h / 2.0)));
            b.line_to(point(px(x), px(mid + h / 2.0)));
            b.close();
            if let Ok(p) = b.build() {
                let hot = v > 0.85;
                let mut c = if hot { accent() } else { ivory() };
                c.a = if hot { 0.95 } else { 0.28 + 0.5 * v };
                window.paint_path(p, c);
            }
        }
    }
}


fn silkscreen(text: &str) -> gpui::Stateful<gpui::Div> {
    // Tiny uppercase label, like printing on a hardware panel.
    div()
        .id(SharedString::from(text.to_string()))
        .font_family(MONO)
        .text_size(px(9.5))
        .text_color(muted())
        .child(text.to_string())
}

fn arrow_button(
    id: &'static str,
    glyph: &'static str,
    cx: &mut Context<SignalPath>,
    is_input: bool,
    delta: isize,
) -> impl IntoElement {
    div()
        .id(id)
        .flex()
        .size(px(30.0))
        .items_center()
        .justify_center()
        .bg(inset())
        .border_1()
        .border_color(hairline())
        .rounded_sm()
        .text_size(px(14.0))
        .text_color(dim())
        .hover(|s| s.border_color(hairline_lit()).text_color(ivory()))
        .active(|s| s.opacity(0.8))
        .on_click(cx.listener(move |this, _, _, cx| {
            this.cycle_device(is_input, delta, cx);
        }))
        .child(glyph)
}

fn device_row(
    label: &'static str,
    name: String,
    lane: impl IntoElement,
    cx: &mut Context<SignalPath>,
    is_input: bool,
) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .gap_2()
        .h(px(38.0))
        .child(silkscreen(label).w(px(56.0)))
        .child(arrow_button(
            if is_input { "in-prev" } else { "out-prev" },
            "<",
            cx,
            is_input,
            -1,
        ))
        .child(
            div()
                .id(if is_input { "in-name" } else { "out-name" })
                .flex_1()
                .h(px(38.0))
                .items_center()
                .px_3()
                .bg(inset())
                .border_1()
                .border_color(hairline())
                .rounded_sm()
                .font_family(SANS)
                .text_size(px(13.0))
                .text_color(ivory())
                .child(name),
        )
        .child(arrow_button(
            if is_input { "in-next" } else { "out-next" },
            ">",
            cx,
            is_input,
            1,
        ))
        .child(lane)
}

fn stat_cell(value: String, unit: &str) -> impl IntoElement {
    div()
        .flex()
        .items_baseline()
        .gap_1()
        .font_family(MONO)
        .child(div().text_size(px(14.0)).text_color(ivory()).child(value))
        .child(div().text_size(px(9.5)).text_color(dim()).child(unit.to_string()))
}


fn step_button(
    id: &'static str,
    glyph: &'static str,
    cx: &mut Context<SignalPath>,
    f: impl Fn(&mut SignalPath, &mut Context<SignalPath>) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .flex()
        .size(px(30.0))
        .items_center()
        .justify_center()
        .bg(inset())
        .border_1()
        .border_color(hairline())
        .rounded_sm()
        .text_size(px(14.0))
        .text_color(dim())
        .hover(|s| s.border_color(hairline_lit()).text_color(ivory()))
        .active(|s| s.opacity(0.8))
        .on_click(cx.listener(move |this, _, _, cx| f(this, cx)))
        .child(glyph)
}

fn knob_row(
    cx: &mut Context<SignalPath>,
    kind: KnobKind,
    label: &'static str,
    pos: f32,
    display: String,
    dragging: bool,
    editing_this: bool,
    buf: &str,
    trailing: Option<gpui::AnyElement>,
) -> impl IntoElement {
    let unipolar = matches!(kind, KnobKind::Tune | KnobKind::Reverb);
    let active = if unipolar {
        pos > 0.51 // knob past ~0 on the 0..1 span
    } else {
        pos.abs() > 0.004
    };
    div()
        .flex()
        .items_center()
        .gap_2()
        .h(px(88.0))
        .child(silkscreen(label).w(px(56.0)))
        .child(
            div()
                .size(px(88.0))
                .cursor(CursorStyle::OpenHand)
                .child(
                    canvas(
                        move |_, _, _| {},
                        move |bounds, _, window, _| {
                            paint_knob(bounds, window, pos, dragging, unipolar)
                        },
                    )
                    .size_full(),
                )
                .on_mouse_down(
                    gpui::MouseButton::Left,
                    cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                        if ev.click_count >= 2 {
                            this.knob_apply(kind, 0.0, cx);
                        } else {
                            this.knob_dragging = Some(kind);
                            this.last_x = f32::from(ev.position.x);
                            this.last_y = f32::from(ev.position.y);
                        }
                        cx.notify();
                    }),
                )
                .on_scroll_wheel(cx.listener(move |this, ev: &gpui::ScrollWheelEvent, _, cx| {
                    let fine = if ev.modifiers.shift { 0.2 } else { 1.0 };
                    let (per_line, per_px) = match kind {
                        KnobKind::Tune | KnobKind::Reverb => (0.05, 0.0004),
                        _ => (0.5, 0.004),
                    };
                    let dy = match ev.delta {
                        gpui::ScrollDelta::Lines(l) => f32::from(l.y) * per_line * fine,
                        gpui::ScrollDelta::Pixels(p) => f32::from(p.y) * per_px * fine,
                    };
                    let v = this.knob_get(kind) - dy;
                    this.knob_apply(kind, v, cx);
                })),
        )
        .child(
            div()
                .id(SharedString::from(format!("readout-{label}")))
                .cursor(CursorStyle::IBeam)
                .font_family(MONO)
                .text_size(px(15.0))
                .text_color(if editing_this || active {
                    accent()
                } else {
                    dim()
                })
                .on_mouse_down(
                    gpui::MouseButton::Left,
                    cx.listener(move |this, _ev: &gpui::MouseDownEvent, window, cx| {
                        this.edit_guard = true;
                        if this.editing != Some(kind) {
                            this.edit_begin(kind, cx);
                        }
                        window.focus(&this.focus);
                    }),
                )
                .child(if editing_this {
                    format!("{buf}|")
                } else {
                    display.clone()
                }),
        )
        .children(trailing)
}

/// Open a URL in the system browser (Windows `start`).
fn open_url(url: &str) {
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
}


impl Render for SignalPath {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let running = self.running;
        let cable = audio::find_cable_output(&self.devices);
        let hist_in = self.hist_in.clone();
        let hist_out = self.hist_out.clone();
        let focus = self.focus.clone();
        let pitch_st = self.pitch_st;
        let knob_dragging = self.knob_dragging;
        let pitch_on = running && self.pitch_st.abs() > 0.05;
        let form_on = running && self.form_st.abs() > 0.05;
        let total_latency = self.latency_ms
            + if pitch_on {
                audio::PITCH_LATENCY_MS
            } else {
                0.0
            }
            + if form_on {
                formant::FORMANT_LATENCY_MS
            } else {
                0.0
            };

        div()
            .id("root")
            .size_full()
            .bg(chassis())
            .track_focus(&focus)
            .p(px(20.0))
            .flex()
            .flex_col()
            .gap_3()
            // Typed value entry: keys while editing, click-away commits.
            .on_key_down(cx.listener(|this, ev: &gpui::KeyDownEvent, _window, cx| {
                this.edit_key(&ev.keystroke, cx);
            }))
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(|this, _ev, _window, cx| {
                    if this.edit_guard {
                        this.edit_guard = false; // the click that opened the editor
                    } else if this.editing.is_some() {
                        this.edit_commit(cx); // click-away commits
                    }
                }),
            )
            // Knob drag tracking lives on the root so the gesture keeps
            // working wherever the cursor wanders inside the window.
            .on_mouse_move(cx.listener(
                |this, ev: &gpui::MouseMoveEvent, _, cx| {
                    if let Some(kind) = this.knob_dragging {
                        let dx = f32::from(ev.position.x) - this.last_x;
                        let dy = f32::from(ev.position.y) - this.last_y;
                        this.last_x = f32::from(ev.position.x);
                        this.last_y = f32::from(ev.position.y);
                        // Shift = fine mode (a fifth of the speed). Tune is
                        // a 0..1 span, so its speeds are proportionally
                        // smaller than the +-12 st knobs.
                        let (speed, fine) = match kind {
                            KnobKind::Tune | KnobKind::Reverb => (0.006, 0.0012),
                            _ => (0.05, 0.01),
                        };
                        let speed = if ev.modifiers.shift { fine } else { speed };
                        let mut new_st = this.knob_get(kind) + (dx - dy) * speed;
                        // Soft detents at whole semitones, like a knurled
                        // dial; fine mode and unipolar knobs slip past.
                        if !ev.modifiers.shift
                            && !matches!(kind, KnobKind::Tune | KnobKind::Reverb)
                        {
                            let snapped = new_st.round();
                            if (new_st - snapped).abs() < 0.12 {
                                new_st = snapped;
                            }
                        }
                        this.knob_apply(kind, new_st, cx);
                    }
                },
            ))
            .on_mouse_up(
                gpui::MouseButton::Left,
                cx.listener(|this, _, _, _| this.knob_dragging = None),
            )
            .child({
                // Header: lamp + wordmark left, MON and power right.
                let mon_on = self.monitor;
                let mon_same_dev = self
                    .devices
                    .outputs
                    .get(self.sel_out)
                    .map(|d| d.is_default)
                    .unwrap_or(false);
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .h(px(48.0))
                    .child(
                        div()
                            .size(px(8.0))
                            .rounded_full()
                            .bg(if running { accent() } else { rgb(0x3A3220) }),
                    )
                    .child(
                        div()
                            .font_family(SANS)
                            .text_size(px(17.0))
                            .text_color(ivory())
                            .child("MUTAVOX"),
                    )
                    .child(
                        div()
                            .id("monitor")
                            .flex()
                            .items_center()
                            .justify_center()
                            .ml_auto()
                            .w(px(76.0))
                            .h(px(44.0))
                            .bg(panel())
                            .border_1()
                            .border_color(if mon_on {
                                accent()
                            } else if mon_same_dev {
                                hairline()
                            } else {
                                hairline_lit()
                            })
                            .rounded(px(8.0))
                            .font_family(SANS)
                            .text_size(px(11.0))
                            .text_color(if mon_on {
                                accent()
                            } else if mon_same_dev {
                                muted()
                            } else {
                                dim()
                            })
                            .hover(|s| {
                                if mon_same_dev {
                                    s
                                } else {
                                    s.border_color(ivory()).text_color(ivory())
                                }
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if mon_same_dev {
                                    this.message = "Monitor is off - your OUTPUT is already the default device; turning MON on would double the audio".into();
                                    this.message_is_error = false;
                                    cx.notify();
                                    return;
                                }
                                this.monitor = !this.monitor;
                                this.engine.set_monitor(this.monitor);
                                this.message = if this.monitor {
                                    "Monitor on - you hear exactly what the cable hears".into()
                                } else {
                                    "Monitor off".into()
                                };
                                this.message_is_error = false;
                                cx.notify();
                            }))
                            .child("MON"),
                    )
                    .child(
                        div()
                            .id("power")
                            .flex()
                            .items_center()
                            .justify_center()
                            .w(px(140.0))
                            .h(px(44.0))
                            .bg(if running { accent() } else { panel() })
                            .border_1()
                            .border_color(if running { accent() } else { hairline_lit() })
                            .rounded(px(8.0))
                            .font_family(SANS)
                            .text_size(px(13.5))
                            .text_color(if running { chassis() } else { dim() })
                            .hover(|s| {
                                if running {
                                    s.opacity(0.9)
                                } else {
                                    s.border_color(ivory()).text_color(ivory())
                                }
                            })
                            .active(|s| s.opacity(0.85))
                            .on_click(cx.listener(|this, _, _, cx| this.toggle_power(cx)))
                            .child(if running { "Live" } else { "Standby" }),
                    )
            })
            .child(
                // Two-column rack: patch & knobs left, listen & switch right.
                div()
                    .flex()
                    .gap_3()
                    .flex_1()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_3()
                            .w(px(432.0))
                            .child(
                // Routing: input and output rows.
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p(px(16.0))
                    .bg(panel())
                    .border_1()
                    .border_color(hairline())
                    .rounded(px(10.0))
                    .child(device_row(
                        "INPUT",
                        self.selected_input(),
                        div(),
                        cx,
                        true,
                    ))
                    .child(device_row(
                        "OUTPUT",
                        self.selected_output(),
                        div(),
                        cx,
                        false,
                    ))
                    .child({
                        // One-click VB-Cable flow: fetch the official pack
                        // in-app, run its setup, let the watchdog close the
                        // loop and auto-select the fresh device.
                        let (status, status_color, action): (String, Rgba, Option<(&'static str, u8)>) =
                            if cable.is_some() {
                                (
                                    "VB-Cable detected - ready for Discord / OBS".into(),
                                    dim(),
                                    Some(("USE", 0)),
                                )
                            } else {
                                match self.cable_flow.phase() {
                                    cable::PHASE_DOWNLOADING => (
                                        "Downloading VB-Cable...".into(),
                                        dim(),
                                        Some(("...", 1)),
                                    ),
                                    cable::PHASE_READY => (
                                        "Installer ready - Windows will ask for permission".into(),
                                        dim(),
                                        Some(("RUN SETUP", 2)),
                                    ),
                                    cable::PHASE_RUNNING => (
                                        "Installing - follow the installer window".into(),
                                        dim(),
                                        Some(("...", 1)),
                                    ),
                                    cable::PHASE_FAILED => {
                                        let m = self.cable_flow.message.lock().unwrap().clone();
                                        (m, error_red(), Some(("OPEN PAGE", 3)))
                                    }
                                    _ => (
                                        "VB-Cable not installed - one click, ~1 MB, official source"
                                            .into(),
                                        muted(),
                                        Some(("INSTALL", 4)),
                                    ),
                                }
                            };

                        let button: gpui::AnyElement = match action {
                            None => div().into_any_element(),
                            Some((label, kind)) => {
                                let flow = Arc::clone(&self.cable_flow);
                                let enabled = kind != 1;
                                let mut b = div()
                                    .id(SharedString::from(format!("route-{}", label.trim_matches('.'))))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .h(px(28.0))
                                    .px_3()
                                    .bg(inset())
                                    .border_1()
                                    .border_color(if enabled { hairline() } else { hairline() })
                                    .rounded_sm()
                                    .font_family(SANS)
                                    .text_size(px(11.0))
                                    .text_color(if enabled { dim() } else { muted() });
                                if enabled {
                                    b = b.hover(|s| {
                                        s.border_color(hairline_lit()).text_color(ivory())
                                    });
                                }
                                b = b.on_click(cx.listener(move |this, _ev, _w, cx| match kind {
                                    0 => this.use_cable_output(cx),
                                    1 => {}
                                    2 => {
                                        cable::run_installer(&flow);
                                        cx.notify();
                                    }
                                    3 => open_url(cable::PACK_PAGE),
                                    _ => {
                                        this.cable_armed = true;
                                        cable::start_fetch(&flow);
                                        cx.notify();
                                    }
                                }));
                                b.child(label).into_any_element()
                            }
                        };

                        let status_text = if self.cable_flow.phase() == cable::PHASE_DOWNLOADING {
                            format!("{status} {}%", self.cable_flow.progress())
                        } else {
                            status
                        };

                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .h(px(30.0))
                            .mt_1()
                            .pt_2()
                            .border_t_1()
                            .border_color(hairline())
                            .child(silkscreen("ROUTE").w(px(56.0)))
                            .child(
                                div()
                                    .flex_1()
                                    .font_family(SANS)
                                    .text_size(px(11.5))
                                    .text_color(status_color)
                                    .child(status_text),
                            )
                            .child(button)
                    }),
            )
            .child(knob_row(
                cx,
                KnobKind::Pitch,
                "PITCH",
                pitch_st / 12.0,
                format!("{pitch_st:+.1} st"),
                knob_dragging == Some(KnobKind::Pitch),
                self.editing == Some(KnobKind::Pitch),
                &self.edit_buf,
                None,
            ))
            .child(knob_row(
                cx,
                KnobKind::Formant,
                "FORMANT",
                self.form_st / 12.0,
                format!("{:+.1} st", self.form_st),
                knob_dragging == Some(KnobKind::Formant),
                self.editing == Some(KnobKind::Formant),
                &self.edit_buf,
                None,
            ))
            .child({
                // Scale stepper built first: it borrows cx, and knob_row
                // needs cx right after.
                let scale_name = scale_label(self.scale_idx);
                let prev = step_button("scale-prev", "<", cx, |this, cx| {
                    this.cycle_scale(-1, cx);
                });
                let next = step_button("scale-next", ">", cx, |this, cx| {
                    this.cycle_scale(1, cx);
                });
                let trailing = div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .ml_auto()
                    .child(prev)
                    .child(
                        div()
                            .id("scale-name")
                            .w(px(104.0))
                            .h(px(30.0))
                            .flex()
                            .items_center()
                            .justify_center()
                            .bg(inset())
                            .border_1()
                            .border_color(hairline())
                            .rounded_sm()
                            .font_family(MONO)
                            .text_size(px(10.5))
                            .text_color(dim())
                            .child(scale_name),
                    )
                    .child(next)
                    .into_any_element();
                knob_row(
                    cx,
                    KnobKind::Tune,
                    "TUNE",
                    self.tune_st * 2.0 - 1.0,
                    format!("{:.0} %", self.tune_st * 100.0),
                    knob_dragging == Some(KnobKind::Tune),
                    self.editing == Some(KnobKind::Tune),
                    &self.edit_buf,
                    Some(trailing),
                )
            })
            .child(knob_row(
                cx,
                KnobKind::Reverb,
                "REVERB",
                self.reverb_st * 2.0 - 1.0,
                format!("{:.0} %", self.reverb_st * 100.0),
                knob_dragging == Some(KnobKind::Reverb),
                self.editing == Some(KnobKind::Reverb),
                &self.edit_buf,
                None,
            ))
            .child(
                div()
                    .font_family(SANS)
                    .text_size(px(10.0))
                    .text_color(muted())
                    .child(
                        "drag - scroll - shift = fine - double-click resets - click a value to type it",
                    ),
            )
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_3()
                            .flex_1()
                            .child(
                // Scope: meters, readouts, status.
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p(px(16.0))
                    .bg(panel())
                    .border_1()
                    .border_color(hairline())
                    .rounded(px(10.0))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                div()
                                    .w(px(56.0))
                                    .pt(px(14.0))
                                    .flex()
                                    .flex_col()
                                    .gap(px(20.0))
                                    .child(silkscreen("IN"))
                                    .child(silkscreen("OUT")),
                            )
                            .child(
                                canvas(
                                    move |_, _, _| {},
                                    move |bounds, _, window, _| {
                                        paint_scope(bounds, window, &hist_in, &hist_out)
                                    },
                                )
                                .flex_1()
                                .h(px(92.0)),
                            ),
                    )
                    .child(
                        // dB ruler under the lanes, mono and quiet.
                        div()
                            .flex()
                            .gap_2()
                            .child(div().w(px(56.0)))
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .justify_between()
                                    .font_family(MONO)
                                    .text_size(px(8.5))
                                    .text_color(muted())
                                    .child("-60")
                                    .child("-40")
                                    .child("-20")
                                    .child("0 dB"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .gap_6()
                            .pt(px(6.0))
                            .mt(px(2.0))
                            .border_t_1()
                            .border_color(hairline())
                            .child(stat_cell(
                                if self.running {
                                    format!("{}", self.sample_rate)
                                } else {
                                    "-".into()
                                },
                                "Hz",
                            ))
                            .child(stat_cell(
                                if self.running {
                                    format!("{}", self.buffer_frames)
                                } else {
                                    "-".into()
                                },
                                "frames",
                            ))
                            .child(stat_cell(
                                if self.running {
                                    format!("{:.1}", total_latency)
                                } else {
                                    "-".into()
                                },
                                "ms",
                            ))
                            .child(stat_cell(format!("{}", self.xruns), "xruns")),
                    )
                    .child(
                        div()
                            .font_family(SANS)
                            .text_size(px(12.5))
                            .text_color(if self.message_is_error { error_red() } else { dim() })
                            .child(self.message.clone()),
                    ),
            )
                            .child({
                                // Presets: one click, one voice. 2x2 grid.
                                let states: Vec<(&'static str, bool)> = PRESETS
                                    .iter()
                                    .map(|(n, p, f, t, r, s)| {
                                        (*n, self.pitch_st == *p && self.form_st == *f && self.tune_st == *t && self.reverb_st == *r && self.scale_idx == *s)
                                    })
                                    .collect();
                                let button = |(i, (name, active)): (usize, (&'static str, bool)),
                                              cx: &mut Context<SignalPath>|
                                 -> gpui::AnyElement {
                                    div()
                                        .id(SharedString::from(format!("preset-{name}")))
                                        .flex_1()
                                        .h(px(38.0))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .bg(inset())
                                        .border_1()
                                        .border_color(if active { accent() } else { hairline() })
                                        .rounded_sm()
                                        .font_family(SANS)
                                        .text_size(px(12.0))
                                        .text_color(if active { accent() } else { dim() })
                                        .hover(|s| {
                                            s.border_color(hairline_lit()).text_color(ivory())
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.apply_preset(i, cx);
                                        }))
                                        .child(name)
                                        .into_any_element()
                                };
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .child(silkscreen("PRESET"))
                                    .child(
                                        div()
                                            .flex()
                                            .gap_2()
                                            .child(button((0, states[0]), cx))
                                            .child(button((1, states[1]), cx)),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .gap_2()
                                            .child(button((2, states[2]), cx))
                                            .child(button((3, states[3]), cx)),
                                    )
                            })
                    )
            )
            .child(
                div()
                    .mt_1()
                    .pt_2()
                    .border_t_1()
                    .border_color(hairline())
                    .flex()
                    .justify_center()
                    .font_family(SANS)
                    .text_size(px(10.5))
                    .text_color(muted())
                    .child("Wear headphones - routing the mic to speakers feeds back"),
            )
    }
}

impl Focusable for SignalPath {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}


fn main() {
    // Quick AI model scan test when passed --scan-model <file>.
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 && args[1] == "--scan-model" {
        match ai::AiEngine::new() {
            Ok(mut engine) => {
                match engine.load_model(std::path::Path::new(&args[2])) {
                    Ok(()) => println!("MODEL: CLEAN, armed = {}", engine.is_armed()),
                    Err(e) => println!("MODEL: REJECTED - {}", e),
                }
            }
            Err(e) => println!("ENGINE FAILED - {}", e),
        }
        return;
    }

    // Safe pickle parser test: --scan-pth <file.pth>
    if args.len() == 3 && args[1] == "--scan-pth" {
        let path = std::path::Path::new(&args[2]);
        println!("scanning: {}", path.display());
        let start = std::time::Instant::now();
        match pickle::safe_load_pth(path) {
            Ok(result) => {
                println!("PTHSafe: CLEAN");
                println!("  total data: {} bytes", result.total_bytes);
                println!("  layers: {}", result.layers.len());
                println!("  time: {:?}", start.elapsed());
            }
            Err(e) => {
                println!("PTHSafe: REJECTED");
                println!("  reason: {}", e);
                println!("  time: {:?}", start.elapsed());
            }
        }
        return;
    }

    // Extract raw tensors from .pth: --extract-pth <file.pth>
    if args.len() == 3 && args[1] == "--extract-pth" {
        let path = std::path::Path::new(&args[2]);
        println!("extracting storage tensors from: {}", path.display());
        let start = std::time::Instant::now();
        match pickle::extract_storage_tensors(path) {
            Ok(storage) => {
                println!("dtype: {} (decoded to f32)", storage.dtype);
                println!("Extracted {} storage tensors:", storage.tensors.len());
                let mut total_vals = 0usize;
                for (name, values) in &storage.tensors {
                    println!("  [{}] {} float32 values ({:.2} KB)",
                        name, values.len(), values.len() as f32 * 4.0 / 1024.0);
                    total_vals += values.len();
                }
                println!("TOTAL: {} tensors, {} float32 values ({:.2} MB)",
                    storage.tensors.len(), total_vals,
                    total_vals as f32 * 4.0 / (1024.0 * 1024.0));
                println!("time: {:?}", start.elapsed());
            }
            Err(e) => {
                println!("EXTRACTION FAILED: {}", e);
            }
        }
        return;
    }

    // Map layer names from data.pkl: --map-pth <file.pth>
    if args.len() == 3 && args[1] == "--map-pth" {
        let path = std::path::Path::new(&args[2]);
        println!("mapping layer names from: {}", path.display());
        match pickle::extract_layer_names(path) {
            Ok(names) => {
                println!("Found {} layer names:", names.len());
                for (i, name) in names.iter().enumerate() {
                    println!("  {:3}: {}", i, name);
                }
            }
            Err(e) => {
                println!("MAPPING FAILED: {}", e);
            }
        }
        return;
    }

    // Dump every pickle string in stream order: --debug-pkl-strings <file.pth>
    // Diagnostic tool: shows how layer names and storage keys interleave
    // inside data.pkl, without unpickling anything.
    if args.len() == 3 && args[1] == "--debug-pkl-strings" {
        let path = std::path::Path::new(&args[2]);
        println!("pickle strings in stream order from: {}", path.display());
        match pickle::read_data_pkl(path) {
            Ok(pkl) => {
                let strings = pickle::scan_string_headers(&pkl);
                println!("{} strings ({} bytes of data.pkl):", strings.len(), pkl.len());
                for (off, s) in &strings {
                    println!("  @{:>7}: {}", off, s);
                }
            }
            Err(e) => {
                println!("DEBUG FAILED: {}", e);
            }
        }
        return;
    }

    // Leave a trace in %TEMP% if anything ever panics - the debug
    // console vanishes with the crash, the log file does not.
    std::panic::set_hook(Box::new(|info| {
        let path = std::env::temp_dir().join("mutavox-panic.log");
        let _ = std::fs::write(&path, format!("{info}"));
    }));

    Application::new().run(|cx: &mut App| {
        let fonts = vec![
            include_bytes!("../assets/fonts/BarlowSemiCondensed-Regular.ttf").as_slice().into(),
            include_bytes!("../assets/fonts/BarlowSemiCondensed-Medium.ttf").as_slice().into(),
            include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf").as_slice().into(),
        ];
        cx.text_system()
            .add_fonts(fonts)
            .expect("failed to load bundled fonts");

        let bounds = Bounds::centered(None, size(px(880.0), px(708.0)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some(SharedString::from("MUTAVOX")),
                    ..Default::default()
                }),
                focus: true,
                ..Default::default()
            },
            |_, cx| {
                cx.new(|cx| {
                    let devices =
                        audio::list_audio_devices().unwrap_or(audio::DeviceList {
                            inputs: vec![],
                            outputs: vec![],
                        });
                    let sel_in = devices
                        .inputs
                        .iter()
                        .position(|d| d.is_default)
                        .unwrap_or(0);
                    let sel_out = devices
                        .outputs
                        .iter()
                        .position(|d| d.is_default)
                        .unwrap_or(0);

                    let cable_initial = audio::find_cable_output(&devices);

                    // Meter poller: 20 Hz for meters (atomics only), plus a
                    // 2 Hz device watchdog on a background thread so plugged
                    // or unplugged devices appear without a restart.
                    cx.spawn(async move |this, cx| {
                        let mut i: u32 = 0;
                        loop {
                            cx.background_executor()
                                .timer(Duration::from_millis(50))
                                .await;
                            i = i.wrapping_add(1);
                            if this
                                .update(
                                    cx,
                                    |this: &mut SignalPath, cx: &mut Context<SignalPath>| {
                                        this.tick(cx)
                                    },
                                )
                                .is_err()
                            {
                                break; // window closed
                            }
                            if i % 40 == 0 {
                                let fresh =
                                    cx.background_spawn(async move {
                                        audio::list_audio_devices()
                                    })
                                    .await;
                                if let Ok(fresh) = fresh {
                                    if this
                                        .update(
                                            cx,
                                            |this: &mut SignalPath,
                                             cx: &mut Context<SignalPath>| {
                                                let before = this.devices.clone();
                                                this.apply_devices(fresh);
                                                if this.devices != before {
                                                    cx.notify();
                                                }
                                            },
                                        )
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                    })
                    .detach();

                    SignalPath {
                        engine: audio::EngineState::default(),
                        devices,
                        sel_in,
                        sel_out,
                        running: false,
                        xruns: 0,
                        latency_ms: 0.0,
                        sample_rate: 0,
                        buffer_frames: 0,
                        hist_in: vec![0.0; HIST],
                        hist_out: vec![0.0; HIST],
                        message: "Pick your devices, then press Standby".into(),
                        message_is_error: false,
                        pitch_st: 0.0,
                        form_st: 0.0,
                        tune_st: 0.0,
                        reverb_st: 0.0,
                        scale_idx: 0,
                        knob_dragging: None,
                        last_x: 0.0,
                        last_y: 0.0,
                        focus: cx.focus_handle(),
                        editing: None,
                        edit_buf: String::new(),
                        edit_guard: false,
                        cable_flow: Arc::new(cable::CableShared::new()),
                        cable_armed: false,
                        cable_was: cable_initial,
                        monitor: false,
                    }
                })
            },
        )
        .unwrap();
        cx.activate(true);
    });
}
