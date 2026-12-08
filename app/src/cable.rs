// MUTAVOX - one-click VB-Cable fetch.
//
// Downloads the official VB-Audio driver pack straight from their
// server (the same bytes the browser would fetch), unpacks the setup
// executable to a temp folder and hands the path back to the UI, which
// runs it on a click. Nothing is redistributed: this is a guided
// download from the vendor, with the page as the fallback if anything
// fails.

use std::io::Read;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

const PACK_URL: &str = "https://download.vb-audio.com/Download_CABLE/VBCABLE_Driver_Pack46.zip";
pub const PACK_PAGE: &str = "https://vb-audio.com/Cable/";

pub const PHASE_IDLE: u8 = 0;
pub const PHASE_DOWNLOADING: u8 = 1;
pub const PHASE_READY: u8 = 2;
pub const PHASE_RUNNING: u8 = 3;
pub const PHASE_FAILED: u8 = 4;

pub struct CableShared {
    pub phase: AtomicU8,
    /// 0..100 while downloading.
    pub progress: AtomicU32,
    /// Path of the extracted setup executable once PHASE_READY.
    pub setup_path: Mutex<Option<String>>,
    pub message: Mutex<String>,
}

impl CableShared {
    pub fn new() -> Self {
        Self {
            phase: AtomicU8::new(PHASE_IDLE),
            progress: AtomicU32::new(0),
            setup_path: Mutex::new(None),
            message: Mutex::new(String::new()),
        }
    }

    pub fn phase(&self) -> u8 {
        self.phase.load(Ordering::Relaxed)
    }

    pub fn progress(&self) -> u32 {
        self.progress.load(Ordering::Relaxed)
    }
}

/// Kick off the download on a background thread. Cheap to call when
/// already running (the phase gate makes it a no-op).
pub fn start_fetch(shared: &Arc<CableShared>) {
    if shared.phase() != PHASE_IDLE {
        return;
    }
    shared.phase.store(PHASE_DOWNLOADING, Ordering::Relaxed);
    shared.progress.store(0, Ordering::Relaxed);

    let shared = Arc::clone(shared);
    std::thread::spawn(move || {
        match fetch_and_extract(&shared) {
            Ok(path) => {
                *shared.setup_path.lock().unwrap() = Some(path);
                shared.phase.store(PHASE_READY, Ordering::Relaxed);
            }
            Err(e) => {
                *shared.message.lock().unwrap() = format!("{e}");
                shared.phase.store(PHASE_FAILED, Ordering::Relaxed);
            }
        }
    });
}

/// Launch the setup with elevation and WAIT for it to finish.
/// `CreateProcess` (what std uses) refuses requireAdministrator exes
/// (os error 740); the UAC prompt only comes from ShellExecute with the
/// "runas" verb. SEE_MASK_NOCLOSEPROCESS hands us the process handle so
/// the caller can learn when the installer window closes.
#[cfg(windows)]
fn shell_run_and_wait(path: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct SHELLEXECUTEINFOW {
        cbSize: u32,
        fMask: u32,
        hwnd: *mut core::ffi::c_void,
        lpVerb: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShow: i32,
        hInstApp: isize,
        lpIDList: *mut core::ffi::c_void,
        lpClass: *const u16,
        hkeyClass: *mut core::ffi::c_void,
        dwHotKey: u32,
        hIcon: *mut core::ffi::c_void,
        hProcess: *mut core::ffi::c_void,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(info: *mut SHELLEXECUTEINFOW) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn WaitForSingleObject(handle: *mut core::ffi::c_void, ms: u32) -> u32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x40;
    const SW_SHOWNORMAL: i32 = 1;
    const WAIT_TIMEOUT: u32 = 0x102;

    let to_wide = |s: &str| -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
    };
    let verb = to_wide("runas");
    let file = to_wide(path);

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: std::ptr::null_mut(),
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: std::ptr::null(),
        lpDirectory: std::ptr::null(),
        nShow: SW_SHOWNORMAL,
        hInstApp: 0,
        lpIDList: std::ptr::null_mut(),
        lpClass: std::ptr::null(),
        hkeyClass: std::ptr::null_mut(),
        dwHotKey: 0,
        hIcon: std::ptr::null_mut(),
        hProcess: std::ptr::null_mut(),
    };

    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok != 1 {
        return Err("could not start the installer - try again".into());
    }
    if !info.hProcess.is_null() {
        // Wait up to 10 minutes for the installer window to close,
        // in slices so a stuck setup never wedges the worker forever.
        for _ in 0..600 {
            let r = unsafe { WaitForSingleObject(info.hProcess, 1000) };
            if r != WAIT_TIMEOUT {
                break;
            }
        }
        unsafe { CloseHandle(info.hProcess) };
    }
    Ok(())
}

/// Run the extracted installer and watch for the outcome. Runs on a
/// worker thread: the elevation handshake must never block the UI
/// thread (it crashed the app once, fail-fast right after consent),
/// and after the setup closes we poll for the device so a failed or
/// cancelled install resets the flow instead of hanging at
/// "Installing..." forever.
pub fn run_installer(shared: &Arc<CableShared>) -> bool {
    let path = shared.setup_path.lock().unwrap().clone();
    let Some(path) = path else { return false };
    let shared = Arc::clone(shared);
    std::thread::spawn(move || {
        if let Err(e) = shell_run_and_wait(&path) {
            *shared.message.lock().unwrap() = e;
            shared.phase.store(PHASE_FAILED, Ordering::Relaxed);
            return;
        }
        shared.phase.store(PHASE_RUNNING, Ordering::Relaxed);

        // Give the driver time to appear; the UI watchdog auto-selects
        // it the moment it does.
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_secs(1));
            if shared.phase() != PHASE_RUNNING {
                return; // the watchdog already took over
            }
            if let Ok(list) = crate::audio::list_audio_devices() {
                if crate::audio::find_cable_output(&list).is_some() {
                    return; // detected; UI tick flips the row
                }
            }
        }

        // Setup closed but no device: back to the start, with a hint.
        *shared.message.lock().unwrap() =
            "Installer finished, but no device appeared - run it again, or OPEN PAGE".into();
        shared.phase.store(PHASE_FAILED, Ordering::Relaxed);
    });
    true
}

fn fetch_and_extract(shared: &Arc<CableShared>) -> Result<String, String> {
    let dir = std::env::temp_dir().join("MUTAVOX-cable");
    std::fs::create_dir_all(&dir).map_err(|e| format!("temp dir: {e}"))?;
    let zip_path = dir.join("vbcable_driver_pack.zip");

    let resp = ureq::get(PACK_URL)
        .call()
        .map_err(|e| format!("download failed: {e}"))?;
    let total: u64 = resp
        .header("Content-Length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut reader = resp.into_reader();
    let mut file = std::fs::File::create(&zip_path).map_err(|e| format!("temp file: {e}"))?;
    let mut buf = [0u8; 16 * 1024];
    let mut done: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        std::io::Write::write_all(&mut file, &buf[..n]).map_err(|e| format!("write: {e}"))?;
        done += n as u64;
        if total > 0 {
            let pct = ((done as f64 / total as f64) * 100.0) as u32;
            shared.progress.store(pct.min(100), Ordering::Relaxed);
        }
    }
    drop(file);
    if done < 100_000 {
        return Err("download too small - the pack URL may have changed".into());
    }

    // Unpack the WHOLE pack: the setup installs the driver files that sit
    // next to it, so a lone exe would fail with "cannot open / extract".
    let zf = std::fs::File::open(&zip_path).map_err(|e| format!("open zip: {e}"))?;
    let mut archive = zip::ZipArchive::new(zf).map_err(|e| format!("zip: {e}"))?;
    let mut setup: Option<std::path::PathBuf> = None;
    let mut best_score: u32 = 0;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| format!("zip entry: {e}"))?;
        if !entry.is_file() {
            continue;
        }
        // Zip entry names may carry arbitrary paths - keep only the file
        // name, flattened into the temp dir.
        let raw = entry.name().replace('\\', "/");
        let flat = raw.rsplit('/').next().unwrap_or("").to_string();
        if flat.is_empty() {
            continue;
        }
        let out_path = dir.join(&flat);
        let mut out =
            std::fs::File::create(&out_path).map_err(|e| format!("temp file: {e}"))?;
        std::io::copy(&mut entry, &mut out).map_err(|e| format!("extract: {e}"))?;
        let lower = flat.to_lowercase();
        if lower.contains("setup") && lower.ends_with(".exe") {
            let score: u32 = if lower.contains("x64") { 2 } else { 1 };
            if score > best_score {
                best_score = score;
                setup = Some(out_path);
            }
        }
    }
    setup
        .map(|p| p.to_string_lossy().into_owned())
        .ok_or_else(|| "no setup executable found in the pack".to_string())
}
