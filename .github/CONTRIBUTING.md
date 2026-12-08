# Contributing

## English

Thanks for wanting to help. Bug reports, ideas and pull requests are all
welcome.

### Setup

Rust 1.96+ with the MSVC toolchain (the default on Windows).

```powershell
git clone https://github.com/blitzprogramer/mutavox.git
cd mutavox
cargo run --release -p mutavox
```

### Before you send a pull request

```powershell
cargo test -p mutavox
cargo clippy -p mutavox
```

Both must pass clean.

### House rules for the audio path

These are the rules the whole engine is built on. If your change touches
code that runs inside an audio callback, it must:

* **never allocate** (no `Vec::push` that can grow, no `format!`, no
  `String`) - allocations cause underruns, underruns cause clicks
* **never lock or block** (no `Mutex`, no I/O, no sleeps)
* read its parameters from atomics or lock-free structures

If the change is a new DSP module, it belongs in its own file with offline
tests - see `app/src/formant.rs` for the pattern. Every kernel has been
caught by tests before it could reach an ear; keep that streak going.

### UI

The panel is GPUI, drawn on the GPU. Colors come from the palette functions
in `app/src/main.rs` - use the tokens (`accent()`, `ivory()`, `hairline()`
and friends), never raw hex in components. The accent is reserved for
places where signal lives.

### Ear testing

DSP changes should be listened to, not just measured. Say in the PR what
you heard and with which preset.

---

## Polski

Dzięki, że chcesz pomóc. Zgłoszenia błędów, pomysły i pull requesty są
mile widziane.

### Przygotowanie

Rust 1.96+ z toolchainem MSVC (domyślny na Windowsie).

```powershell
git clone https://github.com/blitzprogramer/mutavox.git
cd mutavox
cargo run --release -p mutavox
```

### Przed wysłaniem pull requesta

```powershell
cargo test -p mutavox
cargo clippy -p mutavox
```

Oba muszą przejść czysto.

### Zasady domu dla toru audio

Na tych regułach stoi cały silnik. Jeśli Twój kod działa w callbacku
audio:

* **nigdy nie alokuje** (żadnego `Vec::push` z realokacją, `format!`,
  `String`) - alokacje powodują underruny, underruny powodują trzaski
* **nigdy nie blokuje** (żadnych `Mutex`, I/O, sleepów)
* parametry czyta z atomików albo struktur lock-free

Nowy moduł DSP to osobny plik z testami offline - wzorcem jest
`app/src/formant.rs`. Każdy kernel był wyłapywany przez testy, zanim
doszedł do czyjegokolwiek ucha; podtrzymaj tę serię.

### UI

Panel to GPUI, rysowany na GPU. Kolory biorą się z funkcji palety w
`app/src/main.rs` - używaj tokenów (`accent()`, `ivory()`, `hairline()`),
nigdy surowych hexów w komponentach. Akcent jest zarezerwowany dla miejsc,
w których żyje sygnał.

### Testy uchem

Zmiany DSP słucha się, nie tylko mierzy. Napisz w PR, co słyszałeś
i z którym presetem.
