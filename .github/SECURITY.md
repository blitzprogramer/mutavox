# Security Policy

## English

### Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | yes       |

### Reporting a vulnerability

Use GitHub's **private vulnerability reporting** on this repository
(Report a vulnerability). Please do not open a public issue for security
problems. You can expect a response within a few days.

### What MUTAVOX is, security-wise

* A local application. No telemetry, no accounts, no servers of ours.
* The only network access is the **guided VB-Cable download**
  (`https://download.vb-audio.com/...`, HTTPS, certificate validated by the
  HTTP client) and the vendor page fallback. Nothing is executed silently:
  the installer is launched only on your explicit click, and Windows shows
  the UAC prompt.
* The driver pack is vendor-signed; every executable in it carries an
  Authenticode signature. If you want to be thorough, check the signatures
  before running the setup.
* Audio never leaves your machine.

---

## Polski

### Wspierane wersje

| Wersja | Wsparcie |
| ------ | -------- |
| 0.1.x  | tak      |

### Zgłaszanie podatności

Użyj **prywatnego zgłoszenia podatności** na tym repozytorium
(Report a vulnerability). Nie otwieraj publicznego issue'a w sprawach
bezpieczeństwa. Odpowiedzi możesz spodziewać się w ciągu kilku dni.

### MUTAVOX w kategoriach bezpieczeństwa

* Aplikacja lokalna: zero telemetrii, kont i naszych serwerów.
* Jedyny dostęp do sieci to **pobieranie VB-Cable**
  (`https://download.vb-audio.com/...`, HTTPS z walidacją certyfikatu)
  oraz strona producenta jako fallback. Nic nie wykonuje się po cichu:
  instalator startuje wyłącznie po Twoim kliknięciu, a Windows pokazuje
  monit UAC.
* Paczka sterownika jest podpisana przez producenta; każdy plik wykonywalny
  ma podpis Authenticode. Możesz sprawdzić podpisy przed uruchomieniem.
* Dźwięk nigdy nie opuszcza Twojej maszyny.
