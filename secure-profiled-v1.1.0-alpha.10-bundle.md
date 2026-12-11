# secure-profiled — Sloučený zdrojový kód

## Obsah repozitáře

```text
secure-profiled/.gitignore
secure-profiled/Cargo.toml
secure-profiled/LICENSE
secure-profiled/README.md
secure-profiled/meson.build
secure-profiled/meson_options.txt
secure-profiled/cockpit/index.html
secure-profiled/cockpit/manifest.json
secure-profiled/cockpit/secure-profiled.css
secure-profiled/cockpit/secure-profiled.js
secure-profiled/dbus/io.github.namar66.SecureProfile1.conf
secure-profiled/desktop/io.github.namar66.SecureProfile1.desktop
secure-profiled/man/secure-profiled.8
secure-profiled/man/secureprofilectl.1
secure-profiled/packaging/secure-profiled.spec
secure-profiled/polkit/50-secure-profiled.rules
secure-profiled/polkit/io.github.namar66.SecureProfile1.policy
secure-profiled/profiles/base.toml
secure-profiled/profiles/cis-server-l1.toml
secure-profiled/profiles/cis-server-l2.toml
secure-profiled/profiles/cis-workstation-l1.toml
secure-profiled/profiles/desktop-gaming.toml
secure-profiled/profiles/server-hardened.toml
secure-profiled/scripts/bundle.py
secure-profiled/scripts/e2e-podman-smoke.sh
secure-profiled/scripts/live-boot-verify.sh
secure-profiled/scripts/live-profile-matrix-test.sh
secure-profiled/scripts/live-system-diff.sh
secure-profiled/src/advisor.rs
secure-profiled/src/capabilities.rs
secure-profiled/src/lib.rs
secure-profiled/src/main.rs
secure-profiled/src/polkit.rs
secure-profiled/src/posture.rs
secure-profiled/src/profile.rs
secure-profiled/src/signing.rs
secure-profiled/src/sys_ops.rs
secure-profiled/src/transaction.rs
secure-profiled/src/validation.rs
secure-profiled/src/backends/firewalld.rs
secure-profiled/src/backends/mod.rs
secure-profiled/src/backends/resolved.rs
secure-profiled/src/backends/sysctl.rs
secure-profiled/src/backends/units.rs
secure-profiled/src/bin/secure_profile_notifier.rs
secure-profiled/src/bin/secureprofilectl.rs
secure-profiled/systemd/secure-profile-audit.service
secure-profiled/systemd/secure-profile-audit.timer
secure-profiled/systemd/secure-profile-notifier.service
secure-profiled/systemd/secure-profiled-tmpfiles.conf
secure-profiled/systemd/secure-profiled.service
secure-profiled/tests/capabilities_doctor.rs
secure-profiled/tests/concurrent_rollback.rs
secure-profiled/tests/fake_host_scenarios.rs
secure-profiled/tests/regressions.rs
secure-profiled/tests/transaction_flow.rs
secure-profiled/tests/units_restarts.rs
```

---

## `secure-profiled/.gitignore`

```text
/target
/build
**/*.rs.bk
*.swp
.DS_Store
```

---

## `secure-profiled/Cargo.toml`

```toml
[package]
name = "secure-profiled"
version = "1.1.0-alpha.10"
edition = "2021"
description = "Declarative security profile orchestrator for systemd-based Linux systems"
license = "GPL-3.0-or-later"

[[bin]]
name = "secure-profiled"
path = "src/main.rs"

[[bin]]
name = "secureprofilectl"
path = "src/bin/secureprofilectl.rs"

[[bin]]
name = "secure-profile-notifier"
path = "src/bin/secure_profile_notifier.rs"

[dependencies]
anyhow = "1.0"
async-trait = "0.1"
clap = { version = "4.5", features = ["derive"] }
clap_complete = "4.5"
ed25519-dalek = { version = "2.1", features = ["rand_core"] }
rand_core = { version = "0.6", features = ["getrandom"] }
fs2 = "0.4"
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
sha2 = "0.10"
tokio = { version = "1.40", features = ["full"] }
toml = "0.8"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
uuid = { version = "1.10", features = ["v4", "serde"] }
zbus = { version = "5.0", default-features = false, features = ["tokio"] }

[dev-dependencies]
tempfile = "3.13"

[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
overflow-checks = true
panic = "abort"
strip = "none"

[lints.rust]
unsafe_code = "forbid"
unused_must_use = "deny"

[lints.clippy]
all = { level = "warn", priority = -1 }
cast_possible_truncation = "warn"
cast_sign_loss = "warn"
let_underscore_must_use = "deny"
dbg_macro = "deny"
todo = "deny"
unimplemented = "deny"
```

---

## `secure-profiled/LICENSE`

```text
GNU GENERAL PUBLIC LICENSE
Version 3, 29 June 2007

Copyright (c) 2026 Martin (namar66)

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
```

---

## `secure-profiled/README.md`

````markdown
# secure-profiled (v1.1.0-alpha.10)

Transakční orchestrátor bezpečnostních politik pro systémy založené na `systemd`. Sdružuje tenký D-Bus démon (`io.github.namar66.SecureProfile1`), CLI nástroj `secureprofilectl` (s online D-Bus i `--offline` režimem), preflight diagnostiku `doctor`, přehled expozice `posture` a kurátorované profily (`base`, `desktop-gaming`, `server-hardened`, `cis-workstation-l1`, `cis-server-l1`, `cis-server-l2`) a kryptografické podepisování profilů (Ed25519).

## Klíčové vlastnosti

- **Dvoufázová transakční aplikace (`apply` → `confirm` / dead-man-switch rollback):**
  - Změny se nejprve aplikují pouze za běhu (`/proc/sys`, dočasné drop-iny v `/run`, runtime zóny `firewalld` s povolením služeb typu `ssh` *před* přepnutím výchozí zóny).
  - Současně se zaregistruje transient `systemd` timer (`secure-profile-rollback-<tx>.timer`, `AccuracySec=100ms`). Pokud administrátor změny nepotvrdí přes `secureprofilectl confirm` před vypršením limitu (např. při ztrátě SSH spojení), `systemd` automaticky spustí offline rollback ze snapshotu.
- **Aktivní post-apply kontroly konektivity (`[checks]`):**
  - Volby `verify_default_route = true` a `verify_dns_host = "..."` ověří výchozí IPv4/IPv6 routu a systémové DNS rozlišení ihned po aplikaci runtime profilu a při výpadku okamžitě vyvolají rollback ještě před potvrzením.
- **Preflight diagnostika (`doctor`) a analýza expozice (`posture`):**
  - `secureprofilectl doctor` ověří stav SELinuxu (`restorecon`), Polkitu, `firewalld`, `systemd-resolved`, zapisovatelnost `/proc/sys`, nepodporované parametry jádra (např. při `ipv6.disable=1`) i jednosměrně zamčené sysctly (`kernel.unprivileged_bpf_disabled`, `kernel.kexec_load_disabled`, `kernel.modules_disabled`).
  - `secureprofilectl posture` porovná živý stav systému proti přísnému bezpečnostnímu baseline a odliší skutečná rizika (`VULNERABLE`) od vědomých kompromisů aktivního profilu (`EXPECTED`, např. `yama.ptrace_scope = 1` nebo `MulticastDNS = resolve` v profilu `desktop-gaming`).
- **Bezpečnostní pojistky a autorizace:**
  - Přísný allowlist povolených sysctl klíčů a systemd direktiv, atomické zápisy se `sync_all()`, obnovení SELinux kontextů (`restorecon -F`), fail-closed autorizace přes Polkit a izolace hostitelských side-effectů za trait `SystemOps`.

---

## Přehled příkazů `secureprofilectl`

```bash
secureprofilectl list                        # Výpis dostupných profilů (/etc + /usr/lib)
secureprofilectl doctor                      # Kontrola schopností hostitele a subsystémů
secureprofilectl posture [--only-vulnerable] # Vyhodnocení expozice oproti hardened baseline
secureprofilectl lint <profil>               # Offline validace schématu a allowlistu profilu
secureprofilectl keygen                      # Vygenerování Ed25519 podpisového páru klíčů
secureprofilectl sign <profil>               # Podepsání profilu (.toml.sig)
secureprofilectl verify <profil>             # Ověření podpisu profilu a celé dědičnosti
secureprofilectl diff <profil>               # Náhled změn vůči aktuálnímu stavu systému
secureprofilectl apply <profil> [--timeout 30] # Aplikace do runtime + spuštění watchdog timeru
secureprofilectl confirm                     # Trvalé uložení potvrzeného profilu do /etc
secureprofilectl rollback                    # Okamžitý návrat k předchozímu snapshotu
secureprofilectl audit [--quiet]             # Kontrola souladu živého systému s aktivním profilem
secureprofilectl status                      # Stav aktivního profilu, transakce a pending_reboot
secureprofilectl completions bash|zsh|fish   # Generování doplňování tabem včetně jmen profilů
```

---

## Sestavení, testování a instalace (Fedora / RHEL / AlmaLinux)

```bash
# 1. Statická analýza a kompletní sada unit + FakeHost integračních testů
cargo clippy --all-targets -- -D warnings
cargo test

# 2. End-to-End smoke test v rootless Podman kontejneru se systemd (volitelné)
./scripts/e2e-podman-smoke.sh

# 3. Konfigurace a sestavení přes Meson
meson setup build --prefix=/usr
meson compile -C build
meson test -C build

# 4. Instalace do systému
sudo meson install -C build
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/secure-profiled.conf
sudo restorecon -Rv /usr/share/polkit-1/actions /etc/dbus-1/system.d /usr/bin/secureprofilectl /usr/libexec/secure-profiled
sudo systemctl reload dbus
sudo systemctl restart polkit
sudo systemctl enable --now secure-profiled.service
```

---

## Novinky ve verzi `1.1.0-alpha.10`

- **Přesnější odhad skóre a respektování `DevicePolicy=closed` v `analyze-unit` (`src/advisor.rs`):**
  - Upraveno vážení již zapnutých direktiv (`ProtectSystem=strict`, `ProtectHome=yes`, `MemoryDenyWriteExecute=yes`) a práh `GOOD_EXPOSURE_THRESHOLD = 4.0`, takže reálný `chronyd.service` na Fedoře správně vyhodnotí `leave_untouched: true`.
  - Pokud už jednotka používá `DevicePolicy=closed` nebo `strict` (s povolením `/dev/rtc`, `/dev/ptp`), `analyze-unit` nenavrhuje `PrivateDevices = true`, a u NTP démonů nenavrhuje `RestrictRealtime = true`.

### `1.1.0-alpha.9`

- **Oprava testovacího vzorku JSON v `tests/fake_host_scenarios.rs`:**
  - Doplněny další `set: true` položky do simulovaného výstupu `chronyd.service` v testu `critical_recovery_units_and_vendor_strict_chronyd_are_guarded`, aby odpovídal skutečně zabezpečené distribuční jednotce (`overall_exposure <= 3.0`).

### `1.1.0-alpha.8`

- **Oprava doc-komentáře v `src/validation.rs` pro `cargo clippy -- -D warnings`:**
  - Přesunut blok dokumentace `validate_sshd_lockout_guard` přímo nad definici této funkce (oprava `empty_line_after_doc_comments` a `doc_lazy_continuation`).

### `1.1.0-alpha.7`

- **Čisté profily bez zásahu do distribučního `chronyd.service` na Fedoře:**
  - Z profilů `cis-server-l1.toml` (a děděného `cis-server-l2`) i `server-hardened.toml` bylo odebráno cílení na `chronyd.service` / `@time-sync`, takže distribučně zabezpečený `chronyd.service` zůstává na Fedoře zcela beze změny.
- **Doporučení neupravovat již dobře zabezpečené služby v `analyze-unit` (`src/advisor.rs`):**
  - `analyze-unit` vyhodnotí celkové exposure skóre (`0.0–10.0`) ze `systemd-analyze security` a pokud má služba už z distribuce dobré skóre (`<= 3.0/10.0`), doporučí ponechat unit bez úprav (`leave_untouched: true`) a navrhované direktivy vypíše jen jako zakomentované volitelné rozšíření.

### `1.1.0-alpha.6`

- **Ochrana kritických záchranných a systémových služeb (`src/validation.rs`, `src/advisor.rs`):**
  - Jednotky `emergency.service`, `rescue.service`, `dbus.service`, `dbus-broker.service`, `polkit.service`, `systemd-journald.service`, `systemd-logind.service` a `secure-profiled.service` jsou nyní chráněné před omezováním v profilech i v `analyze-unit`.
- **Zohlednění jednotek s již zapnutým `ProtectSystem=strict` a NTP démonů:**
  - `analyze-unit` upozorní, pokud už distribuční jednotka má `ProtectSystem=strict`, pro NTP služby (`chronyd.service`, `systemd-timesyncd.service`, `ntpd.service`) nikdy nenavrhuje `ProtectClock = true` a u `ProtectSystem=strict` s explicitním `NoNewPrivileges=no` zachová výjimku.
  - Do `profiles/cis-server-l1.toml` doplněna výjimka `[services.overrides."chronyd.service"]` (`NoNewPrivileges = false`), aby `chronyd` při živém nasazení neselhal na oprávněních k `/run/chrony/chronyd.pid`.

### `1.1.0-alpha.5`

- **Přesné měření `NRestarts` při izolaci direktiv v `--probe` (`src/advisor.rs`):**
  - `apply_and_test_probe_set` nyní načítá počítadlo `NRestarts` vždy bezprostředně před každým jednotlivým pokusem namísto jednorázového odečtu před hromadným testem, takže pád hromadného testu neoznačí následující platné direktivy jako selhané.

### `1.1.0-alpha.4`

- **Odolnější živé sondování služeb (`--probe` v `src/advisor.rs`):**
  - Dočasný probe drop-in nyní obsahuje `[Unit]` → `StartLimitIntervalSec=0` a `daemon-reload` běží před `reset-failed`, takže sekvenční testování více direktiv za sebou nenarazí na systemd `StartLimitBurst` (limit 5 restartů za 10 s).
- **Čistší výstup `suggest-profile` při dědičnosti (`--inherits`):**
  - Vygenerovaný profil nyní vynechá sysctly, firewalld služby a `resolved` volby, které už jsou identicky zděděné z rodičovského profilu.

### `1.1.0-alpha.3`

- **Oddělené sledování runtime a permanentních služeb ve `FirewalldBackend` (`src/backends/firewalld.rs`):**
  - `FirewallManifest` nyní rozlišuje `owned_runtime_services` a `owned_permanent_services`, takže služby předem nastavené administrátorem v permanentní zóně se při přepnutí profilu nikdy neodstraní a případný `rollback` vrací i permanentní změny.
- **Konzistence `signature_policy` mezi CLI a démonem (`src/main.rs`, `src/bin/secureprofilectl.rs`):**
  - `GetStatus()` vrací aktivní `signature_policy` démona a `secureprofilectl apply` v online režimu odmítne akci (fail-closed), pokud klient požaduje přísnější politiku (`--signature-policy enforce`), než má spuštěný démon.
- **Bezpečnější chování poradce (`src/advisor.rs`):**
  - `cleanup_probe_dropin` nyní propaguje chyby při odstraňování zkušebního drop-inu v `/run` nebo restartu služby.
  - `suggest-profile` u role `server` automaticky neotevírá databázové/desktopové služby (`postgresql`, `mysql`, `kdeconnect`) ve firewallu (místo toho vypíše varování) a pro `DNSSEC` volí bezpečný `allow-downgrade`.

### `1.1.0-alpha.2`

- **Oprava parsování reálného JSON výstupu `systemd-analyze security --json=short`:**
  - `systemd` serializuje pole `exposure` jako řetězec (`"0.1"`) nebo `null` a pole `set` může být `null` (u položek, které se pro daný unit neuplatní, např. `RemoveIPC=`). Deserializer v `src/advisor.rs` nyní podporuje oba formáty.
  - Doplněno mapování pro `UMask = "0027"` a `RestrictNamespaces=~user` / `~pid` / `~net` / `~mnt`.

### `1.1.0-alpha.1`

- **Pomocník tvorby profilů a analýza systemd služeb (`src/advisor.rs`):**
  - Nový příkaz `secureprofilectl analyze-unit <služba> [--strictness balanced|strict] [--probe] [--test-cmd ...]`: načte `systemd-analyze security --json=short`, odfiltruje povolené direktivy (s ochranou proti lockoutu SSH), volitelně je otestuje v `/run` s automatickým fallbackem (`ProtectSystem="strict"` → `"full"`) a vygeneruje TOML blok `[services.overrides]`.
  - Nový příkaz `secureprofilectl suggest-profile <název> [--role server|workstation]`: sestaví výchozí profil na míru živým naslouchajícím portům (`firewalld`), DNS konektivitě (`systemd-resolved`) a schopnostem jádra (`sysctl`).

### `1.0.0`

- **Finální stabilní vydání `1.0.0`:**
  - `FirewalldBackend::persist_confirmed` již zbytečně neodebírá a znovu nepřidává runtime služby, které už v cílové zóně běží (např. `ssh`), takže při `confirm` nevzniká ani krátké okno bez SSH a případná chyba `confirm` nemůže zanechat existující službu vypnutou.
  - Odstraněno nadbytečné `ReadWritePaths` u `chronyd.service` v `cis-server-l1.toml` (kde není zapnuto `ProtectSystem`).

### `1.0.0-rc.13`

- **Oprava živého restartu `chronyd.service` v `cis-server-l1` a `cis-server-l2`:**
  - Doplněna výjimka `[services.overrides."chronyd.service"]` s `ReadWritePaths = ["/var/lib/chrony", "-/var/log/chrony", "-/run/chrony"]` do `cis-server-l1.toml` (dědí i `cis-server-l2`) i `server-hardened.toml`, aby `chronyd` při okamžitém `apply` mohl zapsat `/run/chrony/chronyd.pid`.
- **Oprava startu systémových služeb s `PrivateUsers=yes` v `cis-server-l2` a `server-hardened`:**
  - Limit `user.max_user_namespaces` změněn z `{ max = 0 }` na `{ max = 64 }` (s odůvodněním v `[rationale]`), aby systémové služby využívající `PrivateUsers=yes` (např. `irqbalance.service`, `upower.service`) po restartu neselhávaly chybou `No space left on device` (`ENOSPC`).

### `1.0.0-rc.12`

- **Oprava restartu `chronyd.service` a `nginx.service` v profilu `server-hardened`:**
  - Doplněny potřebné capabilities (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_IPC_LOCK`, `CAP_SYS_RESOURCE`) a cesta `-/var/log/chrony` pro `chronyd.service` pod `ProtectSystem = "strict"` (bez nich `chronyd` selhal při vytváření `/run/chrony` a zamykání paměti `mlockall()`).
  - Doplněny cesty `-/var/log/nginx`, `-/var/lib/nginx` a `CAP_CHOWN`/`CAP_FOWNER` pro `nginx.service`.
- **Čistší systémový žurnál při `reset-failed` (`src/backends/units.rs`):**
  - Volání `systemctl reset-failed --quiet` už nezapisuje do `journalctl` hlášky `Unit bluetooth.service not loaded` u nenačtených jednotek na virtuálních strojích.

### `1.0.0-rc.11`

- **Žádný duplicitní restart jednotek při `confirm` (`src/backends/units.rs`):**
  - `SystemdUnitsBackend::persist_confirmed` při přesunu drop-inu z `/run` do `/etc` provede pouze `daemon-reload` a nerestartuje cílové služby podruhé (v souladu s `tests/units_restarts.rs`).

### `1.0.0-rc.10`

- **Oprava expanze aliasu `@ssh-server` ve `validate_sshd_lockout_guard` (`src/validation.rs`):**
  - Alias `@ssh-server` se v `resolve_installed_units` rozbaluje jen na `sshd.service` a `ssh.service` (nikoliv `sshd@.service`), takže `cis-server-l1` a `cis-server-l2` s výjimkami pro `sshd.service` a `ssh.service` nyní opět procházejí validací, zatímco explicitně zadaný cíl `sshd@.service` / `ssh@.service` zůstává chráněný.

### `1.0.0-rc.9`

- **Třífázový diagnostický skript pro čisté VM (`scripts/live-system-diff.sh`):**
  - Zaznamená kompletní stav systému před aplikací profilu (`baseline`), ihned po `apply` + `confirm` (`after-apply`) a po restartu VM (`after-reboot`).
  - Automaticky vygeneruje přehledné `diff -u` reporty (`report-after-apply.txt`, `report-after-reboot.txt`, `report-baseline-to-reboot.txt`) pro `sysctl`, `firewalld`, `systemd-resolved`, DNS dotazy (`resolvectl query`), selhané jednotky (`systemctl --failed`), soubory v `/etc` a `/run` i chyby v `journalctl`.

### `1.0.0-rc.8`

- **Ochrana před tichým lockoutem nových SSH relací (`cis-server-l1`, `cis-server-l2` i vlastní profily):**
  - Služby `sshd.service` a `ssh.service` mají v `cis-server-l1.toml` explicitní výjimku `NoNewPrivileges = false` a `ProtectHome = "no"`, aby nové SSH relace neztratily přístup k `/home` (`~/.ssh/authorized_keys`) a příkazům `sudo`/`su`/`passwd`.
  - Nová validační pojistka `validate_sshd_lockout_guard` v `src/validation.rs` zablokuje zapnutí `NoNewPrivileges` nebo `ProtectHome` pro SSH server (`@ssh-server`, `sshd.service`, `ssh.service`, `sshd@.service`) i ve vlastních profilech.
- **Zpevnění Ed25519 podepisování a eliminace TOCTOU (`src/signing.rs`, `src/profile.rs`):**
  - `enforce_policy_on_loaded` ověřuje podpis nad přesně těmi bajty v paměti, které se následně parsují jako TOML.
  - `generate_keypair` vytváří privátní klíč atomicky (`create_new(true)` s právy `0600`), odmítne přepsat existující klíče a `load_signing_key` vyžaduje přísná práva `0600`.
- **Další opravy po hloubkové revizi kódu:**
  - `SystemdUnitsBackend::persist_confirmed` nyní reloadne/restartuje jednotky, jejichž `/etc` drop-in se při `confirm` změnil (např. při `--offline` použití).
  - `FirewalldBackend` rozlišuje služby přidané námi (`owned_services`) od služeb, které byly v zóně zapnuté už od distribuce, takže při přepnutí profilu neodstraní výchozí služby původní zóny.
  - `secureprofilectl sign` převede relativní lokální cestu k `.toml` na absolutní před odesláním přes D-Bus.

### `1.0.0-rc.7`

- **Oprava simulátoru `FakeHost` v `tests/fake_host_scenarios.rs`:**
  - Doplněna podpora `systemctl reload systemd-resolved.service` (zavedeného v `rc.6`), aby testy bez root oprávnění znovu načítaly simulované drop-iny `resolved.conf.d`.

### `1.0.0-rc.6`

- **Oprava výpadku DNS po přepnutí profilu (`ResolvedBackend`):**
  - Místo plného restartu `systemd-resolved.service` (který smazal per-link DNS servery dodané z NetworkManageru/DHCP až do restartu systému) se nyní volá `systemctl reload systemd-resolved.service` (SIGHUP) jak při `apply`, tak při `confirm`.
- **Přeskakování zbytečných restartů nezměněných systemd služeb (`SystemdUnitsBackend`):**
  - Při přepínání mezi profily se stejným drop-inem (např. `chronyd.service`) se služba znovu nerestartuje a nespouští `StartLimitBurst`.
- **Čistý `audit` po přepnutí ze serverového profilu na `desktop-gaming`:**
  - `kernel.kexec_load_disabled = { one_of = [0, 1] }` v `desktop-gaming.toml` zapisuje výchozí `0`, ale pokud už jádro jednosměrně zamklo `1`, `audit` před restartem nehlásí falešný drift.

### `1.0.0-rc.5`

- **Oprava pádu `firewalld` (`INVALID_ZONE` / `RuntimeError` v `fw_policy.py`) na Fedoře 45 (Python 3.15):**
  - Příčinou nebyla oprávnění démona, ale chyba přímo ve `firewalld` v Pythonu 3.15: když se zavolalo `addService` s nenulovým `timeout` a hned poté `setDefaultZone`, `firewalld` při interním `fw.reload()` spadl na `RuntimeError: dictionary changed size during iteration` v `fw_policy.py:cleanup()` a zůstal bez načtených zón (`INVALID_ZONE`).
  - `FirewalldBackend` nyní volá `addService(..., timeout=0)` (o rollback se stará samotný `FirewallManifest` a systemd watchdog timer) a při případném `INVALID_ZONE` automaticky restartuje `firewalld.service`.
- **Výpis `dmesg` / `journalctl -k` v diagnostických skriptech:**
  - `scripts/live-boot-verify.sh` i `scripts/live-profile-matrix-test.sh` nyní ukládají i varování a chyby z jádra (`dmesg` / `journalctl -k`).

### `1.0.0-rc.4`

- **Oprava `chronyd.service` pod `ProtectSystem = "strict"` v `server-hardened`:**
  - Doplněno `ReadWritePaths = ["/var/lib/chrony"]`, aby měl `chronyd` zapisovatelný přístup ke svému stavovému adresáři.
- **Odolnější restarty systemd služeb (`systemctl reset-failed`):**
  - Před `try-reload-or-restart` se volá `systemctl reset-failed`, aby opakované rychlé přepínání profilů nenarazilo na systemd `StartLimitBurst`.
- **Odolnější přepínání `firewalld` po `systemctl daemon-reexec`:**
  - `firewalld_set_default_zone` při selhání D-Bus volání (typicky těsně po `systemctl daemon-reexec`) provede opakovaný pokus a fallback na `firewall-cmd --set-default-zone`.

### `1.0.0-rc.3`

- **Read-only skript pro ověření systému po restartu (`scripts/live-boot-verify.sh`):**
  - Nepřepíná ani nemění žádný profil — slouží k ověření stavu po ručním přepnutí profilu a restartu systému (`boot_id`, vymazání `pending_reboot`, `doctor`, `diff`, `audit` a `posture` s uložením do logu `secure-profiled-boot-verify-<profil>-<timestamp>.log`).

### `1.0.0-rc.2`

- **Sjednocení jazyka kurátorovaných profilů do angličtiny:**
  - Všechny popisy i zdůvodnění (`[rationale]`) v `profiles/*.toml` jsou nyní jednotně v angličtině, takže výstupy `posture`, `audit`, `status` i Cockpitu nemíchají češtinu s angličtinou.
- **Skript pro ověření celé matice profilů na živém systému (`scripts/live-profile-matrix-test.sh`):**
  - Postupně přepne a potvrdí všechny dostupné profily, zaznamená pod každým z nich `lint`, `diff`, `audit`, `posture` i `status` (včetně `pending_reboot` a `pending_reboot_reasons` u jednosměrných zámků jádra) do logu a na konci bezpečně obnoví původní profil.

### `1.0.0-rc.1`

- **Doplňování tabem (Bash, Zsh, Fish) s dynamickými názvy profilů:**
  - Příkaz `secureprofilectl completions <bash|zsh|fish>` generuje shell completions (instalují se automaticky přes Meson i RPM balíček) a při stisku `Tab` u příkazů `apply`, `diff`, `lint`, `sign` a `verify` dynamicky nabízí dostupné profily z `secureprofilectl list`.
- **Manuálové stránky `secureprofilectl(1)` a `secure-profiled(8)`:**
  - Přidány standardní manpages instalované do `/usr/share/man/man1/` a `/usr/share/man/man8/`.

### `0.9.0-beta.1`

- **Polkit pravidlo pro `firewalld` (`polkit/50-secure-profiled.rules`):**
  - Umožňuje systémovému démonovi `secure-profiled` (UID 0) přepínat zóny a služby `firewalld` přes D-Bus bez interaktivního Polkit agenta (poté co démon ověří volajícího uživatele přes svou vlastní Polkit politiku).
- **Desktopová integrace pro KDE Plasma a GNOME (`secure-profile-notifier`):**
  - Lehký uživatelský agent (`secure-profile-notifier.service`) naslouchající D-Bus signálům `DriftDetected` a `TransactionEvent` s nativními desktopovými notifikacemi a spouštěčem `Security Profiles`.
- **Cockpit ověření oprávnění:**
  - Při spuštění Cockpitu v režimu *Limited access* zobrazí srozumitelnou výzvu s tlačítkem pro zapnutí administrátorského přístupu.

### `0.9.0-alpha.2`

- **Bezpečnější řazení backendů a jednosměrných sysctl zámků:**
  - `SysctlBackend` nyní běží při `apply` jako poslední (po `resolved`, `firewalld` a `systemd-units`) a jednosměrné zámky (`kexec_load_disabled`, `unprivileged_bpf_disabled`, `modules_disabled`) aplikuje až úplně na konec, takže případné selhání firewallu nikdy nezamkne jádro.
  - Pokud už je jednosměrný zámek v jádře aktivní (např. `kexec_load_disabled = 1`) a přepínáš na profil s hodnotou `0`, `apply` nespadne na `EPERM`, ale uloží `0` pro příští boot a nastaví `pending_reboot = true`.
- **Podepisování a generování klíčů přes D-Bus + Polkit (`io.github.namar66.SecureProfile1.sign`):**
  - `secureprofilectl keygen` a `secureprofilectl sign <profil>` nyní volají D-Bus démona a vyvolají standardní Polkit dialog pro zadání hesla (bez nutnosti spouštět CLI pod `sudo`).
- **Cockpit webový modul (`/usr/share/cockpit/secure-profiled`):**
  - Webové rozhraní pro Cockpit zobrazující skóre expozice, živou tabulku `posture`, náhled `diff`, přepínání profilů s časovačem rollbacku, okamžitou kontrolu driftu i tlačítka **Confirm / Rollback**.

### `0.9.0-alpha.1`

- **Jemnější rozdělení Polkit politiky:**
  - Samostatné akce `io.github.namar66.SecureProfile1.apply`, `.confirm` a `.rollback` umožňují nastavit odlišná pravidla autorizace pro dočasnou aplikaci, trvalý zápis do `/etc` a nouzový rollback.
- **Kontrola driftu za běhu a D-Bus signály (`DriftDetected` / `TransactionEvent`):**
  - Démon `secure-profiled` periodicky (`--drift-interval-secs`, výchozí `300s`) kontroluje aktivní profil za běhu a při zjištění odchylky emituje D-Bus signál `DriftDetected` (včetně seznamu položek v JSONu) pro Cockpit a desktopová rozšíření.
  - Přidána D-Bus metoda `GetPosture()` a filtrování efemérních klientských UDP socketů (`ip_local_port_range`) v `posture`.

## Přehled novinek ve verzi `0.8.0`

- **Kurátorované CIS Benchmark profily (`cis-workstation-l1`, `cis-server-l1`, `cis-server-l2`):**
  - Předpřipravené profily vycházející z doporučení CIS Benchmark pro pracovní stanice i servery (Level 1 a Level 2) včetně rozšířených síťových kontrol v `posture` (`accept_source_route`, `send_redirects`, `log_martians`, `icmp_echo_ignore_broadcasts`, `icmp_ignore_bogus_error_responses`, `accept_ra`).
- **Kryptografické podepisování a ověřování profilů (Ed25519):**
  - Nový modul `src/signing.rs` s oddělenými podpisy `.toml.sig` a adresáři důvěryhodných veřejných klíčů (`/etc/secure-profiled/trusted-keys.d`, `/usr/share/secure-profiled/trusted-keys.d`).
  - CLI příkazy `keygen`, `sign`, `verify` a globální přepínač `--signature-policy off|warn|enforce` (ověřuje celý řetězec dědičnosti i drop-iny v `overrides.d`).

## Přehled novinek ve verzi `0.7.0`

- **Anti-lockout pojistka pro SSH a Cockpit (`preserve_ssh` / `preserve_cockpit`):**
  - Automatická detekce aktivního `sshd`, navázaných vzdálených SSH relací (`/proc/net/tcp*`) a `cockpit.socket`/`cockpit.service` (port `9090`) s povolením služeb v cílové zóně *před* přepnutím výchozí zóny.
- **Kontrola otevřených portů (`[ports]`) a score systém v `secureprofilectl posture`:**
  - Analýza naslouchajících TCP/UDP socketů (`/proc/net/{tcp,tcp6,udp,udp6}`) včetně přiřazení procesu, mapování na služby `firewalld` (`ssh`, `cockpit`, `mdns`, `kdeconnect`, `steam-streaming`, …) a výpočet váženého **Baseline score** i **Profile compliance score** (0–100).
- **Hermetická detekce stínění `sysctl.d` a D-Bus DNS health check:**
  - Přesná simulace pořadí `systemd-sysctl` (`/etc > /run > vendor`, masky `/dev/null`, hodnotově uvědomělý audit) a ověřování DNS přes `ResolveHostname` po `AF_UNIX` D-Busu.
- **Vyladěný profil `desktop-gaming`:**
  - Doplněna explicitní pravidla a česká odůvodnění pro `kernel.kexec_load_disabled = 0`, `mdns` (UDP 5353) a `kdeconnect` (TCP/UDP 1716).

### Dílčí milníky vývoje `0.7.0-alpha`

- **Kontrola otevřených portů (`[ports]`) a score systém v `secureprofilectl posture`:**
  - `SystemOps::listening_ports()` čte naslouchající TCP/UDP sockety z `/proc/net/{tcp,tcp6,udp,udp6}` včetně názvu procesu z `/proc/[pid]/fd`.
  - Porty navázané pouze na loopback (`127.0.0.1` / `::1`) jsou hodnoceny jako `SECURED`, porty povolené aktivním profilem nebo anti-lockout pojistkou (`ssh`, `cockpit`, `steam-streaming`) jako `EXPECTED` a ostatní externě naslouchající porty jako `VULNERABLE`.
  - Přidáno vážené skóre (0–100): **Baseline score** (vzdálenost od přísného hardening baseline) a **Profile compliance score** (100/100 při nulovém počtu neschválených expozic).

### `0.7.0-alpha.2`

- **Hermetická a hodnotově přesná detekce stínění v `sysctl.d`:**
  - Prefix `80-secure-profiled-managed.conf` zůstává záměrně zachován (aby administrátorský soubor `90-*` / `99-*` mohl v případě potřeby pravidlo lokálně přepsat, zatímco distribuční `99-*.conf` se stejnou nebo přísnější hodnotou už nevyvolávají falešný drift).
  - `SysctlBackend` přesně simuluje pořadí `systemd-sysctl` (`/etc > /run > vendor`, masky `/dev/null`, zápis `fs/key` i `-key`) přes `SystemOps::vendor_sysctl_dirs()`.
- **DNS health check přes D-Bus (`AF_UNIX`) a živé `get_capabilities`:**
  - `resolve_dns_host` při aktivním `systemd-resolved` volá `ResolveHostname` přímo přes systémový D-Bus (`AF_UNIX`), takže funguje i bez `nss-resolve` na RHEL/AlmaLinuxu.
  - `GetCapabilities` vyhodnocuje schopnosti hostitele aktuálně při každém dotazu.

### `0.7.0-alpha.1`

- **Anti-lockout pojistka pro SSH a Cockpit (`preserve_ssh` / `preserve_cockpit`):**
  - V sekci `[network.firewall]` jsou nově výchozí volby `preserve_ssh = true` a `preserve_cockpit = true`.
  - Při aplikaci profilu s přísnou zónou (např. `drop` nebo `block`) orchestrátor automaticky detekuje běžící `sshd`/`ssh.service`, aktivní vzdálenou SSH relaci v `/proc/net/tcp*` nebo aktivní `cockpit.socket`/`cockpit.service` (port `9090`) a povolí služby `ssh` / `cockpit` v cílové zóně *před* přepnutím výchozí zóny.
  - Chování lze v konkrétním profilu explicitně vypnout nastavením `preserve_ssh = false` nebo `preserve_cockpit = false`.

## Přehled milníků řady `0.6.0`

- **v0.6.0-beta.2:** Přehledné seskupení výstupu `secureprofilectl posture` podle subsystémů (`sysctl`, `resolved`, `firewalld`, `selinux`) a barevné zvýraznění stavů (`--color auto|always|never`).
- **v0.6.0-beta.1:** Finální stabilizace dokumentace, CLI nápovědy a RPM specu po úspěšném ověření všech unit, `FakeHost` i Podman/`systemd` E2E testů.
- **v0.6.0-alpha.3 (.1–.3):** Přidán E2E smoke test v rootless Podmanu se `systemd` (`scripts/e2e-podman-smoke.sh`) a nastaveno `AccuracySec=100ms` pro přesné spouštění transient dead-man-switch timerů.
- **v0.6.0-alpha.2 (.1):** Napojení `[checks]` (`verify_default_route`, `verify_dns_host`) do `begin_apply` s automatickým rollbackem při selhání konektivity nebo DNS.
- **v0.6.0-alpha.1:** Abstrakce systémového rozhraní `SystemOps` (`src/sys_ops.rs`), in-memory simulátor `FakeHost` (`tests/fake_host_scenarios.rs`) a skript `scripts/bundle.py`.
````

---

## `secure-profiled/meson.build`

```meson
project(
  'secure-profiled',
  'rust',
  version: '1.1.0-alpha.10',
  license: 'GPL-3.0-or-later',
  meson_version: '>= 0.63.0',
)

fs = import('fs')
cargo = find_program('cargo', required: true)

prefix = get_option('prefix')
bindir = prefix / get_option('bindir')
libexecdir = prefix / get_option('libexecdir')
datadir = prefix / get_option('datadir')

systemd_system_unit_dir = prefix / 'lib/systemd/system'
systemd_user_unit_dir = prefix / 'lib/systemd/user'
tmpfiles_dir = prefix / 'lib/tmpfiles.d'
profiles_install_dir = prefix / 'lib/secure-profiled/profiles'
dbus_policy_dir = datadir / 'dbus-1/system.d'
polkit_action_dir = datadir / 'polkit-1/actions'
polkit_rules_dir = datadir / 'polkit-1/rules.d'
app_desktop_dir = datadir / 'applications'
cockpit_dir = datadir / 'cockpit/secure-profiled'
bash_comp_dir = datadir / 'bash-completion/completions'
zsh_comp_dir = datadir / 'zsh/site-functions'
fish_comp_dir = datadir / 'fish/vendor_completions.d'
man1_dir = datadir / 'man/man1'
man8_dir = datadir / 'man/man8'

cargo_manifest = meson.project_source_root() / 'Cargo.toml'
cargo_target_dir = meson.current_build_dir() / 'cargo-target'
use_offline = get_option('offline') or fs.is_dir('vendor')
cargo_extra_flags = use_offline ? '--offline --locked' : ''

hardening_rustflags = [
  '-C', 'relro-level=full',
  '-C', 'force-frame-pointers=yes',
  '-C', 'link-arg=-Wl,-z,noexecstack,-z,separate-code,--as-needed',
]
if host_machine.cpu_family() == 'x86_64'
  hardening_rustflags += ['-C', 'link-arg=-Wl,-z,ibt,-z,shstk']
endif
default_rustflags = ' '.join(hardening_rustflags)

custom_target(
  'cargo-build',
  output: ['secure-profiled', 'secureprofilectl', 'secure-profile-notifier', 'secureprofilectl.bash', '_secureprofilectl', 'secureprofilectl.fish'],
  build_by_default: true,
  console: true,
  command: [
    'sh', '-c',
    'RUSTFLAGS="${RUSTFLAGS:-} $4" cargo build --release ' + cargo_extra_flags + ' --manifest-path "$1" --target-dir "$2" && '
    + 'cp "$2/release/secure-profiled" "$3/secure-profiled" && '
    + 'cp "$2/release/secureprofilectl" "$3/secureprofilectl" && '
    + 'cp "$2/release/secure-profile-notifier" "$3/secure-profile-notifier" && '
    + '"$3/secureprofilectl" completions bash > "$3/secureprofilectl.bash" && '
    + '"$3/secureprofilectl" completions zsh > "$3/_secureprofilectl" && '
    + '"$3/secureprofilectl" completions fish > "$3/secureprofilectl.fish"',
    'sh',
    cargo_manifest,
    cargo_target_dir,
    meson.current_build_dir(),
    default_rustflags,
  ],
  install: true,
  install_dir: [libexecdir, bindir, bindir, bash_comp_dir, zsh_comp_dir, fish_comp_dir],
)

clippy = find_program('cargo-clippy', required: false)
if clippy.found()
  clippy_args = [
    'clippy',
    '--all-targets',
    '--manifest-path', cargo_manifest,
    '--target-dir', cargo_target_dir,
  ]
  if use_offline
    clippy_args += ['--offline', '--locked']
  endif
  clippy_args += ['--', '-D', 'warnings']

  test('cargo-clippy', cargo, args: clippy_args, timeout: 120)
endif

install_data(
  'profiles/base.toml',
  'profiles/desktop-gaming.toml',
  'profiles/server-hardened.toml',
  'profiles/cis-workstation-l1.toml',
  'profiles/cis-server-l1.toml',
  'profiles/cis-server-l2.toml',
  install_dir: profiles_install_dir,
)

install_data(
  'systemd/secure-profiled.service',
  'systemd/secure-profile-audit.service',
  'systemd/secure-profile-audit.timer',
  install_dir: systemd_system_unit_dir,
)

install_data(
  'systemd/secure-profiled-tmpfiles.conf',
  rename: 'secure-profiled.conf',
  install_dir: tmpfiles_dir,
)

install_data(
  'dbus/io.github.namar66.SecureProfile1.conf',
  install_dir: dbus_policy_dir,
)

install_data(
  'polkit/io.github.namar66.SecureProfile1.policy',
  install_dir: polkit_action_dir,
)

install_data(
  'polkit/50-secure-profiled.rules',
  install_dir: polkit_rules_dir,
)

install_data(
  'systemd/secure-profile-notifier.service',
  install_dir: systemd_user_unit_dir,
)

install_data(
  'desktop/io.github.namar66.SecureProfile1.desktop',
  install_dir: app_desktop_dir,
)

install_data(
  'cockpit/manifest.json',
  'cockpit/index.html',
  'cockpit/secure-profiled.css',
  'cockpit/secure-profiled.js',
  install_dir: cockpit_dir,
)

install_data(
  'man/secureprofilectl.1',
  install_dir: man1_dir,
)

install_data(
  'man/secure-profiled.8',
  install_dir: man8_dir,
)
```

---

## `secure-profiled/meson_options.txt`

```meson
option('offline', type: 'boolean', value: false, description: 'Build offline using vendored crates')
```

---

## `secure-profiled/cockpit/index.html`

```text
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Security Profiles (secure-profiled)</title>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <script src="../base1/cockpit.js"></script>
  <link rel="stylesheet" href="secure-profiled.css">
</head>
<body>
  <div class="page">
    <header class="page-header">
      <div>
        <h1>Security Profiles</h1>
        <p class="subtitle">Transactional hardening orchestrator (<code>io.github.namar66.SecureProfile1</code>)</p>
      </div>
      <div class="header-actions">
        <button id="btn-drift-check" class="btn btn-secondary" type="button">Check Drift Now</button>
        <button id="btn-refresh" class="btn btn-secondary" type="button">Refresh</button>
      </div>
    </header>

    <div id="alert-banner" class="banner hidden" role="alert">
      <span id="alert-text"></span>
      <button id="btn-unlock-admin" class="btn btn-secondary hidden" type="button" style="margin-left:0.75rem;">Enable Administrative Access</button>
    </div>

    <section id="pending-tx-card" class="card warning-card hidden">
      <div class="card-header">
        <h2>Pending Profile Confirmation</h2>
        <span id="tx-countdown" class="badge badge-warn">Watchdog armed</span>
      </div>
      <p id="tx-summary"></p>
      <div class="button-row">
        <button id="btn-confirm" class="btn btn-primary" type="button">Confirm &amp; Persist to /etc</button>
        <button id="btn-rollback" class="btn btn-danger" type="button">Roll Back Now</button>
      </div>
    </section>

    <div class="grid-two">
      <section class="card">
        <h2>Active Policy &amp; Profile Switch</h2>
        <dl class="kv-list">
          <dt>Active Profile</dt>
          <dd id="active-profile-name">Loading…</dd>
          <dt>Recovery / Reboot</dt>
          <dd id="reboot-status">OK</dd>
        </dl>

        <div class="form-row">
          <label for="profile-select">Target Profile</label>
          <select id="profile-select"></select>
        </div>
        <div class="form-row">
          <label for="timeout-input">Dead-man Rollback Timeout (seconds)</label>
          <input id="timeout-input" type="number" min="5" max="3600" value="30">
        </div>
        <div class="button-row">
          <button id="btn-preview-diff" class="btn btn-secondary" type="button">Preview Diff</button>
          <button id="btn-apply" class="btn btn-primary" type="button">Apply Runtime Profile</button>
        </div>

        <div id="diff-container" class="diff-box hidden">
          <h3>Planned Changes</h3>
          <table class="data-table">
            <thead>
              <tr><th>Subsystem</th><th>Key</th><th>Current</th><th>Target</th></tr>
            </thead>
            <tbody id="diff-tbody"></tbody>
          </table>
        </div>
      </section>

      <section class="card">
        <h2>Security Posture Score</h2>
        <div class="score-grid">
          <div class="score-tile">
            <span class="score-label">Baseline Score</span>
            <span id="baseline-score" class="score-value">--</span>
          </div>
          <div class="score-tile">
            <span class="score-label">Profile Compliance</span>
            <span id="profile-score" class="score-value">--</span>
          </div>
        </div>
        <div id="posture-counts" class="counts-bar"></div>
        <label class="checkbox-row">
          <input id="chk-only-vuln" type="checkbox">
          Show only <code>VULNERABLE</code> controls
        </label>
      </section>
    </div>

    <section class="card">
      <h2>Live System Posture Controls</h2>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Status</th>
              <th>Subsystem</th>
              <th>Control</th>
              <th>Actual</th>
              <th>Baseline</th>
              <th>Rationale / Risk</th>
            </tr>
          </thead>
          <tbody id="posture-tbody"></tbody>
        </table>
      </div>
    </section>
  </div>

  <script src="secure-profiled.js"></script>
</body>
</html>
```

---

## `secure-profiled/cockpit/manifest.json`

```json
{
  "version": 0,
  "requires": {
    "cockpit": "260"
  },
  "menu": {
    "index": {
      "label": "Security Profiles",
      "order": 35,
      "docs": [
        {
          "label": "secure-profiled Documentation",
          "url": "https://github.com/namar66/secure-profiled"
        }
      ]
    }
  }
}
```

---

## `secure-profiled/cockpit/secure-profiled.css`

```text
* {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: "Red Hat Text", "Inter", system-ui, -apple-system, sans-serif;
  background: #f5f6f8;
  color: #151515;
  line-height: 1.45;
}

.page {
  max-width: 1280px;
  margin: 0 auto;
  padding: 1.5rem;
}

.page-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  margin-bottom: 1.25rem;
}

h1 {
  margin: 0;
  font-size: 1.6rem;
}

h2 {
  margin: 0 0 0.85rem;
  font-size: 1.15rem;
}

h3 {
  margin: 0.75rem 0 0.5rem;
  font-size: 0.98rem;
}

.subtitle {
  margin: 0.25rem 0 0;
  color: #555;
  font-size: 0.9rem;
}

.header-actions, .button-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
}

.grid-two {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
  gap: 1rem;
  margin-bottom: 1rem;
}

.card {
  background: #fff;
  border: 1px solid #d2d2d2;
  border-radius: 6px;
  padding: 1.15rem;
  margin-bottom: 1rem;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
}

.warning-card {
  border-left: 5px solid #f0ab00;
  background: #fffdf5;
}

.card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.banner {
  padding: 0.75rem 1rem;
  border-radius: 5px;
  margin-bottom: 1rem;
  border: 1px solid #c9190b;
  background: #faeae8;
  color: #470000;
}

.banner.info {
  border-color: #0066cc;
  background: #e7f1fa;
  color: #002952;
}

.hidden {
  display: none !important;
}

.kv-list {
  display: grid;
  grid-template-columns: 145px 1fr;
  gap: 0.35rem 0.75rem;
  margin: 0 0 1rem;
}

.kv-list dt {
  font-weight: 600;
  color: #444;
}

.kv-list dd {
  margin: 0;
}

.form-row {
  margin-bottom: 0.75rem;
}

.form-row label {
  display: block;
  font-weight: 600;
  font-size: 0.88rem;
  margin-bottom: 0.25rem;
}

select, input[type="number"] {
  width: 100%;
  padding: 0.45rem 0.6rem;
  border: 1px solid #8a8d90;
  border-radius: 4px;
  font-size: 0.95rem;
}

.btn {
  padding: 0.48rem 0.9rem;
  border-radius: 4px;
  border: 1px solid transparent;
  font-weight: 600;
  font-size: 0.9rem;
  cursor: pointer;
}

.btn-primary {
  background: #0066cc;
  color: #fff;
}

.btn-primary:hover {
  background: #004080;
}

.btn-secondary {
  background: #fff;
  color: #151515;
  border-color: #8a8d90;
}

.btn-secondary:hover {
  background: #f0f0f0;
}

.btn-danger {
  background: #c9190b;
  color: #fff;
}

.score-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0.75rem;
  margin-bottom: 0.75rem;
}

.score-tile {
  border: 1px solid #e0e0e0;
  border-radius: 5px;
  padding: 0.75rem;
  text-align: center;
  background: #fafafa;
}

.score-label {
  display: block;
  font-size: 0.82rem;
  color: #555;
}

.score-value {
  display: block;
  font-size: 1.75rem;
  font-weight: 700;
  margin-top: 0.2rem;
}

.counts-bar {
  font-size: 0.9rem;
  margin-bottom: 0.75rem;
  color: #333;
}

.checkbox-row {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  font-size: 0.9rem;
  cursor: pointer;
}

.table-wrap {
  overflow-x: auto;
}

.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.88rem;
}

.data-table th, .data-table td {
  text-align: left;
  padding: 0.5rem 0.6rem;
  border-bottom: 1px solid #e5e5e5;
  vertical-align: top;
}

.data-table th {
  background: #f8f9fa;
  font-weight: 600;
}

.badge {
  display: inline-block;
  padding: 0.15rem 0.5rem;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 700;
  letter-spacing: 0.02em;
}

.badge-SECURED { background: #e6f4ea; color: #137333; }
.badge-EXPECTED { background: #e4f3f8; color: #0b5775; }
.badge-VULNERABLE { background: #fce8e6; color: #a50e0e; }
.badge-UNSUPPORTED { background: #f1f3f4; color: #5f6368; }
.badge-warn { background: #fef7e0; color: #8a5300; }
```

---

## `secure-profiled/cockpit/secure-profiled.js`

```text
(function () {
  "use strict";

  const BUS_NAME = "io.github.namar66.SecureProfile1";
  const OBJ_PATH = "/io/github/namar66/SecureProfile1";
  const IFACE = "io.github.namar66.SecureProfile1.Manager";

  const dbus = cockpit.dbus(BUS_NAME, { superuser: "try" });
  const manager = dbus.proxy(IFACE, OBJ_PATH);

  let latestPosture = null;

  const adminPerm = cockpit.permission({ admin: true });

  function showBanner(msg, isInfo, showUnlock) {
    const el = document.getElementById("alert-banner");
    const txt = document.getElementById("alert-text");
    const btn = document.getElementById("btn-unlock-admin");
    txt.textContent = msg;
    el.classList.remove("hidden", "info");
    if (isInfo) el.classList.add("info");
    if (showUnlock) {
      btn.classList.remove("hidden");
    } else {
      btn.classList.add("hidden");
    }
  }

  function clearBanner() {
    document.getElementById("alert-banner").classList.add("hidden");
    document.getElementById("btn-unlock-admin").classList.add("hidden");
  }

  function handleActionError(prefix, err) {
    const raw = (err && (err.message || err.toString())) || String(err);
    if (raw.indexOf("Not authorized by Polkit") !== -1 || raw.indexOf("AccessDenied") !== -1) {
      showBanner(
        prefix + ": Cockpit is in Limited Access mode. Click 'Enable Administrative Access' (or toggle Limited Access in the top bar) and retry.",
        false,
        true
      );
    } else {
      showBanner(prefix + ": " + raw, false, false);
    }
  }

  document.getElementById("btn-unlock-admin").addEventListener("click", () => {
    if (adminPerm && typeof adminPerm.trigger === "function") {
      adminPerm.trigger();
    } else {
      showBanner("Click 'Limited access' in Cockpit's top navigation bar to authenticate as administrator.", true, false);
    }
  });

  function renderPostureTable() {
    const tbody = document.getElementById("posture-tbody");
    tbody.innerHTML = "";
    if (!latestPosture) return;

    const onlyVuln = document.getElementById("chk-only-vuln").checked;
    const items = latestPosture.items.filter(i => !onlyVuln || i.status === "VULNERABLE");

    for (const item of items) {
      const tr = document.createElement("tr");

      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "badge badge-" + item.status;
      badge.textContent = item.status === "UNSUPPORTED" ? "N/A" : item.status;
      tdStatus.appendChild(badge);

      const tdSub = document.createElement("td");
      tdSub.textContent = item.subsystem;

      const tdKey = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = item.key;
      tdKey.appendChild(code);

      const tdActual = document.createElement("td");
      tdActual.textContent = item.actual;

      const tdRec = document.createElement("td");
      tdRec.textContent = item.recommended;

      const tdDetail = document.createElement("td");
      tdDetail.textContent = item.detail;

      tr.append(tdStatus, tdSub, tdKey, tdActual, tdRec, tdDetail);
      tbody.appendChild(tr);
    }
  }

  async function refreshAll() {
    try {
      const [profiles, statusRaw, postureRaw] = await Promise.all([
        manager.ListProfiles(),
        manager.GetStatus(),
        manager.GetPosture()
      ]);

      const status = JSON.parse(statusRaw);
      latestPosture = JSON.parse(postureRaw);

      document.getElementById("active-profile-name").textContent =
        status.active_profile || "<none>";

      const rebootEl = document.getElementById("reboot-status");
      if (status.recovery_required) {
        rebootEl.textContent = "RECOVERY REQUIRED: " + (status.recovery_reason || "");
      } else if (status.pending_reboot) {
        rebootEl.textContent = "Reboot required: " + status.pending_reboot_reasons.join("; ");
      } else {
        rebootEl.textContent = "No pending reboot";
      }

      const txCard = document.getElementById("pending-tx-card");
      if (status.pending_transaction) {
        const tx = status.pending_transaction;
        txCard.classList.remove("hidden");
        document.getElementById("tx-summary").textContent =
          "Profile '" + tx.target_profile + "' applied to runtime (tx: " +
          tx.transaction_id + ", timeout: " + tx.timeout_secs + "s). Confirm to persist to /etc.";
      } else {
        txCard.classList.add("hidden");
      }

      const sel = document.getElementById("profile-select");
      const prev = sel.value;
      sel.innerHTML = "";
      for (const p of profiles) {
        const opt = document.createElement("option");
        opt.value = p;
        opt.textContent = p;
        sel.appendChild(opt);
      }
      if (prev && profiles.includes(prev)) {
        sel.value = prev;
      } else if (status.active_profile && profiles.includes(status.active_profile)) {
        sel.value = status.active_profile;
      }

      const s = latestPosture.summary;
      document.getElementById("baseline-score").textContent = s.baseline_score + " / 100";
      document.getElementById("profile-score").textContent = s.profile_score + " / 100";
      document.getElementById("posture-counts").textContent =
        s.secured + " secured, " + s.expected + " expected, " + s.vulnerable + " vulnerable";

      renderPostureTable();
    } catch (err) {
      showBanner("Failed communicating with secure-profiled: " + (err.message || err), false);
    }
  }

  document.getElementById("btn-refresh").addEventListener("click", () => {
    clearBanner();
    refreshAll();
  });

  document.getElementById("chk-only-vuln").addEventListener("change", renderPostureTable);

  document.getElementById("btn-drift-check").addEventListener("click", async () => {
    clearBanner();
    try {
      const drifted = await manager.TriggerDriftCheck();
      if (drifted > 0) {
        showBanner("Runtime configuration drift detected against active profile!", false);
      } else {
        showBanner("Runtime audit passed: 0 drift detected.", true);
      }
      await refreshAll();
    } catch (err) {
      showBanner("Drift check failed: " + (err.message || err), false);
    }
  });

  document.getElementById("btn-preview-diff").addEventListener("click", async () => {
    clearBanner();
    const target = document.getElementById("profile-select").value;
    try {
      const diffRaw = await manager.Diff(target);
      const items = JSON.parse(diffRaw);
      const box = document.getElementById("diff-container");
      const tbody = document.getElementById("diff-tbody");
      tbody.innerHTML = "";
      box.classList.remove("hidden");

      if (items.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 4;
        td.textContent = "System already matches '" + target + "'.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      for (const item of items) {
        const tr = document.createElement("tr");
        for (const val of [item.subsystem, item.key, item.current, item.target]) {
          const td = document.createElement("td");
          td.textContent = val;
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
    } catch (err) {
      showBanner("Diff failed: " + (err.message || err), false);
    }
  });

  document.getElementById("btn-apply").addEventListener("click", async () => {
    clearBanner();
    const target = document.getElementById("profile-select").value;
    const timeout = parseInt(document.getElementById("timeout-input").value, 10) || 30;
    try {
      const txId = await manager.ApplyProfile(target, timeout);
      showBanner("Applied runtime profile '" + target + "' (tx: " + txId + "). Confirm before timer expires.", true);
      await refreshAll();
    } catch (err) {
      handleActionError("Apply failed", err);
    }
  });

  document.getElementById("btn-confirm").addEventListener("click", async () => {
    clearBanner();
    try {
      const active = await manager.Confirm("");
      showBanner("Confirmed and persisted profile '" + active + "' to /etc.", true);
      await refreshAll();
    } catch (err) {
      handleActionError("Confirm failed", err);
    }
  });

  document.getElementById("btn-rollback").addEventListener("click", async () => {
    clearBanner();
    try {
      const txId = await manager.Rollback("");
      showBanner("Rolled back transaction " + txId + ".", true);
      await refreshAll();
    } catch (err) {
      handleActionError("Rollback failed", err);
    }
  });

  manager.addEventListener("DriftDetected", (_ev, profileName, count) => {
    showBanner("Drift detected on active profile '" + profileName + "' (" + count + " control(s)).", false);
    refreshAll();
  });

  manager.addEventListener("TransactionEvent", () => {
    refreshAll();
  });

  refreshAll();
})();
```

---

## `secure-profiled/dbus/io.github.namar66.SecureProfile1.conf`

```text
<!DOCTYPE busconfig PUBLIC
 "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <policy user="root">
    <allow own="io.github.namar66.SecureProfile1"/>
    <allow send_destination="io.github.namar66.SecureProfile1"/>
  </policy>

  <policy context="default">
    <allow send_destination="io.github.namar66.SecureProfile1"/>
    <allow send_interface="org.freedesktop.DBus.Introspectable"/>
    <allow send_interface="org.freedesktop.DBus.Properties"/>
  </policy>
</busconfig>
```

---

## `secure-profiled/desktop/io.github.namar66.SecureProfile1.desktop`

```text
[Desktop Entry]
Type=Application
Name=Security Profiles
GenericName=System Hardening Orchestrator
Comment=Inspect security posture and manage transactional hardening profiles
Exec=xdg-open http://localhost:9090/secure-profiled
Icon=security-high
Terminal=false
Categories=System;Settings;Security;
Keywords=security;hardening;cis;firewall;sysctl;posture;
```

---

## `secure-profiled/man/secure-profiled.8`

```text
.TH SECURE-PROFILED 8 "December 2026" "secure-profiled 1.1.0-alpha.10" "System Administration"
.SH NAME
secure-profiled \- declarative security profile orchestrator D-Bus daemon
.SH SYNOPSIS
.B secure-profiled
[\fIOPTIONS\fR]
.SH DESCRIPTION
.B secure-profiled
is a system D-Bus service (\fIio.github.namar66.SecureProfile1\fR) managing transactional Linux system hardening profiles across \fBsysctl\fR, \fBsystemd-resolved\fR, \fBfirewalld\fR, and \fBsystemd\fR service sandboxing drop-ins.
.SH OPTIONS
.TP
.B --drift-interval-secs \fISECONDS\fR
Interval for periodic background drift monitoring (default: 300; 0 disables).
.TP
.B --signature-policy \fIoff|warn|enforce\fR
Detached Ed25519 profile signature verification policy (default: off).
.TP
.B --session-bus
Run on the session bus in non-destructive dry-run mode for testing.
.SH SEE ALSO
.BR secureprofilectl (1)
```

---

## `secure-profiled/man/secureprofilectl.1`

```text
.TH SECUREPROFILECTL 1 "December 2026" "secure-profiled 1.1.0-alpha.10" "User Commands"
.SH NAME
secureprofilectl \- declarative security profile CLI for secure-profiled
.SH SYNOPSIS
.B secureprofilectl
[\fIOPTIONS\fR] \fICOMMAND\fR [\fIARGS\fR]
.SH DESCRIPTION
.B secureprofilectl
inspects host security capabilities, evaluates live system posture against a hardened baseline, and applies or rolls back declarative system hardening profiles using a two-phase transaction (\fBapply\fR -> \fBconfirm\fR / dead-man-switch rollback).
.SH COMMANDS
.TP
.B list
List available security profiles from \fI/etc/secure-profiled/profiles\fR and \fI/usr/lib/secure-profiled/profiles\fR.
.TP
.B doctor \fR[\fB--json\fR]
Inspect host capabilities including kernel sysctls, SELinux, Polkit, \fBfirewalld\fR, and \fBsystemd-resolved\fR.
.TP
.B posture \fR[\fB--only-vulnerable\fR] [\fB--json\fR] [\fB--color\fR \fIauto|always|never\fR]
Evaluate live system controls and listening network sockets against the built-in hardened baseline and active profile trade-offs.
.TP
.B lint \fIPROFILE\fR
Validate profile inheritance, overrides, schema, and security allowlists offline.
.TP
.B diff \fIPROFILE\fR [\fB--json\fR]
Preview changes required to transition the host to \fIPROFILE\fR.
.TP
.B apply \fIPROFILE\fR [\fB--timeout\fR \fISECONDS\fR]
Apply \fIPROFILE\fR to the live runtime state and arm a transient \fBsystemd\fR dead-man-switch rollback timer.
.TP
.B confirm \fR[\fB--transaction\fR \fIUUID\fR]
Persist the pending runtime profile permanently into \fI/etc\fR and disarm the rollback timer.
.TP
.B rollback \fR[\fB--transaction\fR \fIUUID\fR]
Immediately revert the pending transaction from its pre-apply snapshot.
.TP
.B audit \fR[\fB--quiet\fR] [\fB--json\fR]
Audit live system configuration against the confirmed active profile (exits non-zero on drift).
.TP
.B status
Display active profile state, pending transactions, recovery flags, and reboot requirements.
.TP
.B keygen \fR[\fB--private-key\fR \fIPATH\fR] [\fB--public-key\fR \fIPATH\fR]
Generate an Ed25519 signing keypair for profile authentication.
.TP
.B sign \fIPROFILE\fR [\fB--private-key\fR \fIPATH\fR]
Sign a profile TOML file with an Ed25519 private key, creating a detached \fI.toml.sig\fR.
.TP
.B verify \fIPROFILE\fR [\fB--json\fR]
Verify detached Ed25519 signatures across \fIPROFILE\fR and its full inheritance and override chain.
.TP
.B completions \fIbash|zsh|fish\fR
Output shell tab-completion script with dynamic profile name completion.
.SH FILES
.TP
.I /usr/lib/secure-profiled/profiles/*.toml
Vendor-shipped curated security profiles.
.TP
.I /etc/secure-profiled/profiles/
Administrator custom profiles and \fIoverrides.d/\fR drop-ins.
.TP
.I /var/lib/secure-profiled/state.json
Persistent transaction state and rollback snapshots.
.SH SEE ALSO
.BR secure-profiled (8),
.BR systemctl (1),
.BR firewall-cmd (1)
```

---

## `secure-profiled/packaging/secure-profiled.spec`

```rpm-spec
Name:           secure-profiled
Version:        1.1.0
Release:        0.10.alpha10%{?dist}
Summary:        Transactional security profile orchestrator for systemd-based Linux systems

License:        GPL-3.0-or-later
URL:            https://github.com/namar66/secure-profiled
Source0:        %{name}-v%{version}.tar.gz
# Generate offline crate bundle with:
#   cargo vendor && tar -cJf secure-profiled-0.6.0-vendor.tar.xz vendor
Source1:        %{name}-%{version}-vendor.tar.xz

BuildRequires:  cargo
BuildRequires:  rust >= 1.75
BuildRequires:  meson >= 0.63.0
BuildRequires:  systemd-rpm-macros

Requires:       systemd
Requires:       polkit
Recommends:     firewalld

%description
Declarative security profile orchestrator for systemd-based Linux systems
supporting transactional two-phase apply (runtime -> confirm / dead-man-switch
rollback), offline CLI management, security posture inspection, and D-Bus
integration with Polkit.

%prep
%autosetup -n %{name} -a 1
mkdir -p .cargo
cat > .cargo/config.toml << 'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
EOF

%build
%set_build_flags
%meson -Doffline=true
%meson_build

%install
%meson_install
install -d -m 0755 %{buildroot}%{_sysconfdir}/secure-profiled/profiles/overrides.d
install -d -m 0755 %{buildroot}%{_sysconfdir}/secure-profiled/trusted-keys.d
install -d -m 0700 %{buildroot}%{_sharedstatedir}/secure-profiled

%post
%systemd_post secure-profiled.service secure-profile-audit.timer
%tmpfiles_create secure-profiled.conf

%preun
%systemd_preun secure-profiled.service secure-profile-audit.timer

%postun
%systemd_postun_with_restart secure-profiled.service

%files
%license LICENSE
%doc README.md
%{_bindir}/secureprofilectl
%{_bindir}/secure-profile-notifier
%{_libexecdir}/secure-profiled
%dir %{_prefix}/lib/secure-profiled
%dir %{_prefix}/lib/secure-profiled/profiles
%{_prefix}/lib/secure-profiled/profiles/*.toml
%{_unitdir}/secure-profiled.service
%{_unitdir}/secure-profile-audit.service
%{_unitdir}/secure-profile-audit.timer
%{_userunitdir}/secure-profile-notifier.service
%{_tmpfilesdir}/secure-profiled.conf
%{_datadir}/dbus-1/system.d/io.github.namar66.SecureProfile1.conf
%{_datadir}/polkit-1/actions/io.github.namar66.SecureProfile1.policy
%{_datadir}/polkit-1/rules.d/50-secure-profiled.rules
%{_datadir}/applications/io.github.namar66.SecureProfile1.desktop
%dir %{_datadir}/cockpit
%dir %{_datadir}/cockpit/secure-profiled
%{_datadir}/cockpit/secure-profiled/*
%{_datadir}/bash-completion/completions/secureprofilectl.bash
%{_datadir}/zsh/site-functions/_secureprofilectl
%{_datadir}/fish/vendor_completions.d/secureprofilectl.fish
%{_mandir}/man1/secureprofilectl.1*
%{_mandir}/man8/secure-profiled.8*
%dir %{_sysconfdir}/secure-profiled
%dir %{_sysconfdir}/secure-profiled/profiles
%dir %{_sysconfdir}/secure-profiled/profiles/overrides.d
%dir %{_sysconfdir}/secure-profiled/trusted-keys.d
%dir %attr(0700,root,root) %{_sharedstatedir}/secure-profiled

%changelog
* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.10.alpha10
- Calibrate exposure score estimation in `analyze-unit` (`GOOD_EXPOSURE_THRESHOLD = 4.0`)
  so already-hardened vendor units like `chronyd.service` trigger `leave_untouched: true`.
- Skip `PrivateDevices` when `DevicePolicy=closed/strict` is already configured and skip
  `RestrictRealtime` on NTP time-sync daemons.

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.9.alpha9
- Align mock `systemd-analyze security` fixture in
  `critical_recovery_units_and_vendor_strict_chronyd_are_guarded` with a
  low-exposure hardened vendor unit (`overall_exposure <= 3.0`).

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.8.alpha8
- Fix doc-comment placement above `is_protected_system_unit` in `src/validation.rs`
  to satisfy `clippy::empty_line_after_doc_comments` and `clippy::doc_lazy_continuation`.

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.7.alpha7
- Remove `chronyd.service` / `@time-sync` from `cis-server-l1.toml` and
  `server-hardened.toml` so Fedora's already-hardened vendor `chronyd.service`
  is left completely unmodified.
- Estimate overall `systemd-analyze security` exposure score in `analyze-unit`
  and recommend leaving vendor units unmodified when exposure <= 3.0/10.0.

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.6.alpha6
- Guard critical recovery and core system units (`emergency.service`, `rescue.service`,
  `dbus.service`, `polkit.service`, `systemd-journald.service`, `systemd-logind.service`)
  in `validate_profile` and `analyze_unit`.
- Skip `ProtectClock` on NTP time-sync daemons and skip `NoNewPrivileges` when a vendor
  unit already sets `ProtectSystem=strict` with an explicit `NoNewPrivileges=no` opt-out;
  add `NoNewPrivileges = false` override for `chronyd.service` in `cis-server-l1.toml`.

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.5.alpha5
- Sample `NRestarts` immediately before each individual `--probe` isolation
  attempt rather than once at probe start, so a failed bulk probe does not taint
  subsequent single-directive health checks.

* Fri Dec 11 2026 Martin (namar66) - 1.1.0-0.4.alpha4
- Set `StartLimitIntervalSec=0` in transient probe drop-ins and reload daemon
  before `reset-failed` so sequential `--probe` isolation never trips systemd's
  `StartLimitBurst` after 5 rapid restarts.
- Deduplicate inherited sysctl, firewall, and resolved settings in `suggest-profile`
  when `--inherits` is specified.

* Thu Dec 10 2026 Martin (namar66) - 1.1.0-0.3.alpha3
- Track `owned_runtime_services` separately from `owned_permanent_services` in
  `FirewalldBackend` so preexisting permanent zone services are never removed on
  profile switches and permanent firewalld edits are reverted on rollback.
- Expose daemon `signature_policy` via `GetStatus()` and fail closed in
  `secureprofilectl apply` if CLI requests a stricter policy than the daemon.
- Propagate errors from `cleanup_probe_dropin` in `src/advisor.rs` and avoid
  auto-opening database/desktop services or forcing `DNSSEC=yes` in `suggest-profile`.

* Thu Dec 10 2026 Martin (namar66) - 1.1.0-0.2.alpha2
- Fix JSON deserialization of `systemd-analyze security --json=short` where
  `exposure` is serialized as a string (`"0.1"`) or `null`, and `set` may be `null`.
- Add `UMask = "0027"` and `RestrictNamespaces=~...` mapping in `src/advisor.rs`.

* Thu Dec 10 2026 Martin (namar66) - 1.1.0-0.1.alpha1
- Add `src/advisor.rs` and CLI commands `secureprofilectl analyze-unit` (parsing
  `systemd-analyze security --json=short` with live `--probe` sandboxing and
  automatic `ProtectSystem=strict` -> `full` fallback) and `suggest-profile`.

* Wed Dec 09 2026 Martin (namar66) - 1.0.0-1
- Release 1.0.0.
- Avoid removing and re-adding already-active runtime firewalld services during
  `FirewalldBackend::persist_confirmed`, eliminating any brief SSH window and ensuring
  a failed confirm never leaves preexisting services disabled.
- Remove redundant `ReadWritePaths` override on `chronyd.service` in `cis-server-l1.toml`
  (where `ProtectSystem` is not enabled).

* Wed Dec 09 2026 Martin (namar66) - 1.0.0-0.13.rc13
- Add `chronyd.service` override (`ReadWritePaths = ["/var/lib/chrony", "-/var/log/chrony",
  "-/run/chrony"]`) in `cis-server-l1.toml` (inherited by `cis-server-l2`) and
  `server-hardened.toml` so live runtime reloads can write `/run/chrony/chronyd.pid`.
- Raise `user.max_user_namespaces` cap from `0` to `{ max = 64 }` in `cis-server-l2.toml`
  and `server-hardened.toml` so systemd `PrivateUsers=yes` daemons (`irqbalance`, `upower`)
  do not fail on boot with `ENOSPC`.

* Wed Dec 09 2026 Martin (namar66) - 1.0.0-0.12.rc12
- Grant `chronyd.service` required runtime capabilities (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`,
  `CAP_FOWNER`, `CAP_IPC_LOCK`, `CAP_SYS_RESOURCE`) and `-/var/log/chrony` write access
  under `ProtectSystem=strict` in `server-hardened.toml`.
- Add `-/var/log/nginx` and `-/var/lib/nginx` write paths plus `CAP_CHOWN`/`CAP_FOWNER`
  for `nginx.service` under `ProtectSystem=strict` in `server-hardened.toml`.
- Pass `--quiet` to `systemctl reset-failed` so unloaded units (e.g. `bluetooth.service`
  on headless VMs) do not emit harmless journal errors.

* Tue Dec 08 2026 Martin (namar66) - 1.0.0-0.11.rc11
- Avoid restarting already-applied target units a second time during `persist_confirmed`
  (restoring expected behavior verified by `tests/units_restarts.rs`).

* Tue Dec 08 2026 Martin (namar66) - 1.0.0-0.10.rc10
- Align `@ssh-server` expansion in `validate_sshd_lockout_guard` with
  `resolve_installed_units` (`sshd.service`, `ssh.service`) while still guarding
  explicit `sshd@.service` / `ssh@.service` targets.

* Tue Dec 08 2026 Martin (namar66) - 1.0.0-0.9.rc9
- Add three-phase live VM verification and diff script (`scripts/live-system-diff.sh`)
  capturing `baseline` -> `after-apply` -> `after-reboot` deltas across sysctl,
  firewalld, systemd-resolved, DNS queries, failed units, and journal errors.

* Tue Dec 08 2026 Martin (namar66) - 1.0.0-0.8.rc8
- Prevent SSH session lockout (`NoNewPrivileges` / `ProtectHome`) in `cis-server-l1`
  and `cis-server-l2`, and add `validate_sshd_lockout_guard` in `src/validation.rs`.
- Eliminate TOCTOU window in profile signature verification (`enforce_policy_on_loaded`)
  by verifying the exact byte buffer passed to the TOML parser.
- Harden `generate_keypair` with atomic `O_CREAT | O_EXCL` (`mode 0600`), refuse overwriting
  existing keys, and reject signing keys readable by group/others (`mode & 0o077 != 0`).
- Reload/restart systemd units in `persist_confirmed` when managed `/etc` drop-ins change.
- Track preexisting vs. owned firewalld services separately so distro-default zone services
  are never removed from permanent zone configs on subsequent profile switches.
- Canonicalize local file paths in `secureprofilectl sign` before sending over D-Bus.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.7.rc7
- Update `FakeHost::run_systemctl` in `tests/fake_host_scenarios.rs` to handle
  `systemctl reload systemd-resolved.service` introduced in rc.6.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.6.rc6
- Prefer `systemctl reload systemd-resolved.service` (SIGHUP) over service restart in
  `ResolvedBackend` so per-link DNS servers from NetworkManager/DHCP are never dropped.
- Skip redundant unit restarts in `SystemdUnitsBackend::apply_runtime` when drop-in content
  is unchanged, avoiding systemd `StartLimitBurst` during rapid profile switching.
- Allow `{ one_of = [0, 1] }` for `kernel.kexec_load_disabled` in `desktop-gaming` so
  post-server-switch audits do not report drift on a one-way kernel lock before reboot.
- Remove unsupported `~@mount`/`~@module`/`~@reboot` seccomp group negations from
  `server-hardened.toml`.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.5.rc5
- Fix firewalld `INVALID_ZONE` / `RuntimeError: dictionary changed size during iteration`
  on Fedora 45 (Python 3.15) by passing `timeout=0` to `firewalld.zone.addService` during
  runtime apply (rollback remains enforced by `FirewallManifest` + systemd watchdog timer).
- Automatically restart `firewalld.service` if `INVALID_ZONE` is encountered.
- Include kernel `dmesg` / `journalctl -k` diagnostics in `live-boot-verify.sh` and
  `live-profile-matrix-test.sh`.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.4.rc4
- Add `ReadWritePaths = ["/var/lib/chrony"]` to `chronyd.service` override in `server-hardened`.
- Reset systemd failed/start-limit counters (`systemctl reset-failed`) before unit reloads.
- Add retry + `firewall-cmd --set-default-zone` fallback in `firewalld_set_default_zone`
  to handle transient D-Bus/Polkit races after `systemctl daemon-reexec`.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.3.rc3
- Add non-destructive post-boot verification script (`scripts/live-boot-verify.sh`)
  to inspect active profile convergence, `pending_reboot` reset, audit, and posture
  scores after rebooting without switching profiles.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.2.rc2
- Standardize all curated profile descriptions and rationale strings in English.
- Add live-host profile matrix verification script (`scripts/live-profile-matrix-test.sh`)
  recording per-profile audit, posture scores, and `pending_reboot` transitions.

* Mon Dec 07 2026 Martin (namar66) - 1.0.0-0.1.rc1
- Promote to 1.0.0-rc.1.
- Add shell tab-completions (`secureprofilectl completions bash|zsh|fish`) with
  dynamic profile name completion and install completion files via Meson/RPM.
- Add `secureprofilectl(1)` and `secure-profiled(8)` manual pages.

* Mon Dec 07 2026 Martin (namar66) - 0.9.0-0.3.beta1
- Add Polkit rule `50-secure-profiled.rules` allowing the root daemon to invoke
  `org.fedoraproject.FirewallD1.*` without an interactive session agent.
- Improve Cockpit Limited Access / Polkit error guidance with administrative unlock trigger.
- Add `secure-profile-notifier` systemd user service and XDG desktop entry for KDE Plasma & GNOME.

* Mon Dec 07 2026 Martin (namar66) - 0.9.0-0.2.alpha2
- Run `SysctlBackend` last during apply (and first during rollback) and defer one-way
  kernel sysctls so earlier backend failures never trigger irreversible locks; treat
  already-locked sysctls as `pending_reboot` rather than hard EPERM errors.
- Add Polkit-protected D-Bus `GenerateKeypair` and `SignProfile` methods (`io.github.namar66.SecureProfile1.sign`).
- Add Cockpit web console module (`/usr/share/cockpit/secure-profiled`).

* Mon Dec 07 2026 Martin (namar66) - 0.9.0-0.1.alpha1
- Split Polkit policy into distinct `.apply`, `.confirm`, and `.rollback` actions.
- Add background runtime drift monitor in `secure-profiled` with deduplicated `DriftDetected`
  and `TransactionEvent` D-Bus signals plus `GetPosture()` D-Bus method.
- Filter ephemeral outbound UDP client sockets (`ip_local_port_range`) in `listening_ports()`.

* Mon Dec 07 2026 Martin (namar66) - 0.8.0-1
- Add CIS Benchmark curated profiles (`cis-workstation-l1`, `cis-server-l1`, `cis-server-l2`)
  and expand CIS network sysctl coverage in `posture`.
- Add built-in Ed25519 profile signing and verification (`src/signing.rs`, `keygen`, `sign`,
  `verify`, and `--signature-policy off|warn|enforce`).

* Mon Dec 07 2026 Martin (namar66) - 0.7.0-1
- Release 0.7.0: align `desktop-gaming` profile with desktop expectations (`kexec_load_disabled = 0`,
  `mdns`, `kdeconnect`) and map `kdeconnect` (1716/tcp,udp) + profile-selected zone services in `posture`.

* Mon Dec 07 2026 Martin (namar66) - 0.7.0-0.3.alpha3
- Add `[ports]` listening socket inspection (`/proc/net/tcp*`, `/proc/net/udp*`) and
  weighted `baseline_score` / `profile_score` (0-100) reporting to `secureprofilectl posture`.

* Mon Dec 07 2026 Martin (namar66) - 0.7.0-0.2.alpha2
- Make `sysctl.d` shadow detection hermetic via `SystemOps::vendor_sysctl_dirs()` and
  value-aware (`systemd-sysctl` precedence, `/dev/null` masks, `fs/key` & `-key` syntax).
- Resolve DNS health checks via `org.freedesktop.resolve1.Manager.ResolveHostname` over
  `AF_UNIX` D-Bus when `systemd-resolved` is active, and probe live capabilities on demand.

* Mon Dec 07 2026 Martin (namar66) - 0.7.0-0.1.alpha1
- Add automatic anti-lockout management protection (`preserve_ssh` and `preserve_cockpit`,
  enabled by default) in `FirewalldBackend` so switching to restrictive zones never severs
  active SSH sessions or Cockpit web console access.

* Sun Dec 06 2026 Martin (namar66) - 0.6.0-0.5.beta2
- Group `secureprofilectl posture` output by subsystem (`sysctl`, `resolved`, `firewalld`,
  `selinux`) with ANSI colorized status badges (`--color auto|always|never`).

* Sun Dec 06 2026 Martin (namar66) - 0.6.0-0.4.beta1
- Promote to 0.6.0-beta.1 after passing full FakeHost unit/integration suite and
  rootless Podman + systemd end-to-end verification; polish CLI help and documentation.

* Sun Dec 06 2026 Martin (namar66) - 0.6.0-0.3.alpha3
- Add rootless Podman + systemd end-to-end smoke test (`scripts/e2e-podman-smoke.sh`)
  verifying live D-Bus service activation, Polkit authorization, two-phase apply/confirm,
  and transient systemd dead-man-switch rollback timer expiry.

* Sun Dec 06 2026 Martin (namar66) - 0.6.0-0.2.alpha2
- Wire `HealthChecksConfig` (`verify_default_route`, `verify_dns_host`) into `begin_apply`
  with automatic rollback on post-apply connectivity or DNS resolution failure.

* Sun Dec 06 2026 Martin (namar66) - 0.6.0-0.1.alpha1
- Introduce `SystemOps` hardware/OS abstraction trait and `FakeHost` in-memory test harness
  covering IPv6-disabled kernels, one-way locked sysctls, firewalld zone switches,
  and systemd-resolved live D-Bus overrides without root privileges.
```

---

## `secure-profiled/polkit/50-secure-profiled.rules`

```text
// Allow the root-owned secure-profiled system daemon (already authorized via
// io.github.namar66.SecureProfile1.*) to manage firewalld zones and services.
polkit.addRule(function(action, subject) {
    if (subject.user === "root" &&
        action.id.indexOf("org.fedoraproject.FirewallD1.") === 0) {
        return polkit.Result.YES;
    }
});
```

---

## `secure-profiled/polkit/io.github.namar66.SecureProfile1.policy`

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/polkit/1/policyconfig.dtd">
<policyconfig>
  <action id="io.github.namar66.SecureProfile1.apply">
    <description>Apply a temporary runtime security profile</description>
    <message>Authentication is required to apply a system security profile</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
  </action>

  <action id="io.github.namar66.SecureProfile1.confirm">
    <description>Persist a pending security profile permanently to /etc</description>
    <message>Authentication is required to permanently persist the security profile</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
  </action>

  <action id="io.github.namar66.SecureProfile1.rollback">
    <description>Roll back a pending security profile transaction</description>
    <message>Authentication is required to roll back the pending security profile</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
  </action>
  <action id="io.github.namar66.SecureProfile1.sign">
    <description>Generate Ed25519 signing keys or sign security profile files</description>
    <message>Authentication is required to manage profile signing keys or sign profiles</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
  </action>
</policyconfig>
```

---

## `secure-profiled/profiles/base.toml`

```toml
[meta]
name = "base"
description = "Baseline security policy for general-purpose deployments"
rollback_timeout = 30
check_selinux_enforcing = false

[network.firewall]
default_zone = "public"

[network.resolved]
dnssec = "allow-downgrade"
dns_over_tls = "opportunistic"
llmnr = "no"
multicast_dns = "no"

[kernel.sysctl]
"kernel.kptr_restrict" = 1
"kernel.dmesg_restrict" = 1
"kernel.randomize_va_space" = 2
"kernel.unprivileged_bpf_disabled" = { one_of = [2, 1] }
"net.ipv4.conf.all.rp_filter" = 1
"net.ipv4.conf.default.rp_filter" = 1
"net.ipv4.conf.all.accept_redirects" = 0
"net.ipv4.conf.default.accept_redirects" = 0
"net.ipv6.conf.all.accept_redirects" = 0
"net.ipv6.conf.default.accept_redirects" = 0
"net.ipv4.tcp_syncookies" = 1
"net.ipv4.conf.all.accept_source_route" = 0
"net.ipv4.conf.default.accept_source_route" = 0
"net.ipv4.conf.all.send_redirects" = 0
"net.ipv4.conf.default.send_redirects" = 0
"net.ipv4.conf.all.log_martians" = 1
"net.ipv4.conf.default.log_martians" = 1
"net.ipv4.icmp_echo_ignore_broadcasts" = 1
"net.ipv4.icmp_ignore_bogus_error_responses" = 1
"fs.protected_symlinks" = 1
"fs.protected_hardlinks" = 1
"fs.suid_dumpable" = 0

[rationale]
"kernel.kptr_restrict" = "Hides kernel pointers from unprivileged users (level 1 preserves compatibility with unprivileged profilers)"
"DNSSEC" = "allow-downgrade prevents DNS resolution failures on local routers without DNSSEC support"
"DNSOverTLS" = "Opportunistic DoT encrypts DNS when supported by the upstream resolver without breaking captive portals"
"default_zone" = "Default zone 'public' fits general-purpose network connectivity"
```

---

## `secure-profiled/profiles/cis-server-l1.toml`

```toml
[meta]
name = "cis-server-l1"
description = "CIS Benchmark Level 1 for Linux servers (network isolation, kernel hardening, SELinux)"
inherits = "base"
rollback_timeout = 60
check_selinux_enforcing = true

[network.firewall]
required = true
default_zone = "drop"
open_services = ["ssh"]

[network.resolved]
required = true
dnssec = "yes"
dns_over_tls = "opportunistic"
llmnr = "no"
multicast_dns = "no"

[kernel.sysctl]
"kernel.kptr_restrict" = 2
"kernel.dmesg_restrict" = 1
"kernel.randomize_va_space" = 2
"kernel.yama.ptrace_scope" = 2
"kernel.unprivileged_bpf_disabled" = 1
"kernel.kexec_load_disabled" = 1
"kernel.sysrq" = 0
"net.core.bpf_jit_harden" = 2
"net.ipv4.conf.all.rp_filter" = 1
"net.ipv4.conf.default.rp_filter" = 1
"net.ipv4.conf.all.accept_redirects" = 0
"net.ipv4.conf.default.accept_redirects" = 0
"net.ipv6.conf.all.accept_redirects" = 0
"net.ipv6.conf.default.accept_redirects" = 0
"net.ipv4.conf.all.accept_source_route" = 0
"net.ipv4.conf.default.accept_source_route" = 0
"net.ipv6.conf.all.accept_source_route" = 0
"net.ipv6.conf.default.accept_source_route" = 0
"net.ipv4.conf.all.send_redirects" = 0
"net.ipv4.conf.default.send_redirects" = 0
"net.ipv4.conf.all.log_martians" = 1
"net.ipv4.conf.default.log_martians" = 1
"net.ipv4.icmp_echo_ignore_broadcasts" = 1
"net.ipv4.icmp_ignore_bogus_error_responses" = 1
"net.ipv4.tcp_syncookies" = 1
"net.ipv6.conf.all.accept_ra" = 0
"net.ipv6.conf.default.accept_ra" = 0
"fs.protected_symlinks" = 1
"fs.protected_hardlinks" = 1
"fs.protected_fifos" = 2
"fs.protected_regular" = 2
"fs.suid_dumpable" = 0

# Leave vendor time-sync units (such as Fedora's chronyd.service, which already ships with
# ProtectSystem=strict, DevicePolicy=closed, and MemoryDenyWriteExecute=yes) unmodified.
[services.hardening]
targets = ["@ssh-server"]

# sshd sessions inherit the service's mount namespace and no_new_privs: ProtectHome would hide
# ~/.ssh/authorized_keys and /home, NoNewPrivileges would break sudo/su/passwd for every new
# login. Existing sessions keep working, so confirm would not notice; hence the explicit opt-out.
[services.overrides."sshd.service"]
NoNewPrivileges = false
ProtectHome = "no"

[services.overrides."ssh.service"]
NoNewPrivileges = false
ProtectHome = "no"

[services.hardening.directives]
ProtectHome = "yes"
PrivateTmp = true
ProtectKernelTunables = true
ProtectKernelModules = true
ProtectKernelLogs = true
ProtectControlGroups = true
NoNewPrivileges = true
LockPersonality = true
RestrictSUIDSGID = true
SystemCallArchitectures = "native"
SystemCallErrorNumber = "EPERM"
```

---

## `secure-profiled/profiles/cis-server-l2.toml`

```toml
[meta]
name = "cis-server-l2"
description = "CIS Benchmark Level 2 for high-security servers (maximum kernel and DNS restrictions)"
inherits = "cis-server-l1"
rollback_timeout = 60
check_selinux_enforcing = true

[network.resolved]
required = true
dnssec = "yes"
dns_over_tls = "yes"
llmnr = "no"
multicast_dns = "no"

[kernel.sysctl]
"user.max_user_namespaces" = { max = 64 }
"kernel.perf_event_paranoid" = 3
"vm.mmap_min_addr" = { min = 65536 }

[rationale]
"user.max_user_namespaces" = "Caps user namespaces at 64 so systemd PrivateUsers=yes system services (irqbalance, upower) keep working while preventing large container namespace sprawl"
```

---

## `secure-profiled/profiles/cis-workstation-l1.toml`

```toml
[meta]
name = "cis-workstation-l1"
description = "CIS Benchmark Level 1 for workstations (network stack, ASLR, ptrace, firewalld)"
inherits = "base"
rollback_timeout = 30
check_selinux_enforcing = true

[network.firewall]
default_zone = "public"
open_services = ["mdns"]

[network.resolved]
dnssec = "allow-downgrade"
dns_over_tls = "opportunistic"
llmnr = "no"
multicast_dns = "resolve"

[kernel.sysctl]
"kernel.kptr_restrict" = 2
"kernel.dmesg_restrict" = 1
"kernel.randomize_va_space" = 2
"kernel.yama.ptrace_scope" = 1
"kernel.unprivileged_bpf_disabled" = { one_of = [2, 1] }
"kernel.sysrq" = 0
"net.ipv4.conf.all.rp_filter" = 1
"net.ipv4.conf.default.rp_filter" = 1
"net.ipv4.conf.all.accept_redirects" = 0
"net.ipv4.conf.default.accept_redirects" = 0
"net.ipv6.conf.all.accept_redirects" = 0
"net.ipv6.conf.default.accept_redirects" = 0
"net.ipv4.conf.all.accept_source_route" = 0
"net.ipv4.conf.default.accept_source_route" = 0
"net.ipv6.conf.all.accept_source_route" = 0
"net.ipv6.conf.default.accept_source_route" = 0
"net.ipv4.conf.all.send_redirects" = 0
"net.ipv4.conf.default.send_redirects" = 0
"net.ipv4.conf.all.log_martians" = 1
"net.ipv4.conf.default.log_martians" = 1
"net.ipv4.icmp_echo_ignore_broadcasts" = 1
"net.ipv4.icmp_ignore_bogus_error_responses" = 1
"net.ipv4.tcp_syncookies" = 1
"net.ipv6.conf.all.accept_ra" = 1
"fs.protected_symlinks" = 1
"fs.protected_hardlinks" = 1
"fs.protected_fifos" = 2
"fs.protected_regular" = 2
"fs.suid_dumpable" = 0

[services.hardening]
targets = ["cups.service", "avahi-daemon.service", "bluetooth.service"]

[services.hardening.directives]
ProtectSystem = "full"
ProtectHome = "yes"
PrivateTmp = true
ProtectKernelTunables = true
ProtectKernelModules = true
RestrictRealtime = true

[services.overrides."cups.service"]
ReadWritePaths = ["/etc/cups"]

[rationale]
"kernel.yama.ptrace_scope" = "CIS L1 Workstation: restricts ptrace to child processes while preserving desktop debuggers"
"net.ipv6.conf.all.accept_ra" = "Workstations on dynamic LANs require IPv6 Router Advertisements for SLAAC/DHCPv6"
"MulticastDNS" = "resolve mode preserves local printer discovery without running an mDNS responder"
"mdns" = "mDNS client for local printer discovery on trusted networks"
```

---

## `secure-profiled/profiles/desktop-gaming.toml`

```toml
[meta]
name = "desktop-gaming"
description = "Balanced security profile for desktop workstations and gaming (Wine/Proton, Steam, containers)"
inherits = "base"
rollback_timeout = 30

[network.firewall]
default_zone = "home"
open_services = ["steam-streaming", "mdns", "kdeconnect"]

[network.resolved]
dns_over_tls = "opportunistic"
multicast_dns = "resolve"

[kernel.sysctl]
"kernel.yama.ptrace_scope" = 1
"kernel.kexec_load_disabled" = { one_of = [0, 1] }
"kernel.sysrq" = 176
"vm.max_map_count" = { min = 2147483642 }
"user.max_user_namespaces" = { min = 15000 }
"net.ipv4.conf.all.rp_filter" = 2
"net.ipv4.conf.default.rp_filter" = 2
"net.ipv6.conf.all.accept_ra" = 1
"fs.protected_fifos" = 1
"fs.protected_regular" = 1

[services.hardening]
targets = ["cups.service", "avahi-daemon.service", "bluetooth.service"]

[services.hardening.directives]
ProtectSystem = "full"
ProtectHome = "yes"
PrivateTmp = true
ProtectKernelTunables = true
ProtectKernelModules = true
RestrictRealtime = true

[services.overrides."cups.service"]
ReadWritePaths = ["/etc/cups"]

[rationale]
"kernel.yama.ptrace_scope" = "Allows ptrace on descendant processes – required for Wine/Proton, Steam overlay, and game anti-cheat"
"kernel.kexec_load_disabled" = "Keeps kexec enabled on desktops for kdump/crash-kernel and kernel testing (value 1 is a one-way lock until reboot)"
"kernel.sysrq" = "Bitmask 176 enables safe emergency recovery actions (sync, remount-ro, reboot) if the GPU driver hangs"
"user.max_user_namespaces" = "Required for rootless containers (Podman/Distrobox), Flatpak, and Steam Pressure Vessel sandboxes"
"net.ipv4.conf.all.rp_filter" = "Loose rp_filter (2) prevents packet drops when using VPNs, WireGuard, or container networks"
"net.ipv6.conf.all.accept_ra" = "Allows IPv6 Router Advertisements (SLAAC/DHCPv6) on home LAN networks"
"fs.protected_fifos" = "Level 1 protects FIFOs in /tmp without breaking legacy desktop applications"
"fs.protected_regular" = "Level 1 protects regular files in /tmp while preserving compatibility with shared lock files"
"MulticastDNS" = "resolve mode is required for local printer discovery (CUPS), Chromecast, and Steam Link"
"default_zone" = "Zone 'home' is designed for trusted local home LAN networks"
"mdns" = "mDNS (UDP 5353) is required on home LANs for printer, Chromecast, and local device discovery"
"kdeconnect" = "KDE Connect (TCP/UDP 1716) enables phone-to-desktop pairing on a trusted home network"
```

---

## `secure-profiled/profiles/server-hardened.toml`

```toml
[meta]
name = "server-hardened"
description = "Curated strict hardening policy for network-facing servers"
inherits = "base"
rollback_timeout = 60
check_selinux_enforcing = true

[network.firewall]
required = true
default_zone = "drop"
open_services = ["ssh"]

[network.resolved]
required = true
dnssec = "yes"
dns_over_tls = "yes"
llmnr = "no"
multicast_dns = "no"

[kernel.sysctl]
"kernel.kptr_restrict" = 2
"kernel.yama.ptrace_scope" = 2
"kernel.kexec_load_disabled" = 1
"kernel.sysrq" = 0
"user.max_user_namespaces" = { max = 64 }
"net.core.bpf_jit_harden" = 2
"fs.protected_fifos" = 2
"fs.protected_regular" = 2

# Vendor chronyd.service on Fedora/RHEL is already strictly sandboxed by the distribution;
# only harden third-party network daemons when installed.
[services.hardening]
targets = ["nginx.service", "postgresql.service"]

[services.hardening.directives]
ProtectHome = "yes"
PrivateTmp = true
ProtectKernelTunables = true
ProtectKernelModules = true
ProtectKernelLogs = true
ProtectControlGroups = true
NoNewPrivileges = true
LockPersonality = true
RestrictSUIDSGID = true
SystemCallArchitectures = "native"
SystemCallErrorNumber = "EPERM"

[services.overrides."nginx.service"]
ProtectSystem = "strict"
ReadWritePaths = ["-/var/log/nginx", "-/var/lib/nginx"]
PrivateDevices = true
RestrictRealtime = true
MemoryDenyWriteExecute = true
RestrictAddressFamilies = ["AF_UNIX", "AF_INET", "AF_INET6"]
CapabilityBoundingSet = ["CAP_NET_BIND_SERVICE", "CAP_SETUID", "CAP_SETGID", "CAP_DAC_OVERRIDE", "CAP_CHOWN", "CAP_FOWNER"]
SystemCallFilter = ["@system-service"]

[services.overrides."postgresql.service"]
ProtectSystem = "full"
PrivateDevices = true
RestrictRealtime = true
MemoryDenyWriteExecute = false
RestrictAddressFamilies = ["AF_UNIX", "AF_INET", "AF_INET6"]
SystemCallFilter = ["@system-service", "@resources", "~@privileged"]


[rationale]
"user.max_user_namespaces" = "Caps user namespaces at 64 so systemd PrivateUsers=yes system daemons keep working while blocking container namespace sprawl"
```

---

## `secure-profiled/scripts/bundle.py`

````python
#!/usr/bin/env python3
"""Pack a repository directory into a single Markdown bundle or unpack it back."""

import argparse
import os
import re
import sys
from pathlib import Path

EXCLUDE_DIRS = {".git", "target", "build", "vendor", "__pycache__"}
EXCLUDE_FILES = {"Cargo.lock", ".DS_Store"}

EXT_LANG = {
    ".rs": "rust",
    ".toml": "toml",
    ".md": "markdown",
    ".spec": "rpm-spec",
    ".xml": "xml",
    ".policy": "xml",
    ".sh": "bash",
    ".py": "python",
    ".service": "ini",
    ".timer": "ini",
    ".json": "json",
    ".yml": "yaml",
    ".yaml": "yaml",
}


def fence_for(text: str) -> str:
    runs = [len(m.group(0)) for m in re.finditer(r"`+", text)]
    return "`" * max(3, (max(runs) + 1) if runs else 3)


def lang_for(path: Path) -> str:
    if path.name in {"meson.build", "meson_options.txt"}:
        return "meson"
    return EXT_LANG.get(path.suffix, "text")


def cmd_pack(src_dir: Path, out_file: Path) -> None:
    src_dir = src_dir.resolve()
    root_name = src_dir.name
    collected: list[Path] = []

    for dirpath, dirnames, filenames in os.walk(src_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
        for fname in sorted(filenames):
            if fname in EXCLUDE_FILES or fname.endswith((".swp", ".rs.bk")):
                continue
            collected.append(Path(dirpath) / fname)

    lines = [
        f"# {root_name} — Sloučený zdrojový kód\n\n",
        "## Obsah repozitáře\n\n```text\n",
    ]
    for fpath in collected:
        rel = f"{root_name}/{fpath.relative_to(src_dir).as_posix()}"
        lines.append(f"{rel}\n")
    lines.append("```\n\n---\n\n")

    for fpath in collected:
        rel = f"{root_name}/{fpath.relative_to(src_dir).as_posix()}"
        with fpath.open("r", encoding="utf-8", newline="") as _f:
            content = _f.read()
        fence = fence_for(content)
        lang = lang_for(fpath)
        body = content if (not content or content.endswith("\n")) else content + "\n"
        lines.append(f"## `{rel}`\n\n{fence}{lang}\n{body}{fence}\n\n---\n\n")

    with out_file.open("w", encoding="utf-8", newline="") as _f:
        _f.write("".join(lines))
    print(f"Zabaleno {len(collected)} souborů -> {out_file}")


def cmd_unpack(bundle_file: Path, out_dir: Path) -> None:
    out_dir = out_dir.resolve()
    header_re = re.compile(r"^##\s+`([^`]+)`\s*$")
    open_fence_re = re.compile(r"^(`{3,})([a-zA-Z0-9_-]*)\s*$")

    current_rel: str | None = None
    fence_len = 0
    buf: list[str] = []
    written = 0

    with bundle_file.open("r", encoding="utf-8", newline="") as _f:
        _raw_lines = _f.read().splitlines(keepends=True)
    for raw_line in _raw_lines:
        stripped = raw_line.rstrip("\r\n")

        if fence_len == 0:
            m_head = header_re.match(stripped)
            if m_head:
                current_rel = m_head.group(1)
                continue
            if current_rel is not None:
                m_open = open_fence_re.match(stripped)
                if m_open:
                    fence_len = len(m_open.group(1))
                    buf = []
        else:
            if stripped.startswith("`" * fence_len) and stripped.strip("`") == "":
                assert current_rel is not None
                target = (out_dir / current_rel).resolve()
                if out_dir not in target.parents and target != out_dir:
                    raise ValueError(f"Neplatná cesta mimo cílový adresář: {current_rel}")
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("w", encoding="utf-8", newline="") as _f:
                    _f.write("".join(buf))
                written += 1
                current_rel = None
                fence_len = 0
                buf = []
            else:
                buf.append(raw_line)

    if fence_len != 0:
        raise RuntimeError(f"Neukončený blok kódu pro soubor: {current_rel}")

    print(f"Rozbaleno {written} souborů do {out_dir}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Pack/unpack Markdown code bundle")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pack = sub.add_parser("pack", help="Zabalí adresář projektu do .md souboru")
    p_pack.add_argument("src_dir", type=Path, help="Cesta ke složce secure-profiled")
    p_pack.add_argument("out_file", type=Path, help="Výstupní .md soubor")

    p_unpack = sub.add_parser("unpack", help="Rozbalí .md soubor na zdrojové soubory")
    p_unpack.add_argument("bundle_file", type=Path, help="Vstupní .md bundle")
    p_unpack.add_argument(
        "out_dir",
        type=Path,
        nargs="?",
        default=Path("."),
        help="Cílový nadřazený adresář (výchozí: aktuální složka)",
    )

    args = parser.parse_args()
    if args.cmd == "pack":
        cmd_pack(args.src_dir, args.out_file)
    else:
        cmd_unpack(args.bundle_file, args.out_dir)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"Chyba: {exc}", file=sys.stderr)
        sys.exit(1)
````

---

## `secure-profiled/scripts/e2e-podman-smoke.sh`

```bash
#!/usr/bin/env bash
set -euo pipefail

# End-to-end smoke test for secure-profiled inside a rootless Podman container running systemd.
# Base OCI images (e.g. fedora:latest) omit systemd (/sbin/init), so this script builds a cached
# test image (`localhost/secure-profiled-e2e-<sanitized-base>:latest`) with systemd + Rust/Meson
# toolchain first, then boots `/usr/sbin/init` and verifies:
#   1. System D-Bus daemon startup (`io.github.namar66.SecureProfile1`), `doctor`, `diff`, `posture`
#   2. Dead-man switch rollback via transient systemd timer (`secure-profile-rollback-<tx>.timer`)
#      when `confirm` is intentionally omitted
#   3. Full two-phase `apply` -> `confirm` -> `audit` -> `posture` lifecycle and `/etc` persistence
#   4. Polkit fail-closed denial for an unprivileged user without admin authentication

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
BASE_IMAGE="${E2E_IMAGE:-registry.fedoraproject.org/fedora:latest}"
SANITIZED_BASE="$(printf '%s' "${BASE_IMAGE}" | tr '/:@' '---')"
E2E_TAG="localhost/secure-profiled-e2e-${SANITIZED_BASE}:latest"
CONTAINER_NAME="secure-profiled-e2e-$$"

cleanup() {
    podman rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if ! command -v podman >/dev/null 2>&1; then
    echo "ERROR: podman is required for E2E systemd smoke tests." >&2
    exit 1
fi

echo "==> [1/6] Building systemd-enabled E2E image (${E2E_TAG} from ${BASE_IMAGE})..."
podman build -q -t "${E2E_TAG}" -f - "${REPO_DIR}" >/dev/null <<EOF
FROM ${BASE_IMAGE}
RUN dnf install -y -q \
        systemd dbus-daemon polkit \
        cargo rust meson ninja-build gcc pkgconf-pkg-config \
        systemd-udev iproute util-linux && \
    dnf clean all
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/sbin/init"]
EOF

echo "==> [2/6] Booting systemd container ${CONTAINER_NAME}..."
podman run -d --name "${CONTAINER_NAME}" \
    --systemd=always \
    --privileged \
    -v "${REPO_DIR}:/src:ro,Z" \
    "${E2E_TAG}" >/dev/null

for _ in $(seq 1 30); do
    if podman exec "${CONTAINER_NAME}" busctl list >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

echo "==> [3/6] Compiling and installing secure-profiled via Meson inside container..."
podman exec -i "${CONTAINER_NAME}" bash -euo pipefail << 'EOF'
cp -a /src /tmp/build-src
cd /tmp/build-src
meson setup /tmp/meson-build --prefix=/usr
meson compile -C /tmp/meson-build
meson install -C /tmp/meson-build
systemd-tmpfiles --create /usr/lib/tmpfiles.d/secure-profiled.conf
systemctl reload dbus || true
systemctl restart polkit || true
systemctl enable --now secure-profiled.service
EOF

echo "==> [4/6] Running preflight doctor, posture, and dead-man-switch timer rollback test..."
podman exec -i "${CONTAINER_NAME}" bash -euo pipefail << 'EOF'
diag() {
    echo "--- E2E FAILURE DIAGNOSTICS ---"
    systemctl status 'secure-profile-rollback-*' secure-profiled.service --no-pager || true
    journalctl -u secure-profiled.service -n 30 --no-pager || true
    secureprofilectl status || true
}
trap diag ERR

secureprofilectl doctor
secureprofilectl posture

# Create a container-safe test profile (avoids read-only container /proc/sys knobs while
# exercising D-Bus apply, transient systemd rollback timer, /run pending drop-ins, and /etc confirm)
mkdir -p /etc/secure-profiled/profiles /etc/systemd/system
cat > /etc/systemd/system/e2e-dummy.service << 'UNIT'
[Unit]
Description=Dummy service for secure-profiled E2E test

[Service]
Type=oneshot
ExecStart=/bin/true
RemainAfterExit=yes
UNIT
systemctl daemon-reload

cat > /etc/secure-profiled/profiles/e2e-smoke.toml << 'PROF'
[meta]
name = "e2e-smoke"
description = "Container E2E verification profile"
rollback_timeout = 6

[network.resolved]
dnssec = "allow-downgrade"
dns_over_tls = "opportunistic"
llmnr = "no"
multicast_dns = "no"

[services.hardening]
targets = ["e2e-dummy.service"]

[services.hardening.directives]
ProtectSystem = "full"
PrivateTmp = true
NoNewPrivileges = true
PROF

secureprofilectl lint e2e-smoke
secureprofilectl diff e2e-smoke

# Phase A: Apply with 6s timeout and do NOT confirm -> verify transient timer triggers rollback
secureprofilectl apply e2e-smoke --timeout 6
test -f /run/systemd/system/e2e-dummy.service.d/85-secure-profiled-pending.conf
test ! -f /etc/systemd/system/e2e-dummy.service.d/80-secure-profiled-managed.conf

echo "    Waiting 9s for transient systemd dead-man-switch timer to fire..."
sleep 9

test ! -f /run/systemd/system/e2e-dummy.service.d/85-secure-profiled-pending.conf
test ! -f /etc/systemd/system/e2e-dummy.service.d/80-secure-profiled-managed.conf
status_json="$(secureprofilectl status)"
printf '%s\n' "${status_json}" | grep -Eq '"pending_transaction"[[:space:]]*:[[:space:]]*null'
EOF

echo "==> [5/6] Testing two-phase apply -> confirm -> audit -> posture persistence..."
podman exec -i "${CONTAINER_NAME}" bash -euo pipefail << 'EOF'
secureprofilectl apply e2e-smoke --timeout 30
secureprofilectl confirm

test ! -f /run/systemd/system/e2e-dummy.service.d/85-secure-profiled-pending.conf
test -f /etc/systemd/system/e2e-dummy.service.d/80-secure-profiled-managed.conf
grep -q "NoNewPrivileges=yes" /etc/systemd/system/e2e-dummy.service.d/80-secure-profiled-managed.conf

secureprofilectl audit
secureprofilectl posture
EOF

echo "==> [6/6] Verifying Polkit fail-closed authorization for unprivileged users..."
podman exec -i "${CONTAINER_NAME}" bash -euo pipefail << 'EOF'
useradd -m e2e-unpriv
if su -s /bin/bash e2e-unpriv -c "secureprofilectl apply e2e-smoke --timeout 15" >/dev/null 2>&1; then
    echo "ERROR: Unprivileged user was unexpectedly allowed to apply a profile!" >&2
    exit 1
fi
echo "    Unprivileged D-Bus apply properly denied by Polkit."
EOF

echo "==> SUCCESS: All secure-profiled E2E Podman/systemd checks passed!"
```

---

## `secure-profiled/scripts/live-boot-verify.sh`

```bash
#!/usr/bin/env bash
set -euo pipefail

# Read-only post-boot verification script for secure-profiled.
# Does NOT switch, apply, confirm, or roll back any profile.
# Intended to be run after switching to a profile and rebooting the machine,
# verifying that persistent `/etc` drop-ins, `systemd-sysctl`, `systemd-resolved`,
# `firewalld`, and `systemd` unit hardening converged cleanly on boot with 0 drift
# and that `pending_reboot` automatically cleared for the new `boot_id`.

LOG_FILE=""

usage() {
    cat << 'EOF'
Usage: ./scripts/live-boot-verify.sh [OPTIONS]

Options:
  --log <path>   Output log file path (default: ./secure-profiled-boot-verify-<profile>-<ts>.log)
  -h, --help     Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --log)
            LOG_FILE="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

STATUS_JSON="$(secureprofilectl status)"
ACTIVE_PROFILE="$(printf '%s\n' "${STATUS_JSON}" | sed -n 's/.*"active_profile":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
PROFILE_LABEL="${ACTIVE_PROFILE:-none}"

if [[ -z "${LOG_FILE}" ]]; then
    LOG_FILE="./secure-profiled-boot-verify-${PROFILE_LABEL}-$(date +%Y%m%d-%H%M%S).log"
fi

log_line() {
    printf '%s\n' "$*" | tee -a "${LOG_FILE}"
}

run_logged() {
    local desc="$1"
    shift
    log_line ""
    log_line ">>> [${desc}] $*"
    set +e
    "$@" 2>&1 | tee -a "${LOG_FILE}"
    local rc=${PIPESTATUS[0]}
    set -e
    log_line "<<< exit_code=${rc}"
    return "${rc}"
}

: > "${LOG_FILE}"
log_line "========================================================================"
log_line "secure-profiled Post-Boot Verification - $(date -Iseconds)"
log_line "Host          : $(uname -a)"
log_line "Boot ID       : $(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)"
log_line "Uptime        : $(uptime -p 2>/dev/null || uptime)"
log_line "Active profile: ${ACTIVE_PROFILE:-<none>}"
log_line "========================================================================"

PASS_CHECKS=0
FAIL_CHECKS=0

# 1. Status & post-boot state flags
log_line ""
log_line ">>> [status] secureprofilectl status"
printf '%s\n' "${STATUS_JSON}" | tee -a "${LOG_FILE}"

PENDING_REBOOT="$(printf '%s\n' "${STATUS_JSON}" | grep -Eo '"pending_reboot":[[:space:]]*(true|false)' | awk '{print $2}')"
RECOVERY_REQ="$(printf '%s\n' "${STATUS_JSON}" | grep -Eo '"recovery_required":[[:space:]]*(true|false)' | awk '{print $2}')"

if [[ "${PENDING_REBOOT}" == "false" && "${RECOVERY_REQ}" == "false" ]]; then
    PASS_CHECKS=$((PASS_CHECKS + 1))
else
    FAIL_CHECKS=$((FAIL_CHECKS + 1))
fi

# 2. Preflight doctor
if run_logged "doctor" secureprofilectl doctor; then
    PASS_CHECKS=$((PASS_CHECKS + 1))
else
    FAIL_CHECKS=$((FAIL_CHECKS + 1))
fi

# 3. Daemon & systemd-sysctl boot service state
run_logged "systemd units" systemctl is-active secure-profiled.service systemd-sysctl.service || true

# 4. Audit & diff against confirmed active profile (read-only)
if [[ -n "${ACTIVE_PROFILE}" ]]; then
    if run_logged "lint ${ACTIVE_PROFILE}" secureprofilectl lint "${ACTIVE_PROFILE}"; then
        PASS_CHECKS=$((PASS_CHECKS + 1))
    else
        FAIL_CHECKS=$((FAIL_CHECKS + 1))
    fi

    if run_logged "diff ${ACTIVE_PROFILE}" secureprofilectl diff "${ACTIVE_PROFILE}"; then
        PASS_CHECKS=$((PASS_CHECKS + 1))
    else
        FAIL_CHECKS=$((FAIL_CHECKS + 1))
    fi

    if run_logged "audit ${ACTIVE_PROFILE}" secureprofilectl audit; then
        PASS_CHECKS=$((PASS_CHECKS + 1))
    else
        FAIL_CHECKS=$((FAIL_CHECKS + 1))
    fi
else
    log_line ""
    log_line "WARNING: No active profile is currently confirmed; skipping lint/diff/audit."
fi

# 5. Live posture evaluation
POSTURE_OUT="$(secureprofilectl posture --color never 2>&1)" && POSTURE_RC=0 || POSTURE_RC=$?
log_line ""
log_line ">>> [posture] secureprofilectl posture --color never"
printf '%s\n' "${POSTURE_OUT}" | tee -a "${LOG_FILE}"
log_line "<<< exit_code=${POSTURE_RC}"
if [[ "${POSTURE_RC}" -eq 0 ]]; then
    PASS_CHECKS=$((PASS_CHECKS + 1))
else
    FAIL_CHECKS=$((FAIL_CHECKS + 1))
fi

# 6. Kernel dmesg / journalctl -k diagnostics (errors, warnings, SELinux AVC, lockdown)
log_line ""
log_line ">>> [dmesg] kernel ring buffer (err/warn/audit/selinux)"
if dmesg -T --level=emerg,alert,crit,err,warn >/dev/null 2>&1; then
    dmesg -T --level=emerg,alert,crit,err,warn 2>&1 | tee -a "${LOG_FILE}" || true
elif command -v journalctl >/dev/null 2>&1; then
    journalctl -k -b --no-pager -p warning 2>&1 | tee -a "${LOG_FILE}" || true
else
    log_line "dmesg restricted (kernel.dmesg_restrict=1) and journalctl unavailable"
fi

SCORE_LINE="$(printf '%s\n' "${POSTURE_OUT}" | grep '^Score:' || true)"

log_line ""
log_line "========================================================================"
log_line "BOOT VERIFICATION SUMMARY"
log_line "  Profile        : ${ACTIVE_PROFILE:-<none>}"
log_line "  pending_reboot : ${PENDING_REBOOT}"
log_line "  recovery_req   : ${RECOVERY_REQ}"
log_line "  ${SCORE_LINE:-Score: n/a}"
log_line "  Checks passed  : ${PASS_CHECKS}, failed: ${FAIL_CHECKS}"
log_line "  Log saved to   : ${LOG_FILE}"
log_line "========================================================================"

if [[ "${FAIL_CHECKS}" -gt 0 ]]; then
    exit 1
fi
```

---

## `secure-profiled/scripts/live-profile-matrix-test.sh`

```bash
#!/usr/bin/env bash
set -euo pipefail

# Live-host profile matrix verification script for secure-profiled.
# Cycles through all available security profiles on a live system (e.g. a Fedora VM),
# applies and confirms each one, records `status` (including `pending_reboot` and
# `pending_reboot_reasons`), `audit`, and `posture` summaries into a timestamped log,
# and finally restores the originally active profile (or `--restore <profile>`).
#
# NOTE: Applying `cis-server-l1`, `cis-server-l2`, or `server-hardened` writes one-way
# kernel locks (`kernel.kexec_load_disabled = 1`, `kernel.unprivileged_bpf_disabled = 1`)
# that remain active in the running kernel until the VM is rebooted.

LOG_FILE="./secure-profiled-live-matrix-$(date +%Y%m%d-%H%M%S).log"
RESTORE_PROFILE=""
AUTO_YES=0

usage() {
    cat << 'EOF'
Usage: ./scripts/live-profile-matrix-test.sh [OPTIONS]

Options:
  --log <path>        Output log file path (default: ./secure-profiled-live-matrix-<ts>.log)
  --restore <profile> Profile to restore after testing (default: previously active profile or desktop-gaming)
  --yes               Skip interactive confirmation prompt
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --log)
            LOG_FILE="$2"
            shift 2
            ;;
        --restore)
            RESTORE_PROFILE="$2"
            shift 2
            ;;
        --yes)
            AUTO_YES=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

log_line() {
    printf '%s\n' "$*" | tee -a "${LOG_FILE}"
}

run_logged() {
    local desc="$1"
    shift
    log_line ""
    log_line ">>> [${desc}] $*"
    set +e
    "$@" 2>&1 | tee -a "${LOG_FILE}"
    local rc=${PIPESTATUS[0]}
    set -e
    log_line "<<< exit_code=${rc}"
    return "${rc}"
}

if [[ "${AUTO_YES}" -ne 1 ]]; then
    cat << 'WARN'
WARNING: This test will cycle through all profiles on this live host (including
`server-hardened`, `cis-server-l1`, and `cis-server-l2`). Those profiles engage
one-way kernel sysctl locks (`kexec_load_disabled=1`, `unprivileged_bpf_disabled=1`)
which persist until you reboot the machine.
WARN
    read -r -p "Continue? [y/N] " reply
    if [[ ! "${reply}" =~ ^[Yy]$ ]]; then
        echo "Aborted."
        exit 0
    fi
fi

: > "${LOG_FILE}"
log_line "========================================================================"
log_line "secure-profiled Live Profile Matrix Test - $(date -Iseconds)"
log_line "Host: $(uname -a)"
log_line "========================================================================"

INITIAL_STATUS="$(secureprofilectl status 2>/dev/null || true)"
INITIAL_ACTIVE="$(printf '%s\n' "${INITIAL_STATUS}" | sed -n 's/.*"active_profile":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
if [[ -z "${RESTORE_PROFILE}" ]]; then
    RESTORE_PROFILE="${INITIAL_ACTIVE:-desktop-gaming}"
fi

log_line "Initial active profile : ${INITIAL_ACTIVE:-<none>}"
log_line "Target restore profile : ${RESTORE_PROFILE}"

run_logged "Preflight doctor" secureprofilectl doctor

mapfile -t PROFILES < <(secureprofilectl list)
log_line "Discovered profiles (${#PROFILES[@]}): ${PROFILES[*]}"

PASS_COUNT=0
FAIL_COUNT=0
declare -a SUMMARY_ROWS=()

for prof in "${PROFILES[@]}"; do
    log_line ""
    log_line "========================================================================"
    log_line "TESTING PROFILE: ${prof}"
    log_line "========================================================================"

    if ! run_logged "lint ${prof}" secureprofilectl lint "${prof}"; then
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SUMMARY_ROWS+=("${prof} | LINT_FAILED | - | -")
        continue
    fi

    run_logged "diff ${prof}" secureprofilectl diff "${prof}" || true

    if ! run_logged "apply ${prof}" secureprofilectl apply "${prof}" --timeout 60; then
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SUMMARY_ROWS+=("${prof} | APPLY_FAILED | - | -")
        continue
    fi

    if ! run_logged "confirm ${prof}" secureprofilectl confirm; then
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SUMMARY_ROWS+=("${prof} | CONFIRM_FAILED | - | -")
        continue
    fi

    AUDIT_OUT="$(secureprofilectl audit 2>&1)" && AUDIT_RC=0 || AUDIT_RC=$?
    printf '%s\n' "${AUDIT_OUT}" | tee -a "${LOG_FILE}"
    AUDIT_SUMMARY="$(printf '%s\n' "${AUDIT_OUT}" | tail -n1)"

    POSTURE_OUT="$(secureprofilectl posture --color never 2>&1)"
    printf '%s\n' "${POSTURE_OUT}" | tee -a "${LOG_FILE}"
    SCORE_LINE="$(printf '%s\n' "${POSTURE_OUT}" | grep '^Score:' || true)"

    STATUS_JSON="$(secureprofilectl status)"
    printf '%s\n' "${STATUS_JSON}" | tee -a "${LOG_FILE}"
    PENDING_REBOOT="$(printf '%s\n' "${STATUS_JSON}" | grep -Eo '"pending_reboot":[[:space:]]*(true|false)' | awk '{print $2}')"
    REBOOT_REASONS="$(printf '%s\n' "${STATUS_JSON}" | tr '\n' ' ' | sed -n 's/.*"pending_reboot_reasons":[[:space:]]*\[\([^]]*\)\].*/\1/p' | xargs)"

    if [[ "${AUDIT_RC}" -eq 0 ]]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        STATE_LABEL="OK"
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        STATE_LABEL="AUDIT_DRIFT"
    fi

    SUMMARY_ROWS+=("${prof} | ${STATE_LABEL} | ${AUDIT_SUMMARY} | ${SCORE_LINE} | pending_reboot=${PENDING_REBOOT} (${REBOOT_REASONS:-none})")
done

log_line ""
log_line "========================================================================"
log_line "RESTORING PROFILE: ${RESTORE_PROFILE}"
log_line "========================================================================"
run_logged "apply restore ${RESTORE_PROFILE}" secureprofilectl apply "${RESTORE_PROFILE}" --timeout 60
run_logged "confirm restore ${RESTORE_PROFILE}" secureprofilectl confirm
run_logged "final status" secureprofilectl status
run_logged "final posture" secureprofilectl posture --color never
log_line ""
log_line ">>> [dmesg] kernel ring buffer (err/warn)"
if dmesg -T --level=emerg,alert,crit,err,warn >/dev/null 2>&1; then
    dmesg -T --level=emerg,alert,crit,err,warn 2>&1 | tee -a "${LOG_FILE}" || true
elif command -v journalctl >/dev/null 2>&1; then
    journalctl -k -b --no-pager -p warning 2>&1 | tee -a "${LOG_FILE}" || true
fi

log_line ""
log_line "========================================================================"
log_line "MATRIX SUMMARY (passed=${PASS_COUNT}, failed=${FAIL_COUNT})"
log_line "========================================================================"
for row in "${SUMMARY_ROWS[@]}"; do
    log_line "  - ${row}"
done
log_line "Full log saved to: ${LOG_FILE}"
```

---

## `secure-profiled/scripts/live-system-diff.sh`

```bash
#!/usr/bin/env bash
set -euo pipefail

# Three-phase live VM system state capture & diff verification script for secure-profiled.
# Captures structured snapshots of the host across:
#   1. `baseline`     : clean system state BEFORE applying any profile
#   2. `after-apply`  : live runtime & /etc state immediately AFTER `apply` + `confirm`
#   3. `after-reboot` : converged boot state AFTER rebooting the VM
#
# Automatically generates unified diffs (`diff -u`) for sysctls, firewalld zones/services,
# systemd-resolved configuration, systemd failed units, managed files in /etc & /run,
# network routes/DNS checks, and new journal/kernel errors so any unintended side effect
# across distributions (Fedora, RHEL/AlmaLinux, Debian/Ubuntu) is immediately visible.

OUT_DIR=""
PROFILE=""
TIMEOUT_SECS=60
PHASE="all"

usage() {
    cat << 'EOF'
Usage: ./scripts/live-system-diff.sh <COMMAND> [OPTIONS]

Commands:
  capture-and-apply   Capture `baseline`, apply & confirm `<profile>`, capture `after-apply`,
                      and generate `report-after-apply.txt` (run BEFORE rebooting).
  post-reboot         Capture `after-reboot` in the same `--dir` and generate the final
                      `report-after-reboot.txt` comparing baseline -> after-apply -> after-reboot.
  snapshot            Capture a single named snapshot (`--label <name>`) without changing anything.

Options:
  --profile <name>    Target security profile (required for `capture-and-apply`)
  --dir <path>        Output directory for snapshots and diffs
                      (default: ./sp-system-diff-<distro>-<profile>-<ts>)
  --timeout <secs>    Dead-man-switch rollback timeout in seconds (default: 60)
  --label <name>      Snapshot label when using `snapshot` command
  -h, --help          Show this help message

Typical workflow on a clean VM:
  1. sudo ./scripts/live-system-diff.sh capture-and-apply --profile cis-server-l1 --dir /var/tmp/sp-diff
  2. sudo reboot
  3. sudo ./scripts/live-system-diff.sh post-reboot --dir /var/tmp/sp-diff
EOF
}

if [[ $# -lt 1 ]]; then
    usage >&2
    exit 1
fi

COMMAND="$1"
shift

LABEL=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile)
            PROFILE="$2"
            shift 2
            ;;
        --dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --timeout)
            TIMEOUT_SECS="$2"
            shift 2
            ;;
        --label)
            LABEL="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

detect_distro_id() {
    if [[ -r /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        printf '%s-%s' "${ID:-linux}" "${VERSION_ID:-rolling}" | tr -cs 'a-zA-Z0-9._-' '-'
    else
        uname -s | tr '[:upper:]' '[:lower:]'
    fi
}

DISTRO_TAG="$(detect_distro_id)"

if [[ -z "${OUT_DIR}" ]]; then
    PROF_TAG="${PROFILE:-${LABEL:-snapshot}}"
    OUT_DIR="./sp-system-diff-${DISTRO_TAG}-${PROF_TAG}-$(date +%Y%m%d-%H%M%S)"
fi

capture_snapshot() {
    local snap_name="$1"
    local snap_dir="${OUT_DIR}/${snap_name}"
    mkdir -p "${snap_dir}"

    {
        echo "Snapshot : ${snap_name}"
        echo "Timestamp: $(date -Iseconds)"
        echo "Distro   : ${DISTRO_TAG}"
        echo "Kernel   : $(uname -a)"
        echo "Boot ID  : $(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)"
        echo "SysState : $(systemctl is-system-running 2>/dev/null || true)"
    } > "${snap_dir}/meta.txt"

    # 1. secure-profiled state, doctor, posture
    secureprofilectl status > "${snap_dir}/sp-status.json" 2>&1 || true
    secureprofilectl doctor > "${snap_dir}/sp-doctor.txt" 2>&1 || true
    secureprofilectl posture --color never > "${snap_dir}/sp-posture.txt" 2>&1 || true
    if grep -Eq '"active_profile":[[:space:]]*"[^"]+"' "${snap_dir}/sp-status.json"; then
        secureprofilectl audit > "${snap_dir}/sp-audit.txt" 2>&1 || true
    else
        echo "No active profile confirmed yet." > "${snap_dir}/sp-audit.txt"
    fi

    # 2. Kernel sysctls (security-relevant namespaces, sorted deterministically)
    if command -v sysctl >/dev/null 2>&1; then
        sysctl -a 2>/dev/null             | grep -E '^(kernel|net\.ipv4|net\.ipv6|net\.core|fs\.protected_|fs\.suid_dumpable|vm\.max_map_count|vm\.mmap_min_addr|user\.max_user_namespaces)'             | LC_ALL=C sort > "${snap_dir}/sysctl.txt" || true
    fi

    # 3. Firewalld runtime & permanent state (if active)
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld.service; then
        {
            echo "=== default-zone ==="
            firewall-cmd --get-default-zone 2>&1 || true
            echo "=== active-zones ==="
            firewall-cmd --get-active-zones 2>&1 || true
            echo "=== runtime list-all ==="
            firewall-cmd --list-all 2>&1 || true
            echo "=== permanent list-all ==="
            firewall-cmd --permanent --list-all 2>&1 || true
        } > "${snap_dir}/firewalld.txt"
    else
        echo "firewalld inactive or not installed" > "${snap_dir}/firewalld.txt"
    fi

    # 4. DNS & systemd-resolved + connectivity checks
    {
        echo "=== /etc/resolv.conf ==="
        ls -l /etc/resolv.conf 2>&1 || true
        cat /etc/resolv.conf 2>&1 || true
        echo ""
        echo "=== ip route ==="
        ip -4 route show 2>&1 || true
        ip -6 route show 2>&1 || true
        echo ""
        echo "=== resolvectl status ==="
        if command -v resolvectl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved.service; then
            resolvectl status 2>&1 || true
            echo ""
            echo "=== resolvectl query fedoraproject.org ==="
            resolvectl query fedoraproject.org 2>&1 || true
        else
            echo "systemd-resolved inactive or not installed"
        fi
    } > "${snap_dir}/network-dns.txt"

    # 5. Failed systemd units & managed drop-in inventory
    systemctl --failed --no-pager --plain > "${snap_dir}/systemd-failed.txt" 2>&1 || true

    {
        for dir in /etc/sysctl.d /etc/systemd/resolved.conf.d /run/sysctl.d /run/systemd/resolved.conf.d /var/lib/secure-profiled; do
            if [[ -e "${dir}" ]]; then
                echo "=== ${dir} ==="
                find "${dir}" -maxdepth 3 -ls 2>/dev/null | LC_ALL=C sort || true
            fi
        done
        echo "=== /etc/systemd/system/*.d ==="
        find /etc/systemd/system -maxdepth 2 -name '*.d' -ls 2>/dev/null | LC_ALL=C sort || true
        echo "=== /run/systemd/system/*.d ==="
        find /run/systemd/system -maxdepth 2 -name '*.d' -ls 2>/dev/null | LC_ALL=C sort || true
    } > "${snap_dir}/managed-files.txt"

    # 6. Listening sockets
    if command -v ss >/dev/null 2>&1; then
        ss -tulnp > "${snap_dir}/listening-sockets.txt" 2>&1 || true
    fi

    # 7. Recent errors/warnings from journalctl & dmesg
    if command -v journalctl >/dev/null 2>&1; then
        journalctl -b --no-pager -p err..emerg > "${snap_dir}/journal-errors.txt" 2>&1 || true
    fi
    if dmesg -T --level=emerg,alert,crit,err,warn >/dev/null 2>&1; then
        dmesg -T --level=emerg,alert,crit,err,warn > "${snap_dir}/dmesg-warn.txt" 2>&1 || true
    elif command -v journalctl >/dev/null 2>&1; then
        journalctl -k -b --no-pager -p warning > "${snap_dir}/dmesg-warn.txt" 2>&1 || true
    fi
}

generate_diff_report() {
    local from_snap="$1"
    local to_snap="$2"
    local report_file="$3"

    local dir_a="${OUT_DIR}/${from_snap}"
    local dir_b="${OUT_DIR}/${to_snap}"

    : > "${report_file}"
    {
        echo "========================================================================"
        echo "secure-profiled System Diff Report: ${from_snap} -> ${to_snap}"
        echo "Generated: $(date -Iseconds)"
        echo "Directory: ${OUT_DIR}"
        echo "========================================================================"
        echo ""
        echo ">>> [${to_snap}] secureprofilectl status"
        cat "${dir_b}/sp-status.json"
        echo ""
        echo ">>> [${to_snap}] secureprofilectl audit"
        cat "${dir_b}/sp-audit.txt"
        echo ""
        echo ">>> [${to_snap}] Posture Score Summary"
        grep -E '^(Summary|Score):' "${dir_b}/sp-posture.txt" || true

        for topic in systemd-failed.txt firewalld.txt network-dns.txt managed-files.txt sysctl.txt journal-errors.txt; do
            echo ""
            echo "========================================================================"
            echo "DIFF (${from_snap} -> ${to_snap}): ${topic}"
            echo "========================================================================"
            if diff -u "${dir_a}/${topic}" "${dir_b}/${topic}" > "${OUT_DIR}/tmp.diff" 2>&1; then
                echo "(no changes)"
            else
                cat "${OUT_DIR}/tmp.diff"
            fi
            rm -f "${OUT_DIR}/tmp.diff"
        done
    } >> "${report_file}"
}

case "${COMMAND}" in
    snapshot)
        SNAP_LABEL="${LABEL:-manual-$(date +%H%M%S)}"
        echo "==> Capturing system snapshot '${SNAP_LABEL}' into ${OUT_DIR}..."
        capture_snapshot "${SNAP_LABEL}"
        echo "Saved snapshot to ${OUT_DIR}/${SNAP_LABEL}"
        ;;

    capture-and-apply)
        if [[ -z "${PROFILE}" ]]; then
            echo "ERROR: --profile <name> is required for capture-and-apply" >&2
            exit 1
        fi
        mkdir -p "${OUT_DIR}"
        printf '%s
' "${PROFILE}" > "${OUT_DIR}/target-profile.txt"

        echo "==> [1/4] Capturing pre-apply baseline snapshot..."
        capture_snapshot "baseline"

        echo "==> [2/4] Applying and confirming profile '${PROFILE}' (timeout=${TIMEOUT_SECS}s)..."
        secureprofilectl apply "${PROFILE}" --timeout "${TIMEOUT_SECS}"
        secureprofilectl confirm

        echo "==> [3/4] Capturing post-apply snapshot..."
        capture_snapshot "after-apply"

        echo "==> [4/4] Generating baseline -> after-apply diff report..."
        REPORT_APPLY="${OUT_DIR}/report-after-apply.txt"
        generate_diff_report "baseline" "after-apply" "${REPORT_APPLY}"

        echo ""
        echo "Done! Summary:"
        grep -E '^(Audit summary|Summary|Score):' "${REPORT_APPLY}" || true
        echo "Full report saved to: ${REPORT_APPLY}"
        echo "Next step: reboot this VM and run:"
        echo "  sudo $0 post-reboot --dir ${OUT_DIR}"
        ;;

    post-reboot)
        if [[ ! -d "${OUT_DIR}/baseline" || ! -d "${OUT_DIR}/after-apply" ]]; then
            echo "ERROR: ${OUT_DIR} must contain 'baseline' and 'after-apply' snapshots first." >&2
            exit 1
        fi

        echo "==> [1/2] Capturing post-reboot snapshot..."
        capture_snapshot "after-reboot"

        echo "==> [2/2] Generating after-apply -> after-reboot and baseline -> after-reboot reports..."
        REPORT_BOOT="${OUT_DIR}/report-after-reboot.txt"
        REPORT_TOTAL="${OUT_DIR}/report-baseline-to-reboot.txt"
        generate_diff_report "after-apply" "after-reboot" "${REPORT_BOOT}"
        generate_diff_report "baseline" "after-reboot" "${REPORT_TOTAL}"

        echo ""
        echo "Done! Post-boot summary:"
        grep -E '^(Audit summary|Summary|Score):' "${REPORT_BOOT}" || true
        echo "  - Transition across reboot : ${REPORT_BOOT}"
        echo "  - Total delta vs clean VM  : ${REPORT_TOTAL}"
        ;;

    *)
        echo "Unknown command: ${COMMAND}" >&2
        usage >&2
        exit 1
        ;;
esac
```

---

## `secure-profiled/src/advisor.rs`

```rust
use crate::backends::{atomic_write_synced, SystemPaths};
use crate::capabilities::SystemCapabilities;
use crate::posture::evaluate_posture_report;
use crate::profile::{
    FirewallConfig, HealthChecksConfig, KernelConfig, MetaConfig, NetworkConfig, Profile,
    ResolvedConfig, ServiceHardeningConfig, ServicesConfig, SysctlRule,
};
use crate::validation::{is_protected_system_unit, validate_profile, validate_unit_name};
use crate::{build_loader, AppConfig};
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::Duration;
use tracing::{info, warn};

const PROBE_DROPIN_NAME: &str = "90-secure-profiled-probe.conf";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdvisorStrictness {
    /// Low-risk sandboxing directives unlikely to break standard system daemons.
    Balanced,
    /// Stricter sandboxing including ProtectSystem="strict", ProtectHome="yes", and PrivateDevices.
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdvisorRole {
    Server,
    Workstation,
}

fn deserialize_optional_f64<'de, D>(deserializer: D) -> std::result::Result<f64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match val {
        Some(serde_json::Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(serde_json::Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    })
}

fn deserialize_optional_bool<'de, D>(deserializer: D) -> std::result::Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<bool>::deserialize(deserializer)
}

#[derive(Debug, Clone, Deserialize)]
pub struct SystemdSecurityEntry {
    pub name: String,
    #[serde(default)]
    pub json_field: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default, deserialize_with = "deserialize_optional_f64")]
    pub exposure: f64,
    #[serde(default, deserialize_with = "deserialize_optional_bool")]
    pub set: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProbeOutcome {
    Passed,
    FailedReverted,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectiveSuggestion {
    pub directive: String,
    pub suggested_value: toml::Value,
    pub current_exposure: f64,
    pub reason: String,
    pub probe_status: Option<ProbeOutcome>,
}

/// Threshold below which a vendor unit is considered already well-hardened
/// (matches `systemd-analyze security` SAFE / OK range <= 4.0, e.g. `chronyd.service` ~1.8).
pub const GOOD_EXPOSURE_THRESHOLD: f64 = 4.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnitAdviceReport {
    pub unit: String,
    pub strictness: AdvisorStrictness,
    pub overall_exposure: f64,
    pub recommend_leave_untouched: bool,
    pub probe_executed: bool,
    pub warnings: Vec<String>,
    pub suggestions: Vec<DirectiveSuggestion>,
    pub rendered_toml_override: String,
}

#[derive(Debug, Clone)]
pub struct UnitProbeOptions {
    pub run_probe: bool,
    pub settle_millis: u64,
    pub test_cmd: Option<String>,
}

impl Default for UnitProbeOptions {
    fn default() -> Self {
        Self {
            run_probe: false,
            settle_millis: 1000,
            test_cmd: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSuggestionReport {
    pub name: String,
    pub role: AdvisorRole,
    pub inherits: String,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
    pub rendered_profile_toml: String,
}

fn is_ssh_unit(unit: &str) -> bool {
    matches!(
        unit,
        "sshd.service" | "ssh.service" | "sshd@.service" | "ssh@.service"
    )
}

fn is_time_sync_unit(unit: &str) -> bool {
    matches!(
        unit,
        "chronyd.service" | "systemd-timesyncd.service" | "ntpd.service"
    )
}

#[derive(Debug, Default)]
struct VendorHardeningContext {
    has_strict_protect_system: bool,
    explicit_no_new_privileges_false: bool,
    has_closed_device_policy: bool,
}

fn map_security_entry(
    entry: &SystemdSecurityEntry,
    strictness: AdvisorStrictness,
    unit: &str,
    vendor_ctx: &VendorHardeningContext,
    warnings: &mut Vec<String>,
) -> Option<(&'static str, toml::Value, String)> {
    // `Some(true)` = already hardened; `None` = N/A for this unit (e.g. runs as root)
    if entry.set != Some(false) {
        return None;
    }
    let clean_name = entry.name.trim_end_matches('=');

    if is_ssh_unit(unit) && matches!(clean_name, "NoNewPrivileges" | "ProtectHome") {
        let msg = format!(
            "Skipping {} for {}: would lock out new SSH sessions (sudo/su or /home access).",
            clean_name, unit
        );
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
        return None;
    }

    if is_time_sync_unit(unit) && matches!(clean_name, "ProtectClock" | "RestrictRealtime") {
        let msg = format!(
            "Skipping {} for {}: NTP/time synchronization daemons require clock access and realtime scheduling to minimize clock jitter.",
            clean_name, unit
        );
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
        return None;
    }

    if clean_name == "PrivateDevices" && vendor_ctx.has_closed_device_policy {
        let msg = format!(
            "Skipping PrivateDevices for {}: vendor unit already enforces DevicePolicy=closed/strict with explicit hardware device allowlists.",
            unit
        );
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
        return None;
    }

    if clean_name == "NoNewPrivileges"
        && vendor_ctx.has_strict_protect_system
        && vendor_ctx.explicit_no_new_privileges_false
    {
        let msg = format!(
            "Skipping NoNewPrivileges for {}: vendor unit already uses ProtectSystem=strict with an explicit NoNewPrivileges=no opt-out.",
            unit
        );
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
        return None;
    }

    match clean_name {
        "PrivateTmp" => Some((
            "PrivateTmp",
            toml::Value::Boolean(true),
            "Isolates /tmp and /var/tmp in a private mount namespace".to_string(),
        )),
        "ProtectKernelTunables" => Some((
            "ProtectKernelTunables",
            toml::Value::Boolean(true),
            "Makes /proc/sys and /sys kernel tunables read-only".to_string(),
        )),
        "ProtectKernelModules" => Some((
            "ProtectKernelModules",
            toml::Value::Boolean(true),
            "Blocks loading or unloading kernel modules".to_string(),
        )),
        "ProtectKernelLogs" => Some((
            "ProtectKernelLogs",
            toml::Value::Boolean(true),
            "Blocks access to kernel ring buffer (/dev/kmsg)".to_string(),
        )),
        "ProtectControlGroups" => Some((
            "ProtectControlGroups",
            toml::Value::Boolean(true),
            "Mounts /sys/fs/cgroup read-only for the service".to_string(),
        )),
        "ProtectClock" => Some((
            "ProtectClock",
            toml::Value::Boolean(true),
            "Prevents modifying the system or hardware RTC clock".to_string(),
        )),
        "ProtectHostname" => Some((
            "ProtectHostname",
            toml::Value::Boolean(true),
            "Prevents changing system hostname or NIS domain".to_string(),
        )),
        "LockPersonality" => Some((
            "LockPersonality",
            toml::Value::Boolean(true),
            "Locks execution domain to prevent legacy ABI personality switching".to_string(),
        )),
        "RestrictRealtime" => Some((
            "RestrictRealtime",
            toml::Value::Boolean(true),
            "Prevents acquiring realtime scheduling priorities".to_string(),
        )),
        "RestrictSUIDSGID" => Some((
            "RestrictSUIDSGID",
            toml::Value::Boolean(true),
            "Blocks creating SUID/SGID files or directories".to_string(),
        )),
        "SystemCallArchitectures" => Some((
            "SystemCallArchitectures",
            toml::Value::String("native".to_string()),
            "Restricts syscalls to the host native ABI (blocks 32-bit/compat syscall surface)".to_string(),
        )),
        "NoNewPrivileges" => Some((
            "NoNewPrivileges",
            toml::Value::Boolean(true),
            "Prevents privilege elevation via setuid/setgid binaries or file capabilities".to_string(),
        )),
        "ProtectSystem" if strictness == AdvisorStrictness::Strict => Some((
            "ProtectSystem",
            toml::Value::String("strict".to_string()),
            "Mounts the entire OS hierarchy read-only except explicit state/runtime directories".to_string(),
        )),
        "ProtectSystem" if strictness == AdvisorStrictness::Balanced => Some((
            "ProtectSystem",
            toml::Value::String("full".to_string()),
            "Mounts /usr, /boot, and /etc read-only while preserving /var write access".to_string(),
        )),
        "ProtectHome" if strictness == AdvisorStrictness::Strict => Some((
            "ProtectHome",
            toml::Value::String("yes".to_string()),
            "Hides /home, /root, and /run/user from the service".to_string(),
        )),
        "PrivateDevices" if strictness == AdvisorStrictness::Strict => Some((
            "PrivateDevices",
            toml::Value::Boolean(true),
            "Replaces /dev with minimal pseudo-devices (null, zero, urandom)".to_string(),
        )),
        "MemoryDenyWriteExecute" if strictness == AdvisorStrictness::Strict => {
            warnings.push(
                "MemoryDenyWriteExecute=yes can break runtimes with JIT compilers (JVM, V8/Node, Python ctypes, PostgreSQL JIT)."
                    .to_string(),
            );
            Some((
                "MemoryDenyWriteExecute",
                toml::Value::Boolean(true),
                "Blocks writable+executable memory mappings (W^X enforcement)".to_string(),
            ))
        }
        "UMask" => Some((
            "UMask",
            toml::Value::String("0027".to_string()),
            "Restricts default file creation permissions so new files are not world-readable".to_string(),
        )),
        name if (name == "RestrictNamespaces" || name.starts_with("RestrictNamespaces=~"))
            && strictness == AdvisorStrictness::Strict =>
        {
            Some((
                "RestrictNamespaces",
                toml::Value::Array(vec![
                    toml::Value::String("~user".to_string()),
                    toml::Value::String("~pid".to_string()),
                    toml::Value::String("~net".to_string()),
                    toml::Value::String("~mnt".to_string()),
                ]),
                "Denies creating unprivileged user, PID, network, or mount namespaces".to_string(),
            ))
        }
        _ => None,
    }
}

fn render_toml_value(val: &toml::Value) -> String {
    match val {
        toml::Value::String(s) => format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")),
        toml::Value::Boolean(b) => b.to_string(),
        toml::Value::Integer(i) => i.to_string(),
        toml::Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(render_toml_value).collect();
            format!("[{}]", items.join(", "))
        }
        other => other.to_string(),
    }
}

fn estimate_overall_exposure(entries: &[SystemdSecurityEntry]) -> f64 {
    // Each unhardened control (`set == Some(false)`) carries its `exposure` weight (0.1..0.5).
    // Hardened controls (`set == Some(true)`) have `exposure: null` in `--json=short`, so we
    // weight each hardened control by the mean weight (~0.17) of applicable controls, matching
    // `systemd-analyze security` output within ~0.1-0.2 points.
    let mut unhardened_sum = 0.0f64;
    let mut unhardened_count = 0usize;
    let mut hardened_count = 0usize;

    for e in entries {
        match e.set {
            Some(false) => {
                unhardened_sum += e.exposure.max(0.0);
                unhardened_count += 1;
            }
            Some(true) => {
                hardened_count += 1;
            }
            None => {}
        }
    }

    let total_applicable = unhardened_count + hardened_count;
    if total_applicable == 0 {
        return 0.0;
    }
    // Hardened vendor directives (ProtectSystem=strict, ProtectHome=yes, MemoryDenyWriteExecute=yes,
    // etc.) carry higher weights (~0.25-0.40) in systemd-analyze than minor remaining items (~0.10).
    let unhardened_avg = if unhardened_count > 0 && unhardened_sum > 0.0 {
        unhardened_sum / (unhardened_count as f64)
    } else {
        0.20
    };
    let hardened_weight = unhardened_avg.max(0.25);
    let estimated_total = unhardened_sum + (hardened_count as f64) * hardened_weight;
    if estimated_total <= 0.0 {
        0.0
    } else {
        ((unhardened_sum / estimated_total) * 100.0).round() / 10.0
    }
}

fn render_unit_override_toml(
    unit: &str,
    suggestions: &[DirectiveSuggestion],
    leave_untouched: bool,
    overall_exposure: f64,
) -> String {
    if leave_untouched {
        let mut lines = vec![
            format!(
                "# {} already has a strong vendor security posture (exposure {:.1}/10.0).",
                unit, overall_exposure
            ),
            "# Recommendation: leave this vendor unit unmodified without a profile override.".to_string(),
        ];
        if !suggestions.is_empty() {
            lines.push("# Optional directives if further restriction is still desired:".to_string());
            lines.push("# [services.hardening]".to_string());
            lines.push(format!("# targets = [\"{}\"]", unit));
            lines.push(format!("# [services.overrides.\"{}\"]", unit));
            for s in suggestions {
                lines.push(format!(
                    "# {} = {}",
                    s.directive,
                    render_toml_value(&s.suggested_value)
                ));
            }
        }
        return lines.join("\n") + "\n";
    }

    let mut lines = vec![
        format!("# Suggested hardening override for {}", unit),
        "[services.hardening]".to_string(),
        format!("targets = [\"{}\"]", unit),
        String::new(),
        format!("[services.overrides.\"{}\"]", unit),
    ];
    for s in suggestions {
        if matches!(s.probe_status, Some(ProbeOutcome::FailedReverted)) {
            lines.push(format!(
                "# FAILED PROBE (reverted): {} = {}",
                s.directive,
                render_toml_value(&s.suggested_value)
            ));
        } else {
            lines.push(format!(
                "{} = {}",
                s.directive,
                render_toml_value(&s.suggested_value)
            ));
        }
    }
    lines.join("\n") + "\n"
}

fn render_probe_dropin(directives: &BTreeMap<String, toml::Value>) -> String {
    let mut lines = vec![
        "# Temporary probe drop-in created by secure-profiled advisor".to_string(),
        "[Unit]".to_string(),
        "StartLimitIntervalSec=0".to_string(),
        "[Service]".to_string(),
    ];
    for (k, v) in directives {
        let formatted = match v {
            toml::Value::String(s) => s.clone(),
            toml::Value::Boolean(b) => if *b { "yes" } else { "no" }.to_string(),
            toml::Value::Integer(i) => i.to_string(),
            toml::Value::Array(arr) => arr
                .iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(" "),
            other => other.to_string(),
        };
        lines.push(format!("{}={}", k, formatted));
    }
    lines.join("\n") + "\n"
}

async fn evaluate_unit_health(
    paths: &SystemPaths,
    unit: &str,
    baseline_restarts: u64,
    test_cmd: Option<&str>,
) -> bool {
    let Ok(props) = paths
        .ops
        .query_unit_properties(
            unit,
            &["ActiveState", "SubState", "Result", "NRestarts", "Type"],
        )
        .await
    else {
        return false;
    };

    let active = props.get("ActiveState").map(String::as_str).unwrap_or("");
    let sub = props.get("SubState").map(String::as_str).unwrap_or("");
    let result = props.get("Result").map(String::as_str).unwrap_or("");
    let unit_type = props.get("Type").map(String::as_str).unwrap_or("");
    let restarts = props
        .get("NRestarts")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(baseline_restarts);

    if restarts > baseline_restarts {
        return false;
    }

    let state_ok = if unit_type == "oneshot" {
        active == "active" && matches!(sub, "exited" | "running") && result == "success"
    } else {
        active == "active" && matches!(sub, "running" | "listening")
    };

    if !state_ok {
        return false;
    }

    if let Some(cmd) = test_cmd {
        if paths.ops.run_probe_command(cmd).await.is_err() {
            return false;
        }
    }

    true
}

async fn current_unit_restarts(paths: &SystemPaths, unit: &str) -> u64 {
    paths
        .ops
        .query_unit_properties(unit, &["NRestarts"])
        .await
        .ok()
        .and_then(|p| p.get("NRestarts").and_then(|v| v.parse::<u64>().ok()))
        .unwrap_or(0)
}

async fn apply_and_test_probe_set(
    paths: &SystemPaths,
    unit: &str,
    directives: &BTreeMap<String, toml::Value>,
    settle_millis: u64,
    test_cmd: Option<&str>,
) -> Result<bool> {
    let pre_attempt_restarts = current_unit_restarts(paths, unit).await;
    let probe_path = paths
        .run_root
        .join(format!("systemd/system/{}.d/{}", unit, PROBE_DROPIN_NAME));
    atomic_write_synced(&probe_path, &render_probe_dropin(directives))?;
    paths.ops.run_systemctl(&["daemon-reload"]).await?;
    paths
        .ops
        .run_systemctl(&["reset-failed", "--quiet", unit])
        .await
        .ok();
    if paths
        .ops
        .run_systemctl(&["try-reload-or-restart", unit])
        .await
        .is_err()
    {
        return Ok(false);
    }
    if settle_millis > 0 {
        tokio::time::sleep(Duration::from_millis(settle_millis)).await;
    }
    Ok(evaluate_unit_health(paths, unit, pre_attempt_restarts, test_cmd).await)
}

async fn cleanup_probe_dropin(paths: &SystemPaths, unit: &str) -> Result<()> {
    let probe_path = paths
        .run_root
        .join(format!("systemd/system/{}.d/{}", unit, PROBE_DROPIN_NAME));
    if probe_path.exists() {
        fs::remove_file(&probe_path).with_context(|| {
            format!(
                "Failed removing temporary probe drop-in {}; unit may still run with probe overrides",
                probe_path.display()
            )
        })?;
        if let Some(parent) = probe_path.parent() {
            fs::remove_dir(parent).ok();
        }
    }
    paths
        .ops
        .run_systemctl(&["daemon-reload"])
        .await
        .with_context(|| format!("Failed running systemctl daemon-reload after probing '{}'", unit))?;
    paths
        .ops
        .run_systemctl(&["reset-failed", "--quiet", unit])
        .await
        .ok();
    paths
        .ops
        .run_systemctl(&["try-reload-or-restart", unit])
        .await
        .with_context(|| format!("Failed restoring unit '{}' after sandbox probe", unit))?;
    Ok(())
}

pub async fn analyze_unit(
    paths: &SystemPaths,
    unit: &str,
    strictness: AdvisorStrictness,
    probe_opts: &UnitProbeOptions,
) -> Result<UnitAdviceReport> {
    validate_unit_name(unit)?;
    if unit.starts_with('@') {
        bail!("Pass a concrete systemd unit name (e.g. 'nginx.service'), not alias '{}'", unit);
    }
    if is_protected_system_unit(unit) {
        bail!(
            "Refusing to analyze or probe critical system/recovery unit '{}'",
            unit
        );
    }

    let raw_json = paths
        .ops
        .analyze_unit_security_json(unit)
        .await
        .with_context(|| format!("Failed analyzing systemd security posture for '{}'", unit))?;
    let entries: Vec<SystemdSecurityEntry> = serde_json::from_str(&raw_json)
        .with_context(|| format!("Failed parsing systemd-analyze JSON output for '{}'", unit))?;

    let overall_exposure = estimate_overall_exposure(&entries);
    let recommend_leave_untouched = overall_exposure <= GOOD_EXPOSURE_THRESHOLD;

    let mut warnings = Vec::new();
    if recommend_leave_untouched {
        warnings.push(format!(
            "Unit '{}' already achieves a good systemd-analyze security score (exposure {:.1}/10.0 <= {:.1}); leaving the vendor unit unmodified is recommended.",
            unit, overall_exposure, GOOD_EXPOSURE_THRESHOLD
        ));
    }
    let mut vendor_ctx = VendorHardeningContext::default();
    if let Ok(props) = paths
        .ops
        .query_unit_properties(unit, &["ProtectSystem", "NoNewPrivileges", "DevicePolicy"])
        .await
    {
        if props.get("ProtectSystem").map(String::as_str) == Some("strict") {
            vendor_ctx.has_strict_protect_system = true;
            warnings.push(format!(
                "Vendor unit '{}' already sets ProtectSystem=strict (already strongly sandboxed).",
                unit
            ));
        }
        if props.get("NoNewPrivileges").map(String::as_str) == Some("no") {
            vendor_ctx.explicit_no_new_privileges_false = true;
        }
        if matches!(
            props.get("DevicePolicy").map(String::as_str),
            Some("closed" | "strict")
        ) {
            vendor_ctx.has_closed_device_policy = true;
        }
    }

    let mut seen_directives = BTreeSet::new();
    let mut suggestions = Vec::new();

    for entry in &entries {
        if let Some((dir_name, val, reason)) =
            map_security_entry(entry, strictness, unit, &vendor_ctx, &mut warnings)
        {
            if seen_directives.insert(dir_name) {
                suggestions.push(DirectiveSuggestion {
                    directive: dir_name.to_string(),
                    suggested_value: val,
                    current_exposure: entry.exposure,
                    reason,
                    probe_status: None,
                });
            }
        }
    }

    if probe_opts.run_probe && !suggestions.is_empty() {
        if paths.dry_run_mode {
            warnings.push("Skipping live --probe in dry-run / session-bus mode.".to_string());
            for s in &mut suggestions {
                s.probe_status = Some(ProbeOutcome::Skipped);
            }
        } else {
            let initial_props = paths
                .ops
                .query_unit_properties(unit, &["ActiveState"])
                .await?;
            let initial_active = initial_props
                .get("ActiveState")
                .map(String::as_str)
                .unwrap_or("");
            if initial_active != "active" {
                bail!(
                    "Refusing to run --probe on '{}': unit is currently '{}' (must be 'active' beforehand)",
                    unit,
                    initial_active
                );
            }

            let mut candidate_map = BTreeMap::new();
            for s in &suggestions {
                candidate_map.insert(s.directive.clone(), s.suggested_value.clone());
            }

            info!(
                unit,
                directives = candidate_map.len(),
                "Running live sandbox probe"
            );

            let bulk_ok = apply_and_test_probe_set(
                paths,
                unit,
                &candidate_map,
                probe_opts.settle_millis,
                probe_opts.test_cmd.as_deref(),
            )
            .await
            .unwrap_or(false);

            if bulk_ok {
                for s in &mut suggestions {
                    s.probe_status = Some(ProbeOutcome::Passed);
                }
            } else {
                warn!(
                    unit,
                    "Bulk sandbox probe failed; isolating incompatible directives one by one"
                );
                let mut accepted = BTreeMap::new();
                for s in &mut suggestions {
                    accepted.insert(s.directive.clone(), s.suggested_value.clone());
                    let ok = apply_and_test_probe_set(
                        paths,
                        unit,
                        &accepted,
                        probe_opts.settle_millis,
                        probe_opts.test_cmd.as_deref(),
                    )
                    .await
                    .unwrap_or(false);
                    if ok {
                        s.probe_status = Some(ProbeOutcome::Passed);
                        continue;
                    }
                    // Automatic fallback: ProtectSystem="strict" -> "full"
                    if s.directive == "ProtectSystem"
                        && s.suggested_value.as_str() == Some("strict")
                    {
                        let full_val = toml::Value::String("full".to_string());
                        accepted.insert(s.directive.clone(), full_val.clone());
                        let full_ok = apply_and_test_probe_set(
                            paths,
                            unit,
                            &accepted,
                            probe_opts.settle_millis,
                            probe_opts.test_cmd.as_deref(),
                        )
                        .await
                        .unwrap_or(false);
                        if full_ok {
                            s.suggested_value = full_val;
                            s.reason = "Fell back to ProtectSystem=\"full\" after \"strict\" broke service write paths".to_string();
                            s.probe_status = Some(ProbeOutcome::Passed);
                            continue;
                        }
                    }
                    accepted.remove(&s.directive);
                    s.probe_status = Some(ProbeOutcome::FailedReverted);
                }
            }

            cleanup_probe_dropin(paths, unit).await?;
        }
    }

    let rendered_toml_override = render_unit_override_toml(
        unit,
        &suggestions,
        recommend_leave_untouched,
        overall_exposure,
    );
    Ok(UnitAdviceReport {
        unit: unit.to_string(),
        strictness,
        overall_exposure,
        recommend_leave_untouched,
        probe_executed: probe_opts.run_probe && !paths.dry_run_mode,
        warnings,
        suggestions,
        rendered_toml_override,
    })
}

fn map_port_to_fw_service(protocol: &str, port: u16) -> Option<&'static str> {
    match (protocol, port) {
        ("tcp", 22) => Some("ssh"),
        ("tcp", 53) | ("udp", 53) => Some("dns"),
        ("tcp", 80) => Some("http"),
        ("tcp", 443) => Some("https"),
        ("tcp", 631) | ("udp", 631) => Some("ipp"),
        ("tcp", 1716) | ("udp", 1716) => Some("kdeconnect"),
        ("tcp", 5432) => Some("postgresql"),
        ("tcp", 3306) => Some("mysql"),
        ("udp", 5353) => Some("mdns"),
        ("tcp", 9090) => Some("cockpit"),
        ("tcp", 27036) | ("udp", 27036) | ("udp", 27031) => Some("steam-streaming"),
        _ => None,
    }
}

pub async fn suggest_profile(
    cfg: &AppConfig,
    paths: &SystemPaths,
    profile_name: &str,
    role: AdvisorRole,
    inherits: &str,
) -> Result<ProfileSuggestionReport> {
    let caps = SystemCapabilities::probe_with_ops(cfg, paths.ops.as_ref()).await;
    let posture = evaluate_posture_report(paths, None).await?;

    let mut warnings = caps.warnings.clone();
    let mut notes = Vec::new();
    let mut rationale = BTreeMap::new();

    // 1. Firewall suggestions based on live non-loopback listening sockets
    let listeners = paths.ops.listening_ports().await;
    let mut detected_services = BTreeSet::new();
    for l in &listeners {
        if l.is_loopback {
            continue;
        }
        if let Some(svc) = map_port_to_fw_service(&l.protocol, l.port) {
            if role == AdvisorRole::Server
                && matches!(svc, "postgresql" | "mysql" | "kdeconnect" | "steam-streaming")
            {
                warnings.push(format!(
                    "External listener {}/{} ({}) detected: not auto-opening '{}' in server profile; bind to 127.0.0.1 or add to open_services manually if intentional.",
                    l.protocol,
                    l.port,
                    l.process.as_deref().unwrap_or("unknown"),
                    svc
                ));
            } else {
                detected_services.insert(svc.to_string());
            }
        } else {
            warnings.push(format!(
                "Unmapped external listener {}/{} ({}) detected; verify if it needs a custom firewalld service or loopback binding.",
                l.protocol,
                l.port,
                l.process.as_deref().unwrap_or("unknown")
            ));
        }
    }

    let default_zone = match role {
        AdvisorRole::Server => {
            detected_services.insert("ssh".to_string());
            "drop".to_string()
        }
        AdvisorRole::Workstation => {
            detected_services.insert("mdns".to_string());
            "home".to_string()
        }
    };
    notes.push(format!(
        "Firewalld services included in open_services: {:?}",
        detected_services
    ));

    // 2. DNS / systemd-resolved suggestions based on live resolution probe
    let dns_works = paths.ops.resolve_dns_host("fedoraproject.org").await.is_ok();
    let (dnssec, dns_over_tls, multicast_dns) = match role {
        AdvisorRole::Server => {
            if dns_works {
                notes.push(
                    "Upstream DNS resolved fedoraproject.org; defaulting to DNSSEC=allow-downgrade and DNSOverTLS=opportunistic (upgrade to 'yes' after verifying upstream DNSSEC/DoT support)."
                        .to_string(),
                );
            } else {
                warnings.push(
                    "Live DNS probe failed; using safe DNSSEC=allow-downgrade and DNSOverTLS=opportunistic."
                        .to_string(),
                );
            }
            (
                Some("allow-downgrade".to_string()),
                Some("opportunistic".to_string()),
                Some("no".to_string()),
            )
        }
        AdvisorRole::Workstation => (
            Some("allow-downgrade".to_string()),
            Some("opportunistic".to_string()),
            Some("resolve".to_string()),
        ),
    };

    // 3. Kernel sysctl suggestions tailored to role & host capabilities
    let mut sysctl = BTreeMap::new();
    let supported_set: BTreeSet<&str> = caps
        .sysctl
        .supported_keys
        .iter()
        .map(String::as_str)
        .collect();

    let mut add_if_supported = |key: &str, rule: SysctlRule| {
        if supported_set.contains(key) {
            sysctl.insert(key.to_string(), rule);
        }
    };

    match role {
        AdvisorRole::Server => {
            add_if_supported("kernel.kptr_restrict", SysctlRule::ExactInt(2));
            add_if_supported("kernel.yama.ptrace_scope", SysctlRule::ExactInt(2));
            add_if_supported("kernel.kexec_load_disabled", SysctlRule::ExactInt(1));
            add_if_supported("kernel.sysrq", SysctlRule::ExactInt(0));
            add_if_supported(
                "user.max_user_namespaces",
                SysctlRule::Max { max: 64 },
            );
            rationale.insert(
                "user.max_user_namespaces".to_string(),
                "Caps user namespaces at 64 so systemd PrivateUsers=yes system daemons keep working"
                    .to_string(),
            );
        }
        AdvisorRole::Workstation => {
            add_if_supported("kernel.yama.ptrace_scope", SysctlRule::ExactInt(1));
            add_if_supported(
                "kernel.kexec_load_disabled",
                SysctlRule::OneOf {
                    one_of: vec![0, 1],
                },
            );
            add_if_supported("kernel.sysrq", SysctlRule::ExactInt(176));
            add_if_supported(
                "user.max_user_namespaces",
                SysctlRule::Min { min: 15000 },
            );
            add_if_supported(
                "vm.max_map_count",
                SysctlRule::Min { min: 2147483642 },
            );
            add_if_supported("net.ipv4.conf.all.rp_filter", SysctlRule::ExactInt(2));
            add_if_supported("net.ipv4.conf.default.rp_filter", SysctlRule::ExactInt(2));
            add_if_supported("net.ipv6.conf.all.accept_ra", SysctlRule::ExactInt(1));
        }
    }

    notes.push(format!(
        "Current host posture before profile: baseline {}/100 ({} vulnerable controls).",
        posture.summary.baseline_score, posture.summary.vulnerable
    ));

    let parent_prof = build_loader(cfg)
        .load_resolved(inherits)
        .ok()
        .map(|(p, _, _)| p);

    if let Some(ref parent) = parent_prof {
        sysctl.retain(|k, rule| parent.kernel.sysctl.get(k) != Some(rule));
        rationale.retain(|k, _| sysctl.contains_key(k));
    }

    let mut open_services: Vec<String> = detected_services.into_iter().collect();
    if let Some(ref parent) = parent_prof {
        if parent.network.firewall.default_zone.as_deref() == Some(default_zone.as_str()) {
            open_services.retain(|s| !parent.network.firewall.open_services.contains(s));
        }
    }

    let fw_zone_opt = if parent_prof
        .as_ref()
        .and_then(|p| p.network.firewall.default_zone.as_deref())
        == Some(default_zone.as_str())
    {
        None
    } else {
        Some(default_zone)
    };

    let (res_dnssec, res_dot, res_llmnr, res_mdns) = if let Some(ref parent) = parent_prof {
        (
            if parent.network.resolved.dnssec == dnssec { None } else { dnssec },
            if parent.network.resolved.dns_over_tls == dns_over_tls { None } else { dns_over_tls },
            if parent.network.resolved.llmnr.as_deref() == Some("no") { None } else { Some("no".to_string()) },
            if parent.network.resolved.multicast_dns == multicast_dns { None } else { multicast_dns },
        )
    } else {
        (dnssec, dns_over_tls, Some("no".to_string()), multicast_dns)
    };

    let profile = Profile {
        meta: MetaConfig {
            name: profile_name.to_string(),
            description: format!("Generated {:?} profile tailored to host capabilities", role),
            inherits: Some(inherits.to_string()),
            rollback_timeout: if role == AdvisorRole::Server { 60 } else { 30 },
            check_selinux_enforcing: caps.selinux.status == "enforcing",
        },
        network: NetworkConfig {
            firewall: FirewallConfig {
                required: caps.firewalld.available,
                default_zone: fw_zone_opt,
                open_services,
                preserve_ssh: true,
                preserve_cockpit: true,
            },
            resolved: ResolvedConfig {
                required: caps.resolved.available,
                dnssec: res_dnssec,
                dns_over_tls: res_dot,
                llmnr: res_llmnr,
                multicast_dns: res_mdns,
            },
        },
        kernel: KernelConfig { sysctl },
        services: ServicesConfig {
            hardening: ServiceHardeningConfig::default(),
            overrides: BTreeMap::new(),
        },
        checks: HealthChecksConfig {
            verify_default_route: true,
            verify_dns_host: if dns_works {
                Some("fedoraproject.org".to_string())
            } else {
                None
            },
        },
        rationale,
    };

    validate_profile(&profile)?;
    let rendered_profile_toml = toml::to_string_pretty(&profile)?;

    Ok(ProfileSuggestionReport {
        name: profile_name.to_string(),
        role,
        inherits: inherits.to_string(),
        warnings,
        notes,
        rendered_profile_toml,
    })
}
```

---

## `secure-profiled/src/capabilities.rs`

```rust
use crate::sys_ops::{LiveSystemOps, SystemOps};
use crate::validation::ALLOWED_SYSCTL_EXACT;
use crate::{build_loader, AppConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;
use tokio::process::Command;
use zbus::{proxy, Connection};

#[proxy(
    interface = "org.freedesktop.DBus",
    default_service = "org.freedesktop.DBus",
    default_path = "/org/freedesktop/DBus"
)]
trait DBusDaemon {
    fn name_has_owner(&self, name: &str) -> zbus::Result<bool>;
}

#[proxy(
    interface = "org.fedoraproject.FirewallD1",
    default_service = "org.fedoraproject.FirewallD1",
    default_path = "/org/fedoraproject/FirewallD1"
)]
trait ProbeFirewallD {
    #[zbus(name = "getDefaultZone")]
    fn get_default_zone(&self) -> zbus::Result<String>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelinuxCapability {
    pub status: String,
    pub restorecon_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceCapability {
    pub service_unit: String,
    pub available: bool,
    pub active_state: String,
    pub default_zone: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedSysctlInfo {
    pub key: String,
    pub value: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SysctlCapabilities {
    pub proc_sys_writable: bool,
    pub supported_keys: Vec<String>,
    pub unsupported_keys: Vec<String>,
    pub locked_keys: Vec<LockedSysctlInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemCapabilities {
    pub kernel_release: String,
    pub dry_run_mode: bool,
    pub selinux: SelinuxCapability,
    pub polkit: ServiceCapability,
    pub firewalld: ServiceCapability,
    pub resolved: ServiceCapability,
    pub sysctl: SysctlCapabilities,
    pub warnings: Vec<String>,
}

impl SystemCapabilities {
    pub async fn probe(cfg: &AppConfig) -> Self {
        Self::probe_with_ops(cfg, &LiveSystemOps).await
    }

    pub async fn probe_with_ops(cfg: &AppConfig, ops: &dyn SystemOps) -> Self {
        let mut warnings = Vec::new();
        let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        let selinux = probe_selinux();
        if selinux.status != "disabled" && !selinux.restorecon_available {
            warnings.push(
                "SELinux is enabled, but `restorecon` was not found in PATH; relabeling in /etc will fail."
                    .to_string(),
            );
        }

        let sysctl = probe_sysctl(cfg, ops);
        if !cfg.dry_run_mode && !sysctl.proc_sys_writable {
            warnings.push(
                "/proc/sys is not writable (running unprivileged or under ProtectKernelTunables=yes); sysctl writes will fail."
                    .to_string(),
            );
        }
        if !sysctl.unsupported_keys.is_empty() {
            warnings.push(format!(
                "{} sysctl key(s) are not exposed by kernel {}: {}",
                sysctl.unsupported_keys.len(),
                kernel_release,
                sysctl.unsupported_keys.join(", ")
            ));
        }

        let (polkit, firewalld, resolved) = if cfg.dry_run_mode {
            (
                ServiceCapability {
                    service_unit: "polkit.service".to_string(),
                    available: true,
                    active_state: "dry-run".to_string(),
                    default_zone: None,
                    detail: "Skipped in dry-run / session-bus mode".to_string(),
                },
                ServiceCapability {
                    service_unit: "firewalld.service".to_string(),
                    available: true,
                    active_state: "dry-run".to_string(),
                    default_zone: None,
                    detail: "Skipped in dry-run / session-bus mode".to_string(),
                },
                ServiceCapability {
                    service_unit: "systemd-resolved.service".to_string(),
                    available: true,
                    active_state: "dry-run".to_string(),
                    default_zone: None,
                    detail: "Skipped in dry-run / session-bus mode".to_string(),
                },
            )
        } else {
            let conn = Connection::system().await.ok();
            let polkit = probe_service(
                conn.as_ref(),
                "polkit.service",
                "org.freedesktop.PolicyKit1",
                false,
            )
            .await;
            if !polkit.available {
                warnings.push(format!(
                    "polkit.service is not active ({}); D-Bus apply/confirm/rollback calls will fail authorization.",
                    polkit.active_state
                ));
            }

            let firewalld = probe_service(
                conn.as_ref(),
                "firewalld.service",
                "org.fedoraproject.FirewallD1",
                true,
            )
            .await;
            if !firewalld.available {
                warnings.push(format!(
                    "firewalld.service is not active ({}); firewall rules will be skipped unless required by the profile.",
                    firewalld.active_state
                ));
            }

            let resolved = probe_service(
                conn.as_ref(),
                "systemd-resolved.service",
                "org.freedesktop.resolve1",
                false,
            )
            .await;
            if !resolved.available {
                warnings.push(format!(
                    "systemd-resolved.service is not active ({}); DNS drop-ins will be skipped unless required by the profile.",
                    resolved.active_state
                ));
            }

            (polkit, firewalld, resolved)
        };

        Self {
            kernel_release,
            dry_run_mode: cfg.dry_run_mode,
            selinux,
            polkit,
            firewalld,
            resolved,
            sysctl,
            warnings,
        }
    }
}

async fn query_systemd_active_state(unit: &str) -> String {
    let Ok(output) = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("systemctl")
            .args(["show", "-p", "ActiveState", "--value", unit])
            .output(),
    )
    .await
    else {
        return "timeout".to_string();
    };
    match output {
        Ok(out) => {
            let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if state.is_empty() {
                "unknown".to_string()
            } else {
                state
            }
        }
        Err(_) => "unknown".to_string(),
    }
}

async fn probe_service(
    conn: Option<&Connection>,
    unit: &str,
    bus_name: &str,
    query_zone: bool,
) -> ServiceCapability {
    let active_state = query_systemd_active_state(unit).await;
    let bus_owned = if let Some(c) = conn {
        if let Ok(dbus) = DBusDaemonProxy::new(c).await {
            dbus.name_has_owner(bus_name).await.unwrap_or(false)
        } else {
            false
        }
    } else {
        false
    };

    let available = active_state == "active" || bus_owned;
    let default_zone = if query_zone && available {
        if let Some(c) = conn {
            if let Ok(proxy) = ProbeFirewallDProxy::new(c).await {
                proxy.get_default_zone().await.ok().map(|z| z.trim().to_string())
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let detail = if available {
        match &default_zone {
            Some(z) => format!("Active on D-Bus (default_zone='{}')", z),
            None => "Active and reachable on system D-Bus".to_string(),
        }
    } else {
        format!(
            "Service '{}' is '{}' and D-Bus name '{}' has no owner",
            unit, active_state, bus_name
        )
    };

    ServiceCapability {
        service_unit: unit.to_string(),
        available,
        active_state,
        default_zone,
        detail,
    }
}

fn probe_selinux() -> SelinuxCapability {
    let status = match fs::read_to_string("/sys/fs/selinux/enforce") {
        Ok(val) if val.trim() == "1" => "enforcing".to_string(),
        Ok(_) => "permissive".to_string(),
        Err(_) if Path::new("/sys/fs/selinux").exists() => "permissive".to_string(),
        Err(_) => "disabled".to_string(),
    };
    let restorecon_available = ["/usr/sbin/restorecon", "/sbin/restorecon", "/usr/bin/restorecon"]
        .iter()
        .any(|p| Path::new(p).exists())
        || std::env::var_os("PATH").is_some_and(|paths| {
            std::env::split_paths(&paths).any(|dir| dir.join("restorecon").exists())
        });

    SelinuxCapability {
        status,
        restorecon_available,
    }
}

fn probe_sysctl(cfg: &AppConfig, ops: &dyn SystemOps) -> SysctlCapabilities {
    let mut keys_to_check: BTreeSet<String> = ALLOWED_SYSCTL_EXACT
        .iter()
        .map(|k| (*k).to_string())
        .collect();

    let loader = build_loader(cfg);
    if let Ok(profiles) = loader.list_profiles() {
        for name in profiles {
            if let Ok((prof, _, _)) = loader.load_resolved(&name) {
                keys_to_check.extend(prof.kernel.sysctl.keys().cloned());
            }
        }
    }

    let mut supported_keys = Vec::new();
    let mut unsupported_keys = Vec::new();
    let mut locked_keys = Vec::new();

    for key in keys_to_check {
        match ops.read_proc_sys(&key) {
            Some(val) => {
                if is_currently_locked(&key, &val) {
                    locked_keys.push(LockedSysctlInfo {
                        key: key.clone(),
                        value: val,
                        note: "One-way kernel lock active until reboot".to_string(),
                    });
                }
                supported_keys.push(key);
            }
            None => {
                unsupported_keys.push(key);
            }
        }
    }

    let proc_sys_writable = if cfg.dry_run_mode {
        true
    } else {
        fs::metadata("/proc/sys/kernel/kptr_restrict")
            .map(|m| !m.permissions().readonly() && (m.permissions().mode() & 0o200 != 0))
            .unwrap_or(false)
            && fs::OpenOptions::new()
                .write(true)
                .open("/proc/sys/kernel/kptr_restrict")
                .is_ok()
    };

    SysctlCapabilities {
        proc_sys_writable,
        supported_keys,
        unsupported_keys,
        locked_keys,
    }
}

fn is_currently_locked(key: &str, value: &str) -> bool {
    matches!(
        (key, value),
        ("kernel.unprivileged_bpf_disabled", "1")
            | ("kernel.kexec_load_disabled", "1")
            | ("kernel.modules_disabled", "1")
            | ("kernel.yama.ptrace_scope", "3")
    )
}
```

---

## `secure-profiled/src/lib.rs`

```rust
pub mod advisor;
pub mod backends;
pub mod capabilities;
pub mod polkit;
pub mod posture;
pub mod profile;
pub mod signing;
pub mod sys_ops;
pub mod transaction;
pub mod validation;

use crate::backends::{
    firewalld::FirewalldBackend, resolved::ResolvedBackend, sysctl::SysctlBackend,
    units::SystemdUnitsBackend, SubsystemBackend, SystemPaths,
};
use crate::profile::ProfileLoader;
use crate::signing::SignaturePolicy;
use crate::sys_ops::{LiveSystemOps, SystemOps};
use crate::transaction::TransactionManager;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub profiles_dir: PathBuf,
    pub etc_profiles_dir: PathBuf,
    pub trusted_keys_dir: PathBuf,
    pub vendor_trusted_keys_dir: PathBuf,
    pub signature_policy: SignaturePolicy,
    pub state_dir: PathBuf,
    pub run_root: PathBuf,
    pub etc_root: PathBuf,
    pub dry_run_mode: bool,
    pub enable_watchdog: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            profiles_dir: PathBuf::from("/usr/lib/secure-profiled/profiles"),
            etc_profiles_dir: PathBuf::from("/etc/secure-profiled/profiles"),
            trusted_keys_dir: PathBuf::from("/etc/secure-profiled/trusted-keys.d"),
            vendor_trusted_keys_dir: PathBuf::from("/usr/share/secure-profiled/trusted-keys.d"),
            signature_policy: SignaturePolicy::Off,
            state_dir: PathBuf::from("/var/lib/secure-profiled"),
            run_root: PathBuf::from("/run"),
            etc_root: PathBuf::from("/etc"),
            dry_run_mode: false,
            enable_watchdog: true,
        }
    }
}

pub fn build_loader(cfg: &AppConfig) -> ProfileLoader {
    ProfileLoader::with_signing(
        vec![cfg.etc_profiles_dir.clone(), cfg.profiles_dir.clone()],
        vec![
            cfg.trusted_keys_dir.clone(),
            cfg.vendor_trusted_keys_dir.clone(),
        ],
        cfg.signature_policy,
    )
}

pub fn build_tx_manager(cfg: &AppConfig) -> TransactionManager {
    build_tx_manager_with_ops(cfg, Arc::new(LiveSystemOps))
}

pub fn build_tx_manager_with_ops(
    cfg: &AppConfig,
    ops: Arc<dyn SystemOps>,
) -> TransactionManager {
    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: cfg.dry_run_mode,
        ops,
    };
    let backends: Vec<Box<dyn SubsystemBackend>> = vec![
        Box::new(ResolvedBackend),
        Box::new(FirewalldBackend),
        Box::new(SystemdUnitsBackend),
        Box::new(SysctlBackend),
    ];
    TransactionManager::new(cfg.state_dir.clone(), paths, backends, cfg.enable_watchdog)
}
```

---

## `secure-profiled/src/main.rs`

```rust
use anyhow::Result;
use clap::Parser;
use secure_profiled::backends::{AuditStatus, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::polkit::check_bus_caller_authorized;
use secure_profiled::posture::evaluate_posture_report;
use secure_profiled::profile::ProfileLoader;
use secure_profiled::signing::{generate_keypair, sign_profile_file, SignaturePolicy};
use secure_profiled::transaction::TransactionManager;
use secure_profiled::{build_loader, build_tx_manager, AppConfig};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{error, info, warn};
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{connection, fdo, interface, Connection};

const OBJECT_PATH: &str = "/io/github/namar66/SecureProfile1";

pub const POLKIT_ACTION_APPLY: &str = "io.github.namar66.SecureProfile1.apply";
pub const POLKIT_ACTION_CONFIRM: &str = "io.github.namar66.SecureProfile1.confirm";
pub const POLKIT_ACTION_ROLLBACK: &str = "io.github.namar66.SecureProfile1.rollback";
pub const POLKIT_ACTION_SIGN: &str = "io.github.namar66.SecureProfile1.sign";

#[derive(Parser, Debug)]
#[command(
    name = "secure-profiled",
    version,
    about = "Security profile orchestrator D-Bus daemon (io.github.namar66.SecureProfile1)",
    long_about = "System D-Bus service managing transactional security profiles with Polkit authorization, post-apply connectivity health checks, runtime drift monitoring, and transient systemd rollback timers."
)]
struct Args {
    #[arg(long, default_value = "/usr/lib/secure-profiled/profiles")]
    profiles_dir: PathBuf,

    #[arg(long, default_value = "/etc/secure-profiled/profiles")]
    etc_profiles_dir: PathBuf,

    #[arg(long, default_value = "/etc/secure-profiled/trusted-keys.d")]
    trusted_keys_dir: PathBuf,

    #[arg(long, default_value = "/usr/share/secure-profiled/trusted-keys.d")]
    vendor_trusted_keys_dir: PathBuf,

    #[arg(long, default_value = "off")]
    signature_policy: SignaturePolicy,

    #[arg(long, default_value = "/var/lib/secure-profiled")]
    state_dir: PathBuf,

    #[arg(long, default_value = "/run")]
    run_root: PathBuf,

    #[arg(long, default_value = "/etc")]
    etc_root: PathBuf,

    /// Periodic background drift check interval in seconds (0 disables background monitor)
    #[arg(long, default_value_t = 300)]
    drift_interval_secs: u64,

    #[arg(long)]
    session_bus: bool,
}

struct SecureProfileService {
    conn: Connection,
    session_bus: bool,
    cfg: AppConfig,
    loader: ProfileLoader,
    tx_manager: Arc<Mutex<TransactionManager>>,
    last_drift_fingerprint: Arc<Mutex<Option<String>>>,
}

impl SecureProfileService {
    async fn emit_state_changed(&self) {
        if let Ok(iface_ref) = self
            .conn
            .object_server()
            .interface::<_, Self>(OBJECT_PATH)
            .await
        {
            let emitter = iface_ref.signal_emitter();
            let iface = iface_ref.get().await;
            iface.active_profile_changed(emitter).await.ok();
            iface.pending_transaction_id_changed(emitter).await.ok();
        }
    }

    async fn emit_tx_event(&self, event: &str, profile_name: &str, tx_id: &str) {
        if let Ok(iface_ref) = self
            .conn
            .object_server()
            .interface::<_, Self>(OBJECT_PATH)
            .await
        {
            let emitter = iface_ref.signal_emitter();
            Self::transaction_event(emitter, event, profile_name, tx_id)
                .await
                .ok();
        }
    }

    async fn check_runtime_drift_once(&self) -> Result<()> {
        let (active_name, has_pending) = {
            let mgr = self.tx_manager.lock().await;
            let st = mgr.load_state()?;
            (st.active_profile, st.pending_transaction.is_some())
        };
        // Do not emit drift alerts while an unconfirmed runtime transaction is in progress
        if has_pending {
            return Ok(());
        }
        let Some(active) = active_name else {
            return Ok(());
        };
        let (profile, _, _) = self.loader.load_resolved(&active)?;
        let items = {
            let mgr = self.tx_manager.lock().await;
            mgr.audit(&profile).await?
        };
        let drifted: Vec<_> = items
            .into_iter()
            .filter(|i| i.status == AuditStatus::Drift)
            .collect();

        if drifted.is_empty() {
            let mut prev = self.last_drift_fingerprint.lock().await;
            if prev.is_some() {
                *prev = None;
                self.emit_tx_event("drift_cleared", &active, "").await;
            }
            return Ok(());
        }

        let mut keys: Vec<String> = drifted
            .iter()
            .map(|d| format!("{}:{}={}", d.subsystem, d.key, d.actual))
            .collect();
        keys.sort();
        let fingerprint = format!("{}|{}", active, keys.join(";"));

        let mut prev = self.last_drift_fingerprint.lock().await;
        if prev.as_deref() == Some(fingerprint.as_str()) {
            return Ok(());
        }
        *prev = Some(fingerprint);

        let drift_count = u32::try_from(drifted.len()).unwrap_or(u32::MAX);
        let summary_json = serde_json::to_string(&drifted)?;
        warn!(
            profile = %active,
            drift_count,
            "Runtime configuration drift detected"
        );
        if let Ok(iface_ref) = self
            .conn
            .object_server()
            .interface::<_, Self>(OBJECT_PATH)
            .await
        {
            let emitter = iface_ref.signal_emitter();
            Self::drift_detected(emitter, &active, drift_count, &summary_json)
                .await
                .ok();
        }
        Ok(())
    }
}

#[interface(name = "io.github.namar66.SecureProfile1.Manager")]
impl SecureProfileService {
    #[zbus(property)]
    async fn active_profile(&self) -> String {
        let mgr = self.tx_manager.lock().await;
        mgr.load_state()
            .ok()
            .and_then(|s| s.active_profile)
            .unwrap_or_default()
    }

    #[zbus(property)]
    async fn pending_transaction_id(&self) -> String {
        let mgr = self.tx_manager.lock().await;
        mgr.load_state()
            .ok()
            .and_then(|s| s.pending_transaction)
            .map(|p| p.transaction_id)
            .unwrap_or_default()
    }

    #[zbus(signal)]
    async fn drift_detected(
        emitter: &SignalEmitter<'_>,
        profile_name: &str,
        drift_count: u32,
        drift_items_json: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn transaction_event(
        emitter: &SignalEmitter<'_>,
        event: &str,
        profile_name: &str,
        transaction_id: &str,
    ) -> zbus::Result<()>;

    async fn list_profiles(&self) -> fdo::Result<Vec<String>> {
        self.loader
            .list_profiles()
            .map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn get_capabilities(&self) -> fdo::Result<String> {
        let caps = SystemCapabilities::probe(&self.cfg).await;
        serde_json::to_string_pretty(&caps)
            .map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn get_status(&self) -> fdo::Result<String> {
        let mgr = self.tx_manager.lock().await;
        let mut state = mgr
            .load_state()
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        state.signature_policy = Some(self.cfg.signature_policy);
        serde_json::to_string_pretty(&state).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn get_posture(&self) -> fdo::Result<String> {
        let active_name = {
            let mgr = self.tx_manager.lock().await;
            mgr.load_state()
                .ok()
                .and_then(|s| s.active_profile)
        };
        let active_profile = active_name
            .as_deref()
            .and_then(|name| self.loader.load_resolved(name).ok().map(|(p, _, _)| p));
        let paths = SystemPaths::live(
            self.cfg.state_dir.clone(),
            self.cfg.run_root.clone(),
            self.cfg.etc_root.clone(),
            self.cfg.dry_run_mode,
        );
        let report = evaluate_posture_report(&paths, active_profile.as_ref())
            .await
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        serde_json::to_string_pretty(&report).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn diff(&self, profile_name: String) -> fdo::Result<String> {
        let (profile, _, _) = self
            .loader
            .load_resolved(&profile_name)
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        let mgr = self.tx_manager.lock().await;
        let items = mgr
            .diff(&profile)
            .await
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        serde_json::to_string_pretty(&items).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn audit(&self) -> fdo::Result<String> {
        let mgr = self.tx_manager.lock().await;
        let state = mgr
            .load_state()
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        let Some(active) = state.active_profile else {
            return Err(fdo::Error::Failed("No active profile to audit".to_string()));
        };
        let (profile, _, _) = self
            .loader
            .load_resolved(&active)
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        let items = mgr
            .audit(&profile)
            .await
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        serde_json::to_string_pretty(&items).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn trigger_drift_check(&self) -> fdo::Result<u32> {
        self.check_runtime_drift_once()
            .await
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        let has_drift = self.last_drift_fingerprint.lock().await.is_some();
        Ok(u32::from(has_drift))
    }

    async fn generate_keypair(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        private_key_path: String,
        public_key_path: String,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(&self.conn, sender, POLKIT_ACTION_SIGN, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let priv_p = if private_key_path.is_empty() {
            PathBuf::from("/etc/secure-profiled/signing.key")
        } else {
            PathBuf::from(private_key_path)
        };
        let pub_p = if public_key_path.is_empty() {
            self.cfg.trusted_keys_dir.join("local-admin.pub")
        } else {
            PathBuf::from(public_key_path)
        };
        generate_keypair(&priv_p, &pub_p).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn sign_profile(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_or_path: String,
        private_key_path: String,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(&self.conn, sender, POLKIT_ACTION_SIGN, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }
        let candidate = PathBuf::from(&profile_or_path);
        let toml_path = if candidate.exists() {
            candidate
        } else {
            self.loader
                .find_profile_file_public(&profile_or_path)
                .map_err(|e| fdo::Error::Failed(e.to_string()))?
        };
        let priv_p = if private_key_path.is_empty() {
            PathBuf::from("/etc/secure-profiled/signing.key")
        } else {
            PathBuf::from(private_key_path)
        };
        let sig_path = sign_profile_file(&toml_path, &priv_p)
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        Ok(sig_path.to_string_lossy().to_string())
    }

    async fn apply_profile(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        profile_name: String,
        timeout_secs: u64,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(&self.conn, sender, POLKIT_ACTION_APPLY, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }

        let (profile, canonical_toml, sha256) = self
            .loader
            .load_resolved(&profile_name)
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;

        let timeout_opt = if timeout_secs > 0 {
            Some(timeout_secs)
        } else {
            None
        };

        let result = {
            let mgr = self.tx_manager.lock().await;
            mgr.begin_apply(&profile, &canonical_toml, sha256, timeout_opt)
                .await
        };

        self.emit_state_changed().await;

        let pending = result.map_err(|e| fdo::Error::Failed(e.to_string()))?;
        self.emit_tx_event("applied", &profile_name, &pending.transaction_id)
            .await;
        Ok(pending.transaction_id)
    }

    async fn confirm(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        expected_tx_id: String,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(&self.conn, sender, POLKIT_ACTION_CONFIRM, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }

        let expected = if expected_tx_id.is_empty() {
            None
        } else {
            Some(expected_tx_id.as_str())
        };

        let result = {
            let mgr = self.tx_manager.lock().await;
            mgr.confirm(expected).await
        };

        *self.last_drift_fingerprint.lock().await = None;
        self.emit_state_changed().await;

        let active = result.map_err(|e| fdo::Error::Failed(e.to_string()))?;
        self.emit_tx_event("confirmed", &active, &expected_tx_id)
            .await;
        Ok(active)
    }

    async fn rollback(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        expected_tx_id: String,
    ) -> fdo::Result<String> {
        if !self.session_bus {
            let sender = hdr.sender().map(|s| s.as_str());
            check_bus_caller_authorized(&self.conn, sender, POLKIT_ACTION_ROLLBACK, true)
                .await
                .map_err(|e| fdo::Error::AccessDenied(e.to_string()))?;
        }

        let expected = if expected_tx_id.is_empty() {
            None
        } else {
            Some(expected_tx_id.as_str())
        };

        let result = {
            let mgr = self.tx_manager.lock().await;
            mgr.rollback(expected).await
        };

        *self.last_drift_fingerprint.lock().await = None;
        self.emit_state_changed().await;

        let tx_id = result.map_err(|e| fdo::Error::Failed(e.to_string()))?;
        self.emit_tx_event("rolled_back", "", &tx_id).await;
        Ok(tx_id)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let cfg = AppConfig {
        profiles_dir: args.profiles_dir,
        etc_profiles_dir: args.etc_profiles_dir,
        trusted_keys_dir: args.trusted_keys_dir,
        vendor_trusted_keys_dir: args.vendor_trusted_keys_dir,
        signature_policy: args.signature_policy,
        state_dir: args.state_dir,
        run_root: args.run_root,
        etc_root: args.etc_root,
        dry_run_mode: args.session_bus,
        enable_watchdog: !args.session_bus,
    };

    let capabilities = SystemCapabilities::probe(&cfg).await;
    info!(
        kernel = %capabilities.kernel_release,
        selinux = %capabilities.selinux.status,
        polkit = capabilities.polkit.available,
        firewalld = capabilities.firewalld.available,
        resolved = capabilities.resolved.available,
        sysctl_supported = capabilities.sysctl.supported_keys.len(),
        sysctl_unsupported = capabilities.sysctl.unsupported_keys.len(),
        "Startup preflight probe completed"
    );
    for w in &capabilities.warnings {
        warn!("Preflight: {}", w);
    }

    let loader = build_loader(&cfg);
    let tx_manager = Arc::new(Mutex::new(build_tx_manager(&cfg)));

    {
        let mgr = tx_manager.lock().await;
        match mgr.load_state() {
            Ok(state) => {
                if let Some(pending) = state.pending_transaction {
                    warn!(
                        "Found unconfirmed transaction '{}' on startup, rolling back",
                        pending.transaction_id
                    );
                    if let Err(e) = mgr.rollback(Some(&pending.transaction_id)).await {
                        error!("Startup rollback failed: {}", e);
                    }
                }
            }
            Err(e) => {
                error!("Failed loading state on daemon startup: {}", e);
            }
        }
    }

    let builder = if args.session_bus {
        info!("Starting secure-profiled on D-Bus SESSION bus (dry-run mode)");
        connection::Builder::session()?
    } else {
        info!("Starting secure-profiled on D-Bus SYSTEM bus");
        connection::Builder::system()?
    };

    let conn = builder
        .name("io.github.namar66.SecureProfile1")?
        .build()
        .await?;

    let service = SecureProfileService {
        conn: conn.clone(),
        session_bus: args.session_bus,
        cfg,
        loader,
        tx_manager,
        last_drift_fingerprint: Arc::new(Mutex::new(None)),
    };

    conn.object_server()
        .at(OBJECT_PATH, service)
        .await?;

    if args.drift_interval_secs > 0 {
        let monitor_conn = conn.clone();
        let interval = Duration::from_secs(args.drift_interval_secs);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Ok(iface_ref) = monitor_conn
                    .object_server()
                    .interface::<_, SecureProfileService>(OBJECT_PATH)
                    .await
                {
                    let svc = iface_ref.get().await;
                    if let Err(e) = svc.check_runtime_drift_once().await {
                        warn!("Background drift check failed: {}", e);
                    }
                }
            }
        });
    }

    info!(
        drift_interval_secs = args.drift_interval_secs,
        "Daemon ready and listening on io.github.namar66.SecureProfile1"
    );
    std::future::pending::<()>().await;
    Ok(())
}
```

---

## `secure-profiled/src/polkit.rs`

```rust
use anyhow::{bail, Result};
use std::collections::HashMap;
use tracing::warn;
use zbus::zvariant::Value;
use zbus::{proxy, Connection};

#[proxy(
    interface = "org.freedesktop.PolicyKit1.Authority",
    default_service = "org.freedesktop.PolicyKit1",
    default_path = "/org/freedesktop/PolicyKit1/Authority"
)]
trait PolkitAuthority {
    fn check_authorization(
        &self,
        subject: (&str, HashMap<&str, Value<'_>>),
        action_id: &str,
        details: HashMap<&str, &str>,
        flags: u32,
        cancellation_id: &str,
    ) -> zbus::Result<(bool, bool, HashMap<String, String>)>;
}

/// Fail-closed Polkit authorization check for D-Bus callers.
pub async fn check_bus_caller_authorized(
    conn: &Connection,
    sender: Option<&str>,
    action_id: &str,
    allow_user_interaction: bool,
) -> Result<()> {
    let Some(bus_name) = sender else {
        bail!("D-Bus message missing sender bus name; denying authorization (fail-closed)");
    };

    let proxy = PolkitAuthorityProxy::new(conn).await?;
    let mut subject_details = HashMap::new();
    subject_details.insert("name", Value::from(bus_name));

    let flags = if allow_user_interaction { 1 } else { 0 };
    let (is_authorized, is_challenge, _details) = proxy
        .check_authorization(
            ("system-bus-name", subject_details),
            action_id,
            HashMap::new(),
            flags,
            "",
        )
        .await?;

    if is_authorized {
        Ok(())
    } else {
        warn!(
            "Polkit denied action '{}' for caller '{}' (challenge={})",
            action_id, bus_name, is_challenge
        );
        bail!("Not authorized by Polkit for action '{}'", action_id);
    }
}
```

---

## `secure-profiled/src/posture.rs`

```rust
use crate::backends::SystemPaths;
use crate::profile::{Profile, SysctlRule};
use crate::sys_ops::ListeningPort;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PostureStatus {
    Secured,
    Expected,
    Vulnerable,
    Unsupported,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureItem {
    pub subsystem: String,
    pub key: String,
    pub title: String,
    pub status: PostureStatus,
    pub actual: String,
    pub recommended: String,
    pub active_profile: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureSummary {
    pub secured: usize,
    pub expected: usize,
    pub vulnerable: usize,
    pub unsupported: usize,
    /// Strict score (0-100) measuring proximity to the built-in hardened baseline.
    pub baseline_score: u8,
    /// Effective score (0-100) counting profile-approved trade-offs (`EXPECTED`) as compliant.
    pub profile_score: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureReport {
    pub active_profile: Option<String>,
    pub summary: PostureSummary,
    pub items: Vec<PostureItem>,
}

#[derive(Debug, Clone, Copy)]
enum BaselineRule {
    ExactStr(&'static str),
    MinInt(i64),
    MaxInt(i64),
    InStr(&'static [&'static str]),
}

impl BaselineRule {
    fn display(&self) -> String {
        match self {
            BaselineRule::ExactStr(s) => (*s).to_string(),
            BaselineRule::MinInt(m) => format!(">= {}", m),
            BaselineRule::MaxInt(m) => format!("<= {}", m),
            BaselineRule::InStr(list) => list.join(" or "),
        }
    }

    fn is_secured(&self, actual: &str) -> bool {
        match self {
            BaselineRule::ExactStr(s) => actual == *s,
            BaselineRule::MinInt(m) => actual.parse::<i64>().map(|v| v >= *m).unwrap_or(false),
            BaselineRule::MaxInt(m) => actual.parse::<i64>().map(|v| v <= *m).unwrap_or(false),
            BaselineRule::InStr(list) => list.contains(&actual),
        }
    }
}

struct SecurityControl {
    subsystem: &'static str,
    key: &'static str,
    title: &'static str,
    ideal_rule: BaselineRule,
    risk_description: &'static str,
}

const BASELINE_CONTROLS: &[SecurityControl] = &[
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.kptr_restrict",
        title: "Kernel pointer restriction",
        ideal_rule: BaselineRule::MinInt(2),
        risk_description: "Exposes kernel memory addresses via /proc, aiding kernel exploit payloads.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.dmesg_restrict",
        title: "Kernel ring buffer access restriction",
        ideal_rule: BaselineRule::MinInt(1),
        risk_description: "Unprivileged users can read dmesg logs containing sensitive kernel info and pointers.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.randomize_va_space",
        title: "Address Space Layout Randomization (ASLR)",
        ideal_rule: BaselineRule::ExactStr("2"),
        risk_description: "Full ASLR is disabled; memory corruption exploits become deterministic.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.yama.ptrace_scope",
        title: "Yama ptrace process inspection scope",
        ideal_rule: BaselineRule::MinInt(2),
        risk_description: "Processes can attach ptrace to sibling processes (required by Wine/Proton & anti-cheat).",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.unprivileged_bpf_disabled",
        title: "Unprivileged eBPF restriction",
        ideal_rule: BaselineRule::MinInt(1),
        risk_description: "Unprivileged users can load eBPF programs, increasing kernel attack surface.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.kexec_load_disabled",
        title: "Live kernel replacement (kexec) lock",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "Root can load an unsigned replacement kernel at runtime without rebooting.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "kernel.sysrq",
        title: "Magic SysRq key restriction",
        ideal_rule: BaselineRule::MaxInt(0),
        risk_description: "Physical or console SysRq combinations can dump memory, kill tasks, or reboot.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "user.max_user_namespaces",
        title: "Unprivileged user namespaces limit",
        ideal_rule: BaselineRule::MaxInt(0),
        risk_description: "User namespaces expand kernel attack surface (required by rootless containers/Steam).",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.core.bpf_jit_harden",
        title: "eBPF JIT compiler hardening",
        ideal_rule: BaselineRule::MinInt(2),
        risk_description: "BPF JIT constants are not blinded against JIT-spraying attacks.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.conf.all.rp_filter",
        title: "IPv4 Reverse Path Filtering (strict)",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "Loose/disabled rp_filter allows asymmetric routing or weaker IP spoofing protection.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.conf.all.accept_redirects",
        title: "IPv4 ICMP redirect rejection",
        ideal_rule: BaselineRule::ExactStr("0"),
        risk_description: "System accepts ICMP redirects, allowing on-path routing table manipulation.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv6.conf.all.accept_redirects",
        title: "IPv6 ICMP redirect rejection",
        ideal_rule: BaselineRule::ExactStr("0"),
        risk_description: "System accepts IPv6 ICMP redirects, allowing on-path routing manipulation.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.tcp_syncookies",
        title: "TCP SYN flood protection",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "TCP SYN cookies are disabled, leaving sockets vulnerable to SYN flood exhaustion.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.conf.all.accept_source_route",
        title: "IPv4 source-routed packet rejection (CIS 3.3.1)",
        ideal_rule: BaselineRule::ExactStr("0"),
        risk_description: "Source-routed IPv4 packets can bypass perimeter routing controls.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.conf.all.send_redirects",
        title: "IPv4 ICMP redirect sending disabled (CIS 3.2.2)",
        ideal_rule: BaselineRule::ExactStr("0"),
        risk_description: "Host can emit ICMP redirects, leaking routing topology or aiding MITM.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.conf.all.log_martians",
        title: "Log suspicious martian packets (CIS 3.3.4)",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "Packets with impossible/spoofed source addresses are silently dropped without logging.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.icmp_echo_ignore_broadcasts",
        title: "Ignore broadcast ICMP echo requests (CIS 3.3.5)",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "System responds to broadcast pings, enabling Smurf amplification attacks.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv4.icmp_ignore_bogus_error_responses",
        title: "Ignore bogus ICMP error responses (CIS 3.3.6)",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "Malformed ICMP error frames can pollute logs or disrupt connections.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "net.ipv6.conf.all.accept_ra",
        title: "IPv6 Router Advertisement acceptance (CIS 3.3.9)",
        ideal_rule: BaselineRule::ExactStr("0"),
        risk_description: "Rogue IPv6 Router Advertisements can inject routes on static servers (needed on dynamic desktop LANs).",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "fs.protected_symlinks",
        title: "Protected symlinks in sticky directories",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "Vulnerable to TOCTOU symlink following attacks in world-writable directories.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "fs.protected_hardlinks",
        title: "Protected hardlinks ownership check",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "Users can create hardlinks to files they do not own, risking privilege escalation.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "fs.protected_fifos",
        title: "Protected FIFOs in sticky directories",
        ideal_rule: BaselineRule::MinInt(2),
        risk_description: "Programs writing to world-writable directories may accidentally write to attacker FIFOs.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "fs.protected_regular",
        title: "Protected regular files in sticky directories",
        ideal_rule: BaselineRule::MinInt(2),
        risk_description: "Programs opening files with O_CREAT in sticky directories face spoofing risks.",
    },
    SecurityControl {
        subsystem: "sysctl",
        key: "fs.suid_dumpable",
        title: "SUID binary core dump restriction",
        ideal_rule: BaselineRule::ExactStr("0"),
        risk_description: "Privileged/SUID processes may write core dumps containing sensitive memory.",
    },
    SecurityControl {
        subsystem: "resolved",
        key: "DNSSEC",
        title: "DNSSEC cryptographic validation",
        ideal_rule: BaselineRule::ExactStr("yes"),
        risk_description: "Unsigned or downgraded DNS responses are accepted without cryptographic verification.",
    },
    SecurityControl {
        subsystem: "resolved",
        key: "DNSOverTLS",
        title: "Encrypted DNS transport (DNS-over-TLS)",
        ideal_rule: BaselineRule::ExactStr("yes"),
        risk_description: "DNS queries may fall back to plaintext UDP/TCP, exposing queries to network observers.",
    },
    SecurityControl {
        subsystem: "resolved",
        key: "LLMNR",
        title: "Link-Local Multicast Name Resolution (LLMNR)",
        ideal_rule: BaselineRule::ExactStr("no"),
        risk_description: "LLMNR responder/client enabled, exposing host to local network name poisoning.",
    },
    SecurityControl {
        subsystem: "resolved",
        key: "MulticastDNS",
        title: "Multicast DNS (mDNS)",
        ideal_rule: BaselineRule::ExactStr("no"),
        risk_description: "mDNS enabled on local network interfaces (needed for local discovery/Chromecast/Printers).",
    },
    SecurityControl {
        subsystem: "firewalld",
        key: "default_zone",
        title: "Default firewall zone restrictiveness",
        ideal_rule: BaselineRule::InStr(&["drop", "block"]),
        risk_description: "Permissive default firewall zone exposes host services on untrusted networks.",
    },
    SecurityControl {
        subsystem: "selinux",
        key: "enforce",
        title: "SELinux Mandatory Access Control",
        ideal_rule: BaselineRule::ExactStr("1"),
        risk_description: "SELinux is permissive or disabled; mandatory confinement is not enforced.",
    },
];

pub async fn evaluate_posture(
    paths: &SystemPaths,
    active_profile: Option<&Profile>,
) -> Result<Vec<PostureItem>> {
    Ok(evaluate_posture_report(paths, active_profile).await?.items)
}

pub async fn evaluate_posture_report(
    paths: &SystemPaths,
    active_profile: Option<&Profile>,
) -> Result<PostureReport> {
    let resolved_map = read_resolved_effective(paths).await;
    let fw_zone = read_firewall_zone(paths).await;
    let fw_runtime_svcs = if let Some(ref z) = fw_zone {
        paths
            .ops
            .firewalld_runtime_services(z)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let profile_name = active_profile.map(|p| p.meta.name.clone());

    let mut report = Vec::with_capacity(BASELINE_CONTROLS.len() + 8);

    for ctrl in BASELINE_CONTROLS {
        let actual_opt = match ctrl.subsystem {
            "sysctl" => paths.ops.read_proc_sys(ctrl.key),
            "resolved" => resolved_map
                .get(ctrl.key)
                .cloned()
                .or_else(|| Some("<distro-default>".to_string())),
            "firewalld" => fw_zone.clone(),
            "selinux" => read_selinux_enforce(),
            _ => None,
        };

        let Some(actual) = actual_opt else {
            report.push(PostureItem {
                subsystem: ctrl.subsystem.to_string(),
                key: ctrl.key.to_string(),
                title: ctrl.title.to_string(),
                status: PostureStatus::Unsupported,
                actual: "<not available>".to_string(),
                recommended: ctrl.ideal_rule.display(),
                active_profile: profile_name.clone(),
                detail: "Parameter or subsystem is not exposed on this host.".to_string(),
            });
            continue;
        };

        if ctrl.ideal_rule.is_secured(&actual) {
            report.push(PostureItem {
                subsystem: ctrl.subsystem.to_string(),
                key: ctrl.key.to_string(),
                title: ctrl.title.to_string(),
                status: PostureStatus::Secured,
                actual,
                recommended: ctrl.ideal_rule.display(),
                active_profile: profile_name.clone(),
                detail: "Meets strict security baseline.".to_string(),
            });
            continue;
        }

        if let Some(prof) = active_profile {
            if is_expected_by_profile(prof, ctrl.subsystem, ctrl.key, &actual) {
                let rationale = lookup_rationale(prof, ctrl.subsystem, ctrl.key).unwrap_or_else(|| {
                    format!(
                        "Intentionally configured by active profile '{}' ({}).",
                        prof.meta.name, ctrl.risk_description
                    )
                });
                report.push(PostureItem {
                    subsystem: ctrl.subsystem.to_string(),
                    key: ctrl.key.to_string(),
                    title: ctrl.title.to_string(),
                    status: PostureStatus::Expected,
                    actual,
                    recommended: ctrl.ideal_rule.display(),
                    active_profile: profile_name.clone(),
                    detail: rationale,
                });
                continue;
            }
        }

        report.push(PostureItem {
            subsystem: ctrl.subsystem.to_string(),
            key: ctrl.key.to_string(),
            title: ctrl.title.to_string(),
            status: PostureStatus::Vulnerable,
            actual,
            recommended: ctrl.ideal_rule.display(),
            active_profile: profile_name.clone(),
            detail: ctrl.risk_description.to_string(),
        });
    }

    if !paths.dry_run_mode {
        let listeners = paths.ops.listening_ports().await;
        report.extend(evaluate_listening_ports(
            &listeners,
            active_profile,
            fw_zone.as_deref(),
            &fw_runtime_svcs,
        ));
    }

    let summary = compute_summary(&report);
    Ok(PostureReport {
        active_profile: profile_name,
        summary,
        items: report,
    })
}

fn well_known_firewalld_service(protocol: &str, port: u16) -> Option<&'static str> {
    match (protocol, port) {
        ("tcp", 22) => Some("ssh"),
        ("tcp", 53) | ("udp", 53) => Some("dns"),
        ("udp", 67) | ("udp", 68) => Some("dhcp"),
        ("tcp", 80) => Some("http"),
        ("tcp", 443) => Some("https"),
        ("tcp", 631) | ("udp", 631) => Some("ipp"),
        ("tcp", 1716) | ("udp", 1716) => Some("kdeconnect"),
        ("udp", 5353) => Some("mdns"),
        ("tcp", 9090) => Some("cockpit"),
        ("tcp", 27036) | ("udp", 27036) | ("udp", 27031) => Some("steam-streaming"),
        _ => None,
    }
}

fn evaluate_listening_ports(
    listeners: &[ListeningPort],
    active_profile: Option<&Profile>,
    fw_zone: Option<&str>,
    fw_runtime_svcs: &[String],
) -> Vec<PostureItem> {
    #[derive(Default)]
    struct PortGroup {
        addrs: BTreeSet<String>,
        procs: BTreeSet<String>,
    }

    // Key: (protocol, port, is_loopback)
    let mut grouped: BTreeMap<(String, u16, bool), PortGroup> = BTreeMap::new();
    for l in listeners {
        let entry = grouped
            .entry((l.protocol.clone(), l.port, l.is_loopback))
            .or_default();
        entry.addrs.insert(l.bind_addr.clone());
        if let Some(p) = &l.process {
            entry.procs.insert(p.clone());
        }
    }

    let profile_name = active_profile.map(|p| p.meta.name.clone());
    let mut items = Vec::with_capacity(grouped.len());

    for ((proto, port, is_loopback), grp) in grouped {
        let addr_list = grp.addrs.into_iter().collect::<Vec<_>>().join(", ");
        let proc_suffix = if grp.procs.is_empty() {
            String::new()
        } else {
            format!(
                " [{}]",
                grp.procs.into_iter().collect::<Vec<_>>().join(", ")
            )
        };
        let actual = format!("listening ({}){}", addr_list, proc_suffix);
        let key = format!("{}/{}", proto, port);

        if is_loopback {
            items.push(PostureItem {
                subsystem: "ports".to_string(),
                key,
                title: format!("Local socket {}/{}", proto, port),
                status: PostureStatus::Secured,
                actual,
                recommended: "loopback-only or closed".to_string(),
                active_profile: profile_name.clone(),
                detail: "Bound exclusively to loopback interface; unreachable from external networks."
                    .to_string(),
            });
            continue;
        }

        let mapped_svc = well_known_firewalld_service(&proto, port);
        if let Some(prof) = active_profile {
            let mdns_allowed_by_resolved = mapped_svc == Some("mdns")
                && matches!(
                    prof.network.resolved.multicast_dns.as_deref(),
                    Some("yes" | "resolve")
                );
            let zone_matches_profile = fw_zone.is_some()
                && prof.network.firewall.default_zone.as_deref() == fw_zone;
            let allowed_by_zone_default = zone_matches_profile
                && mapped_svc.is_some_and(|svc| fw_runtime_svcs.iter().any(|s| s == svc));
            let allowed_by_profile = mdns_allowed_by_resolved
                || allowed_by_zone_default
                || mapped_svc.is_some_and(|svc| {
                    prof.network.firewall.open_services.iter().any(|s| s == svc)
                        || (svc == "ssh" && prof.network.firewall.preserve_ssh)
                        || (svc == "cockpit" && prof.network.firewall.preserve_cockpit)
                });
            if allowed_by_profile {
                let svc_name = mapped_svc.unwrap_or("service");
                let rationale = lookup_rationale(prof, "ports", &key)
                    .or_else(|| lookup_rationale(prof, "firewalld", svc_name))
                    .unwrap_or_else(|| {
                        format!(
                            "Permitted by active profile '{}' (service '{}' in zone '{}').",
                            prof.meta.name,
                            svc_name,
                            fw_zone.unwrap_or("default")
                        )
                    });
                items.push(PostureItem {
                    subsystem: "ports".to_string(),
                    key,
                    title: format!("Network listener {}/{}", proto, port),
                    status: PostureStatus::Expected,
                    actual,
                    recommended: "loopback-only or closed".to_string(),
                    active_profile: profile_name.clone(),
                    detail: rationale,
                });
                continue;
            }
        }

        let fw_note = match (fw_zone, mapped_svc) {
            (Some(z @ ("drop" | "block")), Some(svc)) if !fw_runtime_svcs.iter().any(|s| s == svc) => {
                format!(
                    "Exposed on non-loopback address (blocked externally by firewalld zone '{}', but binds all interfaces).",
                    z
                )
            }
            (Some(z @ ("drop" | "block")), None) => {
                format!(
                    "Exposed on non-loopback address (blocked externally by firewalld zone '{}', consider binding to 127.0.0.1).",
                    z
                )
            }
            (Some(z), _) => {
                format!(
                    "Exposed on non-loopback address while firewalld default zone is '{}'.",
                    z
                )
            }
            (None, _) => {
                "Exposed on non-loopback address with no active firewalld filtering detected."
                    .to_string()
            }
        };

        items.push(PostureItem {
            subsystem: "ports".to_string(),
            key,
            title: format!("Network listener {}/{}", proto, port),
            status: PostureStatus::Vulnerable,
            actual,
            recommended: "loopback-only or closed".to_string(),
            active_profile: profile_name.clone(),
            detail: fw_note,
        });
    }

    items
}

fn item_weight(item: &PostureItem) -> u32 {
    match (item.subsystem.as_str(), item.key.as_str()) {
        ("firewalld", _) | ("selinux", _) | ("ports", _) => 3,
        (
            "sysctl",
            "kernel.kptr_restrict"
            | "kernel.randomize_va_space"
            | "kernel.kexec_load_disabled"
            | "kernel.unprivileged_bpf_disabled",
        )
        | ("resolved", "DNSSEC" | "DNSOverTLS") => 2,
        _ => 1,
    }
}

fn compute_summary(items: &[PostureItem]) -> PostureSummary {
    let mut secured = 0usize;
    let mut expected = 0usize;
    let mut vulnerable = 0usize;
    let mut unsupported = 0usize;

    let mut total_weight = 0u32;
    let mut secured_weight = 0u32;
    let mut expected_weight = 0u32;

    for item in items {
        let w = item_weight(item);
        match item.status {
            PostureStatus::Secured => {
                secured += 1;
                total_weight += w;
                secured_weight += w;
            }
            PostureStatus::Expected => {
                expected += 1;
                total_weight += w;
                expected_weight += w;
            }
            PostureStatus::Vulnerable => {
                vulnerable += 1;
                total_weight += w;
            }
            PostureStatus::Unsupported => {
                unsupported += 1;
            }
        }
    }

    let (baseline_score, profile_score) = if total_weight == 0 {
        (100, 100)
    } else {
        let b = u8::try_from(
            (u64::from(secured_weight) * 100 + u64::from(total_weight) / 2)
                / u64::from(total_weight),
        )
        .unwrap_or(100);
        let p = u8::try_from(
            (u64::from(secured_weight + expected_weight) * 100 + u64::from(total_weight) / 2)
                / u64::from(total_weight),
        )
        .unwrap_or(100);
        (b, p)
    };

    PostureSummary {
        secured,
        expected,
        vulnerable,
        unsupported,
        baseline_score,
        profile_score,
    }
}

fn is_expected_by_profile(profile: &Profile, subsystem: &str, key: &str, actual: &str) -> bool {
    match subsystem {
        "sysctl" => profile
            .kernel
            .sysctl
            .get(key)
            .map(|rule: &SysctlRule| rule.is_compliant(actual))
            .unwrap_or(false),
        "resolved" => {
            let expected = match key {
                "DNSSEC" => profile.network.resolved.dnssec.as_deref(),
                "DNSOverTLS" => profile.network.resolved.dns_over_tls.as_deref(),
                "LLMNR" => profile.network.resolved.llmnr.as_deref(),
                "MulticastDNS" => profile.network.resolved.multicast_dns.as_deref(),
                _ => None,
            };
            expected.map(|e| e == actual).unwrap_or(false)
        }
        "firewalld" if key == "default_zone" => profile
            .network
            .firewall
            .default_zone
            .as_deref()
            .map(|z| z == actual)
            .unwrap_or(false),
        _ => false,
    }
}

fn lookup_rationale(profile: &Profile, subsystem: &str, key: &str) -> Option<String> {
    profile
        .rationale
        .get(key)
        .or_else(|| profile.rationale.get(&format!("{}.{}", subsystem, key)))
        .cloned()
}

fn read_selinux_enforce() -> Option<String> {
    let p = Path::new("/sys/fs/selinux/enforce");
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

fn parse_resolved_file(path: &Path, map: &mut HashMap<String, String>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if matches!(key, "DNSSEC" | "DNSOverTLS" | "LLMNR" | "MulticastDNS") {
                map.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
}

fn parse_resolved_dropin_dir(dir: &Path, map: &mut HashMap<String, String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("conf"))
        .collect();
    files.sort();
    for f in files {
        parse_resolved_file(&f, map);
    }
}

fn read_resolved_config_hierarchy(paths: &SystemPaths) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if !paths.dry_run_mode {
        parse_resolved_dropin_dir(Path::new("/usr/lib/systemd/resolved.conf.d"), &mut map);
    }
    parse_resolved_file(&paths.etc_root.join("systemd/resolved.conf"), &mut map);
    parse_resolved_dropin_dir(&paths.etc_root.join("systemd/resolved.conf.d"), &mut map);
    parse_resolved_dropin_dir(&paths.run_root.join("systemd/resolved.conf.d"), &mut map);
    map
}

async fn read_resolved_effective(paths: &SystemPaths) -> HashMap<String, String> {
    let mut map = read_resolved_config_hierarchy(paths);
    if paths.dry_run_mode {
        return map;
    }
    for (k, v) in paths.ops.resolved_live_properties().await {
        if !v.trim().is_empty() {
            map.insert(k, v.trim().to_string());
        }
    }
    map
}

async fn read_firewall_zone(paths: &SystemPaths) -> Option<String> {
    if paths.dry_run_mode {
        return None;
    }
    paths
        .ops
        .firewalld_default_zone()
        .await
        .ok()
        .map(|z| z.trim().to_string())
}
```

---

## `secure-profiled/src/profile.rs`

```rust
use crate::signing::{enforce_policy_on_loaded, SignaturePolicy, VerificationReport};
use crate::validation::validate_profile;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub meta: MetaConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub kernel: KernelConfig,
    #[serde(default)]
    pub services: ServicesConfig,
    #[serde(default)]
    pub checks: HealthChecksConfig,
    #[serde(default)]
    pub rationale: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct MetaConfig {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub inherits: Option<String>,
    #[serde(default = "default_rollback_timeout")]
    pub rollback_timeout: u64,
    #[serde(default)]
    pub check_selinux_enforcing: bool,
}

fn default_rollback_timeout() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    #[serde(default)]
    pub firewall: FirewallConfig,
    #[serde(default)]
    pub resolved: ResolvedConfig,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default_zone: Option<String>,
    #[serde(default)]
    pub open_services: Vec<String>,
    /// Keep `ssh` allowed in the active zone when sshd/ssh is active or a remote SSH session is detected.
    #[serde(default = "default_true")]
    pub preserve_ssh: bool,
    /// Keep `cockpit` allowed in the active zone when cockpit.socket/service is active or listening.
    #[serde(default = "default_true")]
    pub preserve_cockpit: bool,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            required: false,
            default_zone: None,
            open_services: Vec::new(),
            preserve_ssh: true,
            preserve_cockpit: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ResolvedConfig {
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub dnssec: Option<String>,
    #[serde(default)]
    pub dns_over_tls: Option<String>,
    #[serde(default)]
    pub llmnr: Option<String>,
    #[serde(default)]
    pub multicast_dns: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum SysctlRule {
    ExactInt(i64),
    ExactBool(bool),
    ExactStr(String),
    Min { min: i64 },
    Max { max: i64 },
    /// Any listed value is compliant; the first one is written when a change is needed.
    OneOf { one_of: Vec<i64> },
}

impl SysctlRule {
    pub fn target_string(&self) -> String {
        match self {
            SysctlRule::ExactInt(i) => i.to_string(),
            SysctlRule::ExactBool(b) => if *b { "1" } else { "0" }.to_string(),
            SysctlRule::ExactStr(s) => s.clone(),
            SysctlRule::Min { min } => min.to_string(),
            SysctlRule::Max { max } => max.to_string(),
            SysctlRule::OneOf { one_of } => {
                one_of.first().map(|v| v.to_string()).unwrap_or_default()
            }
        }
    }

    pub fn display_expected(&self) -> String {
        match self {
            SysctlRule::Min { min } => format!(">= {}", min),
            SysctlRule::Max { max } => format!("<= {}", max),
            SysctlRule::OneOf { one_of } => format!(
                "one of [{}]",
                one_of
                    .iter()
                    .map(|v| v.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            other => other.target_string(),
        }
    }

    pub fn is_compliant(&self, actual: &str) -> bool {
        match self {
            SysctlRule::Min { min } => actual.parse::<i64>().map(|v| v >= *min).unwrap_or(false),
            SysctlRule::Max { max } => actual.parse::<i64>().map(|v| v <= *max).unwrap_or(false),
            SysctlRule::OneOf { one_of } => actual
                .parse::<i64>()
                .map(|v| one_of.contains(&v))
                .unwrap_or(false),
            other => actual == other.target_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct KernelConfig {
    #[serde(default)]
    pub sysctl: BTreeMap<String, SysctlRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ServicesConfig {
    #[serde(default)]
    pub hardening: ServiceHardeningConfig,
    #[serde(default)]
    pub overrides: BTreeMap<String, BTreeMap<String, toml::Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ServiceHardeningConfig {
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub targets_remove: Vec<String>,
    #[serde(default)]
    pub directives: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct HealthChecksConfig {
    #[serde(default)]
    pub verify_default_route: bool,
    #[serde(default)]
    pub verify_dns_host: Option<String>,
}

pub struct ProfileLoader {
    search_dirs: Vec<PathBuf>,
    trusted_key_dirs: Vec<PathBuf>,
    signature_policy: SignaturePolicy,
}

impl ProfileLoader {
    pub fn new(search_dirs: Vec<PathBuf>) -> Self {
        Self {
            search_dirs,
            trusted_key_dirs: Vec::new(),
            signature_policy: SignaturePolicy::Off,
        }
    }

    pub fn with_signing(
        search_dirs: Vec<PathBuf>,
        trusted_key_dirs: Vec<PathBuf>,
        signature_policy: SignaturePolicy,
    ) -> Self {
        Self {
            search_dirs,
            trusted_key_dirs,
            signature_policy,
        }
    }

    pub fn find_profile_file_public(&self, name: &str) -> Result<PathBuf> {
        Self::validate_profile_name(name)?;
        self.find_profile_file(name)
    }

    pub fn verify_profile_signatures(&self, name: &str) -> Result<VerificationReport> {
        Self::validate_profile_name(name)?;
        let mut visited = Vec::new();
        let mut loaded_files = Vec::new();
        let _ = self.load_ast_recursive(name, &mut visited, &mut loaded_files)?;
        for dir in self.search_dirs.iter().rev() {
            let override_dir = dir.join("overrides.d").join(format!("{}.d", name));
            if override_dir.is_dir() {
                let mut dropins: Vec<_> = fs::read_dir(&override_dir)?
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
                    .collect();
                dropins.sort();
                for dropin in dropins {
                    let bytes = fs::read(&dropin)
                        .with_context(|| format!("Failed to read override {}", dropin.display()))?;
                    loaded_files.push((dropin, bytes));
                }
            }
        }
        enforce_policy_on_loaded(
            name,
            &loaded_files,
            SignaturePolicy::Enforce,
            &self.trusted_key_dirs,
        )
    }

    pub fn validate_profile_name(name: &str) -> Result<()> {
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            bail!(
                "Invalid profile name '{}': only [a-zA-Z0-9_-] characters are allowed",
                name
            );
        }
        Ok(())
    }

    pub fn list_profiles(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for dir in &self.search_dirs {
            if !dir.exists() {
                continue;
            }
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        if Self::validate_profile_name(stem).is_ok()
                            && !names.contains(&stem.to_string())
                        {
                            names.push(stem.to_string());
                        }
                    }
                }
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn load_resolved(&self, name: &str) -> Result<(Profile, String, String)> {
        Self::validate_profile_name(name)?;
        let mut visited = Vec::new();
        let mut loaded_files = Vec::new();
        let mut merged_value = self.load_ast_recursive(name, &mut visited, &mut loaded_files)?;

        for dir in self.search_dirs.iter().rev() {
            let override_dir = dir.join("overrides.d").join(format!("{}.d", name));
            if override_dir.is_dir() {
                let mut dropins: Vec<_> = fs::read_dir(&override_dir)?
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
                    .collect();
                dropins.sort();
                for dropin in dropins {
                    let bytes = fs::read(&dropin)?;
                    let raw = std::str::from_utf8(&bytes).with_context(|| {
                        format!("Override {} is not valid UTF-8", dropin.display())
                    })?;
                    let dropin_val: toml::Value = toml::from_str(raw)
                        .with_context(|| format!("Failed parsing override {}", dropin.display()))?;
                    loaded_files.push((dropin, bytes));
                    merge_toml_ast(&mut merged_value, dropin_val);
                }
            }
        }

        enforce_policy_on_loaded(
            name,
            &loaded_files,
            self.signature_policy,
            &self.trusted_key_dirs,
        )?;

        let mut profile: Profile = merged_value
            .try_into()
            .with_context(|| format!("Failed to deserialize merged profile '{}'", name))?;

        if profile.meta.name != name {
            bail!(
                "Profile file '{}.toml' declares meta.name = '{}'; they must match",
                name,
                profile.meta.name
            );
        }

        if !profile.services.hardening.targets_remove.is_empty() {
            let remove_set = &profile.services.hardening.targets_remove;
            profile
                .services
                .hardening
                .targets
                .retain(|t| !remove_set.contains(t));
            profile.services.hardening.targets_remove.clear();
        }

        validate_profile(&profile)?;

        let canonical_toml = toml::to_string(&profile)?;
        let mut hasher = Sha256::new();
        hasher.update(canonical_toml.as_bytes());
        let sha256_hex = format!("{:x}", hasher.finalize());

        Ok((profile, canonical_toml, sha256_hex))
    }

    fn load_ast_recursive(
        &self,
        name: &str,
        visited: &mut Vec<String>,
        loaded_files: &mut Vec<(PathBuf, Vec<u8>)>,
    ) -> Result<toml::Value> {
        Self::validate_profile_name(name)?;
        if visited.contains(&name.to_string()) {
            bail!("Cyclic profile inheritance detected involving '{}'", name);
        }
        visited.push(name.to_string());

        let path = self.find_profile_file(name)?;
        // Read once: the bytes that get parsed are the very bytes whose signature is verified.
        let bytes = fs::read(&path)
            .with_context(|| format!("Failed to read profile at {}", path.display()))?;
        let raw = std::str::from_utf8(&bytes)
            .with_context(|| format!("Profile {} is not valid UTF-8", path.display()))?;
        let child_val: toml::Value = toml::from_str(raw)
            .with_context(|| format!("Failed to parse TOML in {}", path.display()))?;
        loaded_files.push((path, bytes));

        let parent_name = child_val
            .get("meta")
            .and_then(|m| m.get("inherits"))
            .and_then(|i| i.as_str())
            .map(|s| s.to_string());

        if let Some(parent) = parent_name {
            let mut base_val = self.load_ast_recursive(&parent, visited, loaded_files)?;
            merge_toml_ast(&mut base_val, child_val);
            Ok(base_val)
        } else {
            Ok(child_val)
        }
    }

    fn find_profile_file(&self, name: &str) -> Result<PathBuf> {
        let filename = format!("{}.toml", name);
        for dir in &self.search_dirs {
            let candidate = dir.join(&filename);
            if candidate.exists() {
                return Ok(candidate);
            }
        }
        bail!("Profile '{}' not found in search directories", name);
    }
}

fn merge_toml_ast(base: &mut toml::Value, child: toml::Value) {
    match (base, child) {
        (toml::Value::Table(base_map), toml::Value::Table(child_map)) => {
            for (k, v) in child_map {
                if k == "sysctl" {
                    if let (Some(toml::Value::Table(b_sysctl)), toml::Value::Table(c_sysctl)) =
                        (base_map.get_mut(&k), &v)
                    {
                        for (sk, sv) in c_sysctl {
                            b_sysctl.insert(sk.clone(), sv.clone());
                        }
                        continue;
                    }
                }
                if let Some(existing) = base_map.get_mut(&k) {
                    if k == "targets" {
                        if let (toml::Value::Array(b_arr), toml::Value::Array(c_arr)) =
                            (&mut *existing, &v)
                        {
                            for item in c_arr {
                                if !b_arr.contains(item) {
                                    b_arr.push(item.clone());
                                }
                            }
                            continue;
                        }
                    }
                    merge_toml_ast(existing, v);
                } else {
                    base_map.insert(k, v);
                }
            }
        }
        (b, c) => *b = c,
    }
}

pub fn unit_file_exists(unit: &str, etc_root: &Path) -> bool {
    let search_bases = [
        etc_root.join("systemd/system"),
        PathBuf::from("/usr/lib/systemd/system"),
        PathBuf::from("/lib/systemd/system"),
    ];
    search_bases.iter().any(|b| b.join(unit).exists())
}

pub fn resolve_installed_units(target: &str, etc_root: &Path, check_host_units: bool) -> Vec<String> {
    let candidates: Vec<String> = if target.starts_with('@') {
        let list: &[&str] = match target {
            "@ssh-server" => &["sshd.service", "ssh.service"],
            "@web-server" => &["nginx.service", "httpd.service", "apache2.service"],
            "@time-sync" => &["chronyd.service", "systemd-timesyncd.service"],
            _ => return Vec::new(),
        };
        list.iter().map(|s| (*s).to_string()).collect()
    } else {
        vec![target.to_string()]
    };

    if !check_host_units {
        return candidates;
    }

    candidates
        .into_iter()
        .filter(|u| unit_file_exists(u, etc_root))
        .collect()
}
```

---

## `secure-profiled/src/signing.rs`

```rust
use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tracing::warn;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SignaturePolicy {
    /// Do not check detached `.sig` files (default for local development).
    #[default]
    Off,
    /// Verify `.sig` if present and log warnings on unsigned/invalid profiles without blocking.
    Warn,
    /// Fail closed unless the profile (and every parent in its inheritance chain + override drop-ins)
    /// has a valid Ed25519 `.sig` signed by a key in `trusted_key_dirs`.
    Enforce,
}

impl std::str::FromStr for SignaturePolicy {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Ok(SignaturePolicy::Off),
            "warn" | "permissive" => Ok(SignaturePolicy::Warn),
            "enforce" | "strict" => Ok(SignaturePolicy::Enforce),
            other => bail!(
                "Invalid signature policy '{}': expected 'off', 'warn', or 'enforce'",
                other
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetachedSignature {
    pub version: u32,
    pub algorithm: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub file_sha256: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone)]
pub struct TrustedKey {
    pub key_id: String,
    pub source_file: PathBuf,
    pub verifying_key: VerifyingKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    pub profile: String,
    pub verified: bool,
    pub checked_files: Vec<String>,
    pub key_ids: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn sig_path_for(toml_path: &Path) -> PathBuf {
    let mut os = toml_path.as_os_str().to_os_string();
    os.push(".sig");
    PathBuf::from(os)
}

pub fn key_fingerprint(vk: &VerifyingKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(vk.as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    hex[..16].to_string()
}

/// Generates an Ed25519 keypair. Refuses to overwrite existing files (replacing the only trusted
/// public key would invalidate every existing signature) and creates the private key atomically
/// with mode 0600, so it is never readable by other users, even briefly.
pub fn generate_keypair(priv_out: &Path, pub_out: &Path) -> Result<String> {
    for path in [priv_out, pub_out] {
        if fs::symlink_metadata(path).is_ok() {
            bail!(
                "{} already exists; refusing to overwrite an existing key (remove it first to rotate keys)",
                path.display()
            );
        }
    }
    if let Some(parent) = priv_out.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = pub_out.parent() {
        fs::create_dir_all(parent)?;
    }
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let fp = key_fingerprint(&verifying_key);

    let priv_hex = encode_hex(&signing_key.to_bytes());
    let pub_content = format!(
        "# secure-profiled Ed25519 trusted public key (key_id: {})\n{}\n",
        fp,
        encode_hex(verifying_key.as_bytes())
    );

    let mut priv_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(priv_out)
        .with_context(|| format!("Failed creating private key {}", priv_out.display()))?;
    priv_file
        .write_all(format!("{}\n", priv_hex).as_bytes())
        .and_then(|()| priv_file.sync_all())
        .with_context(|| format!("Failed writing private key to {}", priv_out.display()))?;

    let pub_result = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(pub_out)
        .and_then(|mut f| f.write_all(pub_content.as_bytes()).and_then(|()| f.sync_all()));
    if let Err(e) = pub_result {
        fs::remove_file(priv_out).ok();
        return Err(e).with_context(|| format!("Failed writing public key to {}", pub_out.display()));
    }

    Ok(fp)
}

pub fn load_signing_key(priv_path: &Path) -> Result<SigningKey> {
    let mode = fs::metadata(priv_path)
        .with_context(|| format!("Failed reading signing key {}", priv_path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        bail!(
            "Signing key {} has permissions {:04o}; it must not be accessible by group or others (chmod 600)",
            priv_path.display(),
            mode & 0o7777
        );
    }
    let raw = fs::read_to_string(priv_path)
        .with_context(|| format!("Failed reading signing key {}", priv_path.display()))?;
    let hex_str = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| anyhow::anyhow!("Empty private key file {}", priv_path.display()))?;
    let bytes = decode_hex(hex_str)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 private key must be exactly 32 bytes (64 hex chars)"))?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn load_trusted_keys(dirs: &[PathBuf]) -> Result<Vec<TrustedKey>> {
    let mut keys = Vec::new();
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        let mut entries: Vec<_> = fs::read_dir(dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("pub"))
            .collect();
        entries.sort();
        for path in entries {
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("Failed reading public key {}", path.display()))?;
            let Some(hex_str) = raw
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'))
            else {
                continue;
            };
            let bytes = decode_hex(hex_str)
                .with_context(|| format!("Invalid hex in public key {}", path.display()))?;
            let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                anyhow::anyhow!(
                    "Ed25519 public key in {} must be 32 bytes (64 hex chars)",
                    path.display()
                )
            })?;
            let vk = VerifyingKey::from_bytes(&arr)
                .with_context(|| format!("Invalid Ed25519 curve point in {}", path.display()))?;
            keys.push(TrustedKey {
                key_id: key_fingerprint(&vk),
                source_file: path,
                verifying_key: vk,
            });
        }
    }
    Ok(keys)
}

pub fn sign_profile_file(toml_path: &Path, priv_key_path: &Path) -> Result<PathBuf> {
    let sk = load_signing_key(priv_key_path)?;
    let vk = sk.verifying_key();
    let payload = fs::read(toml_path)
        .with_context(|| format!("Failed reading profile file {}", toml_path.display()))?;

    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let file_sha256 = format!("{:x}", hasher.finalize());

    let sig: Signature = sk.sign(&payload);
    let detached = DetachedSignature {
        version: 1,
        algorithm: "ed25519".to_string(),
        key_id: key_fingerprint(&vk),
        public_key_hex: encode_hex(vk.as_bytes()),
        file_sha256,
        signature_hex: encode_hex(&sig.to_bytes()),
    };

    let sig_file = sig_path_for(toml_path);
    fs::write(&sig_file, serde_json::to_string_pretty(&detached)? + "\n")
        .with_context(|| format!("Failed writing signature file {}", sig_file.display()))?;
    Ok(sig_file)
}

pub fn verify_file_signature(
    toml_path: &Path,
    trusted_keys: &[TrustedKey],
) -> Result<String> {
    let payload = fs::read(toml_path)
        .with_context(|| format!("Failed reading {}", toml_path.display()))?;
    verify_payload_signature(toml_path, &payload, trusted_keys)
}

/// Verifies the detached signature next to `toml_path` against `payload`: the exact bytes the
/// caller parses. Verifying a second read of the file would leave a window in which the content
/// that was parsed differs from the content that was signed.
pub fn verify_payload_signature(
    toml_path: &Path,
    payload: &[u8],
    trusted_keys: &[TrustedKey],
) -> Result<String> {
    let sig_file = sig_path_for(toml_path);
    if !sig_file.exists() {
        bail!("Missing detached signature file {}", sig_file.display());
    }
    let raw_sig = fs::read_to_string(&sig_file)
        .with_context(|| format!("Failed reading signature {}", sig_file.display()))?;
    let detached: DetachedSignature = serde_json::from_str(&raw_sig)
        .with_context(|| format!("Malformed JSON in signature {}", sig_file.display()))?;

    if detached.algorithm != "ed25519" {
        bail!(
            "Unsupported signature algorithm '{}' in {}",
            detached.algorithm,
            sig_file.display()
        );
    }

    let mut hasher = Sha256::new();
    hasher.update(payload);
    let actual_sha = format!("{:x}", hasher.finalize());
    if actual_sha != detached.file_sha256 {
        bail!(
            "SHA-256 mismatch for {}: signature covers {}, file has {}",
            toml_path.display(),
            detached.file_sha256,
            actual_sha
        );
    }

    let sig_bytes = decode_hex(&detached.signature_hex)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid Ed25519 signature length in {}", sig_file.display()))?;
    let sig = Signature::from_bytes(&sig_arr);

    for tk in trusted_keys {
        if tk.verifying_key.verify(payload, &sig).is_ok() {
            return Ok(tk.key_id.clone());
        }
    }

    bail!(
        "Signature in {} (key_id: {}) is not trusted by any key in trusted-keys.d",
        sig_file.display(),
        detached.key_id
    );
}

pub fn enforce_policy_on_files(
    profile_name: &str,
    files: &[PathBuf],
    policy: SignaturePolicy,
    trusted_key_dirs: &[PathBuf],
) -> Result<VerificationReport> {
    if policy == SignaturePolicy::Off {
        return enforce_policy_on_loaded(profile_name, &[], policy, trusted_key_dirs);
    }
    let loaded = files
        .iter()
        .map(|p| {
            fs::read(p)
                .map(|bytes| (p.clone(), bytes))
                .with_context(|| format!("Failed reading {}", p.display()))
        })
        .collect::<Result<Vec<_>>>()?;
    enforce_policy_on_loaded(profile_name, &loaded, policy, trusted_key_dirs)
}

/// Enforces the signature policy over `(path, bytes)` pairs, where `bytes` are exactly what the
/// caller parsed.
pub fn enforce_policy_on_loaded(
    profile_name: &str,
    files: &[(PathBuf, Vec<u8>)],
    policy: SignaturePolicy,
    trusted_key_dirs: &[PathBuf],
) -> Result<VerificationReport> {
    let mut report = VerificationReport {
        profile: profile_name.to_string(),
        verified: false,
        checked_files: files.iter().map(|(p, _)| p.display().to_string()).collect(),
        key_ids: Vec::new(),
        warnings: Vec::new(),
    };

    if policy == SignaturePolicy::Off {
        return Ok(report);
    }

    let trusted_keys = load_trusted_keys(trusted_key_dirs)?;
    if trusted_keys.is_empty() && policy == SignaturePolicy::Enforce {
        bail!(
            "Signature policy is 'enforce', but no trusted *.pub keys were found in {:?}",
            trusted_key_dirs
        );
    }

    let mut all_ok = true;
    for (file, bytes) in files {
        match verify_payload_signature(file, bytes, &trusted_keys) {
            Ok(kid) => {
                if !report.key_ids.contains(&kid) {
                    report.key_ids.push(kid);
                }
            }
            Err(e) => {
                all_ok = false;
                if policy == SignaturePolicy::Enforce {
                    return Err(e).with_context(|| {
                        format!(
                            "Signature verification failed for profile '{}' under enforce policy",
                            profile_name
                        )
                    });
                }
                let msg = format!("Profile '{}': {}", profile_name, e);
                warn!("{}", msg);
                report.warnings.push(msg);
            }
        }
    }

    report.verified = all_ok && !files.is_empty();
    Ok(report)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        bail!("Hex string has odd length");
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().chunks(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("Invalid hex character '{}'", b as char),
    }
}
```

---

## `secure-profiled/src/sys_ops.rs`

```rust
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use async_trait::async_trait;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::lookup_host;
use tokio::process::Command;
use tracing::warn;
use zbus::zvariant::OwnedObjectPath;
use zbus::{proxy, Connection};

const SYSTEMCTL_TIMEOUT_SECS: u64 = 15;

#[proxy(
    interface = "org.fedoraproject.FirewallD1",
    default_service = "org.fedoraproject.FirewallD1",
    default_path = "/org/fedoraproject/FirewallD1"
)]
trait FirewallD {
    #[zbus(name = "getDefaultZone")]
    fn get_default_zone(&self) -> zbus::Result<String>;

    #[zbus(name = "setDefaultZone")]
    fn set_default_zone(&self, zone: &str) -> zbus::Result<()>;

    #[zbus(name = "getZones")]
    fn get_zones(&self) -> zbus::Result<Vec<String>>;
}

#[proxy(
    interface = "org.fedoraproject.FirewallD1.zone",
    default_service = "org.fedoraproject.FirewallD1",
    default_path = "/org/fedoraproject/FirewallD1"
)]
trait FirewallDZone {
    #[zbus(name = "addService")]
    fn add_service(&self, zone: &str, service: &str, timeout: u32) -> zbus::Result<String>;

    #[zbus(name = "removeService")]
    fn remove_service(&self, zone: &str, service: &str) -> zbus::Result<String>;

    #[zbus(name = "getServices")]
    fn get_services(&self, zone: &str) -> zbus::Result<Vec<String>>;
}

#[proxy(
    interface = "org.fedoraproject.FirewallD1.config",
    default_service = "org.fedoraproject.FirewallD1",
    default_path = "/org/fedoraproject/FirewallD1/config"
)]
trait FirewallDConfig {
    #[zbus(name = "getZoneByName")]
    fn get_zone_by_name(&self, zone: &str) -> zbus::Result<OwnedObjectPath>;
}

#[proxy(
    interface = "org.fedoraproject.FirewallD1.config.zone",
    default_service = "org.fedoraproject.FirewallD1"
)]
trait FirewallDConfigZone {
    #[zbus(name = "addService")]
    fn add_service(&self, service: &str) -> zbus::Result<()>;

    #[zbus(name = "removeService")]
    fn remove_service(&self, service: &str) -> zbus::Result<()>;

    #[zbus(name = "getServices")]
    fn get_services(&self) -> zbus::Result<Vec<String>>;
}

#[proxy(
    interface = "org.freedesktop.resolve1.Manager",
    default_service = "org.freedesktop.resolve1",
    default_path = "/org/freedesktop/resolve1"
)]
trait AuditResolvedManager {
    #[zbus(property, name = "DNSSEC")]
    fn dnssec(&self) -> zbus::Result<String>;

    #[zbus(property, name = "DNSOverTLS")]
    fn dns_over_tls(&self) -> zbus::Result<String>;

    #[zbus(property, name = "LLMNR")]
    fn llmnr(&self) -> zbus::Result<String>;

    #[zbus(property, name = "MulticastDNS")]
    fn multicast_dns(&self) -> zbus::Result<String>;

    #[zbus(name = "ResolveHostname")]
    fn resolve_hostname(
        &self,
        ifindex: i32,
        name: &str,
        family: i32,
        flags: u64,
    ) -> zbus::Result<(Vec<(i32, i32, Vec<u8>)>, String, u64)>;
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ListeningPort {
    pub protocol: String,
    pub port: u16,
    pub bind_addr: String,
    pub is_loopback: bool,
    pub process: Option<String>,
}

/// Narrow OS/D-Bus adapter separating pure orchestration logic from host side effects.
#[async_trait]
pub trait SystemOps: Send + Sync {
    // Kernel /proc/sys
    fn read_proc_sys(&self, key: &str) -> Option<String>;
    fn write_proc_sys(&self, key: &str, value: &str) -> Result<()>;

    /// Vendor `sysctl.d` directories (lowest precedence, after `/etc` and `/run`).
    /// Part of the host abstraction so audits are hermetic under test doubles.
    fn vendor_sysctl_dirs(&self) -> Vec<PathBuf> {
        ["/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d"]
            .iter()
            .map(PathBuf::from)
            .collect()
    }

    // Systemd & SELinux
    async fn is_unit_active(&self, unit: &str) -> bool;
    async fn run_systemctl(&self, args: &[&str]) -> Result<()>;
    async fn restorecon(&self, path: &Path);
    async fn analyze_unit_security_json(&self, unit: &str) -> Result<String>;
    async fn query_unit_properties(&self, unit: &str, props: &[&str]) -> Result<HashMap<String, String>>;
    async fn run_probe_command(&self, cmd: &str) -> Result<()>;

    // systemd-resolved D-Bus properties
    async fn resolved_live_properties(&self) -> HashMap<String, String>;

    // Post-apply connectivity & DNS health checks
    async fn has_default_route(&self) -> Result<bool>;
    async fn resolve_dns_host(&self, host: &str) -> Result<()>;

    // Management access detection (anti-lockout safeguard for SSH & Cockpit)
    async fn has_active_remote_ssh_session(&self) -> bool;
    async fn is_tcp_port_listening(&self, port: u16) -> bool;
    async fn listening_ports(&self) -> Vec<ListeningPort>;

    // firewalld runtime & permanent D-Bus operations
    async fn firewalld_zones(&self) -> Result<Vec<String>>;
    async fn firewalld_default_zone(&self) -> Result<String>;
    async fn firewalld_set_default_zone(&self, zone: &str) -> Result<()>;
    async fn firewalld_runtime_services(&self, zone: &str) -> Result<Vec<String>>;
    async fn firewalld_add_runtime_service(
        &self,
        zone: &str,
        service: &str,
        timeout: u32,
    ) -> Result<()>;
    async fn firewalld_remove_runtime_service(&self, zone: &str, service: &str) -> Result<()>;
    async fn firewalld_permanent_services(&self, zone: &str) -> Result<Vec<String>>;
    async fn firewalld_add_permanent_service(&self, zone: &str, service: &str) -> Result<()>;
    async fn firewalld_remove_permanent_service(&self, zone: &str, service: &str) -> Result<()>;
}

/// Production implementation talking to `/proc/sys`, `systemctl`, `restorecon`, and system D-Bus.
pub struct LiveSystemOps;

#[async_trait]
impl SystemOps for LiveSystemOps {
    fn read_proc_sys(&self, key: &str) -> Option<String> {
        let proc_path = Path::new("/proc/sys").join(key.replace('.', "/"));
        fs::read_to_string(proc_path)
            .ok()
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
    }

    fn write_proc_sys(&self, key: &str, value: &str) -> Result<()> {
        let proc_path = Path::new("/proc/sys").join(key.replace('.', "/"));
        if !proc_path.exists() {
            bail!("Sysctl key '{}' does not exist in /proc/sys", key);
        }
        fs::write(&proc_path, format!("{}\n", value))
            .with_context(|| format!("Failed writing {}={} to {}", key, value, proc_path.display()))?;
        let verify = self.read_proc_sys(key).unwrap_or_default();
        if verify != value {
            bail!(
                "Verification failed for sysctl '{}': wrote '{}', read back '{}'",
                key,
                value,
                verify
            );
        }
        Ok(())
    }

    async fn is_unit_active(&self, unit: &str) -> bool {
        let Ok(mut child) = Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .kill_on_drop(true)
            .spawn()
        else {
            return false;
        };
        tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .ok()
            .and_then(std::result::Result::ok)
            .is_some_and(|st| st.success())
    }

    async fn run_systemctl(&self, args: &[&str]) -> Result<()> {
        let label = args.join(" ");
        let mut child = Command::new("systemctl")
            .args(args)
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("Failed spawning systemctl for {}", label))?;

        let status = tokio::time::timeout(
            Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
            child.wait(),
        )
        .await
        .with_context(|| {
            format!(
                "Timed out after {}s waiting for systemctl {}",
                SYSTEMCTL_TIMEOUT_SECS, label
            )
        })??;

        if !status.success() {
            bail!("systemctl {} exited with status {}", label, status);
        }
        Ok(())
    }

    async fn restorecon(&self, path: &Path) {
        if !Path::new("/sys/fs/selinux/enforce").exists() {
            return;
        }
        match Command::new("restorecon").arg("-F").arg(path).status().await {
            Ok(status) if !status.success() => {
                warn!(
                    "restorecon -F {} exited with non-zero status {}",
                    path.display(),
                    status
                );
            }
            Err(e) => {
                warn!("Failed running restorecon -F {}: {}", path.display(), e);
            }
            Ok(_) => {}
        }
    }

    async fn analyze_unit_security_json(&self, unit: &str) -> Result<String> {
        let output = tokio::time::timeout(
            Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
            Command::new("systemd-analyze")
                .args(["security", "--json=short", unit])
                .output(),
        )
        .await
        .with_context(|| format!("Timed out running systemd-analyze security for '{}'", unit))?
        .with_context(|| format!("Failed spawning systemd-analyze security for '{}'", unit))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "systemd-analyze security {} failed ({}): {}",
                unit,
                output.status,
                stderr.trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    async fn query_unit_properties(
        &self,
        unit: &str,
        props: &[&str],
    ) -> Result<HashMap<String, String>> {
        let mut cmd = Command::new("systemctl");
        cmd.arg("show");
        for p in props {
            cmd.arg("-p").arg(p);
        }
        cmd.arg(unit);

        let output = tokio::time::timeout(Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS), cmd.output())
            .await
            .with_context(|| format!("Timed out querying properties for '{}'", unit))?
            .with_context(|| format!("Failed spawning systemctl show for '{}'", unit))?;
        if !output.status.success() {
            bail!(
                "systemctl show {} exited with status {}",
                unit,
                output.status
            );
        }
        let mut map = HashMap::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        Ok(map)
    }

    async fn run_probe_command(&self, cmd: &str) -> Result<()> {
        let output = tokio::time::timeout(
            Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
            Command::new("sh").args(["-c", cmd]).output(),
        )
        .await
        .with_context(|| format!("Timed out running probe health command '{}'", cmd))?
        .with_context(|| format!("Failed spawning probe health command '{}'", cmd))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "Probe command '{}' failed ({}): {}",
                cmd,
                output.status,
                stderr.trim()
            );
        }
        Ok(())
    }

    async fn resolved_live_properties(&self) -> HashMap<String, String> {
        let mut props = HashMap::new();
        if let Ok(conn) = Connection::system().await {
            if let Ok(proxy) = AuditResolvedManagerProxy::new(&conn).await {
                if let Ok(v) = proxy.dnssec().await {
                    props.insert("DNSSEC".to_string(), v.trim().to_string());
                }
                if let Ok(v) = proxy.dns_over_tls().await {
                    props.insert("DNSOverTLS".to_string(), v.trim().to_string());
                }
                if let Ok(v) = proxy.llmnr().await {
                    props.insert("LLMNR".to_string(), v.trim().to_string());
                }
                if let Ok(v) = proxy.multicast_dns().await {
                    props.insert("MulticastDNS".to_string(), v.trim().to_string());
                }
            }
        }
        props
    }

    async fn has_default_route(&self) -> Result<bool> {
        let ipv4_route = fs::read_to_string("/proc/net/route")
            .ok()
            .is_some_and(|content| {
                content.lines().skip(1).any(|line| {
                    let cols: Vec<_> = line.split_whitespace().collect();
                    // Destination == 00000000 and RTF_UP (0x1) flag set
                    cols.len() >= 4
                        && cols[1] == "00000000"
                        && u32::from_str_radix(cols[3], 16).is_ok_and(|flags| (flags & 0x1) != 0)
                })
            });
        if ipv4_route {
            return Ok(true);
        }

        let ipv6_route = fs::read_to_string("/proc/net/ipv6_route")
            .ok()
            .is_some_and(|content| {
                content.lines().any(|line| {
                    let cols: Vec<_> = line.split_whitespace().collect();
                    // dest == 00000000000000000000000000000000, prefix == 00, RTF_UP (0x1)
                    cols.len() >= 9
                        && cols[0] == "00000000000000000000000000000000"
                        && cols[1] == "00"
                        && u32::from_str_radix(cols[8], 16).is_ok_and(|flags| (flags & 0x1) != 0)
                })
            });
        Ok(ipv6_route)
    }

    async fn resolve_dns_host(&self, host: &str) -> Result<()> {
        // Prefer systemd-resolved over AF_UNIX D-Bus so health checks work under
        // RestrictAddressFamilies=AF_UNIX even when glibc NSS lacks nss-resolve.
        if self.is_unit_active("systemd-resolved.service").await {
            let conn = Connection::system()
                .await
                .with_context(|| "Failed connecting to system D-Bus for DNS health check")?;
            let proxy = AuditResolvedManagerProxy::new(&conn)
                .await
                .with_context(|| "Failed creating org.freedesktop.resolve1.Manager proxy")?;
            let (addrs, _canonical, _flags) = tokio::time::timeout(
                Duration::from_secs(5),
                proxy.resolve_hostname(0, host, 0, 0),
            )
            .await
            .with_context(|| format!("D-Bus DNS lookup timed out after 5s for '{}'", host))?
            .with_context(|| format!("D-Bus DNS lookup failed for '{}'", host))?;
            if addrs.is_empty() {
                bail!("D-Bus DNS lookup returned no addresses for '{}'", host);
            }
            return Ok(());
        }

        let target = format!("{}:443", host);
        let addrs = tokio::time::timeout(Duration::from_secs(5), lookup_host(&target))
            .await
            .with_context(|| format!("DNS lookup timed out after 5s for '{}'", host))?
            .with_context(|| format!("DNS lookup failed for '{}'", host))?;
        if addrs.count() == 0 {
            bail!("DNS lookup returned no addresses for '{}'", host);
        }
        Ok(())
    }

    async fn has_active_remote_ssh_session(&self) -> bool {
        // Check established TCP connections on local port 22 (0x0016) from non-loopback peers
        let check_proc_tcp = |path: &str, is_v6: bool| -> bool {
            let Ok(content) = fs::read_to_string(path) else {
                return false;
            };
            content.lines().skip(1).any(|line| {
                let cols: Vec<_> = line.split_whitespace().collect();
                if cols.len() < 4 || cols[3] != "01" {
                    // 01 == TCP_ESTABLISHED
                    return false;
                }
                let Some((_, local_port_hex)) = cols[1].split_once(':') else {
                    return false;
                };
                if u16::from_str_radix(local_port_hex, 16).ok() != Some(22) {
                    return false;
                }
                let Some((rem_ip_hex, _)) = cols[2].split_once(':') else {
                    return false;
                };
                if is_v6 {
                    // Exclude ::1 (00000000000000000000000001000000) and ::ffff:127.x.x.x
                    rem_ip_hex != "00000000000000000000000001000000"
                        && !rem_ip_hex.starts_with("0000000000000000FFFF00007F")
                        && !rem_ip_hex.starts_with("0000000000000000ffff00007f")
                } else {
                    // Little-endian IPv4: 127.x.x.x ends with "7F"
                    !rem_ip_hex.ends_with("7F") && !rem_ip_hex.ends_with("7f")
                }
            })
        };
        check_proc_tcp("/proc/net/tcp", false) || check_proc_tcp("/proc/net/tcp6", true)
    }

    async fn is_tcp_port_listening(&self, port: u16) -> bool {
        self.listening_ports()
            .await
            .iter()
            .any(|p| p.protocol == "tcp" && p.port == port)
    }

    async fn listening_ports(&self) -> Vec<ListeningPort> {
        let inode_procs = map_socket_inodes_to_processes();
        let (ephemeral_lo, ephemeral_hi) = read_ip_local_port_range();
        let mut out = Vec::new();
        for (path, proto, is_v6, listen_state) in [
            ("/proc/net/tcp", "tcp", false, "0A"),
            ("/proc/net/tcp6", "tcp", true, "0A"),
            ("/proc/net/udp", "udp", false, "07"),
            ("/proc/net/udp6", "udp", true, "07"),
        ] {
            let Ok(content) = fs::read_to_string(path) else {
                continue;
            };
            for line in content.lines().skip(1) {
                let cols: Vec<_> = line.split_whitespace().collect();
                if cols.len() < 10 || cols[3] != listen_state {
                    continue;
                }
                let Some((addr_hex, port_hex)) = cols[1].split_once(':') else {
                    continue;
                };
                let Ok(port) = u16::from_str_radix(port_hex, 16) else {
                    continue;
                };
                if port == 0 {
                    continue;
                }
                // Unconnected outbound UDP client sockets (e.g. WebRTC/QUIC in browsers) bind
                // an ephemeral port from ip_local_port_range and appear in state 07; skip them
                // unless they are well-known service ports below the ephemeral range.
                if proto == "udp" && port >= ephemeral_lo && port <= ephemeral_hi {
                    continue;
                }
                let (bind_addr, is_loopback) = decode_proc_net_addr(addr_hex, is_v6);
                let inode = cols[9].parse::<u64>().ok();
                let process = inode.and_then(|ino| inode_procs.get(&ino).cloned());
                out.push(ListeningPort {
                    protocol: proto.to_string(),
                    port,
                    bind_addr,
                    is_loopback,
                    process,
                });
            }
        }
        out.sort();
        out.dedup();
        out
    }

    async fn firewalld_zones(&self) -> Result<Vec<String>> {
        let conn = Connection::system().await?;
        let proxy = FirewallDProxy::new(&conn).await?;
        Ok(proxy.get_zones().await?)
    }

    async fn firewalld_default_zone(&self) -> Result<String> {
        let conn = Connection::system().await?;
        let proxy = FirewallDProxy::new(&conn).await?;
        Ok(proxy.get_default_zone().await?)
    }

    async fn firewalld_set_default_zone(&self, zone: &str) -> Result<()> {
        let conn = Connection::system().await?;
        let proxy = FirewallDProxy::new(&conn).await?;
        if let Err(first_err) = proxy.set_default_zone(zone).await {
            // If firewalld crashed mid-reload and unloaded its zones (`INVALID_ZONE`),
            // restart firewalld.service so zones are reloaded cleanly before retrying.
            if first_err.to_string().contains("INVALID_ZONE") {
                warn!("firewalld reported INVALID_ZONE while setting '{}'; restarting firewalld.service", zone);
                self.run_systemctl(&["restart", "firewalld.service"]).await.ok();
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
            if proxy.set_default_zone(zone).await.is_err() {
                let status = tokio::time::timeout(
                    Duration::from_secs(SYSTEMCTL_TIMEOUT_SECS),
                    Command::new("firewall-cmd")
                        .arg(format!("--set-default-zone={}", zone))
                        .status(),
                )
                .await
                .with_context(|| {
                    format!(
                        "Timed out running firewall-cmd --set-default-zone={} after D-Bus error: {}",
                        zone, first_err
                    )
                })?
                .with_context(|| {
                    format!(
                        "Failed spawning firewall-cmd --set-default-zone={} after D-Bus error: {}",
                        zone, first_err
                    )
                })?;
                if !status.success() {
                    return Err(first_err).with_context(|| {
                        format!(
                            "firewall-cmd --set-default-zone={} also exited with {}",
                            zone, status
                        )
                    });
                }
            }
        }
        Ok(())
    }

    async fn firewalld_runtime_services(&self, zone: &str) -> Result<Vec<String>> {
        let conn = Connection::system().await?;
        let zone_proxy = FirewallDZoneProxy::new(&conn).await?;
        Ok(zone_proxy.get_services(zone).await?)
    }

    async fn firewalld_add_runtime_service(
        &self,
        zone: &str,
        service: &str,
        timeout: u32,
    ) -> Result<()> {
        let conn = Connection::system().await?;
        let zone_proxy = FirewallDZoneProxy::new(&conn).await?;
        zone_proxy.add_service(zone, service, timeout).await?;
        Ok(())
    }

    async fn firewalld_remove_runtime_service(&self, zone: &str, service: &str) -> Result<()> {
        let conn = Connection::system().await?;
        let zone_proxy = FirewallDZoneProxy::new(&conn).await?;
        zone_proxy.remove_service(zone, service).await?;
        Ok(())
    }

    async fn firewalld_permanent_services(&self, zone: &str) -> Result<Vec<String>> {
        let conn = Connection::system().await?;
        let cfg_proxy = FirewallDConfigProxy::new(&conn).await?;
        let zone_obj_path = cfg_proxy.get_zone_by_name(zone).await?;
        let cfg_zone_proxy = FirewallDConfigZoneProxy::builder(&conn)
            .path(zone_obj_path)?
            .build()
            .await?;
        Ok(cfg_zone_proxy.get_services().await?)
    }

    async fn firewalld_add_permanent_service(&self, zone: &str, service: &str) -> Result<()> {
        let conn = Connection::system().await?;
        let cfg_proxy = FirewallDConfigProxy::new(&conn).await?;
        let zone_obj_path = cfg_proxy.get_zone_by_name(zone).await?;
        let cfg_zone_proxy = FirewallDConfigZoneProxy::builder(&conn)
            .path(zone_obj_path)?
            .build()
            .await?;
        cfg_zone_proxy.add_service(service).await?;
        Ok(())
    }

    async fn firewalld_remove_permanent_service(&self, zone: &str, service: &str) -> Result<()> {
        let conn = Connection::system().await?;
        let cfg_proxy = FirewallDConfigProxy::new(&conn).await?;
        let zone_obj_path = cfg_proxy.get_zone_by_name(zone).await?;
        let cfg_zone_proxy = FirewallDConfigZoneProxy::builder(&conn)
            .path(zone_obj_path)?
            .build()
            .await?;
        cfg_zone_proxy.remove_service(service).await?;
        Ok(())
    }
}

fn decode_proc_net_addr(hex: &str, is_v6: bool) -> (String, bool) {
    if !is_v6 {
        if let Ok(raw) = u32::from_str_radix(hex, 16) {
            let bytes = raw.to_ne_bytes();
            let ip = std::net::Ipv4Addr::from(bytes);
            return (ip.to_string(), ip.is_loopback());
        }
        return (hex.to_string(), false);
    }
    if hex.len() == 32 {
        let mut octets = [0u8; 16];
        let mut ok = true;
        for (word_idx, chunk) in hex.as_bytes().chunks(8).enumerate() {
            let Ok(s) = std::str::from_utf8(chunk) else {
                ok = false;
                break;
            };
            let Ok(word) = u32::from_str_radix(s, 16) else {
                ok = false;
                break;
            };
            let b = word.to_ne_bytes();
            octets[word_idx * 4..word_idx * 4 + 4].copy_from_slice(&b);
        }
        if ok {
            let ip = std::net::Ipv6Addr::from(octets);
            let is_lo = ip.is_loopback()
                || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback());
            return (ip.to_string(), is_lo);
        }
    }
    (hex.to_string(), false)
}

fn map_socket_inodes_to_processes() -> HashMap<u64, String> {
    let mut map = HashMap::new();
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in proc_entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let pid_dir = entry.path();
        let Ok(fd_entries) = fs::read_dir(pid_dir.join("fd")) else {
            continue;
        };
        let mut comm_cache: Option<String> = None;
        for fd in fd_entries.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(target) = link.to_str() else {
                continue;
            };
            if let Some(ino_str) = target
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
            {
                if let Ok(ino) = ino_str.parse::<u64>() {
                    let proc_name = comm_cache.get_or_insert_with(|| {
                        fs::read_to_string(pid_dir.join("comm"))
                            .map(|s| s.trim().to_string())
                            .unwrap_or_else(|_| format!("pid:{}", pid_str))
                    });
                    map.insert(ino, proc_name.clone());
                }
            }
        }
    }
    map
}

fn read_ip_local_port_range() -> (u16, u16) {
    fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| {
            let mut nums = s.split_whitespace().filter_map(|t| t.parse::<u16>().ok());
            Some((nums.next()?, nums.next()?))
        })
        .unwrap_or((32768, 60999))
}
```

---

## `secure-profiled/src/transaction.rs`

```rust
use crate::backends::{AuditItem, AuditStatus, DiffItem, SubsystemBackend, SystemPaths};
use crate::profile::Profile;
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use tracing::{error, info, warn};
use uuid::Uuid;
use zbus::zvariant::{OwnedObjectPath, Value};
use zbus::{proxy, Connection};

#[proxy(
    interface = "org.freedesktop.systemd1.Manager",
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1"
)]
trait SystemdWatchdogManager {
    fn start_transient_unit(
        &self,
        name: &str,
        mode: &str,
        properties: Vec<(&str, Value<'_>)>,
        aux: Vec<(&str, Vec<(&str, Value<'_>)>)>,
    ) -> zbus::Result<OwnedObjectPath>;

    fn stop_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionPhase {
    Snapshotted,
    RuntimeApplied,
    RecoveryRequired,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ActiveState {
    pub active_profile: Option<String>,
    pub profile_sha256: Option<String>,
    pub pending_transaction: Option<PendingTransaction>,
    #[serde(default)]
    pub recovery_required: bool,
    #[serde(default)]
    pub recovery_reason: Option<String>,
    #[serde(default)]
    pub pending_reboot: bool,
    #[serde(default)]
    pub pending_reboot_reasons: Vec<String>,
    #[serde(default)]
    pub pending_reboot_boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_policy: Option<crate::signing::SignaturePolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingTransaction {
    pub transaction_id: String,
    pub target_profile: String,
    pub target_sha256: String,
    pub timeout_secs: u64,
    pub phase: TransactionPhase,
}

pub struct TransactionManager {
    state_dir: PathBuf,
    paths: SystemPaths,
    backends: Vec<Box<dyn SubsystemBackend>>,
    enable_watchdog: bool,
}

impl TransactionManager {
    pub fn new(
        state_dir: PathBuf,
        paths: SystemPaths,
        backends: Vec<Box<dyn SubsystemBackend>>,
        enable_watchdog: bool,
    ) -> Self {
        Self {
            state_dir,
            paths,
            backends,
            enable_watchdog,
        }
    }

    fn ensure_state_dirs(&self) -> Result<()> {
        fs::create_dir_all(self.state_dir.join("snapshots"))
            .with_context(|| format!("Failed creating state directory {}", self.state_dir.display()))?;
        Ok(())
    }

    fn acquire_lock(&self) -> Result<File> {
        self.ensure_state_dirs()?;
        let lock_path = self.state_dir.join("state.lock");
        let file = File::create(&lock_path)
            .with_context(|| format!("Failed opening lock file {}", lock_path.display()))?;
        file.lock_exclusive()
            .with_context(|| "Failed acquiring exclusive state lock")?;
        Ok(file)
    }

    fn state_file(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }

    fn current_boot_id() -> Option<String> {
        fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn record_pending_reboot(state: &mut ActiveState, reasons: Vec<String>) {
        if reasons.is_empty() {
            return;
        }
        state.pending_reboot = true;
        state.pending_reboot_boot_id = Self::current_boot_id();
        for reason in reasons {
            if !state.pending_reboot_reasons.contains(&reason) {
                state.pending_reboot_reasons.push(reason);
            }
        }
    }

    pub fn load_state(&self) -> Result<ActiveState> {
        let path = self.state_file();
        match fs::read_to_string(&path) {
            Ok(content) => {
                let mut state: ActiveState = serde_json::from_str(&content)?;
                if state.pending_reboot {
                    if let (Some(saved_boot), Some(now_boot)) =
                        (&state.pending_reboot_boot_id, Self::current_boot_id())
                    {
                        if saved_boot != &now_boot {
                            state.pending_reboot = false;
                            state.pending_reboot_reasons.clear();
                            state.pending_reboot_boot_id = None;
                            self.save_state(&state).ok();
                        }
                    }
                }
                Ok(state)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(ActiveState::default()),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => bail!(
                "Permission denied reading {} (run via D-Bus daemon or with sudo)",
                path.display()
            ),
            Err(e) => Err(e).with_context(|| format!("Failed reading {}", path.display())),
        }
    }

    fn save_state(&self, state: &ActiveState) -> Result<()> {
        self.ensure_state_dirs()?;
        let tmp = self.state_dir.join("state.json.tmp");
        let content = serde_json::to_string_pretty(state)?;
        {
            let mut f = File::create(&tmp)?;
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, self.state_file())?;
        if let Ok(dir_f) = File::open(&self.state_dir) {
            dir_f.sync_all().ok();
        }
        Ok(())
    }

    fn prune_old_snapshots(&self, preserve_tx_id: Option<&str>) {
        let snaps_dir = self.state_dir.join("snapshots");
        let Ok(entries) = fs::read_dir(&snaps_dir) else {
            return;
        };
        let mut dirs: Vec<_> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if !p.is_dir() {
                    return None;
                }
                if let Some(keep_id) = preserve_tx_id {
                    if p.file_name().and_then(|s| s.to_str()) == Some(keep_id) {
                        return None;
                    }
                }
                let modified = e.metadata().and_then(|m| m.modified()).ok()?;
                Some((modified, p))
            })
            .collect();
        dirs.sort_by_key(|(m, _)| *m);
        if dirs.len() > 10 {
            for (_, old_dir) in &dirs[..dirs.len() - 10] {
                fs::remove_dir_all(old_dir).ok();
            }
        }
    }

    fn resolve_ctl_binary() -> String {
        for sys_path in ["/usr/local/bin/secureprofilectl", "/usr/bin/secureprofilectl"] {
            if Path::new(sys_path).exists() {
                return sys_path.to_string();
            }
        }
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|dir| dir.join("secureprofilectl")))
            .filter(|p| p.exists())
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "/usr/bin/secureprofilectl".to_string())
    }

    async fn arm_external_watchdog(&self, tx_id: &str, timeout_secs: u64) -> Result<()> {
        if !self.enable_watchdog || self.paths.dry_run_mode {
            return Ok(());
        }
        let conn = Connection::system().await?;
        let proxy = SystemdWatchdogManagerProxy::new(&conn).await?;
        let unit_name = format!("secure-profile-rollback-{}.timer", tx_id);
        let service_name = format!("secure-profile-rollback-{}.service", tx_id);

        let usec = timeout_secs
            .checked_mul(1_000_000)
            .ok_or_else(|| anyhow::anyhow!("Timeout overflow"))?;

        let timer_props = vec![
            (
                "Description",
                Value::from("Dead-man switch rollback timer for secure-profiled"),
            ),
            ("OnActiveSec", Value::from(usec)),
            ("AccuracySec", Value::from(100_000u64)),
        ];

        let ctl_path = Self::resolve_ctl_binary();
        let state_arg = self.state_dir.to_string_lossy().to_string();
        let run_arg = self.paths.run_root.to_string_lossy().to_string();
        let etc_arg = self.paths.etc_root.to_string_lossy().to_string();

        let exec_start: Vec<(String, Vec<String>, bool)> = vec![(
            ctl_path.clone(),
            vec![
                ctl_path,
                "--offline".to_string(),
                "--no-watchdog".to_string(),
                "--state-dir".to_string(),
                state_arg,
                "--run-root".to_string(),
                run_arg,
                "--etc-root".to_string(),
                etc_arg,
                "rollback".to_string(),
                "--transaction".to_string(),
                tx_id.to_string(),
            ],
            false,
        )];

        let service_props = vec![
            (
                "Description",
                Value::from("Offline rollback of unconfirmed security profile"),
            ),
            ("Type", Value::from("oneshot")),
            ("ExecStart", Value::from(exec_start)),
        ];

        proxy
            .start_transient_unit(
                &unit_name,
                "replace",
                timer_props,
                vec![(&service_name, service_props)],
            )
            .await?;

        Ok(())
    }

    async fn disarm_external_watchdog(&self, tx_id: &str) {
        if !self.enable_watchdog || self.paths.dry_run_mode {
            return;
        }
        if let Ok(conn) = Connection::system().await {
            if let Ok(proxy) = SystemdWatchdogManagerProxy::new(&conn).await {
                let unit_name = format!("secure-profile-rollback-{}.timer", tx_id);
                proxy.stop_unit(&unit_name, "replace").await.ok();
            }
        }
    }

    pub async fn diff(&self, profile: &Profile) -> Result<Vec<DiffItem>> {
        let mut all = Vec::new();
        for backend in &self.backends {
            all.extend(backend.diff(profile, &self.paths).await?);
        }
        Ok(all)
    }

    pub async fn audit(&self, profile: &Profile) -> Result<Vec<AuditItem>> {
        let mut all = Vec::new();
        for backend in &self.backends {
            all.extend(backend.audit(profile, &self.paths).await?);
        }
        if profile.meta.check_selinux_enforcing {
            let enforce_path = Path::new("/sys/fs/selinux/enforce");
            if enforce_path.exists() {
                if let Ok(val) = fs::read_to_string(enforce_path) {
                    let actual = val.trim().to_string();
                    let ok = actual == "1";
                    all.push(AuditItem {
                        subsystem: "selinux-passive".to_string(),
                        key: "enforce".to_string(),
                        status: if ok {
                            AuditStatus::Pass
                        } else {
                            AuditStatus::Drift
                        },
                        compliant: ok,
                        expected: "1".to_string(),
                        actual,
                        note: Some("Read-only check requested by profile".to_string()),
                    });
                }
            }
        }
        Ok(all)
    }

    pub async fn begin_apply(
        &self,
        profile: &Profile,
        canonical_toml: &str,
        sha256: String,
        timeout_override: Option<u64>,
    ) -> Result<PendingTransaction> {
        let tx_id = Uuid::new_v4().to_string();
        let timeout = timeout_override.unwrap_or(profile.meta.rollback_timeout);
        if !(5..=3600).contains(&timeout) {
            bail!("Timeout ({}s) must be between 5 and 3600 seconds", timeout);
        }

        let mut pending = PendingTransaction {
            transaction_id: tx_id.clone(),
            target_profile: profile.meta.name.clone(),
            target_sha256: sha256,
            timeout_secs: timeout,
            phase: TransactionPhase::Snapshotted,
        };

        {
            let _lock = self.acquire_lock()?;
            let mut state = self.load_state()?;

            if state.recovery_required {
                bail!(
                    "System is in RECOVERY_REQUIRED state ({}). Resolve and run rollback before applying new profiles.",
                    state.recovery_reason.as_deref().unwrap_or("unknown error")
                );
            }

            if let Some(existing) = &state.pending_transaction {
                bail!(
                    "Transaction '{}' for profile '{}' is already pending confirmation",
                    existing.transaction_id,
                    existing.target_profile
                );
            }

            let snap_dir = self.state_dir.join("snapshots").join(&tx_id);
            fs::create_dir_all(&snap_dir)?;
            fs::write(snap_dir.join("resolved-profile.toml"), canonical_toml)?;

            for backend in &self.backends {
                backend
                    .capture_snapshot(profile, &self.paths, &snap_dir)
                    .await?;
            }

            state.pending_transaction = Some(pending.clone());
            self.save_state(&state)?;
        }

        if let Err(e) = self.arm_external_watchdog(&tx_id, timeout).await {
            let _lock = self.acquire_lock()?;
            let mut state = self.load_state()?;
            if state
                .pending_transaction
                .as_ref()
                .map(|p| p.transaction_id.as_str())
                == Some(tx_id.as_str())
            {
                state.pending_transaction = None;
                self.save_state(&state).ok();
            }
            bail!(
                "Refusing to apply profile because rollback watchdog failed to arm: {}",
                e
            );
        }

        let mut reboot_reasons = Vec::new();
        for backend in &self.backends {
            if !self.tx_is_pending(&tx_id)? {
                let _lock = self.acquire_lock()?;
                return Err(self.revert_after_concurrent_rollback_unlocked(&tx_id).await);
            }
            match backend.apply_runtime(profile, &self.paths, timeout).await {
                Ok(outcome) => {
                    reboot_reasons.extend(outcome.pending_reboot_reasons);
                }
                Err(e) => {
                    error!(
                        "Backend '{}' failed during apply ({}), rolling back transaction {}",
                        backend.name(),
                        e,
                        tx_id
                    );
                    let _lock = self.acquire_lock()?;
                    let still_pending = self
                        .load_state()
                        .ok()
                        .and_then(|s| s.pending_transaction)
                        .map(|p| p.transaction_id == tx_id)
                        .unwrap_or(false);
                    if !still_pending {
                        let reverted = self.revert_after_concurrent_rollback_unlocked(&tx_id).await;
                        return Err(reverted.context(format!(
                            "Backend '{}' failed during apply: {}",
                            backend.name(),
                            e
                        )));
                    }
                    if let Err(rb_err) = self.rollback_unlocked(Some(&tx_id)).await {
                        return Err(anyhow::anyhow!(
                            "Apply failed ({}) AND rollback failed ({}) -> RECOVERY_REQUIRED",
                            e,
                            rb_err
                        ));
                    }
                    return Err(e);
                }
            }
        }

        if !self.paths.dry_run_mode {
            if let Err(hc_err) = self.run_health_checks(profile).await {
                error!(
                    "Post-apply health check failed ({}), rolling back transaction {}",
                    hc_err, tx_id
                );
                let _lock = self.acquire_lock()?;
                let still_pending = self
                    .load_state()
                    .ok()
                    .and_then(|s| s.pending_transaction)
                    .map(|p| p.transaction_id == tx_id)
                    .unwrap_or(false);
                if !still_pending {
                    let reverted = self.revert_after_concurrent_rollback_unlocked(&tx_id).await;
                    return Err(reverted.context(format!("Health check failed: {}", hc_err)));
                }
                if let Err(rb_err) = self.rollback_unlocked(Some(&tx_id)).await {
                    return Err(anyhow::anyhow!(
                        "Health check failed ({}) AND rollback failed ({}) -> RECOVERY_REQUIRED",
                        hc_err,
                        rb_err
                    ));
                }
                return Err(hc_err);
            }
        }

        {
            let _lock = self.acquire_lock()?;
            let mut state = self.load_state()?;
            if state
                .pending_transaction
                .as_ref()
                .map(|p| p.transaction_id.as_str())
                != Some(tx_id.as_str())
            {
                return Err(self.revert_after_concurrent_rollback_unlocked(&tx_id).await);
            }
            pending.phase = TransactionPhase::RuntimeApplied;
            state.pending_transaction = Some(pending.clone());
            Self::record_pending_reboot(&mut state, reboot_reasons);
            self.save_state(&state)?;
        }

        info!(
            "Runtime profile '{}' applied (tx: {}, awaiting confirmation within {}s)",
            profile.meta.name, tx_id, timeout
        );
        Ok(pending)
    }

    pub async fn confirm(&self, expected_tx_id: Option<&str>) -> Result<String> {
        let _lock = self.acquire_lock()?;
        let mut state = self.load_state()?;

        if state.recovery_required {
            bail!("System is in RECOVERY_REQUIRED state; cannot confirm transaction");
        }

        let Some(pending) = state.pending_transaction.clone() else {
            bail!("No pending transaction to confirm");
        };

        if let Some(expected) = expected_tx_id {
            if pending.transaction_id != expected {
                bail!(
                    "Transaction mismatch: expected '{}', active is '{}'",
                    expected,
                    pending.transaction_id
                );
            }
        }

        let snap_dir = self.state_dir.join("snapshots").join(&pending.transaction_id);
        let frozen_raw = fs::read_to_string(snap_dir.join("resolved-profile.toml"))
            .with_context(|| "Missing frozen profile snapshot for pending transaction")?;
        let frozen_profile: Profile = toml::from_str(&frozen_raw)?;

        for backend in &self.backends {
            if let Err(e) = backend
                .persist_confirmed(&frozen_profile, &self.paths, &snap_dir)
                .await
            {
                error!(
                    "Backend '{}' failed during confirm ({}), rolling back transaction {}",
                    backend.name(),
                    e,
                    pending.transaction_id
                );
                if let Err(rb_err) = self.rollback_unlocked(Some(&pending.transaction_id)).await {
                    return Err(anyhow::anyhow!(
                        "Confirm failed ({}) AND rollback failed ({}) -> RECOVERY_REQUIRED",
                        e,
                        rb_err
                    ));
                }
                return Err(e);
            }
        }

        state.pending_transaction = None;
        state.active_profile = Some(pending.target_profile.clone());
        state.profile_sha256 = Some(pending.target_sha256);
        self.save_state(&state)?;

        self.disarm_external_watchdog(&pending.transaction_id).await;
        self.prune_old_snapshots(None);

        info!(
            "Confirmed transaction '{}' -> active profile '{}' persisted to /etc",
            pending.transaction_id, pending.target_profile
        );
        Ok(pending.target_profile)
    }

    pub async fn rollback(&self, expected_tx_id: Option<&str>) -> Result<String> {
        let _lock = self.acquire_lock()?;
        self.rollback_unlocked(expected_tx_id).await
    }

    async fn run_health_checks(&self, profile: &Profile) -> Result<()> {
        if profile.checks.verify_default_route {
            let has_route = self
                .paths
                .ops
                .has_default_route()
                .await
                .with_context(|| "Health check failed while inspecting default route")?;
            if !has_route {
                bail!("Health check failed: no active IPv4/IPv6 default route after applying profile");
            }
        }
        if let Some(host) = &profile.checks.verify_dns_host {
            self.paths
                .ops
                .resolve_dns_host(host)
                .await
                .with_context(|| format!("Health check failed resolving DNS host '{}'", host))?;
        }
        Ok(())
    }

    fn tx_is_pending(&self, tx_id: &str) -> Result<bool> {
        let _lock = self.acquire_lock()?;
        Ok(self
            .load_state()?
            .pending_transaction
            .as_ref()
            .map(|p| p.transaction_id.as_str())
            == Some(tx_id))
    }

    async fn revert_after_concurrent_rollback_unlocked(&self, tx_id: &str) -> anyhow::Error {
        let mut state = match self.load_state() {
            Ok(st) if st.pending_transaction.is_some() => {
                return anyhow::anyhow!(
                    "Transaction '{}' was rolled back while apply was in progress and another                      transaction is now pending; not reverting",
                    tx_id
                );
            }
            Err(e) => return e,
            Ok(st) => st,
        };

        let snap_dir = self.state_dir.join("snapshots").join(tx_id);
        let mut failures = Vec::new();
        let mut reboot_reasons = Vec::new();
        for backend in self.backends.iter().rev() {
            match backend.rollback(&self.paths, &snap_dir).await {
                Ok(outcome) => reboot_reasons.extend(outcome.pending_reboot_reasons),
                Err(e) => failures.push(format!("{}: {}", backend.name(), e)),
            }
        }
        if !reboot_reasons.is_empty() {
            Self::record_pending_reboot(&mut state, reboot_reasons);
            self.save_state(&state).ok();
        }
        if failures.is_empty() {
            anyhow::anyhow!(
                "Transaction '{}' was rolled back while apply was in progress; changes applied                  in the meantime were reverted",
                tx_id
            )
        } else {
            anyhow::anyhow!(
                "Transaction '{}' was rolled back while apply was in progress and reverting the                  late changes failed ({}); inspect the host and re-run rollback",
                tx_id,
                failures.join("; ")
            )
        }
    }

    async fn rollback_unlocked(&self, expected_tx_id: Option<&str>) -> Result<String> {
        let mut state = self.load_state()?;
        let Some(mut pending) = state.pending_transaction.clone() else {
            bail!("No pending transaction to roll back");
        };

        if let Some(expected) = expected_tx_id {
            if pending.transaction_id != expected {
                bail!(
                    "Transaction mismatch: expected '{}', active is '{}'",
                    expected,
                    pending.transaction_id
                );
            }
        }

        warn!(
            "Rolling back transaction '{}' (profile '{}')",
            pending.transaction_id, pending.target_profile
        );

        let snap_dir = self.state_dir.join("snapshots").join(&pending.transaction_id);
        let mut errors = Vec::new();
        let mut reboot_reasons = Vec::new();

        for backend in self.backends.iter().rev() {
            match backend.rollback(&self.paths, &snap_dir).await {
                Ok(outcome) => reboot_reasons.extend(outcome.pending_reboot_reasons),
                Err(e) => {
                    error!("Rollback error in backend '{}': {}", backend.name(), e);
                    errors.push(format!("{}: {}", backend.name(), e));
                }
            }
        }

        if !errors.is_empty() {
            let reason = errors.join("; ");
            let keep_id = pending.transaction_id.clone();
            pending.phase = TransactionPhase::RecoveryRequired;
            state.pending_transaction = Some(pending);
            state.recovery_required = true;
            state.recovery_reason = Some(reason.clone());
            self.save_state(&state)?;
            self.prune_old_snapshots(Some(&keep_id));
            bail!(
                "Rollback encountered errors (entered RECOVERY_REQUIRED state): {}",
                reason
            );
        }

        state.pending_transaction = None;
        state.recovery_required = false;
        state.recovery_reason = None;
        Self::record_pending_reboot(&mut state, reboot_reasons);
        self.save_state(&state)?;

        self.disarm_external_watchdog(&pending.transaction_id).await;
        self.prune_old_snapshots(None);
        Ok(pending.transaction_id)
    }
}
```

---

## `secure-profiled/src/validation.rs`

```rust
use crate::profile::{Profile, ProfileLoader, SysctlRule};
use anyhow::{bail, Result};

const ALLOWED_SYSCTL_PREFIXES: &[&str] = &[
    "kernel.yama.",
    "net.ipv4.",
    "net.ipv6.",
    "net.core.",
    "fs.protected_",
];

pub const ALLOWED_SYSCTL_EXACT: &[&str] = &[
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "kernel.randomize_va_space",
    "kernel.unprivileged_bpf_disabled",
    "kernel.kexec_load_disabled",
    "kernel.sysrq",
    "kernel.modules_disabled",
    "kernel.perf_event_paranoid",
    "fs.suid_dumpable",
    "vm.max_map_count",
    "vm.mmap_min_addr",
    "user.max_user_namespaces",
];

pub fn is_irreversible_sysctl(key: &str, previous_val: &str, target_val: &str) -> bool {
    match key {
        "kernel.kexec_load_disabled" => previous_val == "0" && target_val == "1",
        "kernel.unprivileged_bpf_disabled" => target_val == "1" && previous_val != "1",
        "kernel.modules_disabled" => previous_val == "0" && target_val == "1",
        "kernel.yama.ptrace_scope" => target_val == "3" && previous_val != "3",
        _ => false,
    }
}

const ALLOWED_UNIT_DIRECTIVES: &[&str] = &[
    "ProtectSystem",
    "ProtectHome",
    "PrivateTmp",
    "PrivateDevices",
    "PrivateUsers",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectKernelLogs",
    "ProtectControlGroups",
    "ProtectClock",
    "ProtectHostname",
    "NoNewPrivileges",
    "LockPersonality",
    "RestrictSUIDSGID",
    "RestrictRealtime",
    "RestrictNamespaces",
    "RestrictAddressFamilies",
    "MemoryDenyWriteExecute",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
    "SystemCallArchitectures",
    "SystemCallFilter",
    "SystemCallErrorNumber",
    "ReadWritePaths",
    "ReadOnlyPaths",
    "InaccessiblePaths",
    "UMask",
];

const PATH_DIRECTIVES: &[&str] = &["ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths"];

pub fn is_additive_list_directive(directive: &str) -> bool {
    matches!(
        directive,
        "SystemCallFilter"
            | "RestrictAddressFamilies"
            | "CapabilityBoundingSet"
            | "AmbientCapabilities"
            | "RestrictNamespaces"
    )
}

pub fn validate_profile(profile: &Profile) -> Result<()> {
    ProfileLoader::validate_profile_name(&profile.meta.name)?;

    if profile.meta.rollback_timeout < 5 || profile.meta.rollback_timeout > 3600 {
        bail!(
            "rollback_timeout ({}) must be between 5 and 3600 seconds",
            profile.meta.rollback_timeout
        );
    }

    validate_firewall_config(profile)?;
    validate_resolved_config(profile)?;
    validate_health_checks(profile)?;
    validate_critical_units_guard(profile)?;
    validate_sshd_lockout_guard(profile)?;

    for (key, rule) in &profile.kernel.sysctl {
        validate_sysctl_key(key)?;
        validate_sysctl_rule(key, rule)?;
    }

    for target in &profile.services.hardening.targets {
        validate_unit_name(target)?;
    }

    for (directive, val) in &profile.services.hardening.directives {
        validate_unit_directive(directive)?;
        validate_toml_directive_value(directive, val)?;
    }

    for (unit, directives) in &profile.services.overrides {
        validate_unit_name(unit)?;
        for (directive, val) in directives {
            validate_unit_directive(directive)?;
            validate_toml_directive_value(directive, val)?;
        }
    }

    Ok(())
}

/// Whether a unit directive value switches the feature on (`yes`, `true`, `read-only`, ...).
fn directive_enabled(value: &toml::Value) -> bool {
    match value {
        toml::Value::Boolean(b) => *b,
        toml::Value::Integer(i) => *i != 0,
        toml::Value::String(s) => !matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "" | "no" | "false" | "0" | "off"
        ),
        _ => true,
    }
}

/// Critical recovery shells and core system infrastructure units that must never be
/// sandboxed or restarted via profile hardening (doing so can brick emergency/rescue
/// access or break system D-Bus, Polkit, journald, or logind).
pub fn is_protected_system_unit(unit: &str) -> bool {
    matches!(
        unit,
        "emergency.service"
            | "emergency.target"
            | "emergency@.service"
            | "rescue.service"
            | "rescue.target"
            | "rescue@.service"
            | "dbus.service"
            | "dbus-broker.service"
            | "polkit.service"
            | "systemd-journald.service"
            | "systemd-logind.service"
            | "secure-profiled.service"
    )
}

fn validate_critical_units_guard(profile: &Profile) -> Result<()> {
    for unit in profile
        .services
        .hardening
        .targets
        .iter()
        .chain(profile.services.overrides.keys())
    {
        if is_protected_system_unit(unit) {
            bail!(
                "Refusing to apply service hardening to critical system/recovery unit '{}'",
                unit
            );
        }
    }
    Ok(())
}

/// Sessions spawned by `sshd` inherit the service's mount namespace and `no_new_privs` flag, so
/// these two directives lock administrators out of *new* logins while existing sessions (and the
/// listening socket, and therefore any confirm/health check) keep working:
///
/// * `NoNewPrivileges` makes `sudo`, `su` and `passwd` fail inside every SSH session.
/// * `ProtectHome` hides `/home` from sshd, so `~/.ssh/authorized_keys` and home directories vanish.
fn validate_sshd_lockout_guard(profile: &Profile) -> Result<()> {
    const SSH_ALIAS_UNITS: [&str; 2] = ["sshd.service", "ssh.service"];
    const SSH_EXPLICIT_UNITS: [&str; 4] =
        ["sshd.service", "ssh.service", "sshd@.service", "ssh@.service"];
    let mut ssh_units: Vec<&str> = Vec::new();
    for target in &profile.services.hardening.targets {
        match target.as_str() {
            "@ssh-server" => ssh_units.extend(SSH_ALIAS_UNITS),
            t if SSH_EXPLICIT_UNITS.contains(&t) => ssh_units.push(t),
            _ => {}
        }
    }
    for unit in ssh_units {
        let mut effective = profile.services.hardening.directives.clone();
        if let Some(overrides) = profile.services.overrides.get(unit) {
            effective.extend(overrides.clone());
        }
        for (directive, why) in [
            (
                "NoNewPrivileges",
                "every SSH session would inherit no_new_privs, so sudo/su/passwd stop working for new logins",
            ),
            (
                "ProtectHome",
                "sshd could no longer read ~/.ssh/authorized_keys and sessions would lose /home",
            ),
        ] {
            if effective.get(directive).is_some_and(directive_enabled) {
                bail!(
                    "Refusing to apply {} to {}: {}. Set it to false/\"no\" for this unit in \
                     [services.overrides.\"{}\"] or drop the SSH server from the hardening targets",
                    directive,
                    unit,
                    why,
                    unit
                );
            }
        }
    }
    Ok(())
}

fn validate_health_checks(profile: &Profile) -> Result<()> {
    if let Some(host) = &profile.checks.verify_dns_host {
        let trimmed = host.trim();
        if trimmed.is_empty()
            || trimmed.len() > 253
            || trimmed != host
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        {
            bail!("Invalid checks.verify_dns_host '{}'", host);
        }
    }
    Ok(())
}

fn validate_firewall_config(profile: &Profile) -> Result<()> {
    if let Some(zone) = &profile.network.firewall.default_zone {
        validate_token(zone, "firewall default_zone")?;
    }
    for svc in &profile.network.firewall.open_services {
        validate_token(svc, "firewall service")?;
    }
    Ok(())
}

fn validate_resolved_config(profile: &Profile) -> Result<()> {
    if let Some(v) = &profile.network.resolved.dnssec {
        if !matches!(v.as_str(), "yes" | "no" | "allow-downgrade") {
            bail!("Invalid DNSSEC value '{}'", v);
        }
    }
    if let Some(v) = &profile.network.resolved.dns_over_tls {
        if !matches!(v.as_str(), "yes" | "no" | "opportunistic") {
            bail!("Invalid DNSOverTLS value '{}'", v);
        }
    }
    if let Some(v) = &profile.network.resolved.llmnr {
        if !matches!(v.as_str(), "yes" | "no" | "resolve") {
            bail!("Invalid LLMNR value '{}'", v);
        }
    }
    if let Some(v) = &profile.network.resolved.multicast_dns {
        if !matches!(v.as_str(), "yes" | "no" | "resolve") {
            bail!("Invalid MulticastDNS value '{}'", v);
        }
    }
    Ok(())
}

fn validate_token(val: &str, label: &str) -> Result<()> {
    if val.is_empty()
        || val.len() > 64
        || !val
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("Invalid {} '{}'", label, val);
    }
    Ok(())
}

pub fn validate_sysctl_key(key: &str) -> Result<()> {
    if key.is_empty() || key.starts_with('/') || key.contains("..") || key.contains('\0') {
        bail!("Unsafe sysctl key '{}'", key);
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        bail!("Invalid characters in sysctl key '{}'", key);
    }
    let allowed = ALLOWED_SYSCTL_EXACT.contains(&key)
        || ALLOWED_SYSCTL_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix));
    if !allowed {
        bail!("Sysctl key '{}' is not in the security allowlist", key);
    }
    Ok(())
}

fn validate_sysctl_rule(key: &str, rule: &SysctlRule) -> Result<()> {
    if let SysctlRule::OneOf { one_of } = rule {
        if one_of.is_empty() {
            bail!("one_of for sysctl key '{}' must not be empty", key);
        }
    }
    let raw = rule.target_string();
    if raw.is_empty() || raw.contains('\n') || raw.contains('\r') || raw.contains('\0') {
        bail!("Invalid value for sysctl key '{}'", key);
    }
    Ok(())
}

pub fn validate_unit_name(unit: &str) -> Result<()> {
    if unit.starts_with('@') {
        if matches!(unit, "@ssh-server" | "@web-server" | "@time-sync") {
            return Ok(());
        }
        bail!("Unknown unit group alias '{}'", unit);
    }
    if unit.is_empty()
        || unit.starts_with('-')
        || unit.contains('/')
        || unit.contains("..")
        || !unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))
    {
        bail!("Invalid systemd unit name '{}'", unit);
    }
    Ok(())
}

pub fn validate_unit_directive(directive: &str) -> Result<()> {
    if !ALLOWED_UNIT_DIRECTIVES.contains(&directive) {
        bail!(
            "Systemd directive '{}' is not permitted by security allowlist",
            directive
        );
    }
    Ok(())
}

pub fn validate_toml_directive_value(directive: &str, val: &toml::Value) -> Result<()> {
    match val {
        toml::Value::String(s) => validate_scalar_string(directive, s),
        toml::Value::Boolean(_) | toml::Value::Integer(_) => Ok(()),
        toml::Value::Array(arr) => {
            if arr.is_empty() {
                bail!("Empty array is not valid for directive '{}'", directive);
            }
            for item in arr {
                let Some(s) = item.as_str() else {
                    bail!("Array elements for directive '{}' must be strings", directive);
                };
                validate_scalar_string(directive, s)?;
            }
            Ok(())
        }
        _ => bail!("Unsupported TOML value type for directive '{}'", directive),
    }
}

fn validate_scalar_string(directive: &str, raw_val: &str) -> Result<()> {
    if raw_val.contains('\n')
        || raw_val.contains('\r')
        || raw_val.contains('\0')
        || raw_val.ends_with('\\')
    {
        bail!(
            "Control character or trailing backslash forbidden in directive '{}'",
            directive
        );
    }
    if PATH_DIRECTIVES.contains(&directive) {
        let path_part = raw_val.trim_start_matches('-');
        if !path_part.starts_with('/') || path_part.contains("..") {
            bail!(
                "Path directive '{}' requires an absolute canonical path, got '{}'",
                directive,
                raw_val
            );
        }
    }
    Ok(())
}
```

---

## `secure-profiled/src/backends/firewalld.rs`

```rust
use super::{
    AuditItem, AuditStatus, BackendOutcome, DiffItem, SubsystemBackend, SystemPaths,
};
use crate::profile::Profile;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use tracing::{info, warn};

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
struct FirewallManifest {
    managed_zone: String,
    /// Services that did not exist in runtime `managed_zone` before secure-profiled added them.
    #[serde(alias = "owned_services")]
    owned_runtime_services: Vec<String>,
    /// Services that did not exist in permanent `managed_zone` before secure-profiled persisted them.
    #[serde(default)]
    owned_permanent_services: Vec<String>,
    /// All services required/managed in `managed_zone` (including preexisting ones).
    #[serde(default)]
    managed_services: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct FirewallSnapshot {
    previous_zone: String,
    previous_manifest: FirewallManifest,
    target_zone: String,
    target_zone_preexisting_services: Vec<String>,
    #[serde(default)]
    target_zone_preexisting_permanent_services: Vec<String>,
}

#[derive(Debug, Clone)]
struct ProtectedService {
    service: &'static str,
    reason: &'static str,
}

pub struct FirewalldBackend;

impl FirewalldBackend {
    /// Stored in persistent state_dir (/var/lib/secure-profiled) so service ownership survives reboots.
    pub fn manifest_path(paths: &SystemPaths) -> std::path::PathBuf {
        paths.state_dir.join("firewalld-owned.json")
    }

    fn load_manifest(paths: &SystemPaths) -> FirewallManifest {
        fs::read_to_string(Self::manifest_path(paths))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_manifest(paths: &SystemPaths, manifest: &FirewallManifest) -> Result<()> {
        let p = Self::manifest_path(paths);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, serde_json::to_string_pretty(manifest)?)?;
        Ok(())
    }

    async fn is_available(paths: &SystemPaths) -> bool {
        if paths.dry_run_mode {
            return true;
        }
        paths.ops.is_unit_active("firewalld.service").await
    }

    /// Detects active remote management channels (SSH, Cockpit) that must remain reachable
    /// according to `preserve_ssh` / `preserve_cockpit` so switching to a restrictive zone
    /// (such as `drop` or `block`) never severs the administrator's session.
    async fn detect_protected_management_services(
        profile: &Profile,
        paths: &SystemPaths,
    ) -> Vec<ProtectedService> {
        let mut protected = Vec::new();
        if paths.dry_run_mode {
            return protected;
        }

        if profile.network.firewall.preserve_ssh {
            let ssh_unit_active = paths.ops.is_unit_active("sshd.service").await
                || paths.ops.is_unit_active("ssh.service").await
                || paths.ops.is_unit_active("sshd.socket").await;
            let remote_ssh_session = paths.ops.has_active_remote_ssh_session().await;
            let ssh_listening = paths.ops.is_tcp_port_listening(22).await;

            if remote_ssh_session || ssh_unit_active || ssh_listening {
                let reason = if remote_ssh_session {
                    "anti-lockout: active remote SSH session detected"
                } else {
                    "anti-lockout: sshd/ssh service is active"
                };
                protected.push(ProtectedService {
                    service: "ssh",
                    reason,
                });
            }
        }

        if profile.network.firewall.preserve_cockpit {
            let cockpit_active = paths.ops.is_unit_active("cockpit.socket").await
                || paths.ops.is_unit_active("cockpit.service").await;
            let cockpit_listening = paths.ops.is_tcp_port_listening(9090).await;

            if cockpit_active || cockpit_listening {
                protected.push(ProtectedService {
                    service: "cockpit",
                    reason: "anti-lockout: cockpit web console is active",
                });
            }
        }

        protected
    }

    /// Computes the effective list of firewalld services to open in the target zone:
    /// explicit `open_services` plus any auto-preserved management services (`ssh`, `cockpit`).
    async fn effective_open_services(
        profile: &Profile,
        paths: &SystemPaths,
    ) -> (Vec<String>, Vec<ProtectedService>) {
        let mut services = profile.network.firewall.open_services.clone();
        let protected = Self::detect_protected_management_services(profile, paths).await;
        for item in &protected {
            let svc_name = item.service.to_string();
            if !services.contains(&svc_name) {
                services.push(svc_name);
            }
        }
        (services, protected)
    }
}

#[async_trait]
impl SubsystemBackend for FirewalldBackend {
    fn name(&self) -> &'static str {
        "firewalld"
    }

    async fn diff(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<DiffItem>> {
        let mut items = Vec::new();
        let Some(target_zone) = &profile.network.firewall.default_zone else {
            return Ok(items);
        };
        if paths.dry_run_mode {
            items.push(DiffItem {
                subsystem: "firewalld".to_string(),
                key: "default_zone".to_string(),
                current: "<dry-run>".to_string(),
                target: target_zone.clone(),
                shadowed_by: None,
            });
            return Ok(items);
        }

        if !Self::is_available(paths).await {
            items.push(DiffItem {
                subsystem: "firewalld".to_string(),
                key: "default_zone".to_string(),
                current: "<firewalld inactive>".to_string(),
                target: if profile.network.firewall.required {
                    format!("{} (REQUIRED - will fail)", target_zone)
                } else {
                    format!("{} (skipped while inactive)", target_zone)
                },
                shadowed_by: None,
            });
            return Ok(items);
        }

        let current_zone = paths.ops.firewalld_default_zone().await?;
        if &current_zone != target_zone {
            items.push(DiffItem {
                subsystem: "firewalld".to_string(),
                key: "default_zone".to_string(),
                current: current_zone,
                target: target_zone.clone(),
                shadowed_by: None,
            });
        }

        let active_svcs = paths
            .ops
            .firewalld_runtime_services(target_zone)
            .await
            .unwrap_or_default();
        let (effective_svcs, protected) = Self::effective_open_services(profile, paths).await;
        for svc in &effective_svcs {
            if !active_svcs.contains(svc) {
                let target_label = if let Some(p) = protected.iter().find(|p| p.service == svc) {
                    format!("enabled ({})", p.reason)
                } else {
                    "enabled".to_string()
                };
                items.push(DiffItem {
                    subsystem: "firewalld".to_string(),
                    key: format!("service:{}", svc),
                    current: "<disabled>".to_string(),
                    target: target_label,
                    shadowed_by: None,
                });
            }
        }
        Ok(items)
    }

    async fn audit(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<AuditItem>> {
        let mut items = Vec::new();
        let Some(expected_zone) = &profile.network.firewall.default_zone else {
            return Ok(items);
        };
        if paths.dry_run_mode {
            return Ok(items);
        }

        if !Self::is_available(paths).await {
            let required = profile.network.firewall.required;
            items.push(AuditItem {
                subsystem: "firewalld".to_string(),
                key: "default_zone".to_string(),
                status: if required {
                    AuditStatus::Drift
                } else {
                    AuditStatus::Unsupported
                },
                compliant: false,
                expected: expected_zone.clone(),
                actual: "<firewalld inactive>".to_string(),
                note: Some(if required {
                    "firewalld.service is required by this profile but is not active".to_string()
                } else {
                    "firewalld.service is not active on this host".to_string()
                }),
            });
            return Ok(items);
        }

        let actual_zone = paths.ops.firewalld_default_zone().await?;
        let zone_ok = &actual_zone == expected_zone;
        items.push(AuditItem {
            subsystem: "firewalld".to_string(),
            key: "default_zone".to_string(),
            status: if zone_ok {
                AuditStatus::Pass
            } else {
                AuditStatus::Drift
            },
            compliant: zone_ok,
            expected: expected_zone.clone(),
            actual: actual_zone.clone(),
            note: None,
        });

        let active_services = paths
            .ops
            .firewalld_runtime_services(&actual_zone)
            .await
            .unwrap_or_default();
        let (effective_svcs, protected) = Self::effective_open_services(profile, paths).await;
        for svc in &effective_svcs {
            let present = active_services.contains(svc);
            let note = protected
                .iter()
                .find(|p| p.service == svc)
                .map(|p| p.reason.to_string());
            items.push(AuditItem {
                subsystem: "firewalld".to_string(),
                key: format!("service:{}", svc),
                status: if present {
                    AuditStatus::Pass
                } else {
                    AuditStatus::Drift
                },
                compliant: present,
                expected: "enabled".to_string(),
                actual: if present {
                    "enabled".to_string()
                } else {
                    "missing".to_string()
                },
                note,
            });
        }
        Ok(items)
    }

    async fn capture_snapshot(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<()> {
        if paths.dry_run_mode {
            return Ok(());
        }
        let Some(target_zone) = &profile.network.firewall.default_zone else {
            return Ok(());
        };
        if !Self::is_available(paths).await {
            if profile.network.firewall.required {
                bail!(
                    "Profile '{}' requires firewalld.service, which is not active",
                    profile.meta.name
                );
            }
            return Ok(());
        }
        let previous_zone = paths.ops.firewalld_default_zone().await?.trim().to_string();
        let target_zone_preexisting_services = paths
            .ops
            .firewalld_runtime_services(target_zone)
            .await
            .unwrap_or_default();
        let target_zone_preexisting_permanent_services = paths
            .ops
            .firewalld_permanent_services(target_zone)
            .await
            .unwrap_or_default();

        let snap = FirewallSnapshot {
            previous_zone,
            previous_manifest: Self::load_manifest(paths),
            target_zone: target_zone.clone(),
            target_zone_preexisting_services,
            target_zone_preexisting_permanent_services,
        };
        fs::write(
            snap_dir.join("firewalld.json"),
            serde_json::to_string_pretty(&snap)?,
        )?;
        Ok(())
    }

    async fn apply_runtime(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        if paths.dry_run_mode {
            return Ok(BackendOutcome::default());
        }
        let Some(zone) = &profile.network.firewall.default_zone else {
            return Ok(BackendOutcome::default());
        };
        if !Self::is_available(paths).await {
            if profile.network.firewall.required {
                bail!(
                    "Profile '{}' requires firewalld.service, which is not active",
                    profile.meta.name
                );
            }
            warn!(
                "firewalld.service is not active; skipping firewall zone '{}' for profile '{}'",
                zone, profile.meta.name
            );
            return Ok(BackendOutcome::default());
        }

        let valid_zones = paths.ops.firewalld_zones().await.unwrap_or_default();
        if !valid_zones.is_empty() && !valid_zones.contains(zone) {
            bail!(
                "Target firewalld zone '{}' does not exist (available: {:?})",
                zone,
                valid_zones
            );
        }

        let (effective_svcs, protected) = Self::effective_open_services(profile, paths).await;
        for item in &protected {
            if !profile
                .network
                .firewall
                .open_services
                .iter()
                .any(|s| s == item.service)
            {
                info!(
                    "Keeping firewalld service '{}' open in zone '{}' ({})",
                    item.service, zone, item.reason
                );
            }
        }

        let prev_manifest = Self::load_manifest(paths);
        for old_svc in &prev_manifest.owned_runtime_services {
            if prev_manifest.managed_zone != *zone || !effective_svcs.contains(old_svc) {
                paths
                    .ops
                    .firewalld_remove_runtime_service(&prev_manifest.managed_zone, old_svc)
                    .await
                    .ok();
            }
        }

        // Enable required + anti-lockout management services in the target zone BEFORE switching
        // default_zone and fail fast on error so a failure never strands a remote administrator.
        let _ = timeout_secs;
        let existing = paths
            .ops
            .firewalld_runtime_services(zone)
            .await
            .with_context(|| format!("Failed reading runtime services for zone '{}'", zone))?;
        let preserved_perm: Vec<String> = if prev_manifest.managed_zone == *zone {
            prev_manifest.owned_permanent_services.clone()
        } else {
            Vec::new()
        };
        let mut newly_owned_runtime = Vec::new();
        let mut newly_managed = Vec::new();
        for svc in &effective_svcs {
            let was_already_owned_rt = prev_manifest.managed_zone == *zone
                && prev_manifest.owned_runtime_services.contains(svc);
            if !existing.contains(svc) {
                // Pass timeout=0: rollback is managed deterministically via FirewallManifest
                // and the transient systemd timer, avoiding firewalld's internal `_timeouts`
                // dict which crashes `setDefaultZone()` -> `fw.reload()` on Python 3.15.
                paths
                    .ops
                    .firewalld_add_runtime_service(zone, svc, 0)
                    .await
                    .with_context(|| {
                        format!(
                            "Failed enabling required firewalld service '{}' in zone '{}'",
                            svc, zone
                        )
                    })?;
                newly_owned_runtime.push(svc.clone());
            } else if was_already_owned_rt {
                newly_owned_runtime.push(svc.clone());
            }
            newly_managed.push(svc.clone());
            Self::save_manifest(
                paths,
                &FirewallManifest {
                    managed_zone: zone.clone(),
                    owned_runtime_services: newly_owned_runtime.clone(),
                    owned_permanent_services: preserved_perm.clone(),
                    managed_services: newly_managed.clone(),
                },
            )?;
        }

        let current_zone = paths.ops.firewalld_default_zone().await.unwrap_or_default();
        if current_zone != *zone {
            paths
                .ops
                .firewalld_set_default_zone(zone)
                .await
                .with_context(|| format!("Failed setting default firewalld zone to '{}'", zone))?;
        }

        Self::save_manifest(
            paths,
            &FirewallManifest {
                managed_zone: zone.clone(),
                owned_runtime_services: newly_owned_runtime,
                owned_permanent_services: preserved_perm,
                managed_services: newly_managed,
            },
        )?;

        info!("Applied runtime firewalld zone '{}'", zone);
        Ok(BackendOutcome::default())
    }

    async fn persist_confirmed(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<BackendOutcome> {
        if paths.dry_run_mode {
            return Ok(BackendOutcome::default());
        }
        let Some(zone) = &profile.network.firewall.default_zone else {
            return Ok(BackendOutcome::default());
        };
        if !Self::is_available(paths).await {
            if profile.network.firewall.required {
                bail!(
                    "Profile '{}' requires firewalld.service, which is not active",
                    profile.meta.name
                );
            }
            return Ok(BackendOutcome::default());
        }

        let perm_services = paths
            .ops
            .firewalld_permanent_services(zone)
            .await
            .with_context(|| format!("Failed reading permanent services for zone '{}'", zone))?;
        let manifest = Self::load_manifest(paths);

        let to_persist = if manifest.managed_services.is_empty() {
            manifest.owned_runtime_services.clone()
        } else {
            manifest.managed_services.clone()
        };

        let snap_file = snap_dir.join("firewalld.json");
        if snap_file.exists() {
            let snap: FirewallSnapshot = serde_json::from_str(&fs::read_to_string(&snap_file)?)?;
            let prev_zone = &snap.previous_manifest.managed_zone;
            if !prev_zone.is_empty() && !snap.previous_manifest.owned_permanent_services.is_empty() {
                if prev_zone == zone {
                    for old_svc in &snap.previous_manifest.owned_permanent_services {
                        if !to_persist.contains(old_svc) && perm_services.contains(old_svc) {
                            paths
                                .ops
                                .firewalld_remove_permanent_service(zone, old_svc)
                                .await
                                .with_context(|| {
                                    format!(
                                        "Failed removing stale service '{}' from permanent zone '{}'",
                                        old_svc, zone
                                    )
                                })?;
                        }
                    }
                } else {
                    let prev_perm_services = paths
                        .ops
                        .firewalld_permanent_services(prev_zone)
                        .await
                        .with_context(|| {
                            format!(
                                "Failed reading permanent services for previous zone '{}'",
                                prev_zone
                            )
                        })?;
                    for old_svc in &snap.previous_manifest.owned_permanent_services {
                        if prev_perm_services.contains(old_svc) {
                            paths
                                .ops
                                .firewalld_remove_permanent_service(prev_zone, old_svc)
                                .await
                                .with_context(|| {
                                    format!(
                                        "Failed removing stale service '{}' from previous permanent zone '{}'",
                                        old_svc, prev_zone
                                    )
                                })?;
                        }
                    }
                }
            }
        }

        let current_zone = paths.ops.firewalld_default_zone().await.unwrap_or_default();
        if current_zone != *zone {
            paths
                .ops
                .firewalld_set_default_zone(zone)
                .await
                .with_context(|| format!("Failed persisting default firewalld zone '{}'", zone))?;
        }

        let mut updated_manifest = manifest;
        updated_manifest
            .owned_permanent_services
            .retain(|svc| to_persist.contains(svc));

        // Services are enabled with timeout=0 at apply time, so their runtime state is already
        // final. Never remove and re-add them here: that briefly closes e.g. `ssh`, and if the
        // re-add failed it would stay closed (rollback only restores services this tool owns).
        let runtime_services = paths
            .ops
            .firewalld_runtime_services(zone)
            .await
            .with_context(|| format!("Failed reading runtime services for zone '{}'", zone))?;
        for svc in &to_persist {
            if !runtime_services.contains(svc) {
                paths
                    .ops
                    .firewalld_add_runtime_service(zone, svc, 0)
                    .await
                    .with_context(|| {
                        format!("Failed enabling runtime service '{}' in '{}'", svc, zone)
                    })?;
            }
            if !perm_services.contains(svc) {
                paths
                    .ops
                    .firewalld_add_permanent_service(zone, svc)
                    .await
                    .with_context(|| {
                        format!(
                            "Failed persisting permanent firewalld service '{}' in zone '{}'",
                            svc, zone
                        )
                    })?;
                if !updated_manifest.owned_permanent_services.contains(svc) {
                    updated_manifest.owned_permanent_services.push(svc.clone());
                }
                Self::save_manifest(paths, &updated_manifest)?;
            }
        }
        Self::save_manifest(paths, &updated_manifest)?;
        Ok(BackendOutcome::default())
    }

    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome> {
        if paths.dry_run_mode {
            return Ok(BackendOutcome::default());
        }
        let snap_file = snap_dir.join("firewalld.json");
        if snap_file.exists() {
            let snap: FirewallSnapshot = serde_json::from_str(&fs::read_to_string(snap_file)?)?;
            let current_manifest = Self::load_manifest(paths);

            // 1. Revert any runtime services owned in the current zone that were not preexisting
            for svc in &current_manifest.owned_runtime_services {
                if !snap.target_zone_preexisting_services.contains(svc) {
                    paths
                        .ops
                        .firewalld_remove_runtime_service(&current_manifest.managed_zone, svc)
                        .await
                        .ok();
                }
            }

            // 2. Revert any permanent services added during a partially completed `confirm`
            for svc in &current_manifest.owned_permanent_services {
                if !snap.target_zone_preexisting_permanent_services.contains(svc) {
                    paths
                        .ops
                        .firewalld_remove_permanent_service(&current_manifest.managed_zone, svc)
                        .await
                        .ok();
                }
            }

            // 3. Re-add any permanent services from `previous_manifest` that `confirm` had removed
            let prev_zone = &snap.previous_manifest.managed_zone;
            if !prev_zone.is_empty() && !snap.previous_manifest.owned_permanent_services.is_empty() {
                if let Ok(cur_prev_perm) = paths.ops.firewalld_permanent_services(prev_zone).await {
                    for svc in &snap.previous_manifest.owned_permanent_services {
                        if !cur_prev_perm.contains(svc) {
                            paths
                                .ops
                                .firewalld_add_permanent_service(prev_zone, svc)
                                .await
                                .ok();
                        }
                    }
                }
            }

            let current_zone = paths.ops.firewalld_default_zone().await.unwrap_or_default();
            if current_zone != snap.previous_zone {
                paths
                    .ops
                    .firewalld_set_default_zone(&snap.previous_zone)
                    .await?;
            }

            for svc in &snap.previous_manifest.owned_runtime_services {
                paths
                    .ops
                    .firewalld_add_runtime_service(&snap.previous_zone, svc, 0)
                    .await
                    .ok();
            }

            Self::save_manifest(paths, &snap.previous_manifest)?;
        }
        Ok(BackendOutcome::default())
    }
}
```

---

## `secure-profiled/src/backends/mod.rs`

```rust
pub mod firewalld;
pub mod resolved;
pub mod sysctl;
pub mod units;

use crate::profile::Profile;
use crate::sys_ops::{LiveSystemOps, SystemOps};
use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditStatus {
    Pass,
    Drift,
    Unsupported,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditItem {
    pub subsystem: String,
    pub key: String,
    pub expected: String,
    pub actual: String,
    pub status: AuditStatus,
    pub compliant: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffItem {
    pub subsystem: String,
    pub key: String,
    pub current: String,
    pub target: String,
    pub shadowed_by: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct BackendOutcome {
    pub pending_reboot_reasons: Vec<String>,
}

#[derive(Clone)]
pub struct SystemPaths {
    pub state_dir: PathBuf,
    pub run_root: PathBuf,
    pub etc_root: PathBuf,
    pub dry_run_mode: bool,
    pub ops: Arc<dyn SystemOps>,
}

impl SystemPaths {
    pub fn live(state_dir: PathBuf, run_root: PathBuf, etc_root: PathBuf, dry_run_mode: bool) -> Self {
        Self {
            state_dir,
            run_root,
            etc_root,
            dry_run_mode,
            ops: Arc::new(LiveSystemOps),
        }
    }
}

#[async_trait]
pub trait SubsystemBackend: Send + Sync {
    fn name(&self) -> &'static str;

    async fn diff(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<DiffItem>>;
    async fn audit(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<AuditItem>>;

    async fn capture_snapshot(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<()>;
    async fn apply_runtime(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        timeout_secs: u64,
    ) -> Result<BackendOutcome>;
    async fn persist_confirmed(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<BackendOutcome>;
    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome>;
}

pub fn atomic_write_synced(target: &Path, content: &str) -> Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = target.with_extension("conf.tmp");
    {
        let mut file = File::create(&tmp)
            .with_context(|| format!("Failed creating temp file {}", tmp.display()))?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
    }
    fs::rename(&tmp, target)
        .with_context(|| format!("Failed renaming {} to {}", tmp.display(), target.display()))?;
    if let Some(parent) = target.parent() {
        if let Ok(dir_file) = File::open(parent) {
            dir_file.sync_all().ok();
        }
    }
    Ok(())
}

pub async fn relabel_if_selinux(paths: &SystemPaths, target: &Path) {
    if paths.dry_run_mode {
        return;
    }
    paths.ops.restorecon(target).await;
}
```

---

## `secure-profiled/src/backends/resolved.rs`

```rust
use super::{
    atomic_write_synced, relabel_if_selinux, AuditItem, AuditStatus, BackendOutcome, DiffItem,
    SubsystemBackend, SystemPaths,
};
use crate::profile::Profile;
use anyhow::{bail, Result};
use async_trait::async_trait;
use std::fs;
use std::path::Path;
use tracing::warn;

pub struct ResolvedBackend;

const MANAGED_REL: &str = "systemd/resolved.conf.d/80-secure-profiled-managed.conf";
const PENDING_REL: &str = "systemd/resolved.conf.d/85-secure-profiled-pending.conf";

impl ResolvedBackend {
    fn has_any_setting(profile: &Profile) -> bool {
        let r = &profile.network.resolved;
        r.dnssec.is_some()
            || r.dns_over_tls.is_some()
            || r.llmnr.is_some()
            || r.multicast_dns.is_some()
    }

    fn render(profile: &Profile) -> String {
        let mut lines = vec![
            format!("# Managed by secure-profiled (profile: {})", profile.meta.name),
            "[Resolve]".to_string(),
        ];
        if let Some(v) = &profile.network.resolved.dnssec {
            lines.push(format!("DNSSEC={}", v));
        }
        if let Some(v) = &profile.network.resolved.dns_over_tls {
            lines.push(format!("DNSOverTLS={}", v));
        }
        if let Some(v) = &profile.network.resolved.llmnr {
            lines.push(format!("LLMNR={}", v));
        }
        if let Some(v) = &profile.network.resolved.multicast_dns {
            lines.push(format!("MulticastDNS={}", v));
        }
        lines.join("\n") + "\n"
    }

    async fn is_available(paths: &SystemPaths) -> bool {
        if paths.dry_run_mode {
            return true;
        }
        paths.ops.is_unit_active("systemd-resolved.service").await
    }

    async fn reload_resolved(paths: &SystemPaths) -> Result<()> {
        if paths.dry_run_mode {
            return Ok(());
        }
        // Prefer SIGHUP reload (`systemctl reload`) so systemd-resolved keeps per-link DNS
        // servers pushed by NetworkManager/DHCP intact without temporary resolution loss.
        if paths
            .ops
            .run_systemctl(&["reload", "systemd-resolved.service"])
            .await
            .is_err()
        {
            paths
                .ops
                .run_systemctl(&["try-reload-or-restart", "systemd-resolved.service"])
                .await?;
        }
        Ok(())
    }
}

#[async_trait]
impl SubsystemBackend for ResolvedBackend {
    fn name(&self) -> &'static str {
        "resolved"
    }

    async fn diff(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<DiffItem>> {
        let mut items = Vec::new();
        if !Self::has_any_setting(profile) {
            return Ok(items);
        }
        if !Self::is_available(paths).await {
            items.push(DiffItem {
                subsystem: "resolved".to_string(),
                key: MANAGED_REL.to_string(),
                current: "<systemd-resolved inactive>".to_string(),
                target: if profile.network.resolved.required {
                    format!("profile '{}' (REQUIRED - will fail)", profile.meta.name)
                } else {
                    format!("profile '{}' (skipped while inactive)", profile.meta.name)
                },
                shadowed_by: None,
            });
            return Ok(items);
        }

        let target_content = Self::render(profile);
        let etc_file = paths.etc_root.join(MANAGED_REL);
        let current_content = fs::read_to_string(&etc_file).unwrap_or_default();

        if current_content != target_content {
            items.push(DiffItem {
                subsystem: "resolved".to_string(),
                key: MANAGED_REL.to_string(),
                current: if current_content.is_empty() {
                    "<not configured>".to_string()
                } else {
                    "<existing drop-in>".to_string()
                },
                target: format!("profile '{}'", profile.meta.name),
                shadowed_by: None,
            });
        }
        Ok(items)
    }

    async fn audit(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<AuditItem>> {
        if !Self::has_any_setting(profile) {
            return Ok(Vec::new());
        }
        if !Self::is_available(paths).await {
            let required = profile.network.resolved.required;
            return Ok(vec![AuditItem {
                subsystem: "resolved".to_string(),
                key: MANAGED_REL.to_string(),
                status: if required {
                    AuditStatus::Drift
                } else {
                    AuditStatus::Unsupported
                },
                compliant: false,
                expected: format!("drop-in for '{}'", profile.meta.name),
                actual: "<systemd-resolved inactive>".to_string(),
                note: Some(if required {
                    "systemd-resolved.service is required by this profile but is not active"
                        .to_string()
                } else {
                    "systemd-resolved.service is not active on this host".to_string()
                }),
            }]);
        }

        let expected = Self::render(profile);
        let etc_file = paths.etc_root.join(MANAGED_REL);
        let actual = fs::read_to_string(&etc_file).unwrap_or_default();
        let file_ok = actual == expected;
        let mut items = vec![AuditItem {
            subsystem: "resolved".to_string(),
            key: MANAGED_REL.to_string(),
            status: if file_ok {
                AuditStatus::Pass
            } else {
                AuditStatus::Drift
            },
            compliant: file_ok,
            expected: format!("drop-in for '{}'", profile.meta.name),
            actual: if file_ok {
                "matches".to_string()
            } else {
                "drift or missing".to_string()
            },
            note: None,
        }];

        if !paths.dry_run_mode {
            let live = paths.ops.resolved_live_properties().await;
            let checks = [
                ("DNSSEC", profile.network.resolved.dnssec.as_deref()),
                ("DNSOverTLS", profile.network.resolved.dns_over_tls.as_deref()),
                ("LLMNR", profile.network.resolved.llmnr.as_deref()),
                ("MulticastDNS", profile.network.resolved.multicast_dns.as_deref()),
            ];
            for (key, exp_opt) in checks {
                let Some(exp) = exp_opt else {
                    continue;
                };
                if let Some(live_val) = live.get(key) {
                    let ok = live_val == exp;
                    items.push(AuditItem {
                        subsystem: "resolved".to_string(),
                        key: key.to_string(),
                        status: if ok {
                            AuditStatus::Pass
                        } else {
                            AuditStatus::Drift
                        },
                        compliant: ok,
                        expected: exp.to_string(),
                        actual: live_val.clone(),
                        note: if ok {
                            None
                        } else {
                            Some("Live D-Bus property overridden by higher-priority drop-in".to_string())
                        },
                    });
                }
            }
        }
        Ok(items)
    }

    async fn capture_snapshot(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<()> {
        if Self::has_any_setting(profile) && !Self::is_available(paths).await {
            if profile.network.resolved.required {
                bail!(
                    "Profile '{}' requires systemd-resolved.service, which is not active",
                    profile.meta.name
                );
            }
            return Ok(());
        }
        let etc_file = paths.etc_root.join(MANAGED_REL);
        if etc_file.exists() {
            fs::copy(&etc_file, snap_dir.join("resolved-etc.conf"))?;
        }
        Ok(())
    }

    async fn apply_runtime(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        if !Self::has_any_setting(profile) {
            return Ok(BackendOutcome::default());
        }
        if !Self::is_available(paths).await {
            if profile.network.resolved.required {
                bail!(
                    "Profile '{}' requires systemd-resolved.service, which is not active",
                    profile.meta.name
                );
            }
            warn!(
                "systemd-resolved.service is not active; skipping resolved drop-in for profile '{}'",
                profile.meta.name
            );
            return Ok(BackendOutcome::default());
        }
        let run_pending = paths.run_root.join(PENDING_REL);
        atomic_write_synced(&run_pending, &Self::render(profile))?;
        Self::reload_resolved(paths).await?;
        Ok(BackendOutcome::default())
    }

    async fn persist_confirmed(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _snap_dir: &Path,
    ) -> Result<BackendOutcome> {
        if !Self::has_any_setting(profile) {
            return Ok(BackendOutcome::default());
        }
        if !Self::is_available(paths).await {
            if profile.network.resolved.required {
                bail!(
                    "Profile '{}' requires systemd-resolved.service, which is not active",
                    profile.meta.name
                );
            }
            return Ok(BackendOutcome::default());
        }
        let etc_file = paths.etc_root.join(MANAGED_REL);
        atomic_write_synced(&etc_file, &Self::render(profile))?;
        relabel_if_selinux(paths, &etc_file).await;

        let run_pending = paths.run_root.join(PENDING_REL);
        if run_pending.exists() {
            fs::remove_file(&run_pending).ok();
            if let Some(parent) = run_pending.parent() {
                fs::remove_dir(parent).ok();
            }
        }
        Self::reload_resolved(paths).await?;
        Ok(BackendOutcome::default())
    }

    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome> {
        let run_pending = paths.run_root.join(PENDING_REL);
        let had_pending = run_pending.exists();
        if had_pending {
            fs::remove_file(&run_pending)?;
            if let Some(parent) = run_pending.parent() {
                fs::remove_dir(parent).ok();
            }
        }

        let etc_file = paths.etc_root.join(MANAGED_REL);
        let etc_bak = snap_dir.join("resolved-etc.conf");
        let mut changed = had_pending;
        if etc_bak.exists() {
            let orig = fs::read_to_string(&etc_bak)?;
            if fs::read_to_string(&etc_file).ok().as_deref() != Some(orig.as_str()) {
                atomic_write_synced(&etc_file, &orig)?;
                relabel_if_selinux(paths, &etc_file).await;
                changed = true;
            }
        } else if etc_file.exists() {
            fs::remove_file(&etc_file)?;
            if let Some(parent) = etc_file.parent() {
                fs::remove_dir(parent).ok();
            }
            changed = true;
        }

        if changed {
            Self::reload_resolved(paths).await?;
        }
        Ok(BackendOutcome::default())
    }
}
```

---

## `secure-profiled/src/backends/sysctl.rs`

```rust
use super::{
    atomic_write_synced, relabel_if_selinux, AuditItem, AuditStatus, BackendOutcome, DiffItem,
    SubsystemBackend, SystemPaths,
};
use crate::profile::{Profile, SysctlRule};
use crate::validation::is_irreversible_sysctl;
use anyhow::Result;
use async_trait::async_trait;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::{debug, warn};

pub struct SysctlBackend;

const MANAGED_FILE: &str = "80-secure-profiled-managed.conf";
const PENDING_FILE: &str = "85-secure-profiled-pending.conf";
const MANAGED_REL: &str = "sysctl.d/80-secure-profiled-managed.conf";
const PENDING_REL: &str = "sysctl.d/85-secure-profiled-pending.conf";

/// The setting a `sysctl.d` file applied after our managed drop-in would impose on reboot.
struct Shadow {
    file: String,
    value: String,
}

impl SysctlBackend {
    /// Renders only kernel-supported keys and preserves already-compliant host values for
    /// directional (`min` / `max`) rules so reboot persistence never downgrades stronger
    /// distro defaults or fails on disabled subsystems (such as `ipv6.disable=1`).
    /// Note: `OneOf` rules deliberately always render `target_string()` (`one_of[0]`) so a
    /// temporary one-way kernel state (e.g. `unprivileged_bpf_disabled = 1`) is never
    /// persisted as a permanent boot-time lock.
    fn render_effective(profile: &Profile, paths: &SystemPaths) -> String {
        let mut lines = vec![
            format!("# Managed by secure-profiled (profile: {})", profile.meta.name),
            "# Do not edit manually; changes will be overwritten.".to_string(),
            String::new(),
        ];
        for (key, rule) in &profile.kernel.sysctl {
            if paths.dry_run_mode {
                lines.push(format!("{} = {}", key, rule.target_string()));
                continue;
            }
            let Some(live) = paths.ops.read_proc_sys(key) else {
                continue;
            };
            let effective_val = match rule {
                SysctlRule::Min { .. } | SysctlRule::Max { .. } if rule.is_compliant(&live) => live,
                _ => rule.target_string(),
            };
            lines.push(format!("{} = {}", key, effective_val));
        }
        lines.join("\n") + "\n"
    }

    fn write_live_key(paths: &SystemPaths, key: &str, value: &str) -> Result<()> {
        if paths.dry_run_mode {
            return Ok(());
        }
        paths.ops.write_proc_sys(key, value)
    }

    /// Finds the file that decides `key` after our managed drop-in on the next boot.
    ///
    /// Mirrors `systemd-sysctl`: the first directory (`/etc`, `/run`, vendor dirs) providing a
    /// given file name wins and a masked entry (symlink to `/dev/null` or empty file) hides lower
    /// priority files of that name; files are applied in file-name order and the last writer wins.
    fn find_shadowing(paths: &SystemPaths, key: &str) -> Option<Shadow> {
        let mut dirs = vec![
            paths.etc_root.join("sysctl.d"),
            paths.run_root.join("sysctl.d"),
        ];
        dirs.extend(paths.ops.vendor_sysctl_dirs());

        let mut effective: BTreeMap<String, Option<PathBuf>> = BTreeMap::new();
        for dir in dirs {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("conf") {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|s| s.to_str()).map(str::to_string)
                else {
                    continue;
                };
                if effective.contains_key(&name) {
                    continue;
                }
                let masked = fs::canonicalize(&path).is_ok_and(|real| real == Path::new("/dev/null"))
                    || fs::metadata(&path).is_ok_and(|m| m.len() == 0);
                effective.insert(name, if masked { None } else { Some(path) });
            }
        }

        let mut winner = None;
        for (name, path) in effective {
            let Some(path) = path else {
                continue;
            };
            if name.as_str() <= MANAGED_FILE || name == PENDING_FILE {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') || trimmed.starts_with(';') {
                    continue;
                }
                let trimmed = trimmed.trim_start_matches('-');
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim().replace('/', ".") == key {
                        winner = Some(Shadow {
                            file: path.display().to_string(),
                            value: v.split_whitespace().collect::<Vec<_>>().join(" "),
                        });
                    }
                }
            }
        }
        winner
    }

    /// A later-applied file only matters when the value it imposes breaks the rule.
    fn conflicting_shadow(paths: &SystemPaths, key: &str, rule: &SysctlRule) -> Option<Shadow> {
        Self::find_shadowing(paths, key).filter(|s| !rule.is_compliant(&s.value))
    }
}

#[async_trait]
impl SubsystemBackend for SysctlBackend {
    fn name(&self) -> &'static str {
        "sysctl"
    }

    async fn diff(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<DiffItem>> {
        let mut items = Vec::new();
        for (key, rule) in &profile.kernel.sysctl {
            let current = paths
                .ops
                .read_proc_sys(key)
                .unwrap_or_else(|| "<unsupported>".to_string());
            let shadowed = Self::conflicting_shadow(paths, key, rule)
                .map(|s| format!("{} (sets {})", s.file, s.value));
            let satisfied = current != "<unsupported>" && rule.is_compliant(&current);

            if !satisfied || shadowed.is_some() {
                items.push(DiffItem {
                    subsystem: "sysctl".to_string(),
                    key: key.clone(),
                    current,
                    target: rule.display_expected(),
                    shadowed_by: shadowed,
                });
            }
        }
        Ok(items)
    }

    async fn audit(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<AuditItem>> {
        let mut items = Vec::new();
        for (key, rule) in &profile.kernel.sysctl {
            let expected = rule.display_expected();
            let shadowed = Self::conflicting_shadow(paths, key, rule);
            match paths.ops.read_proc_sys(key) {
                Some(actual) => {
                    let val_ok = rule.is_compliant(&actual);
                    let compliant = val_ok && shadowed.is_none();
                    let status = if compliant {
                        AuditStatus::Pass
                    } else {
                        AuditStatus::Drift
                    };
                    let note = if let Some(s) = shadowed {
                        Some(format!(
                            "Shadowed by {} (sets {}; will override on reboot)",
                            s.file, s.value
                        ))
                    } else if val_ok && actual != rule.target_string() {
                        Some(format!("Host value ({}) satisfies rule ({})", actual, expected))
                    } else {
                        None
                    };
                    items.push(AuditItem {
                        subsystem: "sysctl".to_string(),
                        key: key.clone(),
                        status,
                        compliant,
                        expected,
                        actual,
                        note,
                    });
                }
                None => {
                    items.push(AuditItem {
                        subsystem: "sysctl".to_string(),
                        key: key.clone(),
                        status: AuditStatus::Unsupported,
                        compliant: false,
                        expected,
                        actual: "<not supported by kernel>".to_string(),
                        note: Some("Kernel does not expose this sysctl parameter".to_string()),
                    });
                }
            }
        }
        Ok(items)
    }

    async fn capture_snapshot(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<()> {
        let mut live_values = HashMap::new();
        for key in profile.kernel.sysctl.keys() {
            if let Some(val) = paths.ops.read_proc_sys(key) {
                live_values.insert(key.clone(), val);
            }
        }
        fs::write(
            snap_dir.join("sysctl-live.json"),
            serde_json::to_string_pretty(&live_values)?,
        )?;

        let etc_file = paths.etc_root.join(MANAGED_REL);
        if etc_file.exists() {
            fs::copy(&etc_file, snap_dir.join("sysctl-etc.conf"))?;
        }
        Ok(())
    }

    async fn apply_runtime(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        let mut outcome = BackendOutcome::default();
        let run_pending = paths.run_root.join(PENDING_REL);
        atomic_write_synced(&run_pending, &Self::render_effective(profile, paths))?;

        let mut deferred_irreversible: Vec<(String, String, String)> = Vec::new();

        for (key, rule) in &profile.kernel.sysctl {
            let target = rule.target_string();
            if paths.dry_run_mode {
                Self::write_live_key(paths, key, &target)?;
                continue;
            }
            let Some(live) = paths.ops.read_proc_sys(key) else {
                warn!("Sysctl key '{}' is unsupported on this kernel", key);
                continue;
            };
            if rule.is_compliant(&live) {
                continue;
            }
            // Kernel already holds a one-way lock (e.g. live='1', target='0'): cannot lower at
            // runtime without rebooting, so record pending_reboot instead of failing apply.
            if is_irreversible_sysctl(key, &target, &live) {
                let msg = format!(
                    "{}: cannot lower {} -> {} at runtime (will apply on reboot)",
                    key, live, target
                );
                warn!("{}", msg);
                outcome.pending_reboot_reasons.push(msg);
                continue;
            }
            if is_irreversible_sysctl(key, &live, &target) {
                deferred_irreversible.push((key.clone(), live, target));
                continue;
            }
            Self::write_live_key(paths, key, &target)?;
        }

        for (key, live, target) in deferred_irreversible {
            outcome.pending_reboot_reasons.push(format!(
                "{}: transition {} -> {} is one-way until reboot",
                key, live, target
            ));
            Self::write_live_key(paths, &key, &target)?;
        }

        Ok(outcome)
    }

    async fn persist_confirmed(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _snap_dir: &Path,
    ) -> Result<BackendOutcome> {
        let etc_file = paths.etc_root.join(MANAGED_REL);
        atomic_write_synced(&etc_file, &Self::render_effective(profile, paths))?;
        relabel_if_selinux(paths, &etc_file).await;

        let run_pending = paths.run_root.join(PENDING_REL);
        if run_pending.exists() {
            fs::remove_file(run_pending).ok();
        }
        Ok(BackendOutcome::default())
    }

    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome> {
        let mut outcome = BackendOutcome::default();
        let run_pending = paths.run_root.join(PENDING_REL);
        if run_pending.exists() {
            fs::remove_file(run_pending)?;
        }

        let etc_file = paths.etc_root.join(MANAGED_REL);
        let etc_bak = snap_dir.join("sysctl-etc.conf");
        if etc_bak.exists() {
            let orig = fs::read_to_string(&etc_bak)?;
            if fs::read_to_string(&etc_file).ok().as_deref() != Some(orig.as_str()) {
                atomic_write_synced(&etc_file, &orig)?;
                relabel_if_selinux(paths, &etc_file).await;
            }
        } else if etc_file.exists() {
            fs::remove_file(&etc_file)?;
        }

        let live_bak = snap_dir.join("sysctl-live.json");
        if live_bak.exists() {
            let content = fs::read_to_string(&live_bak)?;
            let map: HashMap<String, String> = serde_json::from_str(&content)?;
            for (k, v) in map {
                if let Some(current) = paths.ops.read_proc_sys(&k) {
                    if current == v {
                        continue;
                    }
                    if is_irreversible_sysctl(&k, &v, &current) {
                        let msg = format!(
                            "{}: cannot revert {} -> {} at runtime (reboot required)",
                            k, current, v
                        );
                        warn!("{}", msg);
                        outcome.pending_reboot_reasons.push(msg);
                        continue;
                    }
                }
                debug!("Restoring live sysctl {} = {}", k, v);
                Self::write_live_key(paths, &k, &v)?;
            }
        }
        Ok(outcome)
    }
}
```

---

## `secure-profiled/src/backends/units.rs`

```rust
use super::{
    atomic_write_synced, relabel_if_selinux, AuditItem, AuditStatus, BackendOutcome, DiffItem,
    SubsystemBackend, SystemPaths,
};
use crate::profile::{resolve_installed_units, Profile};
use crate::validation::is_additive_list_directive;
use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use tracing::warn;

pub struct SystemdUnitsBackend;

const MANAGED_NAME: &str = "80-secure-profiled-managed.conf";
const PENDING_NAME: &str = "85-secure-profiled-pending.conf";

#[derive(Debug, Serialize, Deserialize)]
struct UnitsSnapshot {
    previous_units: Vec<String>,
    new_units: Vec<String>,
}

impl SystemdUnitsBackend {
    fn render_unit_dropin(profile: &Profile, unit: &str) -> String {
        let mut directives = profile.services.hardening.directives.clone();
        if let Some(unit_overrides) = profile.services.overrides.get(unit) {
            directives.extend(unit_overrides.clone());
        }

        let mut lines = vec![
            format!("# Managed by secure-profiled (profile: {})", profile.meta.name),
            "[Service]".to_string(),
        ];
        for (key, val) in &directives {
            if is_additive_list_directive(key) {
                lines.push(format!("{}=", key));
            }
            let formatted = match val {
                toml::Value::String(s) => s.clone(),
                toml::Value::Boolean(b) => if *b { "yes" } else { "no" }.to_string(),
                toml::Value::Integer(i) => i.to_string(),
                toml::Value::Array(arr) => arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
                other => other.to_string(),
            };
            lines.push(format!("{}={}", key, formatted));
        }
        lines.join("\n") + "\n"
    }

    fn resolved_targets(profile: &Profile, paths: &SystemPaths) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        let check_host = !paths.dry_run_mode;
        for raw_target in &profile.services.hardening.targets {
            for unit in resolve_installed_units(raw_target, &paths.etc_root, check_host) {
                let content = Self::render_unit_dropin(profile, &unit);
                map.insert(unit, content);
            }
        }
        map
    }

    fn find_existing_managed_units(etc_root: &Path) -> Vec<String> {
        let mut units = Vec::new();
        let sys_dir = etc_root.join("systemd/system");
        let Ok(entries) = fs::read_dir(&sys_dir) else {
            return units;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(dir_name) = path.file_name().and_then(|s| s.to_str()) {
                    if let Some(unit_name) = dir_name.strip_suffix(".d") {
                        if path.join(MANAGED_NAME).exists() {
                            units.push(unit_name.to_string());
                        }
                    }
                }
            }
        }
        units.sort();
        units
    }

    async fn daemon_reload(paths: &SystemPaths) -> Result<()> {
        if paths.dry_run_mode {
            return Ok(());
        }
        paths.ops.run_systemctl(&["daemon-reload"]).await
    }

    async fn daemon_reload_and_restart(paths: &SystemPaths, units: &[String]) -> Result<()> {
        if units.is_empty() {
            return Ok(());
        }
        if !paths.dry_run_mode {
            for unit in units {
                paths
                    .ops
                    .run_systemctl(&["reset-failed", "--quiet", unit])
                    .await
                    .ok();
            }
        }
        Self::daemon_reload(paths).await?;
        Self::restart_units(paths, units).await
    }

    async fn restart_units(paths: &SystemPaths, units: &[String]) -> Result<()> {
        if paths.dry_run_mode {
            return Ok(());
        }
        for unit in units {
            paths
                .ops
                .run_systemctl(&["reset-failed", "--quiet", unit])
                .await
                .ok();
            paths
                .ops
                .run_systemctl(&["try-reload-or-restart", unit])
                .await?;
        }
        Ok(())
    }
}

#[async_trait]
impl SubsystemBackend for SystemdUnitsBackend {
    fn name(&self) -> &'static str {
        "systemd-units"
    }

    async fn diff(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<DiffItem>> {
        let mut items = Vec::new();
        let targets = Self::resolved_targets(profile, paths);

        for (unit, target_content) in &targets {
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            let current = fs::read_to_string(&etc_dropin).unwrap_or_default();
            if &current != target_content {
                items.push(DiffItem {
                    subsystem: "systemd-units".to_string(),
                    key: unit.clone(),
                    current: if current.is_empty() {
                        "<no drop-in>".to_string()
                    } else {
                        "<existing drop-in>".to_string()
                    },
                    target: format!("hardening ({})", profile.meta.name),
                    shadowed_by: None,
                });
            }
        }

        for prev_unit in Self::find_existing_managed_units(&paths.etc_root) {
            if !targets.contains_key(&prev_unit) {
                items.push(DiffItem {
                    subsystem: "systemd-units".to_string(),
                    key: prev_unit,
                    current: "<existing drop-in>".to_string(),
                    target: "<will be removed>".to_string(),
                    shadowed_by: None,
                });
            }
        }

        Ok(items)
    }

    async fn audit(&self, profile: &Profile, paths: &SystemPaths) -> Result<Vec<AuditItem>> {
        let mut items = Vec::new();
        for (unit, expected) in Self::resolved_targets(profile, paths) {
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            let actual = fs::read_to_string(&etc_dropin).unwrap_or_default();
            let ok = actual == expected;
            items.push(AuditItem {
                subsystem: "systemd-units".to_string(),
                key: unit,
                status: if ok {
                    AuditStatus::Pass
                } else {
                    AuditStatus::Drift
                },
                compliant: ok,
                expected: "managed drop-in present".to_string(),
                actual: if ok {
                    "matches".to_string()
                } else {
                    "missing or modified".to_string()
                },
                note: None,
            });
        }
        Ok(items)
    }

    async fn capture_snapshot(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<()> {
        let previous_units = Self::find_existing_managed_units(&paths.etc_root);
        let new_units: Vec<String> = Self::resolved_targets(profile, paths)
            .keys()
            .cloned()
            .collect();

        let bak_dir = snap_dir.join("units-etc");
        fs::create_dir_all(&bak_dir)?;
        for unit in &previous_units {
            let src = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            if src.exists() {
                fs::copy(&src, bak_dir.join(format!("{}.conf", unit)))?;
            }
        }

        let snap = UnitsSnapshot {
            previous_units,
            new_units,
        };
        fs::write(
            snap_dir.join("units-manifest.json"),
            serde_json::to_string_pretty(&snap)?,
        )?;
        Ok(())
    }

    async fn apply_runtime(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        _timeout_secs: u64,
    ) -> Result<BackendOutcome> {
        let targets = Self::resolved_targets(profile, paths);
        let mut affected = Vec::new();
        for (unit, content) in targets {
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            let run_dropin = paths
                .run_root
                .join(format!("systemd/system/{}.d/{}", unit, PENDING_NAME));
            let already_active = fs::read_to_string(&run_dropin)
                .or_else(|_| fs::read_to_string(&etc_dropin))
                .ok()
                .as_deref()
                == Some(content.as_str());
            atomic_write_synced(&run_dropin, &content)?;
            if !already_active {
                affected.push(unit);
            }
        }
        Self::daemon_reload_and_restart(paths, &affected).await?;
        Ok(BackendOutcome::default())
    }

    async fn persist_confirmed(
        &self,
        profile: &Profile,
        paths: &SystemPaths,
        snap_dir: &Path,
    ) -> Result<BackendOutcome> {
        let targets = Self::resolved_targets(profile, paths);
        let mut affected = Vec::new();

        for (unit, content) in &targets {
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            atomic_write_synced(&etc_dropin, content)?;
            relabel_if_selinux(paths, &etc_dropin).await;

            let run_dropin = paths
                .run_root
                .join(format!("systemd/system/{}.d/{}", unit, PENDING_NAME));
            if run_dropin.exists() {
                fs::remove_file(&run_dropin).ok();
                if let Some(parent) = run_dropin.parent() {
                    fs::remove_dir(parent).ok();
                }
            }
        }

        let manifest_path = snap_dir.join("units-manifest.json");
        if manifest_path.exists() {
            let snap: UnitsSnapshot = serde_json::from_str(&fs::read_to_string(manifest_path)?)?;
            for old_unit in snap.previous_units {
                if !targets.contains_key(&old_unit) {
                    let old_dropin = paths
                        .etc_root
                        .join(format!("systemd/system/{}.d/{}", old_unit, MANAGED_NAME));
                    if old_dropin.exists() {
                        fs::remove_file(&old_dropin).ok();
                        if let Some(parent) = old_dropin.parent() {
                            fs::remove_dir(parent).ok();
                        }
                        affected.push(old_unit);
                    }
                }
            }
        }

        if !targets.is_empty() || !affected.is_empty() {
            Self::daemon_reload(paths).await?;
        }
        if let Err(e) = Self::restart_units(paths, &affected).await {
            warn!("Non-fatal unit reload/restart warning during confirm: {}", e);
        }
        Ok(BackendOutcome::default())
    }

    async fn rollback(&self, paths: &SystemPaths, snap_dir: &Path) -> Result<BackendOutcome> {
        let manifest_path = snap_dir.join("units-manifest.json");
        if !manifest_path.exists() {
            return Ok(BackendOutcome::default());
        }
        let snap: UnitsSnapshot = serde_json::from_str(&fs::read_to_string(manifest_path)?)?;
        let mut affected: Vec<String> = Vec::new();

        for unit in &snap.new_units {
            let run_dropin = paths
                .run_root
                .join(format!("systemd/system/{}.d/{}", unit, PENDING_NAME));
            if run_dropin.exists() {
                fs::remove_file(&run_dropin)?;
                if let Some(parent) = run_dropin.parent() {
                    fs::remove_dir(parent).ok();
                }
                affected.push(unit.clone());
            }
            if !snap.previous_units.contains(unit) {
                let etc_dropin = paths
                    .etc_root
                    .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
                if etc_dropin.exists() {
                    fs::remove_file(&etc_dropin)?;
                    if let Some(parent) = etc_dropin.parent() {
                        fs::remove_dir(parent).ok();
                    }
                    if !affected.contains(unit) {
                        affected.push(unit.clone());
                    }
                }
            }
        }

        let bak_dir = snap_dir.join("units-etc");
        for unit in &snap.previous_units {
            let bak_file = bak_dir.join(format!("{}.conf", unit));
            let etc_dropin = paths
                .etc_root
                .join(format!("systemd/system/{}.d/{}", unit, MANAGED_NAME));
            if bak_file.exists() {
                let original = fs::read_to_string(&bak_file)?;
                let current = fs::read_to_string(&etc_dropin).ok();
                if current.as_deref() != Some(original.as_str()) {
                    atomic_write_synced(&etc_dropin, &original)?;
                    relabel_if_selinux(paths, &etc_dropin).await;
                    if !affected.contains(unit) {
                        affected.push(unit.clone());
                    }
                }
            }
        }

        Self::daemon_reload_and_restart(paths, &affected).await?;
        Ok(BackendOutcome::default())
    }
}
```

---

## `secure-profiled/src/bin/secure_profile_notifier.rs`

```rust
use anyhow::Result;
use clap::Parser;
use std::collections::HashMap;
use tracing::{info, warn};
use zbus::export::ordered_stream::OrderedStreamExt;
use zbus::zvariant::Value;
use zbus::{proxy, Connection};

#[proxy(
    interface = "io.github.namar66.SecureProfile1.Manager",
    default_service = "io.github.namar66.SecureProfile1",
    default_path = "/io/github/namar66/SecureProfile1"
)]
trait SecureProfileEvents {
    #[zbus(signal)]
    fn drift_detected(
        &self,
        profile_name: &str,
        drift_count: u32,
        drift_items_json: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    fn transaction_event(
        &self,
        event: &str,
        profile_name: &str,
        transaction_id: &str,
    ) -> zbus::Result<()>;
}

#[proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
trait DesktopNotifications {
    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: Vec<&str>,
        hints: HashMap<&str, Value<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;
}

#[derive(Parser, Debug)]
#[command(
    name = "secure-profile-notifier",
    version,
    about = "KDE Plasma & GNOME desktop notification agent for secure-profiled"
)]
struct Args {
    /// Connect to session bus instead of system bus for secure-profiled events
    #[arg(long)]
    session_bus: bool,
}

async fn send_desktop_notification(
    session_conn: &Connection,
    summary: &str,
    body: &str,
    critical: bool,
) {
    let Ok(proxy) = DesktopNotificationsProxy::new(session_conn).await else {
        warn!("org.freedesktop.Notifications unavailable on session D-Bus");
        return;
    };
    let mut hints = HashMap::new();
    hints.insert("urgency", Value::from(if critical { 2u8 } else { 1u8 }));
    hints.insert("desktop-entry", Value::from("io.github.namar66.SecureProfile1"));
    if let Err(e) = proxy
        .notify(
            "Security Profiles",
            0,
            "security-high",
            summary,
            body,
            vec![],
            hints,
            if critical { 0 } else { 8000 },
        )
        .await
    {
        warn!("Failed sending desktop notification: {}", e);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let sys_conn = if args.session_bus {
        Connection::session().await?
    } else {
        Connection::system().await?
    };
    let session_conn = Connection::session().await?;

    let proxy = SecureProfileEventsProxy::new(&sys_conn).await?;
    let mut drift_stream = proxy.receive_drift_detected().await?;
    let mut tx_stream = proxy.receive_transaction_event().await?;

    info!("secure-profile-notifier listening for KDE Plasma / GNOME desktop notifications");

    loop {
        tokio::select! {
            Some(sig) = drift_stream.next() => {
                if let Ok(body_args) = sig.args() {
                    let summary = format!(
                        "Security Drift Detected ({})",
                        body_args.profile_name
                    );
                    let body = format!(
                        "{} control(s) drifted from active profile '{}'. Run 'secureprofilectl audit' or open Cockpit to inspect.",
                        body_args.drift_count, body_args.profile_name
                    );
                    send_desktop_notification(&session_conn, &summary, &body, true).await;
                }
            }
            Some(sig) = tx_stream.next() => {
                if let Ok(ev) = sig.args() {
                    match ev.event {
                        "applied" => {
                            send_desktop_notification(
                                &session_conn,
                                "Pending Security Profile Confirmation",
                                &format!(
                                    "Runtime profile '{}' applied (tx {}). Run 'secureprofilectl confirm' before the rollback timer expires.",
                                    ev.profile_name, ev.transaction_id
                                ),
                                true,
                            ).await;
                        }
                        "confirmed" => {
                            send_desktop_notification(
                                &session_conn,
                                "Security Profile Confirmed",
                                &format!("Active profile '{}' persisted to /etc.", ev.profile_name),
                                false,
                            ).await;
                        }
                        "rolled_back" => {
                            send_desktop_notification(
                                &session_conn,
                                "Security Profile Rolled Back",
                                &format!("Transaction {} was rolled back.", ev.transaction_id),
                                false,
                            ).await;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}
```

---

## `secure-profiled/src/bin/secureprofilectl.rs`

```rust
use anyhow::{bail, Result};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Shell};
use secure_profiled::advisor::{
    analyze_unit, suggest_profile, AdvisorRole, AdvisorStrictness, ProbeOutcome, UnitProbeOptions,
};
use secure_profiled::backends::{AuditItem, AuditStatus, DiffItem, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::posture::{evaluate_posture_report, PostureItem, PostureReport, PostureStatus};
use secure_profiled::signing::{generate_keypair, sign_profile_file, SignaturePolicy};
use secure_profiled::transaction::ActiveState;
use secure_profiled::{build_loader, build_tx_manager, AppConfig};
use std::io::IsTerminal;
use std::path::PathBuf;
use zbus::{proxy, Connection};

#[proxy(
    interface = "io.github.namar66.SecureProfile1.Manager",
    default_service = "io.github.namar66.SecureProfile1",
    default_path = "/io/github/namar66/SecureProfile1"
)]
trait SecureProfileManager {
    fn list_profiles(&self) -> zbus::Result<Vec<String>>;
    fn get_capabilities(&self) -> zbus::Result<String>;
    fn get_status(&self) -> zbus::Result<String>;
    fn diff(&self, profile_name: &str) -> zbus::Result<String>;
    fn audit(&self) -> zbus::Result<String>;
    fn apply_profile(&self, profile_name: &str, timeout_secs: u64) -> zbus::Result<String>;
    fn confirm(&self, expected_tx_id: &str) -> zbus::Result<String>;
    fn rollback(&self, expected_tx_id: &str) -> zbus::Result<String>;
    fn generate_keypair(&self, private_key_path: &str, public_key_path: &str) -> zbus::Result<String>;
    fn sign_profile(&self, profile_or_path: &str, private_key_path: &str) -> zbus::Result<String>;
}

#[derive(Parser)]
#[command(
    name = "secureprofilectl",
    version,
    about = "Declarative security profile CLI for secure-profiled",
    long_about = "Inspect host security capabilities, preview profile changes, and apply or roll back declarative system hardening profiles using a two-phase transaction (runtime -> confirm / dead-man-switch rollback).",
    after_help = "Examples:
  secureprofilectl doctor
  secureprofilectl posture --only-vulnerable
  secureprofilectl diff desktop-gaming
  secureprofilectl apply desktop-gaming --timeout 30
  secureprofilectl confirm"
)]
struct Cli {
    /// Bypass the D-Bus daemon and operate directly on local state and configuration files
    #[arg(long, global = true)]
    offline: bool,

    /// Do not arm the transient systemd dead-man-switch rollback timer during apply
    #[arg(long, global = true)]
    no_watchdog: bool,

    /// Connect to the user D-Bus session bus in non-destructive dry-run mode
    #[arg(long, global = true)]
    session_bus: bool,

    /// Vendor/system read-only profile directory
    #[arg(long, global = true, default_value = "/usr/lib/secure-profiled/profiles")]
    profiles_dir: PathBuf,

    /// Administrator profile and overrides.d directory
    #[arg(long, global = true, default_value = "/etc/secure-profiled/profiles")]
    etc_profiles_dir: PathBuf,

    /// Administrator trusted public keys directory (*.pub)
    #[arg(long, global = true, default_value = "/etc/secure-profiled/trusted-keys.d")]
    trusted_keys_dir: PathBuf,

    /// Vendor read-only trusted public keys directory (*.pub)
    #[arg(long, global = true, default_value = "/usr/share/secure-profiled/trusted-keys.d")]
    vendor_trusted_keys_dir: PathBuf,

    /// Detached Ed25519 signature policy (off, warn, enforce)
    #[arg(long, global = true, default_value = "off")]
    signature_policy: SignaturePolicy,

    /// Persistent transaction state and snapshot directory
    #[arg(long, global = true, default_value = "/var/lib/secure-profiled")]
    state_dir: PathBuf,

    /// Runtime root directory for volatile pending drop-ins
    #[arg(long, global = true, default_value = "/run")]
    run_root: PathBuf,

    /// Persistent configuration root directory
    #[arg(long, global = true, default_value = "/etc")]
    etc_root: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum ColorMode {
    Auto,
    Always,
    Never,
}

impl ColorMode {
    fn enabled(self) -> bool {
        match self {
            ColorMode::Always => true,
            ColorMode::Never => false,
            ColorMode::Auto => {
                std::env::var_os("NO_COLOR").is_none()
                    && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
                    && std::io::stdout().is_terminal()
            }
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// List available security profiles
    List,
    /// Show active profile and pending transactions
    Status,
    /// Inspect host capabilities (firewalld, systemd-resolved, polkit, SELinux, kernel sysctls)
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Preview live system changes against a target profile
    Diff {
        profile: String,
        #[arg(long)]
        json: bool,
    },
    /// Audit live system state against the active profile
    Audit {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        quiet: bool,
    },
    /// Evaluate live system exposure against built-in hardened baseline (SECURED / EXPECTED / VULNERABLE)
    Posture {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        only_vulnerable: bool,
        /// Colorize terminal output (auto, always, never)
        #[arg(long, value_enum, default_value_t = ColorMode::Auto)]
        color: ColorMode,
    },
    /// Apply a security profile (defaults to profile's rollback_timeout if --timeout is omitted)
    Apply {
        profile: String,
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Confirm the currently pending profile transaction
    Confirm {
        #[arg(long, default_value = "")]
        transaction: String,
    },
    /// Immediately roll back the pending transaction
    Rollback {
        #[arg(long, default_value = "")]
        transaction: String,
    },
    /// Offline schema and allowlist linter for profile TOML files
    Lint { profile: String },
    /// Generate an Ed25519 signing keypair for profile authentication
    Keygen {
        /// Output path for the private signing key (chmod 0600)
        #[arg(long, default_value = "/etc/secure-profiled/signing.key")]
        private_key: PathBuf,
        /// Output path for the trusted public key (.pub)
        #[arg(long, default_value = "/etc/secure-profiled/trusted-keys.d/local-admin.pub")]
        public_key: PathBuf,
    },
    /// Sign a profile TOML file with an Ed25519 private key, writing a detached .toml.sig
    Sign {
        /// Profile name (resolved from profile search dirs) or explicit path to a .toml file
        profile: String,
        #[arg(long, default_value = "/etc/secure-profiled/signing.key")]
        private_key: PathBuf,
    },
    /// Verify detached Ed25519 signatures across a profile and its inheritance/override chain
    Verify {
        profile: String,
        #[arg(long)]
        json: bool,
    },
    /// Analyze a systemd service via systemd-analyze security and suggest sandbox overrides
    AnalyzeUnit {
        /// Target systemd service unit (e.g. nginx.service)
        unit: String,
        /// Hardening strictness level (balanced, strict)
        #[arg(long, value_enum, default_value_t = AdvisorStrictness::Balanced)]
        strictness: AdvisorStrictness,
        /// Test suggested directives live in /run and revert any directive that breaks the unit
        #[arg(long)]
        probe: bool,
        /// Optional health-check shell command to run after restarting the unit during --probe
        #[arg(long)]
        test_cmd: Option<String>,
        /// Output report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Generate a host-tailored profile template from live sockets, DNS, and kernel capabilities
    SuggestProfile {
        /// Name for the generated profile
        name: String,
        /// Target host role (server, workstation)
        #[arg(long, value_enum, default_value_t = AdvisorRole::Server)]
        role: AdvisorRole,
        /// Parent profile to inherit from
        #[arg(long, default_value = "base")]
        inherits: String,
        /// Optional output path to write the generated .toml file
        #[arg(long)]
        out: Option<PathBuf>,
        /// Output report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Generate shell tab-completion scripts (bash, zsh, fish) with dynamic profile names
    Completions {
        /// Target shell (bash, zsh, fish)
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg = AppConfig {
        profiles_dir: cli.profiles_dir,
        etc_profiles_dir: cli.etc_profiles_dir,
        trusted_keys_dir: cli.trusted_keys_dir,
        vendor_trusted_keys_dir: cli.vendor_trusted_keys_dir,
        signature_policy: cli.signature_policy,
        state_dir: cli.state_dir,
        run_root: cli.run_root,
        etc_root: cli.etc_root,
        dry_run_mode: cli.session_bus,
        enable_watchdog: !cli.no_watchdog && !cli.session_bus,
    };

    if let Commands::Keygen {
        private_key,
        public_key,
    } = &cli.command
    {
        let fp = if cli.offline {
            generate_keypair(private_key, public_key)?
        } else {
            let conn = if cli.session_bus {
                Connection::session().await?
            } else {
                Connection::system().await?
            };
            let proxy = SecureProfileManagerProxy::new(&conn).await?;
            proxy
                .generate_keypair(
                    &private_key.to_string_lossy(),
                    &public_key.to_string_lossy(),
                )
                .await?
        };
        println!("Generated Ed25519 signing keypair (key_id: {})", fp);
        println!("  - private key : {}", private_key.display());
        println!("  - public key  : {}", public_key.display());
        return Ok(());
    }

    if let Commands::Sign {
        profile,
        private_key,
    } = &cli.command
    {
        if cli.offline {
            let candidate = PathBuf::from(profile);
            let toml_path = if candidate.exists() {
                candidate
            } else {
                let loader = build_loader(&cfg);
                loader.find_profile_file_public(profile)?
            };
            let sig_path = sign_profile_file(&toml_path, private_key)?;
            println!("Signed {} -> {}", toml_path.display(), sig_path.display());
        } else {
            let conn = if cli.session_bus {
                Connection::session().await?
            } else {
                Connection::system().await?
            };
            let candidate = PathBuf::from(profile);
            let target_arg = if candidate.exists() {
                std::fs::canonicalize(&candidate)
                    .unwrap_or(candidate)
                    .to_string_lossy()
                    .to_string()
            } else {
                profile.clone()
            };
            let proxy = SecureProfileManagerProxy::new(&conn).await?;
            let sig_path = proxy
                .sign_profile(&target_arg, &private_key.to_string_lossy())
                .await?;
            println!("Signed '{}' -> {}", profile, sig_path);
        }
        return Ok(());
    }

    if let Commands::AnalyzeUnit {
        unit,
        strictness,
        probe,
        test_cmd,
        json,
    } = &cli.command
    {
        let paths = SystemPaths::live(
            cfg.state_dir.clone(),
            cfg.run_root.clone(),
            cfg.etc_root.clone(),
            cfg.dry_run_mode,
        );
        let opts = UnitProbeOptions {
            run_probe: *probe,
            settle_millis: 1000,
            test_cmd: test_cmd.clone(),
        };
        let report = analyze_unit(&paths, unit, *strictness, &opts).await?;
        if *json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!(
                "Unit Security Analysis: {} (exposure: {:.1}/10.0, strictness: {:?}, probe: {}, leave_untouched: {})",
                report.unit,
                report.overall_exposure,
                report.strictness,
                report.probe_executed,
                report.recommend_leave_untouched
            );
            println!("------------------------------------------------------------------------");
            for w in &report.warnings {
                println!("WARNING: {}", w);
            }
            for s in &report.suggestions {
                let status_tag = match s.probe_status {
                    Some(ProbeOutcome::Passed) => " [PROBE: PASS]",
                    Some(ProbeOutcome::FailedReverted) => " [PROBE: FAILED -> REVERTED]",
                    Some(ProbeOutcome::Skipped) => " [PROBE: SKIPPED]",
                    None => "",
                };
                println!(
                    "  - {} = {:?}{} ({})",
                    s.directive, s.suggested_value, status_tag, s.reason
                );
            }
            println!("------------------------------------------------------------------------");
            println!("{}", report.rendered_toml_override);
        }
        return Ok(());
    }

    if let Commands::SuggestProfile {
        name,
        role,
        inherits,
        out,
        json,
    } = &cli.command
    {
        let paths = SystemPaths::live(
            cfg.state_dir.clone(),
            cfg.run_root.clone(),
            cfg.etc_root.clone(),
            cfg.dry_run_mode,
        );
        let report = suggest_profile(&cfg, &paths, name, *role, inherits).await?;
        if let Some(out_path) = out {
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(out_path, &report.rendered_profile_toml)?;
            eprintln!("Wrote suggested profile to {}", out_path.display());
        }
        if *json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            for w in &report.warnings {
                eprintln!("WARNING: {}", w);
            }
            for n in &report.notes {
                eprintln!("INFO: {}", n);
            }
            println!("{}", report.rendered_profile_toml);
        }
        return Ok(());
    }

    if let Commands::Completions { shell } = &cli.command {
        print_completions(*shell);
        return Ok(());
    }

    if let Commands::Verify { profile, json } = &cli.command {
        let loader = build_loader(&cfg);
        let rep = loader.verify_profile_signatures(profile)?;
        if *json {
            println!("{}", serde_json::to_string_pretty(&rep)?);
        } else {
            println!(
                "OK: Verified Ed25519 signatures for '{}' ({} file(s), key_ids: {})",
                rep.profile,
                rep.checked_files.len(),
                rep.key_ids.join(", ")
            );
        }
        return Ok(());
    }

    if let Commands::Lint { profile } = &cli.command {
        let loader = build_loader(&cfg);
        let (resolved, _, sha256) = loader.load_resolved(profile)?;
        println!(
            "OK: Profile '{}' passed schema & allowlist validation (sha256: {})",
            resolved.meta.name, sha256
        );
        println!("  - sysctl keys: {}", resolved.kernel.sysctl.len());
        println!("  - target units: {:?}", resolved.services.hardening.targets);
        return Ok(());
    }

    if let Commands::Doctor { json } = &cli.command {
        return run_doctor(&cfg, cli.offline, *json).await;
    }

    if let Commands::Posture {
        json,
        only_vulnerable,
        color,
    } = &cli.command
    {
        return run_posture(&cfg, cli.offline, *json, *only_vulnerable, *color).await;
    }

    if cli.offline {
        return run_offline(cli.command, &cfg).await;
    }

    let conn = if cli.session_bus {
        Connection::session().await?
    } else {
        Connection::system().await?
    };
    let proxy = SecureProfileManagerProxy::new(&conn).await?;

    match cli.command {
        Commands::List => {
            for p in proxy.list_profiles().await? {
                println!("{}", p);
            }
        }
        Commands::Status => {
            println!("{}", proxy.get_status().await?);
        }
        Commands::Diff { profile, json } => {
            let raw = proxy.diff(&profile).await?;
            print_diff(&profile, &raw, json)?;
        }
        Commands::Audit { json, quiet } => {
            let raw = proxy.audit().await?;
            print_audit(&raw, json, quiet)?;
        }
        Commands::Apply { profile, timeout } => {
            let status_raw = proxy.get_status().await?;
            let daemon_state: ActiveState = serde_json::from_str(&status_raw)?;
            let daemon_pol = daemon_state.signature_policy.unwrap_or(SignaturePolicy::Off);
            let pol_rank = |p: SignaturePolicy| match p {
                SignaturePolicy::Off => 0,
                SignaturePolicy::Warn => 1,
                SignaturePolicy::Enforce => 2,
            };
            if pol_rank(cfg.signature_policy) > pol_rank(daemon_pol) {
                bail!(
                    "Refusing online apply: CLI requested --signature-policy {:?}, but running secure-profiled daemon is configured with {:?}. Restart secure-profiled with --signature-policy enforce or run with --offline.",
                    cfg.signature_policy,
                    daemon_pol
                );
            }
            let tx_id = proxy.apply_profile(&profile, timeout.unwrap_or(0)).await?;
            println!("Applied runtime profile '{}' (transaction: {})", profile, tx_id);
            println!(
                "Run 'secureprofilectl confirm' before the rollback timer expires to persist to /etc."
            );
        }
        Commands::Confirm { transaction } => {
            let active = proxy.confirm(&transaction).await?;
            println!("Confirmed. Active profile '{}' persisted to /etc.", active);
        }
        Commands::Rollback { transaction } => {
            let tx_id = proxy.rollback(&transaction).await?;
            println!("Rolled back transaction: {}", tx_id);
        }
        Commands::Lint { .. } | Commands::Doctor { .. } | Commands::Posture { .. } | Commands::Keygen { .. } | Commands::Sign { .. } | Commands::Verify { .. } | Commands::AnalyzeUnit { .. } | Commands::SuggestProfile { .. } | Commands::Completions { .. } => {
            unreachable!()
        }
    }

    Ok(())
}

async fn run_doctor(cfg: &AppConfig, offline: bool, as_json: bool) -> Result<()> {
    let caps = if offline {
        SystemCapabilities::probe(cfg).await
    } else {
        let conn = if cfg.dry_run_mode {
            Connection::session().await
        } else {
            Connection::system().await
        };
        match conn {
            Ok(c) => match SecureProfileManagerProxy::new(&c).await {
                Ok(proxy) => match proxy.get_capabilities().await {
                    Ok(raw) => serde_json::from_str::<SystemCapabilities>(&raw)?,
                    Err(_) => SystemCapabilities::probe(cfg).await,
                },
                Err(_) => SystemCapabilities::probe(cfg).await,
            },
            Err(_) => {
                eprintln!(
                    "Warning: secure-profiled D-Bus daemon is unreachable; running local capability probe."
                );
                SystemCapabilities::probe(cfg).await
            }
        }
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&caps)?);
        return Ok(());
    }

    println!("System Preflight & Capabilities Report");
    println!("------------------------------------------------------------------------");
    println!("Kernel release    : {}", caps.kernel_release);
    println!(
        "SELinux           : {} (restorecon: {})",
        caps.selinux.status,
        if caps.selinux.restorecon_available {
            "available"
        } else {
            "missing"
        }
    );
    println!(
        "Polkit            : {} [{}] ({})",
        if caps.polkit.available { "OK" } else { "MISSING" },
        caps.polkit.active_state,
        caps.polkit.detail
    );
    println!(
        "firewalld         : {} [{}] ({})",
        if caps.firewalld.available {
            "OK"
        } else {
            "UNAVAILABLE"
        },
        caps.firewalld.active_state,
        caps.firewalld.detail
    );
    println!(
        "systemd-resolved  : {} [{}] ({})",
        if caps.resolved.available {
            "OK"
        } else {
            "UNAVAILABLE"
        },
        caps.resolved.active_state,
        caps.resolved.detail
    );
    println!(
        "sysctl (/proc/sys): writable={}, supported={}, unsupported={}, locked={}",
        caps.sysctl.proc_sys_writable,
        caps.sysctl.supported_keys.len(),
        caps.sysctl.unsupported_keys.len(),
        caps.sysctl.locked_keys.len()
    );

    if !caps.sysctl.unsupported_keys.is_empty() {
        println!(
            "  Unsupported keys: {}",
            caps.sysctl.unsupported_keys.join(", ")
        );
    }
    for locked in &caps.sysctl.locked_keys {
        println!(
            "  Locked key      : {} = {} ({})",
            locked.key, locked.value, locked.note
        );
    }

    println!("------------------------------------------------------------------------");
    if caps.warnings.is_empty() {
        println!("Status: READY (all subsystems and kernel controls available)");
    } else {
        println!("Warnings ({}):", caps.warnings.len());
        for w in &caps.warnings {
            println!("  - {}", w);
        }
    }

    Ok(())
}

async fn query_daemon_active_profile(session_bus: bool) -> std::result::Result<Option<String>, String> {
    let conn = if session_bus {
        Connection::session().await
    } else {
        Connection::system().await
    }
    .map_err(|e| e.to_string())?;

    let proxy = SecureProfileManagerProxy::new(&conn)
        .await
        .map_err(|e| e.to_string())?;
    let raw = proxy.get_status().await.map_err(|e| e.to_string())?;
    let state: ActiveState = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    Ok(state.active_profile)
}

async fn run_posture(
    cfg: &AppConfig,
    offline: bool,
    as_json: bool,
    only_vulnerable: bool,
    color: ColorMode,
) -> Result<()> {
    let active_name = if offline {
        let mgr = build_tx_manager(cfg);
        mgr.load_state()?.active_profile
    } else {
        match query_daemon_active_profile(cfg.dry_run_mode).await {
            Ok(name) => name,
            Err(err) => {
                let mgr = build_tx_manager(cfg);
                match mgr.load_state() {
                    Ok(st) => {
                        eprintln!(
                            "Warning: secure-profiled D-Bus daemon is unreachable ({}); using local state file.",
                            err
                        );
                        st.active_profile
                    }
                    Err(_) => {
                        eprintln!(
                            "Warning: secure-profiled D-Bus daemon is unreachable ({}); active profile unknown (profile trade-offs will be shown as VULNERABLE).",
                            err
                        );
                        None
                    }
                }
            }
        }
    };

    let loader = build_loader(cfg);
    let active_profile = active_name
        .as_deref()
        .and_then(|name| loader.load_resolved(name).ok().map(|(p, _, _)| p));

    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        cfg.dry_run_mode,
    );

    let mut report = evaluate_posture_report(&paths, active_profile.as_ref()).await?;
    if only_vulnerable {
        report.items.retain(|i| i.status == PostureStatus::Vulnerable);
    }

    print_posture(&report, as_json, color.enabled())
}

fn subsystem_heading(subsystem: &str) -> (&'static str, &'static str) {
    match subsystem {
        "sysctl" => ("sysctl", "Kernel & Network Parameters (/proc/sys)"),
        "resolved" => ("resolved", "DNS & Name Resolution (systemd-resolved)"),
        "firewalld" => ("firewalld", "Host Firewall Policy (firewalld)"),
        "ports" => ("ports", "Listening Network Sockets (/proc/net)"),
        "selinux" => ("selinux", "Mandatory Access Control (SELinux)"),
        _ => ("other", "Other Controls"),
    }
}

fn score_color<'a>(score: u8, green: &'a str, yellow: &'a str, red: &'a str) -> &'a str {
    if score >= 85 {
        green
    } else if score >= 60 {
        yellow
    } else {
        red
    }
}

fn print_posture(
    report: &PostureReport,
    as_json: bool,
    use_color: bool,
) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }

    let (bold, dim, green, cyan, red, yellow, reset) = if use_color {
        (
            "[1m",
            "[2m",
            "[1;32m",
            "[1;36m",
            "[1;31m",
            "[33m",
            "[0m",
        )
    } else {
        ("", "", "", "", "", "", "")
    };

    let items = &report.items;
    let summary = &report.summary;

    let profile_label = report.active_profile.as_deref().unwrap_or("<none>");
    println!(
        "{}Security Posture Report{} (active profile: {}{}{})",
        bold, reset, cyan, profile_label, reset
    );
    println!(
        "{}========================================================================{}",
        dim, reset
    );

    let mut ordered_subsystems: Vec<String> = Vec::new();
    for preferred in ["sysctl", "resolved", "firewalld", "ports", "selinux"] {
        if items.iter().any(|i| i.subsystem == preferred) {
            ordered_subsystems.push(preferred.to_string());
        }
    }
    for item in items {
        if !ordered_subsystems.contains(&item.subsystem) {
            ordered_subsystems.push(item.subsystem.clone());
        }
    }

    for (idx, sub) in ordered_subsystems.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        let (tag, title) = subsystem_heading(sub);
        let sub_items: Vec<&PostureItem> =
            items.iter().filter(|i| &i.subsystem == sub).collect();
        let sub_vuln = sub_items
            .iter()
            .filter(|i| i.status == PostureStatus::Vulnerable)
            .count();

        let count_hint = if sub_vuln > 0 {
            format!("{} ({} vulnerable){}", red, sub_vuln, reset)
        } else {
            format!("{} (ok){}", green, reset)
        };
        println!(
            "{}▸ [{}] {}{}{}",
            bold, tag, title, reset, count_hint
        );
        println!(
            "{}  ----------------------------------------------------------------------{}",
            dim, reset
        );

        for item in sub_items {
            let (badge_color, badge_text) = match item.status {
                PostureStatus::Secured => (green, "SECURED   "),
                PostureStatus::Expected => (cyan, "EXPECTED  "),
                PostureStatus::Vulnerable => (red, "VULNERABLE"),
                PostureStatus::Unsupported => (yellow, "N/A       "),
            };
            println!(
                "  [{}{}{}] {} = '{}'{} (baseline: {}){}",
                badge_color,
                badge_text,
                reset,
                item.key,
                item.actual,
                dim,
                item.recommended,
                reset
            );
            if item.status != PostureStatus::Secured {
                println!("               {}-> {}{}", dim, item.detail, reset);
            }
        }
    }

    let b_col = score_color(summary.baseline_score, green, yellow, red);
    let p_col = score_color(summary.profile_score, green, yellow, red);
    println!(
        "{}========================================================================{}",
        dim, reset
    );
    println!(
        "{}Summary:{} {}{} secured{}, {}{} expected{} (profile trade-off), {}{} vulnerable{}",
        bold,
        reset,
        green,
        summary.secured,
        reset,
        cyan,
        summary.expected,
        reset,
        if summary.vulnerable > 0 { red } else { green },
        summary.vulnerable,
        reset
    );
    println!(
        "{}Score:{}   baseline {}{}/100{}, profile compliance {}{}/100{}",
        bold,
        reset,
        b_col,
        summary.baseline_score,
        reset,
        p_col,
        summary.profile_score,
        reset
    );

    Ok(())
}

async fn run_offline(cmd: Commands, cfg: &AppConfig) -> Result<()> {
    let loader = build_loader(cfg);
    let mgr = build_tx_manager(cfg);

    match cmd {
        Commands::List => {
            for p in loader.list_profiles()? {
                println!("{}", p);
            }
        }
        Commands::Status => {
            println!("{}", serde_json::to_string_pretty(&mgr.load_state()?)?);
        }
        Commands::Diff { profile, json } => {
            let (prof, _, _) = loader.load_resolved(&profile)?;
            let items = mgr.diff(&prof).await?;
            print_diff(&profile, &serde_json::to_string_pretty(&items)?, json)?;
        }
        Commands::Audit { json, quiet } => {
            let state = mgr.load_state()?;
            let Some(active) = state.active_profile else {
                bail!("No active profile to audit");
            };
            let (prof, _, _) = loader.load_resolved(&active)?;
            let items = mgr.audit(&prof).await?;
            print_audit(&serde_json::to_string_pretty(&items)?, json, quiet)?;
        }
        Commands::Apply { profile, timeout } => {
            let (prof, canonical, sha256) = loader.load_resolved(&profile)?;
            let pending = mgr.begin_apply(&prof, &canonical, sha256, timeout).await?;
            println!("Applied offline runtime profile '{}' (tx: {})", profile, pending.transaction_id);
        }
        Commands::Confirm { transaction } => {
            let expected = if transaction.is_empty() {
                None
            } else {
                Some(transaction.as_str())
            };
            let active = mgr.confirm(expected).await?;
            println!("Confirmed offline. Active profile: {}", active);
        }
        Commands::Rollback { transaction } => {
            let expected = if transaction.is_empty() {
                None
            } else {
                Some(transaction.as_str())
            };
            let tx_id = mgr.rollback(expected).await?;
            println!("Rolled back offline transaction: {}", tx_id);
        }
        Commands::Lint { .. } | Commands::Doctor { .. } | Commands::Posture { .. } | Commands::Keygen { .. } | Commands::Sign { .. } | Commands::Verify { .. } | Commands::AnalyzeUnit { .. } | Commands::SuggestProfile { .. } | Commands::Completions { .. } => {
            unreachable!()
        }
    }
    Ok(())
}

fn print_diff(profile: &str, raw_json: &str, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", raw_json);
        return Ok(());
    }
    let items: Vec<DiffItem> = serde_json::from_str(raw_json)?;
    if items.is_empty() {
        println!("No changes required for profile '{}'.", profile);
    } else {
        for item in items {
            let warn = item
                .shadowed_by
                .map(|f| format!(" [WARNING: shadowed by {}]", f))
                .unwrap_or_default();
            println!(
                "[{}] {}: {} -> {}{}",
                item.subsystem, item.key, item.current, item.target, warn
            );
        }
    }
    Ok(())
}

fn print_audit(raw_json: &str, as_json: bool, quiet: bool) -> Result<()> {
    let items: Vec<AuditItem> = serde_json::from_str(raw_json)?;
    let drift_count = items.iter().filter(|i| i.status == AuditStatus::Drift).count();
    let pass_count = items.iter().filter(|i| i.status == AuditStatus::Pass).count();

    if as_json {
        println!("{}", raw_json);
    } else if !quiet {
        for item in &items {
            let mark = match item.status {
                AuditStatus::Pass => "PASS",
                AuditStatus::Drift => "DRIFT",
                AuditStatus::Unsupported => "UNSUPPORTED",
            };
            let note = item
                .note
                .as_ref()
                .map(|n| format!(" ({})", n))
                .unwrap_or_default();
            println!(
                "[{}] [{}] {}: expected='{}', actual='{}'{}",
                mark, item.subsystem, item.key, item.expected, item.actual, note
            );
        }
        println!(
            "Audit summary: {}/{} compliant ({} drift)",
            pass_count,
            items.len(),
            drift_count
        );
    }

    if drift_count > 0 {
        std::process::exit(1);
    }
    Ok(())
}

fn print_completions(shell: Shell) {
    let mut cmd = Cli::command();
    let mut buf = Vec::new();
    generate(shell, &mut cmd, "secureprofilectl", &mut buf);
    let base_script = String::from_utf8_lossy(&buf);

    match shell {
        Shell::Bash => {
            // Enhance generated bash completion so subcommands taking <PROFILE> complete live profile names
            let enhanced = base_script.replace(
                "complete -F _secureprofilectl -o nosort -o bashdefault -o default secureprofilectl",
                r#"_secureprofilectl_dynamic_profiles() {
    local cur prev subcmd=""
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev=""
    if [[ ${COMP_CWORD} -gt 0 ]]; then
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    fi
    for ((i=1; i<COMP_CWORD; i++)); do
        case "${COMP_WORDS[i]}" in
            apply|diff|lint|sign|verify)
                subcmd="${COMP_WORDS[i]}"
                break
                ;;
        esac
    done
    if [[ -n "${subcmd}" && "${cur}" != -* && "${prev}" != "--private-key" && "${prev}" != "--timeout" ]]; then
        local profiles
        profiles="$(secureprofilectl list 2>/dev/null)"
        if [[ -n "${profiles}" ]]; then
            COMPREPLY=( $(compgen -W "${profiles}" -- "${cur}") )
            return 0
        fi
    fi
    _secureprofilectl "$@"
}
complete -F _secureprofilectl_dynamic_profiles -o nosort -o bashdefault -o default secureprofilectl"#,
            );
            print!("{}", enhanced);
        }
        Shell::Zsh => {
            print!("{}", base_script);
            println!(
                "\n# Dynamic profile name completion helper\n\
                 _secureprofilectl_profiles() {{\n  \
                   local -a profiles\n  \
                   profiles=(${{(f)\"$(secureprofilectl list 2>/dev/null)\"}})\n  \
                   _describe 'profile' profiles\n\
                 }}\n\
                 compdef '_arguments \"1:command:(list status doctor diff audit posture apply confirm rollback lint keygen sign verify completions)\" \"2:profile:_secureprofilectl_profiles\"' secureprofilectl"
            );
        }
        Shell::Fish => {
            print!("{}", base_script);
            println!(
                "\n# Dynamic profile name completion for subcommands taking <PROFILE>\n\
                 for __sp_sub in apply diff lint sign verify\n  \
                   complete -c secureprofilectl -n \"__fish_seen_subcommand_from $__sp_sub\" -f -a \"(secureprofilectl list 2>/dev/null)\"\n\
                 end"
            );
        }
        _ => {
            print!("{}", base_script);
        }
    }
}
```

---

## `secure-profiled/systemd/secure-profile-audit.service`

```ini
[Unit]
Description=Periodic security profile compliance audit

[Service]
Type=oneshot
ExecStart=/usr/bin/secureprofilectl --offline audit --quiet
```

---

## `secure-profiled/systemd/secure-profile-audit.timer`

```ini
[Unit]
Description=Daily security profile compliance audit

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

---

## `secure-profiled/systemd/secure-profile-notifier.service`

```ini
[Unit]
Description=Desktop Notification Agent for Security Profiles (KDE Plasma / GNOME)
After=graphical-session.target
PartOf=graphical-session.target

[Service]
Type=simple
ExecStart=/usr/bin/secure-profile-notifier
Restart=on-failure
RestartSec=5

[Install]
WantedBy=graphical-session.target
```

---

## `secure-profiled/systemd/secure-profiled-tmpfiles.conf`

```text
d /etc/sysctl.d 0755 root root -
d /etc/systemd/resolved.conf.d 0755 root root -
d /etc/systemd/system 0755 root root -
d /etc/secure-profiled/profiles/overrides.d 0755 root root -
d /etc/secure-profiled/trusted-keys.d 0755 root root -
```

---

## `secure-profiled/systemd/secure-profiled.service`

```ini
[Unit]
Description=Declarative Security Profile Orchestrator Daemon
Documentation=https://github.com/namar66/secure-profiled
After=dbus.service systemd-sysctl.service firewalld.service systemd-resolved.service
Wants=dbus.service

[Service]
Type=dbus
BusName=io.github.namar66.SecureProfile1
ExecStart=/usr/libexec/secure-profiled
Restart=on-failure
StateDirectory=secure-profiled
StateDirectoryMode=0700

ProtectSystem=strict
ReadWritePaths=/run -/etc/sysctl.d -/etc/systemd/resolved.conf.d -/etc/systemd/system -/etc/secure-profiled -/usr/lib/secure-profiled/profiles /var/lib/secure-profiled
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
```

---

## `secure-profiled/tests/capabilities_doctor.rs`

```rust
//! Tests startup capability probing (`SystemCapabilities`) and graceful vs. required
//! handling of missing/inactive network daemons (`firewalld`, `systemd-resolved`).

use secure_profiled::backends::firewalld::FirewalldBackend;
use secure_profiled::backends::resolved::ResolvedBackend;
use secure_profiled::backends::{SubsystemBackend, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::{build_loader, AppConfig};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tempfile::TempDir;

fn setup_env(dry_run: bool) -> (TempDir, AppConfig) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let cfg = AppConfig {
        profiles_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: root.join("etc-profiles"),
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
        state_dir: root.join("state"),
        run_root: root.join("run"),
        etc_root: root.join("etc"),
        dry_run_mode: dry_run,
        enable_watchdog: false,
    };
    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    fs::create_dir_all(&cfg.run_root).unwrap();
    fs::create_dir_all(&cfg.etc_root).unwrap();
    (tmp, cfg)
}

#[tokio::test]
async fn capabilities_probe_inspects_kernel_and_profiles() {
    let (_tmp, cfg) = setup_env(true);
    let caps = SystemCapabilities::probe(&cfg).await;

    assert!(!caps.kernel_release.is_empty());
    assert!(caps.dry_run_mode);
    assert_eq!(caps.firewalld.active_state, "dry-run");
    assert_eq!(caps.resolved.active_state, "dry-run");
    assert_eq!(caps.polkit.active_state, "dry-run");
    assert!(
        !caps.sysctl.supported_keys.is_empty() || !caps.sysctl.unsupported_keys.is_empty()
    );
}

#[tokio::test]
async fn required_network_services_fail_fast_when_inactive() {
    let (_tmp, cfg) = setup_env(false);

    let bin = TempDir::new().unwrap();
    let fake_systemctl = bin.path().join("systemctl");
    fs::write(&fake_systemctl, "#!/bin/sh\nexit 3\n").unwrap();
    fs::set_permissions(&fake_systemctl, fs::Permissions::from_mode(0o755)).unwrap();
    let orig_path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{}", bin.path().display(), orig_path));

    let loader = build_loader(&cfg);
    let (server, _, _) = loader.load_resolved("server-hardened").unwrap();
    assert!(server.network.firewall.required);
    assert!(server.network.resolved.required);

    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        false,
    );

    let fw = FirewalldBackend;
    assert!(
        fw.apply_runtime(&server, &paths, 30).await.is_err(),
        "server-hardened requires firewalld and must fail when it is inactive"
    );

    let res = ResolvedBackend;
    assert!(
        res.apply_runtime(&server, &paths, 30).await.is_err(),
        "server-hardened requires systemd-resolved and must fail when it is inactive"
    );

    let (gaming, _, _) = loader.load_resolved("desktop-gaming").unwrap();
    assert!(!gaming.network.firewall.required);
    assert!(!gaming.network.resolved.required);
    assert!(fw.apply_runtime(&gaming, &paths, 30).await.is_ok());
    assert!(res.apply_runtime(&gaming, &paths, 30).await.is_ok());

    std::env::set_var("PATH", orig_path);
}
```

---

## `secure-profiled/tests/concurrent_rollback.rs`

```rust
//! A rollback that finishes while `apply_runtime` is still running (e.g. the watchdog timer)
//! must not leave late-applied changes behind.
use async_trait::async_trait;
use secure_profiled::backends::{AuditItem, BackendOutcome, DiffItem, SubsystemBackend, SystemPaths};
use secure_profiled::profile::Profile;
use secure_profiled::transaction::TransactionManager;
use secure_profiled::{build_loader, AppConfig};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

struct Slow(u64);
struct Marker(PathBuf);

#[async_trait]
impl SubsystemBackend for Slow {
    fn name(&self) -> &'static str { "slow" }
    async fn diff(&self, _: &Profile, _: &SystemPaths) -> anyhow::Result<Vec<DiffItem>> { Ok(vec![]) }
    async fn audit(&self, _: &Profile, _: &SystemPaths) -> anyhow::Result<Vec<AuditItem>> { Ok(vec![]) }
    async fn capture_snapshot(&self, _: &Profile, _: &SystemPaths, _: &Path) -> anyhow::Result<()> { Ok(()) }
    async fn persist_confirmed(&self, _: &Profile, _: &SystemPaths, _: &Path) -> anyhow::Result<BackendOutcome> { Ok(BackendOutcome::default()) }
    async fn apply_runtime(&self, _: &Profile, _: &SystemPaths, _: u64) -> anyhow::Result<BackendOutcome> {
        tokio::time::sleep(Duration::from_millis(self.0)).await;
        Ok(BackendOutcome::default())
    }
    async fn rollback(&self, _: &SystemPaths, _: &Path) -> anyhow::Result<BackendOutcome> { Ok(BackendOutcome::default()) }
}

#[async_trait]
impl SubsystemBackend for Marker {
    fn name(&self) -> &'static str { "marker" }
    async fn diff(&self, _: &Profile, _: &SystemPaths) -> anyhow::Result<Vec<DiffItem>> { Ok(vec![]) }
    async fn audit(&self, _: &Profile, _: &SystemPaths) -> anyhow::Result<Vec<AuditItem>> { Ok(vec![]) }
    async fn capture_snapshot(&self, _: &Profile, _: &SystemPaths, _: &Path) -> anyhow::Result<()> { Ok(()) }
    async fn persist_confirmed(&self, _: &Profile, _: &SystemPaths, _: &Path) -> anyhow::Result<BackendOutcome> { Ok(BackendOutcome::default()) }
    async fn apply_runtime(&self, _: &Profile, _: &SystemPaths, _: u64) -> anyhow::Result<BackendOutcome> {
        fs::write(&self.0, "applied")?;
        Ok(BackendOutcome::default())
    }
    async fn rollback(&self, _: &SystemPaths, _: &Path) -> anyhow::Result<BackendOutcome> {
        fs::remove_file(&self.0).ok();
        Ok(BackendOutcome::default())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rollback_during_apply_reverts_late_changes() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let cfg = AppConfig {
        profiles_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: root.join("etc-profiles"),
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
        state_dir: root.join("state"),
        run_root: root.join("run"),
        etc_root: root.join("etc"),
        dry_run_mode: true,
        enable_watchdog: false,
    };
    let (p, toml, sha) = build_loader(&cfg).load_resolved("base").unwrap();
    let marker = root.join("applied.marker");
    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        true,
    );
    let mgr = Arc::new(TransactionManager::new(
        cfg.state_dir.clone(),
        paths,
        vec![Box::new(Slow(600)), Box::new(Marker(marker.clone()))],
        false,
    ));

    let m2 = mgr.clone();
    let apply = tokio::spawn(async move { m2.begin_apply(&p, &toml, sha, Some(30)).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let rb = mgr.rollback(None).await;
    let ap = apply.await.unwrap();

    let st = mgr.load_state().unwrap();
    assert!(rb.is_ok(), "watchdog rollback should succeed: {:?}", rb);
    assert!(ap.is_err(), "the interrupted apply must report failure");
    assert!(!marker.exists(), "runtime change was applied AFTER the rollback and nothing tracks it any more");
    assert!(st.pending_transaction.is_none());
}
```

---

## `secure-profiled/tests/fake_host_scenarios.rs`

```rust
//! In-memory `FakeHost` implementing `SystemOps` so real backend logic (`SysctlBackend`,
//! `FirewalldBackend`, `ResolvedBackend`, `SystemdUnitsBackend`) runs end-to-end without root,
//! `/proc/sys`, or system D-Bus.

use anyhow::{bail, Result};
use async_trait::async_trait;
use secure_profiled::backends::{AuditItem, AuditStatus, SystemPaths};
use secure_profiled::capabilities::SystemCapabilities;
use secure_profiled::posture::{evaluate_posture, evaluate_posture_report, PostureStatus};
use secure_profiled::sys_ops::{ListeningPort, SystemOps};
use secure_profiled::{build_loader, build_tx_manager_with_ops, AppConfig};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

#[derive(Default)]
struct FakeHostState {
    /// Simulated `/proc/sys` keys. Missing keys behave as unsupported by the running kernel.
    proc_sys: BTreeMap<String, String>,
    /// Keys that cannot be lowered at runtime once set to their one-way lock value.
    locked_sysctl: BTreeSet<String>,

    /// Systemd unit active flags (`firewalld.service`, `systemd-resolved.service`, ...).
    active_units: BTreeSet<String>,
    systemctl_calls: Vec<Vec<String>>,
    restorecon_calls: Vec<PathBuf>,

    run_root: PathBuf,
    etc_root: PathBuf,

    /// Live D-Bus properties exposed by `org.freedesktop.resolve1.Manager`.
    resolved_props: BTreeMap<String, String>,

    /// Simulated firewalld zones -> enabled services (runtime and permanent).
    fw_default_zone: String,
    fw_runtime_zones: BTreeMap<String, BTreeSet<String>>,
    fw_permanent_zones: BTreeMap<String, BTreeSet<String>>,
    /// Simulated default route and DNS resolution behavior for post-apply health checks.
    has_default_route: bool,
    dns_fails_when_dnssec_strict: bool,
    /// Simulated active remote SSH sessions and listening TCP ports.
    has_remote_ssh_session: bool,
    listening_ports: BTreeSet<u16>,
    /// If set, `firewalld_add_runtime_service` returns an error for this service name.
    fail_fw_add_service: Option<String>,
    /// Chronological trace of firewalld mutations to verify ordering (e.g. add_service before set_default_zone).
    fw_events: Vec<String>,
    /// Simulated vendor `sysctl.d` directory. `None` keeps tests independent of the real host's
    /// `/usr/lib/sysctl.d` (e.g. Debian/Ubuntu ship `99-protect-links.conf`).
    vendor_sysctl_dir: Option<PathBuf>,
    /// Simulated `systemd-analyze security --json=short <unit>` output.
    unit_security_json: BTreeMap<String, String>,
    /// Simulated `systemctl show` properties per unit.
    unit_properties: BTreeMap<String, BTreeMap<String, String>>,
    /// If set, simulated unit fails to start when `ProtectSystem=strict` is present in its drop-in.
    fail_unit_on_strict_protect_system: BTreeSet<String>,
}

#[derive(Clone, Default)]
struct FakeHost {
    inner: Arc<Mutex<FakeHostState>>,
}

impl FakeHost {
    fn fedora_workstation() -> Self {
        let mut st = FakeHostState {
            fw_default_zone: "FedoraWorkstation".to_string(),
            has_default_route: true,
            ..Default::default()
        };
        st.active_units.insert("firewalld.service".to_string());
        st.active_units
            .insert("systemd-resolved.service".to_string());

        for z in ["drop", "block", "public", "home", "FedoraWorkstation"] {
            st.fw_runtime_zones.insert(z.to_string(), BTreeSet::new());
            st.fw_permanent_zones.insert(z.to_string(), BTreeSet::new());
        }
        for svc in ["ssh", "mdns", "samba-client", "dhcpv6-client"] {
            st.fw_runtime_zones
                .get_mut("home")
                .unwrap()
                .insert(svc.to_string());
            st.fw_permanent_zones
                .get_mut("home")
                .unwrap()
                .insert(svc.to_string());
        }

        let defaults = [
            ("kernel.kptr_restrict", "0"),
            ("kernel.dmesg_restrict", "1"),
            ("kernel.randomize_va_space", "2"),
            ("kernel.yama.ptrace_scope", "1"),
            ("kernel.unprivileged_bpf_disabled", "2"),
            ("kernel.kexec_load_disabled", "0"),
            ("kernel.sysrq", "16"),
            ("user.max_user_namespaces", "62887"),
            ("vm.max_map_count", "1048576"),
            ("net.core.bpf_jit_harden", "0"),
            ("net.ipv4.conf.all.rp_filter", "1"),
            ("net.ipv4.conf.default.rp_filter", "1"),
            ("net.ipv4.conf.all.accept_redirects", "1"),
            ("net.ipv4.conf.default.accept_redirects", "1"),
            ("net.ipv6.conf.all.accept_redirects", "1"),
            ("net.ipv6.conf.default.accept_redirects", "1"),
            ("net.ipv4.tcp_syncookies", "1"),
            ("fs.protected_symlinks", "1"),
            ("fs.protected_hardlinks", "1"),
            ("fs.protected_fifos", "1"),
            ("fs.protected_regular", "1"),
            ("fs.suid_dumpable", "0"),
        ];
        for (k, v) in defaults {
            st.proc_sys.insert(k.to_string(), v.to_string());
        }

        st.resolved_props
            .insert("DNSSEC".to_string(), "allow-downgrade".to_string());
        st.resolved_props
            .insert("DNSOverTLS".to_string(), "no".to_string());
        st.resolved_props.insert("LLMNR".to_string(), "yes".to_string());
        st.resolved_props
            .insert("MulticastDNS".to_string(), "yes".to_string());

        Self {
            inner: Arc::new(Mutex::new(st)),
        }
    }
}

#[async_trait]
impl SystemOps for FakeHost {
    fn read_proc_sys(&self, key: &str) -> Option<String> {
        self.inner.lock().unwrap().proc_sys.get(key).cloned()
    }

    fn vendor_sysctl_dirs(&self) -> Vec<PathBuf> {
        self.inner
            .lock()
            .unwrap()
            .vendor_sysctl_dir
            .iter()
            .cloned()
            .collect()
    }

    fn write_proc_sys(&self, key: &str, value: &str) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        if !st.proc_sys.contains_key(key) {
            bail!("Sysctl key '{}' does not exist in /proc/sys", key);
        }
        if st.locked_sysctl.contains(key) {
            let cur = st.proc_sys.get(key).cloned().unwrap_or_default();
            if cur != value {
                bail!("EPERM writing {}={} (locked at {})", key, value, cur);
            }
        }
        st.proc_sys.insert(key.to_string(), value.to_string());
        if (key == "kernel.unprivileged_bpf_disabled" && value == "1")
            || (key == "kernel.kexec_load_disabled" && value == "1")
            || (key == "kernel.modules_disabled" && value == "1")
            || (key == "kernel.yama.ptrace_scope" && value == "3")
        {
            st.locked_sysctl.insert(key.to_string());
        }
        Ok(())
    }

    async fn is_unit_active(&self, unit: &str) -> bool {
        self.inner.lock().unwrap().active_units.contains(unit)
    }

    async fn run_systemctl(&self, args: &[&str]) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        st.systemctl_calls
            .push(args.iter().map(|s| (*s).to_string()).collect());
        // Simulate systemd-resolved reloading its drop-ins when restarted/reloaded
        if args.len() == 2
            && matches!(args[0], "reload" | "try-reload-or-restart")
            && args[1] == "systemd-resolved.service"
        {
            st.resolved_props
                .insert("DNSSEC".to_string(), "allow-downgrade".to_string());
            st.resolved_props
                .insert("DNSOverTLS".to_string(), "no".to_string());
            st.resolved_props.insert("LLMNR".to_string(), "yes".to_string());
            st.resolved_props
                .insert("MulticastDNS".to_string(), "yes".to_string());
            for root_dir in [&st.etc_root.clone(), &st.run_root.clone()] {
                let dropin_dir = root_dir.join("systemd/resolved.conf.d");
                if let Ok(entries) = fs::read_dir(&dropin_dir) {
                    let mut files: Vec<_> = entries
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("conf"))
                        .collect();
                    files.sort();
                    for file in files {
                        if let Ok(content) = fs::read_to_string(&file) {
                            for line in content.lines() {
                                let trimmed = line.trim();
                                if let Some((k, v)) = trimmed.split_once('=') {
                                    let key = k.trim();
                                    if matches!(
                                        key,
                                        "DNSSEC" | "DNSOverTLS" | "LLMNR" | "MulticastDNS"
                                    ) {
                                        st.resolved_props
                                            .insert(key.to_string(), v.trim().to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn restorecon(&self, path: &Path) {
        self.inner
            .lock()
            .unwrap()
            .restorecon_calls
            .push(path.to_path_buf());
    }

    async fn analyze_unit_security_json(&self, unit: &str) -> Result<String> {
        self.inner
            .lock()
            .unwrap()
            .unit_security_json
            .get(unit)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("No mock security analysis for {}", unit))
    }

    async fn query_unit_properties(
        &self,
        unit: &str,
        _props: &[&str],
    ) -> Result<std::collections::HashMap<String, String>> {
        let st = self.inner.lock().unwrap();
        let mut out = std::collections::HashMap::new();
        out.insert("ActiveState".to_string(), "active".to_string());
        out.insert("SubState".to_string(), "running".to_string());
        out.insert("Result".to_string(), "success".to_string());
        out.insert("NRestarts".to_string(), "0".to_string());
        out.insert("Type".to_string(), "notify".to_string());
        if let Some(custom) = st.unit_properties.get(unit) {
            for (k, v) in custom {
                out.insert(k.clone(), v.clone());
            }
        }
        // If a probe drop-in has ProtectSystem=strict and the unit is marked incompatible,
        // report ActiveState=failed so the advisor falls back to ProtectSystem="full".
        if st.fail_unit_on_strict_protect_system.contains(unit) {
            let probe = st
                .run_root
                .join(format!("systemd/system/{}.d/90-secure-profiled-probe.conf", unit));
            if let Ok(content) = fs::read_to_string(&probe) {
                if content.contains("ProtectSystem=strict") {
                    out.insert("ActiveState".to_string(), "failed".to_string());
                    out.insert("SubState".to_string(), "failed".to_string());
                }
            }
        }
        Ok(out)
    }

    async fn run_probe_command(&self, _cmd: &str) -> Result<()> {
        Ok(())
    }

    async fn resolved_live_properties(&self) -> std::collections::HashMap<String, String> {
        self.inner
            .lock()
            .unwrap()
            .resolved_props
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    async fn has_default_route(&self) -> Result<bool> {
        Ok(self.inner.lock().unwrap().has_default_route)
    }

    async fn resolve_dns_host(&self, host: &str) -> Result<()> {
        let st = self.inner.lock().unwrap();
        if st.dns_fails_when_dnssec_strict
            && st.resolved_props.get("DNSSEC").map(String::as_str) == Some("yes")
        {
            bail!("SERVFAIL resolving '{}' with strict DNSSEC=yes", host);
        }
        Ok(())
    }

    async fn has_active_remote_ssh_session(&self) -> bool {
        self.inner.lock().unwrap().has_remote_ssh_session
    }

    async fn is_tcp_port_listening(&self, port: u16) -> bool {
        self.inner.lock().unwrap().listening_ports.contains(&port)
    }

    async fn listening_ports(&self) -> Vec<ListeningPort> {
        let st = self.inner.lock().unwrap();
        let mut out: Vec<ListeningPort> = st
            .listening_ports
            .iter()
            .map(|&port| ListeningPort {
                protocol: "tcp".to_string(),
                port,
                bind_addr: "0.0.0.0".to_string(),
                is_loopback: false,
                process: match port {
                    22 => Some("sshd".to_string()),
                    9090 => Some("cockpit-tls".to_string()),
                    _ => Some("custom-daemon".to_string()),
                },
            })
            .collect();
        // Always include a loopback-only local listener to test SECURED classification
        out.push(ListeningPort {
            protocol: "tcp".to_string(),
            port: 5432,
            bind_addr: "127.0.0.1".to_string(),
            is_loopback: true,
            process: Some("postgres".to_string()),
        });
        out.sort();
        out
    }

    async fn firewalld_zones(&self) -> Result<Vec<String>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .fw_runtime_zones
            .keys()
            .cloned()
            .collect())
    }

    async fn firewalld_default_zone(&self) -> Result<String> {
        Ok(self.inner.lock().unwrap().fw_default_zone.clone())
    }

    async fn firewalld_set_default_zone(&self, zone: &str) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        if !st.fw_runtime_zones.contains_key(zone) {
            bail!("Unknown zone {}", zone);
        }
        st.fw_default_zone = zone.to_string();
        st.fw_events.push(format!("set_default_zone:{}", zone));
        Ok(())
    }

    async fn firewalld_runtime_services(&self, zone: &str) -> Result<Vec<String>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .fw_runtime_zones
            .get(zone)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default())
    }

    async fn firewalld_add_runtime_service(
        &self,
        zone: &str,
        service: &str,
        timeout: u32,
    ) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        if st.fail_fw_add_service.as_deref() == Some(service) {
            bail!("simulated firewalld add_service failure for '{}'", service);
        }
        st.fw_runtime_zones
            .entry(zone.to_string())
            .or_default()
            .insert(service.to_string());
        st.fw_events
            .push(format!("add_runtime:{}:{}:{}", zone, service, timeout));
        Ok(())
    }

    async fn firewalld_remove_runtime_service(&self, zone: &str, service: &str) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        if let Some(svcs) = st.fw_runtime_zones.get_mut(zone) {
            svcs.remove(service);
        }
        st.fw_events
            .push(format!("remove_runtime:{}:{}", zone, service));
        Ok(())
    }

    async fn firewalld_permanent_services(&self, zone: &str) -> Result<Vec<String>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .fw_permanent_zones
            .get(zone)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default())
    }

    async fn firewalld_add_permanent_service(&self, zone: &str, service: &str) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        st.fw_permanent_zones
            .entry(zone.to_string())
            .or_default()
            .insert(service.to_string());
        st.fw_events.push(format!("add_perm:{}:{}", zone, service));
        Ok(())
    }

    async fn firewalld_remove_permanent_service(&self, zone: &str, service: &str) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        if let Some(svcs) = st.fw_permanent_zones.get_mut(zone) {
            svcs.remove(service);
        }
        st.fw_events
            .push(format!("remove_perm:{}:{}", zone, service));
        Ok(())
    }
}

fn setup_host_env() -> (TempDir, AppConfig, FakeHost) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let cfg = AppConfig {
        profiles_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: root.join("etc-profiles"),
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
        state_dir: root.join("state"),
        run_root: root.join("run"),
        etc_root: root.join("etc"),
        dry_run_mode: false,
        enable_watchdog: false,
    };
    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    fs::create_dir_all(&cfg.run_root).unwrap();
    fs::create_dir_all(&cfg.etc_root).unwrap();
    let host = FakeHost::fedora_workstation();
    {
        let mut st = host.inner.lock().unwrap();
        st.run_root = cfg.run_root.clone();
        st.etc_root = cfg.etc_root.clone();
    }
    (tmp, cfg, host)
}

#[tokio::test]
async fn ipv6_disabled_and_locked_bpf_are_handled_cleanly_in_live_mode() {
    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        // Simulate ipv6.disable=1 (no net.ipv6.* keys in /proc/sys)
        st.proc_sys.retain(|k, _| !k.starts_with("net.ipv6."));
        // Simulate kernel.unprivileged_bpf_disabled already locked to 1
        st.proc_sys
            .insert("kernel.unprivileged_bpf_disabled".to_string(), "1".to_string());
        st.locked_sysctl
            .insert("kernel.unprivileged_bpf_disabled".to_string());
    }

    let caps = SystemCapabilities::probe_with_ops(&cfg, &host).await;
    assert!(caps
        .sysctl
        .unsupported_keys
        .contains(&"net.ipv6.conf.all.accept_redirects".to_string()));
    assert_eq!(caps.sysctl.locked_keys.len(), 1);
    assert_eq!(
        caps.sysctl.locked_keys[0].key,
        "kernel.unprivileged_bpf_disabled"
    );

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (gaming, toml_str, sha) = loader.load_resolved("desktop-gaming").unwrap();

    let tx = mgr.begin_apply(&gaming, &toml_str, sha, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    // Verify rendered /etc/sysctl.d/80-secure-profiled-managed.conf:
    // 1. Missing IPv6 keys must not be emitted.
    // 2. Higher distro default user.max_user_namespaces=62887 (>= 15000) must not be downgraded.
    // 3. One-way locked BPF=1 must persist target=2 (never permanent boot-time lock=1).
    let managed = fs::read_to_string(cfg.etc_root.join("sysctl.d/80-secure-profiled-managed.conf"))
        .unwrap();
    assert!(!managed.contains("net.ipv6."));
    assert!(managed.contains("user.max_user_namespaces = 62887"));
    assert!(managed.contains("kernel.unprivileged_bpf_disabled = 2"));

    // Audit must pass with 0 drift (unsupported IPv6 keys are marked Unsupported, not Drift).
    let audit = mgr.audit(&gaming).await.unwrap();
    assert_eq!(
        audit.iter().filter(|i| i.status == AuditStatus::Drift).count(),
        0
    );
}

#[tokio::test]
async fn firewalld_zone_switch_cleans_previous_permanent_zone_and_protects_ssh() {
    let (_tmp, cfg, host) = setup_host_env();
    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));

    // 1. Apply and confirm desktop-gaming (zone = home, open_services = ["steam-streaming"])
    let (gaming, g_toml, g_sha) = loader.load_resolved("desktop-gaming").unwrap();
    let tx1 = mgr.begin_apply(&gaming, &g_toml, g_sha, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();

    assert_eq!(
        host.inner.lock().unwrap().fw_default_zone,
        "home"
    );
    assert!(host.inner.lock().unwrap().fw_permanent_zones["home"].contains("steam-streaming"));

    // 2. Switch to server-hardened (zone = drop, open_services = ["ssh"]) and confirm:
    //    - `ssh` must be added to `drop` BEFORE `set_default_zone("drop")`.
    //    - `steam-streaming` must be removed from permanent zone `home`.
    host.inner.lock().unwrap().fw_events.clear();
    let (server, s_toml, s_sha) = loader.load_resolved("server-hardened").unwrap();
    let tx2 = mgr.begin_apply(&server, &s_toml, s_sha, Some(60)).await.unwrap();
    mgr.confirm(Some(&tx2.transaction_id)).await.unwrap();

    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "drop");
        assert!(st.fw_permanent_zones["drop"].contains("ssh"));
        assert!(
            !st.fw_permanent_zones["home"].contains("steam-streaming"),
            "steam-streaming must be removed from previous permanent zone 'home'"
        );
        let add_idx = st
            .fw_events
            .iter()
            .position(|e| e.starts_with("add_runtime:drop:ssh:"))
            .expect("ssh added to drop");
        let switch_idx = st
            .fw_events
            .iter()
            .position(|e| e == "set_default_zone:drop")
            .expect("default zone switched to drop");
        assert!(
            add_idx < switch_idx,
            "ssh must be enabled in 'drop' before switching default_zone (events: {:?})",
            st.fw_events
        );
    }

    // 3. Failure safety: if adding a required service fails when switching back, default_zone
    //    must never be switched to an unconfigured zone.
    host.inner.lock().unwrap().fail_fw_add_service = Some("steam-streaming".to_string());
    let (gaming2, g_toml2, g_sha2) = loader.load_resolved("desktop-gaming").unwrap();
    assert!(mgr
        .begin_apply(&gaming2, &g_toml2, g_sha2, Some(30))
        .await
        .is_err());
    assert_eq!(
        host.inner.lock().unwrap().fw_default_zone,
        "drop",
        "failed add_service must abort before switching default_zone"
    );
}

#[tokio::test]
async fn resolved_audit_and_posture_reflect_live_dbus_overrides() {
    let (_tmp, cfg, host) = setup_host_env();
    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));

    let (server, s_toml, s_sha) = loader.load_resolved("server-hardened").unwrap();
    let tx = mgr.begin_apply(&server, &s_toml, s_sha, Some(60)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    // Simulate systemd-resolved picking up the configured values
    {
        let mut st = host.inner.lock().unwrap();
        st.resolved_props
            .insert("DNSSEC".to_string(), "yes".to_string());
        st.resolved_props
            .insert("DNSOverTLS".to_string(), "yes".to_string());
        st.resolved_props
            .insert("LLMNR".to_string(), "no".to_string());
        st.resolved_props
            .insert("MulticastDNS".to_string(), "no".to_string());
    }

    let clean_audit = mgr.audit(&server).await.unwrap();
    assert_eq!(
        clean_audit
            .iter()
            .filter(|i| i.status == AuditStatus::Drift)
            .count(),
        0
    );

    // Now simulate a rogue higher-priority drop-in overriding DNSSEC=no at runtime
    host.inner
        .lock()
        .unwrap()
        .resolved_props
        .insert("DNSSEC".to_string(), "no".to_string());

    let drifted_audit = mgr.audit(&server).await.unwrap();
    let dnssec_drift = drifted_audit
        .iter()
        .find(|i| i.subsystem == "resolved" && i.key == "DNSSEC")
        .expect("live DNSSEC audit item");
    assert_eq!(dnssec_drift.status, AuditStatus::Drift);

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };
    let posture = evaluate_posture(&paths, Some(&server)).await.unwrap();
    let dnssec_posture = posture
        .iter()
        .find(|i| i.subsystem == "resolved" && i.key == "DNSSEC")
        .unwrap();
    assert_eq!(dnssec_posture.status, PostureStatus::Vulnerable);
}

#[tokio::test]
async fn failed_health_check_triggers_automatic_rollback_before_confirm() {
    let (_tmp, cfg, host) = setup_host_env();
    // Simulate a profile that enforces strict DNSSEC=yes + verify_dns_host on a network
    // whose upstream resolver breaks DNSSEC (SERVFAIL).
    fs::write(
        cfg.etc_profiles_dir.join("strict-dns-checked.toml"),
        r#"
[meta]
name = "strict-dns-checked"
inherits = "base"

[network.resolved]
required = true
dnssec = "yes"

[checks]
verify_default_route = true
verify_dns_host = "fedoraproject.org"
"#,
    )
    .unwrap();

    host.inner.lock().unwrap().dns_fails_when_dnssec_strict = true;

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (prof, toml_str, sha) = loader.load_resolved("strict-dns-checked").unwrap();

    let err = mgr
        .begin_apply(&prof, &toml_str, sha, Some(30))
        .await
        .expect_err("DNS health check failure must abort apply and roll back");
    assert!(err.to_string().contains("fedoraproject.org"));

    // Transaction must be cleanly rolled back: no pending transaction, /run drop-in removed,
    // and live resolved DNSSEC reverted back to `allow-downgrade`.
    let state = mgr.load_state().unwrap();
    assert!(state.pending_transaction.is_none());
    assert!(!state.recovery_required);
    assert!(!cfg
        .run_root
        .join("systemd/resolved.conf.d/85-secure-profiled-pending.conf")
        .exists());
    assert_eq!(
        host.inner.lock().unwrap().resolved_props.get("DNSSEC").map(String::as_str),
        Some("allow-downgrade")
    );

    // Also verify missing default route triggers immediate rollback
    host.inner.lock().unwrap().dns_fails_when_dnssec_strict = false;
    host.inner.lock().unwrap().has_default_route = false;

    let err_route = mgr
        .begin_apply(&prof, &toml_str, "sha-route".to_string(), Some(30))
        .await
        .expect_err("missing default route must abort apply and roll back");
    assert!(err_route.to_string().contains("default route"));
    assert!(mgr.load_state().unwrap().pending_transaction.is_none());
}

#[tokio::test]
async fn anti_lockout_preserves_active_ssh_and_cockpit_across_zone_switches() {
    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        st.active_units.insert("sshd.service".to_string());
        st.active_units.insert("cockpit.socket".to_string());
        st.has_remote_ssh_session = true;
        st.listening_ports.insert(22);
        st.listening_ports.insert(9090);
    }

    // Profile switches to strict `drop` zone without listing `ssh` or `cockpit` in `open_services`.
    // Because `preserve_ssh = true` and `preserve_cockpit = true` default to true, both must be
    // added to `drop` BEFORE `set_default_zone("drop")`.
    fs::write(
        cfg.etc_profiles_dir.join("lockdown-auto-mgmt.toml"),
        r#"
[meta]
name = "lockdown-auto-mgmt"
inherits = "base"

[network.firewall]
required = true
default_zone = "drop"
open_services = []
"#,
    )
    .unwrap();

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (prof, toml_str, sha) = loader.load_resolved("lockdown-auto-mgmt").unwrap();
    assert!(prof.network.firewall.preserve_ssh);
    assert!(prof.network.firewall.preserve_cockpit);

    // 1. Apply runtime first (before confirm) and verify rollback restores everything cleanly
    let tx_rb = mgr.begin_apply(&prof, &toml_str, sha.clone(), Some(30)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "drop");
        assert!(st.fw_runtime_zones["drop"].contains("ssh"));
        assert!(st.fw_runtime_zones["drop"].contains("cockpit"));
        let switch_idx = st
            .fw_events
            .iter()
            .position(|e| e == "set_default_zone:drop")
            .unwrap();
        let ssh_idx = st
            .fw_events
            .iter()
            .position(|e| e.starts_with("add_runtime:drop:ssh:"))
            .unwrap();
        let cockpit_idx = st
            .fw_events
            .iter()
            .position(|e| e.starts_with("add_runtime:drop:cockpit:"))
            .unwrap();
        assert!(ssh_idx < switch_idx && cockpit_idx < switch_idx);
    }
    mgr.rollback(Some(&tx_rb.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert_eq!(st.fw_default_zone, "FedoraWorkstation");
        assert!(!st.fw_runtime_zones["drop"].contains("ssh"));
        assert!(!st.fw_runtime_zones["drop"].contains("cockpit"));
    }

    // 2. Apply and confirm -> both `ssh` and `cockpit` must be persisted permanently in `drop`
    let tx_ok = mgr.begin_apply(&prof, &toml_str, sha, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx_ok.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert!(st.fw_permanent_zones["drop"].contains("ssh"));
        assert!(st.fw_permanent_zones["drop"].contains("cockpit"));
    }
    let audit = mgr.audit(&prof).await.unwrap();
    assert_eq!(
        audit.iter().filter(|i| i.status == AuditStatus::Drift).count(),
        0
    );

    // 3. Explicit opt-out: `preserve_cockpit = false` closes cockpit while keeping `ssh` open
    fs::write(
        cfg.etc_profiles_dir.join("lockdown-no-cockpit.toml"),
        r#"
[meta]
name = "lockdown-no-cockpit"
inherits = "base"

[network.firewall]
required = true
default_zone = "drop"
open_services = []
preserve_cockpit = false
"#,
    )
    .unwrap();
    let (prof2, toml2, sha2) = loader.load_resolved("lockdown-no-cockpit").unwrap();
    let tx2 = mgr.begin_apply(&prof2, &toml2, sha2, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx2.transaction_id)).await.unwrap();
    {
        let st = host.inner.lock().unwrap();
        assert!(st.fw_permanent_zones["drop"].contains("ssh"));
        assert!(
            !st.fw_permanent_zones["drop"].contains("cockpit"),
            "cockpit must be closed when preserve_cockpit = false"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// sysctl.d shadow detection (what `systemd-sysctl` would apply after our managed drop-in)
// ---------------------------------------------------------------------------------------------

/// Applies `desktop-gaming`, then audits with the given vendor / `/etc` sysctl.d files in place.
/// An `etc` entry whose content is `@null` becomes a symlink to `/dev/null` (a mask).
async fn audit_with_sysctl_files(vendor: &[(&str, &str)], etc: &[(&str, &str)]) -> Vec<AuditItem> {
    let (tmp, cfg, host) = setup_host_env();
    let vendor_dir = tmp.path().join("vendor-sysctl.d");
    fs::create_dir_all(&vendor_dir).unwrap();
    host.inner.lock().unwrap().vendor_sysctl_dir = Some(vendor_dir.clone());

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (profile, toml_str, sha) = loader.load_resolved("desktop-gaming").unwrap();
    let tx = mgr.begin_apply(&profile, &toml_str, sha, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    for (name, content) in vendor {
        fs::write(vendor_dir.join(name), content).unwrap();
    }
    let etc_dir = cfg.etc_root.join("sysctl.d");
    fs::create_dir_all(&etc_dir).unwrap();
    for (name, content) in etc {
        if *content == "@null" {
            std::os::unix::fs::symlink("/dev/null", etc_dir.join(name)).unwrap();
        } else {
            fs::write(etc_dir.join(name), content).unwrap();
        }
    }
    mgr.audit(&profile).await.unwrap()
}

fn symlinks_item(items: &[AuditItem]) -> &AuditItem {
    items
        .iter()
        .find(|i| i.key == "fs.protected_symlinks")
        .expect("fs.protected_symlinks audited")
}

#[tokio::test]
async fn later_sysctl_file_with_compliant_value_is_not_drift() {
    let items = audit_with_sysctl_files(&[("99-same.conf", "fs.protected_symlinks = 1\n")], &[]).await;
    let item = symlinks_item(&items);
    assert_eq!(item.status, AuditStatus::Pass, "same value cannot downgrade the rule: {:?}", item);
}

#[tokio::test]
async fn later_sysctl_file_with_conflicting_value_is_drift() {
    for line in ["fs.protected_symlinks = 0\n", "-fs.protected_symlinks=0\n", "fs/protected_symlinks = 0\n"] {
        let items = audit_with_sysctl_files(&[("99-weak.conf", line)], &[]).await;
        let item = symlinks_item(&items);
        assert_eq!(item.status, AuditStatus::Drift, "line {:?}: {:?}", line, item);
        let note = item.note.clone().unwrap_or_default();
        assert!(note.contains("99-weak.conf") && note.contains("sets 0"), "note: {}", note);
    }
}

#[tokio::test]
async fn sysctl_files_ordered_before_ours_or_masked_do_not_shadow() {
    // 50-* is applied before our 80-* drop-in, so ours wins.
    let items = audit_with_sysctl_files(&[("50-early.conf", "fs.protected_symlinks = 0\n")], &[]).await;
    assert_eq!(symlinks_item(&items).status, AuditStatus::Pass);

    // A same-named file in /etc masked with /dev/null hides the vendor file entirely.
    let items = audit_with_sysctl_files(
        &[("99-weak.conf", "fs.protected_symlinks = 0\n")],
        &[("99-weak.conf", "@null")],
    )
    .await;
    assert_eq!(symlinks_item(&items).status, AuditStatus::Pass);

    // A same-named /etc file replaces (not merges with) the vendor file.
    let items = audit_with_sysctl_files(
        &[("99-weak.conf", "fs.protected_symlinks = 0\n")],
        &[("99-weak.conf", "# nothing relevant here\nkernel.sysrq = 16\n")],
    )
    .await;
    assert_eq!(symlinks_item(&items).status, AuditStatus::Pass);
}

#[tokio::test]
async fn last_writer_wins_across_sysctl_files() {
    let items = audit_with_sysctl_files(
        &[("95-a.conf", "fs.protected_symlinks = 0\n"), ("99-b.conf", "fs.protected_symlinks = 1\n")],
        &[],
    )
    .await;
    assert_eq!(symlinks_item(&items).status, AuditStatus::Pass, "99-b restores a compliant value");

    let items = audit_with_sysctl_files(
        &[("95-a.conf", "fs.protected_symlinks = 1\n"), ("99-b.conf", "fs.protected_symlinks = 0\n")],
        &[],
    )
    .await;
    assert_eq!(symlinks_item(&items).status, AuditStatus::Drift, "99-b weakens the value last");
}

#[tokio::test]
async fn posture_evaluates_listening_ports_and_weighted_scores() {
    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        st.active_units.insert("sshd.service".to_string());
        st.listening_ports.insert(22);
        st.listening_ports.insert(8080); // unexpected non-loopback port
    }

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (server, s_toml, s_sha) = loader.load_resolved("server-hardened").unwrap();
    let tx = mgr.begin_apply(&server, &s_toml, s_sha, Some(60)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    {
        let mut st = host.inner.lock().unwrap();
        st.resolved_props.insert("DNSSEC".to_string(), "yes".to_string());
        st.resolved_props.insert("DNSOverTLS".to_string(), "yes".to_string());
        st.resolved_props.insert("LLMNR".to_string(), "no".to_string());
        st.resolved_props.insert("MulticastDNS".to_string(), "no".to_string());
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host.clone()),
    };

    let rep1 = evaluate_posture_report(&paths, Some(&server)).await.unwrap();
    let p_lo = rep1
        .items
        .iter()
        .find(|i| i.subsystem == "ports" && i.key == "tcp/5432")
        .unwrap();
    assert_eq!(p_lo.status, PostureStatus::Secured);

    let p_ssh = rep1
        .items
        .iter()
        .find(|i| i.subsystem == "ports" && i.key == "tcp/22")
        .unwrap();
    assert_eq!(p_ssh.status, PostureStatus::Expected);

    let p_8080 = rep1
        .items
        .iter()
        .find(|i| i.subsystem == "ports" && i.key == "tcp/8080")
        .unwrap();
    assert_eq!(p_8080.status, PostureStatus::Vulnerable);
    assert!(rep1.summary.profile_score < 100);
    assert!(rep1.summary.baseline_score <= rep1.summary.profile_score);

    // Close the unexpected external port 8080 -> profile_score reaches 100/100!
    host.inner.lock().unwrap().listening_ports.remove(&8080);
    let rep2 = evaluate_posture_report(&paths, Some(&server)).await.unwrap();
    assert_eq!(rep2.summary.vulnerable, 0);
    assert_eq!(rep2.summary.profile_score, 100);
}

// ---------------------------------------------------------------------------------------------
// firewalld: services that are already enabled must survive confirm untouched
// ---------------------------------------------------------------------------------------------

/// `ssh` is already enabled (runtime + permanent) in the `drop` zone that `server-hardened` selects.
fn host_with_ssh_already_in_drop() -> (TempDir, secure_profiled::AppConfig, FakeHost) {
    let (tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        st.fw_runtime_zones.get_mut("drop").unwrap().insert("ssh".to_string());
        st.fw_permanent_zones.get_mut("drop").unwrap().insert("ssh".to_string());
    }
    (tmp, cfg, host)
}

#[tokio::test]
async fn confirm_never_removes_an_already_enabled_firewalld_service() {
    let (_tmp, cfg, host) = host_with_ssh_already_in_drop();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (p, t, s) = build_loader(&cfg).load_resolved("server-hardened").unwrap();
    let tx = mgr.begin_apply(&p, &t, s, Some(60)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    let st = host.inner.lock().unwrap();
    assert!(
        !st.fw_events.iter().any(|e| e == "remove_runtime:drop:ssh"),
        "ssh was needlessly removed from the runtime zone: {:?}",
        st.fw_events
    );
    assert!(st.fw_runtime_zones["drop"].contains("ssh"));
    assert!(st.fw_permanent_zones["drop"].contains("ssh"));
}

#[tokio::test]
async fn failed_confirm_does_not_leave_ssh_disabled_in_the_zone() {
    let (_tmp, cfg, host) = host_with_ssh_already_in_drop();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let (p, t, s) = build_loader(&cfg).load_resolved("server-hardened").unwrap();
    let tx = mgr.begin_apply(&p, &t, s, Some(60)).await.unwrap();

    // firewalld starts rejecting add_service right before the profile is persisted.
    host.inner.lock().unwrap().fail_fw_add_service = Some("ssh".to_string());
    mgr.confirm(Some(&tx.transaction_id)).await.ok();

    let st = host.inner.lock().unwrap();
    assert!(
        st.fw_runtime_zones["drop"].contains("ssh"),
        "ssh must still be enabled in 'drop' however confirm ended (events: {:?})",
        st.fw_events
    );
}


// ---------------------------------------------------------------------------------------------
// advisor: systemd-analyze security parsing, SSH lockout safety, and live --probe fallback
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn advisor_analyzes_unit_and_falls_back_on_strict_protect_system_probe() {
    use secure_profiled::advisor::{
        analyze_unit, suggest_profile, AdvisorRole, AdvisorStrictness, ProbeOutcome,
        UnitProbeOptions,
    };

    let (_tmp, cfg, host) = setup_host_env();
    let sample_json = serde_json::json!([
        {"name": "PrivateTmp=", "description": "Private /tmp", "exposure": "0.2", "set": false},
        {"name": "ProtectSystem=", "description": "Protect OS tree", "exposure": "0.4", "set": false},
        {"name": "ProtectHome=", "description": "Protect /home", "exposure": "0.2", "set": false},
        {"name": "NoNewPrivileges=", "description": "No new privs", "exposure": "0.2", "set": false},
        {"name": "UMask=", "description": "File creation mask", "exposure": "0.1", "set": false},
        {"name": "RemoveIPC=", "description": "Not applicable", "exposure": null, "set": null},
        {"name": "LockPersonality=", "description": "Lock personality", "exposure": null, "set": true}
    ])
    .to_string();

    {
        let mut st = host.inner.lock().unwrap();
        st.unit_security_json
            .insert("nginx.service".to_string(), sample_json.clone());
        st.unit_security_json
            .insert("sshd.service".to_string(), sample_json);
        st.fail_unit_on_strict_protect_system
            .insert("nginx.service".to_string());
        st.listening_ports.insert(22);
        st.listening_ports.insert(80);
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };

    // 1. SSH unit must never receive NoNewPrivileges or ProtectHome suggestions
    let ssh_rep = analyze_unit(
        &paths,
        "sshd.service",
        AdvisorStrictness::Strict,
        &UnitProbeOptions::default(),
    )
    .await
    .unwrap();
    assert!(!ssh_rep
        .suggestions
        .iter()
        .any(|s| matches!(s.directive.as_str(), "NoNewPrivileges" | "ProtectHome")));
    assert!(ssh_rep.suggestions.iter().any(|s| s.directive == "PrivateTmp"));

    // 2. Live probe on nginx.service: ProtectSystem="strict" fails -> automatically falls back to "full"
    let nginx_rep = analyze_unit(
        &paths,
        "nginx.service",
        AdvisorStrictness::Strict,
        &UnitProbeOptions {
            run_probe: true,
            settle_millis: 0,
            test_cmd: Some("true".to_string()),
        },
    )
    .await
    .unwrap();
    let ps = nginx_rep
        .suggestions
        .iter()
        .find(|s| s.directive == "ProtectSystem")
        .expect("ProtectSystem suggestion");
    assert_eq!(ps.suggested_value.as_str(), Some("full"));
    assert_eq!(ps.probe_status, Some(ProbeOutcome::Passed));
    // Temporary probe drop-in must be cleaned up afterwards
    assert!(!cfg
        .run_root
        .join("systemd/system/nginx.service.d/90-secure-profiled-probe.conf")
        .exists());

    // 3. Profile suggestion detects live TCP/80 (http) and TCP/22 (ssh)
    let prof_rep = suggest_profile(&cfg, &paths, "auto-web", AdvisorRole::Server, "base")
        .await
        .unwrap();
    assert!(prof_rep.rendered_profile_toml.contains("\"http\""));
    assert!(prof_rep.rendered_profile_toml.contains("\"ssh\""));
}


// ---------------------------------------------------------------------------------------------
// firewalld permanent ownership & rollback on failed confirm
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn preexisting_permanent_firewalld_service_is_preserved_across_profile_switches() {
    let (_tmp, cfg, host) = setup_host_env();
    {
        let mut st = host.inner.lock().unwrap();
        // Admin previously enabled `http` permanently in `drop`, even though runtime `drop` lacks it
        st.fw_permanent_zones
            .get_mut("drop")
            .unwrap()
            .insert("http".to_string());
    }

    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);

    // 1. Apply and confirm `server-hardened` (zone = drop)
    let (srv, t1, s1) = loader.load_resolved("server-hardened").unwrap();
    let tx1 = mgr.begin_apply(&srv, &t1, s1, Some(60)).await.unwrap();
    mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();

    // 2. Switch to `desktop-gaming` (zone = home) -> `http` in `drop` must remain untouched
    let (desk, t2, s2) = loader.load_resolved("desktop-gaming").unwrap();
    let tx2 = mgr.begin_apply(&desk, &t2, s2, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx2.transaction_id)).await.unwrap();

    let st = host.inner.lock().unwrap();
    assert!(
        st.fw_permanent_zones["drop"].contains("http"),
        "preexisting permanent service 'http' must never be removed when switching profiles"
    );
}

#[tokio::test]
async fn rollback_reverts_permanent_firewalld_services() {
    let (_tmp, cfg, host) = setup_host_env();
    let mgr = build_tx_manager_with_ops(&cfg, Arc::new(host.clone()));
    let loader = build_loader(&cfg);

    let (srv, t1, s1) = loader.load_resolved("server-hardened").unwrap();
    let tx1 = mgr.begin_apply(&srv, &t1, s1, Some(60)).await.unwrap();
    mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();
    assert!(host.inner.lock().unwrap().fw_permanent_zones["drop"].contains("ssh"));

    // Simulate a subsequent `apply` followed by `rollback`: `ssh` in `drop` was preexisting
    // before the second transaction and must stay intact.
    let (desk, t2, s2) = loader.load_resolved("desktop-gaming").unwrap();
    let tx2 = mgr.begin_apply(&desk, &t2, s2, Some(30)).await.unwrap();
    mgr.rollback(Some(&tx2.transaction_id)).await.unwrap();

    let st = host.inner.lock().unwrap();
    assert!(st.fw_permanent_zones["drop"].contains("ssh"));
    assert!(!st.fw_permanent_zones["home"].contains("steam-streaming"));
}


// ---------------------------------------------------------------------------------------------
// critical recovery units & vendor ProtectSystem=strict exceptions
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn critical_recovery_units_and_vendor_strict_chronyd_are_guarded() {
    use secure_profiled::advisor::{analyze_unit, AdvisorStrictness, UnitProbeOptions};

    let (_tmp, cfg, host) = setup_host_env();
    let chrony_json = serde_json::json!([
        {"name": "NoNewPrivileges=", "description": "No new privs", "exposure": "0.2", "set": false},
        {"name": "ProtectClock=", "description": "Protect clock", "exposure": "0.2", "set": false},
        {"name": "PrivateDevices=", "description": "Private devices", "exposure": "0.2", "set": false},
        {"name": "RestrictRealtime=", "description": "Restrict realtime", "exposure": "0.1", "set": false},
        {"name": "UMask=", "description": "File creation mask", "exposure": "0.1", "set": false},
        {"name": "ProtectSystem=", "description": "Protect OS tree", "exposure": null, "set": true},
        {"name": "ProtectHome=", "description": "Protect /home", "exposure": null, "set": true},
        {"name": "PrivateTmp=", "description": "Private /tmp", "exposure": null, "set": true},
        {"name": "ProtectKernelTunables=", "description": "Protect tunables", "exposure": null, "set": true},
        {"name": "ProtectKernelModules=", "description": "Protect modules", "exposure": null, "set": true},
        {"name": "ProtectKernelLogs=", "description": "Protect kmsg", "exposure": null, "set": true},
        {"name": "ProtectControlGroups=", "description": "Protect cgroups", "exposure": null, "set": true},
        {"name": "LockPersonality=", "description": "Lock personality", "exposure": null, "set": true},
        {"name": "MemoryDenyWriteExecute=", "description": "W^X", "exposure": null, "set": true},
        {"name": "RestrictNamespaces=", "description": "Restrict namespaces", "exposure": null, "set": true},
        {"name": "RestrictSUIDSGID=", "description": "Restrict SUID", "exposure": null, "set": true}
    ])
    .to_string();

    {
        let mut st = host.inner.lock().unwrap();
        st.unit_security_json
            .insert("chronyd.service".to_string(), chrony_json);
        let mut props = BTreeMap::new();
        props.insert("ProtectSystem".to_string(), "strict".to_string());
        props.insert("NoNewPrivileges".to_string(), "no".to_string());
        props.insert("DevicePolicy".to_string(), "closed".to_string());
        st.unit_properties
            .insert("chronyd.service".to_string(), props);
    }

    // Profile targeting `emergency.service` or `rescue.service` must fail validation
    for crit in ["emergency.service", "rescue.service", "dbus.service"] {
        fs::write(
            cfg.etc_profiles_dir.join("bad-crit.toml"),
            format!(
                "[meta]\nname = \"bad-crit\"\n[services.hardening]\ntargets = [\"{}\"]\n[services.hardening.directives]\nPrivateTmp = true\n",
                crit
            ),
        )
        .unwrap();
        assert!(
            build_loader(&cfg).load_resolved("bad-crit").is_err(),
            "profile targeting critical unit '{}' must be rejected",
            crit
        );
    }

    let paths = SystemPaths {
        state_dir: cfg.state_dir.clone(),
        run_root: cfg.run_root.clone(),
        etc_root: cfg.etc_root.clone(),
        dry_run_mode: false,
        ops: Arc::new(host),
    };

    // Advisor must refuse analyzing `emergency.service`
    assert!(analyze_unit(
        &paths,
        "emergency.service",
        AdvisorStrictness::Strict,
        &UnitProbeOptions::default(),
    )
    .await
    .is_err());

    // Advisor on vendor ProtectSystem=strict `chronyd.service` skips ProtectClock & NoNewPrivileges
    let rep = analyze_unit(
        &paths,
        "chronyd.service",
        AdvisorStrictness::Strict,
        &UnitProbeOptions::default(),
    )
    .await
    .unwrap();
    assert!(!rep.suggestions.iter().any(|s| matches!(
        s.directive.as_str(),
        "ProtectClock" | "NoNewPrivileges" | "PrivateDevices" | "RestrictRealtime"
    )));
    assert!(rep.suggestions.iter().any(|s| s.directive == "UMask"));
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.contains("ProtectSystem=strict")));
    // With 1/5 unhardened controls, estimated exposure is ~2.0 (<= 3.0) -> recommend leaving untouched
    assert!(rep.recommend_leave_untouched);
    assert!(rep.rendered_toml_override.contains("leave this vendor unit unmodified"));
}
```

---

## `secure-profiled/tests/regressions.rs`

```rust
//! Regression tests for issues found during code review.

use secure_profiled::backends::firewalld::FirewalldBackend;
use secure_profiled::backends::SystemPaths;
use secure_profiled::validation::{is_irreversible_sysctl, validate_sysctl_key};
use secure_profiled::{build_loader, AppConfig};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

fn env() -> (TempDir, AppConfig) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let cfg = AppConfig {
        profiles_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: root.join("etc-profiles"),
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
        state_dir: root.join("state"),
        run_root: root.join("run"),
        etc_root: root.join("etc"),
        dry_run_mode: true,
        enable_watchdog: false,
    };
    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    (tmp, cfg)
}

#[test]
fn meta_name_with_control_characters_is_rejected() {
    let (_tmp, cfg) = env();
    fs::write(
        cfg.etc_profiles_dir.join("inj.toml"),
        "[meta]\nname = \"x)\\nkernel.core_pattern = |/tmp/evil\\n#\"\n",
    )
    .unwrap();
    assert!(build_loader(&cfg).load_resolved("inj").is_err());
}

#[test]
fn meta_name_must_match_file_name() {
    let (_tmp, cfg) = env();
    fs::write(cfg.etc_profiles_dir.join("one.toml"), "[meta]\nname = \"two\"\n").unwrap();
    assert!(build_loader(&cfg).load_resolved("one").is_err());

    fs::write(
        cfg.etc_profiles_dir.join("child.toml"),
        "[meta]\ninherits = \"base\"\n",
    )
    .unwrap();
    assert!(build_loader(&cfg).load_resolved("child").is_err());
}

#[test]
fn dangerous_kernel_sysctl_keys_are_rejected() {
    assert!(validate_sysctl_key("kernel.core_pattern").is_err());
    assert!(validate_sysctl_key("kernel.modprobe").is_err());
    assert!(validate_sysctl_key("kernel.poweroff_cmd").is_err());
    assert!(validate_sysctl_key("kernel.kptr_restrict").is_ok());
    assert!(validate_sysctl_key("kernel.yama.ptrace_scope").is_ok());
}

#[test]
fn profile_hash_is_deterministic() {
    let (_tmp, cfg) = env();
    let loader = build_loader(&cfg);
    let hashes: HashSet<String> = (0..20)
        .map(|_| loader.load_resolved("desktop-gaming").unwrap().2)
        .collect();
    assert_eq!(hashes.len(), 1, "canonical TOML must not depend on HashMap order");
}

#[test]
fn irreversible_sysctl_table_matches_kernel_semantics() {
    let bpf = "kernel.unprivileged_bpf_disabled";
    assert!(is_irreversible_sysctl(bpf, "0", "1"), "writing 1 locks the knob");
    assert!(is_irreversible_sysctl(bpf, "2", "1"));
    assert!(!is_irreversible_sysctl(bpf, "0", "2"), "2 stays changeable");
    assert!(!is_irreversible_sysctl(bpf, "2", "0"));
    assert!(!is_irreversible_sysctl(bpf, "1", "1"));

    let ptrace = "kernel.yama.ptrace_scope";
    assert!(is_irreversible_sysctl(ptrace, "1", "3"));
    assert!(!is_irreversible_sysctl(ptrace, "1", "2"));

    assert!(is_irreversible_sysctl("kernel.kexec_load_disabled", "0", "1"));
    assert!(is_irreversible_sysctl("kernel.modules_disabled", "0", "1"));
}

#[test]
fn base_profile_accepts_locked_and_default_bpf_values() {
    let (_tmp, cfg) = env();
    let (p, _, _) = build_loader(&cfg).load_resolved("base").unwrap();
    let rule = &p.kernel.sysctl["kernel.unprivileged_bpf_disabled"];
    assert!(rule.is_compliant("2"));
    assert!(rule.is_compliant("1"), "1 is stricter than 2 and must not count as drift");
    assert!(!rule.is_compliant("0"));
    assert_eq!(rule.target_string(), "2", "never write the one-way value by default");
}

#[test]
fn child_sysctl_rule_replaces_parent_rule_instead_of_mixing_shapes() {
    let (_tmp, cfg) = env();
    fs::write(
        cfg.etc_profiles_dir.join("strict-bpf.toml"),
        "[meta]\nname = \"strict-bpf\"\ninherits = \"base\"\n[kernel.sysctl]\n\"kernel.unprivileged_bpf_disabled\" = { max = 0 }\n",
    )
    .unwrap();
    let (p, _, _) = build_loader(&cfg).load_resolved("strict-bpf").unwrap();
    let rule = &p.kernel.sysctl["kernel.unprivileged_bpf_disabled"];
    assert!(rule.is_compliant("0"));
    assert!(!rule.is_compliant("2"), "child's max rule must win over the parent's rule");
}

#[test]
fn firewalld_manifest_lives_in_persistent_state_dir() {
    let (_tmp, cfg) = env();
    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        true,
    );
    let manifest = FirewalldBackend::manifest_path(&paths);
    assert!(manifest.starts_with(&cfg.state_dir));
    assert!(!manifest.starts_with(&cfg.run_root));
}

#[test]
fn cis_benchmark_profiles_resolve_and_validate_cleanly() {
    let (_tmp, cfg) = env();
    let loader = build_loader(&cfg);

    for name in ["cis-workstation-l1", "cis-server-l1", "cis-server-l2"] {
        let (prof, _toml, sha) = loader
            .load_resolved(name)
            .unwrap_or_else(|e| panic!("CIS profile '{}' failed validation: {}", name, e));
        assert_eq!(prof.meta.name, name);
        assert!(!sha.is_empty());
        assert!(prof.meta.check_selinux_enforcing);
    }

    let (srv_l2, _, _) = loader.load_resolved("cis-server-l2").unwrap();
    assert_eq!(srv_l2.network.firewall.default_zone.as_deref(), Some("drop"));
    assert_eq!(srv_l2.network.resolved.dns_over_tls.as_deref(), Some("yes"));
    assert_eq!(
        srv_l2.kernel.sysctl["net.ipv4.conf.all.log_martians"].target_string(),
        "1"
    );
}

#[test]
fn ed25519_profile_signing_and_enforce_policy_verification() {
    use secure_profiled::signing::{generate_keypair, sign_profile_file, SignaturePolicy};

    let (tmp, mut cfg) = env();
    let root = tmp.path();
    let priv_key = root.join("admin.key");
    let pub_key = cfg.trusted_keys_dir.join("admin.pub");
    let key_id = generate_keypair(&priv_key, &pub_key).unwrap();
    assert_eq!(key_id.len(), 16);

    // Copy `base.toml` and `cis-server-l1.toml` into `etc_profiles_dir` so we can sign them
    let vendor_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles");
    let base_copy = cfg.etc_profiles_dir.join("base.toml");
    let cis_copy = cfg.etc_profiles_dir.join("cis-server-l1.toml");
    fs::copy(vendor_dir.join("base.toml"), &base_copy).unwrap();
    fs::copy(vendor_dir.join("cis-server-l1.toml"), &cis_copy).unwrap();
    cfg.profiles_dir = root.join("empty-vendor");
    cfg.signature_policy = SignaturePolicy::Enforce;

    // Unsigned profile must fail under Enforce
    assert!(build_loader(&cfg).load_resolved("cis-server-l1").is_err());

    // Sign only child without parent `base.toml` -> must still fail (full inheritance chain checked!)
    sign_profile_file(&cis_copy, &priv_key).unwrap();
    assert!(build_loader(&cfg).load_resolved("cis-server-l1").is_err());

    // Sign parent `base.toml` -> now full chain verifies!
    sign_profile_file(&base_copy, &priv_key).unwrap();
    let loader = build_loader(&cfg);
    let rep = loader.verify_profile_signatures("cis-server-l1").unwrap();
    assert!(rep.verified);
    assert_eq!(rep.checked_files.len(), 2);
    assert_eq!(rep.key_ids, vec![key_id]);
    assert!(loader.load_resolved("cis-server-l1").is_ok());

    // Tampering with signed profile content must immediately fail SHA-256 / signature check
    use std::io::Write;
    fs::OpenOptions::new().append(true).open(&cis_copy).unwrap().write_all(b"
# tampered
").unwrap();
    assert!(loader.load_resolved("cis-server-l1").is_err());
}


// ---------------------------------------------------------------------------------------------
// Signing hardening
// ---------------------------------------------------------------------------------------------

#[test]
fn keygen_refuses_to_overwrite_existing_keys() {
    use secure_profiled::signing::generate_keypair;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let (key, publ) = (tmp.path().join("signing.key"), tmp.path().join("local-admin.pub"));
    generate_keypair(&key, &publ).unwrap();
    assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    let (key_before, pub_before) = (fs::read(&key).unwrap(), fs::read(&publ).unwrap());

    // A second run must not silently replace the only trusted key (that would invalidate every
    // existing signature under `enforce`).
    assert!(generate_keypair(&key, &publ).is_err());
    assert_eq!(fs::read(&key).unwrap(), key_before);
    assert_eq!(fs::read(&publ).unwrap(), pub_before);

    // An existing public key blocks generation without leaving a private key behind.
    let (key2, pub2) = (tmp.path().join("other.key"), tmp.path().join("other.pub"));
    fs::write(&pub2, "existing").unwrap();
    assert!(generate_keypair(&key2, &pub2).is_err());
    assert!(!key2.exists());
}

#[test]
fn signing_key_accessible_by_others_is_rejected() {
    use secure_profiled::signing::{generate_keypair, sign_profile_file};
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let (key, publ) = (tmp.path().join("k"), tmp.path().join("k.pub"));
    generate_keypair(&key, &publ).unwrap();
    let profile = tmp.path().join("p.toml");
    fs::write(&profile, "[meta]\nname = \"p\"\n").unwrap();
    assert!(sign_profile_file(&profile, &key).is_ok());

    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    let err = sign_profile_file(&profile, &key).unwrap_err().to_string();
    assert!(err.contains("chmod 600"), "unexpected error: {err}");
}

#[test]
fn enforce_rejects_unsigned_dropins_and_untrusted_keys() {
    use secure_profiled::signing::{generate_keypair, sign_profile_file, SignaturePolicy};

    let (tmp, mut cfg) = env();
    let root = tmp.path();
    let trusted_priv = root.join("trusted.key");
    generate_keypair(&trusted_priv, &cfg.trusted_keys_dir.join("admin.pub")).unwrap();
    let rogue_priv = root.join("rogue.key");
    generate_keypair(&rogue_priv, &root.join("rogue.pub")).unwrap(); // not in trusted-keys.d

    let vendor = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles");
    let base = cfg.etc_profiles_dir.join("base.toml");
    fs::copy(vendor.join("base.toml"), &base).unwrap();
    cfg.profiles_dir = root.join("empty-vendor");
    cfg.signature_policy = SignaturePolicy::Enforce;

    // Signed only by a key that is not trusted.
    sign_profile_file(&base, &rogue_priv).unwrap();
    assert!(build_loader(&cfg).load_resolved("base").is_err(), "untrusted signer accepted");

    sign_profile_file(&base, &trusted_priv).unwrap();
    assert!(build_loader(&cfg).load_resolved("base").is_ok());

    // An unsigned override drop-in must be rejected as well, then accepted once signed.
    let dropin_dir = cfg.etc_profiles_dir.join("overrides.d/base.d");
    fs::create_dir_all(&dropin_dir).unwrap();
    let dropin = dropin_dir.join("10-local.toml");
    fs::write(&dropin, "[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n").unwrap();
    assert!(build_loader(&cfg).load_resolved("base").is_err(), "unsigned drop-in accepted");
    sign_profile_file(&dropin, &trusted_priv).unwrap();
    assert!(build_loader(&cfg).load_resolved("base").is_ok());
}

#[test]
fn signature_verification_covers_the_bytes_that_were_parsed() {
    use secure_profiled::signing::{
        generate_keypair, load_trusted_keys, sign_profile_file, verify_payload_signature,
    };

    let tmp = TempDir::new().unwrap();
    let (key, publ) = (tmp.path().join("k"), tmp.path().join("k.pub"));
    generate_keypair(&key, &publ).unwrap();
    let profile = tmp.path().join("p.toml");
    fs::write(&profile, "[meta]\nname = \"p\"\n").unwrap();
    sign_profile_file(&profile, &key).unwrap();
    let keys = load_trusted_keys(&[tmp.path().to_path_buf()]).unwrap();

    let signed = fs::read(&profile).unwrap();
    assert!(verify_payload_signature(&profile, &signed, &keys).is_ok());
    // The file on disk still carries the valid signature, but the bytes handed to the verifier
    // differ (e.g. the file was swapped after it was read for parsing): must fail.
    assert!(verify_payload_signature(&profile, b"[meta]\nname = \"evil\"\n", &keys).is_err());
}

// ---------------------------------------------------------------------------------------------
// sshd lockout guard
// ---------------------------------------------------------------------------------------------

fn load_inline(name: &str, body: &str) -> anyhow::Result<()> {
    let (_tmp, cfg) = env();
    fs::write(
        cfg.etc_profiles_dir.join(format!("{name}.toml")),
        format!("[meta]\nname = \"{name}\"\n{body}"),
    )
    .unwrap();
    build_loader(&cfg).load_resolved(name).map(|_| ())
}

#[test]
fn hardening_sshd_with_lockout_directives_is_refused() {
    for (directive, why) in [
        ("NoNewPrivileges = true", "sudo"),
        ("ProtectHome = \"yes\"", "authorized_keys"),
        ("ProtectHome = \"read-only\"", "authorized_keys"),
    ] {
        let body = format!(
            "[services.hardening]\ntargets = [\"@ssh-server\"]\n[services.hardening.directives]\n{directive}\n"
        );
        let err = load_inline("lockout", &body).unwrap_err().to_string();
        assert!(err.contains(why), "{directive}: unexpected error {err}");
    }

    // An override for only one of the two alias members is not enough: the other still inherits it.
    let one_override = "[services.hardening]\ntargets = [\"@ssh-server\"]\n[services.hardening.directives]\nNoNewPrivileges = true\n[services.overrides.\"sshd.service\"]\nNoNewPrivileges = false\n";
    assert!(load_inline("half", one_override).is_err());
}

#[test]
fn sshd_can_still_be_hardened_when_lockout_directives_are_opted_out() {
    let body = "[services.hardening]\ntargets = [\"@ssh-server\", \"@time-sync\"]\n[services.hardening.directives]\nProtectHome = \"yes\"\nNoNewPrivileges = true\nPrivateTmp = true\n[services.overrides.\"sshd.service\"]\nNoNewPrivileges = false\nProtectHome = \"no\"\n[services.overrides.\"ssh.service\"]\nNoNewPrivileges = false\nProtectHome = \"no\"\n";
    load_inline("optout", body).unwrap();

    // Template socket-activated SSH units are also guarded.
    let tmpl = "[services.hardening]\ntargets = [\"sshd@.service\"]\n[services.hardening.directives]\nProtectHome = \"yes\"\n";
    assert!(load_inline("tmpl-ssh", tmpl).is_err());

    // Other services are unaffected by the guard.
    let other = "[services.hardening]\ntargets = [\"chronyd.service\"]\n[services.hardening.directives]\nProtectHome = \"yes\"\nNoNewPrivileges = true\n";
    load_inline("other", other).unwrap();
}

#[test]
fn every_bundled_profile_loads() {
    let (_tmp, cfg) = env();
    let loader = build_loader(&cfg);
    let names = loader.list_profiles().unwrap();
    assert!(names.iter().any(|n| n == "cis-server-l1"), "profiles: {names:?}");
    for name in names {
        loader.load_resolved(&name).unwrap_or_else(|e| panic!("{name}: {e:#}"));
    }
}
```

---

## `secure-profiled/tests/transaction_flow.rs`

```rust
use async_trait::async_trait;
use secure_profiled::backends::{
    AuditItem, BackendOutcome, DiffItem, SubsystemBackend, SystemPaths,
};
use secure_profiled::posture::{evaluate_posture, PostureStatus};
use secure_profiled::profile::{Profile, SysctlRule};
use secure_profiled::transaction::TransactionManager;
use secure_profiled::{build_loader, build_tx_manager, AppConfig};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn setup_test_env() -> (TempDir, AppConfig) {
    let tmp = TempDir::new().expect("create tempdir");
    let root = tmp.path();

    let cfg = AppConfig {
        profiles_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: root.join("etc-profiles"),
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
        state_dir: root.join("state"),
        run_root: root.join("run"),
        etc_root: root.join("etc"),
        dry_run_mode: true,
        enable_watchdog: false,
    };

    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    fs::create_dir_all(&cfg.run_root).unwrap();
    fs::create_dir_all(&cfg.etc_root).unwrap();

    (tmp, cfg)
}

#[tokio::test]
async fn test_two_phase_apply_switch_and_rollback_preserves_etc() {
    let (_tmp, cfg) = setup_test_env();
    let loader = build_loader(&cfg);
    let mgr = build_tx_manager(&cfg);

    let initial = mgr.load_state().unwrap();
    assert!(initial.active_profile.is_none());

    let (gaming, gaming_toml, gaming_sha) = loader.load_resolved("desktop-gaming").unwrap();
    let tx1 = mgr
        .begin_apply(&gaming, &gaming_toml, gaming_sha, Some(30))
        .await
        .unwrap();

    let run_pending = cfg.run_root.join("sysctl.d/85-secure-profiled-pending.conf");
    let etc_managed = cfg.etc_root.join("sysctl.d/80-secure-profiled-managed.conf");
    assert!(run_pending.exists());
    assert!(!etc_managed.exists());

    assert!(mgr.confirm(Some("wrong-uuid")).await.is_err());
    mgr.confirm(Some(&tx1.transaction_id)).await.unwrap();
    assert!(!run_pending.exists());
    assert!(etc_managed.exists());

    let gaming_etc_content = fs::read_to_string(&etc_managed).unwrap();
    assert!(gaming_etc_content.contains("vm.max_map_count = 2147483642"));

    let cups_dropin = cfg
        .etc_root
        .join("systemd/system/cups.service.d/80-secure-profiled-managed.conf");
    let cups_content = fs::read_to_string(&cups_dropin).unwrap();
    assert!(cups_content.contains("ReadWritePaths=/etc/cups"));

    let (server, server_toml, server_sha) = loader.load_resolved("server-hardened").unwrap();
    let tx2 = mgr
        .begin_apply(&server, &server_toml, server_sha, Some(30))
        .await
        .unwrap();
    assert_ne!(tx1.transaction_id, tx2.transaction_id);
    assert!(run_pending.exists());

    mgr.rollback(Some(&tx2.transaction_id)).await.unwrap();
    assert!(!run_pending.exists());
    assert_eq!(fs::read_to_string(&etc_managed).unwrap(), gaming_etc_content);
    assert!(cups_dropin.exists());

    let (_server2, server_toml2, server_sha2) = loader.load_resolved("server-hardened").unwrap();
    let tx3 = mgr
        .begin_apply(&server, &server_toml2, server_sha2, Some(30))
        .await
        .unwrap();
    mgr.confirm(Some(&tx3.transaction_id)).await.unwrap();

    assert!(
        !cups_dropin.exists(),
        "Orphaned unit drop-in from previous profile should be removed"
    );
    let nginx_dropin = cfg
        .etc_root
        .join("systemd/system/nginx.service.d/80-secure-profiled-managed.conf");
    let nginx_content = fs::read_to_string(&nginx_dropin).unwrap();
    assert!(
        nginx_content.contains("SystemCallFilter=\nSystemCallFilter="),
        "Additive list directive must emit reset line before replacement"
    );
}

#[tokio::test]
async fn test_targets_remove_persists_after_confirm() {
    let (_tmp, cfg) = setup_test_env();
    let child_profile = cfg.etc_profiles_dir.join("server-no-chrony.toml");
    fs::write(
        &child_profile,
        r#"
[meta]
name = "server-no-chrony"
inherits = "server-hardened"

[services.hardening]
targets_remove = ["chronyd.service"]
"#,
    )
    .unwrap();

    let loader = build_loader(&cfg);
    let mgr = build_tx_manager(&cfg);
    let (prof, toml_str, sha) = loader.load_resolved("server-no-chrony").unwrap();
    assert!(!prof
        .services
        .hardening
        .targets
        .contains(&"chronyd.service".to_string()));
    assert!(!toml_str.contains(
        "targets = [\"nginx.service\", \"postgresql.service\", \"chronyd.service\"]"
    ));

    let tx = mgr.begin_apply(&prof, &toml_str, sha, Some(30)).await.unwrap();
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();

    let chrony_dropin = cfg
        .etc_root
        .join("systemd/system/chronyd.service.d/80-secure-profiled-managed.conf");
    assert!(
        !chrony_dropin.exists(),
        "Removed target unit must not reappear after confirm"
    );
}

#[tokio::test]
async fn test_posture_distinguishes_expected_from_vulnerable() {
    let (_tmp, cfg) = setup_test_env();
    let loader = build_loader(&cfg);
    let (gaming, _, _) = loader.load_resolved("desktop-gaming").unwrap();

    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        true,
    );

    let resolved_dir = cfg.etc_root.join("systemd/resolved.conf.d");
    fs::create_dir_all(&resolved_dir).unwrap();
    fs::write(
        resolved_dir.join("80-secure-profiled-managed.conf"),
        "[Resolve]\nDNSSEC=allow-downgrade\nDNSOverTLS=opportunistic\nLLMNR=no\nMulticastDNS=resolve\n",
    )
    .unwrap();

    let with_profile = evaluate_posture(&paths, Some(&gaming)).await.unwrap();
    let mdns_expected = with_profile
        .iter()
        .find(|i| i.subsystem == "resolved" && i.key == "MulticastDNS")
        .unwrap();
    assert_eq!(mdns_expected.status, PostureStatus::Expected);
    assert!(mdns_expected.detail.contains("CUPS"));

    fs::write(
        resolved_dir.join("90-local-override.conf"),
        "[Resolve]\nDNSSEC=yes\nDNSOverTLS=yes\n",
    )
    .unwrap();
    let with_override = evaluate_posture(&paths, Some(&gaming)).await.unwrap();
    let dnssec_secured = with_override
        .iter()
        .find(|i| i.subsystem == "resolved" && i.key == "DNSSEC")
        .unwrap();
    assert_eq!(dnssec_secured.status, PostureStatus::Secured);

    let without_profile = evaluate_posture(&paths, None).await.unwrap();
    let mdns_vuln = without_profile
        .iter()
        .find(|i| i.subsystem == "resolved" && i.key == "MulticastDNS")
        .unwrap();
    assert_eq!(mdns_vuln.status, PostureStatus::Vulnerable);
}

#[test]
fn test_sysctl_rule_directions() {
    let min_rule = SysctlRule::Min { min: 15000 };
    assert!(min_rule.is_compliant("62887"));
    assert!(min_rule.is_compliant("15000"));
    assert!(!min_rule.is_compliant("0"));

    let max_rule = SysctlRule::Max { max: 0 };
    assert!(max_rule.is_compliant("0"));
    assert!(!max_rule.is_compliant("62887"));

    let exact_rule = SysctlRule::ExactInt(2);
    assert!(exact_rule.is_compliant("2"));
    assert!(!exact_rule.is_compliant("1"));
}

#[tokio::test]
async fn test_validation_rejects_unsafe_inputs() {
    let (_tmp, cfg) = setup_test_env();
    let bad_profile = cfg.etc_profiles_dir.join("evil.toml");
    fs::write(
        &bad_profile,
        r#"
[meta]
name = "evil"
unknown_typo_field = true
"#,
    )
    .unwrap();

    let loader = build_loader(&cfg);
    assert!(loader.load_resolved("evil").is_err());

    let relative_path_profile = cfg.etc_profiles_dir.join("relpath.toml");
    fs::write(
        &relative_path_profile,
        r#"
[meta]
name = "relpath"

[services.overrides."cups.service"]
ReadWritePaths = ["etc/cups"]
"#,
    )
    .unwrap();
    assert!(loader.load_resolved("relpath").is_err());
}

struct FailingRollbackBackend;

#[async_trait]
impl SubsystemBackend for FailingRollbackBackend {
    fn name(&self) -> &'static str {
        "failing-rollback"
    }
    async fn diff(&self, _: &Profile, _: &SystemPaths) -> anyhow::Result<Vec<DiffItem>> {
        Ok(vec![])
    }
    async fn audit(&self, _: &Profile, _: &SystemPaths) -> anyhow::Result<Vec<AuditItem>> {
        Ok(vec![])
    }
    async fn capture_snapshot(&self, _: &Profile, _: &SystemPaths, _: &Path) -> anyhow::Result<()> {
        Ok(())
    }
    async fn apply_runtime(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: u64,
    ) -> anyhow::Result<BackendOutcome> {
        Ok(BackendOutcome::default())
    }
    async fn persist_confirmed(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: &Path,
    ) -> anyhow::Result<BackendOutcome> {
        Ok(BackendOutcome::default())
    }
    async fn rollback(&self, _: &SystemPaths, _: &Path) -> anyhow::Result<BackendOutcome> {
        anyhow::bail!("simulated hardware/dbus failure during rollback")
    }
}

#[tokio::test]
async fn test_failed_rollback_enters_recovery_required() {
    let (_tmp, cfg) = setup_test_env();
    let loader = build_loader(&cfg);
    let (gaming, gaming_toml, gaming_sha) = loader.load_resolved("desktop-gaming").unwrap();

    let paths = SystemPaths::live(
        cfg.state_dir.clone(),
        cfg.run_root.clone(),
        cfg.etc_root.clone(),
        true,
    );
    let mgr = TransactionManager::new(
        cfg.state_dir.clone(),
        paths,
        vec![Box::new(FailingRollbackBackend)],
        false,
    );

    let tx = mgr
        .begin_apply(&gaming, &gaming_toml, gaming_sha, Some(30))
        .await
        .unwrap();
    assert!(mgr.rollback(Some(&tx.transaction_id)).await.is_err());

    let state = mgr.load_state().unwrap();
    assert!(state.recovery_required);
    assert!(mgr.confirm(None).await.is_err());
}

#[tokio::test]
async fn test_pending_reboot_clears_after_boot_id_change() {
    let (_tmp, cfg) = setup_test_env();
    let mgr = build_tx_manager(&cfg);

    let stale_state = serde_json::json!({
        "active_profile": "server-hardened",
        "profile_sha256": "deadbeef",
        "pending_transaction": null,
        "recovery_required": false,
        "recovery_reason": null,
        "pending_reboot": true,
        "pending_reboot_reasons": ["kernel.kexec_load_disabled: transition 0 -> 1 is one-way until reboot"],
        "pending_reboot_boot_id": "00000000-0000-0000-0000-000000000000"
    });
    fs::create_dir_all(&cfg.state_dir).unwrap();
    fs::write(
        cfg.state_dir.join("state.json"),
        serde_json::to_string_pretty(&stale_state).unwrap(),
    )
    .unwrap();

    let loaded = mgr.load_state().unwrap();
    if Path::new("/proc/sys/kernel/random/boot_id").exists() {
        assert!(!loaded.pending_reboot);
        assert!(loaded.pending_reboot_reasons.is_empty());
        assert!(loaded.pending_reboot_boot_id.is_none());
    }
}
```

---

## `secure-profiled/tests/units_restarts.rs`

```rust
//! Verifies which services get restarted, using a fake `systemctl` on PATH.
//! Lives in its own test binary because it mutates PATH.

use async_trait::async_trait;
use secure_profiled::backends::units::SystemdUnitsBackend;
use secure_profiled::backends::{AuditItem, BackendOutcome, DiffItem, SubsystemBackend, SystemPaths};
use secure_profiled::profile::Profile;
use secure_profiled::transaction::TransactionManager;
use secure_profiled::{build_loader, AppConfig};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct FailingApply;

#[async_trait]
impl SubsystemBackend for FailingApply {
    fn name(&self) -> &'static str {
        "failing-apply"
    }
    async fn diff(&self, _: &Profile, _: &SystemPaths) -> anyhow::Result<Vec<DiffItem>> {
        Ok(vec![])
    }
    async fn audit(&self, _: &Profile, _: &SystemPaths) -> anyhow::Result<Vec<AuditItem>> {
        Ok(vec![])
    }
    async fn capture_snapshot(&self, _: &Profile, _: &SystemPaths, _: &Path) -> anyhow::Result<()> {
        Ok(())
    }
    async fn apply_runtime(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: u64,
    ) -> anyhow::Result<BackendOutcome> {
        anyhow::bail!("simulated failure of an earlier backend")
    }
    async fn persist_confirmed(
        &self,
        _: &Profile,
        _: &SystemPaths,
        _: &Path,
    ) -> anyhow::Result<BackendOutcome> {
        Ok(BackendOutcome::default())
    }
    async fn rollback(&self, _: &SystemPaths, _: &Path) -> anyhow::Result<BackendOutcome> {
        Ok(BackendOutcome::default())
    }
}

struct Host {
    _tmp: TempDir,
    cfg: AppConfig,
    log: PathBuf,
}

fn host() -> Host {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let cfg = AppConfig {
        profiles_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: root.join("etc-profiles"),
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
        state_dir: root.join("state"),
        run_root: root.join("run"),
        etc_root: root.join("etc"),
        dry_run_mode: false,
        enable_watchdog: false,
    };
    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    let sys = cfg.etc_root.join("systemd/system");
    fs::create_dir_all(&sys).unwrap();
    for u in ["nginx.service", "postgresql.service", "chronyd.service"] {
        fs::write(sys.join(u), "").unwrap();
    }
    let log = root.join("systemctl.log");
    fs::write(&log, "").unwrap();
    Host { _tmp: tmp, cfg, log }
}

impl Host {
    fn paths(&self) -> SystemPaths {
        SystemPaths::live(
            self.cfg.state_dir.clone(),
            self.cfg.run_root.clone(),
            self.cfg.etc_root.clone(),
            false,
        )
    }
    fn calls(&self) -> Vec<String> {
        fs::read_to_string(&self.log).unwrap().lines().map(String::from).collect()
    }
    fn restarts(&self, unit: &str) -> usize {
        let needle = format!("try-reload-or-restart {}", unit);
        self.calls().iter().filter(|l| **l == needle).count()
    }
    fn manager(&self, backends: Vec<Box<dyn SubsystemBackend>>) -> TransactionManager {
        TransactionManager::new(self.cfg.state_dir.clone(), self.paths(), backends, false)
    }
}

#[tokio::test]
async fn service_restarts_are_limited_to_what_changed() {
    let bin = TempDir::new().unwrap();
    let script = bin.path().join("systemctl");
    fs::write(&script, "#!/bin/sh\necho \"$@\" >> \"$FAKE_SYSTEMCTL_LOG\"\nexit 0\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    std::env::set_var("PATH", format!("{}:{}", bin.path().display(), std::env::var("PATH").unwrap()));

    let h = host();
    std::env::set_var("FAKE_SYSTEMCTL_LOG", &h.log);
    let (p, toml, sha) = build_loader(&h.cfg).load_resolved("server-hardened").unwrap();
    let mgr = h.manager(vec![Box::new(FailingApply), Box::new(SystemdUnitsBackend)]);
    assert!(mgr.begin_apply(&p, &toml, sha, Some(30)).await.is_err());
    assert!(
        h.calls().is_empty(),
        "rollback of an untouched backend must not call systemctl, got {:?}",
        h.calls()
    );

    let h = host();
    std::env::set_var("FAKE_SYSTEMCTL_LOG", &h.log);
    let (p, toml, sha) = build_loader(&h.cfg).load_resolved("server-hardened").unwrap();
    let mgr = h.manager(vec![Box::new(SystemdUnitsBackend)]);
    let tx = mgr.begin_apply(&p, &toml, sha, Some(30)).await.unwrap();
    assert_eq!(h.restarts("nginx.service"), 1);
    mgr.confirm(Some(&tx.transaction_id)).await.unwrap();
    assert_eq!(h.restarts("nginx.service"), 1, "confirm must not restart nginx again");
    assert!(h.cfg.etc_root.join("systemd/system/nginx.service.d/80-secure-profiled-managed.conf").exists());
    assert!(!h.cfg.run_root.join("systemd/system/nginx.service.d/85-secure-profiled-pending.conf").exists());

    let h = host();
    std::env::set_var("FAKE_SYSTEMCTL_LOG", &h.log);
    let (p, toml, sha) = build_loader(&h.cfg).load_resolved("server-hardened").unwrap();
    let mgr = h.manager(vec![Box::new(SystemdUnitsBackend)]);
    let tx = mgr.begin_apply(&p, &toml, sha, Some(30)).await.unwrap();
    mgr.rollback(Some(&tx.transaction_id)).await.unwrap();
    assert_eq!(h.restarts("nginx.service"), 2, "apply + rollback each restart nginx once");
    assert!(!h.cfg.run_root.join("systemd/system/nginx.service.d/85-secure-profiled-pending.conf").exists());
}
```

---

