# secure-profiled (v1.0.0)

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

## Novinky ve verzi `1.0.0`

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
