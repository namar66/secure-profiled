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
