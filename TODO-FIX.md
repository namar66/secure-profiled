# TODO-FIX – cesta k beta1

Plán oprav založený na čtyřech nezávislých auditech v1.6.0-alpha4 a na následném ověření nálezů proti zdrojovému kódu. Dokument sjednocuje duplicity a odděluje potvrzené chyby od hardeningu a bodů, které ještě vyžadují ověření.

**Stav:** checkboxy zůstávají otevřené, dokud není příslušná oprava sloučena a ověřena. Tento soubor sám o sobě neopravuje žádný nález a nemění historický alpha4 bundle.

**Historie kontrol kódu:** výchozí stav byl ověřen proti commitu `e637eca6755e4f4ee8ac889ffded6edeaa12ff3f` (merge PR #76); sloučené opravy KDE-01 (PR #25), DRY-01 (PR #26), KDE TOML escapingu (PR #27), DNS voleb v KDE (PR #28), Posture chyb (PR #29), Cockpit timeoutu (PR #30), atomického dry-run zápisu (PR #31), lock souboru (PR #32), keygen úklidu (PR #34), notifier statusu (PR #35), support-bundle hlášení (PR #36), legacy log spamu (PR #37), číslování kroků wizardu (PR #38), propagace chyb rodiče (PR #39), offline validace kandidáta (PR #40), offline ochrany inheritance chain (PR #41), relabelu offline signatur (PR #42), validace OpenSCAP rodiče a kandidáta (PR #43), dokumentace a chybové hlášky `openat2()` (PR #44 a #62), D-Bus path confinement (PR #45), VM/Debian packaging (PR #46), VM portability (PR #47 a #48), externí VM ověření (PR #49), sémantický D-Bus test F-01 (PR #50), živý firewalld test F-04 (PR #51 a #52), CLI testy chybných rodičů F-05 (PR #54) a rozhodnutí o exportu F-05 (PR #56 a #57), UI-01 (PR #58, #63 a #64) a LEG-01 (PR #60 a #61) jsou níže označené jako hotové. Všechny P1 body jsou uzavřené. Testy `read_proc_tcp_table()` jsou sloučené v PR #65. Oprava TOCTOU u klíčů a podpisů je sloučená v PR #67. Oprava blokování async workeru při NSS/getent je sloučená v PR #69 a její dokumentace v PR #70. Systemd least privilege je sloučený a uzavřený v PR #71; doplňková Fedora 45 podpora v PR #72 je popsaná níže. Polkit firewalld rule je sloučený v PR #73 a dokumentačně uzavřený v PR #74. DT_UNKNOWN je sloučený v PR #75; aktuální verze je v1.6.0-alpha5 z PR #76. Zaškrtnuté body odpovídají implementaci a dostupným testům. Externí build/test na Debian 14 a AlmaLinux 10 je ověřený; fokusovaný živý firewalld scénář F-04 je úspěšně ověřený, zatímco širší live transakční, rollback a SELinux scénáře zůstávají otevřené. Výsledky spuštěných kontrol jsou uvedeny v sekci Definition of Done. Navazující dokumentační PR #80, per-interface sysctl PR #81, dvojfázové rollback skripty PR #82 a live RecoveryRequired scénář PR #83 jsou popsány v aktuálním stavu níže.

## Aktuální stav po PR #83

Aktuální `main` je merge commit `bba0b4fb1edddede4b2bc90ca4527890f7b93283` (PR #83). Bezprostředně předchozí historie obsahuje PR #82 s merge `a64ad9b2bec21c6fb6f09b3ce3c04772475e2a73`, PR #81 s merge `bcf85ea3b5139bea5997d4da70d61767aaca9f2b` a dokumentační PR #80 s merge `02ed95c862aa59f1df8ca5eca38cb48c7d31a35d`. Live důkazy jsou evidované proti konkrétním PR headům, nikoli automaticky proti každému pozdějšímu merge commitu.

### Sloučené změny po PR #79

- **PR #80:** aktualizace TODO-FIX po PR #79; merge `02ed95c862aa59f1df8ca5eca38cb48c7d31a35d`.
- **PR #81:** runtime apply profilovaných `log_martians` a `secure_redirects` i na existující non-`lo` rozhraní, uložení původních hodnot do `sysctl-interfaces-live.json` a jejich obnova při rollbacku. Head `eda5ff79062eec714c4fd62ef7164d59b639bb2e`, merge `bcf85ea3b5139bea5997d4da70d61767aaca9f2b`. `lo` zůstává zdokumentovaná výjimka; curated profily, signatury, klíče a trust anchors se neměnily.
- **PR #82:** dvojfázové skripty `e2e-sysctl-rollback-apply.sh` a `e2e-sysctl-rollback-verify.sh` pro baseline + apply a explicitní rollback s exact-restore kontrolou. Head `01857d5faf5f3c1e50aed064db00c74a1d7151bd`, merge `a64ad9b2bec21c6fb6f09b3ce3c04772475e2a73`; všech 10 CI/CodeQL kontrol prošlo. **Live validace těchto repozitářových verzí zatím není doložená.**
- **PR #83:** `vm-recovery-required-test.sh` pro vynucený rollback failure, negativní a následnou úspěšnou `--exit-recovery`, včetně opravy zpracování `audit --json` exit `1` při driftu. Head `892b4137c076749da33d0faea260001ee8f1ca40`, merge `bba0b4fb1edddede4b2bc90ca4527890f7b93283`; na tomto head prošlo 111 Python testů, 52 live-script testů a všech 10 CI/CodeQL kontrol.

### Nově doložené live důkazy

- Na `bcf85ea` prošla apply/reboot matrix všech **devíti curated profilů**: `base` 33/33, `cis-workstation-l1` 47/47, `desktop-gaming` 50/50, `developer-workstation` 51/51, `laptop-mobile` 47/47, `container-host` 50/50, `cis-server-l1` 48/48, `cis-server-l2` 51/51 a `server-hardened` 44/44, vše s 0 drift po apply i rebootu. Všech 27 baseline/apply/reboot snapshotů mělo SELinux Enforcing bez AVC; očekávané one-way stavy po apply se po rebootu vyčistily. Na `enp2s0` se `log_martians`/`secure_redirects` změnily z `0/1` na `1/0` a zůstaly tak i po rebootu, `lo` zůstalo `0/1` a raw `rp_filter=2` se nezměnil.
- Dočasná testovací resolved konfigurace pro DoT odstranila dřívější DNS failure a NetworkManager connectivity penalty. Retest `cis-server-l2` a `server-hardened` po apply i rebootu skončil se všemi exit kódy `0`, auditem 51/51 a 44/44, authenticated/encrypted DNS `yes/yes` a route metric `100`. Dočasný drop-in nebyl změnou curated profilů; případné zpřesnění controlled-baseline dokumentace nevyžaduje opakování celé devítiprofilové matrix.
- Na `bcf85ea` prošel first-apply `base` → explicitní rollback transakce `55c86d40-d152-4585-8323-ad380dc7fe65`: všechny zachycené hodnoty se vrátily přesně na baseline, `active_profile=null`, `pending_transaction=null`, `recovery_required=false` a outcome `rolled_back`. Šlo o důkaz předchůdce skriptů, nikoli o live validaci nových repozitářových verzí z PR #82; rollback navíc neprokazuje obnovu celého VM.
- Na `bcf85ea` prošel na fresh snapshotu resolved DNS health-check failure → automatický rollback transakce `09e0e245-1a98-4376-83c8-c21463e5a2cd` s `RESOLVED_ROLLBACK_EXIT=0`, exact resolved baseline, žádnou pending transakcí nebo recovery a aktivními `secure-profiled` i `systemd-resolved`.
- Na PR #83 head `892b413` prošel na clean snapshotu live RecoveryRequired scénář transakce `09bb9df5-d409-45ee-9f55-689bfddfddf9`: vynucený resolved reload failure vedl k `rollback_failed` a `RecoveryRequired`; první `--exit-recovery` skončil `1` na `resolved:LLMNR` a zachoval state/status/watchdogy i snapshot; po obnovení baseline druhý repair skončil `0`, s `pending_transaction=null`, `recovery_required=false` a auditem 33/33. Uživatel následně potvrdil úspěšný snapshot revert. Tím je live F-02 scénář uzavřený, nikoli celá zbývající beta1 matrix.

### Stále otevřené před beta1

- Reboot s pending transakcí a ověření watchdog/state-machine chování bez silent confirm a se zachovanými důkazy.
- Live validace dvojfázových repozitářových skriptů z PR #82 na fresh snapshotu.
- Případný F-04 4/4 na přesném finálním release head; poslední final-head důkaz je na `48946fb`.
- Instalace `.deb` a post-install smoke test na Debian 14 VM.
- Beta1 source bundle až při release.

## Historický stav po PR #79

V této historické sekci tehdejší `main` obsahoval sloučenou PR #79, merge commit `1923641bb2a13834705bc93c0e28446381b4a7f4`, s head `48946fb08e9e1ef834b9f766f869f56c758e4517`. Historii mezi původním stavem a touto kontrolou doplňují PR #77 s dokumentací DT_UNKNOWN a PR #78 s hardeningem live skriptů.

- Závislosti jsou opravené proti RUSTSEC-2026-0740: minimální `zbus` je 6.10.0, lockfile používá `zbus 6.11.0` a `curve25519-dalek 4.1.4`; zastaralá výjimka RUSTSEC-2026-0620 je odstraněná.
- Na head PR #79 prošly formátování, oba Clippy běhy, Rust testy 206/202, kontroly na Rust 1.89, 88 Python testů, `cargo deny check`, `cargo audit` 0.23.0 a všech 10 CI kontrol.
- Clean Fedora 45 build/install na fresh VM provedl 408 Rust testů napříč oběma konfiguracemi bez chyby, nainstaloval čtyři projektové RPM a ověřil aktivní daemon. `disabled` autostart byl pouze poznámka; navazující systemd least-privilege test skončil `SYSTEMD_EXIT=0` a `SYSTEMD LEAST-PRIVILEGE PASS`.
- Podman E2E skončil `PODMAN_EXIT=0` včetně nového action-specific Polkit denial záznamu. Profilová matrix skončila `MATRIX_EXIT=0`, `passed=10, failed=0`, se 0 drift a SELinux Enforcing po každém profilu; v dodaném logu nebyl AVC záznam. Fokusovaný F-04 na fresh AlmaLinux/RHEL 10 VM skončil `F04_EXIT=0` a obnovil původní firewall stav.
- **V té době otevřená byla širší live/reboot transakční, rollback, firewalld a SELinux matrix před beta1; aktuální stav je popsán výše.** Beta1 source bundle se má generovat až při release. Historické body původního alpha4 patchi jsou níže uzavřené jako neaplikované nebo nahrazené aktuálním kódem.

## Priority

- **P0:** blokuje beta1; opravit před jakýmkoli RC/beta vydáním.
- **P1:** opravit před beta1, případně výslovně zdokumentovat přijaté riziko a odklad.
- **P2:** nízká závažnost, spolehlivost a konzistence; naplánovat za P0/P1.
- **Hardening:** podmíněná rizika a least-privilege; nejprve ověřit exploitabilitu a dopad na podporované platformy.

Při opravách zachovat podepsané profily, signatury, veřejné klíče a vendor trust anchors. Neměnit `desktop-gaming.toml` ani otevírat odložené rozhodnutí o `net.core.bpf_jit_harden` bez samostatného zadání.

## P0 – blokující nálezy pro beta1

**Stav P0:** všechny nálezy SEC-01 až F-04 jsou uzavřené. F-04 byl živě ověřený a sloučený v PR #52.

### SEC-01 – RUSTSEC-2026-0724 v `zbus`

- [x] Povýšit `zbus` a `zbus_macros` na 6.9.0 nebo novější, aby unknown header field nemohl zastavit čtení D-Bus spojení.
- [x] Nastavit projektové MSRV na Rust 1.89 a ověřit build tímto minimem v CI.
- [x] Ověřit build na Debian 14 a aktuálním AlmaLinux/RHEL 10 AppStream; starší minor repozitáře aktualizovat nebo použít Rust 1.89+ přes `rustup`. Externí logy z 28. 12. 2026 potvrdily Debian 14 s Rustem/Cargo 1.99.1 a AlmaLinux 10.3 s Rustem/Cargo 1.97.1; `cargo build --locked --all-targets` i Meson compile proběhly na obou platformách.

**Soubory:** `Cargo.toml`, `Cargo.lock`, `.github/workflows/ci.yml`, `packaging/secure-profiled.spec`, `scripts/vm-build-test.sh`, `scripts/build-deb.sh`, `packaging/debian/`, dokumentace toolchainu.

**Poznámka ke kontrole:** CI ověřuje MSRV, ale její joby běží na `ubuntu-latest`. Reprodukovatelný VM build/test skript a `.deb` build jsou sloučené v PR #46 a následné portability opravy v PR #47 a #48. Externí logy z 28. 12. 2026 potvrdily úspěšný kompletní běh `./scripts/vm-build-test.sh --work-dir /var/tmp --min-free-gb 20 --package` na AlmaLinux 10.3 i Debian 14: obě Cargo testovací konfigurace, Meson compile/test a Clippy prošly; AlmaLinux vytvořil čtyři RPM a Debian čtyři `.deb` balíčky. Tento běh balíčky neinstaloval; dřívější instalace RPM a chybějící instalace `.deb` jsou evidované samostatně níže.

**Navazující advisory RUSTSEC-2026-0740:** PR #79 zvýšila minimální verzi `zbus` na 6.10.0 a lockfile na `zbus 6.11.0`, aktualizovala `curve25519-dalek` na 4.1.4 a odstranila už nepotřebnou výjimku RUSTSEC-2026-0620. Oprava advisory, které mohlo jednou D-Bus zprávou vyčerpat paměť, ukončit spojení nebo způsobit panic, prošla `cargo deny check`, `cargo audit` 0.23.0, oběma kontrolami na Rust 1.89 a všemi 10 CI kontrolami. Sloučeno v PR #79, merge commit `1923641bb2a13834705bc93c0e28446381b4a7f4`.

### F-01 – Globální D-Bus pravidla bez `send_destination`

- [x] Svázat všechna relevantní `allow`/`deny` pravidla s `send_destination="io.github.namar66.SecureProfile1"`.
- [x] Pro neprivilegované volající povolit pouze explicitně potřebná rozhraní; Properties ponechat root-only.
- [x] Nahradit nebo doplnit současný XML/model test skutečným sémantickým testem, který ověří, že politika neovlivní jinou službu na systémové sběrnici. Sloučeno v PR #50; privátní `dbus-daemon` ověřil i negativní kontrolu a druhou službu `org.example.OtherService`.

**Soubory:** `dbus/io.github.namar66.SecureProfile1.conf`, `tests/test_dbus_policy.py`, `tests/dbus_policy_semantics.rs`, `.github/workflows/ci.yml`, `scripts/vm-build-test.sh`.

**Důvod a výsledek:** původní allow/deny pravidla na `send_interface` mohla ovlivnit celou systémovou sběrnici. Pravidla jsou svázaná s destinací a PR #50 doplnila sémantický test se skutečným `dbus-daemon` v privátním system-type režimu, negativní kontrolu bez include a druhou službu `org.example.OtherService`. Test ověřuje Manager allow, Properties deny pro neprivilegovaného uživatele, Properties allow pro root a funkčnost druhé služby; hostitelská sběrnice se nemění. PR #50 měl head `3eecce0`, merge commit `857497b5b080b957adac2e307136a14bb06a579f` a všechny CI kontroly úspěšné. Externí Debian 14 i AlmaLinux 10.3 logy z 28. 12. 2026 také obsahují úspěšný běh `tests/dbus_policy_semantics.rs`.

### F-02 – Recovery po neúspěšném rollbacku (opraveno)

- [x] Povolit úzce vymezený `--exit-recovery` pro pending transakci ve fázi `RecoveryRequired`.
- [x] Po ověření profilu, podpisů a živého auditu vymazat pending transakci a uklidit případný watchdog.
- [x] Vyřešit první apply bez předchozího `active_profile`; nepovolit neověřené „force“ vymazání stavu.
- [x] Zachovat funkční explicitní rollback jako samostatnou recovery cestu.
- [x] Doplnit testy pro pending `RecoveryRequired`, chybějící `active_profile` a selhání úklidu watchdogu.

**Soubory:** `src/repair.rs`, `src/transaction.rs`, `tests/facts_and_audit.rs`.

**Poznámka:** explicitní rollback zůstává použitelný jako samostatná cesta. Doporučená `--exit-recovery` cesta je nyní implementovaná a testy pokrývají skutečnou pending transakci, nikoli pouze ručně nastavený příznak.

**Live doplněk z PR #83:** na head `892b413` prošel scénář se skutečným rollback failure v resolved backendu. Negativní `--exit-recovery` při `resolved:LLMNR` driftu zachoval pending `RecoveryRequired`, state, watchdogy a snapshot; teprve po obnovení profilu, signatur a živého auditu druhý repair pending transakci a watchdogy vyčistil. Clean snapshot a následný revert jsou potvrzené. Tím je doplněný živý důkaz k již sloučené implementaci F-02; reboot s pending transakcí zůstává samostatný otevřený scénář.

### F-03 – `reset-failed` + `try-restart` nechával službu vypnutou (opraveno)

- [x] Do snapshotu uložit, které jednotky byly před transakcí skutečně aktivní.
- [x] Při rollbacku tyto jednotky znovu spustit pomocí `restart`; nespouštět jednotky, které předtím neběžely.
- [x] Ošetřit chybu `reset-failed` místo jejího tichého ignorování.
- [x] Doplnit stavový fake systemd pro `failed → inactive → try-restart no-op` a ověřit skutečné spuštění služby.

**Soubory:** `src/backends/units.rs`, `tests/units_restarts.rs`.

**Původní důvod:** rollback mohl hlásit úspěch a přesto nechat původně běžící produkční službu inactive. Stavový fake systemd nyní modeluje `failed`/`inactive` stavy i skutečný efekt `restart` příkazů.

### F-04 – Permanentní firewalld default zone při apply (opraveno)

- [x] Předělat transakční návrh default zone tak, aby se změna zóny odložila do confirm a permanentní anti-lockout služby měly přesný ownership a rollback.
- [x] Zaznamenávat dočasné runtime i permanentní změny do manifestu a snapshotu.
- [x] Pokryt fake testy reload mezi apply a confirm, rollback a simulovaný výpadek/částečně provedený confirm.
- [x] Ve fake scénářích ověřit, že SSH a Cockpit zůstanou dostupné v runtime i permanentní konfiguraci.
- [x] Na disposable VM ověřit skutečný reload/restart firewalld mezi apply a confirm, výpadek před confirm a dostupnost SSH/Cockpit. Úspěšný živý běh ze druhého hostitele proběhl 28. 12. 2026 na commitu `acfe4454f63cf6e76e34669a07a2a15c134f3a08`: všechny čtyři scénáře prošly, výchozí firewall stav byl obnoven a SSH i Cockpit zůstaly dostupné. Sloučeno v PR #52, merge commit `4ab36d96ad05701aabafabc70a0895199e952219`.

**Soubory:** `src/backends/firewalld.rs`, `src/sys_ops/mod.rs`, `tests/fake_host_common/mod.rs`, firewalld scénáře, `scripts/vm-firewalld-transaction-test.sh`, `tests/test_vm_packaging_scripts.py`, `README.md`.

**Původní důvod:** oficiální firewalld dokumentace označuje `setDefaultZone()` jako runtime **a permanent** změnu. V aktuálním kódu `apply` default zone nemění; permanentní anti-lockout služby a přepnutí runtime i permanentní zóny probíhají až při `confirm`.

**Stav F-04:** skript pro AlmaLinux/RHEL 10 VM vyžaduje root SSH, strict host-key checking, aktivní SSH/Cockpit/firewalld/daemon, shodný runtime a permanentní výchozí stav a výslovné `--yes-disposable-vm`. Pokryvá explicitní rollback po reloadu, confirm po reloadu, confirm po restartu a watchdog rollback po simulovaném výpadku controlleru bez confirm. Ověřuje runtime/permanent zóny a služby, obnovení přesného výchozího firewall stavu a SSH/Cockpit ze druhého hostitele. První živé běhy odhalily neplatný dotaz na permanentní zónu a příliš brzký D-Bus dotaz po reloadu; PR #52 obojí opravilo. Finální externí log `secure-profiled-f04.log` z 28. 12. 2026 pro commit `acfe445` končí `F-04 PASS` po všech čtyřech scénářích. Živý běh ve vývojovém sandboxu neproběhl a záměrně se tam nespouští.

**Novější final-head důkaz:** na head `48946fb08e9e1ef834b9f766f869f56c758e4517` proběhl po čisté instalaci na fresh AlmaLinux/RHEL 10 VM další běh se `F04_EXIT=0`. Všechny čtyři scénáře prošly, SSH a Cockpit zůstaly dostupné a původní firewall stav byl obnoven; původní aktivní profil byl `null`. Tento běh doplňuje historický záznam PR #52 a je součástí sloučené PR #79.

## P1 – opravit před beta1

### F-05 – Wizard a offline uložení profilů obcházejí kontroly rodiče a D-Bus cesty

- [x] Ve wizardu načítat rodiče jednou a chyby `load_resolved()` propagovat místo `.ok()`; pokrýt chybějící, nečitelný a podpisově neplatný rodič. Sloučeno v PR #39; rodič se načte jednou a regresní test pokrývá všechny tři chybové cesty.
- [x] Validovat `meta.inherits` a sjednotit chování OpenSCAP importu. Sloučeno v PR #43; rodič se načítá i při `--no-dedup`, jeho chyby se propagují a sloučený kandidát prochází strict validací.
- [x] Případný export nedokončeného konceptu oddělit od uložení do `/etc`. Rozhodnuto prozatím neimplementovat export nevalidního draftu: CLI `--out` zůstává zápisem validovaného profilu a KDE/Cockpit nemají draft export. Rozhodnutí a dokumentace jsou sloučené v PR #56, merge commit `6c70fa8adf1ff3c2c500a3dd017bfb714935a5f6`. Případný budoucí export bude samostatný návrh se stejnou validací sloučeného kandidáta jako Save.
- [x] Před D-Bus zápisem volat `validate_candidate_profile()`.
- [x] Před offline/přímým wizard zápisem volat také `validate_candidate_profile()`. Sloučeno v PR #40; CLI regresní test ověřuje nevytvoření ani nepřepsání souboru při neplatném sloučeném kandidátovi.
- [x] V D-Bus cestě chránit aktivní/pending profil a celý jeho inheritance chain proti přepsání.
- [x] Stejnou ochranu vynutit i v offline/přímém wizard zápisu. Sloučeno v PR #41; aktivní/pending inheritance chain je chráněný a poškozený stav blokuje zápis fail-closed.
- [x] Po D-Bus vytvoření `.sig` zavolat `restorecon`.
- [x] Po offline vytvoření `.sig` zavolat `restorecon`. Sloučeno v PR #42; společný helper volá relabel po úspěšném podpisu a fake `SystemOps` test ověřuje cestu `.sig`.
- [x] Doplnit testy, že při chybě validace nedojde k vytvoření ani přepsání souboru, zejména pro offline cestu a chybné rodiče. CLI test pro chybějící, nečitelný a podpisově neplatný rodič ověřuje pokaždé jak nevytvoření cíle, tak zachování původního obsahu existujícího souboru. Sloučeno v PR #54, merge commit `434b50823dbd5f62973245f09d599934d11d0bad`; obě testovací konfigurace prošly se 180 a 176 testy.

**Soubory:** `src/advisor/wizard.rs`, `src/oscap.rs`, `src/validation.rs`, `src/dbus_service.rs`, `src/bin/secureprofilectl/wizard_cli.rs`, wizard testy.

**Stav kontroly:** D-Bus `SaveCustomProfile` už validaci, ochranu inheritance chain a `restorecon` signatury má. Propagace chyb rodiče je sloučená v PR #39, offline validace kandidáta v PR #40, ochrana offline inheritance chain v PR #41, relabel offline signatury v PR #42 a validace OpenSCAP rodiče a sloučeného kandidáta v PR #43. CLI testy chybných rodičů a zachování cílových souborů jsou sloučené v PR #54. Export nevalidního konceptu byl explicitně odložen a rozhodnutí je sloučené v PR #56. Všechny body F-05 jsou uzavřené.

### UI-01 – Ruční úprava TOML obchází one-way potvrzení (opraveno)

- [x] Před save/apply kontrolovat skutečný obsah TOML, ne pouze hodnoty katalogových checkboxů.
- [x] Ruční úpravu označit jako dirty a znovu vyhodnotit irreversible sysctl hodnoty.
- [x] Centrálně vyžadovat explicitní acknowledgment resolved one-way cílů v daemonu proti náhodnému obejití jiným D-Bus klientem.
- [x] Doplnit KDE a Cockpit test pro ručně přidaný one-way lock.

**Soubory:** `src/profile_review.rs`, `src/dbus_service.rs`, `src/bin/secureprofilectl/main.rs`, `src/bin/secureprofilectl/wizard_cli.rs`, `kde/builder_tab.py`, `kde/secure-profiled-kde`, `cockpit/secure-profiled.js`, Rust, KDE a Cockpit testy.

**Stav kontroly:** sloučené části jsou ověřené v PR #58, merge commit `32e2d867af671baf566fdfa3707b502d6fd427e6`; všech 10 CI kontrol prošlo. Rust TOML parser vyhodnocuje skutečně editovaný obsah přes `ReviewCustomProfile`; `ReviewProfile` před Apply vyhodnocuje resolved cílové hodnoty. KDE a Cockpit označují ruční úpravu jako dirty, neregenerují ji tiše a před Save/Apply zobrazí skutečné one-way hodnoty ke potvrzení. Původní `SaveCustomProfile` odmítne nepotvrzený one-way obsah child profilu; nová metoda `SaveCustomProfileWithOneWayAcknowledgment` zachovává původní Polkit akci. CLI používá `wizard --acknowledge-one-way`. KDE behaviorální test a Cockpit behaviorální test s mock D-Bus proxy pokrývají ručně vložený `kernel.yama.ptrace_scope = 3`; obě Cargo konfigurace prošly se 186 a 182 testy a KDE má 17 testů. Frontend a Save části jsou uzavřené.

**Stav centrální kontroly:** centrální vynucení je sloučené v PR #63, merge commit `a14ca6b3008758ecae44ad61ce80b724d25daad9`; všech 10 CI kontrol prošlo. Původní `ApplyProfile` odmítne resolved one-way cíle bez potvrzení; `ApplyProfileWithOneWayAcknowledgment` zachovává Polkit akci `.apply`. Daemon kontroluje stejné resolved hodnoty pod `mutation_lock`, které následně předá transakci. Online i offline CLI podporují `apply --acknowledge-one-way` a interaktivní potvrzení s výchozím „No“; neinteraktivní běh bez flagu skončí před mutací. Všechna tři KDE apply volání a Cockpit použijí acknowledged metodu po review. Focusované i kompletní Rust, KDE a behaviorální Cockpit testy prošly; obě Cargo konfigurace mají 191 a 187 testů a Clippy prošel v obou režimech. Všechny čtyři checkboxy jsou uzavřené. Starší automatizace musí acknowledgment doplnit explicitně; jde o tvrzení autorizovaného klienta, nikoli ochranu před škodlivým privilegovaným klientem ani nezávislý důkaz identity uživatele.

### DRY-01 – Nevhodný `XDG_RUNTIME_DIR` nemá bezpečný fallback (opraveno)

- [x] Při `DryRunRoot::create()`/`open()` ověřit absolutní cestu, žádné symlinkované předky, vlastníka eUID a přesný mód `0700`.
- [x] Před výběrem výchozí runtime adresáře vyhodnotit všechny tyto podmínky, ne až při pozdějším vytvoření/otevření kořene.
- [x] Při jakékoli nevyhovující cestě použít `/tmp/secure-profiled-<uid>` místo pozdějšího selhání.
- [x] Aktualizovat README a obě man stránky pro skutečné chování fallbacku.
- [x] Doplnit integrační testy pro cizí UID, mód `0755`, missing path, symlink a symlinkovaného předka včetně volby výchozího kořene.

**Soubory:** `src/dry_run.rs`, `README.md`, `man/secure-profiled.8`, `man/secureprofilectl.1`.

**Stav:** sloučeno v PR #26. Implicitní výběr nyní fallbackuje na `/tmp/secure-profiled-<uid>` při neplatné, chybějící nebo neadresářové cestě; explicitní `--dry-run-root` zůstává fail-closed. Testy pokrývají cizí UID, mód `0755`, missing path, obyčejný soubor, symlink i symlinkovaného předka.

### COMPAT-01 – Nedokumentovaný minimální kernel pro `openat2()` (ověřeno)

- [x] Rozhodnout mezi dokumentovaným požadavkem Linux ≥ 5.6 a fallbackem při `ENOSYS`. Sloučeno v PR #44; zvolený je dokumentovaný požadavek bez slabšího fallbacku.
- [x] Pokud zůstane `openat2` povinné, uvést požadavek v README, man stránkách a případně RPM metadatech. Sloučeno v PR #44; požadavek je v README, obou man stránkách a RPM popisu.
- [x] Otestovat chování na nejstarších podporovaných platformách. Externí logy z 28. 12. 2026 potvrdily úspěšné dry-run a `openat2` testy na AlmaLinux 10.3 s kernelem `6.12.0-264.29.1.el10_3.x86_64` a Debian 14 s kernelem `7.3.9+deb14-amd64`.

**Soubory:** `src/dry_run.rs`, `README.md`, man stránky, `packaging/secure-profiled.spec`.

**Stav:** sloučeno v PR #44. Zvoleno dokumentované minimum Linux ≥ 5.6 bez fallbacku při `ENOSYS`, aby se neoslabilo `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`. Společný mapper pro všechna `openat2()` volání hlásí srozumitelnou chybu a ostatní errno zachovává; požadavek je uveden v README, obou man stránkách a RPM popisu. Nejstarší deklarované VM platformy jsou AlmaLinux/RHEL 10 a Debian 14. Logy `vm-test-almalinux-20261228-143804.log` a `vm-test-debian-20261228-143956.log` skončily `VM build/test finished successfully`; v obou Cargo konfiguracích prošly mimo jiné `descriptor_operations_roundtrip`, `open_root_descriptor_survives_path_replacement`, `rename_between_roots_uses_descriptors`, `operations_reject_symlinks_and_escape` a `openat2_nosys_explains_minimum_kernel_and_preserves_other_errors`. Testovaná baseline `34bd1b0c9a2e60772754e5e130885dfb31435fab` je předchůdcem aktuálního `main` a `src/dry_run.rs` se od ní nezměnil, takže důkazy platí i pro aktuální kód. Ubuntu 26.04 není součástí deklarované VM matrix a nebylo tímto ověřením pokryté. Globální RPM `Requires: kernel >= 5.6` se nepřidává, protože požadavek se týká descriptor-relative dry-run operací, nikoli live režimu.

### LEG-01 – Legacy Min/Max validace nekontroluje celý rozsah (opraveno)

- [x] Ve strict candidate validaci odmítnout range rules pro kurátorské sysctl klíče a správně vyhodnocovat `Min`/`Max` bezpečnostní predikáty.
- [x] V legacy load cestě ověřovat cíl a bezpečnostní predikáty celého rozsahu a při compliance uplatnit konečnou katalogovou doménu včetně záporných a mimo-katalogových hodnot.
- [x] Zachovat stávající bezpečnostní limity pro nulu a další nebezpečné hodnoty.
- [x] Doplněné testy pro `Min`, `Max`, záporné hodnoty a hodnoty těsně mimo katalog pokrývají strict odmítnutí, bezpečnostní limit pro nulu, hranice a skutečný audit.

**Soubory:** `src/validation.rs`, `src/profile.rs`, `src/backends/sysctl.rs`, `src/posture.rs`, `src/advisor/wizard.rs`, `tests/regressions.rs`, `tests/facts_and_audit.rs`, `REVIEW.md`, `CHANGES.md`.

**Stav kontroly:** oprava je sloučená v PR #60, merge commit `2ad0aa66f2740a25c6c57337545c500f8eada124`; všech 10 CI kontrol prošlo. Pro výčtové klíče je compliance průnikem původního číselného pravidla a sdílené konečné domény `finite_numeric_choices(key)`. Kompatibilní zápisy ASLR `{ min = 1 }` a kexec `{ max = 1 }` zůstávají platné, ale živé hodnoty ASLR `3` nebo kexec `-1` jsou nyní drift. Apply, diff, audit, posture a wizard používají `is_compliant_for_key()`. Původní bezpečnostní predikáty zůstávají přísné nad celým zapsaným rozsahem, takže například ASLR `{ max = 2 }` se stále zamítá kvůli nule. Klíče pro skutečné číselné rozsahy bez konečné domény, například `vm.mmap_min_addr`, zachovávají původní sémantiku. Focusované testy pokrývají `Min`, `Max`, záporné hranice, hodnoty těsně mimo katalog a skutečný audit; kompletní kontroly prošly se 188 a 184 testy a Clippy v obou konfiguracích. Všechny čtyři checkboxy jsou uzavřené.

**Poznámka:** původně nebyl potvrzen bezpečnostní bypass; šlo o logickou nekonzistenci validace a compliance. Zvolená sémantika zachovává existující legacy profily a zároveň označuje hodnoty mimo konečnou doménu jako necompliant.

### KDE-01 – Neplatný číselný vstup se tiše nahradí doporučenou hodnotou (opraveno)

- [x] Odstranit fallback na `recommended`; neplatný vstup označit jako chybu a zablokovat save.
- [x] Zachovat one-way varování podle skutečně zadané hodnoty.
- [x] Doplnit test pro překlep a prázdný vstup.

**Soubory:** `kde/builder_tab.py`, `tests/test_kde_frontend.py`.

**Stav:** sloučeno v PR #25. Neplatný vstup se označí jako chyba a zablokuje save před preview/D-Bus voláním; po opravě nebo vypnutí override lze profil uložit. Testy pokrývají překlep, prázdný vstup, následnou korekci a blokaci save.

## P2 – nízká závažnost, spolehlivost a konzistence

- [x] **KDE TOML escaping:** opravit `_toml_escape()` pro non-BMP Unicode a zakázané kontrolní znaky; přidat test s emoji a DEL (`kde/helpers.py`, `tests/test_kde_frontend.py`). Sloučeno v PR #27; round-trip testy pokrývají emoji, NUL, BEL, DEL a odmítnutí unpaired surrogates.
- [x] **DNS volby v KDE:** oddělit povolené hodnoty DNSSEC (`yes/no/allow-downgrade`) a DNSOverTLS (`yes/no/opportunistic`) (`kde/secure-profiled-kde`, `src/validation.rs`). Sloučeno v PR #28; přímé testy ověřují oddělené volby i nezměněné chování ostatních resolved kontrol.
- [x] **Legacy log spam:** deduplikovat varování s ohraničenou cache nebo rate-limitem; ošetřit poisoned mutex a testovat skutečné logování přes `load_resolved()` (`src/validation.rs`). Sloučeno v PR #37; FIFO cache pro 128 záznamů deduplikuje varování, obnovuje poisoned mutex a regresní testy pokrývají eviction i skutečné logování.
- [x] **Keygen úklid:** při každé chybě odstranit oba nedokončené soubory; ideálně zapisovat do temporary souborů a atomicky přejmenovat. Doplnit failure-injection testy (`src/signing.rs`). Sloučeno v PR #34; testy pro live i dry-run režim pokrývají chyby zápisu obou klíčů a zachování cizího veřejného klíče při souběžném vytvoření.
- [x] **Atomický dry-run zápis:** nahradit `write_file()` s `set_len(0)` existujícím `atomic_write()` (`src/dry_run.rs`). Sloučeno v PR #31; hard-link regresní test ověřuje atomickou náhradu a zachování módu existujícího souboru.
- [x] **Lock soubor:** sjednotit `create_lock_with_root()` s `open_lock_with_root()`, respektovat mode a zbytečně netruncovat; ověřit souběh (`src/dry_run.rs`). Sloučeno v PR #32; testy pro live i dry-run režim ověřují obsah, módy a vzájemné vyloučení pomocí `flock`.
- [x] **Cockpit timeout:** vyžadovat celé číslo v rozsahu 5–3600 před voláním `ApplyProfile` (`cockpit/secure-profiled.js`). Sloučeno v PR #30; testy pokrývají hranice, prázdný a neplatný vstup a blokaci před D-Bus voláním.
- [x] **Posture chyby:** zachovat typovanou D-Bus chybu a nerozlišovat Polkit AccessDenied ani neplatný JSON jako „daemon unreachable“; lokální fallback povolit jen pro skutečné chyby spojení (`src/bin/secureprofilectl/main.rs`). Sloučeno v PR #29; regresní testy pokrývají I/O, `ServiceUnknown`, odpojení, Polkit `AccessDenied` i neplatný JSON a CI ověřila formátování, Clippy a testy.
- [x] **Support-bundle:** dokončit hlášení neúplnosti bundle; `warnings.txt` už zachycuje část chyb, ale D-Bus audit/history chyby se mohou tiše ztratit a konzole následně hlásí pouze vytvoření bundle (`src/bin/secureprofilectl/support_bundle.rs`). Sloučeno v PR #36; D-Bus chyby se zaznamenají a konzole explicitně hlásí neúplný archiv s počtem varování.
- [x] **Notifier:** po manuální drift kontrole obnovit status před sestavením notifikace, včetně cooldown větve (`src/bin/secure_profile_notifier.rs`). Sloučeno v PR #35; regresní test ověřuje pořadí drift checku, status syncu, čtení stavu a notifikace.
- [x] **Kosmetika:** sjednotit číslování interaktivních kroků wizardu; krok `11` byl duplicitní (`src/bin/secureprofilectl/wizard_cli.rs`). Sloučeno v PR #38; podpis profilu je nyní krok `12`.

## Hardening a body k ověření

- [x] **TOCTOU u klíčů/podpisů:** otevírat s `O_NOFOLLOW|O_CLOEXEC` a kontrolovat metadata otevřeného deskriptoru; u privátního klíče doplnit kontrolu vlastníka (`src/signing.rs`). Stávající kontroly symlinků, módů a vlastnictví tuto descriptor-based ochranu nenahrazují. Sloučeno v PR #67, merge commit `f4bf14398ab58a9a3574761276dfddc271556b9e`; všech 10 CI kontrol prošlo. Privátní klíče, důvěryhodné veřejné klíče a detached podpisy používají společný descriptor-based open s `O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, metadata i omezené čtení pocházejí ze stejného deskriptoru a privátní klíč musí být vlastněný rootem nebo procesovým UID. Čtyři regresní testy pokrývají `FD_CLOEXEC`, symlink/adresář, výměnu cesty po otevření a symlinkovaný podpis; kompletní kontroly prošly se 198 a 194 testy.
- [x] **D-Bus confinement:** odmítnout `ParentDir`/`CurDir`; u existujícího adresáře fail-closed při chybě canonicalize, missing adresář povolit pouze tam, kde je to nutné pro první keygen (`src/dbus_service.rs`). Sloučeno v PR #45; společná kontrola keygenu a signování odmítá surové `.`/`..` komponenty, canonicalizační chyby jsou fail-closed a `NotFound` povoluje pouze pro první keygen. Integrační test před opravou prokázal vytvoření klíčů přes `/./`; po opravě se klíče nevytvoří a normální první keygen nadále funguje.
- [x] **Blokování async workeru:** přesunout NSS/getent do `spawn_blocking` s timeoutem a používat absolutní cesty systémových binárek bez tichého PATH fallbacku (`src/audit_log.rs`, `src/polkit.rs`, `src/sys_ops/mod.rs`). `resolve_group()` už absolutní cesty používá; synchronní `getent` v `audit_log.rs` zůstává. Sloučeno v PR #69, merge commit `421cf5a65c9044d0621227259b1926597a221c65`; všech 10 CI kontrol prošlo. Async varianty `AuditActor` používají `spawn_blocking` s timeoutem 3 s, `getent` má vlastní deadline 2 s a při vypršení je proces ukončený a reapnutý; výstup se čte bez druhého čekání na proces. Systémové binárky se vybírají pouze z absolutních kandidátů; fake `systemctl` v `units_restarts` a `capabilities_doctor` se předává explicitní absolutní cestou. Pět nových testů pokrývá absolutní cesty, úspěšný a timeoutový `getent` a zahození pozdního blocking výsledku; kompletní kontroly prošly se 203 a 199 testy.
- [x] **Systemd least privilege:** zúžit `ReadWritePaths=/run`, posoudit `CAP_SETGID` a doplnit capabilities/`RemoveIPC` pro audit službu (`systemd/*.service`). Zúžení na konkrétní runtime adresáře pro facts, sysctl, resolved, systemd drop-iny a transient watchdog je sloučené v PR #71; v PR #72 na větvi `vibe/fedora45-vm-tests-dc1792` je připravená doplňková Fedora 45 podpora pro oba VM skripty, DNF/RPM větve a jednotnou sadu balíčků bez debug RPM; potřebné adresáře nově vytváří `systemd/secure-profiled-tmpfiles.conf`, aby je systemd měl k dispozici už při startu. `CAP_SETGID` zůstává v hlavní službě kvůli volitelnému `chgrp` exportu facts. Audit služba má `RemoveIPC=yes` a bounding set `CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_SETGID CAP_SYS_PTRACE`; tato sada se při živém běhu na AlmaLinux 10.3 osvědčila, Debian 14 zatím testován nebyl. Nový `scripts/vm-systemd-least-privilege-test.sh` pokrývá apply/confirm, cross-profile rollback, obnovení generovaného restore profilu, restart daemonu, audit službu a nově vytvořený facts JSON. Oba generované profily prošly skutečným offline parserem; hermetických VM/balíčkovacích testů je 20 a prošly, stejně jako fmt, oba Clippy běhy a 203/199 Rust testů. **Živé běhy na AlmaLinux 10.3 na commitech `6dac4c7` a `6f5a313` prošly včetně `systemd-analyze verify`, apply/confirm, cross-profile rollbacku, restartu daemonu, auditu a facts exportu; druhý běh už byl bez cleanup varování. Na `6f5a313` prošly pod rootem také obě Cargo konfigurace (203/199 testů), Meson a build čtyř RPM. RPM bylo vytvořené a nainstalované před spuštěním `vm-build-test.sh`, takže následné `dnf install` oprávněně hlásilo „již nainstalován“; výstup `active` potvrdil běžící daemon a `disabled` označoval pouze vypnutý autostart, nikoli selhání build/test. PR #71 je sloučený merge commitem `9921a2083cc970f498399d65ace7115cc3555a6e`. AlmaLinux i Fedora 45 live důkazy jsou dokončené. Na Fedora 45 commitu `8f96ec4684a46621ac24d6c06fcb626ea5629223` prošly obě Cargo konfigurace (203/199 testů), Meson, build a instalace čtyř RPM bez debug balíčků a živý systemd scénář skončil `PASS`; `dbus-daemon` se doinstaloval bez odebrání `dbus-broker`. Checkbox je uzavřený na základě sloučeného PR #71 a těchto live důkazů.** Skript po úspěchu nechá aktivní a zachovaný generovaný restore profil; původní stav VM se obnoví revertom snapshotu.
- [x] **Polkit firewalld rule:** ověřit potřebu pravidla pro root; pokud je redundantní, odstranit ho a otestovat daemon bez něj (`polkit/50-secure-profiled.rules`). **Redundance je prokázaná a odstranění je sloučené v PR #73, merge commit `c058d69c4a0f0e8d19de182f81597958477d2e8c`, finální head `0f8f4dbd0fc63b664747a7e73f150e134d280adc`:** upstream Polkit v `src/polkitbackend/polkitbackendinteractiveauthority.c` výslovně vrací autorizaci `TRUE` pro UID 0 ještě před vyhodnocením JavaScriptových pravidel (kontrolovaný upstream commit `d19a62d5f94add1beb325fe29e5fba4fb5e9f126`); daemon se k firewalld připojuje jako root přes system bus. Projektové pravidlo pro `org.fedoraproject.FirewallD1.*` je proto odstraněné, zatímco samostatné admin pravidlo pro `.read` a `.audit` zůstává beze změny. Regresní test kontroluje nepřítomnost firewalld override a zachování admin pravidla. Upravený `scripts/vm-firewalld-transaction-test.sh` nově vyžaduje aktivní Polkit, odmítne jakýkoli firewalld JavaScript override v `/etc` i `/usr/share`, restartuje Polkit a teprve potom spustí všechny čtyři živé scénáře; validace generovaných profilů používá `secureprofilectl --offline lint`. **Živý důkaz z 29. 12. 2026 pro větev PR #73 s head `0e3314ec84956dd5ccb4c111594f660d9778f02a`:** preflight potvrdil aktivní firewalld, daemon, Polkit, SSH i Cockpit, shodné runtime/permanent služby `cockpit dhcpv6-client mdns ssh` v zóně `public`, signature policy `warn` a žádný firewalld override. Po restartu Polkitu prošly všechny čtyři scénáře, SSH a Cockpit odpovídaly HTTP 200, watchdog rollback proběhl a log skončil `F-04 PASS` po obnovení výchozího firewall stavu. Následná úprava lint režimu a dokumentace nemění autorizační ani firewalld cestu. Hermetická verifikace prošla: `cargo fmt --all -- --check`, oba Clippy běhy, 203/199 Rust testů, 7 D-Bus/Polkit testů, 20 VM/balíčkovacích testů, KDE/Cockpit, CUPS, bundle, JSON/XML a syntaxe všech shell skriptů i výsledného JavaScriptu. **Checkbox je uzavřený na základě sloučeného PR #73 a úspěšného živého běhu daemonu bez pravidla na disposable VM.**
- [x] **DT_UNKNOWN:** ověřit chování rustix a filesystémů; případně doplnit fallback pro `EISDIR` při rekurzivním mazání (`src/dry_run.rs`). **Problém je potvrzený a fallback je sloučený v PR #75, merge commit `82da25bf3397b2d91c08a27cab653654793711b8`, finální head `dc7e95c0e426ceeccef1f9febedbf8b6b697f4ac`:** `rustix 1.1.6` mapuje `DT_UNKNOWN` na `FileType::Unknown`, jeho `file_type()` neprovádí `stat` a `is_dir()` je proto false. Přímý `getdents64` průzkum dostupných `virtiofs`, `tmpfs`, `procfs` a `sysfs` vrátil pouze známé typy, takže přirozený `DT_UNKNOWN` nebyl na těchto filesystémech reprodukovatelný. Přímý syscall test potvrdil `EISDIR=21` při `unlinkat` adresáře bez `REMOVEDIR` a úspěšné odstranění symlinku na adresář bez zásahu do cíle. Deterministický regresní test proto vstřikuje `FileType::Unknown`; před opravou skončil přesně na `Is a directory (os error 21)`, po opravě projde. Fallback retryuje adresářovou větev pouze při `Errno::ISDIR`, používá stávající `openat2` s `NOFOLLOW`, `BENEATH` a `NO_SYMLINKS` a ostatní chyby propaguje. Dva testy pokrývají rekurzivní odstranění vnořeného adresáře a obyčejného souboru při neznámém typu a odstranění symlinku bez sledování cíle. Prošlo `cargo fmt --all -- --check`, oba Clippy běhy, 205/201 Rust testů, 17 `dry_run` testů, 7 D-Bus/Polkit testů, 20 VM/balíčkovacích testů a KDE/Cockpit/CUPS/bundle/JSON/XML/shell kontroly. **Checkbox je uzavřený na základě sloučeného PR #75; přirozený běh na filesystému vracejícím `DT_UNKNOWN` nebyl dostupný, chování je pokryté deterministickou injekcí a syscall důkazy.**

## Testovací mezery k uzavření

- [x] **VM build portabilita:** Debian `os-release` bez `VERSION_ID` používá `VERSION_CODENAME=forky`, volné místo se kontroluje před clean buildem, VM skript nastavuje `umask 0022` a logging capture test běží izolovaně od paralelních testů. Sloučeno v PR #47 a #48. Externí běhy z 28. 12. 2026 úspěšně prošly na Debian 14 i AlmaLinux 10.3 včetně obou Cargo testovacích konfigurací, Meson testů a sestavení čtyř balíčků na každé platformě.
- [x] Doplnit `read_proc_tcp_table()` testy pro `Present`, `Absent` a `Unreadable` (`src/sys_ops/proc_net.rs`). Sloučeno v PR #65, merge commit `ad0411facf8aea9c4e7260733adefb29685d916a`; CI kontroly prošly. `Present` ověřuje přesný obsah, `Absent` chybějící cestu a `Unreadable` deterministický read error při čtení adresáře, nezávisle na root oprávněních. Fokusované i kompletní kontroly prošly se 194 a 190 testy.
- [x] Fake firewalld modeluje runtime i permanentní default zone a reload.
- [x] Fake systemd modeluje failed/inactive stavy a skutečný efekt restart příkazů.
- [x] Recovery testy pokrývají pending `RecoveryRequired`, ne pouze ručně nastavený příznak bez pending transakce.
- [x] D-Bus politika má sémantický test s druhou službou, ne pouze XML parse/model s výchozím `deny`. Sloučeno v PR #50; `tests/dbus_policy_semantics.rs` používá privátní `dbus-daemon`, negativní kontrolu a `org.example.OtherService`.
- [x] One-way testy používají skutečný editovaný TOML, ne jen katalogové checkboxy nebo kontrolu textu zdrojáku. Rust, KDE a behaviorální Cockpit testy jsou sloučené v PR #58.
- [x] **Reboot s pending transakcí:** Uzavřeno live důkazem na tested daemon head `4a61f8d3bf89fd32ce4c8c8ccab269fc740e6ce5` v PR #85; následný commit je dokumentační. Dvoufázové skripty `vm-reboot-pending-apply.sh` a `vm-reboot-pending-verify.sh` použily potvrzený `base` a dočasného potomka s reverzibilní změnou `kernel.kptr_restrict 1 -> 2`, watchdog 120 s a pozorovací okno 135 s. Live transakce `02b86a16-3806-4997-80d2-0e032d5e35c9` na fresh Fedora 45 snapshotu po instalaci a potvrzení `base` skončila `BUILD_EXIT=0`, `VERIFY_EXIT=0` a `REBOOT_PENDING_E2E_PASS`; clean build/install vytvořil a nainstaloval čtyři RPM a prošel 212/208 Rust testy. Historie obsahuje právě jeden apply success a jeden `daemon-startup` rollback bez confirm a failed záznamu. Zůstal původní `base` hash, žádný pending/recovery/reboot stav, obnovené `kptr_restrict=1`, baseline i finální audit 33/33 Pass, shodné persistentní soubory a firewall ownership, prázdný snapshot diff, interface hodnoty 1/0 se nezměněným `lo`, SELinux Enforcing bez AVC a žádné aktivní ani souborové watchdog jednotky před i po pozorovacím okně. Startup race dříve prokázaný na `2947579` řeší retry prvního firewalld rollback čtení pouze pro `ServiceUnknown`, maximálně 300× po 100 ms; jiné chyby a vyčerpání limitu zůstávají fail-closed a regresní testy pokrývají dočasný i trvalý výpadek i neretryovatelnou chybu. Uživatel explicitně potvrdil fresh snapshot po instalaci a potvrzení `base` i následný úspěšný snapshot revert. Dřívější neúplné běhy `a529850` a `2947579` se jako finální důkaz nepoužily.
- [x] **Live validace repozitářových skriptů z PR #82:** Uzavřeno live důkazem na commitu `81a2df7872f152652365103cc160f6a1836e62ee` (tehdejší `main`). Na fresh snapshotu preflight potvrdil `active_profile=null` a žádný pending/recovery/reboot stav. `e2e-sysctl-rollback-apply.sh` a následně na stejném bootu `e2e-sysctl-rollback-verify.sh` provedly transakci `f7e3a995-f0f0-4238-9be9-26a94fe0cfb0`; všechny vypsané exit kódy obou fází jsou `0`. Apply nastavil `all/default` a `enp2s0` na `log_martians=1` a `secure_redirects=0`, zatímco `sysctl-interfaces-live.json` zachytil původní hodnoty `0/1`. Explicitní rollback obnovil všechny zachycené hodnoty na původní `0/1`, `interface-restore.diff` je prázdný a `lo` zůstalo nezměněné `0/1`. Finální status má `active_profile=null`, `last_transaction.outcome=rolled_back` a žádný pending/recovery/reboot stav. Daemon je `active`, SELinux `Enforcing` a `ausearch -m avc,user_avc -ts boot` vypsal `<no matches>`; jeho exit `1` odpovídá prázdnému výsledku, nikoli AVC nálezu. Uživatel explicitně potvrdil následný úspěšný snapshot revert. Dřívější pokus s `active_profile=base` preflight odmítl před apply a jako důkaz se nepoužil.
- [x] **Final-head F-04:** Uzavřeno live důkazem na commitu `1c2ee3ac4d4320827c1d94f9ce04d1e2f6e72274` (tehdejší `main`; od produkčně testovaného `81a2df7` se změnilo pouze `TODO-FIX.md`). Uživatel potvrdil stejný checkout na čistě nainstalované disposable AlmaLinux/RHEL 10 VM i druhém kontrolním hostiteli a následný úspěšný snapshot revert. Build skončil `BUILD_EXIT=0` a test `F04_EXIT=0`. Skript provedl explicitní rollback po firewalld reloadu (transakce `fd4ee3e2-f9fd-43d0-90dd-6eacc4bfbb38`), confirm po reloadu (`d12bdf5e-7403-4776-84cf-c05277f244e4`), confirm po restartu firewalld (`145f0d9c-6f3e-4885-b7b8-e4c767f1b35b`) a watchdog rollback po simulovaném výpadku kontrolního hostitele (`8d950211-b418-4b93-859b-4489a4effbde`). SSH bylo v kontrolních bodech dostupné a Cockpit vracel HTTP 200; použitý `--cockpit-insecure` dokládá dostupnost, nikoli ověření TLS certifikátu. Asserty skriptu potvrdily obnovení přesného původního runtime/permanent firewall stavu. Generated restore profil `f04-restore-20261230-233335-366819` zůstal aktivní podle očekávání, poslední transakce má `outcome=rolled_back` a žádný pending/recovery/reboot stav nezůstal. SELinux byl `Enforcing` a `ausearch -m avc,user_avc -ts boot` vypsal `<no matches>`; jeho exit `1` odpovídá prázdnému výsledku, nikoli AVC nálezu.

Pro všechny zbývající live scénáře platí fresh snapshot, before/after logy s explicitními exit kódy, audit 0 drift, žádný unexpected pending/recovery stav, SELinux Enforcing bez AVC a per-interface asserty `log_martians=1` a `secure_redirects=0` na každém existujícím non-`lo` rozhraní ihned po apply i po rebootu (`lo` je zdokumentovaná výjimka). One-way profily patří až na konec a po důkazech následuje snapshot revert. Destruktivní scénáře se nespouštějí ve vývojovém sandboxu ani na hlavním pracovním stroji.

## Původně přiložený patch `secure-profiled-v160-alpha4-fixes.patch` – historický, neaplikovaný

**Stav:** patch soubor není v klonu kontrolovaného commitu a původní patch se nepoužil. Následující checkboxy jsou uzavřené jako **neaplikované, nahrazené nebo neaplikovatelné**; neznamenají úspěšnou kompilaci původního patchi. Při případném záměru patch znovu použít je nutná nová samostatná revize.

- [x] **XDG část je nahrazená aktuálním kódem:** původní patch se neaplikoval. Symlinkované předky řeší aktuální `src/dry_run.rs` a fallback, dokumentace i testy byly doplněny v PR #26.
- [x] **Cache varování je nahrazená aktuálním kódem:** aktuální kód používá ohraničenou FIFO cache a poison recovery z PR #37; neomezená `HashSet` cache z původního patchi se nepoužila.
- [x] **Integrační testy aktuálního kódu jsou doplněné:** logování je pokryté PR #37 a výběr dry-run kořene PR #26. Nejde o dodatečné testy původního patchi.
- [x] **Kontrola původního patchi není aplikovatelná:** patch se neupravoval ani nekompiloval. Aktuální `main` má samostatně ověřené formátování, Clippy a obě testovací konfigurace; na head PR #79 prošly Rust testy 206/202 a všech 10 CI kontrol.

## Co není potvrzeným nálezem

- CI už obsahuje `--no-default-features`.
- `resolve_group()` používá absolutní cesty a chyby propaguje.
- Root Polkit pravidlo samo o sobě neprokazuje eskalaci pro neprivilegovaného uživatele.
- Finální `..` v D-Bus cestě zatím nevede k potvrzenému úniku díky navazujícím kontrolám; hardening `CurDir` a canonicalize fallbacku je sloučený v PR #45.
- KDE fallback na `recommended` neobcházel one-way dialog úplně, ale tiše měnil vstup; od PR #25 je neplatný vstup chybou blokující save.
- U F-02 existovalo obejití přes explicitní rollback; recovery cesta je nyní opravená a testovaná.

## Definition of Done pro beta1

- [x] Všechny P0 body jsou uzavřené; F-04 byl živě ověřený a sloučený v PR #52.
- [x] P1 body jsou uzavřené; poslední centrální UI-01 Apply acknowledgment bylo sloučené v PR #63.
- [x] `cargo fmt --all -- --check` — na head `48946fb` prošlo.
- [x] `cargo clippy --locked --all-targets -- -D warnings` — na head `48946fb` prošlo.
- [x] `cargo test --locked` — na head `48946fb` prošlo 206 testů; clean VM běh napříč oběma konfiguracemi provedl celkem 408 testů bez chyby.
- [x] `cargo clippy --locked --no-default-features --all-targets -- -D warnings` — na head `48946fb` prošlo.
- [x] `cargo test --locked --no-default-features` — na head `48946fb` prošlo 202 testů.
- [x] KDE, Cockpit včetně behaviorálního testu ručně editovaného TOML, JSON/XML, bash, D-Bus policy, bundle a hermetické CUPS testy procházejí. `python3 -m unittest discover -s tests -p 'test_*.py'` provedlo 88 testů; samostatné běhy potvrdily 29 live-script a 22 VM/packaging testů. ShellCheck 0.10.0 prošel na všech `scripts/*.sh`.
- [x] Vendor signatury procházejí 9/9; profily, klíče a trust anchors nejsou změněné.
- [x] `cargo-deny check` a `cargo audit` 0.23.0 nemají nové nálezy na head `48946fb`; po opravě `zbus 6.11.0` a `curve25519-dalek 4.1.4` prošel v PR #79 i CI job `Dependency Audit & Deny` včetně `cargo-deny-action` a `cargo audit`.
- [x] Nové stavové regresní testy pro F-02 až F-04 procházejí.
- [x] Sémantický D-Bus test pro F-01 a one-way testy pro UI-01 se skutečně editovaným TOML. D-Bus část je sloučená a ověřená v PR #50; UI-01 testy jsou sloučené a ověřené v PR #58.
- [x] Na head `48946fb` prošly final-head Podman E2E, clean build/install, systemd least-privilege, profilová matrix 10/10 a fokusovaný F-04 4/4. Podman prokázal action-specific Polkit denial, matrix měla 0 drift a SELinux Enforcing a F-04 obnovila původní firewall stav.
- [x] Na `bcf85ea` prošla apply/reboot matrix všech devíti curated profilů s 0 drift, per-interface kontrolami a SELinux Enforcing bez AVC. Samostatně prošly first-apply explicitní rollback a resolved health-check automatický rollback; ani jeden z těchto důkazů se nevydává za live validaci nových skriptů z PR #82.
- [x] Na PR #83 head `892b413` prošel live RecoveryRequired scénář včetně negativního repairu bez změny stavu a následné verified `--exit-recovery`; clean snapshot a revert jsou potvrzené. Na stejném head prošlo 111 Python testů, 52 live-script testů a všech 10 CI/CodeQL kontrol. PR #83 je sloučená merge `bba0b4fb1edddede4b2bc90ca4527890f7b93283`.
- [x] **Širší** live transakční, rollback, firewalld a SELinux ověření je uzavřené. Devítiprofilová reboot/persistence matrix, first-apply explicitní rollback, resolved automatický rollback a live RecoveryRequired jsou doložené; reboot s pending transakcí je doložený na `4a61f8d`, live validace repozitářových skriptů z PR #82 na `81a2df7` a final-head F-04 4/4 na `1c2ee3a`. Tím jsou uzavřené zbývající transakční, rollback, firewalld a SELinux scénáře; Debian `.deb` instalace je evidovaná samostatně níže.
- [x] RPM validace proběhla pomocí `rpmbuild` — externí AlmaLinux 10.3 log potvrdil sestavení a instalaci čtyř RPM balíčků. Na head `48946fb` navíc clean Fedora 45 VM vytvořila a fresh instalací ověřila čtyři projektové RPM `1.6.0-0.5.alpha5`, aktivní daemon a `BUILD_EXIT=0`.
- [x] Kompletní externí VM build/test z 28. 12. 2026 prošel na Debian 14 i AlmaLinux 10.3 a vytvořil čtyři `.deb`, respektive čtyři RPM balíčky. Volba `--install-package` v tomto běhu použitá nebyla.
- [x] Lokální `.deb` build vytvořil čtyři balíčky se 9 signaturami a 1 vendor klíčem; binárka z rozbaleného balíčku prošla `--version`.
- [x] **Debian 14 instalace a post-install smoke:** Uzavřeno na čisté Debian 14/forky VM s checkout `e8ad7ebd3b798344962d7560e0ff4ea288dc7a9b` (tehdejší `main`). `vm-build-test.sh --install-deps --install-package --yes-disposable-vm` skončil `BUILD_EXIT=0`, sestavil a nainstaloval všechny čtyři balíčky `secure-profiled`, `secure-profiled-notifier`, `secure-profiled-cockpit` a `secure-profiled-kde` ve verzi `1.6.0-0.5.alpha5`. Následný read-only smoke skončil `PROFILE_COUNT=9`, `SMOKE_FAILURES=0` a `SMOKE_EXIT=0`; všech devět curated profilů prošlo `secureprofilectl --offline lint` i `secureprofilectl --offline verify` se zachovanými detached podpisy a vendor klíčem `469c20fa8c8de592`. Všechny balíčky hlásí `install ok installed`, `dpkg --audit` ani `dpkg -V` nevypsaly žádný problém a kontroly spustitelných/binárních i Cockpit souborů prošly. `secureprofilectl --version` hlásí `1.6.0-alpha5`; status má `active_profile=null` a žádný pending/recovery/reboot stav. `secure-profiled.service` i `secure-profile-audit.timer` jsou `active` a `enabled`. `systemd-analyze verify` projektových system/user jednotek skončil exit `0`; tři doprovodná varování se týkají pouze odstraněné volby `CPUAccounting=` v systémových XFS jednotkách, nikoli projektových souborů. Doplňkový smoke byl read-only, takže nevyžadoval snapshot revert.
- [x] **Beta1 source bundle:** Vygenerován `secure-profiled-v1.6.0-beta1-bundle.md` z větve `vibe/version-beta1-dc1792`; starý `secure-profiled-v1.6.0-alpha4-bundle.md` je odstraněný. Nový bundle neobsahuje sebe ani žádný starý bundle a jeho round-trip odpovídá zdrojovému stromu.
