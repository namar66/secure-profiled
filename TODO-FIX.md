# TODO-FIX – cesta k beta1

Plán oprav založený na čtyřech nezávislých auditech v1.6.0-alpha4 a na následném ověření nálezů proti zdrojovému kódu. Dokument sjednocuje duplicity a odděluje potvrzené chyby od hardeningu a bodů, které ještě vyžadují ověření.

**Stav:** checkboxy zůstávají otevřené, dokud není příslušná oprava sloučena a ověřena. Tento soubor sám o sobě neopravuje žádný nález a nemění historický alpha4 bundle.

## Priority

- **P0:** blokuje beta1; opravit před jakýmkoli RC/beta vydáním.
- **P1:** opravit před beta1, případně výslovně zdokumentovat přijaté riziko a odklad.
- **P2:** nízká závažnost, spolehlivost a konzistence; naplánovat za P0/P1.
- **Hardening:** podmíněná rizika a least-privilege; nejprve ověřit exploitabilitu a dopad na podporované platformy.

Při opravách zachovat podepsané profily, signatury, veřejné klíče a vendor trust anchors. Neměnit `desktop-gaming.toml` ani otevírat odložené rozhodnutí o `net.core.bpf_jit_harden` bez samostatného zadání.

## P0 – blokující nálezy pro beta1

### SEC-01 – RUSTSEC-2026-0724 v `zbus`

- [x] Povýšit `zbus` a `zbus_macros` na 6.9.0 nebo novější, aby unknown header field nemohl zastavit čtení D-Bus spojení.
- [x] Nastavit projektové MSRV na Rust 1.89 a ověřit build tímto minimem v CI.
- [ ] Ověřit build na Debian 14 a aktuálním AlmaLinux/RHEL 10 AppStream; starší minor repozitáře aktualizovat nebo použít Rust 1.89+ přes `rustup`.

**Soubory:** `Cargo.toml`, `Cargo.lock`, `.github/workflows/ci.yml`, `packaging/secure-profiled.spec`, dokumentace toolchainu.

### F-01 – Globální D-Bus pravidla bez `send_destination`

- [x] Svázat všechna relevantní `allow`/`deny` pravidla s `send_destination="io.github.namar66.SecureProfile1"`.
- [x] Pro neprivilegované volající povolit pouze explicitně potřebná rozhraní; Properties ponechat root-only.
- [x] Doplnit sémantický test, který ověří, že politika neovlivní jinou službu na systémové sběrnici.

**Soubory:** `dbus/io.github.namar66.SecureProfile1.conf`, testy D-Bus politiky.

**Důvod:** současná allow/deny pravidla na `send_interface` mohou ovlivnit celou systémovou sběrnici.

### F-02 – Recovery po neúspěšném rollbacku je zablokovaná

- [ ] Povolit úzce vymezený `--exit-recovery` pro pending transakci ve fázi `RecoveryRequired`.
- [ ] Po ověření profilu, podpisů a živého auditu vymazat pending transakci a uklidit případný watchdog.
- [ ] Vyřešit první apply bez předchozího `active_profile`; nepovolit neověřené „force“ vymazání stavu.
- [ ] Zachovat funkční explicitní rollback jako samostatnou recovery cestu.
- [ ] Doplnit testy pro pending `RecoveryRequired`, chybějící `active_profile` a selhání úklidu watchdogu.

**Soubory:** `src/repair.rs`, `src/transaction.rs`, `tests/facts_and_audit.rs`.

**Poznámka:** explicitní rollback zatím zůstává použitelný; jde o nefunkční doporučenou recovery cestu, ne o vždy neřešitelný deadlock.

### F-03 – `reset-failed` + `try-restart` nechá službu vypnutou

- [ ] Do snapshotu uložit, které jednotky byly před transakcí skutečně aktivní.
- [ ] Při rollbacku tyto jednotky znovu spustit pomocí `restart`; nespouštět jednotky, které předtím neběžely.
- [ ] Ošetřit chybu `reset-failed` místo jejího tichého ignorování.
- [ ] Doplnit stavový fake systemd pro `failed → inactive → try-restart no-op` a ověřit skutečné spuštění služby.

**Soubory:** `src/backends/units.rs`, `tests/units_restarts.rs`.

**Důvod:** rollback může hlásit úspěch a přesto nechat původně běžící produkční službu inactive.

### F-04 – Permanentní firewalld default zone vzniká už při apply

- [ ] Předělat transakční návrh default zone: buď před permanentní změnou zóny bezpečně zajistit permanentní anti-lockout služby s přesným ownership a rollbackem, nebo změnu zóny odložit do confirm.
- [ ] Zaznamenávat všechny dočasné permanentní změny do manifestu a snapshotu.
- [ ] Otestovat reload/restart firewalld mezi apply a confirm, rollback i výpadek před confirm.
- [ ] Ověřit, že SSH a Cockpit zůstanou dostupné v runtime i permanentní konfiguraci.

**Soubory:** `src/backends/firewalld.rs`, `src/sys_ops/mod.rs`, `tests/fake_host_common/mod.rs`, firewalld scénáře.

**Důvod:** oficiální firewalld dokumentace označuje `setDefaultZone()` jako runtime **a permanent** změnu; anti-lockout služby se nyní perzistují až při confirm.

## P1 – opravit před beta1

### F-05 – Wizard a offline uložení profilů obcházejí kontroly rodiče a D-Bus cesty

- [ ] Načítat rodiče jednou a chyby `load_resolved()` propagovat místo `.ok()`; pokrýt chybějící, nečitelný a podpisově neplatný rodič.
- [ ] Validovat `meta.inherits` a sjednotit chování OpenSCAP importu; případný export nedokončeného konceptu oddělit od uložení do `/etc`.
- [ ] Před offline zápisem volat `validate_candidate_profile()`.
- [ ] Chránit aktivní/pending profil a celý jeho inheritance chain proti přepsání.
- [ ] Po offline vytvoření `.sig` zavolat `restorecon`.
- [ ] Doplnit testy, že při chybě validace nedojde k vytvoření ani přepsání souboru.

**Soubory:** `src/advisor/wizard.rs`, `src/oscap.rs`, `src/validation.rs`, `src/bin/secureprofilectl/wizard_cli.rs`, wizard testy.

### UI-01 – Ruční úprava TOML obchází one-way potvrzení

- [ ] Před save/apply kontrolovat skutečný obsah TOML, ne pouze hodnoty katalogových checkboxů.
- [ ] Ruční úpravu označit jako dirty a znovu vyhodnotit irreversible sysctl hodnoty.
- [ ] Zvážit centrální kontrolu v daemonu, aby obejití nebylo možné ani jiným D-Bus klientem.
- [ ] Doplnit KDE a Cockpit test pro ručně přidaný one-way lock.

**Soubory:** `kde/builder_tab.py`, `kde/secure-profiled-kde`, `cockpit/secure-profiled.js`, `src/dbus_service.rs`.

### DRY-01 – Nevhodný `XDG_RUNTIME_DIR` nemá bezpečný fallback

- [ ] Před výběrem runtime adresáře ověřit absolutní cestu, žádné symlinkované předky, vlastníka eUID a přesný mód `0700`.
- [ ] Při jakékoli nevyhovující cestě použít `/tmp/secure-profiled-<uid>` místo pozdějšího selhání.
- [ ] Aktualizovat README a obě man stránky.
- [ ] Doplnit integrační testy pro cizí UID, mód `0755`, missing path, symlink a symlinkovaného předka.

**Soubory:** `src/dry_run.rs`, `README.md`, `man/secure-profiled.8`, `man/secureprofilectl.1`.

### COMPAT-01 – Nedokumentovaný minimální kernel pro `openat2()`

- [ ] Rozhodnout mezi dokumentovaným požadavkem Linux ≥ 5.6 a fallbackem při `ENOSYS`.
- [ ] Pokud zůstane `openat2` povinné, uvést požadavek v README, man stránkách a případně RPM metadatech.
- [ ] Otestovat chování na nejstarší podporované platformě.

**Soubory:** `src/dry_run.rs`, `README.md`, man stránky, `packaging/secure-profiled.spec`.

### LEG-01 – Legacy Min/Max validace nekontroluje celý rozsah

- [ ] Ověřovat hranice a reprezentativní hodnoty celého povoleného rozsahu včetně záporných a mimo-katalogových hodnot.
- [ ] Zachovat stávající bezpečnostní limity pro nulu a další nebezpečné hodnoty.
- [ ] Doplnit testy pro `Min`, `Max`, záporné hodnoty a hodnoty těsně mimo katalog.

**Soubory:** `src/validation.rs`, `src/profile.rs`, `tests/regressions.rs`.

**Poznámka:** zatím nebyl potvrzen bezpečnostní bypass; jde o logickou nekonzistenci validace a compliance.

### KDE-01 – Neplatný číselný vstup se tiše nahradí doporučenou hodnotou

- [ ] Odstranit fallback na `recommended`; neplatný vstup označit jako chybu a zablokovat save.
- [ ] Zachovat one-way varování podle skutečně zadané hodnoty.
- [ ] Doplnit test pro překlep a prázdný vstup.

**Soubory:** `kde/builder_tab.py`, `tests/test_kde_frontend.py`.

## P2 – nízká závažnost, spolehlivost a konzistence

- [ ] **KDE TOML escaping:** opravit `_toml_escape()` pro non-BMP Unicode a zakázané kontrolní znaky; přidat test s emoji a DEL (`kde/helpers.py`).
- [ ] **DNS volby v KDE:** oddělit povolené hodnoty DNSSEC (`yes/no/allow-downgrade`) a DNSOverTLS (`yes/no/opportunistic`) (`kde/secure-profiled-kde`, `src/validation.rs`).
- [ ] **Legacy log spam:** deduplikovat varování s ohraničenou cache nebo rate-limitem; ošetřit poisoned mutex a testovat skutečné logování přes `load_resolved()` (`src/validation.rs`).
- [ ] **Keygen úklid:** při každé chybě odstranit oba nedokončené soubory; ideálně zapisovat do temporary souborů a atomicky přejmenovat. Doplnit failure-injection testy (`src/signing.rs`).
- [ ] **Atomický dry-run zápis:** nahradit `write_file()` s `set_len(0)` existujícím `atomic_write()` (`src/dry_run.rs`).
- [ ] **Lock soubor:** sjednotit `create_lock_with_root()` s `open_lock_with_root()`, respektovat mode a zbytečně netruncovat; ověřit souběh (`src/dry_run.rs`).
- [ ] **Cockpit timeout:** vyžadovat celé číslo v rozsahu 5–3600 před voláním `ApplyProfile` (`cockpit/secure-profiled.js`).
- [ ] **Posture chyby:** zachovat typovanou D-Bus chybu a nerozlišovat Polkit AccessDenied jako „daemon unreachable“ (`src/bin/secureprofilectl/main.rs`).
- [ ] **Support-bundle:** nevypouštět tiše audit/history při chybě; hlásit neúplnost bundle (`src/bin/secureprofilectl/support_bundle.rs`).
- [ ] **Notifier:** po manuální drift kontrole obnovit status před sestavením notifikace, včetně cooldown větve (`src/bin/secure_profile_notifier.rs`).
- [ ] **Kosmetika:** sjednotit číslování interaktivních kroků wizardu (`src/bin/secureprofilectl/wizard_cli.rs`).

## Hardening a body k ověření

- [ ] **TOCTOU u klíčů/podpisů:** otevírat s `O_NOFOLLOW|O_CLOEXEC` a kontrolovat metadata otevřeného deskriptoru; u privátního klíče doplnit kontrolu vlastníka (`src/signing.rs`).
- [ ] **D-Bus confinement:** odmítnout `ParentDir`/`CurDir`; u existujícího adresáře fail-closed při chybě canonicalize, missing adresář povolit pouze tam, kde je to nutné pro první keygen (`src/dbus_service.rs`).
- [ ] **Blokování async workeru:** přesunout NSS/getent do `spawn_blocking` s timeoutem a používat absolutní cesty systémových binárek bez tichého PATH fallbacku (`src/audit_log.rs`, `src/polkit.rs`, `src/sys_ops/mod.rs`).
- [ ] **Systemd least privilege:** po živém ověření zúžit `ReadWritePaths=/run`, posoudit `CAP_SETGID` a doplnit capabilities/`RemoveIPC` pro audit službu (`systemd/*.service`).
- [ ] **Polkit firewalld rule:** ověřit potřebu pravidla pro root; pokud je redundantní, odstranit ho a otestovat daemon bez něj (`polkit/50-secure-profiled.rules`).
- [ ] **DT_UNKNOWN:** ověřit chování rustix a filesystémů; případně doplnit fallback pro `EISDIR` při rekurzivním mazání (`src/dry_run.rs`).

## Testovací mezery k uzavření

- [ ] Doplnit `read_proc_tcp_table()` testy pro `Present`, `Absent` a `Unreadable` (`src/sys_ops/proc_net.rs`).
- [ ] Fake firewalld má modelovat runtime i permanentní default zone a reload.
- [ ] Fake systemd má modelovat failed/inactive stavy a skutečný efekt restart příkazů.
- [ ] Recovery testy mají pokrývat pending `RecoveryRequired`, ne pouze ručně nastavený příznak bez pending transakce.
- [ ] D-Bus politika má mít sémantický test s druhou službou, ne pouze XML parse.
- [ ] One-way testy mají používat skutečný editovaný TOML, ne jen katalogové checkboxy.
- [ ] Před beta1 provést transakční/rollback/firewalld/SELinux testy na disposable VM; destruktivní live matrix nespouštět v vývojovém sandboxu.

## Přiložený patch `secure-profiled-v160-alpha4-fixes.patch`

- [ ] Neaplikovat beze změn: XDG hunk neřeší symlinkované předky a chybí dokumentace.
- [ ] Neomezenou `HashSet` cache varování nahradit ohraničeným řešením a ošetřit poisoned mutex.
- [ ] Doplnit integrační testy logování a výběru dry-run kořene.
- [ ] Po úpravě spustit formátování, Clippy a obě testovací konfigurace; původní patch nebyl kompilován.

## Co není potvrzeným nálezem

- CI už obsahuje `--no-default-features`.
- `resolve_group()` používá absolutní cesty a chyby propaguje.
- Root Polkit pravidlo samo o sobě neprokazuje eskalaci pro neprivilegovaného uživatele.
- Finální `..` v D-Bus cestě zatím nevede k potvrzenému úniku díky navazujícím kontrolám.
- KDE fallback na `recommended` neobchází one-way dialog úplně, ale tiše mění vstup.
- U F-02 existuje obejití přes explicitní rollback; přesto je recovery cesta chybná.

## Definition of Done pro beta1

- [ ] Všechny P0 body jsou uzavřené; P1 body jsou uzavřené nebo mají výslovně schválený odklad a zdokumentované riziko.
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --locked --all-targets -- -D warnings`
- [ ] `cargo test --locked`
- [ ] `cargo clippy --locked --no-default-features --all-targets -- -D warnings`
- [ ] `cargo test --locked --no-default-features`
- [ ] KDE, Cockpit, JSON/XML, bash a hermetické CUPS testy procházejí.
- [ ] Vendor signatury procházejí 9/9; profily, klíče a trust anchors nejsou změněné.
- [ ] `cargo-deny check` a `cargo audit` nemají nové nálezy.
- [ ] Nové stavové regresní testy pro F-01 až F-04 a UI-01 procházejí.
- [ ] Live transakční, rollback, firewalld a SELinux ověření proběhlo na disposable VM.
- [ ] RPM validace proběhla pomocí `rpmspec`/`rpmbuild`, pokud jsou dostupné.
- [ ] Případný beta1 source bundle se vygeneruje až jako součást release; historický alpha4 bundle se tímto TODO nemění.
