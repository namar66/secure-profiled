use secure_profiled::{build_loader, AppConfig};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone, Default)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedWriter {
    type Writer = SharedWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn env() -> (TempDir, AppConfig) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::set_permissions(
        root,
        <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let cfg = AppConfig {
        profiles_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("profiles"),
        etc_profiles_dir: root.join("etc-profiles"),
        signatures_dir: root.join("signatures"),
        trusted_keys_dir: root.join("trusted-keys.d"),
        vendor_trusted_keys_dir: root.join("vendor-trusted-keys.d"),
        signature_policy: secure_profiled::signing::SignaturePolicy::Off,
        facts_export: true,
        facts_mode: 0o640,
        facts_group: None,
        state_dir: root.join("state"),
        run_root: root.join("run"),
        etc_root: root.join("etc"),
        dry_run_root: root.to_path_buf(),
        dry_run_mode: true,
        enable_watchdog: false,
    };
    fs::create_dir_all(&cfg.etc_profiles_dir).unwrap();
    (tmp, cfg)
}

#[test]
fn legacy_warning_is_logged_once_per_identical_load() {
    let (_tmp, cfg) = env();
    let name = format!("legacy-log-{}", uuid::Uuid::new_v4().simple());
    let raw = format!(
        "[meta]\nname = \"{}\"\n[kernel.sysctl]\n\"kernel.randomize_va_space\" = {{ min = 1 }}\n",
        name
    );
    fs::write(cfg.etc_profiles_dir.join(format!("{}.toml", name)), raw).unwrap();
    let loader = build_loader(&cfg);
    let writer = SharedWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(writer.clone())
        .finish();

    tracing::subscriber::with_default(subscriber, || {
        loader.load_resolved(&name).unwrap();
        loader.load_resolved(&name).unwrap();
    });

    let logs = String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();
    assert_eq!(
        logs.matches("Loading legacy sysctl range rule").count(),
        1,
        "unexpected logs: {logs}"
    );
}
