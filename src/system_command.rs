use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

pub(crate) fn binary(name: &str) -> Result<PathBuf> {
    binary_with(name, |path| path.is_file())
}

fn binary_with(name: &str, exists: impl Fn(&Path) -> bool) -> Result<PathBuf> {
    let candidates: &[&str] = match name {
        "getent" => &["/usr/bin/getent", "/bin/getent"],
        "systemctl" => &["/usr/bin/systemctl", "/bin/systemctl"],
        "restorecon" => &[
            "/usr/sbin/restorecon",
            "/sbin/restorecon",
            "/usr/bin/restorecon",
            "/bin/restorecon",
        ],
        "systemd-analyze" => &["/usr/bin/systemd-analyze", "/bin/systemd-analyze"],
        "sh" => &["/usr/bin/sh", "/bin/sh"],
        "firewall-cmd" => &["/usr/bin/firewall-cmd", "/bin/firewall-cmd"],
        _ => bail!("No absolute binary mapping exists for '{}'", name),
    };
    for candidate in candidates {
        let path = PathBuf::from(candidate);
        if exists(&path) {
            return Ok(path);
        }
    }
    bail!(
        "System binary '{}' was not found at absolute paths: {}",
        name,
        candidates.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_binaries_use_absolute_paths() {
        for name in [
            "getent",
            "systemctl",
            "restorecon",
            "systemd-analyze",
            "sh",
            "firewall-cmd",
        ] {
            let path = binary_with(name, |_| true).unwrap();
            assert!(path.is_absolute(), "{} resolved to {:?}", name, path);
        }
    }

    #[test]
    fn selection_has_no_path_fallback_and_reports_missing_binaries() {
        let path = binary_with("systemctl", |candidate| {
            candidate == Path::new("/bin/systemctl")
        })
        .unwrap();
        assert_eq!(path, PathBuf::from("/bin/systemctl"));

        let error = binary_with("getent", |_| false).unwrap_err().to_string();
        assert!(error.contains("/usr/bin/getent"));
        assert!(error.contains("/bin/getent"));
        assert!(binary_with("unknown", |_| true).is_err());
    }
}
