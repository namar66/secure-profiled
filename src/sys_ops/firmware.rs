use std::fs;
use std::path::Path;

pub(crate) fn uefi_booted() -> bool {
    Path::new("/sys/firmware/efi").exists()
}

pub(crate) fn secure_boot_enabled() -> Option<bool> {
    let efivars_dir = Path::new("/sys/firmware/efi/efivars");
    let canonical_sb = efivars_dir.join("SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    let canonical_setup = efivars_dir.join("SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    let sb_state = if let Ok(bytes) = fs::read(&canonical_sb) {
        parse_secure_boot_efivar_bytes(&bytes)
    } else {
        let entries = fs::read_dir(efivars_dir).ok()?;
        let mut found = None;
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_str().is_some_and(|n| n.starts_with("SecureBoot-")) {
                if let Ok(bytes) = fs::read(entry.path()) {
                    if let Some(state) = parse_secure_boot_efivar_bytes(&bytes) {
                        found = Some(state);
                        break;
                    }
                }
            }
        }
        found
    }?;
    if sb_state {
        if let Ok(setup_bytes) = fs::read(&canonical_setup) {
            if parse_secure_boot_efivar_bytes(&setup_bytes) == Some(true) {
                return Some(false);
            }
        }
    }
    Some(sb_state)
}

pub(crate) fn tpm_present() -> bool {
    ["/sys/class/tpm/tpm0", "/dev/tpmrm0", "/dev/tpm0"]
        .iter()
        .any(|p| Path::new(p).exists())
}

pub(crate) fn tpm_version() -> Option<String> {
    if !tpm_present() {
        return None;
    }
    if let Ok(major) = fs::read_to_string("/sys/class/tpm/tpm0/tpm_version_major") {
        let trimmed = major.trim();
        if trimmed == "2" {
            return Some("2.0".to_string());
        }
        if trimmed == "1" {
            return Some("1.2".to_string());
        }
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    Some("unknown".to_string())
}

pub(crate) fn kernel_lockdown_mode() -> Option<String> {
    let raw = fs::read_to_string("/sys/kernel/security/lockdown").ok()?;
    parse_lockdown_mode(&raw)
}

pub(crate) fn kernel_cmdline() -> Option<String> {
    fs::read_to_string("/proc/cmdline")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(crate) fn iommu_enabled() -> Option<bool> {
    let groups_dir = Path::new("/sys/kernel/iommu_groups");
    if groups_dir.is_dir() {
        let has_groups = fs::read_dir(groups_dir)
            .ok()
            .is_some_and(|mut it| it.next().is_some());
        return Some(has_groups);
    }
    if let Some(cmd) = kernel_cmdline() {
        for tok in cmd.split_whitespace() {
            if matches!(tok, "intel_iommu=off" | "amd_iommu=off" | "iommu=off") {
                return Some(false);
            }
        }
    }
    None
}

pub fn parse_secure_boot_efivar_bytes(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 5 {
        return None;
    }
    Some(bytes[4] == 1)
}

pub fn parse_lockdown_mode(raw: &str) -> Option<String> {
    for token in raw.split_whitespace() {
        if let Some(inner) = token.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if !inner.is_empty() {
                return Some(inner.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{parse_lockdown_mode, parse_secure_boot_efivar_bytes};

    #[test]
    fn parses_efivar_secure_boot_and_lockdown_modes() {
        assert_eq!(parse_secure_boot_efivar_bytes(&[6, 0, 0, 0, 1]), Some(true));
        assert_eq!(
            parse_secure_boot_efivar_bytes(&[6, 0, 0, 0, 0]),
            Some(false)
        );
        assert_eq!(parse_secure_boot_efivar_bytes(&[6, 0, 0]), None);

        assert_eq!(
            parse_lockdown_mode("none [integrity] confidentiality\n").as_deref(),
            Some("integrity")
        );
        assert_eq!(
            parse_lockdown_mode("[none] integrity confidentiality").as_deref(),
            Some("none")
        );
        assert_eq!(parse_lockdown_mode(""), None);
    }
}
