use crate::profile::{
    FirewallConfig, HealthChecksConfig, KernelConfig, MetaConfig, NetworkConfig, Profile,
    ResolvedConfig, ServiceHardeningConfig, ServicesConfig, SysctlRule,
};
use crate::validation::{validate_profile, ALLOWED_SYSCTL_EXACT};
use crate::{build_loader, AppConfig};
use anyhow::{bail, Context, Result};
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Maximum accepted OpenSCAP ARF / XCCDF XML report size (64 MiB).
pub const MAX_OSCAP_XML_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OscapRuleResult {
    pub rule_id: String,
    pub result: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OscapMappedControl {
    pub rule_id: String,
    pub oscap_result: String,
    pub subsystem: String,
    pub setting: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OscapImportOptions {
    pub profile_name: String,
    #[serde(default)]
    pub inherits: Option<String>,
    #[serde(default)]
    pub include_passed: bool,
    #[serde(default)]
    pub deduplicate_inherited: bool,
    #[serde(default)]
    pub test_result_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OscapImportReport {
    pub source_file: String,
    pub profile_name: String,
    pub inherits: Option<String>,
    pub total_rule_results: usize,
    pub evaluated_failures: usize,
    pub evaluated_passes: usize,
    pub mapped_controls: Vec<OscapMappedControl>,
    pub unmapped_rules: Vec<OscapRuleResult>,
    pub warnings: Vec<String>,
    pub rendered_profile_toml: String,
}

#[derive(Debug, Clone)]
struct ParsedTestResultBlock {
    id: Option<String>,
    results: Vec<OscapRuleResult>,
}

fn is_valid_xml10_char(c: char) -> bool {
    matches!(
        c as u32,
        0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

fn resolve_xml_entity_ref(entity: &str) -> Result<String> {
    match entity {
        "lt" => return Ok("<".to_string()),
        "gt" => return Ok(">".to_string()),
        "amp" => return Ok("&".to_string()),
        "apos" => return Ok("'".to_string()),
        "quot" => return Ok("\"".to_string()),
        _ => {}
    }
    if let Some(hex) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        let code = u32::from_str_radix(hex, 16)
            .with_context(|| format!("Invalid hex XML character reference '&{};'", entity))?;
        let ch = char::from_u32(code)
            .filter(|&c| is_valid_xml10_char(c))
            .ok_or_else(|| {
                anyhow::anyhow!("Out-of-range XML character reference '&{};'", entity)
            })?;
        return Ok(ch.to_string());
    }
    if let Some(dec) = entity.strip_prefix('#') {
        let code = dec
            .parse::<u32>()
            .with_context(|| format!("Invalid numeric XML character reference '&{};'", entity))?;
        let ch = char::from_u32(code)
            .filter(|&c| is_valid_xml10_char(c))
            .ok_or_else(|| {
                anyhow::anyhow!("Out-of-range XML character reference '&{};'", entity)
            })?;
        return Ok(ch.to_string());
    }
    bail!(
        "Unknown XML entity reference '&{};' in OpenSCAP report",
        entity
    )
}

fn unescape_xml_attr_value(raw: &str) -> Result<String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '&' => {
                let mut entity = String::new();
                let mut closed = false;
                for ec in chars.by_ref() {
                    if ec == ';' {
                        closed = true;
                        break;
                    }
                    entity.push(ec);
                }
                if !closed {
                    bail!(
                        "Unterminated XML entity reference '&{}' in OpenSCAP attribute",
                        entity
                    );
                }
                out.push_str(&resolve_xml_entity_ref(&entity)?);
            }
            '\r' => {
                chars.next_if_eq(&'\n');
                out.push(' ');
            }
            '\n' | '\t' => out.push(' '),
            other => out.push(other),
        }
    }
    Ok(out)
}

fn attr_value(e: &BytesStart<'_>, name: &[u8]) -> Result<Option<String>> {
    for attr_res in e.attributes() {
        let attr = attr_res.with_context(|| "Malformed XML attribute in OpenSCAP report")?;
        if attr.key.as_ref() == name {
            let raw = std::str::from_utf8(attr.value.as_ref())
                .with_context(|| "Invalid UTF-8 in XML attribute value of OpenSCAP report")?;
            return Ok(Some(unescape_xml_attr_value(raw)?));
        }
    }
    Ok(None)
}

fn parse_oscap_xml_internal(
    xml: &str,
) -> Result<(Vec<ParsedTestResultBlock>, Vec<OscapRuleResult>)> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut blocks: Vec<ParsedTestResultBlock> = Vec::new();
    let mut orphan_results: Vec<OscapRuleResult> = Vec::new();

    let mut in_test_result = false;
    let mut current_tr_id: Option<String> = None;
    let mut current_tr_results: Vec<OscapRuleResult> = Vec::new();

    let mut rule_result_depth: usize = 0;
    let mut current_rule_idref = String::new();
    let mut current_rule_result: Option<String> = None;

    let mut in_result_tag = false;
    let mut current_result_text = String::new();

    loop {
        match reader
            .read_event()
            .with_context(|| "Malformed XML in OpenSCAP report")?
        {
            Event::Start(e) => {
                if rule_result_depth > 0 {
                    if rule_result_depth == 1 && e.local_name().as_ref() == b"result" {
                        in_result_tag = true;
                        current_result_text.clear();
                    }
                    rule_result_depth += 1;
                } else {
                    match e.local_name().as_ref() {
                        b"TestResult" => {
                            if in_test_result {
                                bail!("Nested <TestResult> element in OpenSCAP report");
                            }
                            in_test_result = true;
                            current_tr_id = attr_value(&e, b"id")?;
                            current_tr_results.clear();
                        }
                        b"rule-result" => {
                            rule_result_depth = 1;
                            current_rule_idref = attr_value(&e, b"idref")?.unwrap_or_default();
                            current_rule_result = None;
                        }
                        _ => {}
                    }
                }
            }
            Event::Empty(e) => match e.local_name().as_ref() {
                b"result" if rule_result_depth == 1 && current_rule_result.is_none() => {
                    current_rule_result = Some(String::new());
                }
                _ => {}
            },
            Event::Text(e) if in_result_tag && rule_result_depth == 2 => {
                let text = std::str::from_utf8(e.as_ref())
                    .with_context(|| "Invalid UTF-8 in text node of OpenSCAP report")?;
                current_result_text.push_str(text);
            }
            Event::GeneralRef(e) if in_result_tag && rule_result_depth == 2 => {
                let entity = std::str::from_utf8(e.as_ref())
                    .with_context(|| "Invalid UTF-8 in XML entity reference of OpenSCAP report")?;
                let resolved = resolve_xml_entity_ref(entity)?;
                current_result_text.push_str(&resolved);
            }
            Event::CData(e) if in_result_tag && rule_result_depth == 2 => {
                let text = std::str::from_utf8(e.as_ref())
                    .with_context(|| "Invalid UTF-8 in CDATA section of OpenSCAP report")?;
                current_result_text.push_str(text);
            }
            Event::End(e) => {
                if rule_result_depth > 0 {
                    rule_result_depth -= 1;
                    if in_result_tag
                        && rule_result_depth == 1
                        && e.local_name().as_ref() == b"result"
                    {
                        in_result_tag = false;
                        if current_rule_result.is_none() {
                            current_rule_result = Some(current_result_text.trim().to_string());
                        }
                        current_result_text.clear();
                    } else if rule_result_depth == 0 {
                        if !current_rule_idref.is_empty() {
                            if let Some(res_val) = current_rule_result.take() {
                                let item = OscapRuleResult {
                                    rule_id: std::mem::take(&mut current_rule_idref),
                                    result: res_val.to_ascii_lowercase(),
                                };
                                if in_test_result {
                                    current_tr_results.push(item);
                                } else {
                                    orphan_results.push(item);
                                }
                            }
                        }
                        current_rule_idref.clear();
                        current_rule_result = None;
                    }
                } else if in_test_result && e.local_name().as_ref() == b"TestResult" {
                    in_test_result = false;
                    blocks.push(ParsedTestResultBlock {
                        id: current_tr_id.take(),
                        results: std::mem::take(&mut current_tr_results),
                    });
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }

    if rule_result_depth > 0 {
        bail!(
            "Unclosed <rule-result> element for idref '{}' in OpenSCAP report",
            current_rule_idref
        );
    }
    if in_test_result {
        bail!("Unclosed <TestResult> element in OpenSCAP report");
    }

    Ok((blocks, orphan_results))
}

/// Parses `<rule-result>` / `<xccdf:rule-result>` entries from an OpenSCAP ARF or XCCDF results XML document.
pub fn parse_oscap_xml_results(xml: &str) -> Result<Vec<OscapRuleResult>> {
    if xml.len() > MAX_OSCAP_XML_BYTES {
        bail!(
            "OpenSCAP XML report exceeds maximum allowed size ({} bytes > {} bytes)",
            xml.len(),
            MAX_OSCAP_XML_BYTES
        );
    }
    let (blocks, orphans) = parse_oscap_xml_internal(xml)?;
    let results = if let Some(last_block) = blocks.into_iter().last() {
        last_block.results
    } else {
        orphans
    };

    if results.is_empty() {
        bail!(
            "No XCCDF <rule-result> elements found; ensure the file is an OpenSCAP ARF or XCCDF results XML report"
        );
    }

    Ok(results)
}

fn short_rule_slug(rule_id: &str) -> &str {
    rule_id
        .strip_prefix("xccdf_org.ssgproject.content_rule_")
        .or_else(|| {
            rule_id
                .find("_rule_")
                .map(|idx| &rule_id[idx + "_rule_".len()..])
        })
        .unwrap_or(rule_id)
}

fn is_allowed_sysctl_candidate(key: &str) -> bool {
    ALLOWED_SYSCTL_EXACT.contains(&key)
        || key.starts_with("kernel.yama.")
        || key.starts_with("net.ipv4.")
        || key.starts_with("net.ipv6.")
        || key.starts_with("net.core.")
        || key.starts_with("fs.protected_")
}

fn default_hardened_sysctl_rule(key: &str) -> Option<SysctlRule> {
    match key {
        "kernel.kptr_restrict" => Some(SysctlRule::ExactInt(2)),
        "kernel.dmesg_restrict" => Some(SysctlRule::ExactInt(1)),
        "kernel.randomize_va_space" => Some(SysctlRule::ExactInt(2)),
        "kernel.yama.ptrace_scope" => Some(SysctlRule::ExactInt(2)),
        "kernel.unprivileged_bpf_disabled" => Some(SysctlRule::ExactInt(1)),
        "kernel.kexec_load_disabled" => Some(SysctlRule::ExactInt(1)),
        "kernel.sysrq" => Some(SysctlRule::ExactInt(0)),
        "kernel.modules_disabled" => Some(SysctlRule::ExactInt(1)),
        "kernel.perf_event_paranoid" => Some(SysctlRule::ExactInt(3)),
        "user.max_user_namespaces" => Some(SysctlRule::Max { max: 64 }),
        "vm.mmap_min_addr" => Some(SysctlRule::Min { min: 65536 }),
        "net.core.bpf_jit_harden" => Some(SysctlRule::ExactInt(2)),
        "fs.protected_symlinks" => Some(SysctlRule::ExactInt(1)),
        "fs.protected_hardlinks" => Some(SysctlRule::ExactInt(1)),
        "fs.protected_fifos" => Some(SysctlRule::ExactInt(2)),
        "fs.protected_regular" => Some(SysctlRule::ExactInt(2)),
        "fs.suid_dumpable" => Some(SysctlRule::ExactInt(0)),
        "net.ipv4.tcp_syncookies"
        | "net.ipv4.tcp_rfc1337"
        | "kernel.core_uses_pid"
        | "kernel.panic_on_oops"
        | "crypto.af_alg_restrict"
        | "vm.memfd_noexec" => Some(SysctlRule::ExactInt(1)),
        "kernel.io_uring_disabled" => Some(SysctlRule::ExactInt(2)),
        "dev.tty.ldisc_autoload"
        | "dev.tty.legacy_tiocsti"
        | "vm.unprivileged_userfaultfd"
        | "abi.vsyscall32"
        | "kernel.ftrace_enabled"
        | "kernel.ctrl-alt-del"
        | "net.mptcp.enabled" => Some(SysctlRule::ExactInt(0)),
        "net.ipv4.icmp_echo_ignore_broadcasts" => Some(SysctlRule::ExactInt(1)),
        "net.ipv4.icmp_ignore_bogus_error_responses" => Some(SysctlRule::ExactInt(1)),
        k if k.ends_with(".rp_filter") => Some(SysctlRule::ExactInt(1)),
        k if k.ends_with(".log_martians") => Some(SysctlRule::ExactInt(1)),
        k if k.ends_with(".accept_redirects")
            || k.ends_with(".secure_redirects")
            || k.ends_with(".accept_source_route")
            || k.ends_with(".send_redirects")
            || k.ends_with(".accept_ra")
            || k == "net.ipv4.ip_forward"
            || k == "net.ipv6.conf.all.forwarding"
            || k == "net.ipv6.conf.default.forwarding" =>
        {
            Some(SysctlRule::ExactInt(0))
        }
        _ => None,
    }
}

fn normalize_sysctl_underscores(raw: &str) -> String {
    raw.replace("protected_symlinks", "protected\x01symlinks")
        .replace("protected_hardlinks", "protected\x01hardlinks")
        .replace("protected_fifos", "protected\x01fifos")
        .replace("protected_regular", "protected\x01regular")
        .replace("suid_dumpable", "suid\x01dumpable")
        .replace("kptr_restrict", "kptr\x01restrict")
        .replace("dmesg_restrict", "dmesg\x01restrict")
        .replace("randomize_va_space", "randomize\x01va\x01space")
        .replace("ptrace_scope", "ptrace\x01scope")
        .replace(
            "unprivileged_bpf_disabled",
            "unprivileged\x01bpf\x01disabled",
        )
        .replace("kexec_load_disabled", "kexec\x01load\x01disabled")
        .replace("modules_disabled", "modules\x01disabled")
        .replace("perf_event_paranoid", "perf\x01event\x01paranoid")
        .replace("max_map_count", "max\x01map\x01count")
        .replace("mmap_min_addr", "mmap\x01min\x01addr")
        .replace("max_user_namespaces", "max\x01user\x01namespaces")
        .replace("bpf_jit_harden", "bpf\x01jit\x01harden")
        .replace("rp_filter", "rp\x01filter")
        .replace("accept_redirects", "accept\x01redirects")
        .replace("accept_source_route", "accept\x01source\x01route")
        .replace("send_redirects", "send\x01redirects")
        .replace("log_martians", "log\x01martians")
        .replace("tcp_syncookies", "tcp\x01syncookies")
        .replace(
            "icmp_echo_ignore_broadcasts",
            "icmp\x01echo\x01ignore\x01broadcasts",
        )
        .replace(
            "icmp_ignore_bogus_error_responses",
            "icmp\x01ignore\x01bogus\x01error\x01responses",
        )
        .replace("accept_ra", "accept\x01ra")
        .replace("ip_forward", "ip\x01forward")
        .replace("secure_redirects", "secure\x01redirects")
        .replace("tcp_rfc1337", "tcp\x01rfc1337")
        .replace("ldisc_autoload", "ldisc\x01autoload")
        .replace("legacy_tiocsti", "legacy\x01tiocsti")
        .replace("io_uring_disabled", "io\x01uring\x01disabled")
        .replace("io_uring_group", "io\x01uring\x01group")
        .replace("unprivileged_userfaultfd", "unprivileged\x01userfaultfd")
        .replace("memfd_noexec", "memfd\x01noexec")
        .replace("mmap_rnd_bits", "mmap\x01rnd\x01bits")
        .replace("mmap_rnd_compat_bits", "mmap\x01rnd\x01compat\x01bits")
        .replace("af_alg_restrict", "af\x01alg\x01restrict")
        .replace("split_lock_mitigate", "split\x01lock\x01mitigate")
        .replace("ftrace_enabled", "ftrace\x01enabled")
        .replace("core_uses_pid", "core\x01uses\x01pid")
        .replace("panic_on_oops", "panic\x01on\x01oops")
        .replace("shm_rmid_forced", "shm\x01rmid\x01forced")
        .replace("max_cgroup_namespaces", "max\x01cgroup\x01namespaces")
        .replace("max_ipc_namespaces", "max\x01ipc\x01namespaces")
        .replace("max_mnt_namespaces", "max\x01mnt\x01namespaces")
        .replace("max_net_namespaces", "max\x01net\x01namespaces")
        .replace("max_pid_namespaces", "max\x01pid\x01namespaces")
        .replace("max_time_namespaces", "max\x01time\x01namespaces")
        .replace("max_uts_namespaces", "max\x01uts\x01namespaces")
        .replace('_', ".")
        .replace('\x01', "_")
}

fn map_sysctl_slug(slug: &str) -> Option<(String, SysctlRule)> {
    let raw = slug.strip_prefix("sysctl_")?;

    // Check if trailing `_<int>` encodes an explicit target value (e.g. `sysctl_kernel_kptr_restrict_2`)
    if let Some((prefix, tail)) = raw.rsplit_once('_') {
        if let Ok(explicit_val) = tail.parse::<i64>() {
            let key_candidate = normalize_sysctl_underscores(prefix);
            if is_allowed_sysctl_candidate(&key_candidate)
                && default_hardened_sysctl_rule(&key_candidate).is_some()
            {
                let rule = match key_candidate.as_str() {
                    "user.max_user_namespaces" if explicit_val > 0 => {
                        SysctlRule::Max { max: explicit_val }
                    }
                    "vm.mmap_min_addr" | "vm.max_map_count" => {
                        SysctlRule::Min { min: explicit_val }
                    }
                    _ => SysctlRule::ExactInt(explicit_val),
                };
                return Some((key_candidate, rule));
            }
        }
    }

    let key = normalize_sysctl_underscores(raw);
    if !is_allowed_sysctl_candidate(&key) {
        return None;
    }

    let rule = default_hardened_sysctl_rule(&key)?;
    Some((key, rule))
}

fn enable_ssh_safe_hardening(profile: &mut Profile) {
    if !profile
        .services
        .hardening
        .targets
        .iter()
        .any(|t| t == "@ssh-server")
    {
        profile
            .services
            .hardening
            .targets
            .push("@ssh-server".to_string());
    }
    let dirs = &mut profile.services.hardening.directives;
    dirs.insert(
        "ProtectHome".to_string(),
        toml::Value::String("yes".to_string()),
    );
    dirs.insert("PrivateTmp".to_string(), toml::Value::Boolean(true));
    dirs.insert(
        "ProtectKernelTunables".to_string(),
        toml::Value::Boolean(true),
    );
    dirs.insert(
        "ProtectKernelModules".to_string(),
        toml::Value::Boolean(true),
    );
    dirs.insert("ProtectKernelLogs".to_string(), toml::Value::Boolean(true));
    dirs.insert(
        "ProtectControlGroups".to_string(),
        toml::Value::Boolean(true),
    );
    dirs.insert("NoNewPrivileges".to_string(), toml::Value::Boolean(true));
    dirs.insert("LockPersonality".to_string(), toml::Value::Boolean(true));
    dirs.insert("RestrictSUIDSGID".to_string(), toml::Value::Boolean(true));
    dirs.insert(
        "SystemCallArchitectures".to_string(),
        toml::Value::String("native".to_string()),
    );

    for ssh_unit in ["sshd.service", "ssh.service"] {
        let ov = profile
            .services
            .overrides
            .entry(ssh_unit.to_string())
            .or_default();
        ov.insert("NoNewPrivileges".to_string(), toml::Value::Boolean(false));
        ov.insert(
            "ProtectHome".to_string(),
            toml::Value::String("no".to_string()),
        );
    }
}

pub fn import_oscap_arf_file(
    cfg: &AppConfig,
    arf_path: &Path,
    opts: &OscapImportOptions,
) -> Result<OscapImportReport> {
    use std::io::Read;

    let file = fs::File::open(arf_path)
        .with_context(|| format!("Failed opening OpenSCAP report {}", arf_path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("Failed inspecting OpenSCAP report {}", arf_path.display()))?;
    if !meta.is_file() {
        bail!(
            "OpenSCAP report {} must be a regular file",
            arf_path.display()
        );
    }
    if meta.len() > MAX_OSCAP_XML_BYTES as u64 {
        bail!(
            "OpenSCAP report {} ({} bytes) exceeds maximum allowed size ({} MiB)",
            arf_path.display(),
            meta.len(),
            MAX_OSCAP_XML_BYTES / (1024 * 1024)
        );
    }
    let mut buf = Vec::new();
    file.take((MAX_OSCAP_XML_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("Failed reading OpenSCAP report {}", arf_path.display()))?;
    if buf.len() > MAX_OSCAP_XML_BYTES {
        bail!(
            "OpenSCAP report {} exceeds maximum allowed size ({} MiB)",
            arf_path.display(),
            MAX_OSCAP_XML_BYTES / (1024 * 1024)
        );
    }
    let raw_xml = String::from_utf8(buf)
        .with_context(|| format!("OpenSCAP report {} is not valid UTF-8", arf_path.display()))?;
    import_oscap_arf_str(cfg, &arf_path.display().to_string(), &raw_xml, opts)
}

pub fn import_oscap_arf_str(
    cfg: &AppConfig,
    source_label: &str,
    raw_xml: &str,
    opts: &OscapImportOptions,
) -> Result<OscapImportReport> {
    if raw_xml.len() > MAX_OSCAP_XML_BYTES {
        bail!(
            "OpenSCAP XML report exceeds maximum allowed size ({} bytes > {} bytes)",
            raw_xml.len(),
            MAX_OSCAP_XML_BYTES
        );
    }
    crate::profile::ProfileLoader::validate_profile_name(&opts.profile_name)?;
    if let Some(ref parent) = opts.inherits {
        crate::profile::ProfileLoader::validate_profile_name(parent)?;
    }

    let (blocks, orphans) = parse_oscap_xml_internal(raw_xml)?;
    let mut warnings = Vec::new();
    let all_results = if blocks.is_empty() {
        orphans
    } else if let Some(ref wanted_id) = opts.test_result_id {
        blocks
            .into_iter()
            .find(|b| b.id.as_deref() == Some(wanted_id.as_str()))
            .map(|b| b.results)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "TestResult id '{}' not found in OpenSCAP report '{}'",
                    wanted_id,
                    source_label
                )
            })?
    } else {
        if blocks.len() > 1 {
            let last_id = blocks
                .last()
                .and_then(|b| b.id.as_deref())
                .unwrap_or("<unnamed>");
            warnings.push(format!(
                "OpenSCAP report contains {} <TestResult> blocks; imported the most recent one ('{}'). Pass --test-result-id to select a specific run.",
                blocks.len(),
                last_id
            ));
        }
        blocks.into_iter().last().unwrap().results
    };

    if all_results.is_empty() {
        bail!(
            "No XCCDF <rule-result> elements found; ensure the file is an OpenSCAP ARF or XCCDF results XML report"
        );
    }

    let total_rule_results = all_results.len();

    let mut evaluated_failures = 0usize;
    let mut evaluated_passes = 0usize;
    let mut mapped_controls = Vec::new();
    let mut unmapped_rules = Vec::new();
    let mut seen_rule_ids = BTreeSet::new();
    let mut skipped_service_disable_rules = 0usize;

    let mut profile = Profile {
        meta: MetaConfig {
            name: opts.profile_name.clone(),
            description: format!("Imported from OpenSCAP report ({})", source_label),
            inherits: opts.inherits.clone(),
            rollback_timeout: 60,
            check_selinux_enforcing: false,
            check_secure_boot: false,
        },
        network: NetworkConfig {
            firewall: FirewallConfig::default(),
            resolved: ResolvedConfig::default(),
        },
        kernel: KernelConfig {
            sysctl: BTreeMap::new(),
        },
        services: ServicesConfig {
            hardening: ServiceHardeningConfig::default(),
            overrides: BTreeMap::new(),
        },
        checks: HealthChecksConfig {
            verify_default_route: false,
            verify_dns_host: None,
        },
        rationale: BTreeMap::new(),
    };

    for item in all_results {
        if !seen_rule_ids.insert(item.rule_id.clone()) {
            continue;
        }
        let is_failure = matches!(item.result.as_str(), "fail" | "error" | "unknown");
        let is_pass = matches!(item.result.as_str(), "pass" | "fixed");

        if is_failure {
            evaluated_failures += 1;
        } else if is_pass {
            evaluated_passes += 1;
        } else {
            continue;
        }

        if !is_failure && !(opts.include_passed && is_pass) {
            continue;
        }

        let slug = short_rule_slug(&item.rule_id);
        if let Some((sysctl_key, rule)) = map_sysctl_slug(slug) {
            let setting = format!("{} = {}", sysctl_key, rule.display_expected());
            profile.kernel.sysctl.insert(sysctl_key, rule);
            mapped_controls.push(OscapMappedControl {
                rule_id: item.rule_id,
                oscap_result: item.result,
                subsystem: "sysctl".to_string(),
                setting,
            });
            continue;
        }

        match slug {
            "firewalld_activation" | "service_firewalld_enabled" => {
                profile.network.firewall.required = true;
                mapped_controls.push(OscapMappedControl {
                    rule_id: item.rule_id,
                    oscap_result: item.result,
                    subsystem: "firewalld".to_string(),
                    setting: "required = true".to_string(),
                });
            }
            "set_firewalld_default_zone" | "firewalld_default_zone_drop" => {
                profile.network.firewall.required = true;
                profile.network.firewall.default_zone = Some("drop".to_string());
                if !profile
                    .network
                    .firewall
                    .open_services
                    .iter()
                    .any(|s| s == "ssh")
                {
                    profile
                        .network
                        .firewall
                        .open_services
                        .push("ssh".to_string());
                }
                mapped_controls.push(OscapMappedControl {
                    rule_id: item.rule_id,
                    oscap_result: item.result,
                    subsystem: "firewalld".to_string(),
                    setting: "default_zone = \"drop\" (open_services = [\"ssh\"])".to_string(),
                });
            }
            "service_systemd-resolved_enabled" => {
                profile.network.resolved.required = true;
                mapped_controls.push(OscapMappedControl {
                    rule_id: item.rule_id,
                    oscap_result: item.result,
                    subsystem: "resolved".to_string(),
                    setting: "required = true".to_string(),
                });
            }
            "configure_systemd_resolved_dnssec" => {
                profile.network.resolved.dnssec = Some("yes".to_string());
                mapped_controls.push(OscapMappedControl {
                    rule_id: item.rule_id,
                    oscap_result: item.result,
                    subsystem: "resolved".to_string(),
                    setting: "dnssec = \"yes\"".to_string(),
                });
            }
            "configure_systemd_resolved_dns_over_tls" => {
                profile.network.resolved.dns_over_tls = Some("yes".to_string());
                mapped_controls.push(OscapMappedControl {
                    rule_id: item.rule_id,
                    oscap_result: item.result,
                    subsystem: "resolved".to_string(),
                    setting: "dns_over_tls = \"yes\"".to_string(),
                });
            }
            "configure_systemd_resolved_llmnr" => {
                profile.network.resolved.llmnr = Some("no".to_string());
                mapped_controls.push(OscapMappedControl {
                    rule_id: item.rule_id,
                    oscap_result: item.result,
                    subsystem: "resolved".to_string(),
                    setting: "llmnr = \"no\"".to_string(),
                });
            }
            "configure_systemd_resolved_mdns" => {
                profile.network.resolved.multicast_dns = Some("no".to_string());
                mapped_controls.push(OscapMappedControl {
                    rule_id: item.rule_id,
                    oscap_result: item.result,
                    subsystem: "resolved".to_string(),
                    setting: "multicast_dns = \"no\"".to_string(),
                });
            }
            "selinux_state" | "selinux_policytype" | "grub2_enable_selinux" => {
                profile.meta.check_selinux_enforcing = true;
                mapped_controls.push(OscapMappedControl {
                    rule_id: item.rule_id,
                    oscap_result: item.result,
                    subsystem: "selinux".to_string(),
                    setting: "check_selinux_enforcing = true".to_string(),
                });
            }
            "uefi_secure_boot_enabled" | "secure_boot_enabled" => {
                profile.meta.check_secure_boot = true;
                mapped_controls.push(OscapMappedControl {
                    rule_id: item.rule_id,
                    oscap_result: item.result,
                    subsystem: "firmware".to_string(),
                    setting: "check_secure_boot = true".to_string(),
                });
            }
            s if s.starts_with("sshd_") => {
                enable_ssh_safe_hardening(&mut profile);
                mapped_controls.push(OscapMappedControl {
                    rule_id: item.rule_id,
                    oscap_result: item.result,
                    subsystem: "services".to_string(),
                    setting: "hardening targets += @ssh-server (heuristic SSH sandboxing with lockout guard)"
                        .to_string(),
                });
            }
            s if s.starts_with("service_") && s.ends_with("_disabled") => {
                skipped_service_disable_rules += 1;
                unmapped_rules.push(item);
            }
            _ => {
                unmapped_rules.push(item);
            }
        }
    }

    let parent_prof = opts
        .inherits
        .as_deref()
        .map(|parent_name| {
            build_loader(cfg)
                .load_resolved(parent_name)
                .map(|(parent, _, _)| parent)
                .with_context(|| {
                    format!(
                        "Failed to load parent profile '{}' for OpenSCAP import",
                        parent_name
                    )
                })
        })
        .transpose()?;

    if opts.deduplicate_inherited {
        if let Some(ref parent) = parent_prof {
            profile
                .kernel
                .sysctl
                .retain(|k, rule| parent.kernel.sysctl.get(k) != Some(rule));
            if profile.network.firewall.default_zone == parent.network.firewall.default_zone {
                profile
                    .network
                    .firewall
                    .open_services
                    .retain(|s| !parent.network.firewall.open_services.contains(s));
                if profile.network.firewall.open_services.is_empty() {
                    profile.network.firewall.default_zone = None;
                }
            }
            if profile.network.resolved.dnssec == parent.network.resolved.dnssec {
                profile.network.resolved.dnssec = None;
            }
            if profile.network.resolved.dns_over_tls == parent.network.resolved.dns_over_tls {
                profile.network.resolved.dns_over_tls = None;
            }
            if profile.network.resolved.llmnr == parent.network.resolved.llmnr {
                profile.network.resolved.llmnr = None;
            }
            if profile.network.resolved.multicast_dns == parent.network.resolved.multicast_dns {
                profile.network.resolved.multicast_dns = None;
            }
        }
    }

    if skipped_service_disable_rules > 0 {
        warnings.push(format!(
            "{} service_*_disabled rule(s) were left unmapped because secure-profiled sandboxes units rather than disabling/masking services (use 'secureprofilectl analyze-unit <unit>' if you want to sandbox them).",
            skipped_service_disable_rules
        ));
    }

    if !unmapped_rules.is_empty() {
        warnings.push(format!(
            "{} OpenSCAP rule(s) outside secure-profiled's managed scope (or requiring manual review) were left unmapped; review the generated TOML before applying.",
            unmapped_rules.len()
        ));
    }

    validate_profile(&profile)?;
    let rendered_profile_toml = toml::to_string_pretty(&profile)?;
    build_loader(cfg)
        .validate_candidate_profile(&opts.profile_name, &rendered_profile_toml)
        .with_context(|| {
            format!(
                "OpenSCAP candidate profile '{}' failed validation",
                opts.profile_name
            )
        })?;

    Ok(OscapImportReport {
        source_file: source_label.to_string(),
        profile_name: opts.profile_name.clone(),
        inherits: opts.inherits.clone(),
        total_rule_results,
        evaluated_failures,
        evaluated_passes,
        mapped_controls,
        unmapped_rules,
        warnings,
        rendered_profile_toml,
    })
}
