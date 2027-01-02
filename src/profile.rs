use crate::signing::{
    enforce_policy_on_loaded_contexts_with_sig_dir_warnings, list_override_filenames_beneath_root,
    list_profile_names_beneath_root, open_and_read_beneath_opened_root,
    open_and_read_beneath_opened_root_pinned, open_and_validate_profile_roots,
    open_and_validate_sig_dirs, open_and_validate_sig_dirs_for_policy, LoadedSignedFile,
    OpenedProfileRoot, PinnedReadFile, ProfileSearchRoot, SignatureContext, SignatureOrigin,
    SignaturePolicy, VerificationReport,
};
use crate::validation::{validate_profile, validate_profile_for_load};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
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
    #[serde(default)]
    pub check_secure_boot: bool,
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
    #[serde(default)]
    pub resolve_unicast_single_label: Option<String>,
    #[serde(default)]
    pub cache: Option<String>,
    #[serde(default)]
    pub cache_from_localhost: Option<String>,
    #[serde(default)]
    pub read_etc_hosts: Option<String>,
    #[serde(default)]
    pub dns_stub_listener: Option<String>,
    #[serde(default)]
    pub dns: Option<Vec<String>>,
    #[serde(default)]
    pub fallback_dns: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum SysctlRule {
    ExactInt(i64),
    ExactBool(bool),
    ExactStr(String),
    Min {
        min: i64,
    },
    Max {
        max: i64,
    },
    /// Any listed value is compliant; the first one is written when a change is needed.
    OneOf {
        one_of: Vec<i64>,
    },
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

    pub fn is_compliant_for_key(&self, key: &str, actual: &str) -> bool {
        if !self.is_compliant(actual) {
            return false;
        }
        if matches!(self, SysctlRule::Min { .. } | SysctlRule::Max { .. }) {
            if let Some(choices) = crate::validation::finite_numeric_choices(key) {
                return actual
                    .parse::<i64>()
                    .is_ok_and(|value| choices.contains(&value));
            }
        }
        true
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
    pub optional_targets: Vec<String>,
    #[serde(default)]
    pub optional_targets_remove: Vec<String>,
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

/// Sparse profile representation for generated child/standalone TOML (`BUG-02`).
///
/// Unlike [`Profile`], every inheritable scalar, boolean, and list field is `Option<T>` and
/// omitted when `None` (and empty sub-tables are skipped), so generated child profiles do not
/// silently clobber inherited parent `open_services` with `[]` or inherited booleans with `false`
/// under `merge_toml_ast()`'s replace semantics.
#[derive(Debug, Clone, Serialize, Default)]
pub struct SparseProfile {
    pub meta: SparseMetaConfig,
    #[serde(skip_serializing_if = "SparseNetworkConfig::is_empty")]
    pub network: SparseNetworkConfig,
    #[serde(skip_serializing_if = "SparseKernelConfig::is_empty")]
    pub kernel: SparseKernelConfig,
    #[serde(skip_serializing_if = "SparseServicesConfig::is_empty")]
    pub services: SparseServicesConfig,
    #[serde(skip_serializing_if = "SparseHealthChecksConfig::is_empty")]
    pub checks: SparseHealthChecksConfig,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub rationale: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SparseMetaConfig {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inherits: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollback_timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_selinux_enforcing: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_secure_boot: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SparseNetworkConfig {
    #[serde(skip_serializing_if = "SparseFirewallConfig::is_empty")]
    pub firewall: SparseFirewallConfig,
    #[serde(skip_serializing_if = "SparseResolvedConfig::is_empty")]
    pub resolved: SparseResolvedConfig,
}

impl SparseNetworkConfig {
    pub fn is_empty(&self) -> bool {
        self.firewall.is_empty() && self.resolved.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SparseFirewallConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_zone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_services: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preserve_ssh: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preserve_cockpit: Option<bool>,
}

impl SparseFirewallConfig {
    pub fn is_empty(&self) -> bool {
        self.required.is_none()
            && self.default_zone.is_none()
            && self.open_services.is_none()
            && self.preserve_ssh.is_none()
            && self.preserve_cockpit.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SparseResolvedConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_over_tls: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llmnr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub multicast_dns: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolve_unicast_single_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_from_localhost: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_etc_hosts: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_stub_listener: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_dns: Option<Vec<String>>,
}

impl SparseResolvedConfig {
    pub fn is_empty(&self) -> bool {
        self.required.is_none()
            && self.dnssec.is_none()
            && self.dns_over_tls.is_none()
            && self.llmnr.is_none()
            && self.multicast_dns.is_none()
            && self.resolve_unicast_single_label.is_none()
            && self.cache.is_none()
            && self.cache_from_localhost.is_none()
            && self.read_etc_hosts.is_none()
            && self.dns_stub_listener.is_none()
            && self.dns.is_none()
            && self.fallback_dns.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SparseKernelConfig {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub sysctl: BTreeMap<String, SysctlRule>,
}

impl SparseKernelConfig {
    pub fn is_empty(&self) -> bool {
        self.sysctl.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SparseServicesConfig {
    #[serde(skip_serializing_if = "SparseServiceHardeningConfig::is_empty")]
    pub hardening: SparseServiceHardeningConfig,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub overrides: BTreeMap<String, BTreeMap<String, toml::Value>>,
}

impl SparseServicesConfig {
    pub fn is_empty(&self) -> bool {
        self.hardening.is_empty() && self.overrides.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SparseServiceHardeningConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targets_remove: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optional_targets: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optional_targets_remove: Option<Vec<String>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub directives: BTreeMap<String, toml::Value>,
}

impl SparseServiceHardeningConfig {
    pub fn is_empty(&self) -> bool {
        self.targets.is_none()
            && self.targets_remove.is_none()
            && self.optional_targets.is_none()
            && self.optional_targets_remove.is_none()
            && self.directives.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SparseHealthChecksConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_default_route: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_dns_host: Option<String>,
}

impl SparseHealthChecksConfig {
    pub fn is_empty(&self) -> bool {
        self.verify_default_route.is_none() && self.verify_dns_host.is_none()
    }
}

fn same_string_set(a: &[String], b: &[String]) -> bool {
    let set_a: std::collections::BTreeSet<&str> = a.iter().map(String::as_str).collect();
    let set_b: std::collections::BTreeSet<&str> = b.iter().map(String::as_str).collect();
    set_a == set_b
}

pub fn union_ordered_strings(base: &[String], extra: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(base.len() + extra.len());
    for item in base.iter().chain(extra.iter()) {
        if !out.iter().any(|existing| existing == item) {
            out.push(item.clone());
        }
    }
    out
}

impl SparseProfile {
    pub fn to_toml_pretty(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(Into::into)
    }

    /// Removes redundant fields that already match the effective resolved `parent` profile while
    /// preserving replace semantics for `firewall.open_services`:
    /// - Zone change: always keeps the new `default_zone` AND explicit `open_services` (even `[]`)
    ///   so services from the parent's previous zone cannot leak into the new zone.
    /// - Same zone + `preserve_explicit_open_services`: preserves an explicit user-supplied
    ///   `open_services` list verbatim (including `Some(vec![])`), ensuring `default_zone` is set
    ///   whenever a non-empty `open_services` list is emitted.
    /// - Same zone + auto-derived `open_services`: omits both `open_services` and `default_zone`
    ///   when the effective set matches `parent.network.firewall.open_services`, otherwise emits the
    ///   complete target list (and `default_zone` if non-empty).
    pub fn deduplicate_against(&mut self, parent: &Profile, preserve_explicit_open_services: bool) {
        if self.meta.rollback_timeout == Some(parent.meta.rollback_timeout) {
            self.meta.rollback_timeout = None;
        }
        if self.meta.check_selinux_enforcing == Some(parent.meta.check_selinux_enforcing) {
            self.meta.check_selinux_enforcing = None;
        }
        if self.meta.check_secure_boot == Some(parent.meta.check_secure_boot) {
            self.meta.check_secure_boot = None;
        }

        if self.network.firewall.required == Some(parent.network.firewall.required) {
            self.network.firewall.required = None;
        }
        if self.network.firewall.preserve_ssh == Some(parent.network.firewall.preserve_ssh) {
            self.network.firewall.preserve_ssh = None;
        }
        if self.network.firewall.preserve_cockpit == Some(parent.network.firewall.preserve_cockpit)
        {
            self.network.firewall.preserve_cockpit = None;
        }

        let effective_zone = self
            .network
            .firewall
            .default_zone
            .as_deref()
            .or(parent.network.firewall.default_zone.as_deref())
            .map(str::to_string);
        let same_zone =
            effective_zone.as_deref() == parent.network.firewall.default_zone.as_deref();

        if !same_zone {
            // Switching to a different zone than parent: keep the new zone AND an explicit
            // open_services list (even if empty) so parent's old-zone services do not leak.
            self.network.firewall.default_zone = effective_zone;
            if self.network.firewall.open_services.is_none() {
                self.network.firewall.open_services = Some(Vec::new());
            }
        } else if preserve_explicit_open_services {
            if self
                .network
                .firewall
                .open_services
                .as_ref()
                .is_some_and(|svcs| !svcs.is_empty())
            {
                self.network.firewall.default_zone = effective_zone;
            } else {
                self.network.firewall.default_zone = None;
            }
        } else if let Some(ref svcs) = self.network.firewall.open_services {
            if same_string_set(svcs, &parent.network.firewall.open_services) {
                self.network.firewall.open_services = None;
                self.network.firewall.default_zone = None;
            } else if !svcs.is_empty() {
                self.network.firewall.default_zone = effective_zone;
            } else {
                self.network.firewall.default_zone = None;
            }
        } else {
            self.network.firewall.default_zone = None;
        }

        if self.network.resolved.required == Some(parent.network.resolved.required) {
            self.network.resolved.required = None;
        }
        if self.network.resolved.dnssec == parent.network.resolved.dnssec {
            self.network.resolved.dnssec = None;
        }
        if self.network.resolved.dns_over_tls == parent.network.resolved.dns_over_tls {
            self.network.resolved.dns_over_tls = None;
        }
        if self.network.resolved.llmnr == parent.network.resolved.llmnr {
            self.network.resolved.llmnr = None;
        }
        if self.network.resolved.multicast_dns == parent.network.resolved.multicast_dns {
            self.network.resolved.multicast_dns = None;
        }
        if self.network.resolved.resolve_unicast_single_label
            == parent.network.resolved.resolve_unicast_single_label
        {
            self.network.resolved.resolve_unicast_single_label = None;
        }
        if self.network.resolved.cache == parent.network.resolved.cache {
            self.network.resolved.cache = None;
        }
        if self.network.resolved.cache_from_localhost
            == parent.network.resolved.cache_from_localhost
        {
            self.network.resolved.cache_from_localhost = None;
        }
        if self.network.resolved.read_etc_hosts == parent.network.resolved.read_etc_hosts {
            self.network.resolved.read_etc_hosts = None;
        }
        if self.network.resolved.dns_stub_listener == parent.network.resolved.dns_stub_listener {
            self.network.resolved.dns_stub_listener = None;
        }
        if self.network.resolved.dns == parent.network.resolved.dns {
            self.network.resolved.dns = None;
        }
        if self.network.resolved.fallback_dns == parent.network.resolved.fallback_dns {
            self.network.resolved.fallback_dns = None;
        }

        self.kernel
            .sysctl
            .retain(|k, rule| parent.kernel.sysctl.get(k) != Some(rule));
        self.rationale
            .retain(|k, _| !k.contains('.') || self.kernel.sysctl.contains_key(k));

        if let Some(ref mut targets) = self.services.hardening.targets {
            targets.retain(|t| !parent.services.hardening.targets.contains(t));
            if targets.is_empty() {
                self.services.hardening.targets = None;
            }
        }
        if let Some(ref mut opt_targets) = self.services.hardening.optional_targets {
            opt_targets.retain(|t| !parent.services.hardening.optional_targets.contains(t));
            if opt_targets.is_empty() {
                self.services.hardening.optional_targets = None;
            }
        }

        if self.checks.verify_default_route == Some(parent.checks.verify_default_route) {
            self.checks.verify_default_route = None;
        }
        if self.checks.verify_dns_host == parent.checks.verify_dns_host {
            self.checks.verify_dns_host = None;
        }
    }
}

pub struct ProfileLoader {
    search_roots: Vec<ProfileSearchRoot>,
    trusted_key_dirs: Vec<PathBuf>,
    signature_dirs: Vec<PathBuf>,
    vendor_root: Option<PathBuf>,
    signature_policy: SignaturePolicy,
}

fn legacy_dirs_to_roots(search_dirs: Vec<PathBuf>) -> Vec<ProfileSearchRoot> {
    search_dirs
        .into_iter()
        .enumerate()
        .map(|(idx, path)| {
            if idx == 1 {
                ProfileSearchRoot::vendor(path)
            } else {
                ProfileSearchRoot::etc(path)
            }
        })
        .collect()
}

impl ProfileLoader {
    pub fn with_roots_and_signing(
        search_roots: Vec<ProfileSearchRoot>,
        trusted_key_dirs: Vec<PathBuf>,
        signature_dirs: Vec<PathBuf>,
        signature_policy: SignaturePolicy,
    ) -> Self {
        let vendor_root = search_roots
            .iter()
            .find(|r| r.origin == SignatureOrigin::Vendor)
            .map(|r| r.path.clone());
        Self {
            search_roots,
            trusted_key_dirs,
            signature_dirs,
            vendor_root,
            signature_policy,
        }
    }

    /// Legacy compatibility constructor mapping `[etc]` or `[etc, vendor]` onto structured
    /// `ProfileSearchRoot` entries. Prefer `with_roots_and_signing`.
    pub fn new(search_dirs: Vec<PathBuf>) -> Self {
        Self::with_roots_and_signing(
            legacy_dirs_to_roots(search_dirs),
            Vec::new(),
            Vec::new(),
            SignaturePolicy::Off,
        )
    }

    /// Legacy compatibility constructor. Prefer `with_roots_and_signing`.
    pub fn with_signing(
        search_dirs: Vec<PathBuf>,
        trusted_key_dirs: Vec<PathBuf>,
        signature_policy: SignaturePolicy,
    ) -> Self {
        Self::with_signing_and_sig_dirs(search_dirs, trusted_key_dirs, Vec::new(), signature_policy)
    }

    /// Legacy compatibility constructor. Prefer `with_roots_and_signing`.
    pub fn with_signing_and_sig_dirs(
        search_dirs: Vec<PathBuf>,
        trusted_key_dirs: Vec<PathBuf>,
        signature_dirs: Vec<PathBuf>,
        signature_policy: SignaturePolicy,
    ) -> Self {
        Self::with_roots_and_signing(
            legacy_dirs_to_roots(search_dirs),
            trusted_key_dirs,
            signature_dirs,
            signature_policy,
        )
    }

    pub fn with_vendor_root(mut self, vendor_root: PathBuf) -> Self {
        for root in &mut self.search_roots {
            if root.path == vendor_root {
                root.origin = SignatureOrigin::Vendor;
            }
        }
        self.vendor_root = Some(vendor_root);
        self
    }

    pub fn find_profile_file_public(&self, name: &str) -> Result<PathBuf> {
        Self::validate_profile_name(name)?;
        let opened_roots = open_and_validate_profile_roots(&self.search_roots)?;
        let rel = PathBuf::from(format!("{}.toml", name));
        for root in &opened_roots {
            if let Some((path, _bytes)) = open_and_read_beneath_opened_root(root, &rel)? {
                return Ok(path);
            }
        }
        bail!("Profile '{}' not found in search directories", name);
    }

    pub(crate) fn load_override_dropins_for_root_filenames(
        name: &str,
        root: &OpenedProfileRoot,
        filenames: &[String],
        expected_inherits: Option<&str>,
        mut merged_value: Option<&mut toml::Value>,
        loaded_files: &mut Vec<LoadedSignedFile>,
    ) -> Result<()> {
        for filename in filenames {
            let ctx = SignatureContext::override_layer(name, filename, root.origin)?;
            let rel = PathBuf::from("overrides.d")
                .join(format!("{}.d", name))
                .join(filename);
            let Some(read) = open_and_read_beneath_opened_root_pinned(root, &rel)? else {
                bail!(
                    "Listed override drop-in '{}' for profile '{}' disappeared before open",
                    root.logical_path.join(&rel).display(),
                    name
                );
            };
            let dropin_path = read.path;
            let bytes = read.bytes;
            let leaf_parent_fd = read.leaf_parent_fd;
            let leaf_dev = read.leaf_dev;
            let leaf_ino = read.leaf_ino;
            if let Some(ref mut target_val) = merged_value {
                let raw = std::str::from_utf8(&bytes).with_context(|| {
                    format!("Override {} is not valid UTF-8", dropin_path.display())
                })?;
                let dropin_val: toml::Value = toml::from_str(raw).with_context(|| {
                    format!("Failed parsing override {}", dropin_path.display())
                })?;
                if let Some(ov_inh) = dropin_val
                    .get("meta")
                    .and_then(|m| m.get("inherits"))
                    .and_then(|i| i.as_str())
                {
                    if expected_inherits != Some(ov_inh) {
                        bail!(
                            "Override {} cannot alter meta.inherits (got '{}', profile declares {:?})",
                            dropin_path.display(),
                            ov_inh,
                            expected_inherits
                        );
                    }
                }
                merge_toml_ast(target_val, dropin_val);
            }
            loaded_files.push(LoadedSignedFile::from_opened_root_with_parent(
                root,
                leaf_parent_fd,
                leaf_dev,
                leaf_ino,
                rel,
                dropin_path,
                bytes,
                ctx,
            ));
        }
        Ok(())
    }

    fn load_override_dropins(
        name: &str,
        opened_roots: &[OpenedProfileRoot],
        expected_inherits: Option<&str>,
        mut merged_value: Option<&mut toml::Value>,
        loaded_files: &mut Vec<LoadedSignedFile>,
    ) -> Result<()> {
        for root in opened_roots.iter().rev() {
            let filenames = list_override_filenames_beneath_root(root, name)?;
            Self::load_override_dropins_for_root_filenames(
                name,
                root,
                &filenames,
                expected_inherits,
                merged_value.as_deref_mut(),
                loaded_files,
            )?;
        }
        Ok(())
    }

    pub fn verify_profile_signatures(&self, name: &str) -> Result<VerificationReport> {
        Self::validate_profile_name(name)?;
        let opened_roots = open_and_validate_profile_roots(&self.search_roots)?;
        let opened_sig_dirs = open_and_validate_sig_dirs(&self.signature_dirs)?;
        let mut visited = Vec::new();
        let mut loaded_files = Vec::new();
        let merged_value =
            self.load_ast_recursive(name, &opened_roots, &mut visited, &mut loaded_files)?;
        let declared_inherits = merged_value
            .get("meta")
            .and_then(|m| m.get("inherits"))
            .and_then(|i| i.as_str())
            .map(str::to_string);
        Self::load_override_dropins(
            name,
            &opened_roots,
            declared_inherits.as_deref(),
            None,
            &mut loaded_files,
        )?;
        enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
            name,
            &loaded_files,
            SignaturePolicy::Enforce,
            &self.trusted_key_dirs,
            &opened_sig_dirs,
            &[],
            &self.signature_dirs,
            self.vendor_root.as_deref(),
        )
    }

    pub fn validate_candidate_profile(&self, name: &str, raw_toml: &str) -> Result<()> {
        self.resolve_candidate_profile(name, raw_toml).map(|_| ())
    }

    pub fn resolve_candidate_profile(&self, name: &str, raw_toml: &str) -> Result<Profile> {
        Self::validate_profile_name(name)?;
        let opened_roots = open_and_validate_profile_roots(&self.search_roots)?;
        let (opened_sig_dirs, sig_dir_warnings) =
            open_and_validate_sig_dirs_for_policy(&self.signature_dirs, self.signature_policy)?;
        let child_val: toml::Value = toml::from_str(raw_toml)
            .with_context(|| format!("Failed to parse TOML for candidate profile '{}'", name))?;
        let layer_meta_name = child_val
            .get("meta")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str());
        if layer_meta_name != Some(name) {
            bail!(
                "Profile meta.name '{}' must match target profile name '{}'",
                layer_meta_name.unwrap_or("<missing>"),
                name
            );
        }

        let parent_name = child_val
            .get("meta")
            .and_then(|m| m.get("inherits"))
            .and_then(|i| i.as_str())
            .map(|s| s.to_string());

        let expected_inherits = parent_name.clone();
        let mut loaded_files = Vec::new();
        let mut merged_value = if let Some(parent) = parent_name {
            let mut visited = vec![name.to_string()];
            let mut base_val =
                self.load_ast_recursive(&parent, &opened_roots, &mut visited, &mut loaded_files)?;
            merge_toml_ast(&mut base_val, child_val);
            base_val
        } else {
            child_val
        };

        Self::load_override_dropins(
            name,
            &opened_roots,
            expected_inherits.as_deref(),
            Some(&mut merged_value),
            &mut loaded_files,
        )?;

        // SEC-10 (D4): enforce signature policy on all existing on-disk ancestors and
        // overrides.d/<name>.d/*.toml drop-ins referenced during candidate resolution.
        if !loaded_files.is_empty() {
            enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
                name,
                &loaded_files,
                self.signature_policy,
                &self.trusted_key_dirs,
                &opened_sig_dirs,
                &sig_dir_warnings,
                &self.signature_dirs,
                self.vendor_root.as_deref(),
            )?;
        }

        let mut profile: Profile = merged_value
            .try_into()
            .with_context(|| format!("Failed to deserialize merged profile '{}'", name))?;
        apply_target_removals(&mut profile.services.hardening);
        validate_profile(&profile)?;
        Ok(profile)
    }

    /// Fail-closed inheritance chain resolution used by active/pending overwrite protection (R6).
    ///
    /// Unlike best-effort `inheritance_chain()`, any root validation/open failure (such as
    /// `EACCES` on a vendor or `/etc` root), unreadable profile file, or malformed TOML returns
    /// an error instead of truncating or emptying the protected profile list.
    pub fn inheritance_chain_checked(&self, name: &str) -> Result<Vec<String>> {
        Self::validate_profile_name(name)?;
        let opened_roots = open_and_validate_profile_roots(&self.search_roots)?;
        let mut chain: Vec<String> = Vec::new();
        let mut current = Some(name.to_string());
        while let Some(n) = current.take() {
            if chain.contains(&n) {
                break;
            }
            Self::validate_profile_name(&n)?;
            chain.push(n.clone());
            let rel = PathBuf::from(format!("{}.toml", n));
            let mut found: Option<(PathBuf, Vec<u8>)> = None;
            for root in &opened_roots {
                if let Some(entry) = open_and_read_beneath_opened_root(root, &rel)? {
                    found = Some(entry);
                    break;
                }
            }
            let Some((path, bytes)) = found else {
                break;
            };
            let raw = std::str::from_utf8(&bytes)
                .with_context(|| format!("Profile {} is not valid UTF-8", path.display()))?;
            let val: toml::Value = toml::from_str(raw)
                .with_context(|| format!("Failed parsing TOML in {}", path.display()))?;
            current = val
                .get("meta")
                .and_then(|m| m.get("inherits"))
                .and_then(|i| i.as_str())
                .map(|s| s.to_string());
        }
        Ok(chain)
    }

    /// Best-effort list of `name` followed by every profile it inherits from, resolved
    /// through the search directories. Never fails: unreadable or missing layers simply
    /// end the chain, and cycles are cut at the first repeated name.
    pub fn inheritance_chain(&self, name: &str) -> Vec<String> {
        let mut chain: Vec<String> = Vec::new();
        let opened_roots = match open_and_validate_profile_roots(&self.search_roots) {
            Ok(roots) => roots,
            Err(_) => self
                .search_roots
                .iter()
                .filter_map(|root| {
                    open_and_validate_profile_roots(std::slice::from_ref(root))
                        .ok()
                        .and_then(|mut v| v.pop())
                })
                .collect(),
        };
        let mut current = Some(name.to_string());
        while let Some(n) = current.take() {
            if chain.contains(&n) || Self::validate_profile_name(&n).is_err() {
                break;
            }
            chain.push(n.clone());
            let rel = PathBuf::from(format!("{}.toml", n));
            let bytes = opened_roots.iter().find_map(|root| {
                open_and_read_beneath_opened_root(root, &rel)
                    .ok()
                    .flatten()
                    .map(|(_, b)| b)
            });
            current = bytes
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|raw| toml::from_str::<toml::Value>(&raw).ok())
                .and_then(|v| {
                    v.get("meta")?
                        .get("inherits")?
                        .as_str()
                        .map(|s| s.to_string())
                });
        }
        chain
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
        let opened_roots = open_and_validate_profile_roots(&self.search_roots)?;
        let mut names = Vec::new();
        for root in &opened_roots {
            for stem in list_profile_names_beneath_root(root)? {
                if !names.contains(&stem) {
                    names.push(stem);
                }
            }
        }
        names.sort();
        Ok(names)
    }

    /// Loads the exact inherited parent view that a child profile with `inherits = "<name>"`
    /// receives during `load_resolved(child)` and `validate_candidate_profile(child)`:
    /// recursively merges `name` and all of its ancestors (enforcing signature policy on the
    /// loaded profile files), WITHOUT applying `overrides.d/<name>.d/*.toml` drop-ins.
    ///
    /// BUG-02 (R3): Sparse generators (`wizard`, `oscap`) must compute `open_services` unions
    /// and deduplicate against this exact inherited view so they never strip settings that
    /// `load_resolved(child)` will not actually inherit.
    pub fn load_inherited_base(&self, name: &str) -> Result<Profile> {
        Self::validate_profile_name(name)?;
        let opened_roots = open_and_validate_profile_roots(&self.search_roots)?;
        let (opened_sig_dirs, sig_dir_warnings) =
            open_and_validate_sig_dirs_for_policy(&self.signature_dirs, self.signature_policy)?;
        let mut visited = Vec::new();
        let mut loaded_files = Vec::new();
        let merged_value =
            self.load_ast_recursive(name, &opened_roots, &mut visited, &mut loaded_files)?;

        enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
            name,
            &loaded_files,
            self.signature_policy,
            &self.trusted_key_dirs,
            &opened_sig_dirs,
            &sig_dir_warnings,
            &self.signature_dirs,
            self.vendor_root.as_deref(),
        )?;

        let mut profile: Profile = merged_value
            .try_into()
            .with_context(|| format!("Failed to deserialize inherited base profile '{}'", name))?;
        apply_target_removals(&mut profile.services.hardening);
        validate_profile(&profile)?;
        Ok(profile)
    }

    pub fn load_resolved(&self, name: &str) -> Result<(Profile, String, String)> {
        Self::validate_profile_name(name)?;
        let opened_roots = open_and_validate_profile_roots(&self.search_roots)?;
        let (opened_sig_dirs, sig_dir_warnings) =
            open_and_validate_sig_dirs_for_policy(&self.signature_dirs, self.signature_policy)?;
        let mut visited = Vec::new();
        let mut loaded_files = Vec::new();
        let mut merged_value =
            self.load_ast_recursive(name, &opened_roots, &mut visited, &mut loaded_files)?;
        let declared_inherits = merged_value
            .get("meta")
            .and_then(|m| m.get("inherits"))
            .and_then(|i| i.as_str())
            .map(str::to_string);

        Self::load_override_dropins(
            name,
            &opened_roots,
            declared_inherits.as_deref(),
            Some(&mut merged_value),
            &mut loaded_files,
        )?;

        enforce_policy_on_loaded_contexts_with_sig_dir_warnings(
            name,
            &loaded_files,
            self.signature_policy,
            &self.trusted_key_dirs,
            &opened_sig_dirs,
            &sig_dir_warnings,
            &self.signature_dirs,
            self.vendor_root.as_deref(),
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

        apply_target_removals(&mut profile.services.hardening);

        validate_profile_for_load(&profile)?;

        let canonical_toml = toml::to_string(&profile)?;
        let mut hasher = Sha256::new();
        hasher.update(canonical_toml.as_bytes());
        let sha256_hex = format!("{:x}", hasher.finalize());

        Ok((profile, canonical_toml, sha256_hex))
    }

    fn load_ast_recursive(
        &self,
        name: &str,
        opened_roots: &[OpenedProfileRoot],
        visited: &mut Vec<String>,
        loaded_files: &mut Vec<LoadedSignedFile>,
    ) -> Result<toml::Value> {
        Self::validate_profile_name(name)?;
        if visited.contains(&name.to_string()) {
            bail!("Cyclic profile inheritance detected involving '{}'", name);
        }
        visited.push(name.to_string());

        let rel = PathBuf::from(format!("{}.toml", name));
        let mut found: Option<(&OpenedProfileRoot, PinnedReadFile)> = None;
        for root in opened_roots {
            if let Some(pinned_read) = open_and_read_beneath_opened_root_pinned(root, &rel)? {
                found = Some((root, pinned_read));
                break;
            }
        }
        let Some((found_root, pinned_read)) = found else {
            bail!("Profile '{}' not found in search directories", name);
        };
        let path = pinned_read.path;
        let bytes = pinned_read.bytes;
        let leaf_parent_fd = pinned_read.leaf_parent_fd;
        let leaf_dev = pinned_read.leaf_dev;
        let leaf_ino = pinned_read.leaf_ino;

        // Read once from open FD: the bytes that get parsed are the exact bytes verified.
        let raw = std::str::from_utf8(&bytes)
            .with_context(|| format!("Profile {} is not valid UTF-8", path.display()))?;
        let child_val: toml::Value = toml::from_str(raw)
            .with_context(|| format!("Failed to parse TOML in {}", path.display()))?;
        let layer_meta_name = child_val
            .get("meta")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str());
        if layer_meta_name != Some(name) {
            bail!(
                "Profile file '{}' declares meta.name = '{}'; expected '{}'",
                path.display(),
                layer_meta_name.unwrap_or("<missing>"),
                name
            );
        }
        loaded_files.push(LoadedSignedFile::from_opened_root_with_parent(
            found_root,
            leaf_parent_fd,
            leaf_dev,
            leaf_ino,
            rel,
            path,
            bytes,
            SignatureContext::profile(name)?,
        ));

        let parent_name = child_val
            .get("meta")
            .and_then(|m| m.get("inherits"))
            .and_then(|i| i.as_str())
            .map(|s| s.to_string());

        if let Some(parent) = parent_name {
            let mut base_val =
                self.load_ast_recursive(&parent, opened_roots, visited, loaded_files)?;
            merge_toml_ast(&mut base_val, child_val);
            Ok(base_val)
        } else {
            Ok(child_val)
        }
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
                    if matches!(
                        k.as_str(),
                        "targets"
                            | "optional_targets"
                            | "targets_remove"
                            | "optional_targets_remove"
                    ) {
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

fn apply_target_removals(hardening: &mut ServiceHardeningConfig) {
    if !hardening.targets_remove.is_empty() {
        let remove_set = &hardening.targets_remove;
        hardening.targets.retain(|t| !remove_set.contains(t));
        hardening
            .optional_targets
            .retain(|t| !remove_set.contains(t));
        hardening.targets_remove.clear();
    }
    if !hardening.optional_targets_remove.is_empty() {
        let remove_set = &hardening.optional_targets_remove;
        hardening
            .optional_targets
            .retain(|t| !remove_set.contains(t));
        hardening.optional_targets_remove.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnitFileState {
    Present,
    Missing,
    Masked,
}

fn unit_file_state_in_bases(unit: &str, search_bases: &[PathBuf]) -> Result<UnitFileState> {
    for base in search_bases {
        let path = base.join(unit);
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Failed inspecting unit path '{}'", path.display()));
            }
        };
        if !metadata.file_type().is_symlink() {
            return Ok(UnitFileState::Present);
        }
        match std::fs::canonicalize(&path) {
            Ok(target) if target == Path::new("/dev/null") => return Ok(UnitFileState::Masked),
            Ok(_) => return Ok(UnitFileState::Present),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed resolving unit symlink '{}'", path.display())
                });
            }
        }
    }
    Ok(UnitFileState::Missing)
}

fn unit_file_exists_in_bases(unit: &str, search_bases: &[PathBuf]) -> bool {
    matches!(
        unit_file_state_in_bases(unit, search_bases),
        Ok(UnitFileState::Present)
    )
}

fn unit_search_bases(etc_root: &Path) -> [PathBuf; 3] {
    [
        etc_root.join("systemd/system"),
        PathBuf::from("/usr/lib/systemd/system"),
        PathBuf::from("/lib/systemd/system"),
    ]
}

pub(crate) fn unit_file_state(unit: &str, etc_root: &Path) -> Result<UnitFileState> {
    unit_file_state_in_bases(unit, &unit_search_bases(etc_root))
}

pub fn unit_file_exists(unit: &str, etc_root: &Path) -> bool {
    unit_file_exists_in_bases(unit, &unit_search_bases(etc_root))
}

fn installed_unit_candidates(target: &str) -> Vec<String> {
    if target.starts_with('@') {
        let list: &[&str] = match target {
            "@ssh-server" => &["sshd.service", "ssh.service"],
            "@web-server" => &["nginx.service", "httpd.service", "apache2.service"],
            "@time-sync" => &["chronyd.service", "systemd-timesyncd.service"],
            _ => return Vec::new(),
        };
        list.iter().map(|s| (*s).to_string()).collect()
    } else {
        vec![target.to_string()]
    }
}

pub fn resolve_installed_units(
    target: &str,
    etc_root: &Path,
    check_host_units: bool,
) -> Vec<String> {
    let candidates = installed_unit_candidates(target);
    if !check_host_units {
        return candidates;
    }

    candidates
        .into_iter()
        .filter(|u| unit_file_exists(u, etc_root))
        .collect()
}

pub(crate) fn resolve_installed_units_checked(
    target: &str,
    etc_root: &Path,
    check_host_units: bool,
) -> Result<Vec<String>> {
    let candidates = installed_unit_candidates(target);
    if !check_host_units {
        return Ok(candidates);
    }

    let mut installed = Vec::new();
    for unit in candidates {
        if unit_file_state(&unit, etc_root)? == UnitFileState::Present {
            installed.push(unit);
        }
    }
    Ok(installed)
}

#[cfg(test)]
mod sec10_r7_tests {
    use super::*;
    use crate::signing::{
        list_override_filenames_beneath_root, open_and_validate_profile_roots, ProfileSearchRoot,
    };
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn listed_override_disappearance_before_open_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let etc_dir = tmp.path().join("etc-profiles");
        let ov_dir = etc_dir.join("overrides.d/foo.d");
        fs::create_dir_all(&ov_dir).unwrap();
        let dropin = ov_dir.join("10-vanish.toml");
        fs::write(&dropin, "[kernel.sysctl]\n\"kernel.kptr_restrict\" = 2\n").unwrap();

        let opened = open_and_validate_profile_roots(&[ProfileSearchRoot::etc(&etc_dir)]).unwrap();
        let listed = list_override_filenames_beneath_root(&opened[0], "foo").unwrap();
        assert_eq!(listed, vec!["10-vanish.toml".to_string()]);

        // Simulate deterministic listed-then-removed race (R7) before opening the drop-in.
        fs::remove_file(&dropin).unwrap();

        let mut loaded = Vec::new();
        let err = ProfileLoader::load_override_dropins_for_root_filenames(
            "foo",
            &opened[0],
            &listed,
            None,
            None,
            &mut loaded,
        )
        .expect_err("listed override drop-in that disappears before open must fail closed");
        assert!(
            format!("{err:#}").contains("disappeared before open"),
            "unexpected error: {err:#}"
        );
        assert!(loaded.is_empty());
    }
}

#[cfg(test)]
mod unit_file_exists_tests {
    use super::{
        resolve_installed_units, unit_file_exists_in_bases, unit_file_state_in_bases, UnitFileState,
    };
    use std::fs;
    use std::path::{Component, Path, PathBuf};
    use tempfile::TempDir;

    fn touch(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "").unwrap();
    }

    fn link(target: &Path, path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, path).unwrap();
    }

    fn relative_dev_null(base: &Path) -> PathBuf {
        let mut target = PathBuf::new();
        for component in base.components() {
            if matches!(component, Component::Normal(_)) {
                target.push("..");
            }
        }
        target.push("dev/null");
        target
    }

    #[test]
    fn regular_files_missing_paths_and_precedence_are_first_hit() {
        let tmp = TempDir::new().unwrap();
        let etc = tmp.path().join("etc");
        let vendor = tmp.path().join("vendor");
        let bases = vec![etc.clone(), vendor.clone()];
        let unit = "demo.service";

        assert!(!unit_file_exists_in_bases(unit, &bases));
        assert_eq!(
            unit_file_state_in_bases(unit, &bases).unwrap(),
            UnitFileState::Missing
        );
        touch(&vendor.join(unit));
        assert!(unit_file_exists_in_bases(unit, &bases));
        assert_eq!(
            unit_file_state_in_bases(unit, &bases).unwrap(),
            UnitFileState::Present
        );

        link(Path::new("/dev/null"), &etc.join(unit));
        assert!(!unit_file_exists_in_bases(unit, &bases));
        assert_eq!(
            unit_file_state_in_bases(unit, &bases).unwrap(),
            UnitFileState::Masked
        );

        fs::remove_file(etc.join(unit)).unwrap();
        touch(&etc.join(unit));
        assert!(unit_file_exists_in_bases(unit, &bases));

        fs::remove_file(vendor.join(unit)).unwrap();
        link(Path::new("/dev/null"), &vendor.join(unit));
        assert!(unit_file_exists_in_bases(unit, &bases));
    }

    #[test]
    fn absolute_and_relative_masks_at_every_base_do_not_fall_through() {
        for masked_index in 0..3 {
            for relative in [false, true] {
                let tmp = TempDir::new().unwrap();
                let bases: Vec<PathBuf> = (0..3)
                    .map(|index| tmp.path().join(format!("base-{index}")))
                    .collect();
                let unit = "masked.service";
                for base in bases.iter().skip(masked_index + 1) {
                    touch(&base.join(unit));
                }
                let masked_path = bases[masked_index].join(unit);
                let target = if relative {
                    relative_dev_null(&bases[masked_index])
                } else {
                    PathBuf::from("/dev/null")
                };
                link(&target, &masked_path);
                assert_eq!(
                    fs::canonicalize(&masked_path).unwrap(),
                    Path::new("/dev/null")
                );
                assert!(
                    !unit_file_exists_in_bases(unit, &bases),
                    "mask at base {masked_index}, relative={relative} fell through"
                );
            }
        }
    }

    #[test]
    fn dangling_loops_and_other_io_errors_do_not_fall_through() {
        let tmp = TempDir::new().unwrap();
        let etc = tmp.path().join("etc");
        let vendor = tmp.path().join("vendor");
        let unit = "demo.service";
        touch(&vendor.join(unit));

        link(Path::new("missing-target"), &etc.join(unit));
        assert!(!unit_file_exists_in_bases(
            unit,
            &[etc.clone(), vendor.clone()]
        ));

        fs::remove_file(etc.join(unit)).unwrap();
        link(Path::new("loop-b"), &etc.join(unit));
        link(Path::new(unit), &etc.join("loop-b"));
        assert!(!unit_file_exists_in_bases(
            unit,
            &[etc.clone(), vendor.clone()]
        ));
        let error = unit_file_state_in_bases(unit, &[etc.clone(), vendor.clone()]).unwrap_err();
        assert!(format!("{error:#}").contains("Failed resolving unit symlink"));

        let not_a_directory = tmp.path().join("regular-file");
        touch(&not_a_directory);
        assert!(!unit_file_exists_in_bases(
            unit,
            &[not_a_directory.clone(), vendor.clone()]
        ));
        let error = unit_file_state_in_bases(unit, &[not_a_directory, vendor.clone()]).unwrap_err();
        assert!(format!("{error:#}").contains("Failed inspecting unit path"));
    }

    #[test]
    fn installed_unit_resolution_omits_a_masked_unit() {
        let tmp = TempDir::new().unwrap();
        let etc_root = tmp.path().join("etc-root");
        let unit = "secure-profiled-tx09-mask-test.service";
        let path = etc_root.join("systemd/system").join(unit);

        link(Path::new("/dev/null"), &path);
        assert!(resolve_installed_units(unit, &etc_root, true).is_empty());

        fs::remove_file(&path).unwrap();
        touch(&path);
        assert_eq!(
            resolve_installed_units(unit, &etc_root, true),
            vec![unit.to_string()]
        );
    }
}
