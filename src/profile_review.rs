use crate::profile::{Profile, ProfileLoader, SysctlRule};
use crate::sysctl_catalog::{sysctl_catalog, SysctlChoice};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneWaySysctlSelection {
    pub key: String,
    pub value: String,
    pub label: String,
}

fn sysctl_values_match(actual: &str, expected: &str) -> bool {
    match (actual.trim().parse::<i64>(), expected.trim().parse::<i64>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => actual == expected,
    }
}

fn rule_allows_choice(rule: &SysctlRule, choice: &SysctlChoice) -> bool {
    match rule {
        SysctlRule::ExactInt(value) => sysctl_values_match(&value.to_string(), &choice.value),
        SysctlRule::ExactBool(value) => {
            sysctl_values_match(if *value { "1" } else { "0" }, &choice.value)
        }
        SysctlRule::ExactStr(value) => sysctl_values_match(value, &choice.value),
        SysctlRule::Min { min } => choice.value.parse::<i64>().is_ok_and(|value| value >= *min),
        SysctlRule::Max { max } => choice.value.parse::<i64>().is_ok_and(|value| value <= *max),
        SysctlRule::OneOf { one_of } => one_of
            .iter()
            .any(|value| sysctl_values_match(&value.to_string(), &choice.value)),
    }
}

pub fn one_way_sysctl_selections_for_profile(profile: &Profile) -> Vec<OneWaySysctlSelection> {
    let catalog = sysctl_catalog();
    let mut selections = Vec::new();
    for (key, rule) in &profile.kernel.sysctl {
        let Some(entry) = catalog.iter().find(|entry| entry.key == *key) else {
            continue;
        };
        for choice in entry
            .choices
            .iter()
            .filter(|choice| choice.irreversible && rule_allows_choice(rule, choice))
        {
            selections.push(OneWaySysctlSelection {
                key: key.clone(),
                value: choice.value.clone(),
                label: choice.label.clone(),
            });
        }
    }
    selections
}

pub fn one_way_sysctl_targets_for_profile(profile: &Profile) -> Vec<OneWaySysctlSelection> {
    let catalog = sysctl_catalog();
    let mut selections = Vec::new();
    for (key, rule) in &profile.kernel.sysctl {
        let Some(entry) = catalog.iter().find(|entry| entry.key == *key) else {
            continue;
        };
        let target = rule.target_string();
        if let Some(choice) = entry
            .choices
            .iter()
            .find(|choice| choice.irreversible && sysctl_values_match(&target, &choice.value))
        {
            selections.push(OneWaySysctlSelection {
                key: key.clone(),
                value: choice.value.clone(),
                label: choice.label.clone(),
            });
        }
    }
    selections
}

pub fn one_way_sysctl_selections(raw_toml: &str) -> Result<Vec<OneWaySysctlSelection>> {
    let profile: Profile = toml::from_str(raw_toml)
        .map_err(|error| anyhow::anyhow!("Invalid profile TOML: {error}"))?;
    Ok(one_way_sysctl_selections_for_profile(&profile))
}

pub fn review_custom_profile(
    loader: &ProfileLoader,
    profile_name: &str,
    raw_toml: &str,
) -> Result<Vec<OneWaySysctlSelection>> {
    if raw_toml.len() > 256 * 1024 {
        bail!("Profile TOML exceeds maximum allowed size (256 KiB)");
    }
    ProfileLoader::validate_profile_name(profile_name)?;
    let profile: Profile = toml::from_str(raw_toml)
        .map_err(|error| anyhow::anyhow!("Invalid profile TOML: {error}"))?;
    if profile.meta.name != profile_name {
        bail!(
            "Profile meta.name '{}' must match target profile name '{}'",
            profile.meta.name,
            profile_name
        );
    }
    loader
        .validate_candidate_profile(profile_name, raw_toml)
        .context("Candidate profile failed validation")?;
    Ok(one_way_sysctl_selections_for_profile(&profile))
}

#[cfg(test)]
mod tests {
    use super::{
        one_way_sysctl_selections, one_way_sysctl_selections_for_profile,
        one_way_sysctl_targets_for_profile,
    };
    use crate::profile::Profile;

    #[test]
    fn actual_toml_values_use_choice_irreversible_metadata() {
        let locked = one_way_sysctl_selections(
            r#"
[meta]
name = "manual"

[kernel.sysctl]
"kernel.yama.ptrace_scope" = 3
"kernel.unprivileged_bpf_disabled" = 1
"kernel.kexec_load_disabled" = 1
"#,
        )
        .unwrap();
        assert_eq!(locked.len(), 3);
        assert!(
            locked
                .iter()
                .any(|selection| selection.key == "kernel.yama.ptrace_scope"
                    && selection.value == "3")
        );
        assert!(locked.iter().any(
            |selection| selection.key == "kernel.unprivileged_bpf_disabled"
                && selection.value == "1"
        ));
        assert!(locked.iter().any(
            |selection| selection.key == "kernel.kexec_load_disabled" && selection.value == "1"
        ));

        let reversible = one_way_sysctl_selections(
            r#"
[meta]
name = "manual"

[kernel.sysctl]
"kernel.yama.ptrace_scope" = 2
"kernel.unprivileged_bpf_disabled" = 2
"kernel.kexec_load_disabled" = 0
"unknown.key" = 1
"#,
        )
        .unwrap();
        assert!(reversible.is_empty());
    }

    #[test]
    fn ranges_are_reported_when_they_allow_a_one_way_choice() {
        let profile: Profile = toml::from_str(
            r#"
[meta]
name = "manual"

[kernel.sysctl]
"kernel.yama.ptrace_scope" = { min = 3 }
"kernel.unprivileged_bpf_disabled" = { one_of = [2, 1] }
"#,
        )
        .unwrap();
        let selections = one_way_sysctl_selections_for_profile(&profile);
        assert_eq!(selections.len(), 2);
        assert!(
            selections
                .iter()
                .any(|selection| selection.key == "kernel.yama.ptrace_scope"
                    && selection.value == "3")
        );
        assert!(selections.iter().any(|selection| selection.key
            == "kernel.unprivileged_bpf_disabled"
            && selection.value == "1"));

        let targets = one_way_sysctl_targets_for_profile(&profile);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].key, "kernel.yama.ptrace_scope");
        assert_eq!(targets[0].value, "3");
    }

    #[test]
    fn invalid_toml_is_an_error() {
        assert!(one_way_sysctl_selections("not valid TOML").is_err());
    }

    #[test]
    fn non_canonical_numeric_strings_and_memfd_noexec_are_detected() {
        let profile: Profile = toml::from_str(
            r#"
[meta]
name = "non-canonical"

[kernel.sysctl]
"kernel.kexec_load_disabled" = "01"
"kernel.unprivileged_bpf_disabled" = "+1"
"kernel.yama.ptrace_scope" = " 3 "
"vm.memfd_noexec" = "02"
"#,
        )
        .unwrap();

        let selections = one_way_sysctl_selections_for_profile(&profile);
        assert_eq!(selections.len(), 4);
        assert!(selections
            .iter()
            .any(|s| s.key == "kernel.kexec_load_disabled" && s.value == "1"));
        assert!(selections
            .iter()
            .any(|s| s.key == "kernel.unprivileged_bpf_disabled" && s.value == "1"));
        assert!(selections
            .iter()
            .any(|s| s.key == "kernel.yama.ptrace_scope" && s.value == "3"));
        assert!(selections
            .iter()
            .any(|s| s.key == "vm.memfd_noexec" && s.value == "2"));

        let targets = one_way_sysctl_targets_for_profile(&profile);
        assert_eq!(targets.len(), 4);

        let reversible = one_way_sysctl_selections(
            r#"
[meta]
name = "memfd-zero"

[kernel.sysctl]
"vm.memfd_noexec" = 0
"#,
        )
        .unwrap();
        assert!(reversible.is_empty());
    }
}
