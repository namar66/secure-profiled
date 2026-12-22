use anyhow::Result;
use clap::CommandFactory;
use clap_complete::{generate, Shell};
use std::io::IsTerminal;

use crate::Cli;
use secure_profiled::audit_log::AuditLogEntry;
use secure_profiled::backends::{AuditItem, AuditStatus, DiffItem};
use secure_profiled::posture::{PostureItem, PostureReport, PostureStatus};
use secure_profiled::repair::{CheckHealth, RepairReport};
use secure_profiled::transaction::ActiveState;

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ColorMode {
    Auto,
    Always,
    Never,
}

impl ColorMode {
    pub(crate) fn enabled(self) -> bool {
        match self {
            ColorMode::Always => true,
            ColorMode::Never => false,
            ColorMode::Auto => {
                std::env::var_os("NO_COLOR").is_none()
                    && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
                    && std::io::stdout().is_terminal()
            }
        }
    }
}

fn subsystem_heading(subsystem: &str) -> (&'static str, &'static str) {
    match subsystem {
        "sysctl" => ("sysctl", "Kernel & Network Parameters (/proc/sys)"),
        "resolved" => ("resolved", "DNS & Name Resolution (systemd-resolved)"),
        "firewalld" => ("firewalld", "Host Firewall Policy (firewalld)"),
        "ports" => ("ports", "Listening Network Sockets (/proc/net)"),
        "selinux" => ("selinux", "Mandatory Access Control (SELinux)"),
        "firmware" => ("firmware", "Firmware & UEFI Boot Security"),
        "boot" => ("boot", "Kernel Boot & CPU Mitigations"),
        _ => ("other", "Other Controls"),
    }
}

fn score_color<'a>(score: u8, green: &'a str, yellow: &'a str, red: &'a str) -> &'a str {
    if score >= 85 {
        green
    } else if score >= 60 {
        yellow
    } else {
        red
    }
}

pub(crate) fn print_posture(report: &PostureReport, as_json: bool, use_color: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }

    let (bold, dim, green, cyan, red, yellow, reset) = if use_color {
        (
            "[1m", "[2m", "[1;32m", "[1;36m", "[1;31m", "[33m", "[0m",
        )
    } else {
        ("", "", "", "", "", "", "")
    };

    let items = &report.items;
    let summary = &report.summary;

    let profile_label = report.active_profile.as_deref().unwrap_or("<none>");
    println!(
        "{}Security Posture Report{} (active profile: {}{}{})",
        bold, reset, cyan, profile_label, reset
    );
    println!(
        "{}========================================================================{}",
        dim, reset
    );

    let mut ordered_subsystems: Vec<String> = Vec::new();
    for preferred in [
        "sysctl",
        "resolved",
        "firewalld",
        "ports",
        "selinux",
        "firmware",
        "boot",
    ] {
        if items.iter().any(|i| i.subsystem == preferred) {
            ordered_subsystems.push(preferred.to_string());
        }
    }
    for item in items {
        if !ordered_subsystems.contains(&item.subsystem) {
            ordered_subsystems.push(item.subsystem.clone());
        }
    }

    for (idx, sub) in ordered_subsystems.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        let (tag, title) = subsystem_heading(sub);
        let sub_items: Vec<&PostureItem> = items.iter().filter(|i| &i.subsystem == sub).collect();
        let sub_vuln = sub_items
            .iter()
            .filter(|i| i.status == PostureStatus::Vulnerable)
            .count();

        let count_hint = if sub_vuln > 0 {
            format!("{} ({} vulnerable){}", red, sub_vuln, reset)
        } else {
            format!("{} (ok){}", green, reset)
        };
        println!("{}▸ [{}] {}{}{}", bold, tag, title, reset, count_hint);
        println!(
            "{}  ----------------------------------------------------------------------{}",
            dim, reset
        );

        for item in sub_items {
            let (badge_color, badge_text) = match item.status {
                PostureStatus::Secured => (green, "SECURED   "),
                PostureStatus::Expected => (cyan, "EXPECTED  "),
                PostureStatus::Vulnerable => (red, "VULNERABLE"),
                PostureStatus::Unsupported => (yellow, "N/A       "),
            };
            println!(
                "  [{}{}{}] {} = '{}'{} (baseline: {}){}",
                badge_color, badge_text, reset, item.key, item.actual, dim, item.recommended, reset
            );
            if item.status != PostureStatus::Secured {
                println!("               {}-> {}{}", dim, item.detail, reset);
            }
        }
    }

    let b_str = summary
        .baseline_score
        .map(|s| format!("{}{}/100{}", score_color(s, green, yellow, red), s, reset))
        .unwrap_or_else(|| format!("{}N/A{}", dim, reset));
    let p_str = summary
        .profile_score
        .map(|s| format!("{}{}/100{}", score_color(s, green, yellow, red), s, reset))
        .unwrap_or_else(|| format!("{}N/A{}", dim, reset));
    println!(
        "{}========================================================================{}",
        dim, reset
    );
    println!(
        "{}Summary:{} {}{} secured{}, {}{} expected{} (profile trade-off), {}{} vulnerable{}",
        bold,
        reset,
        green,
        summary.secured,
        reset,
        cyan,
        summary.expected,
        reset,
        if summary.vulnerable > 0 { red } else { green },
        summary.vulnerable,
        reset
    );
    println!(
        "{}Score:{}   baseline {}, profile compliance {}",
        bold, reset, b_str, p_str
    );

    Ok(())
}

pub(crate) fn print_diff(profile: &str, raw_json: &str, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", raw_json);
        return Ok(());
    }
    let items: Vec<DiffItem> = serde_json::from_str(raw_json)?;
    if items.is_empty() {
        println!("No changes required for profile '{}'.", profile);
    } else {
        for item in items {
            let warn = item
                .shadowed_by
                .map(|f| format!(" [WARNING: shadowed by {}]", f))
                .unwrap_or_default();
            println!(
                "[{}] {}: {} -> {}{}",
                item.subsystem, item.key, item.current, item.target, warn
            );
        }
    }
    Ok(())
}

pub(crate) fn print_audit(raw_json: &str, as_json: bool, quiet: bool) -> Result<()> {
    let items: Vec<AuditItem> = serde_json::from_str(raw_json)?;
    let drift_count = items
        .iter()
        .filter(|i| i.status == AuditStatus::Drift)
        .count();
    let pass_count = items
        .iter()
        .filter(|i| i.status == AuditStatus::Pass)
        .count();

    if as_json {
        println!("{}", raw_json);
    } else if !quiet {
        for item in &items {
            let mark = match item.status {
                AuditStatus::Pass => "PASS",
                AuditStatus::Drift => "DRIFT",
                AuditStatus::Unsupported => "UNSUPPORTED",
            };
            let note = item
                .note
                .as_ref()
                .map(|n| format!(" ({})", n))
                .unwrap_or_default();
            println!(
                "[{}] [{}] {}: expected='{}', actual='{}'{}",
                mark, item.subsystem, item.key, item.expected, item.actual, note
            );
        }
        println!(
            "Audit summary: {}/{} compliant ({} drift)",
            pass_count,
            items.len(),
            drift_count
        );
    }

    if drift_count > 0 {
        std::process::exit(1);
    }
    Ok(())
}

pub(crate) fn print_completions(shell: Shell) {
    let mut cmd = Cli::command();
    let mut buf = Vec::new();
    generate(shell, &mut cmd, "secureprofilectl", &mut buf);
    let base_script = String::from_utf8_lossy(&buf);

    match shell {
        Shell::Bash => {
            // Enhance generated bash completion so subcommands taking <PROFILE> complete live profile names
            let enhanced = base_script.replace(
                "complete -F _secureprofilectl -o nosort -o bashdefault -o default secureprofilectl",
                r#"_secureprofilectl_dynamic_profiles() {
    local cur prev subcmd=""
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev=""
    if [[ ${COMP_CWORD} -gt 0 ]]; then
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    fi
    for ((i=1; i<COMP_CWORD; i++)); do
        case "${COMP_WORDS[i]}" in
            apply|diff|lint|sign|verify)
                subcmd="${COMP_WORDS[i]}"
                break
                ;;
        esac
    done
    if [[ -n "${subcmd}" && "${cur}" != -* && "${prev}" != "--private-key" && "${prev}" != "--timeout" ]]; then
        local profiles
        profiles="$(secureprofilectl list 2>/dev/null)"
        if [[ -n "${profiles}" ]]; then
            COMPREPLY=( $(compgen -W "${profiles}" -- "${cur}") )
            return 0
        fi
    fi
    _secureprofilectl "$@"
}
complete -F _secureprofilectl_dynamic_profiles -o nosort -o bashdefault -o default secureprofilectl"#,
            );
            print!("{}", enhanced);
        }
        Shell::Zsh => {
            print!("{}", base_script);
            let oscap_cmd = if cfg!(feature = "oscap") {
                " import-oscap"
            } else {
                ""
            };
            println!(
                "\n# Dynamic profile name completion helper\n\
                 _secureprofilectl_profiles() {{\n  \
                   local -a profiles\n  \
                   profiles=(${{(f)\"$(secureprofilectl list 2>/dev/null)\"}})\n  \
                   _describe 'profile' profiles\n\
                 }}\n\
                 compdef '_arguments \"1:command:(list status recovery-status repair history support-bundle doctor diff audit posture export-facts apply confirm rollback lint keygen sign verify analyze-unit{oscap_cmd} suggest-profile wizard completions)\" \"2:profile:_secureprofilectl_profiles\"' secureprofilectl",
                oscap_cmd = oscap_cmd
            );
        }
        Shell::Fish => {
            print!("{}", base_script);
            println!(
                "\n# Dynamic profile name completion for subcommands taking <PROFILE>\n\
                 for __sp_sub in apply diff lint sign verify\n  \
                   complete -c secureprofilectl -n \"__fish_seen_subcommand_from $__sp_sub\" -f -a \"(secureprofilectl list 2>/dev/null)\"\n\
                 end"
            );
        }
        _ => {
            print!("{}", base_script);
        }
    }
}

pub(crate) fn print_recovery_status(state: &ActiveState, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(state)?);
        return Ok(());
    }
    println!("Recovery & Transaction Status");
    println!("------------------------------------------------------------------------");
    println!(
        "Active profile   : {}",
        state.active_profile.as_deref().unwrap_or("<none>")
    );
    println!("Recovery required: {}", state.recovery_required);
    if let Some(ref r) = state.recovery_reason {
        println!("Recovery reason  : {}", r);
    }
    if let Some(ref p) = state.pending_transaction {
        println!(
            "Pending tx       : {} (profile: '{}', timeout: {}s)",
            p.transaction_id, p.target_profile, p.timeout_secs
        );
    }
    match &state.last_transaction {
        Some(last) => {
            println!("Last transaction :");
            println!("  TX             : {}", last.transaction_id);
            println!("  Profile        : {}", last.target_profile);
            println!("  Outcome        : {:?}", last.outcome);
            if let Some(ref reason) = last.reason {
                println!("  Reason         : {}", reason);
            }
        }
        None => {
            println!("Last transaction : <none recorded>");
        }
    }
    Ok(())
}

pub(crate) fn print_repair_report(report: &RepairReport, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    for action in &report.actions_taken {
        println!("[FIXED] {}", action);
    }
    for finding in &report.findings {
        let tag = match finding.status {
            CheckHealth::Ok => "[OK]",
            CheckHealth::Warn | CheckHealth::Missing | CheckHealth::Orphaned => "[WARN]",
            CheckHealth::Error => "[ERR]",
        };
        println!("{} {}", tag, finding.message);
    }
    if !report.suggested_actions.is_empty() {
        println!();
        println!("Suggested actions:");
        for sug in &report.suggested_actions {
            println!("  {}", sug);
        }
    }
    Ok(())
}

pub(crate) fn print_history(entries: &[AuditLogEntry], as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(entries)?);
        return Ok(());
    }
    if entries.is_empty() {
        println!("No audit history entries recorded.");
        return Ok(());
    }
    println!(
        "{:<22} {:<14} {:<12} {:<15} {:<20} {:<10} DETAIL",
        "TIMESTAMP (UTC)", "USER (UID)", "SOURCE", "ACTION", "PROFILE", "OUTCOME"
    );
    println!("--------------------------------------------------------------------------------------------------------------");
    for e in entries {
        let user_col = format!("{} ({})", e.user, e.uid);
        let detail_col = e.detail.as_deref().unwrap_or("-");
        println!(
            "{:<22} {:<14} {:<12} {:<15} {:<20} {:<10} {}",
            e.timestamp_iso, user_col, e.source, e.action, e.profile, e.outcome, detail_col
        );
    }
    Ok(())
}
