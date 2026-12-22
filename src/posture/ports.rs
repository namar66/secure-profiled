use super::{lookup_rationale, PostureItem, PostureStatus};
use crate::ports::{firewalld_service_for_port, ListeningPort};
use crate::profile::Profile;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn evaluate_listening_ports(
    listeners: &[ListeningPort],
    active_profile: Option<&Profile>,
    fw_zone: Option<&str>,
    fw_runtime_svcs: &[String],
) -> Vec<PostureItem> {
    #[derive(Default)]
    struct PortGroup {
        addrs: BTreeSet<String>,
        procs: BTreeSet<String>,
    }

    // Key: (protocol, port, is_loopback)
    let mut grouped: BTreeMap<(String, u16, bool), PortGroup> = BTreeMap::new();
    for l in listeners {
        let entry = grouped
            .entry((l.protocol.clone(), l.port, l.is_loopback))
            .or_default();
        entry.addrs.insert(l.bind_addr.clone());
        if let Some(p) = &l.process {
            entry.procs.insert(p.clone());
        }
    }

    let profile_name = active_profile.map(|p| p.meta.name.clone());
    let mut items = Vec::with_capacity(grouped.len());

    for ((proto, port, is_loopback), grp) in grouped {
        let addr_list = grp.addrs.into_iter().collect::<Vec<_>>().join(", ");
        let proc_suffix = if grp.procs.is_empty() {
            String::new()
        } else {
            format!(
                " [{}]",
                grp.procs.into_iter().collect::<Vec<_>>().join(", ")
            )
        };
        let actual = format!("listening ({}){}", addr_list, proc_suffix);
        let key = format!("{}/{}", proto, port);

        if is_loopback {
            items.push(PostureItem {
                subsystem: "ports".to_string(),
                key,
                title: format!("Local socket {}/{}", proto, port),
                status: PostureStatus::Secured,
                actual,
                recommended: "loopback-only or closed".to_string(),
                active_profile: profile_name.clone(),
                detail:
                    "Bound exclusively to loopback interface; unreachable from external networks."
                        .to_string(),
            });
            continue;
        }

        let mapped_svc = firewalld_service_for_port(&proto, port);
        if let Some(prof) = active_profile {
            let mdns_allowed_by_resolved = mapped_svc == Some("mdns")
                && matches!(
                    prof.network.resolved.multicast_dns.as_deref(),
                    Some("yes" | "resolve")
                );
            let fw_enforced_for_svc = fw_zone.is_some()
                && mapped_svc.is_some_and(|svc| fw_runtime_svcs.iter().any(|s| s == svc));
            let profile_permits_svc = mapped_svc.is_some_and(|svc| {
                prof.network.firewall.open_services.iter().any(|s| s == svc)
                    || (svc == "ssh" && prof.network.firewall.preserve_ssh)
                    || (svc == "cockpit" && prof.network.firewall.preserve_cockpit)
            });
            let allowed_by_profile_and_fw =
                mdns_allowed_by_resolved || (profile_permits_svc && fw_enforced_for_svc);
            if allowed_by_profile_and_fw {
                let svc_name = mapped_svc.unwrap_or("service");
                let rationale = lookup_rationale(prof, "ports", &key)
                    .or_else(|| lookup_rationale(prof, "firewalld", svc_name))
                    .unwrap_or_else(|| {
                        format!(
                            "Permitted by active profile '{}' and enforced in active firewalld zone '{}'.",
                            prof.meta.name,
                            fw_zone.unwrap_or("default")
                        )
                    });
                items.push(PostureItem {
                    subsystem: "ports".to_string(),
                    key,
                    title: format!("Network listener {}/{}", proto, port),
                    status: PostureStatus::Expected,
                    actual,
                    recommended: "loopback-only or closed".to_string(),
                    active_profile: profile_name.clone(),
                    detail: rationale,
                });
                continue;
            }
        }

        let fw_note = match (fw_zone, mapped_svc) {
            (Some(z @ ("drop" | "block")), Some(svc))
                if !fw_runtime_svcs.iter().any(|s| s == svc) =>
            {
                format!(
                    "Exposed on non-loopback address (blocked externally by firewalld zone '{}', but binds all interfaces).",
                    z
                )
            }
            (Some(z @ ("drop" | "block")), None) => {
                format!(
                    "Exposed on non-loopback address (blocked externally by firewalld zone '{}', consider binding to 127.0.0.1).",
                    z
                )
            }
            (Some(z), _) => {
                format!(
                    "Exposed on non-loopback address while firewalld default zone is '{}'.",
                    z
                )
            }
            (None, _) => {
                "Exposed on non-loopback address with no active firewalld filtering detected."
                    .to_string()
            }
        };

        items.push(PostureItem {
            subsystem: "ports".to_string(),
            key,
            title: format!("Network listener {}/{}", proto, port),
            status: PostureStatus::Vulnerable,
            actual,
            recommended: "loopback-only or closed".to_string(),
            active_profile: profile_name.clone(),
            detail: fw_note,
        });
    }

    items
}
