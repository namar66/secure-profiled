use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ListeningPort {
    pub protocol: String,
    pub port: u16,
    pub bind_addr: String,
    pub is_loopback: bool,
    pub process: Option<String>,
}

pub(crate) fn firewalld_service_for_port(protocol: &str, port: u16) -> Option<&'static str> {
    match (protocol, port) {
        ("tcp", 22) => Some("ssh"),
        ("tcp", 53) | ("udp", 53) => Some("dns"),
        ("udp", 67) | ("udp", 68) => Some("dhcp"),
        ("tcp", 80) => Some("http"),
        ("tcp", 443) => Some("https"),
        ("tcp", 631) | ("udp", 631) => Some("ipp"),
        ("tcp", 1716) | ("udp", 1716) => Some("kdeconnect"),
        ("udp", 5353) => Some("mdns"),
        ("tcp", 9090) => Some("cockpit"),
        ("tcp", 27036) | ("udp", 27036) | ("udp", 27031) => Some("steam-streaming"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::firewalld_service_for_port;

    #[test]
    fn posture_mapping_keeps_existing_service_coverage() {
        for (protocol, port, expected) in [
            ("tcp", 22, Some("ssh")),
            ("tcp", 53, Some("dns")),
            ("udp", 53, Some("dns")),
            ("udp", 67, Some("dhcp")),
            ("udp", 68, Some("dhcp")),
            ("tcp", 80, Some("http")),
            ("tcp", 443, Some("https")),
            ("tcp", 631, Some("ipp")),
            ("udp", 631, Some("ipp")),
            ("tcp", 1716, Some("kdeconnect")),
            ("udp", 1716, Some("kdeconnect")),
            ("udp", 5353, Some("mdns")),
            ("tcp", 9090, Some("cockpit")),
            ("tcp", 27036, Some("steam-streaming")),
            ("udp", 27036, Some("steam-streaming")),
            ("udp", 27031, Some("steam-streaming")),
            ("tcp", 8080, None),
            ("tcp", 5432, None),
            ("tcp", 3306, None),
        ] {
            assert_eq!(firewalld_service_for_port(protocol, port), expected);
        }
    }
}
