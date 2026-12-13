use serde::Serialize;

#[derive(Serialize, Debug, PartialEq)]
pub struct Route {
    pub local_default: bool,
    pub tailscale_override: bool,
    pub default_servers: Vec<String>,
    pub message: String,
}

pub fn parse(text: &str) -> Route {
    let general = text
        .split("DNS configuration (for scoped queries)")
        .next()
        .unwrap_or(text);
    let mut servers = Vec::new();
    for block in general.split("resolver #").skip(1) {
        // Per-domain supplemental resolvers are not global defaults.
        if block.lines().any(|l| l.trim_start().starts_with("domain ")) {
            continue;
        }
        for line in block
            .lines()
            .filter(|l| l.trim_start().starts_with("nameserver["))
        {
            if let Some((_, ip)) = line.split_once(" : ") {
                let ip = ip.trim().to_owned();
                if !servers.contains(&ip) {
                    servers.push(ip);
                }
            }
        }
    }
    let tailscale = servers
        .iter()
        .any(|s| s == "100.100.100.100" || s == "fd7a:115c:a1e0::53");
    let local = !servers.is_empty() && servers.iter().all(|s| s == "127.0.0.1" || s == "::1");
    Route { local_default: local, tailscale_override: tailscale, default_servers: servers,
        message: if tailscale { "Tailscale gère le DNS général. Décoche Use Tailscale DNS settings pour utiliser les DNS du Mac ; les noms privés MagicDNS peuvent alors nécessiter une autre configuration." }
        else if local { "Les résolveurs généraux annoncés par macOS sont locaux. Les applications avec un DNS propre et les routes par domaine restent à vérifier." }
        else { "macOS n’annonce pas uniquement le résolveur local comme DNS général. Le DoH local peut être choisi directement dans les applications compatibles." }.into() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tailscale_general_beats_local_scoped() {
        let text = "DNS configuration\nresolver #1\n nameserver[0] : 100.100.100.100\n flags : Supplemental\nresolver #2\n domain : private.ts.net.\n nameserver[0] : 100.100.100.100\nDNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : 127.0.0.1\n";
        let r = parse(text);
        assert!(r.tailscale_override);
        assert!(!r.local_default);
    }
    #[test]
    fn private_dns_does_not_disprove_local_default() {
        let r = parse("DNS configuration\nresolver #1\n nameserver[0] : 127.0.0.1\n nameserver[1] : ::1\nresolver #2\n domain : private.ts.net.\n nameserver[0] : 100.100.100.100\n");
        assert!(r.local_default);
        assert!(!r.tailscale_override);
    }
}
