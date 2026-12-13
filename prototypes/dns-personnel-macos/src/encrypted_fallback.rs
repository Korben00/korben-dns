//! Opt-in encrypted forwarding, used only on a network measured as answering
//! every port 53 exchange itself. Unbound keeps validating DNSSEC, filtering
//! and serving private names locally: the chosen resolver sees the queries,
//! but cannot forge a signed answer. No authority accepts DNS over TLS
//! (measured on root, TLD and large domain servers), so a resolver is needed.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub label: String,
    pub tls_name: String,
    pub addresses: Vec<IpAddr>,
    #[serde(default = "dot_port")]
    pub port: u16,
    /// Operator's country (ISO 3166 code, or EU); empty for a personal server.
    #[serde(default)]
    pub country: String,
    /// The resolver passes part of the user's address to websites' DNS servers
    /// (EDNS Client Subnet), as documented by its operator; false when unknown.
    #[serde(default)]
    pub client_subnet: bool,
}

fn dot_port() -> u16 {
    853
}

/// Unfiltered variants only: blocking stays the user's own rules.
pub fn presets() -> Vec<Upstream> {
    let preset = |label: &str, country: &str, client_subnet: bool, tls_name: &str, addresses: &[&str]| Upstream {
        label: label.into(),
        tls_name: tls_name.into(),
        addresses: addresses.iter().map(|ip| ip.parse().expect("preset address")).collect(),
        port: 853,
        country: country.into(),
        client_subnet,
    };
    vec![
        preset("Quad9", "CH", false, "dns10.quad9.net", &["9.9.9.10", "149.112.112.10"]),
        preset("DNS4EU", "EU", false, "unfiltered.joindns4.eu", &["86.54.11.100", "86.54.11.200"]),
        preset("Cloudflare", "US", false, "cloudflare-dns.com", &["1.1.1.1", "1.0.0.1"]),
        preset("Google", "US", true, "dns.google", &["8.8.8.8", "8.8.4.4"]),
    ]
}

/// Characters that render as nothing or reorder the text: two labels could
/// look identical in the menu while naming different servers.
fn is_invisible_format(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{feff}')
}

/// Addresses that can never be a remote resolver. Private ranges stay allowed:
/// a resolver may live on a home or Tailscale network.
fn is_unusable_address(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_loopback() || v4.is_multicast() || v4.is_broadcast() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || v6.segments()[0] & 0xffc0 == 0xfe80,
    }
}

impl Upstream {
    pub fn validate(mut self) -> crate::Result<Self> {
        self.label = self.label.trim().to_owned();
        let name = self.tls_name.trim().to_ascii_lowercase();
        self.tls_name = name.strip_suffix('.').unwrap_or(&name).to_owned();
        let label_ok = |l: &str| {
            !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        // An all-digit last label would make `1.1.1.1` pass as a name, and the
        // TLS certificate check must be against a name, not an address.
        let numeric_tld = |name: &str| name.rsplit('.').next().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
        if self.tls_name.len() > 253 || !self.tls_name.contains('.') || !self.tls_name.split('.').all(label_ok)
            || numeric_tld(&self.tls_name)
        {
            return Err("Indiquez le nom TLS du résolveur, par exemple dns.exemple.org.".into());
        }
        if self.label.is_empty() || self.label.chars().count() > 40
            || self.label.chars().any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err("Le nom affiché fait de 1 à 40 caractères.".into());
        }
        // `::ffff:127.0.0.1` is loopback, and a duplicate of `127.0.0.1`, only once mapped back.
        for ip in &mut self.addresses {
            *ip = ip.to_canonical();
        }
        let mut seen = BTreeSet::new();
        if self.addresses.is_empty() || self.addresses.len() > 4
            || self.addresses.iter().any(|ip| is_unusable_address(ip) || !seen.insert(*ip))
        {
            return Err("Indiquez de une à quatre adresses IP distinctes, sans localhost.".into());
        }
        if self.port == 0 || self.port == 53 {
            return Err("Indiquez un port DoT valide (853 par défaut).".into());
        }
        if !self.country.is_empty() && (self.country.len() != 2 || !self.country.bytes().all(|b| b.is_ascii_uppercase())) {
            return Err("Pays du résolveur invalide.".into());
        }
        Ok(self)
    }

    /// `unbound-control` arguments that forward every name over TLS.
    pub fn forward_add(&self) -> Vec<String> {
        let mut args = vec!["forward_add".to_owned(), "+t".to_owned(), ".".to_owned()];
        args.extend(self.addresses.iter().map(|ip| format!("{ip}@{}#{}", self.port, self.tls_name)));
        args
    }

    /// The same forward in the configuration file, so that reloads and engine
    /// restarts keep it.
    pub fn config_block(&self) -> String {
        let mut text = String::from("forward-zone:\n    name: \".\"\n    forward-tls-upstream: yes\n");
        for ip in &self.addresses {
            text.push_str(&format!("    forward-addr: {ip}@{}#{}\n", self.port, self.tls_name));
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn custom() -> Upstream {
        Upstream { label: "Maison".into(), tls_name: "dns.example.org".into(),
            addresses: vec!["192.0.2.10".parse().unwrap(), "2001:db8::10".parse().unwrap()], port: 853,
            country: String::new(), client_subnet: false }
    }

    #[test]
    fn presets_are_valid_unfiltered_dot_resolvers() {
        let presets = presets();
        assert_eq!(presets.iter().map(|p| p.label.as_str()).collect::<Vec<_>>(),
            ["Quad9", "DNS4EU", "Cloudflare", "Google"]);
        assert_eq!(presets.iter().map(|p| p.country.as_str()).collect::<Vec<_>>(), ["CH", "EU", "US", "US"]);
        // Only Google documents sending part of the client's address (EDNS Client Subnet).
        assert_eq!(presets.iter().map(|p| p.client_subnet).collect::<Vec<_>>(), [false, false, false, true]);
        let mut labels = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for preset in presets {
            assert_eq!(preset.clone().validate().unwrap(), preset);
            assert_eq!(preset.port, 853);
            assert!(labels.insert(preset.label.clone()), "label shared: {}", preset.label);
            for ip in &preset.addresses {
                assert!(addresses.insert(*ip), "address shared between presets: {ip}");
            }
        }
    }

    #[test]
    fn client_subnet_defaults_to_false_and_survives_a_round_trip() {
        // Preferences saved before the field existed must still load.
        let stored = r#"{"label":"Maison","tls_name":"dns.example.org","addresses":["192.0.2.10"]}"#;
        let old: Upstream = serde_json::from_str(stored).unwrap();
        assert!(!old.client_subnet);
        assert_eq!(old.port, 853);
        let flagged = Upstream { client_subnet: true, ..custom() };
        let json = serde_json::to_string(&flagged).unwrap();
        assert!(json.contains(r#""client_subnet":true"#), "{json}");
        assert_eq!(serde_json::from_str::<Upstream>(&json).unwrap(), flagged);
        // Validation neither sets nor clears it: a personal server stays false.
        assert!(!custom().validate().unwrap().client_subnet);
        assert!(flagged.validate().unwrap().client_subnet);
    }

    #[test]
    fn forward_arguments_and_configuration_name_every_address() {
        let upstream = custom();
        assert_eq!(upstream.forward_add(), ["forward_add", "+t", ".",
            "192.0.2.10@853#dns.example.org", "2001:db8::10@853#dns.example.org"]);
        assert_eq!(upstream.config_block(), "forward-zone:\n    name: \".\"\n    forward-tls-upstream: yes\n    forward-addr: 192.0.2.10@853#dns.example.org\n    forward-addr: 2001:db8::10@853#dns.example.org\n");
    }

    #[test]
    fn validation_normalises_and_refuses_unusable_servers() {
        let mut spaced = custom();
        spaced.tls_name = " DNS.Example.org. ".into();
        spaced.label = "  Maison  ".into();
        spaced.addresses = addresses(&["::ffff:192.0.2.10", "2001:db8::10"]);
        let validated = spaced.validate().unwrap();
        assert_eq!(validated.tls_name, "dns.example.org");
        assert_eq!(validated.label, "Maison");
        assert_eq!(validated.addresses, addresses(&["192.0.2.10", "2001:db8::10"]));
        // Preferences::load validates a stored value again: it must be stable.
        assert_eq!(validated.clone().validate().unwrap(), validated);
        type MutateUpstream = Box<dyn Fn(&mut Upstream)>;
        let cases: Vec<MutateUpstream> = vec![
            Box::new(|u| u.tls_name = "localhost".into()),
            Box::new(|u| u.tls_name = "dns example.org".into()),
            Box::new(|u| u.tls_name = "dns.example.org\"\nforward-zone:".into()),
            Box::new(|u| u.addresses.clear()),
            Box::new(|u| u.addresses = vec!["127.0.0.1".parse().unwrap()]),
            Box::new(|u| u.addresses = vec!["::1".parse().unwrap()]),
            Box::new(|u| u.addresses = vec!["0.0.0.0".parse().unwrap()]),
            Box::new(|u| u.addresses = vec!["224.0.0.1".parse().unwrap()]),
            Box::new(|u| u.addresses = vec!["192.0.2.10".parse().unwrap(); 2]),
            Box::new(|u| u.addresses = (1..=5).map(|i| format!("192.0.2.{i}").parse().unwrap()).collect()),
            Box::new(|u| u.port = 0),
            Box::new(|u| u.port = 53),
            Box::new(|u| u.label = String::new()),
            Box::new(|u| u.label = "x".repeat(41)),
            Box::new(|u| u.label = "a\nb".into()),
            Box::new(|u| u.country = "ch".into()),
            Box::new(|u| u.country = "CHE".into()),
        ];
        for (index, change) in cases.iter().enumerate() {
            let mut upstream = custom();
            change(&mut upstream);
            assert!(upstream.validate().is_err(), "case {index}");
        }
    }

    fn validated(change: impl FnOnce(&mut Upstream)) -> crate::Result<Upstream> {
        let mut upstream = custom();
        change(&mut upstream);
        upstream.validate()
    }

    fn addresses(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    #[test]
    fn validation_refuses_addresses_no_remote_resolver_can_have() {
        for ip in ["255.255.255.255", "169.254.1.1", "169.254.0.0", "fe80::1", "febf::1",
            "::ffff:127.0.0.1", "::ffff:0.0.0.0", "::ffff:255.255.255.255", "::ffff:169.254.1.1",
            "::ffff:224.0.0.1", "ff02::1", "::"]
        {
            let result = validated(|u| u.addresses = addresses(&[ip]));
            assert_eq!(result.unwrap_err(), "Indiquez de une à quatre adresses IP distinctes, sans localhost.", "{ip}");
        }
        // One bad address spoils a list of good ones.
        assert!(validated(|u| u.addresses = addresses(&["192.0.2.10", "::ffff:127.0.0.1"])).is_err());
    }

    #[test]
    fn validation_canonicalises_mapped_addresses_before_counting_duplicates() {
        assert!(validated(|u| u.addresses = addresses(&["192.0.2.10", "::ffff:192.0.2.10"])).is_err());
        let mapped = validated(|u| u.addresses = addresses(&["::ffff:192.0.2.10"])).unwrap();
        assert_eq!(mapped.addresses, addresses(&["192.0.2.10"]));
        assert_eq!(mapped.forward_add()[3], "192.0.2.10@853#dns.example.org");
    }

    #[test]
    fn validation_accepts_private_resolvers_on_a_home_or_tailscale_network() {
        for ip in ["10.0.0.53", "192.168.1.1", "100.100.1.1", "fd00::53", "fec0::1"] {
            assert!(validated(|u| u.addresses = addresses(&[ip])).is_ok(), "{ip}");
        }
    }

    #[test]
    fn validation_refuses_malformed_tls_names() {
        let long_label = format!("{}.example.org", "a".repeat(64));
        let name_of = |last: usize| format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(last));
        assert_eq!(name_of(62).len(), 254);
        for name in ["-dns.example.org", "dns-.example.org", "a..b", "dns.example.org..", ".dns.example.org",
            "1.1.1.1", "dns.example.123", "9.9.9.9.", "::1", long_label.as_str(), name_of(62).as_str()]
        {
            let result = validated(|u| u.tls_name = name.into());
            assert_eq!(result.unwrap_err(), "Indiquez le nom TLS du résolveur, par exemple dns.exemple.org.", "{name}");
        }
    }

    #[test]
    fn validation_keeps_names_at_the_dns_limits_and_with_digits() {
        let boundary = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!(boundary.len(), 253);
        for name in [boundary.as_str(), "dns.example.org.", "dns64.example.org", "1dns.example.org", "dns.example.x1"] {
            assert!(validated(|u| u.tls_name = name.into()).is_ok(), "{name}");
        }
        assert_eq!(validated(|u| u.tls_name = "dns.example.org.".into()).unwrap().tls_name, "dns.example.org");
    }

    #[test]
    fn validation_refuses_invisible_characters_in_the_label() {
        // None of these is White_Space, so trimming cannot hide them at the edges.
        let invisible = ['\u{ad}', '\u{61c}', '\u{180e}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{200e}', '\u{200f}',
            '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2060}', '\u{2061}', '\u{2062}',
            '\u{2063}', '\u{2064}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{206a}', '\u{206f}',
            '\u{feff}'];
        for c in invisible {
            for label in [format!("Ma{c}ison"), format!("{c}Maison"), format!("Maison{c}")] {
                assert!(validated(|u| u.label = label.clone()).is_err(), "U+{:04X} in {label:?}", c as u32);
            }
        }
        for c in ['\t', '\u{7f}', '\u{85}'] {
            assert!(validated(|u| u.label = format!("Ma{c}ison")).is_err(), "U+{:04X}", c as u32);
        }
        for label in ["Résolveur à moi", "Maison 2", "DNS-perso"] {
            assert!(validated(|u| u.label = label.into()).is_ok(), "{label}");
        }
        assert_eq!(validated(|u| u.label = "  Maison  ".into()).unwrap().label, "Maison");
    }
}
