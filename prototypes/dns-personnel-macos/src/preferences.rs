use crate::{atomic_write, now, read_bounded, root, Paths, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub host: String,
    pub ip: IpAddr,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    pub suffix: String,
    pub records: Vec<Record>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    pub enabled: bool,
    pub share_lan: bool,
    pub manage_system_dns: bool,
    pub activity_until: u64,
    pub zones: Vec<Zone>,
    pub filtering: crate::filtering::Settings,
    /// None: on an intercepting network the Mac uses the network's DNS.
    /// Left out of the file when unset, so older builds (which refuse unknown
    /// keys) keep reading what this one saves.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_fallback: Option<crate::encrypted_fallback::Upstream>,
    /// Explicitly use the chosen TLS resolver even while direct recursion works.
    /// Automatic remains the default and keeps old saved files compatible.
    #[serde(skip_serializing_if = "is_false")]
    pub encrypted_fallback_always: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay: Option<crate::relay::Selection>,
}
fn is_false(value: &bool) -> bool { !*value }
impl Default for Preferences {
    fn default() -> Self {
        Self {
            enabled: true,
            share_lan: false,
            manage_system_dns: true,
            activity_until: 0,
            zones: Vec::new(),
            filtering: Default::default(),
            encrypted_fallback: None,
            encrypted_fallback_always: false,
            relay: None,
        }
    }
}
impl Preferences {
    pub fn logging(&self) -> bool {
        self.activity_until > now()
    }
    /// Full validation for a configuration change: syntax, limits, reserved
    /// names, and no collision with a public extension of the verified root
    /// when one is available.
    pub fn validate(self, paths: &Paths) -> Result<Self> {
        let published = published_root(paths);
        let value = self.validate_syntax()?;
        if let Some(zone) = value
            .zones
            .iter()
            .find(|z| delegated(&published, &z.suffix))
        {
            return Err(format!(
                ".{} est une extension publique et ne peut pas être remplacée ici.",
                zone.suffix
            ));
        }
        Ok(value)
    }
    /// Zones safe to render into the engine configuration: syntactically
    /// valid and not delegated in the verified root. A zone accepted before
    /// the root was available is skipped here instead of failing the engine
    /// start, so a stored configuration can never hijack a public extension
    /// nor leave the resolver in a restart loop.
    pub fn renderable_zones(&self, paths: &Paths) -> Vec<&Zone> {
        let published = published_root(paths);
        self.zones
            .iter()
            .filter(|z| !delegated(&published, &z.suffix))
            .collect()
    }
    /// Syntax and limits only; no file access.
    pub fn validate_syntax(mut self) -> Result<Self> {
        if let Some(relay) = &self.relay { relay.validate()?; }
        self.filtering = self.filtering.validate()?;
        if let Some(upstream) = self.encrypted_fallback.take() {
            self.encrypted_fallback = Some(upstream.validate()?);
        }
        if self.encrypted_fallback_always && self.encrypted_fallback.is_none() {
            return Err("Choisissez un résolveur chiffré avant d’activer son utilisation permanente.".into());
        }
        if self.zones.len() > 24 {
            return Err("24 extensions privées au maximum.".into());
        }
        if self.activity_until > now() + 300 {
            return Err("Le diagnostic conserve au maximum cinq minutes d’activité.".into());
        }
        let mut suffixes = BTreeSet::new();
        let mut total = 0;
        for zone in &mut self.zones {
            zone.suffix = zone.suffix.trim().trim_matches('.').to_ascii_lowercase();
            if !label(&zone.suffix)
                || [
                    "local",
                    "localhost",
                    "onion",
                    "alt",
                    "arpa",
                    "invalid",
                    "test",
                    "example",
                    "com",
                    "net",
                    "org",
                    "fr",
                ]
                .contains(&zone.suffix.as_str())
            {
                return Err("Choisissez une extension privée distincte des extensions publiques et des noms réservés comme .local.".into());
            }
            if !suffixes.insert(zone.suffix.clone()) {
                return Err("Extension privée en double.".into());
            }
            let mut records = BTreeSet::new();
            for rr in &mut zone.records {
                total += 1;
                rr.host = rr.host.trim().trim_end_matches('.').to_ascii_lowercase();
                if rr.host != "@" && (rr.host.len() > 180 || !rr.host.split('.').all(label)) {
                    return Err("Nom de service invalide : utilise nas, photos ou @ pour l’extension elle-même.".into());
                }
                if rr.ip.is_unspecified()
                    || rr.ip.is_multicast()
                    || rr.ip == IpAddr::V4(Ipv4Addr::BROADCAST)
                {
                    return Err("Adresse IP de service invalide.".into());
                }
                if !records.insert((rr.host.clone(), rr.ip)) {
                    return Err("Enregistrement privé en double.".into());
                }
            }
        }
        if total > 256 {
            return Err("256 enregistrements privés au maximum.".into());
        }
        Ok(self)
    }
}
fn published_root(paths: &Paths) -> String {
    root::load(paths)
        .ok()
        .and_then(|r| std::fs::read_to_string(r.zone).ok())
        .unwrap_or_default()
}
/// Whether the verified root delegates `suffix` as a public extension.
fn delegated(published: &str, suffix: &str) -> bool {
    let apex = format!("{suffix}.");
    published.lines().any(|l| {
        let f: Vec<_> = l.split_whitespace().collect();
        f.len() > 3 && f[0].eq_ignore_ascii_case(&apex) && f[3] == "NS"
    })
}
fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
pub fn load(paths: &Paths) -> Result<Preferences> {
    let p = paths.state.join("preferences.json");
    if !p.exists() {
        return Ok(Preferences::default());
    }
    let mut json: serde_json::Value =
        serde_json::from_slice(&read_bounded(&p, 65536)?).map_err(|e| e.to_string())?;
    // The fallback reaches Unbound's configuration and control commands, and
    // a malformed stored copy (bad address, wrong type, unknown key, failed
    // validation) must not stop the engine: it is set aside before the strict
    // parse and ignored, as if no fallback had been chosen. Nothing else is
    // lenient here: every other field is parsed strictly and none is
    // validated, and a value sent through IPC keeps the strict parser too.
    let stored_fallback = json
        .as_object_mut()
        .and_then(|o| o.remove("encrypted_fallback"));
    let mut value: Preferences = serde_json::from_value(json).map_err(|e| e.to_string())?;
    value.encrypted_fallback = stored_fallback
        .and_then(|v| serde_json::from_value::<crate::encrypted_fallback::Upstream>(v).ok())
        .and_then(|u| u.validate().ok());
    // A malformed stored provider has always been ignored for safe startup.
    // Its dependent manual flag must not turn that recovery into a boot loop.
    if value.encrypted_fallback.is_none() { value.encrypted_fallback_always = false; }
    Ok(value)
}
pub fn save(paths: &Paths, value: Preferences) -> Result<Preferences> {
    let v = value.validate(paths)?;
    let bytes = serde_json::to_vec_pretty(&v).map_err(|e| e.to_string())?;
    // IPC bounds the compact input, but pretty JSON can be larger. Never save
    // a file that the bounded loader would refuse on the next heartbeat.
    if bytes.len() > 65536 {
        return Err("FILTER_SETTINGS_SIZE".into());
    }
    atomic_write(&paths.state.join("preferences.json"), &bytes)?;
    Ok(v)
}
pub fn managed(paths: &Paths) -> bool {
    crate::service::is_system(paths) || paths.state.join("managed").exists()
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Lan {
    pub interface: String,
    pub address: Ipv4Addr,
    pub network: String,
}
pub fn lan_network(ip: Ipv4Addr, mask: Ipv4Addr) -> Option<String> {
    let bits = u32::from(mask);
    let prefix = bits.leading_ones();
    if prefix == 0 || bits != u32::MAX.checked_shl(32 - prefix).unwrap_or(0) {
        return None;
    }
    let network = u32::from(ip) & bits;
    let end = network | !bits;
    if !ip.is_private()
        || !Ipv4Addr::from(network).is_private()
        || !Ipv4Addr::from(end).is_private()
    {
        return None;
    }
    Some(format!("{}/{prefix}", Ipv4Addr::from(network)))
}
#[cfg(target_os = "macos")]
pub fn lan() -> Vec<Lan> {
    let mut out = Vec::new();
    unsafe {
        let mut list = std::ptr::null_mut();
        if libc::getifaddrs(&mut list) != 0 {
            return out;
        }
        let mut item = list;
        while !item.is_null() {
            let i = &*item;
            if !i.ifa_addr.is_null()
                && !i.ifa_netmask.is_null()
                && (*i.ifa_addr).sa_family as i32 == libc::AF_INET
            {
                let name = std::ffi::CStr::from_ptr(i.ifa_name).to_string_lossy();
                let flags = i.ifa_flags as i32;
                if name.starts_with("en")
                    && name[2..].bytes().all(|b| b.is_ascii_digit())
                    && flags & libc::IFF_UP != 0
                    && flags & libc::IFF_LOOPBACK == 0
                    && flags & libc::IFF_POINTOPOINT == 0
                {
                    let addr = &*(i.ifa_addr as *const libc::sockaddr_in);
                    let mask = &*(i.ifa_netmask as *const libc::sockaddr_in);
                    let ip = Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
                    let netmask = Ipv4Addr::from(mask.sin_addr.s_addr.to_ne_bytes());
                    if let Some(network) = lan_network(ip, netmask) {
                        out.push(Lan {
                            interface: name.into_owned(),
                            address: ip,
                            network,
                        });
                    }
                }
            }
            item = i.ifa_next;
        }
        libc::freeifaddrs(list);
    }
    out.sort_by_key(|i| i.address);
    out.dedup_by_key(|i| i.address);
    out.truncate(8);
    out
}
#[cfg(not(target_os = "macos"))]
pub fn lan() -> Vec<Lan> {
    crate::os::lan()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oversized_pretty_settings_never_replace_readable_preferences() {
        let folder = std::env::temp_dir().join(format!("dns-large-prefs-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let paths = Paths {
            project: folder.clone(),
            state: folder.clone(),
        };
        save(&paths, Preferences::default()).unwrap();
        let before = std::fs::read(folder.join("preferences.json")).unwrap();
        let mut value = Preferences::default();
        value.filtering.allow = (0..512)
            .map(|i| format!("{}.{}.{}.example.org", "a".repeat(63), "b".repeat(63), i))
            .collect();
        assert_eq!(save(&paths, value).unwrap_err(), "FILTER_SETTINGS_SIZE");
        assert_eq!(
            std::fs::read(folder.join("preferences.json")).unwrap(),
            before
        );
        assert!(load(&paths).is_ok());
        let _ = std::fs::remove_dir_all(folder);
    }
    #[test]
    fn lan_excludes_public_tailscale_and_overbroad_masks() {
        assert_eq!(
            lan_network(
                "192.168.1.4".parse().unwrap(),
                "255.255.255.0".parse().unwrap()
            )
            .unwrap(),
            "192.168.1.0/24"
        );
        for (ip, mask) in [
            ("100.101.1.2", "255.255.255.0"),
            ("8.8.8.8", "255.255.255.0"),
            ("10.1.1.1", "128.0.0.0"),
            ("192.168.1.1", "255.0.255.0"),
        ] {
            assert!(lan_network(ip.parse().unwrap(), mask.parse().unwrap()).is_none());
        }
    }
    #[test]
    fn private_zones_reject_injection_and_public_overrides() {
        let paths = Paths {
            project: "/unused".into(),
            state: "/unused".into(),
        };
        for suffix in ["com", "local", "foo\nserver:", "*.private-test", "bad zone"] {
            let p = Preferences {
                zones: vec![Zone {
                    suffix: suffix.into(),
                    records: vec![],
                }],
                ..Default::default()
            };
            assert!(p.validate(&paths).is_err());
        }
        let p = Preferences {
            zones: vec![Zone {
                suffix: ".private-test".into(),
                records: vec![Record {
                    host: "nas".into(),
                    ip: "192.168.1.5".parse().unwrap(),
                }],
            }],
            ..Default::default()
        };
        assert_eq!(p.validate(&paths).unwrap().zones[0].suffix, "private-test");
    }
    #[test]
    fn zones_colliding_with_the_verified_root_are_refused_and_never_rendered() {
        let root = "de.\t172800\tIN\tNS\ta.nic.de.\nDE.\t172800\tIN\tDS\t1 8 2 abcd\n";
        assert!(delegated(root, "de"));
        assert!(delegated(root, "DE"));
        assert!(!delegated(root, "private-test"));
        assert!(!delegated("", "de"));
        // A stored configuration accepted before the root arrived must not
        // fail the engine start: the colliding zone is skipped at render time.
        let folder =
            std::env::temp_dir().join(format!("dns-prefs-{}-{}", std::process::id(), now()));
        std::fs::create_dir_all(folder.join("roots/abc")).unwrap();
        let paths = Paths {
            project: folder.clone(),
            state: folder.clone(),
        };
        let p = Preferences {
            zones: vec![
                Zone {
                    suffix: "de".into(),
                    records: vec![],
                },
                Zone {
                    suffix: "private-test".into(),
                    records: vec![],
                },
            ],
            ..Default::default()
        };
        // No verified root yet: syntax is fine and nothing is delegated.
        let saved = p.clone().validate(&paths).unwrap();
        assert_eq!(saved.renderable_zones(&paths).len(), 2);
        let _ = std::fs::remove_dir_all(folder);
        assert_eq!(
            Preferences {
                zones: vec![Zone {
                    suffix: "de".into(),
                    records: vec![]
                }],
                ..Default::default()
            }
            .zones
            .iter()
            .filter(|z| !delegated(root, &z.suffix))
            .count(),
            0
        );
    }
    #[test]
    fn encrypted_fallback_is_off_by_default_and_validated() {
        let old: Preferences = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
        assert_eq!(old.encrypted_fallback, None);
        let mut chosen = Preferences {
            encrypted_fallback: Some(crate::encrypted_fallback::presets().remove(0)),
            ..Default::default()
        };
        let json = serde_json::to_string(&chosen).unwrap();
        assert_eq!(serde_json::from_str::<Preferences>(&json).unwrap(), chosen);
        assert!(chosen.clone().validate_syntax().is_ok());
        chosen
            .encrypted_fallback
            .as_mut()
            .unwrap()
            .addresses
            .clear();
        assert!(chosen.validate_syntax().is_err());
    }
    #[test]
    fn preferences_without_a_fallback_stay_readable_by_older_builds() {
        // Older builds reject unknown keys: a null written here would make
        // them refuse every saved file.
        let none = serde_json::to_value(Preferences::default()).unwrap();
        assert!(!none.as_object().unwrap().contains_key("encrypted_fallback"));
        assert!(!none.as_object().unwrap().contains_key("encrypted_fallback_always"));
        let chosen = Preferences {
            encrypted_fallback: Some(crate::encrypted_fallback::presets().remove(0)),
            ..Default::default()
        };
        let some = serde_json::to_value(&chosen).unwrap();
        assert!(some.as_object().unwrap().contains_key("encrypted_fallback"));
        assert!(!some.as_object().unwrap().contains_key("encrypted_fallback_always"));
    }
    #[test]
    fn manual_encrypted_routing_requires_a_provider_and_round_trips() {
        let old: Preferences = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
        assert!(!old.encrypted_fallback_always);
        let mut manual = Preferences { encrypted_fallback_always: true, ..old };
        assert!(manual.clone().validate_syntax().is_err());
        manual.encrypted_fallback = Some(crate::encrypted_fallback::presets().remove(0));
        assert!(manual.clone().validate_syntax().is_ok());
        let json = serde_json::to_string(&manual).unwrap();
        assert_eq!(serde_json::from_str::<Preferences>(&json).unwrap(), manual);
        assert!(load_stored("manual-routing", &json).unwrap().encrypted_fallback_always);
        let bad = load_stored("manual-bad-provider",
            r#"{"encrypted_fallback_always":true,"encrypted_fallback":7}"#).unwrap();
        assert_eq!(bad.encrypted_fallback, None);
        assert!(!bad.encrypted_fallback_always, "a corrupt provider cannot force a boot loop");
        assert!(serde_json::from_str::<Preferences>(r#"{"encrypted_fallback_always":"yes"}"#).is_err());
    }
    #[test]
    fn a_bad_fallback_typed_by_the_user_is_still_refused() {
        // Only the stored copy is tolerated: IPC input keeps the strict parser.
        for bad in [
            r#"{"encrypted_fallback":{"label":"X","tls_name":"dns.example.net","addresses":["nope"],"port":853,"country":""}}"#,
            r#"{"encrypted_fallback":7}"#,
            r#"{"encrypted_fallback":{"label":"X","tls_name":"dns.example.net","addresses":["9.9.9.9"],"extra":1}}"#,
        ] {
            assert!(serde_json::from_str::<Preferences>(bad).is_err(), "{bad}");
        }
    }
    /// Writes `json` as the stored preferences of a throwaway state folder,
    /// loads it, and removes the folder.
    fn load_stored(tag: &str, json: &str) -> Result<Preferences> {
        let folder =
            std::env::temp_dir().join(format!("dns-prefs-{tag}-{}-{}", std::process::id(), now()));
        std::fs::create_dir_all(&folder).unwrap();
        let paths = Paths {
            project: folder.clone(),
            state: folder.clone(),
        };
        std::fs::write(folder.join("preferences.json"), json).unwrap();
        let loaded = load(&paths);
        let _ = std::fs::remove_dir_all(folder);
        loaded
    }
    #[test]
    fn an_invalid_stored_fallback_is_ignored_on_load() {
        let loaded = load_stored(
            "fallback-invalid",
            r#"{"enabled":true,"encrypted_fallback":{"label":"X","tls_name":"dns.example.net","addresses":[],"port":853,"country":""}}"#,
        )
        .unwrap();
        assert_eq!(loaded.encrypted_fallback, None);
        assert!(loaded.enabled);
    }
    #[test]
    fn a_malformed_stored_fallback_is_ignored_and_never_stops_the_engine() {
        for (index, fallback) in [
            // An address that is not an address.
            r#"{"label":"X","tls_name":"dns.example.net","addresses":["nope"],"port":853,"country":""}"#,
            // Wrong types.
            r#"7"#,
            r#""dns.example.net""#,
            r#"{"label":"X","tls_name":"dns.example.net","addresses":"9.9.9.9","port":853,"country":""}"#,
            r#"{"label":"X","tls_name":"dns.example.net","addresses":["9.9.9.9"],"port":"853","country":""}"#,
            // Unknown key, and a missing required one.
            r#"{"label":"X","tls_name":"dns.example.net","addresses":["9.9.9.9"],"port":853,"country":"","extra":1}"#,
            r#"{"tls_name":"dns.example.net","addresses":["9.9.9.9"]}"#,
        ]
        .into_iter()
        .enumerate()
        {
            let json = format!(r#"{{"enabled":true,"share_lan":true,"encrypted_fallback":{fallback}}}"#);
            let loaded = load_stored(&format!("fallback-malformed-{index}"), &json)
                .unwrap_or_else(|e| panic!("case {index} stopped the load: {e}"));
            assert_eq!(loaded.encrypted_fallback, None, "case {index}");
            // The rest of the file is read as usual.
            assert!(loaded.enabled && loaded.share_lan, "case {index}");
        }
        let null = load_stored(
            "fallback-null",
            r#"{"enabled":true,"encrypted_fallback":null}"#,
        )
        .unwrap();
        assert_eq!(null.encrypted_fallback, None);
    }
    #[test]
    fn a_messy_stored_fallback_is_loaded_normalised() {
        let loaded = load_stored(
            "fallback-messy",
            r#"{"encrypted_fallback":{"label":"  Quad9  ","tls_name":"Dns10.Quad9.Net.","addresses":["9.9.9.10"],"port":853,"country":"CH"}}"#,
        )
        .unwrap();
        let upstream = loaded.encrypted_fallback.unwrap();
        assert_eq!(upstream.tls_name, "dns10.quad9.net");
        assert_eq!(upstream.label, "Quad9");
        assert_eq!(
            upstream.addresses,
            ["9.9.9.10".parse::<std::net::IpAddr>().unwrap()]
        );
    }
    #[test]
    fn load_validates_nothing_but_the_fallback() {
        // validate_syntax refuses both of these; load must still return them.
        let far = now() + 100_000;
        let json = format!(r#"{{"enabled":true,"activity_until":{far}}}"#);
        assert!(serde_json::from_str::<Preferences>(&json)
            .unwrap()
            .validate_syntax()
            .is_err());
        assert_eq!(
            load_stored("far-activity", &json).unwrap().activity_until,
            far
        );
        let zones = (0..25)
            .map(|i| format!(r#"{{"suffix":"zone{i}","records":[]}}"#))
            .collect::<Vec<_>>()
            .join(",");
        let json = format!(r#"{{"zones":[{zones}]}}"#);
        assert!(serde_json::from_str::<Preferences>(&json)
            .unwrap()
            .validate_syntax()
            .is_err());
        assert_eq!(load_stored("many-zones", &json).unwrap().zones.len(), 25);
    }
    #[test]
    fn load_stays_strict_about_everything_but_the_fallback() {
        assert!(load_stored("unknown-key", r#"{"enabled":true,"bogus":1}"#).is_err());
        assert!(load_stored("wrong-type", r#"{"enabled":"yes"}"#).is_err());
        assert!(load_stored("not-json", "not json").is_err());
        assert!(load_stored("not-an-object", "7").is_err());
        assert!(load_stored("null", "null").is_err());
    }
}
