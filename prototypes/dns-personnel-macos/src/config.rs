use crate::{Paths, Result};
use std::path::Path;

pub fn quote(value: &str) -> Result<String> {
    if value.chars().any(|c| c.is_control()) {
        return Err("Caractère de contrôle interdit dans un chemin.".into());
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// The system certificates Unbound checks the encrypted resolver against.
#[cfg(target_os = "macos")]
pub const CA_BUNDLE: &str = "/etc/ssl/cert.pem";

/// Candidate system CA bundle paths across Linux distributions
/// (Debian/Ubuntu/Mint/RPi OS/Arch, Fedora/RHEL, openSUSE, Alpine/generic).
#[cfg(target_os = "linux")]
pub const LINUX_CA_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/var/lib/ca-certificates/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

#[cfg(target_os = "windows")]
const WINDOWS_TLS_DIRECTIVE: &str = "    tls-system-cert: yes\n";

/// Fails unless the configuration Unbound runs trusts the system certificates.
/// Without this, a forward over TLS would accept any certificate, and an
/// intercepting network could pose as the resolver.
pub fn verifies_tls(paths: &Paths) -> Result<()> {
    let config = crate::read_bounded(&paths.config(), 4 << 20).unwrap_or_default();
    let text = String::from_utf8_lossy(&config);
    #[cfg(target_os = "macos")]
    {
        if !trusts(&text, Path::new(CA_BUNDLE))? {
            return Err(format!(
                "Certificats système introuvables ({CA_BUNDLE}) : le secours chiffré ne pourrait pas vérifier le résolveur."
            ));
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        if !trusts_any_linux_bundle(&text, LINUX_CA_BUNDLES)? {
            return Err(
                "Certificats système introuvables : le secours chiffré ne pourrait pas vérifier le résolveur."
                    .into(),
            );
        }
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        if !text.contains(WINDOWS_TLS_DIRECTIVE) {
            return Err(
                "Magasin de certificats Windows absent de la configuration : le secours chiffré ne pourrait pas vérifier le résolveur."
                    .into(),
            );
        }
        let bundled = paths.project.join("resources/ca-bundle.pem");
        if bundled.is_file() {
            let expected = format!(
                "    tls-cert-bundle: {}\n",
                quote(&bundled.to_string_lossy())?
            );
            if !text.contains(&expected) {
                return Err(
                    "Bundle de certificats publics absent de la configuration : le secours chiffré ne pourrait pas vérifier le résolveur."
                        .into(),
                );
            }
        }
        return Ok(());
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = text;
        Err("Vérification TLS système indisponible sur cette plateforme.".into())
    }
}

/// Whether `config` trusts `bundle`, and `bundle` is a file.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn trusts(config: &str, bundle: &Path) -> Result<bool> {
    let directive = tls_cert_bundle(bundle)?;
    Ok(!directive.is_empty() && config.contains(&directive))
}

#[cfg(target_os = "linux")]
fn trusts_any_linux_bundle(config: &str, candidates: &[&str]) -> Result<bool> {
    for candidate in candidates {
        if trusts(config, Path::new(candidate))? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(target_os = "linux")]
fn linux_ca_bundle_directive(candidates: &[&str]) -> Result<String> {
    for candidate in candidates {
        let directive = tls_cert_bundle(Path::new(candidate))?;
        if !directive.is_empty() {
            return Ok(directive);
        }
    }
    Ok(String::new())
}

/// The directive trusting the system certificates, or nothing when no bundle
/// file exists on Unix (a missing bundle must never stop direct recursion;
/// `verifies_tls` then refuses encrypted mode).
#[cfg(target_os = "macos")]
pub(crate) fn ca_bundle_directive() -> Result<String> {
    tls_cert_bundle(Path::new(CA_BUNDLE))
}

fn ca_bundle_directive_for(paths: &Paths) -> Result<String> {
    #[cfg(target_os = "macos")]
    {
        let _ = paths;
        return ca_bundle_directive();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = paths;
        return linux_ca_bundle_directive(LINUX_CA_BUNDLES);
    }
    #[cfg(target_os = "windows")]
    {
        let mut out = String::from(WINDOWS_TLS_DIRECTIVE);
        let bundled = paths.project.join("resources/ca-bundle.pem");
        if bundled.is_file() {
            out.push_str(&format!(
                "    tls-cert-bundle: {}\n",
                quote(&bundled.to_string_lossy())?
            ));
        }
        return Ok(out);
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = paths;
        Ok(String::new())
    }
}

/// The directive trusting `bundle`, or nothing when it is not a file: a missing
/// bundle must never stop the engine of someone who never uses the fallback,
/// and the encrypted mode then refuses to start (`verifies_tls`).
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn tls_cert_bundle(bundle: &Path) -> Result<String> {
    if !bundle.is_file() {
        return Ok(String::new());
    }
    Ok(format!(
        "    tls-cert-bundle: {}\n",
        quote(&bundle.to_string_lossy())?
    ))
}

/// Unbound also applies untagged RPZs to iterator subqueries. Blocking a
/// nameserver there can make unrelated allowed domains return SERVFAIL.
/// Pair tags with the existing explicit allow ACL: access-control-tag alone
/// would implicitly allow an otherwise refused prefix.
fn client_acl(network: &str) -> String {
    format!(
        "    access-control: {network} allow\n    access-control-tag: {network} \"{}\"\n",
        crate::filtering::CLIENT_POLICY_TAG
    )
}

fn lan_listeners(port: u16, networks: &[crate::preferences::Lan]) -> String {
    // A LAN device must not hold every incoming TCP slot (DoH and TCP
    // fallback for this computer share them); Windows has only four.
    let tcp_limit = if cfg!(windows) { 2 } else { 16 };
    let mut text = String::new();
    if !networks.is_empty() {
        text.push_str("    ip-ratelimit: 500\n    ip-ratelimit-cookie: 500\n    ip-ratelimit-factor: 0\n");
    }
    for lan in networks {
        text.push_str(&format!(
            "    interface: {}@{port}\n{}    tcp-connection-limit: {} {tcp_limit}\n",
            lan.address, client_acl(&lan.network), lan.network
        ));
    }
    text
}

pub fn render(
    paths: &Paths,
    port: u16,
    root: Option<&Path>,
    daemon: bool,
    username: &str,
    doh_port: Option<u16>,
) -> Result<String> {
    render_with_lan(paths, port, root, daemon, username, doh_port, crate::preferences::lan)
}

pub fn render_with_lan(
    paths: &Paths,
    port: u16,
    root: Option<&Path>,
    daemon: bool,
    username: &str,
    doh_port: Option<u16>,
    interfaces: impl FnOnce() -> Vec<crate::preferences::Lan>,
) -> Result<String> {
    if port == 0 {
        return Err("Port nul interdit.".into());
    }
    if !username
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        || (username.is_empty() && !cfg!(windows))
    {
        return Err("Utilisateur invalide.".into());
    }
    let path = |p: &Path| quote(&p.to_string_lossy());
    let (tcp_upstream, prefer_ip4, prefer_ip6) = crate::health::upstream_config();
    let client_tag = crate::filtering::CLIENT_POLICY_TAG;
    let loopback_acl = format!("{}{}", client_acl("127.0.0.0/8"), client_acl("::1/128"));
    let mut text = format!(
        r#"# Generated; no forward-zone and no third-party recursive resolver.
server:
    interface: 127.0.0.1@{port}
    interface: ::1@{port}
    define-tag: "{client_tag}"
{loopback_acl}    access-control: 0.0.0.0/0 refuse
    access-control: ::/0 refuse
    do-udp: yes
    do-tcp: yes
    do-ip4: yes
    do-ip6: yes
    tcp-upstream: {tcp_upstream}
    prefer-ip4: {prefer_ip4}
    prefer-ip6: {prefer_ip6}
    # A personal resolver must return valid cold recursive answers even when
    # authority/DNSSEC round trips exceed Unbound's default 1900 ms. Otherwise
    # UDP replies are silently discarded while the same cached query succeeds.
    # Request/socket/cache limits below still bound resource use.
    discard-timeout: 0
    num-threads: 1
    username: "{username}"
    chroot: ""
    directory: {directory}
    pidfile: {pidfile}
    logfile: ""
    use-syslog: no
    verbosity: 1
    log-queries: no
    log-replies: no
    log-tag-queryreply: yes
    hide-identity: yes
    hide-version: yes
    do-daemonize: {daemonize}
    module-config: "respip validator iterator"
    trust-anchor-file: {anchor}
    qname-minimisation: yes
    harden-dnssec-stripped: yes
    val-permissive-mode: no
    zonemd-permissive-mode: no
    serve-expired: no
    ede: yes
    prefetch: yes
    prefetch-key: yes
    infra-keep-probing: yes
    cache-max-negative-ttl: 300
    msg-cache-size: 8m
    rrset-cache-size: 16m
    outgoing-range: 1024
    num-queries-per-thread: 2048
    incoming-num-tcp: 64
    outgoing-num-tcp: 64
    edns-buffer-size: 1232
    unwanted-reply-threshold: 10000000
    deny-any: yes
    harden-glue: yes
    harden-below-nxdomain: yes
    harden-referral-path: no
    aggressive-nsec: yes
    minimal-responses: yes
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: 0.0.0.0/8
    private-address: 127.0.0.0/8
    private-address: ::/128
    private-address: ::1/128
    private-address: 169.254.0.0/16
    private-address: fc00::/7
    private-address: fe80::/10
    private-address: ::ffff:0:0/96
    local-zone: "dns-personnel.test." redirect
    local-data: "dns-personnel.test. 0 IN A 127.0.0.53"
remote-control:
    control-enable: yes
    control-interface: {control}
{control_security}
"#,
        directory = path(&paths.state)?,
        // Windows: the resolver runs under an account that cannot write the
        // state folder, and the controller tracks it by handle, not pidfile.
        pidfile = if cfg!(windows) {
            "\"\"".to_owned()
        } else {
            path(&paths.state.join("unbound.pid"))?
        },
        anchor = path(&paths.anchors())?,
        control = path(&paths.control_endpoint())?,
        control_security = crate::control_config(paths)?,
        daemonize = if daemon { "yes" } else { "no" }
    );
    if let Some(root) = root {
        text.push_str(&format!(
            r#"auth-zone:
    name: "."
    zonefile: {}
    for-downstream: no
    for-upstream: yes
    fallback-enabled: yes
    zonemd-check: yes
    zonemd-reject-absence: yes
"#,
            path(root)?
        ));
    }
    if let Some(doh) = doh_port {
        if doh == 0 || doh == port || doh == 853 {
            return Err("Port DoH distinct requis.".into());
        }
        let key = paths.state.join("tls/server.key");
        let chain = paths.state.join("tls/chain.pem");
        if !key.is_file() || !chain.is_file() {
            return Err("Prépare le certificat local avant le DoH.".into());
        }
        let tls = format!("    interface: 127.0.0.1@{doh}\n    interface: ::1@{doh}\n    https-port: {doh}\n    http-endpoint: /dns-query\n    tls-service-key: {}\n    tls-service-pem: {}\n    http-max-streams: 16\n    http-query-buffer-size: 1m\n    http-response-buffer-size: 1m\n    http-notls-downstream: no\n", path(&key)?, path(&chain)?);
        text = text.replacen("server:\n", &format!("server:\n{tls}"), 1);
    }
    text = text.replacen(
        "    num-threads: 1\n",
        "    num-threads: 1\n    extended-statistics: yes\n",
        1,
    );
    // Encrypted fallback (forward_add +t / forward-tls-upstream) needs the
    // system CA store or bundle from startup, if present.
    let bundle = ca_bundle_directive_for(paths)?;
    if !bundle.is_empty() {
        text = text.replacen("server:\n", &format!("server:\n{bundle}"), 1);
    }
    // Syntax is re-checked so a tampered preferences file cannot inject
    // directives; a zone colliding with the verified root is skipped rather
    // than failing the engine start (see Preferences::renderable_zones).
    let prefs = crate::preferences::load(paths)?.validate_syntax()?;
    if prefs.relay.is_some() {
        // The bridge's single six-second budget covers both HTTPS legs
        // after a truncated UDP response.
        text = text.replacen("server:\n", "server:\n    tcp-auth-query-timeout: 8000\n", 1);
    }
    let zones = prefs.renderable_zones(paths);
    let lans = interfaces();
    let current_net = crate::preferences::current_network_id(&lans);
    let forward_zones = prefs.renderable_forward_zones(paths, current_net.as_deref());
    let mut extras = String::new();
    if prefs.share_lan {
        extras.push_str(&lan_listeners(port, &lans));
    }
    for zone in &zones {
        extras.push_str(&format!(
            "    local-zone: \"{}.\" static\n    private-domain: \"{}.\"\n",
            zone.suffix, zone.suffix
        ));
        for rr in &zone.records {
            let name = if rr.host == "@" {
                format!("{}.", zone.suffix)
            } else {
                format!("{}.{}.", rr.host, zone.suffix)
            };
            let kind = if rr.ip.is_ipv4() { "A" } else { "AAAA" };
            extras.push_str(&format!(
                "    local-data: \"{name} 60 IN {kind} {}\"\n",
                rr.ip
            ));
        }
    }
    for domain in &prefs.private_domains {
        extras.push_str(&format!("    private-domain: \"{domain}.\"\n"));
    }
    let mut forward_blocks = String::new();
    for fwd in &forward_zones {
        extras.push_str(&format!(
            "    private-domain: \"{}.\"\n    domain-insecure: \"{}.\"\n",
            fwd.domain, fwd.domain
        ));
        forward_blocks.push_str(&format!(
            "forward-zone:\n    name: \"{}.\"\n    forward-first: no\n",
            fwd.domain
        ));
        for server in &fwd.servers {
            forward_blocks.push_str(&format!("    forward-addr: {server}\n"));
        }
    }
    let logging = prefs.logging();
    if logging {
        text = text
            .replace("log-queries: no", "log-queries: yes")
            .replace("log-replies: no", "log-replies: yes");
    }
    text = text.replacen(
        "remote-control:\n",
        &format!("{extras}remote-control:\n"),
        1,
    );
    if !forward_blocks.is_empty() {
        text.push_str(&forward_blocks);
    }
    let policy = crate::filtering::render_with_log(
        paths,
        &prefs.filtering,
        &zones.into_iter().cloned().collect::<Vec<_>>(),
        logging,
    )?;
    if !policy.is_empty() {
        text.push_str(&policy);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn assert_client_tag_matches_allowed_networks(text: &str, expected: &[&str]) {
        let allowed: BTreeSet<_> = text.lines().filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "access-control:").then_some(())?;
            let network = words.next()?;
            (words.next()? == "allow").then_some(network)
        }).collect();
        let tagged: BTreeSet<_> = text.lines().filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "access-control-tag:").then_some(())?;
            let network = words.next()?;
            assert_eq!(words.next(), Some(format!("\"{}\"", crate::filtering::CLIENT_POLICY_TAG).as_str()));
            assert!(words.next().is_none());
            Some(network)
        }).collect();
        let expected: BTreeSet<_> = expected.iter().copied().collect();
        assert_eq!(allowed, expected);
        // A tagged prefix without an explicit ACL would become implicitly
        // allowed by Unbound. Equality protects against that security error.
        assert_eq!(tagged, allowed);
        for forbidden in ["0.0.0.0/0", "::/0", "100.64.0.0/10", "fd7a:115c:a1e0::/48"] {
            assert!(!tagged.contains(forbidden));
        }
    }

    #[test]
    fn client_only_filter_tags_do_not_expand_loopback_or_lan_access() {
        let loopback = format!("{}{}    access-control: 0.0.0.0/0 refuse\n    access-control: ::/0 refuse\n", client_acl("127.0.0.0/8"), client_acl("::1/128"));
        let no_lan = lan_listeners(15353, &[]);
        assert!(no_lan.is_empty());
        assert_client_tag_matches_allowed_networks(&loopback, &["127.0.0.0/8", "::1/128"]);
        let networks = [
            crate::preferences::Lan { interface: "en0".into(), address: "192.168.1.8".parse().unwrap(), network: "192.168.1.0/24".into() },
            crate::preferences::Lan { interface: "en1".into(), address: "10.20.0.8".parse().unwrap(), network: "10.20.0.0/24".into() },
            crate::preferences::Lan { interface: "en2".into(), address: "172.20.10.2".parse().unwrap(), network: "172.20.10.0/28".into() },
        ];
        let lan = lan_listeners(15353, &networks);
        assert_eq!(lan.matches("ip-ratelimit: 500\n").count(), 1);
        assert_eq!(lan.matches("ip-ratelimit-cookie: 500\n").count(), 1);
        assert!(lan.contains("ip-ratelimit-factor: 0\n"));
        assert_client_tag_matches_allowed_networks(&(loopback + &lan), &["127.0.0.0/8", "::1/128", "192.168.1.0/24", "10.20.0.0/24", "172.20.10.0/28"]);
        for network in networks {
            assert!(lan.contains(&format!("interface: {}@15353", network.address)));
        }
        assert!(!lan.contains("interface: 0.0.0.0"));
        assert!(!lan.contains("interface: ::"));
    }
    #[test]
    fn quotes_cannot_inject_directives() {
        assert!(quote("file\nforward-zone:").is_err());
        assert_eq!(quote("a\"b").unwrap(), "\"a\\\"b\"");
    }
    #[test]
    fn recursive_config_has_no_forwarder_or_external_listener() {
        let _shared = crate::health::MONITOR_GENERATION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let paths = Paths {
            project: "/test".into(),
            state: "/private/tmp/dns-test".into(),
        };
        let text = render(
            &paths,
            15353,
            Some(Path::new("/test/root.zone")),
            false,
            "testuser",
            None,
        )
        .unwrap();
        assert!(!text.lines().any(|l| l.trim().starts_with("forward-")));
        // fast_reload does not replace the module chain. Load the policy
        // module even with filtering off, so first enable needs no restart.
        assert!(text.contains("module-config: \"respip validator iterator\""));
        assert!(!text.contains("interface: 0.0.0.0"));
        assert_client_tag_matches_allowed_networks(&text, &["127.0.0.0/8", "::1/128"]);
        assert_eq!(text.matches("define-tag:").count(), 1);
        for required in [
            "interface: 127.0.0.1@15353",
            "interface: ::1@15353",
            "zonemd-check: yes",
            "zonemd-reject-absence: yes",
            "zonemd-permissive-mode: no",
            "serve-expired: no",
            "tcp-upstream: no",
            "prefer-ip4: no",
            "prefer-ip6: no",
            "ede: yes",
            "private-address: ::ffff:0:0/96",
            "private-address: 169.254.0.0/16",
            "private-address: 0.0.0.0/8",
            "private-address: ::/128",
        ] {
            assert!(text.contains(required));
        }
        assert!(!render(&paths, 15353, None, false, "testuser", None)
            .unwrap()
            .contains("auth-zone:"));
    }
    fn bundle_paths() -> Paths {
        Paths {
            project: "/test".into(),
            state: "/private/tmp/dns-test".into(),
        }
    }
    #[test]
    #[cfg(target_os = "macos")]
    fn macos_config_trusts_the_system_bundle_for_dot_and_forwards_nothing() {
        let _shared = crate::health::MONITOR_GENERATION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let text = render(&bundle_paths(), 15353, None, false, "user", None).unwrap();
        let line = "    tls-cert-bundle: \"/etc/ssl/cert.pem\"\n";
        assert_eq!(text.matches("tls-cert-bundle").count(), 1);
        assert!(text.contains(line));
        // Inside the server clause, which ends where remote-control starts.
        let at = text.find(line).unwrap();
        assert!(text.find("server:\n").unwrap() < at);
        assert!(at < text.find("remote-control:").unwrap());
        assert!(!text.lines().any(|l| l.trim().starts_with("forward-")));
    }
    #[test]
    #[cfg(target_os = "macos")]
    fn macos_bundle_is_trusted_once_with_the_doh_listener_too() {
        let _shared = crate::health::MONITOR_GENERATION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let folder = std::env::temp_dir().join(format!("dns-config-doh-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("tls")).unwrap();
        for file in ["tls/server.key", "tls/chain.pem"] {
            std::fs::write(folder.join(file), "").unwrap();
        }
        let paths = Paths {
            project: folder.clone(),
            state: folder.clone(),
        };
        let text = render(&paths, 15353, None, false, "user", Some(15443));
        let _ = std::fs::remove_dir_all(&folder);
        let text = text.unwrap();
        assert!(text.contains("https-port: 15443"));
        assert_eq!(text.matches("tls-cert-bundle").count(), 1);
        let at = text
            .find("tls-cert-bundle: \"/etc/ssl/cert.pem\"\n")
            .unwrap();
        assert!(at < text.find("remote-control:").unwrap());
    }
    #[test]
    #[cfg(target_os = "macos")]
    fn a_missing_bundle_adds_no_directive_so_the_engine_still_starts() {
        assert_eq!(
            tls_cert_bundle(Path::new("/private/tmp/dns-test/no-such-bundle.pem")).unwrap(),
            ""
        );
        assert_eq!(
            tls_cert_bundle(Path::new("/etc/ssl")).unwrap(),
            "",
            "a folder is not a bundle"
        );
        assert_eq!(
            tls_cert_bundle(Path::new("/etc/ssl/cert.pem")).unwrap(),
            "    tls-cert-bundle: \"/etc/ssl/cert.pem\"\n"
        );
    }
    #[test]
    #[cfg(target_os = "macos")]
    fn the_encrypted_mode_needs_the_bundle_in_the_running_configuration() {
        let _shared = crate::health::MONITOR_GENERATION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let text = render(&bundle_paths(), 15353, None, false, "user", None).unwrap();
        assert!(trusts(&text, Path::new(CA_BUNDLE)).unwrap());
        // A bundle gone since, or one the running configuration never had.
        assert!(!trusts(&text, Path::new("/private/tmp/dns-test/no-such-bundle.pem")).unwrap());
        assert!(!trusts(&text, Path::new("/etc/ssl")).unwrap());
        let unverified = text.replace("    tls-cert-bundle: \"/etc/ssl/cert.pem\"\n", "");
        assert!(!trusts(&unverified, Path::new(CA_BUNDLE)).unwrap());
        // No configuration at all refuses too.
        let folder = std::env::temp_dir().join(format!("dns-config-none-{}", std::process::id()));
        let paths = Paths { project: folder.clone(), state: folder };
        assert!(verifies_tls(&paths).unwrap_err().contains(CA_BUNDLE));
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn linux_selects_system_ca_bundle_and_verifies_tls() {
        let _shared = crate::health::MONITOR_GENERATION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let folder = std::env::temp_dir().join(format!("dns-linux-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let fake_bundle = folder.join("ca-certificates.crt");
        std::fs::write(&fake_bundle, b"-----BEGIN CERTIFICATE-----\n").unwrap();
        let missing = folder.join("missing.crt");
        let missing_s = missing.to_string_lossy().into_owned();
        let fake_s = fake_bundle.to_string_lossy().into_owned();
        let directive = linux_ca_bundle_directive(&[&missing_s, &fake_s]).unwrap();
        assert_eq!(directive, format!("    tls-cert-bundle: {}\n", quote(&fake_s).unwrap()));
        assert!(trusts_any_linux_bundle(&format!("server:\n{directive}"), &[&missing_s, &fake_s]).unwrap());
        assert!(!trusts_any_linux_bundle("server:\n", &[&missing_s, &fake_s]).unwrap());
        assert_eq!(linux_ca_bundle_directive(&[&missing_s]).unwrap(), "");
        let paths = Paths { project: folder.clone(), state: folder.clone() };
        assert!(verifies_tls(&paths).is_err());
        let _ = std::fs::remove_dir_all(&folder);
    }
    #[test]
    #[cfg(target_os = "windows")]
    fn windows_uses_system_certificate_store_for_tls() {
        let _shared = crate::health::MONITOR_GENERATION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let paths = bundle_paths();
        let text = render(&paths, 15353, None, false, "", None).unwrap();
        let at = text.find(WINDOWS_TLS_DIRECTIVE).unwrap();
        assert!(at < text.find("remote-control:").unwrap());
        std::fs::write(paths.config(), &text).unwrap();
        assert!(verifies_tls(&paths).is_ok());
        std::fs::write(paths.config(), text.replace(WINDOWS_TLS_DIRECTIVE, "")).unwrap();
        assert!(verifies_tls(&paths).is_err());
    }
    #[test]
    fn renders_private_domains_forward_zones_negative_ttl_and_rpz_log() {
        let _shared = crate::health::MONITOR_GENERATION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let folder = std::env::temp_dir().join(format!("dns-cfg-10ideas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let paths = Paths { project: folder.clone(), state: folder.clone() };
        let mut prefs = crate::preferences::Preferences::default();
        prefs.private_domains = vec!["plex.direct".into()];
        prefs.forward_zones = vec![
            crate::preferences::ForwardZone {
                domain: "intra.example.org".into(),
                servers: vec!["10.8.0.1".parse().unwrap()],
                network_id: Some("192.168.1.0/24".into()),
            },
            crate::preferences::ForwardZone {
                domain: "other.example.org".into(),
                servers: vec!["10.9.0.1".parse().unwrap()],
                network_id: Some("10.0.0.0/24".into()),
            },
        ];
        prefs.activity_until = crate::now() + 120;
        prefs.filtering.enabled = true;
        prefs.filtering.block = vec!["ads.example".into()];
        crate::preferences::save(&paths, prefs).unwrap();
        let lans = vec![crate::preferences::Lan {
            interface: "en0".into(),
            address: "192.168.1.42".parse().unwrap(),
            network: "192.168.1.0/24".into(),
        }];
        let text = render_with_lan(&paths, 15353, None, false, "testuser", None, || lans).unwrap();
        assert!(text.contains("cache-max-negative-ttl: 300\n"));
        assert!(text.contains("private-domain: \"plex.direct.\"\n"));
        assert!(text.contains("private-domain: \"intra.example.org.\"\n"));
        assert!(text.contains("domain-insecure: \"intra.example.org.\"\n"));
        assert!(text.contains("forward-zone:\n    name: \"intra.example.org.\"\n    forward-first: no\n    forward-addr: 10.8.0.1\n"));
        assert!(!text.contains("other.example.org"));
        assert!(text.contains("rpz-log: yes\n    rpz-log-name: \"filters\"\n"));
        assert!(text.contains("rpz-log: yes\n    rpz-log-name: \"personal\"\n"));
        let _ = std::fs::remove_dir_all(&folder);
    }
}
