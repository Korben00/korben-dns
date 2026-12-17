//! On-demand transport observations, never a resolver or a recovery action.
//! Only these fixed public infrastructure questions leave the computer. Direct
//! answers are NOT DNSSEC validated; CD is used only for two diagnostic SOAs.
use crate::{Paths, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hasher},
    io::{Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    sync::{atomic::{AtomicU64, Ordering}, OnceLock},
    time::{Duration, Instant},
};

const BUDGET: Duration = Duration::from_secs(3);
const MAX_PACKET: usize = 16_384;
static ID: AtomicU64 = AtomicU64::new(0);
static ID_KEYS: OnceLock<RandomState> = OnceLock::new();

// Checked 2026-10-28 against InterNIC named.root and the IANA com/org
// delegation pages. These are authoritative servers, not public recursors.
// https://www.internic.net/domain/named.root
// https://www.iana.org/domains/root/db/com.html
// https://www.iana.org/domains/root/db/org.html
const AUTHORITIES: [(&str, &str, &str, &str); 4] = [
    ("a.root-servers.net", ".", "198.41.0.4", "2001:503:ba3e::2:30"),
    ("b.root-servers.net", ".", "170.247.170.2", "2801:1b8:10::b"),
    ("a.gtld-servers.net", "com", "192.5.6.30", "2001:503:a83e::2:30"),
    ("a0.org.afilias-nst.info", "org", "199.19.56.1", "2001:500:e::1"),
];

#[derive(Clone, Debug, Serialize)]
pub struct Probe {
    pub scope: &'static str,
    pub target: String,
    pub address: SocketAddr,
    pub family: &'static str,
    pub transport: &'static str,
    pub name: &'static str,
    pub query_type: &'static str,
    pub recursion_desired: bool,
    pub checking_disabled: bool,
    pub elapsed_ms: u64,
    pub response_received: bool,
    /// Includes the EDNS extended response code, when present.
    pub rcode: Option<u16>,
    pub authoritative: Option<bool>,
    pub truncated: Option<bool>,
    pub authenticated_data: Option<bool>,
    pub answer_types: Vec<u16>,
    pub extended_errors: Vec<u16>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Capability {
    pub family: &'static str,
    pub transport: &'static str,
    pub attempted: usize,
    /// Only a complete NOERROR, AA answer with the requested DNSKEY counts.
    /// This is transport reachability, not DNSSEC validation or global health.
    pub authoritative_replies: usize,
    pub truncated_replies: usize,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub authority_access_denied_10013: usize,
    pub checked_at: u64,
    pub elapsed_ms: u64,
    pub probe_budget_ms: u64,
    pub direct_answers_dnssec_validated: bool,
    pub capabilities: Vec<Capability>,
    /// Local SERVFAIL + an answer with CD suggests a validation difference;
    /// it does not distinguish bad data, time, trust anchors or interception.
    pub local_validation_difference: Vec<&'static str>,
    pub local_policy_skipped: Vec<&'static str>,
    pub probes: Vec<Probe>,
}

fn known<'a>(value: &'a Value, choices: &[&str]) -> Option<&'a str> {
    value.as_str().filter(|text| choices.contains(text))
}

pub fn summary(snapshot: &Value, network: &Value) -> Value {
    let status = &snapshot["status"];
    let health = &status["health"];
    let route = &network["route"];
    let health_summary = json!({
        "state": known(&health["state"], &["checking", "healthy", "offline", "partial", "policy_limited", "degraded", "recovering"]),
        "checked_at": health["checked_at"].as_u64(),
        "last_success_at": health["last_success_at"].as_u64(),
        "failures": health["failures"].as_u64(),
        "recoveries": health["recoveries"].as_u64(),
        "cache_repairs": health["cache_repairs"].as_u64(),
        "upstream_mode": known(&health["upstream_mode"], &["udp", "tcp"]),
        "upstream_family": known(&health["upstream_family"], &["automatic", "ipv4", "ipv6"]),
        "upstream_verified": health["upstream_verified"].as_bool(),
        "upstream_attempts": health["upstream_attempts"].as_u64(),
        "network_failure": known(&health["network_failure"], &["AUTHORITATIVE_DNS_REFUSED", "AUTHORITATIVE_DNS_UNREACHABLE"]),
    });
    let service = json!({
        "running": status["running"].as_bool(),
        "phase": known(&status["phase"], &["starting", "stopped", "paused", "recovering", "error", "unavailable",
            "supervisor_unavailable", "recursive_local_root", "recursive_remote_root"]),
        "resolution_mode": known(&status["resolution_mode"], &["direct", "relay", "network", "encrypted", "unconfirmed"]),
        "updated_at": status["updated_at"].as_u64(),
        "engine_generation": status["engine_generation"].as_u64(),
        "controller_pid": status["controller_pid"].as_u64(),
        "port": status["port"].as_u64(),
        "clock_wrong": status["clock_wrong"].as_bool(),
        "system_dns_changed": status["system_dns_changed"].as_bool(),
        "root_in_use": status["root_in_use"].as_bool(),
        "root_serial": status["root"]["serial"].as_u64(),
        "root_expires_at": status["root"]["expires_at"].as_u64(),
        "refresh_error_present": !status["last_refresh_error"].is_null(),
        "certificate_warning_present": !status["certificate_warning"].is_null(),
        "sharing_error_present": !status["sharing_error"].is_null(),
        "queries": status["queries"].as_u64(),
        "cache_hits": status["cache_hits"].as_u64(),
        "doh_queries": status["doh_queries"].as_u64(),
        "health": health_summary,
    });
    json!({
        "format": "korben-dns-summary-v1",
        "app": "KORBEN DNS", "version": env!("CARGO_PKG_VERSION"), "platform": std::env::consts::OS,
        "installed": snapshot["installed"].as_bool(),
        "service_version": snapshot["version"].as_str().filter(|version| version.len() <= 32
            && version.split('.').all(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))),
        "status": service,
        "previous_error_present": !snapshot["previous_error"].is_null(),
        "network": {
            "checked_at": network["checked_at"].as_u64(),
            "pending": network["pending"].as_bool().unwrap_or(false),
            "error_present": !network["error"].is_null(),
            "lan_address_count": network["lan"].as_array().map(Vec::len),
            "route": {
                "local_default": route["local_default"].as_bool(),
                "tailscale_override": route["tailscale_override"].as_bool(),
                "default_server_count": route["default_servers"].as_array().map(Vec::len),
            },
        },
    })
}

#[derive(Clone, Copy)]
enum Transport { Udp, Tcp }
impl Transport {
    fn label(self) -> &'static str { match self { Self::Udp => "udp", Self::Tcp => "tcp" } }
}

#[derive(Clone)]
struct Spec {
    target: &'static str,
    address: SocketAddr,
    name: &'static str,
    kind: u16,
    local: bool,
    cd: bool,
    transport: Transport,
}

/// At most 20 concurrent exchanges, each bounded to three seconds. No DNS
/// settings, caches, filters, trust stores or service state are changed. The
/// only caller-controlled wire value is a local port, never a remote target.
pub fn capture(paths: &Paths, local_port: u16) -> Report {
    if crate::relay::selected(paths) {
        let start = Instant::now();
        return summarize(capture_test_domain(local_port), vec!["direct_authorities_in_relay_mode"], start.elapsed());
    }
    let start = Instant::now();
    let mut specs = authoritative_specs();
    // A private suffix or blocked probe cannot be evidence of broken public
    // DNS. Read failure is fail-closed for these optional local comparisons.
    let preferences = crate::preferences::load(paths).ok()
        .and_then(|p| p.validate_syntax().ok());
    let mut skipped = Vec::new();
    for name in ["iana.org", "ripe.net"] {
        if local_port == 0 || !preferences_allow(name, preferences.as_ref())
            || !crate::filtering::health_allows(name) {
            skipped.push(name);
            continue;
        }
        for cd in [false, true] {
            specs.push(Spec { target: "local-resolver", address: ([127, 0, 0, 1], local_port).into(),
                name, kind: 6, local: true, cd, transport: Transport::Udp });
        }
    }
    summarize(run(specs), skipped, start.elapsed())
}

/// The same fixed, non-recursive wire observations for a background controller
/// worker. This performs no local/CD probes, policy changes or recovery itself.
pub fn capture_authorities() -> Report {
    let start = Instant::now();
    summarize(run(authoritative_specs()), Vec::new(), start.elapsed())
}

/// Numeric results for the app's fixed public test domain, through the local
/// resolver and its unchanged policy. Twelve parallel requests cover both
/// loopback families and UDP/TCP within the normal three-second budget. Never
/// send CD, clear a cache, or query a third party: an EDE can explain a failure
/// without logging users' browsing names.
pub fn capture_test_domain(local_port: u16) -> Vec<Probe> {
    if local_port == 0 { return Vec::new(); }
    let mut specs = Vec::with_capacity(12);
    for ip in [std::net::Ipv4Addr::LOCALHOST.into(), std::net::Ipv6Addr::LOCALHOST.into()] {
        for transport in [Transport::Udp, Transport::Tcp] {
            for kind in [1, 28, 6] {
                specs.push(Spec { target: "local-resolver", address: SocketAddr::new(ip, local_port),
                    name: "korben.info", kind, local: true, cd: false, transport });
            }
        }
    }
    run(specs)
}

/// Socket peers for isolated controller tests; absent from shipped binaries.
#[cfg(test)]
pub(crate) fn capture_authorities_test(targets: &[(&'static str, &'static str, SocketAddr)]) -> Report {
    assert!(targets.len() <= 8);
    let start = Instant::now();
    let mut specs = Vec::new();
    for &(target, name, address) in targets {
        assert!(address.ip().is_loopback() && address.port() > 0);
        assert!(matches!(name, "." | "com" | "org"));
        for transport in [Transport::Udp, Transport::Tcp] {
            specs.push(Spec { target, address, name, kind: 48, local: false, cd: false, transport });
        }
    }
    summarize(run(specs), Vec::new(), start.elapsed())
}

fn authoritative_specs() -> Vec<Spec> {
    let mut specs = Vec::with_capacity(20);
    for (target, name, ipv4, ipv6) in AUTHORITIES {
        for ip in [ipv4, ipv6] {
            let ip = ip.parse().expect("fixed authoritative IP");
            for transport in [Transport::Udp, Transport::Tcp] {
                specs.push(Spec { target, address: SocketAddr::new(ip, 53), name,
                    kind: 48, local: false, cd: false, transport });
            }
        }
    }
    specs
}

fn run(specs: Vec<Spec>) -> Vec<Probe> {
    std::thread::scope(|scope| {
        let jobs: Vec<_> = specs.into_iter().map(|spec| {
            let task = spec.clone();
            let job = std::thread::Builder::new().name("dns-path-diagnostic".into())
                .spawn_scoped(scope, move || probe(task, BUDGET));
            (spec, job)
        }).collect();
        jobs.into_iter().map(|(spec, job)| {
            let result = match job {
                Ok(job) => job.join().map_err(|_| "diagnostic worker panicked".to_string()),
                Err(error) => Err(format!("diagnostic worker unavailable: {error}")),
            };
            result.unwrap_or_else(|error| { let mut result = empty_probe(&spec); result.error = Some(error); result })
        }).collect()
    })
}

fn local_allowed(name: &str, private: Option<&[String]>) -> bool {
    private.is_some_and(|suffixes| !suffixes.iter().any(|s| name == s
        || name.strip_suffix(s).is_some_and(|prefix| prefix.ends_with('.'))))
}

fn preferences_allow(name: &str, preferences: Option<&crate::preferences::Preferences>) -> bool {
    let Some(preferences) = preferences else { return false; };
    let private: Vec<_> = preferences.zones.iter()
        .map(|z| z.suffix.trim_matches('.').to_ascii_lowercase()).collect();
    if !local_allowed(name, Some(&private)) { return false; }
    // Diagnose runs in a separate CLI/Tauri process, where the controller's
    // in-memory ACTIVE policy may never have been loaded. Unknown subscription
    // policy is not permission to send CD. An explicit user allow is safe:
    // this is the guaranteed highest priority in the engine's policy as well.
    !preferences.filtering.enabled || preferences.filtering.allow.iter()
        .any(|allowed| name == allowed || name.strip_suffix(allowed)
            .is_some_and(|prefix| prefix.ends_with('.')))
}

fn summarize(probes: Vec<Probe>, skipped: Vec<&'static str>, elapsed: Duration) -> Report {
    let mut capabilities = Vec::new();
    for family in ["ipv4", "ipv6"] {
        for transport in ["udp", "tcp"] {
            let matching: Vec<_> = probes.iter().filter(|p| p.scope == "authoritative"
                && p.family == family && p.transport == transport).collect();
            capabilities.push(Capability { family, transport, attempted: matching.len(),
                authoritative_replies: matching.iter().filter(|p| p.error.is_none()
                    && p.rcode == Some(0) && p.authoritative == Some(true)
                    && p.truncated == Some(false) && p.answer_types.contains(&48)).count(),
                truncated_replies: matching.iter().filter(|p| p.truncated == Some(true)).count() });
        }
    }
    let local_validation_difference = ["iana.org", "ripe.net"].into_iter().filter(|name| {
        let normal = probes.iter().find(|p| p.scope == "local" && p.name == *name && !p.checking_disabled);
        let cd = probes.iter().find(|p| p.scope == "local" && p.name == *name && p.checking_disabled);
        normal.is_some_and(|p| p.error.is_none() && p.rcode == Some(2))
            && cd.is_some_and(|p| p.error.is_none() && p.rcode == Some(0)
                && p.truncated == Some(false) && p.answer_types.contains(&6))
    }).collect();
    let authority_access_denied_10013 = probes.iter().filter(|probe| probe.scope == "authoritative"
        && probe.error.as_deref() == Some(ACCESS_DENIED_10013)).count();
    Report { authority_access_denied_10013, checked_at: crate::now(), elapsed_ms: millis(elapsed), probe_budget_ms: millis(BUDGET),
        direct_answers_dnssec_validated: false, capabilities, local_validation_difference,
        local_policy_skipped: skipped, probes }
}

fn millis(duration: Duration) -> u64 { duration.as_millis().min(u64::MAX as u128) as u64 }

fn question(spec: &Spec) -> Vec<u8> {
    // Process-seeded keyed hashing reduces predictable IDs without another
    // dependency. It is not authentication: direct responses remain explicitly
    // unvalidated, and user answers must still pass Unbound's DNSSEC checks.
    let mut hash = ID_KEYS.get_or_init(RandomState::new).build_hasher();
    hash.write_u64(ID.fetch_add(1, Ordering::Relaxed));
    let id = (hash.finish() as u16).to_be_bytes();
    let mut bytes = vec![id[0], id[1], u8::from(spec.local), if spec.cd { 0x10 } else { 0 },
        0, 1, 0, 0, 0, 0, 0, 1];
    if spec.name != "." {
        for label in spec.name.split('.') { bytes.push(label.len() as u8); bytes.extend(label.as_bytes()); }
    }
    bytes.push(0);
    bytes.extend(spec.kind.to_be_bytes()); bytes.extend([0, 1]);
    // DO with a conservative 1232-byte UDP payload exposes truncation without
    // demanding fragmented 4-KiB datagrams from a phone hotspot.
    bytes.extend([0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
    bytes
}

fn probe(spec: Spec, budget: Duration) -> Probe {
    let start = Instant::now();
    let mut result = empty_probe(&spec);
    let query = question(&spec);
    let exchange = match spec.transport {
        Transport::Udp => udp(spec.address, &query, start + budget),
        Transport::Tcp => tcp(spec.address, &query, start + budget),
    };
    match exchange {
        Ok(bytes) => match parse(&bytes, &query) {
            Ok(answer) => {
                result.response_received = true;
                result.rcode = Some(answer.rcode);
                result.authoritative = Some(bytes[2] & 4 != 0);
                result.truncated = Some(bytes[2] & 2 != 0);
                result.authenticated_data = Some(answer.message.ad);
                result.answer_types = answer.message.answer_types;
                result.extended_errors = answer.message.errors;
            },
            Err(error) => result.error = Some(error),
        },
        Err(error) => result.error = Some(error),
    }
    result.elapsed_ms = millis(start.elapsed());
    result
}

fn empty_probe(spec: &Spec) -> Probe {
    Probe { scope: if spec.local { "local" } else { "authoritative" },
        target: spec.target.into(), address: spec.address,
        family: if spec.address.is_ipv4() { "ipv4" } else { "ipv6" },
        transport: spec.transport.label(), name: spec.name,
        query_type: match spec.kind { 1 => "A", 28 => "AAAA", 48 => "DNSKEY", _ => "SOA" },
        recursion_desired: spec.local, checking_disabled: spec.cd, elapsed_ms: 0,
        response_received: false, rcode: None, authoritative: None, truncated: None,
        authenticated_data: None, answer_types: Vec::new(), extended_errors: Vec::new(), error: None }
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
        .ok_or_else(|| "diagnostic deadline exceeded".into())
}

const ACCESS_DENIED_10013: &str = "diagnostic socket access denied (os error 10013)";

fn network_error(error: std::io::Error) -> String {
    if error.raw_os_error() == Some(10013) {
        return ACCESS_DENIED_10013.into();
    }
    if error.raw_os_error() == Some(10049) {
        return "diagnostic network unreachable".into();
    }
    // Only classify known route/refusal failures at an already-created socket.
    // In particular EAGAIN/resource errors at connect/bind are not timeouts.
    match error.kind() {
        std::io::ErrorKind::HostUnreachable | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::NetworkDown => "diagnostic network unreachable".into(),
        std::io::ErrorKind::ConnectionRefused => "diagnostic connection refused".into(),
        _ => error.to_string(),
    }
}

fn udp(address: SocketAddr, query: &[u8], deadline: Instant) -> Result<Vec<u8>> {
    let bind = if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    // Connected UDP accepts datagrams only from this exact source IP/port.
    socket.connect(address).map_err(network_error)?;
    socket.set_write_timeout(Some(remaining(deadline)?)).map_err(|e| e.to_string())?;
    socket.send(query).map_err(network_error)?;
    let mut bytes = vec![0; MAX_PACKET + 1];
    let mut rejected = None;
    loop {
        socket.set_read_timeout(Some(remaining(deadline)?)).map_err(|e| e.to_string())?;
        match socket.recv(&mut bytes) {
            Ok(n) if n <= MAX_PACKET => match parse(&bytes[..n], query) {
                Ok(_) => return Ok(bytes[..n].to_vec()),
                Err(error) => rejected = Some(error),
            },
            Ok(_) => rejected = Some("oversized diagnostic DNS packet".into()),
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                return Err(rejected.map(|e| format!("diagnostic timeout; rejected reply: {e}"))
                    .unwrap_or_else(|| "diagnostic UDP timeout".into()));
            },
            Err(error) => return Err(network_error(error)),
        }
    }
}

fn tcp(address: SocketAddr, query: &[u8], deadline: Instant) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&address, remaining(deadline)?).map_err(|error| {
        if error.kind() == std::io::ErrorKind::TimedOut { "diagnostic TCP timeout".into() }
        else { network_error(error) }
    })?;
    let mut request = (query.len() as u16).to_be_bytes().to_vec(); request.extend(query);
    while !request.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?)).map_err(|e| e.to_string())?;
        let n = stream.write(&request).map_err(network_error)?;
        if n == 0 { return Err("diagnostic TCP connection closed".into()); }
        request.drain(..n);
    }
    let mut size = [0; 2]; read_until(&mut stream, &mut size, deadline)?;
    let n = u16::from_be_bytes(size) as usize;
    if !(12..=MAX_PACKET).contains(&n) { return Err("invalid diagnostic TCP frame length".into()); }
    let mut reply = vec![0; n]; read_until(&mut stream, &mut reply, deadline)?;
    parse(&reply, query)?;
    Ok(reply)
}

fn read_until(stream: &mut TcpStream, mut bytes: &mut [u8], deadline: Instant) -> Result<()> {
    while !bytes.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?)).map_err(|e| e.to_string())?;
        // The query was fully written before this read. WouldBlock here is a
        // configured receive deadline, unlike a resource error at connect.
        let n = stream.read(bytes).map_err(|error| {
            if matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) {
                "diagnostic TCP timeout".into()
            } else { network_error(error) }
        })?;
        if n == 0 { return Err("diagnostic TCP connection closed".into()); }
        bytes = &mut bytes[n..];
    }
    Ok(())
}

struct Parsed {
    message: crate::wire::Answer,
    rcode: u16,
}

fn parse(bytes: &[u8], query: &[u8]) -> Result<Parsed> {
    let question_end = query.len() - 11;
    if bytes.len() < question_end || bytes[..2] != query[..2] || bytes[2] & 0x80 == 0
        || bytes[2] & 0x78 != 0 || bytes[3] & 0x40 != 0 || bytes[4..6] != [0, 1]
        || bytes[12..question_end] != query[12..question_end] {
        return Err("diagnostic reply ID, flags or question mismatch".into());
    }
    // Validate all owner names, record boundaries and the complete message;
    // no pointer dereference or record count can make us walk outside it.
    let count = |i| u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
    let query_kind = u16::from_be_bytes([query[question_end - 4], query[question_end - 3]]);
    let expected_owner = read_name(query, 12)?.1;
    let mut offset = question_end;
    let mut extended_rcode = None;
    for index in 0..count(6) + count(8) + count(10) {
        let owner_start = offset;
        let (end, owner) = read_name(bytes, offset)?;
        offset = end;
        let header = bytes.get(offset..offset + 10).ok_or("truncated diagnostic record")?;
        let length = u16::from_be_bytes([header[8], header[9]]) as usize;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        offset += 10;
        let data = bytes.get(offset..offset + length).ok_or("truncated diagnostic record data")?;
        if index < count(6) && kind == query_kind && (owner != expected_owner || header[2..4] != [0, 1]) {
            return Err("diagnostic requested record owner or class mismatch".into());
        }
        if kind == 48 && (length < 5 || data[2] != 3) {
            return Err("invalid diagnostic DNSKEY record".into());
        }
        if kind == 41 {
            if extended_rcode.is_some() || index < count(6) + count(8)
                || bytes[owner_start] != 0 || header[5] != 0 {
                return Err("invalid diagnostic EDNS record".into());
            }
            extended_rcode = Some(header[4] as u16);
            let mut option = 0;
            while option < data.len() {
                let option_header = data.get(option..option + 4).ok_or("truncated diagnostic EDNS option")?;
                let code = u16::from_be_bytes([option_header[0], option_header[1]]);
                let length = u16::from_be_bytes([option_header[2], option_header[3]]) as usize;
                if code == 15 && length < 2 { return Err("invalid diagnostic extended DNS error".into()); }
                data.get(option + 4..option + 4 + length).ok_or("truncated diagnostic EDNS option data")?;
                option += 4 + length;
            }
        }
        offset += length;
    }
    if offset != bytes.len() { return Err("trailing diagnostic DNS bytes".into()); }
    let message = crate::wire::read(bytes)?;
    let rcode = ((extended_rcode.unwrap_or(0)) << 4) | message.rcode as u16;
    Ok(Parsed { message, rcode })
}

fn read_name(bytes: &[u8], offset: usize) -> Result<(usize, Vec<u8>)> {
    let mut cursor = offset;
    let mut end = None;
    let mut length = 0usize;
    let mut canonical = Vec::new();
    for _ in 0..128 {
        let byte = *bytes.get(cursor).ok_or("truncated diagnostic name")?;
        if byte == 0 { canonical.push(0); return Ok((end.unwrap_or(cursor + 1), canonical)); }
        if byte & 0xc0 == 0xc0 {
            let low = *bytes.get(cursor + 1).ok_or("truncated diagnostic name pointer")?;
            let target = ((byte as usize & 0x3f) << 8) | low as usize;
            // DNS compression only refers backwards; this also excludes loops.
            if target >= cursor || target < 12 { return Err("invalid diagnostic name pointer".into()); }
            end.get_or_insert(cursor + 2); cursor = target;
        } else {
            if byte > 63 { return Err("invalid diagnostic label".into()); }
            cursor += 1;
            bytes.get(cursor..cursor + byte as usize).ok_or("truncated diagnostic label")?;
            canonical.push(byte);
            canonical.extend(bytes[cursor..cursor + byte as usize].iter().map(u8::to_ascii_lowercase));
            length += byte as usize + 1;
            if length > 254 { return Err("oversized diagnostic name".into()); }
            cursor += byte as usize;
        }
    }
    Err("diagnostic name pointer depth exceeded".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_includes_counts_but_not_network_identity_or_free_text() {
        let snapshot = json!({
            "installed": true, "version": "0.8.18", "previous_error": {"message":"private.invalid"},
            "activity":[{"domain":"private.invalid"}], "preferences":{"zones":["private.invalid"]},
            "status": {"running":true, "phase":"recursive_local_root", "queries":42,
                "fallback_label":"personal-label", "message":"private.invalid", "root":{"source":"private.invalid"},
                "health":{"state":"degraded", "last_error":"private.invalid", "network_failure":"private.invalid",
                    "probes":[{"name":"private.invalid"}],"upstream_observations":{"name":"private.invalid"}}}
        });
        let network = json!({"lan":[{"interface":"personal-wifi","address":"192.0.2.4"}],
            "route":{"default_servers":["192.0.2.1"],"local_default":false,"message":"private.invalid"}});
        let report = summary(&snapshot, &network);
        assert_eq!(report["status"]["queries"], 42);
        assert_eq!(report["status"]["health"]["state"], "degraded");
        assert_eq!(report["previous_error_present"], true);
        assert_eq!(report["network"]["route"]["default_server_count"], 1);
        assert_eq!(report["network"]["lan_address_count"], 1);
        let text = report.to_string();
        for marker in ["private.invalid", "personal-wifi", "personal-label", "192.0.2."] {
            assert!(!text.contains(marker));
        }
        let unknown = summary(&json!({"version":"private.invalid"}), &json!({"pending":true}));
        assert!(unknown["service_version"].is_null());
        assert!(unknown["network"]["route"]["default_server_count"].is_null());
        assert!(unknown["network"]["route"]["local_default"].is_null());
    }
    /// Four independent loopback paths sharing one high test port. No listener
    /// binds a LAN address, and no external authority is involved.
    fn local_listeners() -> (UdpSocket, std::net::TcpListener, UdpSocket, std::net::TcpListener) {
        for _ in 0..32 {
            let tcp4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = tcp4.local_addr().unwrap().port();
            if let (Ok(udp4), Ok(tcp6), Ok(udp6)) = (
                UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)),
                std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, port)),
                UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, port)),
            ) { return (udp4, tcp4, udp6, tcp6); }
        }
        panic!("four loopback test listeners could not share a high port");
    }
    fn fixed_kind(query: &[u8]) -> u16 {
        assert_eq!(query[2..4], [1, 0], "RD only: validation must not be disabled");
        assert_eq!(query[query.len()-4..], [128, 0, 0, 0], "DNSSEC DO is requested");
        assert_eq!(&query[12..25], b"\x06korben\x04info\0", "the target remains fixed");
        let end = query.len() - 11;
        u16::from_be_bytes([query[end-4], query[end-3]])
    }
    fn fixed_reply(query: &[u8], rcode: u8) -> Vec<u8> {
        fixed_kind(query);
        let mut reply = query[..query.len()-11].to_vec();
        reply[2] = 0x81; reply[3] = 0x80 | rcode; reply[11] = 0;
        reply
    }
    fn fixed_ede_reply(query: &[u8]) -> Vec<u8> {
        let kind = fixed_kind(query);
        let mut reply = fixed_reply(query, 2);
        let code = match kind { 1 => 6u16, 28 => 9, _ => 22 };
        let mut option = vec![0, 15, 0, 8]; option.extend(code.to_be_bytes()); option.extend(b"secret");
        opt(&mut reply, 0, &option);
        reply
    }
    fn serve_local_udp(socket: UdpSocket, reply: Option<fn(&[u8]) -> Vec<u8>>) -> std::thread::JoinHandle<()> {
        socket.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        std::thread::spawn(move || {
            let mut kinds = Vec::new();
            for _ in 0..3 {
                let mut bytes = [0; 512]; let (n, client) = socket.recv_from(&mut bytes).unwrap();
                kinds.push(fixed_kind(&bytes[..n]));
                if let Some(reply) = reply { socket.send_to(&reply(&bytes[..n]), client).unwrap(); }
            }
            kinds.sort(); assert_eq!(kinds, [1, 6, 28]);
            // Silence must stay silence until the clients' shared budget is
            // exhausted; closing now would instead generate an ICMP refusal.
            if reply.is_none() { std::thread::sleep(Duration::from_millis(3300)); }
        })
    }
    fn serve_local_tcp(listener: std::net::TcpListener, reply: Option<fn(&[u8]) -> Vec<u8>>) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let mut held = Vec::new(); let mut kinds = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
                let mut length = [0; 2]; stream.read_exact(&mut length).unwrap();
                let mut query = vec![0; u16::from_be_bytes(length) as usize]; stream.read_exact(&mut query).unwrap();
                kinds.push(fixed_kind(&query));
                if let Some(reply) = reply {
                    let bytes = reply(&query); stream.write_all(&(bytes.len() as u16).to_be_bytes()).unwrap();
                    stream.write_all(&bytes).unwrap();
                } else { held.push(stream); }
            }
            kinds.sort(); assert_eq!(kinds, [1, 6, 28]);
            if reply.is_none() { std::thread::sleep(Duration::from_millis(3300)); }
        })
    }
    fn noerror(query: &[u8]) -> Vec<u8> { fixed_reply(query, 0) }
    fn refused_reply(query: &[u8]) -> Vec<u8> { fixed_reply(query, 5) }
    fn servfail_reply(query: &[u8]) -> Vec<u8> { fixed_reply(query, 2) }
    #[test]
    fn fixed_domain_probes_keep_validation_and_export_numeric_ede_only() {
        let (udp4, tcp4, udp6, tcp6) = local_listeners(); let port = udp4.local_addr().unwrap().port();
        let peers = [serve_local_udp(udp4, Some(fixed_ede_reply)), serve_local_tcp(tcp4, Some(fixed_ede_reply)),
            serve_local_udp(udp6, Some(fixed_ede_reply)), serve_local_tcp(tcp6, Some(fixed_ede_reply))];
        let probes = capture_test_domain(port); for peer in peers { peer.join().unwrap(); }
        assert_eq!(probes.len(), 12);
        let combinations: std::collections::BTreeSet<_> = probes.iter().map(|p| (p.family, p.transport, p.query_type)).collect();
        assert_eq!(combinations.len(), 12, "every family/transport/type appears exactly once");
        for probe in &probes {
            let code = match probe.query_type { "A" => 6, "AAAA" => 9, "SOA" => 22, _ => panic!("unexpected type") };
            assert_eq!(probe.name, "korben.info"); assert_eq!(probe.address.port(), port);
            assert!(probe.address.ip().is_loopback() && probe.recursion_desired && !probe.checking_disabled);
            assert_eq!(probe.family, if probe.address.is_ipv4() { "ipv4" } else { "ipv6" });
            assert!(matches!(probe.transport, "udp" | "tcp"));
            assert_eq!(probe.rcode, Some(2)); assert_eq!(probe.extended_errors, [code]);
        }
        assert!(!serde_json::to_string(&probes).unwrap().contains("secret"));
        assert!(capture_test_domain(0).is_empty());
    }
    #[test]
    fn twelve_silent_local_domain_queries_share_one_budget() {
        let (udp4, tcp4, udp6, tcp6) = local_listeners(); let port = udp4.local_addr().unwrap().port();
        let peers = [serve_local_udp(udp4, None), serve_local_tcp(tcp4, None),
            serve_local_udp(udp6, None), serve_local_tcp(tcp6, None)];
        let start = Instant::now(); let probes = capture_test_domain(port);
        assert!(start.elapsed() >= Duration::from_millis(2800));
        assert!(start.elapsed() < Duration::from_millis(4700));
        assert_eq!(probes.len(), 12);
        assert!(probes.iter().all(|probe| probe.error.is_some() && !probe.response_received));
        for peer in peers { peer.join().unwrap(); }
    }
    #[test]
    fn local_ipv4_success_does_not_hide_ipv6_timeout_or_refusal() {
        let (udp4, tcp4, udp6, tcp6) = local_listeners(); let port = udp4.local_addr().unwrap().port();
        let peers = [serve_local_udp(udp4, Some(noerror)), serve_local_tcp(tcp4, Some(noerror)),
            serve_local_udp(udp6, None), serve_local_tcp(tcp6, Some(refused_reply))];
        let probes = capture_test_domain(port);
        for probe in &probes {
            if probe.family == "ipv4" { assert!(probe.error.is_none() && probe.response_received); assert_eq!(probe.rcode, Some(0)); }
            else if probe.transport == "udp" { assert!(probe.error.is_some() && !probe.response_received); assert_eq!(probe.rcode, None); }
            else { assert!(probe.error.is_none() && probe.response_received); assert_eq!(probe.rcode, Some(5)); }
        }
        for peer in peers { peer.join().unwrap(); }
    }
    #[test]
    fn local_transport_differences_keep_their_exact_family_and_rcode() {
        let (udp4, tcp4, udp6, tcp6) = local_listeners(); let port = udp4.local_addr().unwrap().port();
        let peers = [serve_local_udp(udp4, Some(refused_reply)), serve_local_tcp(tcp4, Some(noerror)),
            serve_local_udp(udp6, Some(noerror)), serve_local_tcp(tcp6, Some(servfail_reply))];
        let probes = capture_test_domain(port);
        assert_eq!(probes.len(), 12);
        for probe in &probes {
            let expected = match (probe.family, probe.transport) {
                ("ipv4", "udp") => 5, ("ipv6", "tcp") => 2,
                ("ipv4", "tcp") | ("ipv6", "udp") => 0, _ => panic!("unexpected path"),
            };
            assert!(probe.error.is_none() && probe.response_received); assert_eq!(probe.rcode, Some(expected));
        }
        for peer in peers { peer.join().unwrap(); }
    }
    #[test]
    fn outbound_denials_exclude_local_probes_and_timeouts() {
        let mut probes: Vec<_> = authoritative_specs().iter().map(empty_probe).collect();
        for probe in &mut probes {
            probe.error = Some(match (probe.family, probe.transport) {
                ("ipv4", "tcp") => network_error(std::io::Error::from_raw_os_error(10013)),
                ("ipv4", "udp") => "diagnostic UDP timeout".into(),
                _ => "diagnostic network unreachable".into(),
            });
        }
        let mut local = probes[0].clone();
        local.scope = "local";
        local.error = Some(ACCESS_DENIED_10013.into());
        probes.push(local);
        let report = summarize(probes, vec![], BUDGET);
        assert_eq!(report.authority_access_denied_10013, 4);
        assert!(report.capabilities.iter().all(|cap| cap.authoritative_replies == 0));
    }
    #[test]
    fn only_known_network_errors_are_normalized_and_resource_errors_stay_unknown() {
        for kind in [std::io::ErrorKind::HostUnreachable, std::io::ErrorKind::NetworkUnreachable,
            std::io::ErrorKind::NetworkDown] {
            assert_eq!(network_error(std::io::Error::from(kind)), "diagnostic network unreachable");
        }
        assert_eq!(network_error(std::io::Error::from_raw_os_error(10049)), "diagnostic network unreachable");
        assert_eq!(network_error(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
            "diagnostic connection refused");
        for kind in [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::OutOfMemory,
            std::io::ErrorKind::PermissionDenied] {
            assert!(!network_error(std::io::Error::from(kind)).starts_with("diagnostic "));
        }
    }
    fn spec(address: SocketAddr, transport: Transport) -> Spec {
        Spec { target: "test", address, name: "com", kind: 48, local: false, cd: false, transport }
    }
    fn answer(query: &[u8], truncated: bool) -> Vec<u8> {
        let mut bytes = query[..query.len() - 11].to_vec();
        bytes[2] = 0x84 | if truncated { 2 } else { 0 }; bytes[3] = 0;
        bytes[7] = if truncated { 0 } else { 1 }; bytes[11] = 0;
        if !truncated { bytes.extend([0xc0, 12, 0, 48, 0, 1, 0, 0, 0, 30, 0, 5, 1, 0, 3, 13, 1]); }
        bytes
    }
    fn opt(response: &mut Vec<u8>, extended_rcode: u8, options: &[u8]) {
        response[11] += 1;
        response.extend([0, 0, 41, 4, 208, extended_rcode, 0, 128, 0]);
        response.extend((options.len() as u16).to_be_bytes()); response.extend(options);
    }
    #[test]
    fn direct_questions_do_not_request_recursion_or_disable_validation() {
        let q = question(&spec(([127, 0, 0, 1], 53).into(), Transport::Udp));
        assert_eq!(q[2..4], [0, 0]);
        let mut local = spec(([127, 0, 0, 1], 53).into(), Transport::Udp);
        local.local = true; local.cd = true;
        let q = question(&local); assert_eq!(q[2..4], [1, 16]);
    }
    #[test]
    fn mismatched_forged_and_malformed_packets_never_establish_capability() {
        let q = question(&spec(([127, 0, 0, 1], 53).into(), Transport::Udp));
        let a = answer(&q, false); assert!(parse(&a, &q).is_ok());
        for index in [0, 13] { let mut bad = a.clone(); bad[index] ^= 1; assert!(parse(&bad, &q).is_err()); }
        let mut bad = a.clone(); bad[2] &= !128; assert!(parse(&bad, &q).is_err());
        assert!(parse(&a[..a.len() - 1], &q).is_err());
        let mut bad = a.clone(); bad.extend([0]); assert!(parse(&bad, &q).is_err());
        let mut bad = a.clone(); let at = q.len() - 11; bad[at + 1] = at as u8;
        assert!(parse(&bad, &q).is_err());
        let mut bad = a.clone(); bad[at + 1] = 13;
        assert!(parse(&bad, &q).is_err());
        let mut bad = a.clone(); bad[at + 3] = 1;
        assert!(parse(&bad, &q).is_ok()); // Different answer kind is harmless, never DNSKEY capability.
        let mut bad = a.clone(); bad[at + 5] = 3;
        assert!(parse(&bad, &q).is_err());
    }
    #[test]
    fn edns_extended_rcode_and_ede_are_parsed_with_strict_option_bounds() {
        let q = question(&spec(([127, 0, 0, 1], 53).into(), Transport::Udp));
        let mut a = answer(&q, false); a[3] = 2;
        opt(&mut a, 1, &[0, 15, 0, 3, 0, 7, b'x']);
        let parsed = parse(&a, &q).unwrap();
        assert_eq!(parsed.rcode, 18); assert_eq!(parsed.message.errors, [7]);
        let mut duplicate = a.clone(); opt(&mut duplicate, 0, &[]);
        assert!(parse(&duplicate, &q).is_err());
        for options in [&[0, 15, 0, 1, 0][..], &[0, 15, 0, 12, 0, 7][..], &[0, 15, 0][..]] {
            let mut bad = answer(&q, false); opt(&mut bad, 0, options);
            assert!(parse(&bad, &q).is_err());
        }
    }
    #[test]
    fn connected_udp_ignores_foreign_sender_and_wrong_id_then_accepts_peer() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let mut q = [0; 512]; let (n, client) = server.recv_from(&mut q).unwrap();
            let mut forged = answer(&q[..n], false); forged[0] ^= 1;
            server.send_to(&forged, client).unwrap();
            let foreign = UdpSocket::bind("127.0.0.1:0").unwrap();
            foreign.send_to(&answer(&q[..n], true), client).unwrap();
            std::thread::sleep(Duration::from_millis(15));
            server.send_to(&answer(&q[..n], false), client).unwrap();
        });
        let result = probe(spec(address, Transport::Udp), Duration::from_millis(300));
        peer.join().unwrap();
        assert!(result.error.is_none()); assert_eq!(result.truncated, Some(false));
        assert_eq!(result.answer_types, [48]);
    }
    #[test]
    fn udp_truncation_is_visible_and_never_counted_as_success() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap(); let address = server.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let mut q = [0; 512]; let (n, client) = server.recv_from(&mut q).unwrap();
            server.send_to(&answer(&q[..n], true), client).unwrap();
        });
        let result = probe(spec(address, Transport::Udp), Duration::from_millis(300)); peer.join().unwrap();
        let report = summarize(vec![result], vec![], Duration::ZERO);
        assert_eq!(report.capabilities[0].truncated_replies, 1);
        assert_eq!(report.capabilities[0].authoritative_replies, 0);
        assert!(!report.direct_answers_dnssec_validated);
    }
    #[test]
    fn udp_timeout_and_tcp_success_are_independent_observations() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let address = listener.local_addr().unwrap();
        let udp_server = UdpSocket::bind(address).unwrap();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap(); let mut n = [0; 2]; stream.read_exact(&mut n).unwrap();
            let mut q = vec![0; u16::from_be_bytes(n) as usize]; stream.read_exact(&mut q).unwrap();
            let a = answer(&q, false); stream.write_all(&(a.len() as u16).to_be_bytes()).unwrap();
            for chunk in a.chunks(3) { stream.write_all(chunk).unwrap(); }
        });
        let start = Instant::now();
        let udp = probe(spec(address, Transport::Udp), Duration::from_millis(80));
        assert!(!udp.response_received && udp.error.is_some()); assert!(start.elapsed() < Duration::from_millis(500));
        let tcp = probe(spec(address, Transport::Tcp), Duration::from_millis(300)); peer.join().unwrap(); drop(udp_server);
        assert!(tcp.response_received && tcp.error.is_none());
        assert_eq!(tcp.answer_types, [48]);
    }
    #[test]
    fn tcp_deadline_is_global_even_when_peer_drips_bytes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let address = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap(); let mut n = [0; 2]; stream.read_exact(&mut n).unwrap();
            let mut q = vec![0; u16::from_be_bytes(n) as usize]; stream.read_exact(&mut q).unwrap();
            let a = answer(&q, false); let mut frame = (a.len() as u16).to_be_bytes().to_vec(); frame.extend(a);
            for byte in frame { if stream.write_all(&[byte]).is_err() { break; }
                std::thread::sleep(Duration::from_millis(20)); }
        });
        let start = Instant::now();
        let result = probe(spec(address, Transport::Tcp), Duration::from_millis(90));
        assert!(result.error.is_some() && !result.response_received);
        assert!(start.elapsed() < Duration::from_millis(350)); peer.join().unwrap();
    }
    #[test]
    fn tcp_refuses_oversized_frames_before_allocation_or_payload_wait() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let address = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap(); let mut n = [0; 2]; stream.read_exact(&mut n).unwrap();
            let mut q = vec![0; u16::from_be_bytes(n) as usize]; stream.read_exact(&mut q).unwrap();
            stream.write_all(&u16::MAX.to_be_bytes()).unwrap();
        });
        let result = probe(spec(address, Transport::Tcp), Duration::from_millis(300)); peer.join().unwrap();
        assert!(result.error.unwrap().contains("frame length"));
    }
    #[test]
    fn private_policy_reads_fail_closed_and_use_label_boundaries() {
        assert!(!local_allowed("iana.org", None));
        assert!(!local_allowed("iana.org", Some(&["org".into()])));
        assert!(!local_allowed("iana.org", Some(&["iana.org".into()])));
        assert!(local_allowed("iana.org", Some(&["notiana.org".into()])));
        assert!(local_allowed("ripe.net", Some(&[])));
        assert!(capture_authorities_test(&[]).probes.is_empty());
    }
    #[test]
    fn separate_diagnostic_process_does_not_assume_unknown_filters_allow_cd() {
        let mut preferences = crate::preferences::Preferences::default();
        assert!(preferences_allow("iana.org", Some(&preferences)));
        assert!(!preferences_allow("iana.org", None));
        preferences.filtering.enabled = true;
        assert!(!preferences_allow("iana.org", Some(&preferences)));
        preferences.filtering.allow = vec!["iana.org".into()];
        assert!(preferences_allow("iana.org", Some(&preferences)));
        assert!(preferences_allow("www.iana.org", Some(&preferences)));
        assert!(!preferences_allow("notiana.org", Some(&preferences)));
        assert!(!preferences_allow("ripe.net", Some(&preferences)));
        preferences.filtering.enabled = false;
        preferences.zones.push(crate::preferences::Zone { suffix: "org".into(), records: Vec::new() });
        assert!(!preferences_allow("iana.org", Some(&preferences)));
    }
    #[test]
    fn loopback_authority_helper_preserves_matching_transport_differences() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let address = listener.local_addr().unwrap();
        let socket = UdpSocket::bind(address).unwrap();
        let peer = std::thread::spawn(move || {
            let mut q = [0; 512]; let (n, client) = socket.recv_from(&mut q).unwrap();
            assert_eq!(q[2..4], [0, 0]); socket.send_to(&answer(&q[..n], true), client).unwrap();
            let (mut stream, _) = listener.accept().unwrap(); let mut size = [0; 2]; stream.read_exact(&mut size).unwrap();
            let mut q = vec![0; u16::from_be_bytes(size) as usize]; stream.read_exact(&mut q).unwrap();
            let a = answer(&q, false); stream.write_all(&(a.len() as u16).to_be_bytes()).unwrap(); stream.write_all(&a).unwrap();
        });
        let report = capture_authorities_test(&[("mock-tld", "com", address)]); peer.join().unwrap();
        assert_eq!(report.probes.len(), 2);
        assert_eq!(report.capabilities[0].truncated_replies, 1);
        assert_eq!(report.capabilities[0].authoritative_replies, 0);
        assert_eq!(report.capabilities[1].authoritative_replies, 1);
        assert!(report.probes.iter().all(|p| !p.checking_disabled && !p.recursion_desired));
    }
    #[test]
    fn twenty_silent_tcp_peers_share_one_parallel_three_second_budget() {
        // Keep all accepted sockets open without a single response byte. The
        // clients must close within one batch budget, not 20 sequential ones.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let address = listener.local_addr().unwrap();
        let (ready, waiting) = std::sync::mpsc::channel();
        let (done, stop) = std::sync::mpsc::channel();
        let peer = std::thread::spawn(move || {
            let sockets: Vec<_> = (0..20).map(|_| listener.accept().unwrap().0).collect();
            ready.send(()).unwrap(); let _ = stop.recv_timeout(Duration::from_secs(8)); drop(sockets);
        });
        let start = Instant::now();
        let report = run((0..20).map(|_| spec(address, Transport::Tcp)).collect());
        waiting.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(start.elapsed() >= Duration::from_millis(2800));
        assert!(start.elapsed() < Duration::from_millis(4700));
        assert_eq!(report.len(), 20); assert!(report.iter().all(|p| p.error.is_some() && !p.response_received));
        done.send(()).unwrap(); peer.join().unwrap();
    }
    #[test]
    fn cd_comparison_is_only_a_validation_hint_and_requires_matching_success() {
        let mut local = spec(([127, 0, 0, 1], 53).into(), Transport::Udp);
        local.local = true; local.name = "iana.org"; local.kind = 6;
        let mut normal = empty_probe(&local); normal.response_received = true;
        normal.rcode = Some(2); normal.truncated = Some(false);
        local.cd = true;
        let mut unchecked = empty_probe(&local); unchecked.response_received = true;
        unchecked.rcode = Some(0); unchecked.truncated = Some(false); unchecked.answer_types = vec![6];
        let report = summarize(vec![normal.clone(), unchecked.clone()], vec![], Duration::ZERO);
        assert_eq!(report.local_validation_difference, ["iana.org"]);
        assert!(!report.direct_answers_dnssec_validated);
        for mode in 0..3 {
            let mut bad = unchecked.clone();
            match mode { 0 => bad.truncated = Some(true), 1 => bad.answer_types.clear(), _ => bad.error = Some("timeout".into()) }
            assert!(summarize(vec![normal.clone(), bad], vec![], Duration::ZERO).local_validation_difference.is_empty());
        }
        normal.rcode = Some(0);
        assert!(summarize(vec![normal, unchecked], vec![], Duration::ZERO).local_validation_difference.is_empty());
    }
}
