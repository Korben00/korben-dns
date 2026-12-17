use crate::{
    activity, atomic_write, capture, config,
    inspection::Inspector,
    ipc::{Request, Server},
    now, os, preferences,
    proc::Process,
    startup_diagnostics::{unbound_error, Observation, Stage, Step, Trace},
    read_bounded, root, service, Paths, Result, Status,
};
use serde_json::{json, Value};
use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
static STOP: AtomicBool = AtomicBool::new(false);
/// No DNS fallback: the message names the cause and what is left untouched.
pub const CLOCK_ERROR: &str = "The system clock is wrong: DNSSEC signatures look expired or not yet valid. DNS stays unavailable until the time is corrected; the network DNS settings are left as they are.";
pub fn request_shutdown() {
    STOP.store(true, Ordering::Relaxed);
}
#[cfg(unix)]
extern "C" fn signal(_: libc::c_int) {
    request_shutdown();
}
fn signals() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGINT, signal as libc::sighandler_t);
        libc::signal(libc::SIGTERM, signal as libc::sighandler_t);
    }
}

pub fn query(name: &str, kind: &str) -> Result<Vec<u8>> {
    query_flags(name, kind, false)
}
/// With checking disabled, the engine returns what the servers publish,
/// signatures included, without validating it.
fn query_flags(name: &str, kind: &str, checking_disabled: bool) -> Result<Vec<u8>> {
    let mut data = local_question(name, kind)?;
    data[2] = 1;
    data[3] = if checking_disabled { 0x30 } else { 0x20 };
    data[11] = 1;
    data.extend([0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
    Ok(data)
}
fn local_question(name: &str, kind: &str) -> Result<Vec<u8>> {
    let kind: u16 = match kind {
        "A" => 1,
        "AAAA" => 28,
        "DNSKEY" => 48,
        "SOA" => 6,
        "HTTPS" => 65,
        _ => return Err("Unsupported DNS record type".into()),
    };
    let mut data = vec![0x4b, 0x44, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    if name != "." {
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            {
                return Err("Invalid DNS name".into());
            }
            data.push(label.len() as u8);
            data.extend(label.as_bytes());
        }
    }
    if data.len() > 266 {
        return Err("DNS name is too long".into());
    }
    data.push(0);
    data.extend(kind.to_be_bytes());
    data.extend([0, 1]);
    Ok(data)
}
fn skip_name(data: &[u8], mut offset: usize) -> Result<usize> {
    for _ in 0..128 {
        let byte = *data.get(offset).ok_or("Truncated DNS name")?;
        if byte == 0 {
            return Ok(offset + 1);
        }
        if byte & 0xc0 == 0xc0 {
            if offset + 1 >= data.len() {
                return Err("Truncated DNS pointer".into());
            }
            return Ok(offset + 2);
        }
        if byte > 63 {
            return Err("Invalid DNS label".into());
        }
        offset += byte as usize + 1;
    }
    Err("DNS name exceeds its limit".into())
}
fn clock_rejected(answer: &Value) -> bool {
    answer["ede"].as_array().is_some_and(|codes| {
        crate::wire::clock_rejected(
            &codes
                .iter()
                .filter_map(|c| c.as_u64().and_then(|c| u16::try_from(c).ok()))
                .collect::<Vec<_>>(),
        )
    })
}
pub fn response(bytes: &[u8]) -> Result<Value> {
    if bytes.len() < 12 || bytes[..2] != [0x4b, 0x44] || bytes[2] & 0x80 == 0 {
        return Err("Invalid DNS response".into());
    }
    let extended = crate::wire::read(bytes)?.errors;
    let mut offset = 12;
    for _ in 0..u16::from_be_bytes([bytes[4], bytes[5]]) {
        offset = skip_name(bytes, offset)? + 4;
    }
    let mut addresses = Vec::new();
    let mut serial = None;
    for _ in 0..u16::from_be_bytes([bytes[6], bytes[7]]) {
        offset = skip_name(bytes, offset)?;
        if offset + 10 > bytes.len() {
            return Err("Truncated DNS answer".into());
        }
        let kind = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let n = u16::from_be_bytes([bytes[offset + 8], bytes[offset + 9]]) as usize;
        let start = offset + 10;
        if start + n > bytes.len() {
            return Err("Truncated DNS data".into());
        }
        if kind == 1 && n == 4 {
            addresses.push(
                std::net::Ipv4Addr::new(
                    bytes[start],
                    bytes[start + 1],
                    bytes[start + 2],
                    bytes[start + 3],
                )
                .to_string(),
            );
        }
        if kind == 28 && n == 16 {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&bytes[start..start + 16]);
            addresses.push(std::net::Ipv6Addr::from(ip).to_string());
        }
        if kind == 6 {
            let x = skip_name(bytes, skip_name(bytes, start)?)?;
            if x + 20 > start + n {
                return Err("Truncated SOA".into());
            }
            serial = Some(u32::from_be_bytes(bytes[x..x + 4].try_into().unwrap()));
        }
        offset = start + n;
    }
    let code = bytes[3] & 15;
    Ok(
        json!({"rcode":code,"result":match code {0=>"NOERROR",2=>"SERVFAIL",3=>"NXDOMAIN",5=>"REFUSED",_=>"ERROR"},"ad":bytes[3]&32!=0,"addresses":addresses,"serial":serial,"bytes":bytes.len(),"ede":extended}),
    )
}
fn probe_bytes(port: u16, wire: &[u8]) -> Result<Vec<u8>> {
    local_exchange(port, wire, Duration::from_secs(8), &mut None).map_err(|error| error.to_string())
}
fn local_exchange(port: u16, wire: &[u8], timeout: Duration, stage: &mut Option<Stage>) -> std::io::Result<Vec<u8>> {
    *stage = Some(Stage::Bind);
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    *stage = Some(Stage::Configure);
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    *stage = Some(Stage::Connect);
    socket.connect(("127.0.0.1", port))?;
    *stage = Some(Stage::Send);
    socket.send(wire)?;
    *stage = Some(Stage::Receive);
    let mut answer = [0u8; 65535];
    let size = socket.recv(&mut answer)?;
    Ok(answer[..size].to_vec())
}
fn tcp_canary(port: u16, wire: &[u8], stage: &mut Option<Stage>) -> std::io::Result<Vec<u8>> {
    use std::io::ErrorKind;
    let deadline = Instant::now() + Duration::from_secs(1);
    let remaining = || deadline.checked_duration_since(Instant::now()).filter(|time| !time.is_zero())
        .ok_or_else(|| std::io::Error::from(ErrorKind::TimedOut));
    *stage = Some(Stage::Connect);
    let mut stream = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), remaining()?)?;
    *stage = Some(Stage::Configure);
    stream.set_write_timeout(Some(remaining()?))?;
    *stage = Some(Stage::Send);
    let mut frame = (wire.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(wire);
    stream.write_all(&frame)?;
    *stage = Some(Stage::Receive);
    let mut receive = |mut buffer: &mut [u8]| -> std::io::Result<()> {
        while !buffer.is_empty() {
            stream.set_read_timeout(Some(remaining()?))?;
            let size = stream.read(buffer)?;
            if size == 0 { return Err(ErrorKind::UnexpectedEof.into()); }
            buffer = &mut buffer[size..];
        }
        Ok(())
    };
    let mut length = [0; 2];
    receive(&mut length)?;
    let mut answer = vec![0; u16::from_be_bytes(length) as usize];
    receive(&mut answer)?;
    Ok(answer)
}
fn startup_probe(port: u16, wire: Result<Vec<u8>>, seconds: u64, tcp: bool, stage: &mut Option<Stage>) -> std::result::Result<Value, Observation> {
    use std::io::ErrorKind;
    let wire = wire.map_err(|_| Observation::Other)?;
    let exchange = if tcp { tcp_canary(port, &wire, stage) } else { local_exchange(port, &wire, Duration::from_secs(seconds), stage) };
    let bytes = exchange.map_err(|error| match error.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => Observation::Timeout,
        ErrorKind::PermissionDenied => Observation::AccessDenied,
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => Observation::Refused,
        _ => Observation::Other,
    })?;
    *stage = Some(Stage::Decode);
    let answer = response(&bytes).map_err(|_| Observation::InvalidResponse)?;
    *stage = None;
    Ok(answer)
}
fn local_canary(port: u16, tcp: bool, stage: &mut Option<Stage>) -> Observation {
    let question = local_question("health.dns-personnel.test", "A");
    match startup_probe(port, question, 1, tcp, stage) {
        Ok(answer) if answer["rcode"] == 0 && answer["addresses"] == json!(["127.0.0.53"]) => Observation::ExpectedAnswer,
        Ok(_) => Observation::UnexpectedAnswer,
        Err(error) => error,
    }
}
fn query_counter(stats: &str) -> Option<u64> {
    stats.lines().find_map(|line| line.strip_prefix("total.num.queries=")?.trim().parse().ok())
}

fn diagnose_local(paths: &Paths, port: u16, engine: &mut Engine, status: &mut Status) {
    let trace = &mut engine.trace;
    #[cfg(windows)]
    {
        trace.udp_listener = os::windows::dns_listener(port, engine.child.id(), false);
        trace.tcp_listener = os::windows::dns_listener(port, engine.child.id(), true);
        if status.persistent && port == crate::wfp::DNS_PORT {
            trace.engine_local_service = os::windows::process_owner(engine.child.id()).map(|sid| sid == "S-1-5-19");
            trace.wfp_rules_verified = Some(crate::wfp::verify(&paths.unbound()).is_ok());
        }
    }
    let mut counter = || {
        beat(paths, status);
        control(paths, &["stats_noreset"]).ok().and_then(|text| query_counter(&text))
    };
    let before = counter();
    trace.local_canary = Some(local_canary(port, false, &mut trace.udp_io));
    let middle = counter();
    trace.udp_query_delta = middle.zip(before).and_then(|(end, start)| end.checked_sub(start));
    trace.local_canary_tcp = Some(local_canary(port, true, &mut trace.tcp_io));
    trace.tcp_query_delta = counter().zip(middle).and_then(|(end, start)| end.checked_sub(start));
}
/// A validation refused for the dates of a signature, or signatures the
/// servers publish right now that all exclude this computer's time.
fn clock_wrong(port: u16, answer: &Value) -> bool {
    clock_rejected(answer)
        || query_flags(".", "DNSKEY", true)
            .and_then(|wire| probe_bytes(port, &wire))
            .is_ok_and(|bytes| {
                crate::wire::clock_outside(now(), &crate::wire::signature_windows(&bytes))
            })
}
pub fn probe(port: u16, name: &str, kind: &str) -> Result<Value> {
    let start = Instant::now();
    let mut value = response(&probe_bytes(port, &query(name, kind)?)?)?;
    value["duration_ms"] = json!(start.elapsed().as_secs_f64() * 1000.0);
    value["domain"] = json!(name);
    value["type"] = json!(kind);
    Ok(value)
}
pub fn system_test() -> bool {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let name = format!("{}.{}.{sequence}.dns-personnel.test", std::process::id(), now());
    (name.as_str(), 0)
        .to_socket_addrs()
        .is_ok_and(|mut addresses| {
            addresses
                .any(|v| v.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 53)))
        })
}
pub fn connection_test() -> Value {
    check_paths(|| probe(53, "korben.info", "A"), system_test, Duration::from_secs(8))
}

fn check_paths(
    local: impl FnOnce() -> Result<Value>,
    system: impl FnOnce() -> bool + Send + 'static,
    budget: Duration,
) -> Value {
    static SYSTEM_LOOKUP: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let started = Instant::now();
    let (sender, receiver) = std::sync::mpsc::channel();
    let worker = std::thread::Builder::new().name("dns-system-test".into()).spawn(move || {
        if let Ok(guard) = SYSTEM_LOOKUP.try_lock() {
            let result = system();
            drop(guard);
            let _ = sender.send(result);
        }
    });
    let answer = local();
    let route = worker.ok().and_then(|_| {
        receiver.recv_timeout(budget.saturating_sub(started.elapsed())).ok()
    });
    json!({"local":answer.as_ref().ok(),"local_error":answer.as_ref().err(),"system_uses_app":route})
}

pub fn doh_test(
    paths: &Paths,
    port: u16,
    name: &str,
    kind: &str,
    ca: &std::path::Path,
) -> Result<Value> {
    let prefix = paths
        .state
        .join(format!("probe-{}-{}", std::process::id(), now()));
    let input = prefix.with_extension("query");
    let output = prefix.with_extension("reply");
    let headers = prefix.with_extension("headers");
    let result = (|| {
        atomic_write(&input, &query(name, kind)?)?;
        let mut command = Command::new(crate::tool(paths, "curl"));
        command
            .args([
                "--disable",
                "--globoff",
                "--silent",
                "--show-error",
                "--fail",
                "--http2",
                "--noproxy",
                "*",
                "--proxy",
                "",
                "--proto",
                "=https",
                "--connect-timeout",
                "3",
                "--max-time",
                "20",
                "--max-filesize",
                "65535",
                "--header",
                "Content-Type: application/dns-message",
                "--header",
                "Accept: application/dns-message",
                "--cacert",
            ])
            .arg(ca);
        if cfg!(windows) {
            // This pinned loopback CA has no CRL/OCSP service. Schannel still
            // rejects a revoked certificate, but tolerates unavailable status.
            command.arg("--ssl-revoke-best-effort");
        }
        let status = capture(
            command
                .arg("--data-binary")
                .arg(format!("@{}", input.display()))
                .arg("--output")
                .arg(&output)
                .arg("--dump-header")
                .arg(&headers)
                .args(["--write-out", "%{http_code} %{http_version}"])
                .arg(format!("https://127.0.0.1:{port}/dns-query")),
            paths,
            23,
        )?;
        if status.trim() != "200 2" {
            return Err("The local DoH endpoint did not negotiate HTTP/2".into());
        }
        if !String::from_utf8_lossy(&read_bounded(&headers, 8192)?)
            .to_ascii_lowercase()
            .lines()
            .any(|v| v.starts_with("content-type:") && v.contains("application/dns-message"))
        {
            return Err("Invalid DoH content type".into());
        }
        let mut value = response(&read_bounded(&output, 65535)?)?;
        if value["rcode"] != 0 {
            return Err(format!("DoH DNS response: {}", value["result"]));
        }
        value["http2"] = json!(true);
        value["tls_verified"] = json!(true);
        Ok(value)
    })();
    for path in [input, output, headers] {
        let _ = fs::remove_file(path);
    }
    result
}
pub fn control(paths: &Paths, arguments: &[&str]) -> Result<String> {
    // A complete RPZ can contain hundreds of thousands of records. Loading it
    // on Windows (including x64 emulation) needs more than the command budget
    // used by tiny status/set_option requests. Keep it below the 30 s guard.
    let seconds = if cfg!(windows) && arguments.first() == Some(&"fast_reload") {
        12
    } else {
        4
    };
    capture(
        Command::new(paths.control())
            .arg("-c")
            .arg(paths.config())
            .args(arguments),
        paths,
        seconds,
    )
}
/// An idempotent root reload may have applied even when its control client
/// timed out. Retry each bounded step with its own guard heartbeat.
fn control_retry(paths: &Paths, arguments: &[&str], status: &mut Status) -> Result<String> {
    let mut last_error = String::new();
    for attempt in 0..3 {
        beat(paths, status);
        match control(paths, arguments) {
            Ok(value) => return Ok(value),
            Err(error) => last_error = error,
        }
        if attempt < 2 { std::thread::sleep(Duration::from_millis(100)); }
    }
    Err(last_error)
}

fn root_configuration_matches(zones: &str, serial: Option<u32>) -> bool {
    let root = zones.lines().find_map(|line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        (fields.first() == Some(&".")).then_some(fields)
    });
    match (root, serial) {
        (None, None) => true,
        (Some(fields), Some(serial)) => fields.get(1) == Some(&"serial")
            && fields.get(2).and_then(|value| value.parse::<u32>().ok()) == Some(serial),
        _ => false,
    }
}

fn remember_root(paths: &Paths, value: &root::RootVersion) -> Result<()> {
    atomic_write(&paths.state.join("active-root.json"),
        &serde_json::to_vec(&value.meta.sha256).map_err(|error| error.to_string())?)
}

fn rollback_root(active: Option<&root::RootVersion>, in_use: bool, time: u64) -> Option<&root::RootVersion> {
    active.filter(|value| in_use && time.saturating_add(5) < value.meta.expires_at)
}
fn ipv6_upstream() -> bool {
    if !cfg!(windows) {
        return true;
    }
    // A UDP connect only asks the kernel to select a route/source address; it
    // sends no DNS query. Winsock otherwise keeps retrying unusable IPv6 paths.
    UdpSocket::bind("[::]:0")
        .and_then(|socket| {
            socket.connect("[2001:503:ba3e::2:30]:53")?;
            socket.local_addr()
        })
        .is_ok_and(|address| {
            // Site/unique-local virtual addresses do not establish an Internet
            // IPv6 path. Use public global unicast sources for this transport.
            matches!(address.ip(), std::net::IpAddr::V6(ip) if ip.segments()[0] & 0xe000 == 0x2000)
        })
}
fn apply_config(paths: &Paths, port: u16, doh: u16, root: Option<&std::path::Path>, lan: &[preferences::Lan]) -> Result<()> {
    crate::health::configuration_changing();
    let mut text = config::render_with_lan(paths, port, root, false, &os::resolver_user()?, Some(doh), || lan.to_vec())?;
    if cfg!(windows) {
        // Upstream's Winsock event loop has 64 event handles per worker. Reserve
        // room for the loopback/LAN listeners, HTTPS and authenticated control;
        // Unix's socket budgets would silently exhaust the Windows event loop.
        text = text
            .replace("outgoing-range: 1024", "outgoing-range: 24")
            .replace(
                "num-queries-per-thread: 2048",
                "num-queries-per-thread: 128",
            )
            .replace("incoming-num-tcp: 64", "incoming-num-tcp: 4")
            .replace("outgoing-num-tcp: 64", "outgoing-num-tcp: 4");
        if !ipv6_upstream() {
            // Keep ::1 listeners and AAAA answers; restrict only the transport
            // used to contact authorities when the host has no usable v6 route.
            text = text.replacen("server:\n", "server:\n    outgoing-interface: 0.0.0.0\n", 1);
        }
    }
    if UdpSocket::bind("[::1]:0").is_err() {
        text = text
            .lines()
            .filter(|l| !l.trim().starts_with("interface: ::1@"))
            .collect::<Vec<_>>()
            .join("\n")
            .replace("do-ip6: yes", "do-ip6: no")
            + "\n";
    }
    atomic_write(&paths.config(), text.as_bytes())?;
    os::publish_for_resolver(paths)?;
    // See filtering::check_config: the checker reads header-only zone copies.
    let checked = paths.state.join("unbound-check.conf");
    atomic_write(&checked, crate::filtering::check_config(paths, &text)?.as_bytes())?;
    capture(Command::new(paths.checker()).arg(&checked), paths, 5)?;
    Ok(())
}
/// Startup never depends on HTTPS: Windows may already point at localhost,
/// and Schannel's certificate revocation checks also need a working resolver.
/// A stored copy is admitted only after offline DNSSEC/ZONEMD verification;
/// otherwise Unbound starts from the pinned trust anchor and root hints.
fn prepare_cached_root(paths: &Paths) -> Result<root::RootVersion> {
    let current = root::load(paths)?;
    let candidate = root::verify(
        paths,
        &current.zone,
        &current.meta.source,
        Some(&current.meta),
    )?;
    let value = root::promote(paths, candidate)?;
    os::publish_for_resolver(paths)?;
    Ok(value)
}
fn session_enabled(enabled: bool, persistent: bool, ui_alive: bool) -> bool {
    enabled && (!persistent || ui_alive)
}
fn startup_intent(paths: &Paths, persistent: bool) -> Result<bool> {
    Ok(!STOP.load(Ordering::Relaxed)
        && !crate::ui_session::exiting()
        && session_enabled(
            preferences::load(paths)?.enabled,
            persistent,
            crate::ui_session::alive(),
        ))
}
/// Refresh attempts back off while InterNIC stays unreachable (captive
/// portal, outage) instead of hitting it every 30 seconds.
fn retry_delay(failures: u32) -> u64 {
    (30u64 << failures.saturating_sub(1).min(6)).min(1800)
}
struct Engine {
    trace: Trace,
    startup_error: Arc<std::sync::Mutex<Option<Observation>>>,
    child: Process,
    bridge: Option<crate::relay::Bridge>,
    guard: Child,
    logging: Arc<AtomicU64>,
    logging_enabled: bool,
    ipv6_upstream: bool,
    lan: Option<Vec<preferences::Lan>>,
}
impl Engine {
    fn launch(paths: &Paths, port: u16, doh: u16, root: Option<&std::path::Path>, lan: Option<Vec<preferences::Lan>>) -> Result<Self> {
        os::ensure_dns_port_available(paths, port)?;
        let ipv6_upstream = ipv6_upstream();
        apply_config(paths, port, doh, root, lan.as_deref().unwrap_or_default())?;
        let preferences = preferences::load(paths)?;
        let bridge = preferences.relay.as_ref().map(|p| crate::relay::Bridge::launch(paths, p)).transpose()?;
        let mut child = os::spawn_engine(paths, bridge.as_ref())?;
        let logging = Arc::new(AtomicU64::new(preferences.activity_until));
        let deadline = logging.clone();
        let stderr = child.take_stderr().ok_or("Resolver stderr missing")?;
        let log_path = paths.state.join("unbound.log");
        let startup_error = Arc::new(std::sync::Mutex::new(None));
        let observed = startup_error.clone();
        std::thread::spawn(move || {
            for bytes in BufReader::new(stderr)
                .split(b'\n')
                .map_while(std::result::Result::ok)
            {
                if bytes.len() > 8192 {
                    continue;
                }
                let line = String::from_utf8_lossy(&bytes);
                if line.contains(" query: ") || line.contains(" reply: ") {
                    if deadline.load(Ordering::Relaxed) > now() {
                        activity::collect(&line);
                    }
                    continue;
                }
                if let Some(category) = unbound_error(&line) {
                    let mut last = observed.lock().unwrap_or_else(|error| error.into_inner());
                    if last.is_none() || category != Observation::Other { *last = Some(category); }
                }
                if fs::metadata(&log_path).is_ok_and(|v| v.len() > 1048576) {
                    let _ = fs::rename(&log_path, log_path.with_extension("previous.log"));
                }
                if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&log_path) {
                    let _ = writeln!(file, "{line}");
                }
            }
        });
        let mut guard_command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        guard_command
            .arg("guard")
            .arg("--state")
            .arg(&paths.state)
            .arg("--parent")
            .arg(std::process::id().to_string())
            .arg("--child")
            .arg(child.id().to_string())
            .arg("--birth")
            .arg(service::process_birth(child.id())?)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        os::hide_console(&mut guard_command);
        let guard = match guard_command.spawn() {
            Ok(v) => v,
            Err(e) => {
                child.kill();
                return Err(e.to_string());
            }
        };
        Ok(Self {
            trace: Trace::default(),
            startup_error,
            child,
            bridge,
            guard,
            logging_enabled: preferences.logging(),
            logging,
            ipv6_upstream,
            lan: if preferences.share_lan { Some(lan.unwrap_or_default()) } else { lan },
        })
    }
    fn exited(&mut self) -> Result<bool> {
        Ok(self.bridge.as_mut().is_some_and(crate::relay::Bridge::exited) || self.child.exited()?)
    }
    /// `beat` publishes a status heartbeat before each bounded probe: the
    /// guard stops the resolver after 30 s of silence, and one iteration may
    /// take up to 12 s (control 4 s, probe 8 s). The window was 15 s; on a
    /// slow machine Unbound needs longer to load and validate the root copy,
    /// and a crashed Unbound is still reported at once by `exited`.
    fn ready(
        &mut self,
        paths: &Paths,
        port: u16,
        serial: Option<u32>,
        persistent: bool,
        beat: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(60);
        while Instant::now() < end {
            self.trace = Trace { attempts: self.trace.attempts + 1, ..Trace::default() };
            beat()?;
            if !startup_intent(paths, persistent)? {
                return Err("Resolver startup cancelled".into());
            }
            if self.child.exited()? {
                self.trace.step = Some(Step::EngineExited);
                return Err("Unbound exited during startup; see diagnostics".into());
            }
            if self.trace.control(Step::ControlStatus, control(paths, &["status"])).is_some() {
                beat()?;
                let Some(forwards) = self.trace.control(Step::ListForwards, control(paths, &["list_forwards"])) else { continue };
                if !forwards.trim().is_empty() {
                    self.trace.step = Some(Step::UnexpectedForwarder);
                    return Err("Unexpected DNS forwarder configured".into());
                }
                beat()?;
                let zones = self.trace.control(Step::ListAuthZones, control(paths, &["list_auth_zones"]));
                if !zones.as_ref().is_some_and(|text| root_configuration_matches(text, serial)) {
                    if let Some(text) = zones {
                        self.trace.step = Some(if serial.is_none() { Step::UnexpectedZone }
                            else if root_configuration_matches(&text, None) { Step::ZoneMissing }
                            else { Step::ZoneSerialMismatch });
                    }
                    std::thread::sleep(Duration::from_millis(150));
                    continue;
                }
                // The local copy answers without any network access. Direct
                // root recursion must validate the root servers' answers before
                // it takes system DNS: without a network, or with a clock
                // DNSSEC rejects, it would answer SERVFAIL to every name, NTP
                // servers included, and the clock could never be corrected.
                beat()?;
                self.trace.step = Some(Step::RootProbe);
                let answer = startup_probe(port, query(".", "SOA"), 8, false, &mut self.trace.root_io);
                if let Ok(answer) = answer {
                    if self.trace.root_answer(&answer, serial) {
                        return Ok(());
                    }
                    // A signature outside its validity window does not become
                    // valid by waiting: the clock is wrong, say so at once.
                    beat()?;
                    if answer["rcode"] != 0 && clock_wrong(port, &answer) {
                        return Err(CLOCK_ERROR.into());
                    }
                } else {
                    self.trace.error = answer.err();
                    // Fail fast when local port 53 access is actively denied
                    // (e.g. Windows 10013) instead of waiting the full 60 s.
                    if self.trace.attempts >= 2
                        && matches!(
                            self.trace.error,
                            Some(Observation::AccessDenied | Observation::Timeout)
                        )
                    {
                        let mut tcp_stage = None;
                        if local_canary(port, true, &mut tcp_stage) == Observation::AccessDenied {
                            self.trace.local_canary_tcp = Some(Observation::AccessDenied);
                            self.trace.tcp_io = tcp_stage;
                            break;
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        Err(if serial.is_some() {
            "Unbound did not confirm a DNSSEC-validated root zone"
        } else {
            "Unbound validated no answer from the root servers: no network or a wrong clock"
        }
        .into())
    }
    fn reload_root(
        &mut self,
        paths: &Paths,
        port: u16,
        doh: u16,
        root: Option<&root::RootVersion>,
        status: &mut Status,
    ) -> Result<()> {
        beat(paths, status);
        apply_config(paths, port, doh, root.map(|value| value.zone.as_path()), self.lan.as_deref().unwrap_or_default())?;
        control_retry(paths, &["fast_reload"], status)?;
        control_retry(paths, &["flush_zone", "."], status)?;
        let persistent = status.persistent;
        self.ready(paths, port, root.map(|value| value.meta.serial), persistent, &mut || {
            beat(paths, status);
            Ok(())
        })
    }
    fn stop(mut self, paths: &Paths) {
        let _ = self.guard.kill();
        let _ = self.guard.wait();
        let _ = control(paths, &["stop"]);
        self.child.kill();
        activity::clear();
    }
}
fn activation_confirmed(receipt: &Value) -> bool {
    receipt["applied"] == true
        && receipt.get("kept_changes").is_none_or(|count| count.as_u64() == Some(0))
}
fn local_answer(port: u16) -> bool {
    probe(port, "health.dns-personnel.test", "A").is_ok_and(|v| {
        v["addresses"]
            .as_array()
            .is_some_and(|v| v.iter().any(|a| a == "127.0.0.53"))
    })
}
struct StartupIpc<'a> {
    server: &'a Server,
    owner: &'a str,
    pending: Option<(TcpStream, Request)>,
}

fn certificate_view(paths: &Paths) -> Result<Value> {
    Ok(json!({"ca_pem":String::from_utf8_lossy(&read_bounded(&paths.state.join("tls/ca.pem"),65536)?),
              "server_pem":String::from_utf8_lossy(&read_bounded(&paths.state.join("tls/server.pem"),65536)?)}))
}

impl StartupIpc<'_> {
    fn poll(&mut self, paths: &Paths, status: &Status, inspector: &Inspector) -> Result<()> {
        if self.pending.is_some() { return Ok(()); }
        for _ in 0..4 {
            let Some((stream, request)) = self.server.accept()? else { break };
            let result = match request {
                Request::Inspect => snapshot(paths, status, inspector, None),
                Request::Certificate => certificate_view(paths),
                Request::Attach { pid, start_enabled: None } => crate::ui_session::attach(pid, self.owner).and_then(|_| {
                    let mut view = snapshot(paths, status, inspector, None)?;
                    view["attached"] = json!(true);
                    Ok(view)
                }),
                command => {
                    let cancel = matches!(command, Request::Shutdown | Request::Stop);
                    self.pending = Some((stream, command));
                    if cancel { return Err("Resolver startup cancelled".into()); }
                    break;
                }
            };
            Server::reply(stream, result);
        }
        Ok(())
    }

    fn next(&mut self) -> Result<Option<(TcpStream, Request)>> {
        match self.pending.take() {
            Some(command) => Ok(Some(command)),
            None => self.server.accept(),
        }
    }
}

pub(crate) fn classify_authority_startup_block(
    report: &crate::network_diagnostics::Report,
    third_party_loopback: bool,
) -> Option<(&'static str, Trace)> {
    if report.authority_access_denied_10013 > 0 {
        return Some((
            "Local DNS access on port 53 is blocked",
            Trace {
                error: Some(Observation::AccessDenied),
                third_party_loopback_dns: Some(third_party_loopback),
                ..Trace::default()
            },
        ));
    }
    match crate::health::authority_network_failure(&report.probes) {
        Some("AUTHORITATIVE_DNS_REFUSED") => {
            let reason = if third_party_loopback {
                "Local DNS access on port 53 is blocked"
            } else {
                "Direct DNS access on port 53 is refused by the network"
            };
            Some((
                reason,
                Trace {
                    error: Some(Observation::AccessDenied),
                    third_party_loopback_dns: Some(third_party_loopback),
                    ..Trace::default()
                },
            ))
        }
        Some("AUTHORITATIVE_DNS_UNREACHABLE") => Some((
            "Direct DNS access on port 53 is blocked or unreachable",
            Trace {
                error: Some(Observation::Timeout),
                third_party_loopback_dns: Some(third_party_loopback),
                ..Trace::default()
            },
        )),
        _ => None,
    }
}

fn is_startup_refusal(error: &str) -> bool {
    error.starts_with("Port 53 is already occupied on ")
        || error.starts_with("Local DNS access on port 53 is blocked")
        || error.starts_with("Direct DNS access on port 53 is ")
}

fn stop_network_and_wfp(paths: &Paths, status: &mut Status, inspector: &mut Inspector) -> Result<()> {
    beat(paths, status);
    let receipt = os::network(paths, "stop")?;
    if receipt["dns_kept"] == false {
        status.system_dns_changed = false;
        #[cfg(windows)]
        {
            let _ = crate::wfp::remove();
        }
    }
    inspector.invalidate();
    inspector.refresh(paths);
    Ok(())
}

/// Launches the engine, waits until it answers, then hands it system DNS and
/// the LAN firewall. `root` is None for direct root recursion.
fn start_engine(
    paths: &Paths,
    port: u16,
    doh: u16,
    root: Option<&root::RootVersion>,
    persistent: bool,
    status: &mut Status,
    inspector: &mut Inspector,
    ipc: &mut StartupIpc<'_>,
) -> Result<Engine> {
    status.startup_trace = None;
    status.conflict_program = None;
    status.conflict_dns = None;
    // Each bounded step below is preceded by a heartbeat (see `beat`): their
    // sum (checkconf 5 s, readiness, PowerShell network activation 20 s,
    // firewall 20 s) exceeded the guard's 30 s on a slow machine.
    if !startup_intent(paths, persistent)? {
        return Err("Resolver startup cancelled".into());
    }
    let intent = preferences::load(paths)?;
    let lan = inspector.lan();
    if let Err(error) = os::ensure_dns_port_available(paths, port) {
        status.conflict_program = os::program_name_from_conflict_message(&error);
        return Err(error);
    }
    let current_network = if persistent {
        let cached = inspector.view();
        if cached["pending"] == true {
            beat(paths, status);
            os::network(paths, "inspect").unwrap_or(cached)
        } else {
            cached
        }
    } else {
        json!({})
    };
    let third_party_loopback = service::third_party_loopback_dns(&current_network);
    if let Some(loopback_ip) = third_party_loopback {
        status.conflict_dns = Some(loopback_ip.to_string());
        status.conflict_program = os::dns_program_on_address(loopback_ip, port);
    }
    if persistent && intent.relay.is_none() {
        beat(paths, status);
        let report = crate::network_diagnostics::capture_authorities();
        if !startup_intent(paths, persistent)? {
            return Err("Resolver startup cancelled".into());
        }
        if let Some((mut reason, trace)) =
            classify_authority_startup_block(&report, third_party_loopback.is_some())
        {
            if status.conflict_program.is_none() {
                let allow_broad_block = report.authority_access_denied_10013 > 0
                    || reason.starts_with("Local DNS access");
                status.conflict_program = crate::wfp::detect_port_53_blocker(allow_broad_block);
            }
            if status.conflict_program.is_some()
                && reason.starts_with("Direct DNS access on port 53 is ")
            {
                reason = "Local DNS access on port 53 is blocked";
            }
            status.startup_trace = Some(trace);
            return Err(reason.into());
        }
    }
    #[cfg(windows)]
    if persistent && port == crate::wfp::DNS_PORT {
        crate::wfp::ensure(&paths.unbound())?;
    }
    if persistent && intent.manage_system_dns {
        inspector.invalidate();
    }
    let strict_claim = persistent && intent.manage_system_dns && intent.relay.is_some();
    if strict_claim {
        if let Err(error) = os::ensure_dns_port_available(paths, port) {
            status.conflict_program = os::program_name_from_conflict_message(&error);
            return Err(error);
        }
        beat(paths, status);
        status.system_dns_changed = false;
        status.system_dns_changed = activation_confirmed(&os::network(paths, "activate")?);
    }
    let mut child = match Engine::launch(paths, port, doh, root.map(|r| r.zone.as_path()), lan) {
        Ok(child) => child,
        Err(error) => {
            if status.conflict_program.is_none() {
                status.conflict_program = os::program_name_from_conflict_message(&error);
            }
            if strict_claim && status.system_dns_changed {
                let _ = stop_network_and_wfp(paths, status, inspector);
            }
            #[cfg(windows)]
            if persistent && !status.system_dns_changed {
                let _ = crate::wfp::remove();
            }
            return Err(error);
        }
    };
    beat(paths, status);
    if let Err(error) = child.ready(paths, port, root.map(|r| r.meta.serial), persistent, &mut || {
        beat(paths, status);
        ipc.poll(paths, status, inspector)
    }) {
        if error != "Resolver startup cancelled" && child.child.exited() == Ok(false) {
            beat(paths, status);
            diagnose_local(paths, port, &mut child, status);
        }
        child.trace.third_party_loopback_dns = Some(third_party_loopback.is_some());
        child.trace.unbound_error = *child.startup_error.lock().unwrap_or_else(|error| error.into_inner());
        let local_blocked = child.trace.local_canary_tcp == Some(Observation::AccessDenied)
            || (child.trace.local_canary == Some(Observation::Timeout)
                && child.trace.udp_listener == Some(crate::startup_diagnostics::Listener::Engine)
                && child.trace.udp_query_delta == Some(0));
        status.startup_trace = Some(child.trace);
        child.stop(paths);
        if strict_claim && status.system_dns_changed {
            let _ = stop_network_and_wfp(paths, status, inspector);
        }
        #[cfg(windows)]
        if persistent && !status.system_dns_changed {
            let _ = crate::wfp::remove();
        }
        if error != "Resolver startup cancelled" && local_blocked {
            if status.conflict_program.is_none() {
                status.conflict_program = crate::wfp::detect_port_53_blocker(true);
            }
            return Err("Local DNS access on port 53 is blocked".into());
        }
        return Err(error);
    }
    // Read intent again after readiness: Quit/SCM stop or explicit network
    // recovery may have arrived during a slow validated recursive startup.
    let current_prefs = match preferences::load(paths) {
        Ok(value) => value,
        Err(error) => {
            child.stop(paths);
            return Err(error);
        }
    };
    if STOP.load(Ordering::Relaxed)
        || crate::ui_session::exiting()
        || !session_enabled(current_prefs.enabled, persistent, crate::ui_session::alive())
    {
        child.stop(paths);
        #[cfg(windows)]
        if persistent && !status.system_dns_changed {
            let _ = crate::wfp::remove();
        }
        return Err("Resolver startup cancelled".into());
    }
    status.conflict_program = None;
    status.conflict_dns = None;
    status.resolution_mode = if current_prefs.relay.is_some() { "relay" } else { "direct" }.into();
    status.fallback_label = current_prefs.relay.as_ref().map(|r| r.label().into());
    if persistent && current_prefs.manage_system_dns && !strict_claim {
        beat(paths, status);
        status.system_dns_changed = os::network(paths, "activate")
            .is_ok_and(|receipt| activation_confirmed(&receipt));
        inspector.invalidate();
        inspector.refresh(paths);
    }
    if persistent {
        // A rule the host firewall refuses only costs LAN sharing.
        beat(paths, status);
        status.sharing_error = os::network(paths, "firewall").err();
    }
    status.engine_generation = status.engine_generation.saturating_add(1);
    status.health = crate::health::View { state: "checking".into(), ..Default::default() };
    Ok(child)
}
/// A status publication before a bounded external call. The guard spawned
/// with the engine stops the resolver, and this controller, after 30 s
/// without one, and the loop chains such calls (control 4 s, network helper
/// 20 s each) between two publications. Without a beat before each of them
/// a controller merely slow is taken for a hung one, in an endless restart
/// loop without DNS (D16, measured on an emulated x64 Windows 11, where every
/// PowerShell call hits its 20 s bound: firewall, then statistics and
/// activation in the same iteration, killed 30 s after the last publication,
/// every 110 s). The longest silence is now a single bounded call.
fn beat(paths: &Paths, status: &mut Status) {
    status.updated_at = now();
    let _ = write_status(paths, status);
}
pub fn health_control(paths: &Paths, command: &[&str]) -> Result<String> {
    // Only the controller thread calls this. Keep the current status fields
    // while updating the guard heartbeat before each bounded control.
    if let Ok(bytes) = read_bounded(&paths.state.join("status.json"), 65536) {
        if let Ok(mut status) = serde_json::from_slice::<Status>(&bytes) {
            if status.controller_pid == std::process::id() { beat(paths, &mut status); }
        }
    }
    control(paths, command)
}
fn write_status(paths: &Paths, status: &Status) -> Result<()> {
    crate::atomic_write_volatile(
        &paths.state.join("status.json"),
        &serde_json::to_vec(status).map_err(|e| e.to_string())?,
    )?;
    crate::recovery::progress();
    Ok(())
}
fn snapshot(paths: &Paths, status: &Status, inspector: &Inspector, engine: Option<&Engine>) -> Result<Value> {
    let previous_error = read_bounded(&paths.state.join("last-error.json"), 65536)
        .ok()
        .and_then(|v| serde_json::from_slice::<Value>(&v).ok());
    let network = inspector.view();
    let prefs = preferences::load(paths)?;
    let mut lan = os::lan_from(&network);
    if prefs.share_lan {
        let listening = engine.and_then(|child| child.lan.as_deref()).unwrap_or_default();
        lan.retain(|address| listening.contains(address));
    }
    Ok(
        json!({"installed":true,"version":env!("CARGO_PKG_VERSION"),"status":status,"preferences":prefs,"activity":activity::list(),"filtering":crate::filtering::snapshot(),"lan":lan,"network":network,"owner_matches":true,"previous_error":previous_error,"relay_official_available":crate::relay::official_available()}),
    )
}
pub fn run(
    paths: &Paths,
    owner: &str,
    hint: &std::path::Path,
    port: u16,
    doh: u16,
    persistent: bool,
) -> Result<()> {
    let _lock = crate::Lock::acquire(paths)?;
    signals();
    let server = Server::bind(paths, hint, owner)?;
    let mut startup_ipc = StartupIpc { server: &server, owner, pending: None };
    let control_port = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| e.to_string())?
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();
    atomic_write(
        &paths.state.join("control-port"),
        control_port.to_string().as_bytes(),
    )?;
    let unprivileged_port_warning = os::unprivileged_port_warning();
    if let Some(ref warning) = unprivileged_port_warning {
        eprintln!("{warning}");
    }
    let mut status = Status {
        port,
        persistent,
        unprivileged_port_warning,
        ..Default::default()
    };
    let mut engine: Option<Engine> = None;
    let mut active: Option<root::RootVersion> = None;
    let mut root_task: Option<root::Refresh<root::RootVersion>> = None;
    let mut next_refresh = 0;
    // Engine recovery and optional HTTPS refresh have separate schedules: a
    // failed download must never postpone restarting a local resolver.
    let mut next_start = 0;
    let mut refresh_failures: u32 = 0;
    let mut start_failures: u32 = 0;
    let mut last_health = Instant::now();
    let mut failures = 0;
    let mut engine_exits: Vec<u64> = Vec::new();
    let mut inspector = Inspector::default();
    if persistent {
        inspector.refresh(paths);
    }
    let mut shutdown_cleaned = false;
    let mut last_lan_check = Instant::now();
    let mut last_wall = now();
    let mut certificate_check = 0;
    let mut last_published: Option<Vec<u8>> = None;
    let mut filters = crate::filtering::Worker::default();
    let waiting_since = Instant::now();
    let mut recovery = crate::recovery::Recovery::default();
    let mut recursive_health = crate::health::Monitor::default();
    let previously_verified = root::load(paths).is_ok();
    loop {
        let time = now();
        let prefs = preferences::load(paths)?;
        if (!persistent || crate::ui_session::alive())
            && prefs.enabled
            && filters.tick(paths, &prefs.filtering)
            && engine.is_some()
        {
            beat(paths, &mut status);
            let previous_policy = crate::filtering::signature();
            apply_config(
                paths,
                port,
                doh,
                active
                    .as_ref()
                    .filter(|_| status.root_in_use)
                    .map(|r| r.zone.as_path()),
                engine.as_ref().and_then(|child| child.lan.as_deref()).unwrap_or_default(),
            )?;
            beat(paths, &mut status);
            crate::filtering::reload(paths, previous_policy)?;
        }
        let ui_gone = persistent
            && (crate::ui_session::attached() && !crate::ui_session::alive()
                || !crate::ui_session::attached()
                    && waiting_since.elapsed() > Duration::from_secs(30));
        if STOP.load(Ordering::Relaxed) || crate::ui_session::exiting() || ui_gone {
            if ui_gone || crate::ui_session::exiting() {
                crate::ui_session::request_exit();
                if !cfg!(windows) || crate::ui_session::attached() {
                    let mut value = prefs.clone();
                    value.enabled = false;
                    preferences::save(paths, value)?;
                }
            }
            if let Some(child) = engine.take() {
                child.stop(paths);
            }
            // Restore previous system DNS and close LAN firewall rules on stop.
            let restored = if persistent && !shutdown_cleaned {
                stop_network_and_wfp(paths, &mut status, &mut inspector)
            } else {
                Ok(())
            };
            status.running = false;
            status.root_in_use = false;
            status.updated_at = time;
            if let Err(error) = &restored {
                status.phase = "error".into();
                status.message =
                    format!("Stopped; network restoration failed: {error}. DNS may still point to this computer");
            }
            write_status(paths, &status)?;
            // A missing UI must not create a restart loop with no app open.
            return if ui_gone || crate::ui_session::exiting() {
                Ok(())
            } else {
                restored
            };
        }
        if time >= certificate_check {
            status.certificate_warning = if crate::tls::valid_for_week(paths) {
                None
            } else {
                Some("The local HTTPS certificate expires soon or is invalid. Repair the service, then authorize its new certificate.".into())
            };
            certificate_check = time + 3600;
        }
        if time + 5 < last_wall {
            return Err("System clock moved backwards; resolver stopped for safety".into());
        }
        last_wall = time;
        let previous_route = recovery.route_generation();
        let reconnecting = recovery.poll(prefs.enabled && (engine.is_some() || active.is_some() || previously_verified));
        if previous_route != recovery.route_generation() {
            recursive_health.network_changed(paths);
            inspector.invalidate();
        }
        if reconnecting { inspector.invalidate(); }
        if (persistent || prefs.share_lan) && !reconnecting {
            inspector.refresh(paths);
        }
        if reconnecting {
            recursive_health.engine_changed();
            beat(paths, &mut status);
            if let Some(child) = engine.take() { child.stop(paths); }
            status.running = false;
            status.root_in_use = false;
            status.phase = "starting".into();
            status.message = "Reconnecting the local resolver after resume or network change".into();
            failures = 0;
            // A pending HTTPS root refresh must not hold reconnection hostage.
            // Reuse the verified generation if still valid; otherwise ask the
            // roots directly and require DNSSEC, never a third-party resolver.
            let current = active.as_ref().filter(|r| now() + 5 < r.meta.expires_at);
            status.root_in_use = current.is_some();
            beat(paths, &mut status);
            match start_engine(paths, port, doh, current, persistent, &mut status, &mut inspector, &mut startup_ipc) {
                Ok(child) => {
                    last_lan_check = Instant::now();
                    engine = Some(child);
                    status.running = true;
                    status.phase = if current.is_some() { "recursive_local_root" } else { "recursive_remote_root" }.into();
                    status.message = "Local resolver reconnected".into();
                    next_refresh = now() + 30;
                }
                Err(error) => {
                    status.phase = "error".into();
                    status.message = error;
                    next_start = now() + 2;
                }
            }
        }
        if session_enabled(prefs.enabled, persistent, crate::ui_session::alive())
            && engine.is_none()
            && time >= next_start
        {
            status.phase = "starting".into();
            status.message = "Starting the local resolver".into();
            beat(paths, &mut status);
            if active.is_none() {
                // Missing, expired or invalid cache selects direct recursion;
                // it does not require an HTTPS bootstrap or a system DNS.
                active = prepare_cached_root(paths).ok();
            }
            let current = active.as_ref().filter(|r| now().saturating_add(5) < r.meta.expires_at);
            status.root = active.as_ref().map(|r| r.meta.clone());
            status.root_in_use = false;
            beat(paths, &mut status);
            match start_engine(paths, port, doh, current, persistent, &mut status, &mut inspector, &mut startup_ipc) {
                Ok(child) => {
                    last_lan_check = Instant::now();
                    engine = Some(child);
                    start_failures = 0;
                    status.running = true;
                    status.clock_wrong = false;
                    status.root_in_use = current.is_some();
                    status.phase = if current.is_some() { "recursive_local_root" } else { "recursive_remote_root" }.into();
                    status.message = if current.is_some() {
                        "Personal resolver active · local root verified"
                    } else {
                        "Personal resolver active · direct root recursion"
                    }.into();
                    // DNS now works, including Schannel revocation lookups.
                    // Refresh the verified root copy independently in the background.
                    next_refresh = 0;
                }
                Err(error) => {
                    start_failures = start_failures.saturating_add(1);
                    next_start = now() + retry_delay(start_failures);
                    status.running = false;
                    status.clock_wrong = error == CLOCK_ERROR;
                    status.phase = "error".into();
                    status.message = error.clone();
                    if is_startup_refusal(&error) && !status.system_dns_changed {
                        if let Ok(mut value) = preferences::load(paths) {
                            if value.enabled {
                                value.enabled = false;
                                let _ = preferences::save(paths, value);
                            }
                        }
                        #[cfg(windows)]
                        if persistent {
                            let _ = crate::wfp::remove();
                        }
                    }
                }
            }
        }
        if let Some(result) = root::Refresh::poll(&mut root_task) {
            match result {
                Ok(root) => {
                    let changed = active
                        .as_ref()
                        .is_none_or(|a| a.meta.sha256 != root.meta.sha256)
                        || !status.root_in_use;
                    // A late refresh may cache a verified root, but it never
                    // creates a resolver after Pause, Quit or a failed start.
                    let apply_refresh = startup_intent(paths, persistent)? && engine.is_some();
                    if apply_refresh {
                        if let Some(ref mut child) = engine {
                            if changed {
                                if let Err(error) = child.reload_root(paths, port, doh, Some(&root), &mut status) {
                                    // The timed-out reload may already have taken
                                    // effect. Confirm a rollback before claiming
                                    // the old generation is still in service.
                                    let previous = rollback_root(active.as_ref(), status.root_in_use, now());
                                    child.reload_root(paths, port, doh, previous, &mut status)
                                        .map_err(|rollback| format!("Root refresh failed: {error}; rollback failed: {rollback}"))?;
                                    if let Some(previous) = previous { remember_root(paths, previous)?; }
                                    status.running = true;
                                    status.root_in_use = previous.is_some();
                                    status.phase = if previous.is_some() { "recursive_local_root" } else { "recursive_remote_root" }.into();
                                    status.message = if previous.is_some() {
                                        "Personal resolver active · previous verified root retained"
                                    } else {
                                        "Personal resolver active · direct root recursion"
                                    }.into();
                                    status.last_refresh_error = Some(error);
                                    refresh_failures = refresh_failures.saturating_add(1);
                                    next_refresh = now() + retry_delay(refresh_failures);
                                    beat(paths, &mut status);
                                    continue;
                                }
                            }
                            child.logging.store(prefs.activity_until, Ordering::Relaxed);
                        }
                    }
                    if apply_refresh && startup_intent(paths, persistent)? {
                        status.clock_wrong = false;
                        status.running = true;
                        status.root_in_use = true;
                        status.phase = "recursive_local_root".into();
                        status.message = "Personal resolver active · local root verified".into();
                    }
                    next_refresh = now() + root.meta.refresh_seconds as u64;
                    status.last_refresh_error = None;
                    refresh_failures = 0;
                    if engine.is_none() || apply_refresh {
                        status.root = Some(root.meta.clone());
                        active = Some(root);
                    }
                    if engine.is_none() {
                        // A root-only network restriction may have prevented
                        // direct bootstrap while HTTPS could still obtain the
                        // verified local copy. Retry with that copy promptly.
                        next_start = 0;
                    }
                }
                Err(error) => {
                    // Promotion/storage failure must not make the next refresh
                    // prune the root generation still used by the live engine.
                    if let Some(previous) = active.as_ref().filter(|_| status.root_in_use) {
                        remember_root(paths, previous)?;
                    }
                    status.last_refresh_error = Some(error.clone());
                    refresh_failures += 1;
                    next_refresh = time + retry_delay(refresh_failures);
                    // The copy is optional for availability. An HTTPS or
                    // verification failure cannot stop validated recursion,
                    // replace its status with a download error, or restart a
                    // resolver whose current session no longer requests DNS.
                }
            }
        }
        if let Some((stream, request)) = startup_ipc.next()? {
            let reply: Result<Value> = (|| {
                let attaching = matches!(request, Request::Attach { .. });
                match request {
                    Request::Inspect => {}
                    Request::Attach { pid, start_enabled } => {
                        crate::ui_session::attach(pid, owner)?;
                        if let Some(enabled) = start_enabled {
                            inspector.invalidate();
                            let mut value = preferences::load(paths)?;
                            value.enabled = enabled;
                            preferences::save(paths, value)?;
                            if !enabled {
                                if let Some(child) = engine.take() {
                                    child.stop(paths);
                                }
                                status.running = false;
                                status.root_in_use = false;
                                status.phase = "paused".into();
                                status.message = "DNS paused".into();
                                if persistent {
                                    stop_network_and_wfp(paths, &mut status, &mut inspector)?;
                                }
                            } else if engine.is_none() {
                                status.conflict_program = None;
                                status.conflict_dns = None;
                                next_start = 0;
                                next_refresh = 0;
                                status.phase = "starting".into();
                                status.message = "Starting the local resolver".into();
                            }
                        }
                    }
                    Request::Shutdown => {
                        if let Some(child) = engine.take() {
                            child.stop(paths);
                        }
                        status.running = false;
                        status.root_in_use = false;
                        if persistent {
                            stop_network_and_wfp(paths, &mut status, &mut inspector)?;
                        }
                        let mut value = preferences::load(paths)?;
                        value.enabled = false;
                        preferences::save(paths, value)?;
                        shutdown_cleaned = true;
                        crate::ui_session::request_exit();
                        return Ok(json!({"controller_pid":std::process::id()}));
                    }
                    Request::RefreshFilters => crate::filtering::request_refresh(),
                    Request::Reconnect => { if prefs.enabled && engine.is_some() { crate::recovery::request(); } }
                    Request::CheckFilter { domain } => {
                        if engine.is_none() {
                            let prefs = preferences::load(paths)?.validate_syntax()?;
                            let zones: Vec<_> =
                                prefs.renderable_zones(paths).into_iter().cloned().collect();
                            crate::filtering::render(paths, &prefs.filtering, &zones)?;
                        }
                        return serde_json::to_value(crate::filtering::check(&domain)?)
                            .map_err(|e| e.to_string());
                    }
                    Request::Certificate => return certificate_view(paths),
                    Request::ClearActivity => activity::clear(),
                    Request::RefreshRoot => next_refresh = 0,
                    Request::Start => {
                        let mut value = preferences::load(paths)?;
                        value.enabled = true;
                        preferences::save(paths, value)?;
                        status.conflict_program = None;
                        status.conflict_dns = None;
                        next_start = 0;
                        next_refresh = 0;
                        if engine.is_none() {
                            status.phase = "starting".into();
                        }
                    }
                    Request::Stop => {
                        if let Some(child) = engine.take() {
                            child.stop(paths);
                        }
                        let mut value = preferences::load(paths)?;
                        value.enabled = false;
                        preferences::save(paths, value)?;
                        status.running = false;
                        status.root_in_use = false;
                        if persistent {
                            stop_network_and_wfp(paths, &mut status, &mut inspector)?;
                        } else {
                            inspector.invalidate();
                        }
                        status.phase = "paused".into();
                        status.message = "DNS paused".into();
                    }
                    Request::Configure { preferences: value } => {
                        let previous = preferences::load(paths)?;
                        let value = value.validate(paths)?;
                        // Apply only validated settings. Roll back stored settings on failure.
                        preferences::save(paths, value.clone())?;
                        let applied: Result<()> = (|| {
                            if previous.relay != value.relay {
                                if let Some(child) = engine.take() { child.stop(paths); }
                                recursive_health.engine_changed();
                                status.health = recursive_health.view.clone();
                                status.running = false;
                                status.root_in_use = false;
                                status.resolution_mode = "unconfirmed".into();
                                status.fallback_label = None;
                                status.phase = "starting".into();
                                next_start = 0;
                            }
                            if engine.is_some() {
                                if previous.share_lan != value.share_lan && persistent {
                                    beat(paths, &mut status);
                                    os::network(paths, "firewall")?;
                                    status.sharing_error = None;
                                }
                                if previous.manage_system_dns != value.manage_system_dns
                                    && persistent
                                {
                                    inspector.invalidate();
                                    beat(paths, &mut status);
                                    let receipt = os::network(
                                        paths,
                                        if value.manage_system_dns {
                                            "activate"
                                        } else {
                                            "stop"
                                        },
                                    )?;
                                    status.system_dns_changed = value.manage_system_dns && activation_confirmed(&receipt);
                                    beat(paths, &mut status);
                                    os::network(paths, "firewall")?;
                                    status.sharing_error = None;
                                }
                                if previous.share_lan == value.share_lan {
                                    beat(paths, &mut status);
                                    let previous_policy = crate::filtering::signature();
                                    apply_config(
                                        paths,
                                        port,
                                        doh,
                                        active
                                            .as_ref()
                                            .filter(|_| status.root_in_use)
                                            .map(|r| r.zone.as_path()),
                                        engine.as_ref().and_then(|child| child.lan.as_deref()).unwrap_or_default(),
                                    )?;
                                    beat(paths, &mut status);
                                    crate::filtering::reload(paths, previous_policy)?;
                                    for zone in previous
                                        .zones
                                        .iter()
                                        .chain(value.zones.iter())
                                        .filter(|z| {
                                            !previous.zones.contains(z) || !value.zones.contains(z)
                                        })
                                    {
                                        control(
                                            paths,
                                            &["flush_zone", &format!("{}.", zone.suffix)],
                                        )?;
                                    }
                                    let logging = value.logging();
                                    beat(paths, &mut status);
                                    control(
                                        paths,
                                        &[
                                            "set_option",
                                            "log-queries:",
                                            if logging { "yes" } else { "no" },
                                        ],
                                    )?;
                                    control(
                                        paths,
                                        &[
                                            "set_option",
                                            "log-replies:",
                                            if logging { "yes" } else { "no" },
                                        ],
                                    )?;
                                    if let Some(child) = engine.as_mut() {
                                        child.logging_enabled = logging;
                                        child.logging.store(
                                            if logging { value.activity_until } else { 0 },
                                            Ordering::Relaxed,
                                        );
                                    }
                                    if !logging {
                                        activity::clear();
                                    }
                                } else {
                                    let child = engine.take().unwrap();
                                    child.stop(paths);
                                    status.running = false;
                                    status.root_in_use = false;
                                    next_start = 0;
                                    next_refresh = 0;
                                }
                            }
                            Ok(())
                        })();
                        if let Err(error) = applied {
                            preferences::save(paths, previous)?;
                            return Err(error);
                        }
                    }
                }
                if status.phase != "starting" {
                    inspector.refresh(paths);
                }
                let mut view = snapshot(paths, &status, &inspector, engine.as_ref())?;
                if attaching {
                    view["attached"] = json!(true);
                }
                Ok(view)
            })();
            Server::reply(stream, reply);
            if crate::ui_session::exiting() { continue; }
        }
        if engine
            .as_mut()
            .map(Engine::exited)
            .transpose()?
            .unwrap_or(false)
        {
            // Relaunch in place: one engine crash must not cost a full service
            // restart and a second system DNS switch. Repeated crashes still
            // hand over to the service manager, whose own restart limits
            // bound the loop.
            engine_exits.retain(|at| time.saturating_sub(*at) < 600);
            engine_exits.push(time);
            if engine_exits.len() > 3 {
                return Err("The DNS engine stopped unexpectedly".into());
            }
            let _ = atomic_write(
                &paths.state.join("last-error.json"),
                &serde_json::to_vec(
                    &json!({"at":time,"message":"DNS engine stopped unexpectedly; restarting"}),
                )
                .unwrap_or_default(),
            );
            if let Some(child) = engine.take() {
                child.stop(paths);
            }
            status.running = false;
            status.root_in_use = false;
            status.phase = "starting".into();
            status.message = "Restarting the local resolver after an unexpected stop".into();
            next_start = time + 2;
        }
        // Refresh independently of engine availability. If a network blocks
        // root-server DNS but permits HTTPS, a verified local root may enable
        // recursion through reachable TLD authorities. Its TLS checks remain
        // strict; a failed fetch never prevents the direct bootstrap attempt.
        if startup_intent(paths, persistent)? && time >= next_refresh && root_task.is_none() {
            let task_paths = paths.clone();
            let previous = active
                .as_ref()
                .map(|r| r.meta.clone())
                .or_else(|| root::load(paths).ok().map(|r| r.meta));
            root_task = Some(root::Refresh::start(move || {
                let candidate = root::fetch(&task_paths, previous.as_ref())?;
                let promoted = root::promote(&task_paths, candidate)?;
                os::publish_for_resolver(&task_paths)?;
                Ok(promoted)
            }));
        }
        let mut local_repair = false;
        if let Some(ref mut child) = engine {
            if status.root_in_use
                && active
                    .as_ref()
                    .is_some_and(|r| time + 5 >= r.meta.expires_at)
            {
                // An expired local root is never an admissible rollback. Both
                // removal of the auth zone and validated direct recursion must
                // be confirmed; otherwise let the guard stop the service shut.
                child.reload_root(paths, port, doh, None, &mut status)?;
                status.root_in_use = false;
                status.phase = "recursive_remote_root".into();
                status.message = "Local root expired · direct root recursion".into();
            }
            // Read after IPC: the loop's earlier snapshot may predate a user's
            // logging toggle. Otherwise the same iteration could turn it off.
            let fresh = preferences::load(paths)?;
            let logging = fresh.logging();
            if logging != child.logging_enabled {
                beat(paths, &mut status);
                let queries = control(
                    paths,
                    &[
                        "set_option",
                        "log-queries:",
                        if logging { "yes" } else { "no" },
                    ],
                ).is_ok();
                beat(paths, &mut status);
                let replies = control(
                    paths,
                    &[
                        "set_option",
                        "log-replies:",
                        if logging { "yes" } else { "no" },
                    ],
                ).is_ok();
                // Activity is optional. A delayed control must not stop DNS.
                // Keep the previous applied flag to retry on the next turn;
                // collection itself is disabled immediately when requested.
                if queries && replies { child.logging_enabled = logging; }
                if !logging {
                    activity::clear();
                }
            }
            child.logging.store(
                if logging { fresh.activity_until } else { 0 },
                Ordering::Relaxed,
            );
            if last_health.elapsed() > Duration::from_secs(5) {
                beat(paths, &mut status);
                if local_answer(port) {
                    failures = 0;
                } else {
                    failures += 1;
                }
                if failures >= 3 {
                    local_repair = true;
                }
                last_health = Instant::now();
                beat(paths, &mut status);
                if let Ok(text) = control(paths, &["stats_noreset"]) {
                    recursive_health.observe_stats(&text);
                    for line in text.lines() {
                        if let Some((key, value)) = line.split_once('=') {
                            let n = value.parse().unwrap_or(0);
                            match key {
                                "total.num.queries" => status.queries = n,
                                "total.num.cachehits" => status.cache_hits = n,
                                "num.query.https" => status.doh_queries = n,
                                _ => {}
                            }
                        }
                    }
                }
            }
            if last_lan_check.elapsed() > Duration::from_secs(10) {
                let lan_changed = inspector.lan().is_some_and(|lan| {
                    let previous = child.lan.get_or_insert_with(|| lan.clone());
                    (fresh.share_lan || cfg!(windows)) && *previous != lan
                });
                if lan_changed || ipv6_upstream() != child.ipv6_upstream {
                    if persistent {
                        beat(paths, &mut status);
                        status.sharing_error = os::network(paths, "firewall").err();
                    }
                    let child = engine.take().unwrap();
                    child.stop(paths);
                    status.running = false;
                    status.root_in_use = false;
                    status.phase = "starting".into();
                    next_start = 0;
                    next_refresh = 0;
                } else if persistent && fresh.enabled && fresh.manage_system_dns {
                    beat(paths, &mut status);
                    match os::network(paths, "activate") {
                        Ok(result) => {
                            let confirmed = activation_confirmed(&result);
                            if result["changed"] == true || confirmed != status.system_dns_changed {
                                inspector.invalidate();
                            }
                            status.system_dns_changed = confirmed;
                        }
                        Err(_) => {
                            status.system_dns_changed = false;
                            inspector.invalidate();
                        }
                    }
                }
                last_lan_check = Instant::now();
            }
        }
        if engine.is_some() {
            recursive_health.set_forwarding(crate::relay::selected(paths));
            let recursion_failed = if recovery.offline() {
                recursive_health.wait_for_network();
                false
            } else { recursive_health.tick(paths, port) };
            let repair = recursion_failed || local_repair;
            status.health = recursive_health.view.clone();
            if repair {
                status.running = false;
                status.phase = "recovering".into();
                status.message = "Recursive DNS unavailable; reconnecting automatically".into();
                beat(paths, &mut status);
                if let Some(child) = engine.take() { child.stop(paths); }
                let current = active.as_ref().filter(|r| now() + 5 < r.meta.expires_at);
                status.root_in_use = current.is_some();
                beat(paths, &mut status);
                match start_engine(paths, port, doh, current, persistent, &mut status, &mut inspector, &mut startup_ipc) {
                    Ok(child) => {
                        last_lan_check = Instant::now();
                        recursive_health.engine_changed();
                        engine = Some(child);
                        status.running = true;
                        status.phase = if current.is_some() { "recursive_local_root" } else { "recursive_remote_root" }.into();
                        status.message = "Local resolver reconnected".into();
                        failures = 0;
                    }
                    Err(error) => {
                        status.phase = "error".into();
                        status.message = error;
                        next_start = now() + 2;
                    }
                }
            }
        } else {
            recursive_health.engine_changed();
        }
        activity::prune();
        // One publication per second is a sufficient heartbeat; rewriting a
        // file twelve times a second only wears storage and wakes indexers.
        if status.updated_at != time || serde_json::to_vec(&status).ok() != last_published {
            status.updated_at = time;
            write_status(paths, &status)?;
            last_published = serde_json::to_vec(&status).ok();
        }
        std::thread::sleep(Duration::from_millis(80));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_uses_only_loopback_without_recursion_or_dnssec() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let port = socket.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut buffer = [0; 512];
            for address in [53, 54] {
                let (size, peer) = socket.recv_from(&mut buffer).unwrap();
                let mut packet = buffer[..size].to_vec();
                assert_eq!(&packet[2..12], &[0,0,0,1,0,0,0,0,0,0]);
                assert_eq!(&packet[12..], b"\x06health\x0ddns-personnel\x04test\0\0\x01\0\x01");
                packet[2] = 0x80;
                packet[7] = 1;
                packet.extend([0xc0,12,0,1,0,1,0,0,0,0,0,4,127,0,0,address]);
                socket.send_to(&packet, peer).unwrap();
            }
        });
        assert_eq!(local_canary(port, false, &mut None), Observation::ExpectedAnswer);
        assert_eq!(local_canary(port, false, &mut None), Observation::UnexpectedAnswer);
        server.join().unwrap();
    }

    #[test]
    fn local_diagnostics_distinguish_tcp_success_and_udp_silence() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _silent = UdpSocket::bind(("127.0.0.1", port)).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut size = [0; 2];
            stream.read_exact(&mut size).unwrap();
            let mut packet = vec![0; u16::from_be_bytes(size) as usize];
            stream.read_exact(&mut packet).unwrap();
            assert_eq!(packet, local_question("health.dns-personnel.test", "A").unwrap());
            packet[2] = 0x80;
            packet[7] = 1;
            packet.extend([0xc0,12,0,1,0,1,0,0,0,0,0,4,127,0,0,53]);
            stream.write_all(&(packet.len() as u16).to_be_bytes()).unwrap();
            stream.write_all(&packet).unwrap();
        });
        let mut stage = None;
        assert_eq!(local_canary(port, false, &mut stage), Observation::Timeout);
        assert_eq!(stage, Some(Stage::Receive));
        assert_eq!(local_canary(port, true, &mut stage), Observation::ExpectedAnswer);
        assert_eq!(stage, None);
        server.join().unwrap();
        assert_eq!(query_counter("thread0.num.queries=1\r\ntotal.num.queries=42\r\n"), Some(42));
        assert_eq!(query_counter("total.num.queries=unknown"), None);
    }

    #[test]
    fn activation_does_not_claim_ignored_or_unconfirmed_dns_changes() {
        assert!(activation_confirmed(&json!({"applied":true})));
        assert!(activation_confirmed(&json!({"applied":true,"kept_changes":0})));
        for receipt in [json!({}), json!({"applied":false}), json!({"applied":true,"kept_changes":1}),
            json!({"applied":true,"kept_changes":null})] {
            assert!(!activation_confirmed(&receipt));
        }
    }

    #[test]
    fn connection_checks_keep_independent_answers_and_bound_stuck_system_lookups() {
        let answer = || Ok(json!({"result":"SERVFAIL", "rcode":2}));
        let first = check_paths(answer, || true, Duration::from_secs(2));
        assert_eq!(first["local"]["rcode"], 2);
        assert_eq!(first["system_uses_app"], true);
        let failed = check_paths(|| Err("timeout".into()), || false, Duration::from_secs(2));
        assert!(failed["local"].is_null());
        assert_eq!(failed["local_error"], "timeout");
        assert_eq!(failed["system_uses_app"], false);

        let (entered, started) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let delayed = check_paths(|| {
            started.recv_timeout(Duration::from_secs(2)).unwrap();
            answer()
        }, move || {
            entered.send(()).unwrap();
            blocked.recv_timeout(Duration::from_secs(3)).is_ok()
        }, Duration::from_millis(10));
        assert!(delayed["system_uses_app"].is_null());
        assert_eq!(delayed["local"]["rcode"], 2);
        let concurrent = check_paths(answer, || true, Duration::from_secs(1));
        assert!(concurrent["system_uses_app"].is_null());
        release.send(()).unwrap();
    }

    fn startup_paths(label: &str) -> Paths {
        let directory = std::env::temp_dir().join(format!(
            "kdns-startup-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(directory.join("project")).unwrap();
        fs::create_dir_all(directory.join("state")).unwrap();
        Paths { project: directory.join("project"), state: directory.join("state") }
    }
    #[test]
    fn snapshots_do_not_wait_for_a_stalled_network_helper() {
        let paths = startup_paths("slow-inspect");
        let mut inspector = Inspector::default();
        let (release, blocker) = std::sync::mpsc::channel();
        let (started, ready) = std::sync::mpsc::channel();
        inspector.poll(|| move || {
            started.send(()).unwrap();
            blocker.recv_timeout(Duration::from_secs(20)).unwrap();
            Ok(json!({"lan":[],"route":{"local_default":false}}))
        });
        ready.recv_timeout(Duration::from_secs(3)).unwrap();
        let mut timings = Vec::new();
        let status = Status::default();
        for _ in 0..500 {
            let start = Instant::now();
            inspector.poll(|| || panic!("inspection overlapped"));
            let data = snapshot(&paths, &status, &inspector, None).unwrap();
            timings.push(start.elapsed());
            assert_eq!(data["network"], json!({"pending":true}));
            assert_eq!(data["lan"], json!([]));
            assert_eq!(data["status"]["phase"], "paused");
        }
        release.send(()).unwrap();
        timings.sort_unstable();
        println!("500 local snapshots, inspection blocked: p95={:?}, p99={:?}", timings[474], timings[494]);
        assert!(timings[474] < Duration::from_millis(250));
        fs::remove_dir_all(paths.state.parent().unwrap()).unwrap();
    }
    #[test]
    fn startup_rechecks_the_saved_pause_intent_and_requires_a_live_installed_session() {
        let paths = startup_paths("intent");
        let value = preferences::Preferences::default();
        preferences::save(&paths, value.clone()).unwrap();
        assert!(startup_intent(&paths, false).unwrap());
        assert!(session_enabled(true, true, true));
        assert!(!session_enabled(true, true, false));
        assert!(!session_enabled(false, true, true));
        assert!(!session_enabled(false, false, true));
        preferences::save(&paths, preferences::Preferences { enabled: false, ..value }).unwrap();
        // A late HTTPS completion or an external restore-network request may
        // change intent while readiness is running: the old snapshot is not authority.
        assert!(!startup_intent(&paths, false).unwrap());
        fs::remove_dir_all(paths.state.parent().unwrap()).unwrap();
    }
    #[test]
    fn startup_block_classifier_separates_local_10013_isp_block_and_offline() {
        use crate::network_diagnostics::{Probe, Report};
        let make_probe = |name: &'static str, family: &'static str, transport: &'static str, error: Option<&str>| Probe {
            scope: "authoritative",
            target: "test".into(),
            address: if family == "ipv4" { "192.5.6.30:53" } else { "[2001:503:a83e::2:30]:53" }.parse().unwrap(),
            family,
            transport,
            name,
            query_type: "DNSKEY",
            recursion_desired: false,
            checking_disabled: false,
            elapsed_ms: 10,
            response_received: false,
            rcode: None,
            authoritative: None,
            truncated: None,
            authenticated_data: None,
            answer_types: vec![],
            extended_errors: vec![],
            error: error.map(str::to_owned),
        };
        let base_report = |probes: Vec<Probe>, denied: usize| Report {
            authority_access_denied_10013: denied,
            checked_at: 1,
            elapsed_ms: 100,
            probe_budget_ms: 3000,
            direct_answers_dnssec_validated: false,
            capabilities: vec![],
            local_validation_difference: vec![],
            local_policy_skipped: vec![],
            probes,
        };
        // Didier's Windows case: IPv4 TCP 10013 + UDP timeout, IPv6 unreachable, 127.0.0.2 active.
        let mut didier = Vec::new();
        for name in [".", "com", "org"] {
            didier.push(make_probe(name, "ipv4", "udp", Some("diagnostic UDP timeout")));
            didier.push(make_probe(name, "ipv4", "tcp", Some("diagnostic socket access denied (os error 10013)")));
            didier.push(make_probe(name, "ipv6", "udp", Some("diagnostic network unreachable")));
            didier.push(make_probe(name, "ipv6", "tcp", Some("diagnostic network unreachable")));
        }
        let (reason, trace) = classify_authority_startup_block(&base_report(didier, 4), true).unwrap();
        assert_eq!(reason, "Local DNS access on port 53 is blocked");
        assert_eq!(trace.third_party_loopback_dns, Some(true));
        assert!(is_startup_refusal(reason));

        // ISP port 53 block: all IPv4 UDP+TCP time out, IPv6 unreachable.
        let mut isp = Vec::new();
        for name in [".", "com", "org"] {
            isp.push(make_probe(name, "ipv4", "udp", Some("diagnostic UDP timeout")));
            isp.push(make_probe(name, "ipv4", "tcp", Some("diagnostic TCP timeout")));
            isp.push(make_probe(name, "ipv6", "udp", Some("diagnostic network unreachable")));
            isp.push(make_probe(name, "ipv6", "tcp", Some("diagnostic network unreachable")));
        }
        let (reason, trace) = classify_authority_startup_block(&base_report(isp, 0), false).unwrap();
        assert_eq!(reason, "Direct DNS access on port 53 is blocked or unreachable");
        assert_eq!(trace.third_party_loopback_dns, Some(false));
        assert!(is_startup_refusal(reason));

        // Offline host: every probe is network unreachable -> not classified as ISP block.
        let mut offline = Vec::new();
        for name in [".", "com", "org"] {
            for family in ["ipv4", "ipv6"] {
                for transport in ["udp", "tcp"] {
                    offline.push(make_probe(name, family, transport, Some("diagnostic network unreachable")));
                }
            }
        }
        assert!(classify_authority_startup_block(&base_report(offline, 0), false).is_none());
    }
    #[test]
    fn startup_does_not_accept_a_hash_consistent_but_unverified_or_expired_root_cache() {
        use sha2::{Digest, Sha256};
        for (label, expiry) in [("unverified", "20991231000000"), ("expired", "20200101000000")] {
            let paths = startup_paths(label);
            let bytes = format!(
                ". 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. 2026103000 1800 900 604800 86400\n\
                 . 172800 IN DNSKEY 257 3 8 AwEAAa==\n\
                 . 86400 IN RRSIG SOA 8 0 86400 {expiry} 19700101000000 12345 . c2ln\n\
                 . 86400 IN ZONEMD 2026103000 1 1 {}\n",
                "ab".repeat(48)
            ).into_bytes();
            let at = now();
            let signature_expiry = root::dns_time(expiry).unwrap();
            let meta = root::RootMeta {
                serial: 2026103000,
                sha256: format!("{:x}", Sha256::digest(&bytes)),
                acquired_at: at,
                verified_at: at,
                expires_at: (at + 604800).min(signature_expiry),
                signatures_expire_at: signature_expiry,
                soa_expire_seconds: 604800,
                refresh_seconds: 1800,
                source: root::ROOT_URL.into(),
                verification: "Untrusted metadata claiming verification".into(),
            };
            root::promote(&paths, root::VerifiedRoot { meta, bytes, etag: None }).unwrap();
            assert!(root::load(&paths).is_ok(), "fixture must pass hash/coherence checks");
            // A metadata label or matching hash is insufficient: the absent
            // verifier cannot validate fake signatures, and expired dates fail
            // before any native verifier is needed. Startup chooses root=None.
            assert!(prepare_cached_root(&paths).is_err(), "{label}");
            assert!(!fs::read_dir(&paths.state).unwrap().flatten().any(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with("verify-") || name.starts_with("download-")
            }));
            fs::remove_dir_all(paths.state.parent().unwrap()).unwrap();
        }
    }
    #[test]
    fn unreachable_root_source_backs_off_to_the_refresh_interval() {
        let delays: Vec<u64> = (1..=9).map(retry_delay).collect();
        assert_eq!(delays, [30, 60, 120, 240, 480, 960, 1800, 1800, 1800]);
    }
    #[test]
    fn direct_root_requires_removal_of_the_auth_zone_not_only_a_cached_soa() {
        assert!(root_configuration_matches("", None));
        assert!(root_configuration_matches("filters.invalid. serial 1\n", None));
        assert!(!root_configuration_matches(". serial 2026102800\n", None));
        assert!(root_configuration_matches(". serial 2026102800\nfilters.invalid. serial 1\n", Some(2026102800)));
        assert!(!root_configuration_matches(". serial 2026102700\n", Some(2026102800)));
        assert!(!root_configuration_matches(". serial invalid\n", Some(2026102800)));
        assert!(!root_configuration_matches("", Some(2026102800)));
    }
    #[test]
    fn a_root_refresh_can_only_rollback_to_the_current_still_valid_generation() {
        let root = root::RootVersion {
            zone: "verified-root.zone".into(),
            meta: root::RootMeta {
                serial: 2026102800, sha256: "a".repeat(64), acquired_at: 1,
                verified_at: 1, expires_at: 100, signatures_expire_at: 200,
                soa_expire_seconds: 100, refresh_seconds: 30,
                source: root::ROOT_URL.into(), verification: "test".into(),
            },
        };
        assert!(rollback_root(Some(&root), true, 94).is_some());
        assert!(rollback_root(Some(&root), true, 95).is_none());
        assert!(rollback_root(Some(&root), true, 100).is_none());
        assert!(rollback_root(Some(&root), true, u64::MAX).is_none());
        assert!(rollback_root(Some(&root), false, 1).is_none());
        assert!(rollback_root(None, true, 1).is_none());
    }
    #[test]
    fn dns_wire_checks_and_size_limits() {
        assert!(query("foo\nserver:", "A").is_err());
        assert!(query("example.org", "TXT").is_err());
        assert!(response(&[0; 12]).is_err());
        let q = query("korben.info", "A").unwrap();
        assert_eq!(q[11], 1);
        assert!(q.ends_with(&[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]));
    }
}
