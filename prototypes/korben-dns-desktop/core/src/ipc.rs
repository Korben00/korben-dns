//! Length-prefixed local IPC, authenticated with a per-start 256-bit capability.
//! Browsers cannot invoke it as an HTTP endpoint. The credential is readable
//! only by the installed owner, and mutation requests are a closed enum.
//!
//! The capability never crosses the socket. Both ends prove it with
//! HMAC-SHA256 over fresh nonces, the service first: when the service is
//! stopped, another local account can bind the port recorded in the hint, and
//! the interface must neither hand it a credential nor trust its answers (such
//! as a certificate authority to install).
use crate::{atomic_write, capture, os, read_bounded, Paths, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
mod peer;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    process::Command,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Inspect,
    Start,
    Stop,
    Attach {
        pid: u32,
        #[serde(default)]
        start_enabled: Option<bool>,
    },
    Shutdown,
    RefreshRoot,
    RefreshFilters,
    PauseFilters {
        seconds: u64,
    },
    FlushDomain {
        domain: String,
    },
    AddDnssecException {
        domain: String,
        seconds: u64,
    },
    RemoveDnssecException {
        domain: String,
    },
    Reconnect,
    RepairSystemDns,
    CheckFilter {
        domain: String,
    },
    ClearActivity,
    Certificate,
    Configure {
        preferences: crate::preferences::Preferences,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    client: String,
    #[cfg(target_os = "linux")]
    #[serde(default)]
    socket: Option<(u32, i32)>,
}
impl Hello {
    fn new(client: String, _stream: &TcpStream) -> Self {
        Self {
            client,
            #[cfg(target_os = "linux")]
            socket: Some((std::process::id(), std::os::fd::AsRawFd::as_raw_fd(_stream))),
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    server: String,
    proof: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    proof: String,
    request: Request,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Endpoint {
    pub address: SocketAddr,
    pub token: String,
}
/// Whole-request budget for one client connection, from accept to the end of
/// the frame. The main loop never waits on a client: unauthenticated peers can
/// only consume a bounded number of short-lived helper threads.
const CLIENT_BUDGET: Duration = Duration::from_secs(2);
const MAX_PENDING: usize = 8;
static PENDING: AtomicUsize = AtomicUsize::new(0);
static NONCES: AtomicU64 = AtomicU64::new(0);
const SERVER_LABEL: &[u8] = b"korben-dns ipc v2 server";
const CLIENT_LABEL: &[u8] = b"korben-dns ipc v2 client";
pub struct Server {
    inbox: mpsc::Receiver<(TcpStream, Request)>,
    endpoint: Endpoint,
    hint: Option<std::path::PathBuf>,
}
impl Drop for Server {
    /// A stale hint only points the interface at a port anyone may bind.
    fn drop(&mut self) {
        if let Some(hint) = &self.hint {
            let _ = std::fs::remove_file(hint);
        }
    }
}
/// HMAC-SHA256 (RFC 2104) with the capability as key, hex encoded.
fn hmac(key: &str, parts: &[&[u8]]) -> String {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key.as_bytes()));
    } else {
        block[..key.len()].copy_from_slice(key.as_bytes());
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    format!("{:x}", outer.finalize())
}
/// Unique per connection; secrecy is not needed, only that no proof made for
/// one exchange is ever valid for another.
fn nonce() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut digest = Sha256::new();
    digest.update(
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
            .to_le_bytes(),
    );
    digest.update(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_le_bytes(),
    );
    digest.update(std::process::id().to_le_bytes());
    digest.update(NONCES.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    format!("{:x}", digest.finalize())
}
fn is_nonce(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn equal(a: &str, b: &str) -> bool {
    let aa = Sha256::digest(a.as_bytes());
    let bb = Sha256::digest(b.as_bytes());
    aa.iter().zip(bb).fold(0u8, |n, (a, b)| n | (a ^ b)) == 0
}
/// Reads exactly `buffer.len()` bytes before `deadline`. The timeout covers
/// the whole read, not each chunk: a client dripping one byte at a time is
/// cut off at the deadline instead of holding the server indefinitely.
fn read_until(stream: &mut TcpStream, buffer: &mut [u8], deadline: Instant) -> Result<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or("Control request timed out")?;
        stream
            .set_read_timeout(Some(remaining.min(Duration::from_millis(250))))
            .map_err(|e| e.to_string())?;
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => return Err("Control stream closed".into()),
            Ok(n) => filled += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}
#[cfg(test)]
fn read_frame(stream: &mut TcpStream, maximum: usize) -> Result<Vec<u8>> {
    read_frame_before(stream, maximum, Instant::now() + Duration::from_secs(40))
}
fn read_frame_before(stream: &mut TcpStream, maximum: usize, deadline: Instant) -> Result<Vec<u8>> {
    let mut size = [0u8; 4];
    read_until(stream, &mut size, deadline)?;
    let n = u32::from_be_bytes(size) as usize;
    if n == 0 || n > maximum {
        return Err("Control frame exceeds its limit".into());
    }
    let mut bytes = vec![0; n];
    read_until(stream, &mut bytes, deadline)?;
    Ok(bytes)
}
fn write_frame(stream: &mut TcpStream, bytes: &[u8]) -> Result<()> {
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .and_then(|_| stream.write_all(bytes))
        .map_err(|e| e.to_string())
}
fn parse_envelope(bytes: &[u8]) -> Result<Envelope> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let request: Envelope = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
    // Serde internally tagged unit variants otherwise ignore extra
    // fields, even with deny_unknown_fields on the enum.
    let count = if matches!(
        request.request,
        Request::Configure { .. } | Request::CheckFilter { .. }
    ) {
        2
    } else if matches!(request.request, Request::Attach { .. }) {
        if value["request"].get("start_enabled").is_some() {
            3
        } else {
            2
        }
    } else {
        1
    };
    if value["request"]
        .as_object()
        .is_none_or(|o| o.len() != count)
    {
        return Err("Unknown control request field".into());
    }
    Ok(request)
}

#[cfg(test)]
#[test]
fn startup_mode_is_a_closed_optional_boolean_on_attach() {
    for request in [
        serde_json::json!({"op":"attach","pid":42}),
        serde_json::json!({"op":"attach","pid":42,"start_enabled":false}),
        serde_json::json!({"op":"attach","pid":42,"start_enabled":true}),
    ] {
        let frame =
            serde_json::to_vec(&serde_json::json!({"proof":"test","request":request})).unwrap();
        assert!(parse_envelope(&frame).is_ok());
    }
    for request in [
        serde_json::json!({"op":"attach","pid":42,"start_enabled":"true"}),
        serde_json::json!({"op":"attach","pid":42,"start_enabled":false,"command":"ignored"}),
        serde_json::json!({"op":"start","start_enabled":false}),
    ] {
        let frame =
            serde_json::to_vec(&serde_json::json!({"proof":"test","request":request})).unwrap();
        assert!(parse_envelope(&frame).is_err());
    }
}
/// Runs on a helper thread per connection: authenticates within the budget
/// and hands only complete, authenticated requests to the main loop.
fn admit(
    mut stream: TcpStream,
    token: &str,
    installed_owner: Option<&str>,
    inbox: &mpsc::Sender<(TcpStream, Request)>,
) -> Result<()> {
    let deadline = Instant::now() + CLIENT_BUDGET;
    let hello: Hello = serde_json::from_slice(&read_frame_before(&mut stream, 256, deadline)?)
        .map_err(|e| e.to_string())?;
    if !is_nonce(&hello.client) {
        return Err("Invalid control nonce".into());
    }
    let server = nonce();
    let parts = [hello.client.as_bytes(), server.as_bytes()];
    stream
        .set_write_timeout(Some(Duration::from_millis(250)))
        .map_err(|e| e.to_string())?;
    write_frame(
        &mut stream,
        &serde_json::to_vec(&Challenge {
            proof: hmac(token, &[SERVER_LABEL, parts[0], parts[1]]),
            server: server.clone(),
        })
        .map_err(|e| e.to_string())?,
    )?;
    let envelope = parse_envelope(&read_frame_before(&mut stream, 65536, deadline)?)?;
    if !equal(
        &envelope.proof,
        &hmac(token, &[CLIENT_LABEL, parts[0], parts[1]]),
    ) {
        return Err("Control capability rejected".into());
    }
    if let Some(owner) = installed_owner {
        if !peer::identify(&stream, &hello, owner)
            .is_some_and(|identity| identity.allows(&envelope.request))
        {
            return Err("Control application rejected".into());
        }
    }
    stream
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    inbox
        .send((stream, envelope.request))
        .map_err(|_| "Control loop stopped".to_owned())
}
fn acceptor(
    listener: TcpListener,
    token: String,
    owner: String,
    installed: bool,
    inbox: mpsc::Sender<(TcpStream, Request)>,
) {
    let local = listener.local_addr().ok();
    loop {
        // Never accept beyond the pending budget: excess connections wait in
        // the kernel backlog instead of being read by the main loop.
        if PENDING.load(Ordering::Acquire) >= MAX_PENDING {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        let (stream, peer) = match listener.accept() {
            Ok(v) => v,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        // Identify the peer account before spending any budget on it. A
        // process of another user is dropped here without reading a byte.
        if !peer.ip().is_loopback()
            || !local.is_some_and(|local| os::local_peer_allowed(local, peer, &owner))
        {
            continue;
        }
        PENDING.fetch_add(1, Ordering::AcqRel);
        let token = token.clone();
        let inbox = inbox.clone();
        let installed_owner = installed.then(|| owner.clone());
        let spawned = std::thread::Builder::new()
            .name("korben-dns-ipc".into())
            .spawn(move || {
                let _ = admit(stream, &token, installed_owner.as_deref(), &inbox);
                PENDING.fetch_sub(1, Ordering::AcqRel);
            });
        if spawned.is_err() {
            PENDING.fetch_sub(1, Ordering::AcqRel);
        }
    }
}
impl Server {
    pub fn bind(paths: &Paths, hint: &Path, owner: &str) -> Result<Self> {
        let token = capture(
            Command::new(crate::tool(paths, "openssl")).args(["rand", "-hex", "32"]),
            paths,
            5,
        )?
        .trim()
        .to_owned();
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid random capability".into());
        }
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let endpoint = Endpoint {
            address: listener.local_addr().map_err(|e| e.to_string())?,
            token,
        };
        atomic_write(
            hint,
            &serde_json::to_vec(&endpoint).map_err(|e| e.to_string())?,
        )?;
        os::protect_control_file(hint, owner)?;
        let mut server = Self::listen(listener, endpoint, owner, crate::service::is_system(paths))?;
        server.hint = Some(hint.to_owned());
        Ok(server)
    }
    fn listen(
        listener: TcpListener,
        endpoint: Endpoint,
        owner: &str,
        installed: bool,
    ) -> Result<Self> {
        let (tx, inbox) = mpsc::channel();
        let token = endpoint.token.clone();
        let owner = owner.to_owned();
        std::thread::Builder::new()
            .name("korben-dns-ipc-accept".into())
            .spawn(move || acceptor(listener, token, owner, installed, tx))
            .map_err(|e| e.to_string())?;
        Ok(Self {
            inbox,
            endpoint,
            hint: None,
        })
    }
    pub fn address(&self) -> SocketAddr {
        self.endpoint.address
    }
    /// Returns the next authenticated request without blocking. Reading,
    /// parsing and authentication happen on helper threads with a total
    /// budget per connection, so the controller's loop keeps publishing its
    /// heartbeat and running health checks whatever a local client does.
    pub fn accept(&self) -> Result<Option<(TcpStream, Request)>> {
        match self.inbox.try_recv() {
            Ok(v) => Ok(Some(v)),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => Err("Control listener stopped".into()),
        }
    }
    /// Writes the reply off the main loop: a client that never reads cannot
    /// stall the controller either.
    pub fn reply(mut stream: TcpStream, value: Result<serde_json::Value>) {
        let json = value.unwrap_or_else(|e| serde_json::json!({"error":e}));
        if let Ok(bytes) = serde_json::to_vec(&json) {
            let _ = std::thread::Builder::new()
                .name("korben-dns-ipc-reply".into())
                .spawn(move || {
                    let _ = write_frame(&mut stream, &bytes);
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                });
        }
    }
}
fn read_hint(hint: &Path) -> Result<Vec<u8>> {
    #[cfg(windows)]
    if hint
        .parent()
        .is_some_and(|parent| parent == crate::service::base())
    {
        return crate::service::read_trusted_windows_file(hint, 4096);
    }
    read_bounded(hint, 4096)
}
pub fn client(hint: &Path, request: &Request) -> Result<serde_json::Value> {
    let endpoint: Endpoint =
        serde_json::from_slice(&read_hint(hint)?).map_err(|e| e.to_string())?;
    if !endpoint.address.ip().is_loopback() || endpoint.token.len() != 64 {
        return Err("Invalid local service endpoint".into());
    }
    let mut stream = TcpStream::connect_timeout(&endpoint.address, Duration::from_secs(2))
        .map_err(|_| "The local service is unavailable".to_owned())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(40)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let client = nonce();
    let hello = Hello::new(client.clone(), &stream);
    write_frame(
        &mut stream,
        &serde_json::to_vec(&hello).map_err(|e| e.to_string())?,
    )?;
    // Generous: a busy service admits connections from its backlog in turn.
    let challenge: Challenge = serde_json::from_slice(&read_frame_before(
        &mut stream,
        1024,
        Instant::now() + Duration::from_secs(10),
    )?)
    .map_err(|_| "The local service did not prove its identity".to_owned())?;
    let parts = [client.as_bytes(), challenge.server.as_bytes()];
    if !is_nonce(&challenge.server)
        || !equal(
            &challenge.proof,
            &hmac(&endpoint.token, &[SERVER_LABEL, parts[0], parts[1]]),
        )
    {
        return Err("The local service did not prove its identity".into());
    }
    write_frame(
        &mut stream,
        &serde_json::to_vec(&Envelope {
            proof: hmac(&endpoint.token, &[CLIENT_LABEL, parts[0], parts[1]]),
            request: request.clone(),
        })
        .map_err(|e| e.to_string())?,
    )?;
    let reply_budget = if matches!(request, Request::Stop | Request::Shutdown) {
        Duration::from_secs(100)
    } else {
        Duration::from_secs(40)
    };
    let value: serde_json::Value = serde_json::from_slice(&read_frame_before(
        &mut stream,
        262144,
        Instant::now() + reply_budget,
    )?)
    .map_err(|e| e.to_string())?;
    if let Some(error) = value["error"].as_str() {
        return Err(error.to_owned());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filtering_requests_keep_the_closed_ipc_schema() {
        let parse = |request| {
            parse_envelope(
                &serde_json::to_vec(&serde_json::json!({"proof":"test","request":request}))
                    .unwrap(),
            )
        };
        assert!(parse(serde_json::json!({"op":"check_filter","domain":"example.org"})).is_ok());
        assert!(parse(serde_json::json!({"op":"refresh_filters"})).is_ok());
        assert!(parse(
            serde_json::json!({"op":"check_filter","domain":"example.org","command":"ignored"})
        )
        .is_err());
        assert!(parse(serde_json::json!({"op":"refresh_filters","url":"ignored"})).is_err());
    }
    const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    fn server() -> Server {
        test_server(false)
    }
    fn test_server(installed: bool) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = Endpoint {
            address: listener.local_addr().unwrap(),
            token: TOKEN.into(),
        };
        Server::listen(listener, endpoint, &os::owner().unwrap(), installed).unwrap()
    }
    fn send(server: &Server, bytes: &[u8]) -> TcpStream {
        let mut client = TcpStream::connect(server.address()).unwrap();
        client.write_all(bytes).unwrap();
        client
    }
    /// Admission runs on helper threads; wait briefly for a verdict.
    fn admitted(server: &Server, wait: Duration) -> Option<(TcpStream, Request)> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if let Some(v) = server.accept().unwrap() {
                return Some(v);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }
    fn framed(value: serde_json::Value) -> Vec<u8> {
        let data = serde_json::to_vec(&value).unwrap();
        let mut bytes = (data.len() as u32).to_be_bytes().to_vec();
        bytes.extend(data);
        bytes
    }
    /// Completes the handshake as a client holding `key`, then sends `request`.
    fn request(server: &Server, key: &str, request: serde_json::Value) -> TcpStream {
        let client = nonce();
        let mut stream = TcpStream::connect(server.address()).unwrap();
        let hello = Hello::new(client.clone(), &stream);
        write_frame(&mut stream, &serde_json::to_vec(&hello).unwrap()).unwrap();
        let challenge: Challenge = serde_json::from_slice(
            // Behind a flood the connection waits in the backlog first.
            &read_frame_before(&mut stream, 1024, Instant::now() + CLIENT_BUDGET * 4).unwrap(),
        )
        .unwrap();
        let proof = hmac(
            key,
            &[CLIENT_LABEL, client.as_bytes(), challenge.server.as_bytes()],
        );
        stream
            .write_all(&framed(
                serde_json::json!({"proof":proof,"request":request}),
            ))
            .unwrap();
        stream
    }
    #[test]
    fn installed_service_refuses_an_unrecognized_process_with_valid_capability() {
        let server = test_server(true);
        let mut stream = request(&server, TOKEN, serde_json::json!({"op":"start"}));
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut byte = [0];
        assert!(matches!(stream.read(&mut byte), Ok(0)));
        assert!(server.accept().unwrap().is_none());
    }
    #[test]
    fn hmac_matches_rfc_4231() {
        assert_eq!(
            hmac("Jefe", &[b"what do ya want ", b"for nothing?"]),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_ne!(nonce(), nonce());
    }
    #[test]
    fn capabilities_reject_http_wrong_tokens_unknown_commands_and_oversized_frames() {
        let raw = vec![
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            (65537u32).to_be_bytes().to_vec(),
            framed(serde_json::json!({"client":"x"})),
            // The former protocol: a bare token is no longer a credential.
            framed(serde_json::json!({"token":TOKEN,"request":{"op":"stop"}})),
        ];
        for data in raw {
            let s = server();
            let _client = send(&s, &data);
            assert!(admitted(&s, Duration::from_millis(400)).is_none());
        }
        for (key, value) in [
            ("b".repeat(64), serde_json::json!({"op":"stop"})),
            (
                TOKEN.into(),
                serde_json::json!({"op":"run_shell","command":"ignored"}),
            ),
            (
                TOKEN.into(),
                serde_json::json!({"op":"start","command":"ignored"}),
            ),
        ] {
            let s = server();
            let _client = request(&s, &key, value);
            assert!(admitted(&s, Duration::from_millis(400)).is_none());
        }
    }
    #[test]
    fn a_listener_without_the_capability_gets_neither_it_nor_the_clients_trust() {
        // Another account binds the port recorded in the hint while the
        // service is stopped, answers the handshake, and records every byte.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let impostor = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let first = read_frame(&mut stream, 65536).unwrap_or_default();
            let challenge = serde_json::json!({"server":nonce(),"proof":"0".repeat(64)});
            let _ = write_frame(&mut stream, &serde_json::to_vec(&challenge).unwrap());
            let _ = write_frame(
                &mut stream,
                br#"{"ca_pem":"-----BEGIN CERTIFICATE-----\nIMPOSTOR\n-----END CERTIFICATE-----\n"}"#,
            );
            let mut rest = Vec::new();
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.read_to_end(&mut rest);
            [first, rest].concat()
        });
        let hint = std::env::temp_dir().join(format!("kdns-hint-{}.json", std::process::id()));
        std::fs::write(
            &hint,
            serde_json::to_vec(&Endpoint {
                address,
                token: TOKEN.into(),
            })
            .unwrap(),
        )
        .unwrap();
        let answer = client(&hint, &Request::Certificate);
        let _ = std::fs::remove_file(&hint);
        assert!(answer.is_err(), "the impostor's answer was accepted");
        let received = impostor.join().unwrap();
        assert!(
            !String::from_utf8_lossy(&received).contains(TOKEN),
            "the capability reached the impostor"
        );
    }
    #[test]
    fn a_real_service_and_client_complete_the_exchange() {
        let s = server();
        let hint = std::env::temp_dir().join(format!("kdns-hint-ok-{}.json", std::process::id()));
        std::fs::write(&hint, serde_json::to_vec(&s.endpoint).unwrap()).unwrap();
        let caller = std::thread::spawn({
            let hint = hint.clone();
            move || client(&hint, &Request::Inspect)
        });
        let (stream, request) = admitted(&s, Duration::from_secs(2)).unwrap();
        assert!(matches!(request, Request::Inspect));
        Server::reply(stream, Ok(serde_json::json!({"installed":true})));
        assert_eq!(caller.join().unwrap().unwrap()["installed"], true);
        let _ = std::fs::remove_file(&hint);
    }
    #[test]
    fn slow_or_idle_clients_cannot_stall_the_control_loop() {
        // Same-account peers (another account is refused before any read):
        // one dripping a byte at a time and several silent ones. The main
        // loop must not wait on them, and a real request must still go
        // through while they hold their slots.
        let s = server();
        let address = s.address();
        let dripper = std::thread::spawn(move || {
            let mut client = TcpStream::connect(address).unwrap();
            client.write_all(&60000u32.to_be_bytes()).unwrap();
            for _ in 0..30 {
                if client.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let idle: Vec<_> = (0..MAX_PENDING - 2)
            .map(|_| TcpStream::connect(address).unwrap())
            .collect();
        std::thread::sleep(Duration::from_millis(50));
        let started = Instant::now();
        assert!(s.accept().unwrap().is_none());
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "connected peers held accept() for {:?}",
            started.elapsed()
        );
        let legitimate = |wait: Duration| {
            let _c = request(&s, TOKEN, serde_json::json!({"op":"inspect"}));
            admitted(&s, wait)
        };
        let started = Instant::now();
        assert!(matches!(
            legitimate(Duration::from_millis(500)),
            Some((_, Request::Inspect))
        ));
        assert!(started.elapsed() < Duration::from_millis(500));
        drop(idle);
        dripper.join().unwrap();
        // Beyond the pending budget, excess peers wait in the backlog and the
        // next real request is admitted once the silent ones time out.
        let flood: Vec<_> = (0..MAX_PENDING * 2)
            .map(|_| TcpStream::connect(address).unwrap())
            .collect();
        std::thread::sleep(Duration::from_millis(50));
        assert!(s.accept().unwrap().is_none());
        assert!(matches!(
            legitimate(CLIENT_BUDGET * 3),
            Some((_, Request::Inspect))
        ));
        drop(flood);
    }
    #[test]
    fn valid_capability_accepts_only_a_closed_request() {
        let s = server();
        let _c = request(&s, TOKEN, serde_json::json!({"op":"certificate"}));
        assert!(matches!(
            admitted(&s, Duration::from_secs(1)),
            Some((_, Request::Certificate))
        ));
        assert!(!equal("a", "aa"));
    }
}
