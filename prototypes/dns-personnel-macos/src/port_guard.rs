//! Holds the four explicit localhost DNS sockets (127.0.0.1 and ::1, UDP and
//! TCP) across the entire supervisor lifetime so no wildcard 0.0.0.0/:: binder
//! can intercept macOS DNS queries during restarts, repairs, or strict-relay
//! fail-closed periods.
use crate::Result;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const ENV_VAR: &str = "KORBEN_INHERITED_FDS";

const TCP_BACKLOG: libc::c_int = 128;
const MAX_INHERITED_FDS: usize = 8;
const DRAIN_BATCH_LIMIT: usize = 64;
const UDP_RATE_CAPACITY: f64 = 256.0;
const UDP_RATE_PER_SEC: f64 = 256.0;
const EMFILE_BACKOFF: Duration = Duration::from_millis(50);

struct SharedState {
    engine_active: bool,
    draining: bool,
    shutdown: bool,
}

/// Duplicates of the four localhost listening descriptors with `FD_CLOEXEC`
/// cleared so a child process can inherit them directly. Dropping this value
/// closes the duplicated descriptors while keeping the guard's own descriptors
/// open.
pub struct InheritedFds {
    fds: [OwnedFd; 4],
}

impl InheritedFds {
    pub fn fds(&self) -> [RawFd; 4] {
        [
            self.fds[0].as_raw_fd(),
            self.fds[1].as_raw_fd(),
            self.fds[2].as_raw_fd(),
            self.fds[3].as_raw_fd(),
        ]
    }

    pub fn env_value(&self) -> String {
        format_fd_list(&self.fds())
    }
}

/// Owns the four explicit loopback listening sockets and a dormant/active
/// fail-closed drain thread (`SERVFAIL` over UDP, immediate TCP RST).
///
/// Descriptor usage is strictly bounded: 4 listening sockets + 2 self-pipe FDs
/// (6 FDs total), plus at most 1 transient accepted TCP descriptor closed
/// immediately after setting `SO_LINGER { l_onoff: 1, l_linger: 0 }`.
pub struct PortGuard {
    port: u16,
    /// Order: [udp4, tcp4, udp6, tcp6].
    sockets: [OwnedFd; 4],
    wake_write: OwnedFd,
    _wake_read: OwnedFd,
    state: Arc<(Mutex<SharedState>, Condvar)>,
    worker: Option<JoinHandle<()>>,
}

impl PortGuard {
    /// Binds `127.0.0.1:<port>` and `[::1]:<port>` for both UDP and TCP
    /// (never `0.0.0.0` or `::`) and starts the drain thread in active
    /// fail-closed mode (`engine_active = false`).
    pub fn bind(port: u16) -> Result<Self> {
        if port == 0 {
            return Err("Port nul interdit pour la garde localhost.".into());
        }
        check_nofile_headroom()?;

        let udp4 = open_udp_v4(port)?;
        let tcp4 = open_tcp_v4(port)?;
        let udp6 = open_udp_v6(port)?;
        let tcp6 = open_tcp_v6(port)?;
        let (wake_read, wake_write) = open_wakeup_pipe()?;

        let raw_sockets = [
            udp4.as_raw_fd(),
            tcp4.as_raw_fd(),
            udp6.as_raw_fd(),
            tcp6.as_raw_fd(),
        ];
        let wake_r_raw = wake_read.as_raw_fd();

        let state = Arc::new((
            Mutex::new(SharedState {
                engine_active: false,
                draining: false,
                shutdown: false,
            }),
            Condvar::new(),
        ));

        let thread_state = Arc::clone(&state);
        let worker = std::thread::Builder::new()
            .name("port-guard-drain".into())
            .spawn(move || drain_loop(raw_sockets, wake_r_raw, thread_state))
            .map_err(|e| format!("Impossible de démarrer le thread de garde port : {e}"))?;

        Ok(Self {
            port,
            sockets: [udp4, tcp4, udp6, tcp6],
            wake_write,
            _wake_read: wake_read,
            state,
            worker: Some(worker),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Switches between passive mode (`active = true`, when Unbound owns the
    /// sockets and the drain thread sleeps on a condvar with zero socket I/O)
    /// and fail-closed drain mode (`active = false`, returning `SERVFAIL` over
    /// UDP and TCP RST immediately).
    ///
    /// When switching to `active = true`, blocks briefly until the drain thread
    /// confirms it has exited `poll()` and parked on the condvar, eliminating
    /// any read race with Unbound.
    pub fn set_engine_active(&self, active: bool) {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.engine_active = active;
        cvar.notify_all();
        signal_pipe(self.wake_write.as_raw_fd());
        if active {
            while guard.draining && !guard.shutdown {
                guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
        }
    }

    /// Duplicates the four localhost descriptors with `FD_CLOEXEC` cleared so a
    /// child process can inherit them. The guard's own descriptors retain
    /// `FD_CLOEXEC`.
    pub fn dup_inheritable_fds(&self) -> Result<InheritedFds> {
        let mut duped = Vec::with_capacity(4);
        for sock in &self.sockets {
            let fd = unsafe { libc::dup(sock.as_raw_fd()) };
            if fd < 0 {
                return Err(format!(
                    "Impossible de dupliquer le socket localhost : {}",
                    io::Error::last_os_error()
                ));
            }
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            if fd < 3 {
                return Err("Descripteur hérité invalide (< 3).".into());
            }
            if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
                return Err(format!(
                    "Impossible d’autoriser l’héritage du socket localhost : {}",
                    io::Error::last_os_error()
                ));
            }
            duped.push(owned);
        }
        let array: [OwnedFd; 4] = duped
            .try_into()
            .map_err(|_| "Nombre de sockets localhost inattendu.".to_owned())?;
        Ok(InheritedFds { fds: array })
    }

    /// Configures `cmd` to inherit the four localhost descriptors without
    /// clearing `FD_CLOEXEC` in the parent process (zero race window with
    /// concurrent subprocess spawns in other threads).
    pub fn apply_to_command(&self, cmd: &mut Command) -> Result<()> {
        let fds = [
            self.sockets[0].as_raw_fd(),
            self.sockets[1].as_raw_fd(),
            self.sockets[2].as_raw_fd(),
            self.sockets[3].as_raw_fd(),
        ];
        apply_fd_slice_to_command(&fds, cmd)
    }
}

impl Drop for PortGuard {
    fn drop(&mut self) {
        {
            let (lock, cvar) = &*self.state;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.shutdown = true;
            cvar.notify_all();
        }
        signal_pipe(self.wake_write.as_raw_fd());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Parses `KORBEN_INHERITED_FDS` in a child supervisor (`guard`), validates
/// each descriptor is a real socket (`>= 3`), immediately marks it `FD_CLOEXEC`
/// so unrelated helpers (such as the relay bridge) never inherit it, and
/// returns owned handles that close automatically on drop.
pub fn take_inherited_fds_from_env() -> Vec<OwnedFd> {
    let Ok(raw) = std::env::var(ENV_VAR) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = Vec::new();
    for part in raw.split(',').take(MAX_INHERITED_FDS) {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Vec::new();
        }
        let Ok(fd) = part.parse::<RawFd>() else {
            return Vec::new();
        };
        if fd < 3 || seen.contains(&fd) {
            continue;
        }
        let mut socktype: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let ok = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut socktype as *mut libc::c_int).cast(),
                &mut len,
            ) == 0
        };
        if !ok {
            continue;
        }
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        seen.push(fd);
        out.push(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    out
}

/// Passes already-owned descriptors to `cmd` (e.g. `guard` -> `unbound`) via
/// `pre_exec` so `FD_CLOEXEC` is cleared only in the forked child.
pub fn apply_owned_fds_to_command(fds: &[OwnedFd], cmd: &mut Command) -> Result<()> {
    if fds.is_empty() {
        cmd.env_remove(ENV_VAR);
        return Ok(());
    }
    let raw: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    apply_fd_slice_to_command(&raw, cmd)
}

fn apply_fd_slice_to_command(fds: &[RawFd], cmd: &mut Command) -> Result<()> {
    if fds.len() > MAX_INHERITED_FDS {
        return Err("Trop de descripteurs hérités.".into());
    }
    for &fd in fds {
        if fd < 3 {
            return Err("Descripteur hérité invalide (< 3).".into());
        }
    }
    let mut copy = [-1 as RawFd; MAX_INHERITED_FDS];
    let count = fds.len();
    copy[..count].copy_from_slice(fds);
    cmd.env(ENV_VAR, format_fd_list(fds));
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &copy[..count] {
                if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(())
}

fn format_fd_list(fds: &[RawFd]) -> String {
    fds.iter()
        .map(RawFd::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn check_nofile_headroom() -> Result<()> {
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 && limit.rlim_cur < 16 {
        return Err("Limite RLIMIT_NOFILE insuffisante pour la garde localhost.".into());
    }
    Ok(())
}

fn set_cloexec_and_nonblock(fd: RawFd) -> Result<()> {
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
}

fn open_wakeup_pipe() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    set_cloexec_and_nonblock(read.as_raw_fd())?;
    set_cloexec_and_nonblock(write.as_raw_fd())?;
    Ok((read, write))
}

fn signal_pipe(fd: RawFd) {
    let byte: u8 = 1;
    let _ = unsafe { libc::write(fd, (&byte as *const u8).cast(), 1) };
}

fn drain_pipe(fd: RawFd) {
    let mut buf = [0u8; 64];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

fn create_socket(family: libc::c_int, socktype: libc::c_int) -> Result<OwnedFd> {
    let fd = unsafe { libc::socket(family, socktype, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    set_cloexec_and_nonblock(owned.as_raw_fd())?;
    let on: libc::c_int = 1;
    if unsafe {
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().to_string());
    }
    if family == libc::AF_INET6 {
        if unsafe {
            libc::setsockopt(
                owned.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                (&on as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error().to_string());
        }
    }
    Ok(owned)
}

fn set_linger_rst(fd: RawFd) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&linger as *const libc::linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
}

fn loopback_v4(port: u16) -> libc::sockaddr_in {
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        addr.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    }
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = port.to_be();
    addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
    };
    addr
}

fn loopback_v6(port: u16) -> libc::sockaddr_in6 {
    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        addr.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
    }
    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    addr.sin6_port = port.to_be();
    let mut bytes = [0u8; 16];
    bytes[15] = 1;
    addr.sin6_addr = libc::in6_addr { s6_addr: bytes };
    addr
}

fn open_udp_v4(port: u16) -> Result<OwnedFd> {
    let fd = create_socket(libc::AF_INET, libc::SOCK_DGRAM)?;
    let addr = loopback_v4(port);
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(format!(
            "Impossible de réserver 127.0.0.1:{port} UDP : {}",
            io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

fn open_tcp_v4(port: u16) -> Result<OwnedFd> {
    let fd = create_socket(libc::AF_INET, libc::SOCK_STREAM)?;
    let addr = loopback_v4(port);
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(format!(
            "Impossible de réserver 127.0.0.1:{port} TCP : {}",
            io::Error::last_os_error()
        ));
    }
    if unsafe { libc::listen(fd.as_raw_fd(), TCP_BACKLOG) } != 0 {
        return Err(format!(
            "Impossible d’écouter sur 127.0.0.1:{port} TCP : {}",
            io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

fn open_udp_v6(port: u16) -> Result<OwnedFd> {
    let fd = create_socket(libc::AF_INET6, libc::SOCK_DGRAM)?;
    let addr = loopback_v6(port);
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_in6).cast(),
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(format!(
            "Impossible de réserver [::1]:{port} UDP : {}",
            io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

fn open_tcp_v6(port: u16) -> Result<OwnedFd> {
    let fd = create_socket(libc::AF_INET6, libc::SOCK_STREAM)?;
    let addr = loopback_v6(port);
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_in6).cast(),
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(format!(
            "Impossible de réserver [::1]:{port} TCP : {}",
            io::Error::last_os_error()
        ));
    }
    if unsafe { libc::listen(fd.as_raw_fd(), TCP_BACKLOG) } != 0 {
        return Err(format!(
            "Impossible d’écouter sur [::1]:{port} TCP : {}",
            io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

struct TokenBucket {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new() -> Self {
        Self {
            tokens: UDP_RATE_CAPACITY,
            last: Instant::now(),
        }
    }

    fn allow(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * UDP_RATE_PER_SEC).min(UDP_RATE_CAPACITY);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Validates a single uncompressed DNS Question section starting at byte 12.
/// Returns the byte offset immediately after QCLASS if valid and <= 512 bytes.
fn valid_single_question_end(packet: &[u8]) -> Option<usize> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut pos = 12usize;
    let mut name_len = 0usize;
    loop {
        let len = *packet.get(pos)? as usize;
        pos += 1;
        name_len += 1;
        if name_len > 255 {
            return None;
        }
        if len == 0 {
            break;
        }
        // Reject compression pointers (top 2 bits set) and oversized labels.
        if len > 63 {
            return None;
        }
        pos = pos.checked_add(len)?;
        name_len = name_len.checked_add(len)?;
        if pos > packet.len() || name_len > 255 {
            return None;
        }
    }
    let end = pos.checked_add(4)?;
    (end <= packet.len() && end <= 512).then_some(end)
}

/// Builds a bounded DNS `SERVFAIL` reply for a query. Returns `None` for
/// packets shorter than 12 bytes or with `QR=1` (responses) to prevent
/// amplification or ping-pong loops.
pub(crate) fn build_servfail(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 || (query[2] & 0x80) != 0 {
        return None;
    }
    let question_end = valid_single_question_end(query);
    let mut reply = Vec::with_capacity(question_end.unwrap_or(12));
    // Transaction ID
    reply.push(query[0]);
    reply.push(query[1]);
    // QR=1, preserve OPCODE (bits 6..3) and RD (bit 0), AA=0, TC=0
    reply.push(0x80 | (query[2] & 0x79));
    // RA=1, Z/AD/CD=0, RCODE=2 (SERVFAIL)
    reply.push(0x82);
    // QDCOUNT
    if let Some(end) = question_end {
        reply.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        reply.extend_from_slice(&query[12..end]);
    } else {
        reply.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    }
    Some(reply)
}

fn drain_udp(fd: RawFd, bucket: &mut TokenBucket) {
    let mut buf = [0u8; 4096];
    for _ in 0..DRAIN_BATCH_LIMIT {
        let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut peer_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                fd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                (&mut peer as *mut libc::sockaddr_storage).cast(),
                &mut peer_len,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                break;
            }
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        let Some(reply) = build_servfail(&buf[..n as usize]) else {
            continue;
        };
        if !bucket.allow() {
            continue;
        }
        let _ = unsafe {
            libc::sendto(
                fd,
                reply.as_ptr().cast(),
                reply.len(),
                0,
                (&peer as *const libc::sockaddr_storage).cast(),
                peer_len,
            )
        };
    }
}

/// Drains pending TCP connections with immediate RST (`SO_LINGER={1,0}`).
/// Returns `true` if `EMFILE`/`ENFILE` was encountered and caller should back off.
fn drain_tcp(fd: RawFd) -> bool {
    for _ in 0..DRAIN_BATCH_LIMIT {
        let client = unsafe { libc::accept(fd, std::ptr::null_mut(), std::ptr::null_mut()) };
        if client < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return false;
            }
            match err.raw_os_error() {
                Some(libc::EINTR | libc::ECONNABORTED) => continue,
                Some(libc::EMFILE | libc::ENFILE) => return true,
                _ => return false,
            }
        }
        set_linger_rst(client);
        unsafe {
            libc::close(client);
        }
    }
    false
}

fn drain_loop(sockets: [RawFd; 4], wake_read: RawFd, state: Arc<(Mutex<SharedState>, Condvar)>) {
    let (lock, cvar) = &*state;
    let mut bucket = TokenBucket::new();
    let mut pollfds = [
        libc::pollfd {
            fd: sockets[0],
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: sockets[1],
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: sockets[2],
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: sockets[3],
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wake_read,
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    loop {
        {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.draining = false;
            cvar.notify_all();
            while guard.engine_active && !guard.shutdown {
                guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
            if guard.shutdown {
                return;
            }
            drain_pipe(wake_read);
            guard.draining = true;
        }

        for pfd in &mut pollfds {
            pfd.revents = 0;
        }

        let ready = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, -1) };
        if ready < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let _ = cvar.wait_timeout(guard, EMFILE_BACKOFF);
            continue;
        }

        if pollfds[4].revents & libc::POLLIN != 0 {
            drain_pipe(wake_read);
        }

        // Re-check before reading any socket so a concurrent set_engine_active(true)
        // never loses a packet to the drain thread.
        {
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if guard.shutdown {
                return;
            }
            if guard.engine_active {
                continue;
            }
        }

        if pollfds[0].revents & libc::POLLIN != 0 {
            drain_udp(sockets[0], &mut bucket);
        }
        if pollfds[2].revents & libc::POLLIN != 0 {
            drain_udp(sockets[2], &mut bucket);
        }
        let mut hit_emfile = false;
        if pollfds[1].revents & libc::POLLIN != 0 {
            hit_emfile |= drain_tcp(sockets[1]);
        }
        if pollfds[3].revents & libc::POLLIN != 0 {
            hit_emfile |= drain_tcp(sockets[3]);
        }

        if hit_emfile {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.draining = false;
            cvar.notify_all();
            if !guard.shutdown && !guard.engine_active {
                let _ = cvar.wait_timeout(guard, EMFILE_BACKOFF);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{SocketAddr, TcpStream, UdpSocket};

    fn free_loopback_port() -> u16 {
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    }

    fn bind_wildcard_dualstack(socktype: libc::c_int, port: u16) -> (OwnedFd, u16) {
        let fd = unsafe { libc::socket(libc::AF_INET6, socktype, 0) };
        assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        set_cloexec_and_nonblock(owned.as_raw_fd()).unwrap();
        let on: libc::c_int = 1;
        let off: libc::c_int = 0;
        unsafe {
            assert_eq!(
                libc::setsockopt(
                    owned.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    (&on as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                ),
                0
            );
            // Dual-stack wildcard: covers both 0.0.0.0:port and [::]:port.
            assert_eq!(
                libc::setsockopt(
                    owned.as_raw_fd(),
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    (&off as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                ),
                0
            );
        }
        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        #[cfg(target_os = "macos")]
        {
            addr.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
        }
        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr.sin6_port = port.to_be();
        assert_eq!(
            unsafe {
                libc::bind(
                    owned.as_raw_fd(),
                    (&addr as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            },
            0,
            "wildcard bind failed: {}",
            io::Error::last_os_error()
        );
        if socktype == libc::SOCK_STREAM {
            assert_eq!(unsafe { libc::listen(owned.as_raw_fd(), 16) }, 0);
        }
        let mut bound: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockname(
                    owned.as_raw_fd(),
                    (&mut bound as *mut libc::sockaddr_in6).cast(),
                    &mut len,
                )
            },
            0
        );
        (owned, u16::from_be(bound.sin6_port))
    }

    fn bind_wildcard_v4(socktype: libc::c_int, port: u16) -> OwnedFd {
        let fd = unsafe { libc::socket(libc::AF_INET, socktype, 0) };
        assert!(fd >= 0);
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        set_cloexec_and_nonblock(owned.as_raw_fd()).unwrap();
        let on: libc::c_int = 1;
        unsafe {
            assert_eq!(
                libc::setsockopt(
                    owned.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    (&on as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                ),
                0
            );
        }
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        #[cfg(target_os = "macos")]
        {
            addr.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = port.to_be();
        assert_eq!(
            unsafe {
                libc::bind(
                    owned.as_raw_fd(),
                    (&addr as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            },
            0
        );
        if socktype == libc::SOCK_STREAM {
            assert_eq!(unsafe { libc::listen(owned.as_raw_fd(), 16) }, 0);
        }
        owned
    }

    fn sample_query(id: [u8; 2]) -> Vec<u8> {
        let mut q = crate::runtime::dns_query("example.org", "A").unwrap();
        q[0] = id[0];
        q[1] = id[1];
        q
    }

    fn assert_servfail_reply(reply: &[u8], query: &[u8]) {
        assert_eq!(reply.len(), query.len());
        assert_eq!(&reply[0..2], &query[0..2], "transaction ID must be copied");
        assert_ne!(reply[2] & 0x80, 0, "QR must be 1");
        assert_eq!(reply[2] & 0x01, query[2] & 0x01, "RD must be preserved");
        assert_ne!(reply[3] & 0x80, 0, "RA must be 1");
        assert_eq!(reply[3] & 0x0f, 2, "RCODE must be SERVFAIL (2)");
        assert_eq!(&reply[4..6], &[0, 1], "QDCOUNT must be 1");
        assert_eq!(&reply[6..12], &[0, 0, 0, 0, 0, 0], "AN/NS/ARCOUNT must be 0");
        assert_eq!(&reply[12..], &query[12..], "question section must match");
    }

    fn assert_tcp_rst(target: SocketAddr) {
        let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(2)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 16];
        match stream.read(&mut buf) {
            Err(err) => assert_eq!(
                err.kind(),
                ErrorKind::ConnectionReset,
                "expected immediate TCP RST, got {err:?}"
            ),
            Ok(n) => panic!("expected TCP RST, got Ok({n})"),
        }
    }

    #[test]
    fn port_guard_coexists_with_dualstack_wildcard_squatter_and_captures_all_loopback_traffic() {
        // Pre-squat [::]:P (IPV6_V6ONLY=0) on both UDP and TCP.
        let (squat_udp, port) = bind_wildcard_dualstack(libc::SOCK_DGRAM, 0);
        let (squat_tcp, _) = bind_wildcard_dualstack(libc::SOCK_STREAM, port);

        let guard = PortGuard::bind(port).expect("specific loopback bind must coexist with wildcard squat");

        // Send UDP queries to 127.0.0.1 and [::1]; PortGuard must capture 100%.
        for (bind_addr, target, id) in [
            ("127.0.0.1:0", format!("127.0.0.1:{port}"), [0xab, 0xcd]),
            ("[::1]:0", format!("[::1]:{port}"), [0x12, 0x34]),
        ] {
            let cli = UdpSocket::bind(bind_addr).unwrap();
            cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let q = sample_query(id);
            cli.send_to(&q, &target).unwrap();
            let mut reply = [0u8; 512];
            let n = cli.recv(&mut reply).unwrap();
            assert_servfail_reply(&reply[..n], &q);
        }

        // Connect TCP to 127.0.0.1 and [::1]; PortGuard must RST immediately.
        assert_tcp_rst(SocketAddr::from(([127, 0, 0, 1], port)));
        assert_tcp_rst(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)));

        // Wildcard pre-squatter must have received zero UDP packets and zero TCP connections.
        let mut buf = [0u8; 64];
        let got_udp = unsafe {
            libc::recv(
                squat_udp.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
            )
        };
        assert_eq!(got_udp, -1);
        assert_eq!(io::Error::last_os_error().kind(), ErrorKind::WouldBlock);
        let got_tcp = unsafe {
            libc::accept(
                squat_tcp.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(got_tcp, -1);
        assert_eq!(io::Error::last_os_error().kind(), ErrorKind::WouldBlock);

        drop(guard);
    }

    #[test]
    fn port_guard_coexists_with_ipv4_wildcard_squatter() {
        let port = free_loopback_port();
        let squat_udp = bind_wildcard_v4(libc::SOCK_DGRAM, port);
        let squat_tcp = bind_wildcard_v4(libc::SOCK_STREAM, port);

        let guard = PortGuard::bind(port).expect("loopback bind must beat 0.0.0.0 pre-squat");

        let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
        cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let q = sample_query([0x77, 0x88]);
        cli.send_to(&q, format!("127.0.0.1:{port}")).unwrap();
        let mut reply = [0u8; 512];
        let n = cli.recv(&mut reply).unwrap();
        assert_servfail_reply(&reply[..n], &q);
        assert_tcp_rst(SocketAddr::from(([127, 0, 0, 1], port)));

        let mut buf = [0u8; 64];
        assert_eq!(
            unsafe { libc::recv(squat_udp.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) },
            -1
        );
        assert_eq!(
            unsafe { libc::accept(squat_tcp.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut()) },
            -1
        );
        drop(guard);
    }

    #[test]
    fn drain_servfail_ignores_short_and_qr1_packets_and_handles_bad_questions() {
        assert!(build_servfail(&[0u8; 11]).is_none(), "len < 12 must be ignored");
        let mut response_pkt = sample_query([0x11, 0x22]);
        response_pkt[2] |= 0x80; // QR = 1
        assert!(build_servfail(&response_pkt).is_none(), "QR=1 must be ignored");

        // Malformed question (QDCOUNT=1 but truncated QNAME) -> 12-byte SERVFAIL with QDCOUNT=0.
        let bad_q = [0x99, 0xaa, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x05, b'a'];
        let reply = build_servfail(&bad_q).unwrap();
        assert_eq!(reply.len(), 12);
        assert_eq!(&reply[0..2], &[0x99, 0xaa]);
        assert_eq!(reply[2], 0x81);
        assert_eq!(reply[3], 0x82);
        assert_eq!(&reply[4..12], &[0; 8]);

        // Live socket verification: short and QR=1 packets elicit no reply.
        let port = free_loopback_port();
        let guard = PortGuard::bind(port).unwrap();
        let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
        cli.set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        let target = format!("127.0.0.1:{port}");

        cli.send_to(&[1, 2, 3, 4], &target).unwrap();
        cli.send_to(&response_pkt, &target).unwrap();
        let mut buf = [0u8; 512];
        assert!(cli.recv(&mut buf).is_err(), "short and QR=1 packets must get no reply");

        // Follow up with a valid query on the same socket to confirm drain is alive.
        let q = sample_query([0x42, 0x24]);
        cli.send_to(&q, &target).unwrap();
        cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let n = cli.recv(&mut buf).unwrap();
        assert_servfail_reply(&buf[..n], &q);
        drop(guard);
    }

    #[test]
    fn engine_active_toggle_stops_and_resumes_draining_without_races() {
        let port = free_loopback_port();
        let guard = PortGuard::bind(port).unwrap();

        // Duplicate the UDP4 and TCP4 sockets to simulate Unbound holding them.
        let inherited = guard.dup_inheritable_fds().unwrap();
        let engine_udp4 = inherited.fds()[0];
        let engine_tcp4 = inherited.fds()[1];

        // Activate engine mode: drain thread must park and not consume any packet.
        guard.set_engine_active(true);

        let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = format!("127.0.0.1:{port}");
        let q = sample_query([0xde, 0xad]);
        cli.send_to(&q, &target).unwrap();
        // Give the kernel a moment; if drain were still running, it would steal the packet.
        std::thread::sleep(Duration::from_millis(40));

        let mut buf = [0u8; 512];
        let n = unsafe { libc::recv(engine_udp4, buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert_eq!(n as usize, q.len(), "engine must receive the UDP query untouched");
        assert_eq!(&buf[..n as usize], &q[..]);

        // Same for TCP: engine must accept the connection untouched.
        let mut tcp_cli = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
        tcp_cli.write_all(b"hi").unwrap();
        std::thread::sleep(Duration::from_millis(40));
        let acc = unsafe { libc::accept(engine_tcp4, std::ptr::null_mut(), std::ptr::null_mut()) };
        assert!(acc >= 0, "engine must accept the TCP connection untouched");
        // Verify SO_LINGER is NOT inherited on accepted client sockets.
        let mut linger = libc::linger {
            l_onoff: 1,
            l_linger: 1,
        };
        let mut linger_len = std::mem::size_of::<libc::linger>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    acc,
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    (&mut linger as *mut libc::linger).cast(),
                    &mut linger_len,
                )
            },
            0
        );
        assert_eq!(linger.l_onoff, 0, "listening TCP socket must not pass SO_LINGER to Unbound clients");
        unsafe { libc::close(acc) };
        drop(tcp_cli);

        // Now simulate engine exit: drain must resume immediately.
        guard.set_engine_active(false);
        cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let q2 = sample_query([0xbe, 0xef]);
        cli.send_to(&q2, &target).unwrap();
        let n = cli.recv(&mut buf).unwrap();
        assert_servfail_reply(&buf[..n], &q2);
        assert_tcp_rst(SocketAddr::from(([127, 0, 0, 1], port)));

        drop(inherited);
        drop(guard);
    }

    #[test]
    fn dup_inheritable_fds_clears_cloexec_and_passes_sockets_to_child() {
        let port = free_loopback_port();
        let guard = PortGuard::bind(port).unwrap();

        // Guard's own FDs must have FD_CLOEXEC set.
        for sock in &guard.sockets {
            let flags = unsafe { libc::fcntl(sock.as_raw_fd(), libc::F_GETFD) };
            assert_ne!(flags & libc::FD_CLOEXEC, 0, "guard FDs must keep FD_CLOEXEC");
        }

        let inherited = guard.dup_inheritable_fds().unwrap();
        let fds = inherited.fds();
        for &fd in &fds {
            assert!(fd >= 3);
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert_eq!(flags & libc::FD_CLOEXEC, 0, "dup_inheritable_fds must clear FD_CLOEXEC");
        }

        // Spawn a real child process and verify all 4 FDs are inherited and open.
        let check_script = fds
            .iter()
            .map(|fd| format!("test -e /dev/fd/{fd}"))
            .collect::<Vec<_>>()
            .join(" && ");
        let status = Command::new("/bin/sh")
            .args(["-c", &check_script])
            .env(ENV_VAR, inherited.env_value())
            .status()
            .unwrap();
        assert!(
            status.success(),
            "child process must inherit all 4 duplicated FDs ({})",
            inherited.env_value()
        );

        // Dropping InheritedFds closes the dup'd FDs while PortGuard remains alive.
        drop(inherited);
        for &fd in &fds {
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
        }
        // Guard still answers SERVFAIL after InheritedFds was dropped.
        let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
        cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let q = sample_query([0x55, 0x66]);
        cli.send_to(&q, format!("127.0.0.1:{port}")).unwrap();
        let mut buf = [0u8; 512];
        let n = cli.recv(&mut buf).unwrap();
        assert_servfail_reply(&buf[..n], &q);
    }
}
