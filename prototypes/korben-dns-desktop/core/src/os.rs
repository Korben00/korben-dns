use crate::{capture, preferences::Lan, read_bounded, Paths, Result};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub fn hide_console(command: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    #[cfg(not(windows))]
    {
        let _ = command;
    }
}
#[cfg(windows)]
fn elevated_process(command: &mut Command, paths: &Paths) {
    let system = windows::system_dir();
    let directory = system.parent().unwrap_or_else(|| Path::new(r"C:\Windows"));
    let drive = match directory.components().next() {
        Some(std::path::Component::Prefix(prefix)) => prefix.as_os_str(),
        _ => std::ffi::OsStr::new("C:"),
    };
    let data = windows::machine_folder(true);
    let temp = if windows::is_trusted_state_dir(&paths.state) {
        if command.get_program() == powershell().as_os_str() {
            command.current_dir(&paths.state);
        }
        paths.state.clone()
    } else {
        directory.join("Temp")
    };
    command
        .env_clear()
        .env("SystemDrive", drive)
        .env("ProgramData", &data)
        .env("ALLUSERSPROFILE", &data)
        .env("SystemRoot", directory)
        .env("WINDIR", directory)
        .env("PATH", &system)
        .env("PSModulePath", system.join("WindowsPowerShell/v1.0/Modules"))
        .env("TEMP", &temp)
        .env("TMP", &temp);
}
pub fn trusted_process(command: &mut Command, paths: &Paths) {
    command.current_dir(&paths.project);
    #[cfg(windows)]
    if privileged() {
        elevated_process(command, paths);
    }
    if Path::new(command.get_program()).starts_with(&paths.project) {
        // Static private OpenSSL must not auto-load configuration/providers
        // from the build prefix or from a caller-controlled environment.
        command
            .env(
                "OPENSSL_CONF",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("OPENSSL_MODULES", paths.project.join("tools"))
            .env("OPENSSL_ENGINES", paths.project.join("tools"))
            .env_remove("LD_PRELOAD")
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("LD_AUDIT");
    }
}
pub fn owner() -> Result<String> {
    #[cfg(unix)]
    {
        Ok(unsafe { libc::geteuid() }.to_string())
    }
    #[cfg(windows)]
    {
        windows::owner()
    }
}
pub fn privileged() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        windows::privileged()
    }
}
/// pkexec runs the packaged binary as root for the account recorded in
/// PKEXEC_UID. Only the operations the interface asks for are reachable that
/// way, and only for that account: `run`, `guard` and the other subcommands
/// take caller-chosen paths and PIDs and must never run as root for a caller.
pub fn elevated_request_allowed(caller: &str, command: &str, owner: Option<&str>) -> bool {
    match command {
        "install-service" | "uninstall-service" => owner == Some(caller),
        // Fixed operations without caller-chosen paths; restoring the network
        // DNS is what the interface offers when the service stopped answering.
        "trust-system" | "untrust-system" | "restore-network" => true,
        _ => false,
    }
}
pub fn current_language() -> String {
    #[cfg(windows)]
    {
        windows::language()
    }
    #[cfg(not(windows))]
    {
        std::env::var("LANGUAGE")
            .or_else(|_| std::env::var("LC_ALL"))
            .or_else(|_| std::env::var("LC_MESSAGES"))
            .or_else(|_| std::env::var("LANG"))
            .unwrap_or_else(|_| "en".into())
    }
}
pub fn french(language: &str) -> bool {
    language
        .split(['-', '_', '.', ':'])
        .next()
        .is_some_and(|p| p.eq_ignore_ascii_case("fr"))
}
pub fn powershell() -> PathBuf {
    #[cfg(windows)]
    {
        windows::system_dir().join("WindowsPowerShell/v1.0/powershell.exe")
    }
    #[cfg(not(windows))]
    {
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe".into()
    }
}
pub fn network(paths: &Paths, action: &str) -> Result<Value> {
    if !["inspect", "activate", "restore", "firewall", "stop"].contains(&action) {
        return Err("Invalid network operation".into());
    }
    let mut command;
    if cfg!(windows) {
        command = Command::new(powershell());
        command
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(paths.project.join("helpers/network.ps1"))
            .args(["-Action", action, "-State"])
            .arg(&paths.state);
    } else {
        command = Command::new("/usr/bin/python3");
        // Isolated mode: no PYTHON* variables, user site or script-directory imports.
        command
            .arg("-I")
            .arg(paths.project.join("helpers/network.py"))
            .args([action, "--state"])
            .arg(&paths.state);
    }
    let text = if action == "inspect" && !privileged() {
        unprivileged_output(&mut command, paths, 20)?
    } else {
        let timeout = if cfg!(windows) && matches!(action, "restore" | "stop") { 90 } else { 20 };
        capture(&mut command, paths, timeout)?
    };
    serde_json::from_str(&text).map_err(|error| format!("Network helper: {error}"))
}
/// The interface's own account cannot write into the service state, where
/// `capture` keeps its output: the small inspection result comes from a pipe.
fn unprivileged_output(command: &mut Command, paths: &Paths, seconds: u64) -> Result<String> {
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    trusted_process(command, paths);
    hide_console(command);
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while child.try_wait().map_err(|e| e.to_string())?.is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Component timed out".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "Component failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
pub fn lan() -> Vec<Lan> {
    // No environment-controlled helper is executed by the privileged daemon.
    let paths = crate::service::paths();
    match network(&paths, "inspect") {
        Ok(v) => lan_from(&v),
        Err(_) => Vec::new(),
    }
}
/// The LAN list of an inspection already obtained: a caller that also needs
/// the inspection itself must not run the bounded helper twice (D21).
pub fn lan_from(value: &Value) -> Vec<Lan> {
    value["lan"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let address = item["address"].as_str()?.parse().ok()?;
            let prefix = item["prefix"].as_u64()? as u32;
            if prefix == 0 || prefix > 32 {
                return None;
            }
            let mask = std::net::Ipv4Addr::from(u32::MAX << (32 - prefix));
            Some(Lan {
                interface: item["interface"].as_str()?.to_owned(),
                address,
                network: crate::preferences::lan_network(address, mask)?,
            })
        })
        .take(8)
        .collect()
}
pub fn resolver_user() -> Result<String> {
    #[cfg(windows)]
    {
        Ok(String::new())
    }
    #[cfg(unix)]
    {
        if privileged() {
            return Ok("korben-dns".into());
        }
        let id = unsafe { libc::getpwuid(libc::geteuid()) };
        if id.is_null() {
            return Err("User not found".into());
        }
        Ok(unsafe { std::ffi::CStr::from_ptr((*id).pw_name) }
            .to_string_lossy()
            .into_owned())
    }
}
/// Starts Unbound. Under the Windows service the resolver runs as
/// LocalService; everywhere else the controller's account (root then the
/// `username:` drop inside Unbound on Unix) applies.
pub fn spawn_engine(paths: &Paths, bridge: Option<&crate::relay::Bridge>) -> Result<crate::proc::Process> {
    #[cfg(windows)]
    if privileged() {
        let mut environment = windows::engine_environment(paths);
        if let Some(bridge) = bridge { environment.extend(bridge.env()); }
        return windows::spawn_as_local_service(
            &paths.unbound(),
            &[
                "-d".into(),
                "-c".into(),
                paths.config().to_string_lossy().into_owned(),
            ],
            &paths.project,
            &environment,
        )
        .map(crate::proc::Process::Native);
    }
    let mut command = Command::new(paths.unbound());
    command
        .args(["-d", "-c"])
        .arg(paths.config())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    trusted_process(&mut command, paths);
    hide_console(&mut command);
    command.env_remove("KORBEN_RELAY_PORT").env_remove("KORBEN_RELAY_TOKEN");
    if let Some(bridge) = bridge { command.envs(bridge.env()); }
    command
        .spawn()
        .map(crate::proc::Process::Child)
        .map_err(|e| e.to_string())
}
pub fn publish_for_resolver(paths: &Paths) -> Result<()> {
    #[cfg(windows)]
    if privileged() {
        windows::publish_state(&paths.state)?;
    }
    #[cfg(unix)]
    {
        if !privileged() {
            return Ok(());
        }
        let name = std::ffi::CString::new("korben-dns").unwrap();
        let user = unsafe { libc::getpwnam(name.as_ptr()) };
        if user.is_null() {
            return Err("The dedicated resolver account is missing".into());
        }
        let group = unsafe { (*user).pw_gid };
        fn visit(path: &Path, group: u32) -> Result<()> {
            use std::os::unix::ffi::OsStrExt;
            let meta = match std::fs::symlink_metadata(path) {
                // A verification copy or a purged generation the root refresh
                // removed meanwhile needs no protection.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                meta => meta.map_err(|e| e.to_string())?,
            };
            if meta.file_type().is_symlink() {
                return Err("Symlink in protected service state".into());
            }
            let c =
                std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
            if unsafe { libc::chown(c.as_ptr(), 0, group) } != 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            // Unbound reads its own keys; the unbound-control client key and
            // the controller's private snapshots stay readable by root only.
            let private = path.file_name().is_some_and(|name| name == "relay-access.json") ||
                path.parent().is_some_and(|d| d.ends_with("control-tls"))
                && path
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("client."));
            crate::set_mode(
                path,
                if meta.is_dir() {
                    0o750
                } else if private {
                    0o600
                } else {
                    0o640
                },
            )?;
            if meta.is_dir() {
                for entry in std::fs::read_dir(path).map_err(|e| e.to_string())? {
                    visit(&entry.map_err(|e| e.to_string())?.path(), group)?;
                }
            }
            Ok(())
        }
        visit(&paths.state, group)?;
    }
    Ok(())
}
pub fn protect_control_file(path: &Path, owner: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let uid: u32 = owner.parse().map_err(|_| "Invalid owner UID")?;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
        if unsafe { libc::chown(c.as_ptr(), uid, u32::MAX) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        crate::set_mode(path, 0o400)?;
    }
    #[cfg(windows)]
    {
        if !owner.starts_with("S-1-")
            || !owner
                .bytes()
                .all(|b| b.is_ascii_digit() || b"S-".contains(&b))
        {
            return Err("Invalid owner SID".into());
        }
        let mut command = Command::new(windows::system_dir().join("icacls.exe"));
        command.arg(path).args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:F",
            "*S-1-5-32-544:F",
            &format!("*{owner}:R"),
        ]);
        hide_console(&mut command);
        if !command
            .output()
            .map_err(|e| e.to_string())?
            .status
            .success()
        {
            return Err("Unable to restrict control credentials".into());
        }
    }
    Ok(())
}
/// Whether a loopback TCP peer belongs to the installation owner or to the
/// system account, decided from kernel socket ownership before any byte of
/// the request is read. On platforms without this lookup the per-connection
/// budget alone bounds what an unknown peer can cost.
#[allow(clippy::needless_return)]
pub fn local_peer_allowed(
    local: std::net::SocketAddr,
    peer: std::net::SocketAddr,
    owner: &str,
) -> bool {
    #[cfg(target_os = "linux")]
    {
        return match linux_peer_uid(local, peer) {
            Some(uid) => uid == 0 || uid.to_string() == owner,
            None => false,
        };
    }
    #[cfg(windows)]
    {
        return windows::peer_allowed(local, peer, owner);
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (local, peer, owner);
        true
    }
}
#[cfg(target_os = "linux")]
fn linux_peer_uid(local: std::net::SocketAddr, peer: std::net::SocketAddr) -> Option<u32> {
    fn hex(address: std::net::SocketAddr) -> Option<String> {
        match address.ip() {
            std::net::IpAddr::V4(ip) => Some(format!(
                "{:08X}:{:04X}",
                u32::from_le_bytes(ip.octets()),
                address.port()
            )),
            std::net::IpAddr::V6(_) => None,
        }
    }
    // The peer's socket appears with our listener as its remote end; the
    // entry carries the owning UID of that socket.
    let (want_local, want_remote) = (hex(peer)?, hex(local)?);
    let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
    table.lines().skip(1).find_map(|line| {
        let f: Vec<_> = line.split_whitespace().collect();
        (f.len() > 7
            && f[1].eq_ignore_ascii_case(&want_local)
            && f[2].eq_ignore_ascii_case(&want_remote))
        .then(|| f[7].parse().ok())
        .flatten()
    })
}
pub fn validate_owner(value: &str) -> bool {
    if cfg!(windows) {
        value.starts_with("S-1-")
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || b"S-".contains(&b))
            && value.len() < 190
    } else {
        value.parse::<u32>().is_ok_and(|id| id > 0)
    }
}
pub fn elevate(executable: &Path, arguments: &[String]) -> Result<()> {
    #[cfg(windows)]
    {
        windows::elevate(executable, arguments)
    }
    #[cfg(not(windows))]
    {
        let status = Command::new("/usr/bin/pkexec")
            .arg(executable)
            .args(arguments)
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err("Installation authorization was declined or the installation failed".into())
        }
    }
}
pub fn trusted_der(paths: &Paths) -> Result<Vec<u8>> {
    let file = paths.state.join("ca-public.der");
    capture(
        Command::new(crate::tool(paths, "openssl"))
            .args(["x509", "-outform", "DER", "-in"])
            .arg(paths.state.join("tls/ca.pem"))
            .arg("-out")
            .arg(&file),
        paths,
        5,
    )?;
    let der = read_bounded(&file, 65536)?;
    let _ = std::fs::remove_file(file);
    Ok(der)
}
pub fn sanitize_program_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown") {
        return None;
    }
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    let without_ext = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".EXE"))
        .unwrap_or(base)
        .trim();
    if without_ext.is_empty() || without_ext.eq_ignore_ascii_case("unknown") {
        return None;
    }
    let clean: String = without_ext
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let clean = clean.trim().to_owned();
    (!clean.is_empty()).then_some(clean)
}

pub fn program_name_from_conflict_message(message: &str) -> Option<String> {
    if !message.starts_with("Port ") {
        return None;
    }
    let open = message.rfind('(')?;
    let close = message.rfind(')')?;
    if close <= open + 1 {
        return None;
    }
    sanitize_program_name(&message[open + 1..close])
}

pub fn parse_proc_net_endpoint(hex_addr: &str, ipv6: bool) -> Option<(std::net::IpAddr, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !ipv6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = std::net::Ipv4Addr::from(raw.to_ne_bytes());
        Some((std::net::IpAddr::V4(ip), port))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for word in 0..4 {
            let chunk = &ip_hex[word * 8..(word + 1) * 8];
            let raw = u32::from_str_radix(chunk, 16).ok()?;
            octets[word * 4..(word + 1) * 4].copy_from_slice(&raw.to_ne_bytes());
        }
        Some((std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)), port))
    }
}

#[cfg(target_os = "linux")]
fn linux_pid_for_inode(target_inode: &str) -> Option<(u32, Option<String>, Option<std::path::PathBuf>)> {
    let needle = format!("socket:[{target_inode}]");
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if std::fs::read_link(fd.path())
                .ok()
                .is_some_and(|link| link.to_string_lossy() == needle)
            {
                let exe = std::fs::read_link(entry.path().join("exe")).ok();
                let comm = std::fs::read_to_string(entry.path().join("comm"))
                    .ok()
                    .and_then(|raw| sanitize_program_name(&raw));
                let program = comm.or_else(|| {
                    exe.as_deref()
                        .and_then(|p| p.file_name())
                        .and_then(|n| sanitize_program_name(&n.to_string_lossy()))
                });
                return Some((pid, program, exe));
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_find_port_owner(
    port: u16,
    target: Option<std::net::IpAddr>,
    expected_image: Option<&Path>,
) -> Option<(&'static str, std::net::IpAddr, u32, Option<String>)> {
    let expected = expected_image.map(|p| dunce::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
    let tables: [(&str, &str, bool, bool); 4] = [
        ("/proc/net/udp", "UDP", false, false),
        ("/proc/net/udp6", "UDP", true, false),
        ("/proc/net/tcp", "TCP", false, true),
        ("/proc/net/tcp6", "TCP", true, true),
    ];
    for (path, proto, ipv6, tcp_only_listen) in tables {
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() <= 9 {
                continue;
            }
            // TCP LISTEN state is "0A".
            if tcp_only_listen && !fields[3].eq_ignore_ascii_case("0A") {
                continue;
            }
            let Some((ip, local_port)) = parse_proc_net_endpoint(fields[1], ipv6) else {
                continue;
            };
            let matches = match target {
                Some(want) => {
                    local_port == port
                        && (ip.to_canonical() == want.to_canonical() || ip.is_unspecified())
                }
                None => crate::wfp::conflicts_with_local_dns(ip, local_port, port),
            };
            if !matches {
                continue;
            }
            let inode = fields[9];
            let Some((pid, program, exe)) = linux_pid_for_inode(inode) else {
                return Some((proto, ip, 0, None));
            };
            if let (Some(ref want_exe), Some(ref actual_exe)) = (&expected, &exe) {
                let actual = dunce::canonicalize(actual_exe).unwrap_or_else(|_| actual_exe.clone());
                if &actual == want_exe {
                    continue;
                }
            }
            return Some((proto, ip, pid, program));
        }
    }
    None
}

pub fn dns_program_on_address(target: std::net::IpAddr, port: u16) -> Option<String> {
    #[cfg(windows)]
    {
        windows::dns_program_on_address(target, port)
    }
    #[cfg(target_os = "linux")]
    {
        linux_find_port_owner(port, Some(target), None).and_then(|(_, _, _, program)| program)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (target, port);
        None
    }
}

pub fn ensure_dns_port_available(paths: &Paths, port: u16) -> Result<()> {
    #[cfg(windows)]
    {
        windows::ensure_port_free(port, &paths.unbound())
    }
    #[cfg(target_os = "linux")]
    {
        if let Some((proto, addr, pid, program)) =
            linux_find_port_owner(port, None, Some(&paths.unbound()))
        {
            let name = program.unwrap_or_else(|| "unknown".into());
            return Err(format!(
                "Port {port} is already occupied on {proto} {addr}:{port} by PID {pid} ({name})"
            ));
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (paths, port);
        Ok(())
    }
}

pub fn parse_unprivileged_port_start(raw: &str) -> Option<u32> {
    raw.trim().parse::<u32>().ok()
}

pub fn unprivileged_dns_port_exposed(port_start: Option<u32>) -> bool {
    port_start.is_some_and(|start| start <= 53)
}

pub fn linux_unprivileged_port_start() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
            .ok()
            .and_then(|raw| parse_unprivileged_port_start(&raw))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub fn unprivileged_port_warning() -> Option<String> {
    let start = linux_unprivileged_port_start()?;
    unprivileged_dns_port_exposed(Some(start)).then(|| {
        format!(
            "Linux net.ipv4.ip_unprivileged_port_start is {start} (<= 53): unprivileged processes can bind port 53 while KORBEN DNS is stopped, so network DNS settings will be restored on stop."
        )
    })
}

pub const WINDOWS_ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
pub const WINDOWS_FILE_WRITE_DATA: u32 = 0x0000_0002;
pub const WINDOWS_FILE_APPEND_DATA: u32 = 0x0000_0004;
pub const WINDOWS_FILE_WRITE_EA: u32 = 0x0000_0010;
pub const WINDOWS_FILE_DELETE_CHILD: u32 = 0x0000_0040;
pub const WINDOWS_FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
pub const WINDOWS_DELETE: u32 = 0x0001_0000;
pub const WINDOWS_WRITE_DAC: u32 = 0x0004_0000;
pub const WINDOWS_WRITE_OWNER: u32 = 0x0008_0000;
pub const WINDOWS_GENERIC_ALL: u32 = 0x1000_0000;
pub const WINDOWS_GENERIC_WRITE: u32 = 0x4000_0000;

pub const WINDOWS_UNTRUSTED_WRITE_MASK: u32 = WINDOWS_FILE_WRITE_DATA
    | WINDOWS_FILE_APPEND_DATA
    | WINDOWS_FILE_WRITE_EA
    | WINDOWS_FILE_DELETE_CHILD
    | WINDOWS_FILE_WRITE_ATTRIBUTES
    | WINDOWS_DELETE
    | WINDOWS_WRITE_DAC
    | WINDOWS_WRITE_OWNER
    | WINDOWS_GENERIC_WRITE
    | WINDOWS_GENERIC_ALL;

pub const WINDOWS_REGISTRY_MARKER_SDDL: &str =
    "O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsAceSummary {
    pub ace_type: u8,
    pub mask: u32,
    pub trusted_sid: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsStateDirDescriptor<'a> {
    pub is_dir: bool,
    pub is_reparse_point: bool,
    pub owner_trusted: bool,
    pub dacl_protected: bool,
    pub dacl_valid: bool,
    pub aces: &'a [WindowsAceSummary],
}

pub fn evaluate_windows_state_dir(
    descriptor: &WindowsStateDirDescriptor<'_>,
) -> std::result::Result<(), &'static str> {
    if !descriptor.is_dir {
        return Err("Service state entry is not a directory");
    }
    if descriptor.is_reparse_point {
        return Err("Service state directory is a reparse point");
    }
    if !descriptor.owner_trusted {
        return Err("Service state directory owner is untrusted");
    }
    if !descriptor.dacl_protected {
        return Err("Service state directory DACL is not protected");
    }
    if !descriptor.dacl_valid || descriptor.aces.is_empty() {
        return Err("Service state directory DACL is missing or invalid");
    }
    let mut has_trusted_ace = false;
    for ace in descriptor.aces {
        if ace.ace_type != WINDOWS_ACCESS_ALLOWED_ACE_TYPE {
            return Err("Service state directory contains a non-allow ACE");
        }
        if ace.trusted_sid {
            has_trusted_ace = true;
        } else if (ace.mask & WINDOWS_UNTRUSTED_WRITE_MASK) != 0 {
            return Err(
                "Service state directory grants write or control access to an untrusted principal",
            );
        }
    }
    if !has_trusted_ace {
        return Err("Service state directory DACL grants no trusted administrative access");
    }
    Ok(())
}

#[cfg(windows)]
#[path = "windows.rs"]
pub mod windows;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn elevated_helpers_resolve_windows_cache_paths_outside_the_payload() {
        let paths = crate::service::paths();
        let mut command = Command::new(powershell());
        command.current_dir(&paths.project);
        elevated_process(&mut command, &paths);
        let variable = |name: &str| {
            command
                .get_envs()
                .find(|(key, _)| key.eq_ignore_ascii_case(std::ffi::OsStr::new(name)))
                .and_then(|(_, value)| value)
                .unwrap()
        };
        let drive = variable("SystemDrive");
        assert!(!Path::new(drive).has_root());
        assert_eq!(windows::system_dir().components().next().unwrap().as_os_str(), drive);
        assert_eq!(variable("ProgramData"), windows::machine_folder(true).as_os_str());
        assert_eq!(variable("ALLUSERSPROFILE"), variable("ProgramData"));
        if windows::is_trusted_state_dir(&paths.state) {
            assert_eq!(command.get_current_dir(), Some(paths.state.as_path()));
        }
    }
    #[test]
    fn pkexec_reaches_only_the_interface_operations_for_its_own_account() {
        assert!(elevated_request_allowed(
            "1000",
            "install-service",
            Some("1000")
        ));
        assert!(elevated_request_allowed(
            "1000",
            "uninstall-service",
            Some("1000")
        ));
        assert!(elevated_request_allowed("1000", "trust-system", None));
        assert!(elevated_request_allowed("1000", "untrust-system", None));
        assert!(elevated_request_allowed("1000", "restore-network", None));
        assert!(!elevated_request_allowed(
            "1000",
            "install-service",
            Some("1001")
        ));
        assert!(!elevated_request_allowed("1000", "install-service", None));
        for command in [
            "guard",
            "run",
            "service",
            "remove-package",
            "upgrade-service",
            "probe",
            "info",
        ] {
            assert!(
                !elevated_request_allowed("1000", command, Some("1000")),
                "{command}"
            );
        }
    }
    #[test]
    fn language_fallback_uses_the_primary_language() {
        assert!(french("fr_FR.UTF-8"));
        assert!(french("fr-CA"));
        assert!(!french("de_DE:fr_FR"));
        assert!(!french("en_US"));
    }
    #[test]
    fn unprivileged_port_start_parsing_and_threshold() {
        assert_eq!(parse_unprivileged_port_start("0\n"), Some(0));
        assert_eq!(parse_unprivileged_port_start(" 53 \n"), Some(53));
        assert_eq!(parse_unprivileged_port_start("1024\n"), Some(1024));
        assert_eq!(parse_unprivileged_port_start(""), None);
        assert_eq!(parse_unprivileged_port_start("-1"), None);
        assert_eq!(parse_unprivileged_port_start("invalid"), None);
        assert!(unprivileged_dns_port_exposed(Some(0)));
        assert!(unprivileged_dns_port_exposed(Some(53)));
        assert!(!unprivileged_dns_port_exposed(Some(54)));
        assert!(!unprivileged_dns_port_exposed(Some(1024)));
        assert!(!unprivileged_dns_port_exposed(None));
    }
    #[test]
    fn windows_state_dir_trust_predicate_enforces_owner_protected_dacl_and_read_only_others() {
        let legitimate = [
            WindowsAceSummary { ace_type: 0, mask: 0x001F_01FF, trusted_sid: true }, // SY Full
            WindowsAceSummary { ace_type: 0, mask: 0x001F_01FF, trusted_sid: true }, // BA Full
            WindowsAceSummary { ace_type: 0, mask: 0x0002_0000, trusted_sid: false }, // OW RC
            WindowsAceSummary { ace_type: 0, mask: 0x0012_00A0, trusted_sid: false }, // LS traverse
        ];
        let base = WindowsStateDirDescriptor {
            is_dir: true,
            is_reparse_point: false,
            owner_trusted: true,
            dacl_protected: true,
            dacl_valid: true,
            aces: &legitimate,
        };
        assert!(evaluate_windows_state_dir(&base).is_ok());
        assert!(evaluate_windows_state_dir(&WindowsStateDirDescriptor { is_dir: false, ..base }).is_err());
        assert!(evaluate_windows_state_dir(&WindowsStateDirDescriptor { is_reparse_point: true, ..base }).is_err());
        assert!(evaluate_windows_state_dir(&WindowsStateDirDescriptor { owner_trusted: false, ..base }).is_err());
        assert!(evaluate_windows_state_dir(&WindowsStateDirDescriptor { dacl_protected: false, ..base }).is_err());
        assert!(evaluate_windows_state_dir(&WindowsStateDirDescriptor { dacl_valid: false, ..base }).is_err());
        assert!(evaluate_windows_state_dir(&WindowsStateDirDescriptor { aces: &[], ..base }).is_err());

        let with_deny = [
            legitimate[0],
            WindowsAceSummary { ace_type: 1, mask: 0x001F_01FF, trusted_sid: false },
        ];
        assert!(evaluate_windows_state_dir(&WindowsStateDirDescriptor { aces: &with_deny, ..base }).is_err());

        for bit in [
            WINDOWS_FILE_WRITE_DATA,
            WINDOWS_FILE_APPEND_DATA,
            WINDOWS_FILE_WRITE_EA,
            WINDOWS_FILE_DELETE_CHILD,
            WINDOWS_FILE_WRITE_ATTRIBUTES,
            WINDOWS_DELETE,
            WINDOWS_WRITE_DAC,
            WINDOWS_WRITE_OWNER,
            WINDOWS_GENERIC_WRITE,
            WINDOWS_GENERIC_ALL,
        ] {
            let hostile = [
                legitimate[0],
                WindowsAceSummary { ace_type: 0, mask: bit, trusted_sid: false },
            ];
            assert!(
                evaluate_windows_state_dir(&WindowsStateDirDescriptor { aces: &hostile, ..base }).is_err(),
                "bit 0x{bit:08x} must be rejected for untrusted SID"
            );
        }
        assert!(WINDOWS_REGISTRY_MARKER_SDDL.contains("(A;CI;KA;;;SY)"));
        assert!(WINDOWS_REGISTRY_MARKER_SDDL.contains("(A;CI;KA;;;BA)"));
        assert!(WINDOWS_REGISTRY_MARKER_SDDL.contains("(A;CI;KR;;;BU)"));
    }
    #[test]
    fn program_name_sanitization_and_proc_net_parsing() {
        assert_eq!(
            sanitize_program_name("C:\\Program Files\\AdGuard\\AdGuardSvc.exe"),
            Some("AdGuardSvc".into())
        );
        assert_eq!(sanitize_program_name("/usr/sbin/dnsmasq"), Some("dnsmasq".into()));
        assert_eq!(sanitize_program_name("Cloudflare WARP"), Some("Cloudflare WARP".into()));
        assert_eq!(sanitize_program_name("unknown"), None);
        assert_eq!(sanitize_program_name("   "), None);
        assert_eq!(
            program_name_from_conflict_message(
                "Port 53 is already occupied on UDP 127.0.0.1:53 by PID 412 (C:\\Program Files\\NordVPN\\NordSec.exe)"
            ),
            Some("NordSec".into())
        );
        assert_eq!(
            program_name_from_conflict_message(
                "Port 53 is already occupied on TCP 127.0.0.1:53 by PID 99 (dnsmasq)"
            ),
            Some("dnsmasq".into())
        );
        assert_eq!(
            parse_proc_net_endpoint("0100007F:0035", false),
            Some((std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)), 53))
        );
        assert_eq!(
            parse_proc_net_endpoint("0200007F:0035", false),
            Some((std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)), 53))
        );
        assert_eq!(
            parse_proc_net_endpoint("00000000000000000000000001000000:0035", true),
            Some((std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 53))
        );
    }
}
