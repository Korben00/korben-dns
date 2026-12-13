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
pub fn trusted_process(command: &mut Command, paths: &Paths) {
    #[cfg(windows)]
    if privileged() {
        let system = windows::system_dir();
        if let Some(directory) = system.parent() {
            command
                .env_clear()
                .env("SystemRoot", directory)
                .env("WINDIR", directory)
                .env("PATH", &system)
                .env(
                    "PSModulePath",
                    system.join("WindowsPowerShell/v1.0/Modules"),
                )
                .env("TEMP", &paths.state)
                .env("TMP", &paths.state);
        }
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
    command.current_dir(&paths.project);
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
        #[cfg(windows)]
        if privileged() {
            let system = windows::system_dir();
            let windows_dir = system.parent().ok_or("Windows system directory missing")?;
            command
                .env_clear()
                .env("SystemRoot", windows_dir)
                .env("WINDIR", windows_dir)
                .env("PATH", &system)
                .env(
                    "PSModulePath",
                    system.join("WindowsPowerShell/v1.0/Modules"),
                )
                .env("TEMP", &paths.state)
                .env("TMP", &paths.state)
                .current_dir(&paths.project);
        }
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
        let timeout = if cfg!(windows) && action == "restore" { 90 } else { 20 };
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
#[cfg(windows)]
#[path = "windows.rs"]
pub mod windows;

#[cfg(test)]
mod tests {
    use super::*;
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
}
