//! The DNSSEC, ZONEMD, private-zone and activity modules are shared with macOS.
#[path = "../../../dns-personnel-macos/src/activity.rs"]
pub mod activity;
#[path = "../../../dns-personnel-macos/src/config.rs"]
pub mod config;
#[path = "../../../dns-personnel-macos/src/dnssec_exceptions.rs"]
pub mod dnssec_exceptions;
#[path = "../../../dns-personnel-macos/src/encrypted_fallback.rs"]
pub mod encrypted_fallback;
#[path = "../../../dns-personnel-macos/src/filtering.rs"]
pub mod filtering;
#[path = "../../../dns-personnel-macos/src/health.rs"]
pub mod health;
#[path = "../../../dns-personnel-macos/src/network_diagnostics.rs"]
pub mod network_diagnostics;
pub mod ipc;
mod inspection;
pub mod os;
#[path = "../../../dns-personnel-macos/src/preferences.rs"]
pub mod preferences;
pub mod proc;
#[path = "../../../dns-personnel-macos/src/root.rs"]
pub mod root;
pub mod runtime;
pub mod startup_diagnostics;
#[path = "../../../dns-personnel-macos/src/recovery.rs"]
pub mod recovery;
#[path = "../../../dns-personnel-macos/src/relay.rs"]
pub mod relay;
pub mod service;
#[path = "../../../dns-personnel-macos/src/tls.rs"]
pub mod tls;
pub mod trust;
#[path = "../../../dns-personnel-macos/src/ui_session.rs"]
pub mod ui_session;
#[path = "../../../dns-personnel-macos/src/updates.rs"]
pub mod updates;
pub mod wfp;
#[path = "../../../dns-personnel-macos/src/wire.rs"]
pub mod wire;
#[cfg(target_os = "macos")]
pub(crate) fn bridge_identity() -> Result<u32> {
    Err("Use the native macOS service".into())
}
/// Shared macOS policy writers. As on Linux, files generated for the
/// resolver stay private to the controller; `os::publish_for_resolver`
/// grants a separate resolver account access.
#[cfg(target_os = "macos")]
pub(crate) fn atomic_write_engine(_paths: &Paths, path: &Path, data: &[u8]) -> Result<()> {
    atomic_write(path, data)
}
#[cfg(target_os = "macos")]
pub(crate) fn protect_for_engine(_paths: &Paths, path: &Path) -> Result<()> {
    // As in the native service, a link is refused, never followed.
    let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if metadata.file_type().is_symlink() {
        return Err(format!("Link refused: {}", path.display()));
    }
    set_mode(path, if metadata.is_dir() { 0o700 } else { 0o600 })
}
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub type Result<T> = std::result::Result<T, String>;
pub const STATE_ENTRY_BLOCKED: &str = "STATE_ENTRY_BLOCKED";
pub const STATE_ENTRY_BLOCKED_EXIT_CODE: i32 = 42;
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
#[derive(Clone)]
pub struct Paths {
    pub project: PathBuf,
    pub state: PathBuf,
}
impl Paths {
    pub fn new(project: &Path, state: &Path) -> Result<Self> {
        let project = dunce::canonicalize(project).map_err(|e| e.to_string())?;
        fs::create_dir_all(state).map_err(|e| e.to_string())?;
        set_mode(state, 0o700)?;
        Ok(Self {
            project,
            state: dunce::canonicalize(state).map_err(|e| e.to_string())?,
        })
    }
    fn executable(&self, path: &str) -> PathBuf {
        let p = self.project.join(path);
        if cfg!(windows) {
            p.with_extension("exe")
        } else {
            p
        }
    }
    pub fn unbound(&self) -> PathBuf {
        self.executable(".runtime/unbound/sbin/unbound")
    }
    pub fn control(&self) -> PathBuf {
        self.executable(".runtime/unbound/sbin/unbound-control")
    }
    pub fn checker(&self) -> PathBuf {
        self.executable(".runtime/unbound/sbin/unbound-checkconf")
    }
    pub fn verifier(&self) -> PathBuf {
        self.executable(".runtime/ldns/bin/ldns-verify-zone")
    }
    pub fn anchors(&self) -> PathBuf {
        self.project.join("resources/root.ds")
    }
    pub fn config(&self) -> PathBuf {
        self.state.join("unbound.conf")
    }
    pub fn control_endpoint(&self) -> PathBuf {
        "127.0.0.1".into()
    }
    pub fn control_port(&self) -> u16 {
        fs::read_to_string(self.state.join("control-port"))
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(8953)
    }
}
pub fn tool(paths: &Paths, name: &str) -> PathBuf {
    let bundled = paths.project.join("tools").join(if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    });
    if bundled.is_file() || cfg!(windows) {
        bundled
    } else {
        Path::new("/usr/bin").join(name)
    }
}
pub fn control_config(paths: &Paths) -> Result<String> {
    let p =
        |name: &str| config::quote(&paths.state.join("control-tls").join(name).to_string_lossy());
    Ok(format!("    control-port: {}\n    control-use-cert: yes\n    server-key-file: {}\n    server-cert-file: {}\n    control-key-file: {}\n    control-cert-file: {}\n", paths.control_port(), p("server.key")?, p("server.pem")?, p("client.key")?, p("client.pem")?))
}
pub fn set_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    }
    #[cfg(windows)]
    {
        let _ = (path, mode); /* Inherit the protected parent's ACL. */
    }
    Ok(())
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    replace(path, data, true)
}
/// For the per-second status heartbeat: the rename stays atomic, but forcing
/// it to the drive every second only wears storage, and a crash loses nothing
/// the next heartbeat does not rewrite.
pub fn atomic_write_volatile(path: &Path, data: &[u8]) -> Result<()> {
    replace(path, data, false)
}
fn replace(path: &Path, data: &[u8], durable: bool) -> Result<()> {
    let temporary = path.with_extension(format!(
        "new-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(|e| e.to_string())?;
        file.write_all(data)
            .and_then(|_| if durable { file.sync_all() } else { Ok(()) })
            .map_err(|e| e.to_string())?;
        #[cfg(not(windows))]
        fs::rename(&temporary, path).map_err(|e| e.to_string())?;
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::{
                MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
            };
            let from: Vec<_> = temporary.as_os_str().encode_wide().chain(Some(0)).collect();
            let to: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let deadline = Instant::now() + Duration::from_millis(500);
            loop {
                if unsafe {
                    MoveFileExW(
                        from.as_ptr(),
                        to.as_ptr(),
                        if durable {
                            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
                        } else {
                            MOVEFILE_REPLACE_EXISTING
                        },
                    )
                } != 0
                {
                    break;
                }
                let error = std::io::Error::last_os_error();
                if !matches!(error.raw_os_error(), Some(5 | 32 | 33)) || Instant::now() >= deadline
                {
                    return Err(error.to_string());
                }
                // Antivirus/indexing can briefly hold a destination without
                // FILE_SHARE_DELETE. A bounded retry avoids service flapping.
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}
pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("File exceeds its size limit".into());
    }
    Ok(bytes)
}
pub fn capture(command: &mut Command, paths: &Paths, seconds: u64) -> Result<String> {
    let download = Path::new(command.get_program())
        .file_name()
        .is_some_and(|n| {
            n == "curl" || n == "curl.exe" || n == "ldns-verify-zone" || n == "ldns-verify-zone.exe"
        });
    if download && ui_session::exiting() {
        return Err("Application shutdown in progress".into());
    }
    let temporary = paths.state.join(format!(
        "capture-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|e| e.to_string())?;
        set_mode(&temporary, 0o600)?;
        os::trusted_process(command, paths);
        os::hide_console(command);
        let mut child = command
            .stdin(Stdio::null())
            .stdout(file.try_clone().map_err(|e| e.to_string())?)
            .stderr(file)
            .spawn()
            .map_err(|e| e.to_string())?;
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let status = loop {
            if download && ui_session::exiting() {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Application shutdown in progress".into());
            }
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "Component timed out: {}",
                    Path::new(command.get_program())
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let text = String::from_utf8_lossy(&read_bounded(&temporary, 131072)?).into_owned();
        if !status.success() {
            return Err(format!("Component failed ({status}): {}", text.trim()));
        }
        Ok(text)
    })();
    let _ = fs::remove_file(temporary);
    result
}
pub struct Lock(File);
impl Lock {
    pub fn acquire(paths: &Paths) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(paths.state.join("operation.lock"))
            .map_err(|e| e.to_string())?;
        file.try_lock()
            .map_err(|_| "Another controller or operation is running".to_owned())?;
        Ok(Self(file))
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Status {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_trace: Option<startup_diagnostics::Trace>,
    #[serde(default)]
    pub resolution_mode: String,
    #[serde(default)]
    pub fallback_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_retry_after_seconds: Option<u64>,
    #[serde(default)]
    pub network_dns_yielded: bool,
    #[serde(default)]
    pub health: crate::health::View,
    pub running: bool,
    pub phase: String,
    pub message: String,
    pub port: u16,
    pub updated_at: u64,
    pub root: Option<root::RootMeta>,
    pub root_in_use: bool,
    pub last_refresh_error: Option<String>,
    pub system_dns_changed: bool,
    pub persistent: bool,
    pub doh_url: Option<String>,
    pub queries: u64,
    pub cache_hits: u64,
    pub doh_queries: u64,
    #[serde(default)]
    pub certificate_warning: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub filters_paused_until: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dnssec_exceptions: Vec<crate::dnssec_exceptions::DnssecException>,
    pub controller_pid: u32,
    #[serde(default)]
    pub engine_generation: u64,
    /// LAN firewall rule that could not be written; local DNS keeps running.
    #[serde(default)]
    pub sharing_error: Option<String>,
    /// DNSSEC rejects every signature for its dates: the clock is wrong and
    /// DNS stays unavailable until it is corrected, system settings untouched.
    #[serde(default)]
    pub clock_wrong: bool,
    /// Linux host where net.ipv4.ip_unprivileged_port_start <= 53.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unprivileged_port_warning: Option<String>,
    /// Local-UI-only name of a conflicting program or Windows service managing
    /// DNS / port 53; excluded from diagnostic exports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_program: Option<String>,
    /// Local-UI-only third-party loopback DNS address (e.g. `127.0.0.2`);
    /// excluded from diagnostic exports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_dns: Option<String>,
}
impl Default for Status {
    fn default() -> Self {
        Self {
            resolution_mode: "direct".into(),
            startup_trace: None,
            fallback_label: None,
            fallback_state: None,
            fallback_retry_after_seconds: None,
            network_dns_yielded: false,
            health: crate::health::View::default(),
            running: false,
            phase: "paused".into(),
            message: "DNS paused".into(),
            port: 53,
            updated_at: now(),
            root: None,
            root_in_use: false,
            last_refresh_error: None,
            system_dns_changed: false,
            persistent: false,
            doh_url: Some("https://127.0.0.1:8443/dns-query".into()),
            queries: 0,
            cache_hits: 0,
            doh_queries: 0,
            certificate_warning: None,
            filters_paused_until: 0,
            dnssec_exceptions: Vec::new(),
            clock_wrong: false,
            unprivileged_port_warning: None,
            conflict_program: None,
            conflict_dns: None,
            controller_pid: std::process::id(),
            engine_generation: 0,
            sharing_error: None,
        }
    }
}
#[cfg(all(test, target_os = "macos"))]
mod engine_writer_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn policy_files_stay_private_and_a_link_is_refused() {
        let folder = std::env::temp_dir().join(format!("kd-core-engine-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        let paths = Paths {
            project: folder.clone(),
            state: folder.clone(),
        };
        let mode = |path: &Path| fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777;
        let zone = folder.join("policy.zone");
        atomic_write_engine(&paths, &zone, b"zone").unwrap();
        set_mode(&folder, 0o711).unwrap();
        protect_for_engine(&paths, &folder).unwrap();
        assert_eq!((mode(&zone), mode(&folder)), (0o600, 0o700));
        // A link is refused, and its target left unchanged.
        let link = folder.join("link");
        std::os::unix::fs::symlink(&zone, &link).unwrap();
        set_mode(&zone, 0o644).unwrap();
        assert!(protect_for_engine(&paths, &link).is_err());
        assert_eq!(mode(&zone), 0o644);
        fs::remove_dir_all(folder).unwrap();
    }
}
