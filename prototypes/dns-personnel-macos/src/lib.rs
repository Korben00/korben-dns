pub mod activity;
pub mod authorization;
pub mod config;
pub mod dnssec_exceptions;
pub mod encrypted_fallback;
mod engine_user;
pub(crate) use engine_user::identity as bridge_identity;
pub mod filtering;
pub mod health;
pub mod ipc;
#[cfg(target_os = "macos")]
pub mod mach_control;
pub mod mode_control;
pub mod network;
pub mod network_diagnostics;
pub mod network_yield;
pub mod port_guard;
pub mod preferences;
pub mod recovery;
pub mod recovery_trace;
pub mod relay;
pub mod root;
pub mod runtime;
pub mod service;
#[cfg(test)]
mod test_engine;
pub mod tls;
pub mod ui_session;
pub mod updates;
pub mod wire;

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub type Result<T> = std::result::Result<T, String>;
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
pub struct Paths {
    pub project: PathBuf,
    pub state: PathBuf,
}

impl Paths {
    pub fn new(project: &Path, state: &Path) -> Result<Self> {
        let project = project.canonicalize().map_err(|e| e.to_string())?;
        fs::create_dir_all(state).map_err(|e| e.to_string())?;
        let state = state.canonicalize().map_err(|e| e.to_string())?;
        // Short UNIX socket paths are required on macOS; no global /tmp sockets.
        if state.join("u.sock").as_os_str().len() > 100 {
            return Err("Le chemin d’état est trop long pour les sockets macOS (100 octets maximum). Utilisez --state /private/tmp/dns-personnel-UID.".into());
        }
        use std::os::unix::fs::MetadataExt;
        if fs::metadata(&state).map_err(|e| e.to_string())?.uid() != unsafe { libc::geteuid() } {
            return Err("Le dossier d’état doit appartenir à l’utilisateur courant.".into());
        }
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        Ok(Self { project, state })
    }
    pub fn unbound(&self) -> PathBuf {
        self.project.join(".runtime/unbound/sbin/unbound")
    }
    pub fn control(&self) -> PathBuf {
        self.project.join(".runtime/unbound/sbin/unbound-control")
    }
    pub fn checker(&self) -> PathBuf {
        self.project.join(".runtime/unbound/sbin/unbound-checkconf")
    }
    pub fn verifier(&self) -> PathBuf {
        self.project.join(".runtime/ldns/bin/ldns-verify-zone")
    }
    pub fn anchors(&self) -> PathBuf {
        self.project.join("resources/root.ds")
    }
    pub fn config(&self) -> PathBuf {
        self.state.join("unbound.conf")
    }
    pub fn socket(&self) -> PathBuf {
        self.state.join("m.sock")
    }
    pub fn control_endpoint(&self) -> PathBuf {
        if service::is_system(self) {
            self.state.join("control/u.sock")
        } else {
            self.state.join("u.sock")
        }
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn tool(_paths: &Paths, name: &str) -> PathBuf {
    Path::new("/usr/bin").join(name)
}
pub fn set_mode(path: &Path, mode: u32) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}
pub fn control_config(_paths: &Paths) -> Result<String> {
    Ok("    control-use-cert: no\n".into())
}

pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    atomic_write_mode(path, data, 0o600)
}

pub fn atomic_write_mode(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    replace(path, data, mode, None, true)
}

/// For the per-second status heartbeat: the rename stays atomic, but a full
/// flush to the drive (F_FULLFSYNC) every second only wears it, and a crash
/// loses nothing the next heartbeat does not rewrite.
pub fn atomic_write_volatile(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    replace(path, data, mode, None, false)
}

/// Owner and group of the files Unbound reads after dropping its privileges:
/// root and the dedicated engine group under the system service. None
/// elsewhere: Unbound then runs as the controller's own account.
fn engine_access(paths: &Paths) -> Result<Option<(u32, u32)>> {
    #[cfg(test)]
    if let Some(access) = TEST_ENGINE_ACCESS.with(std::cell::Cell::get) {
        return Ok(Some(access));
    }
    if service::is_system(paths) {
        engine_user::identity().map(|gid| Some((0, gid)))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
thread_local! {
    /// The system branch with this account as owner and one of its groups:
    /// tests then run it without root.
    static TEST_ENGINE_ACCESS: std::cell::Cell<Option<(u32, u32)>> =
        const { std::cell::Cell::new(None) };
}

/// Runs `work` on this thread as under the system service, with `group`
/// standing in for the engine group.
#[cfg(test)]
pub(crate) fn as_system_engine<T>(group: u32, work: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_ENGINE_ACCESS.with(|access| access.set(None));
        }
    }
    let owner = unsafe { libc::geteuid() };
    TEST_ENGINE_ACCESS.with(|access| access.set(Some((owner, group))));
    let _reset = Reset;
    work()
}

/// A group of this account other than the one new files in `folder`
/// inherit, so a test can tell whether the engine group was really set.
#[cfg(test)]
pub(crate) fn test_engine_group(folder: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    let inherited = fs::metadata(folder).unwrap().gid();
    let mut groups = [0 as libc::gid_t; 64];
    let count = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
    assert!(count >= 0);
    groups[..count as usize]
        .iter()
        .copied()
        .find(|g| *g != inherited)
        .unwrap_or(inherited)
}

/// Publishes a file Unbound rereads after dropping its privileges, and no
/// other account: 0640 with the engine group under the system service
/// (written by the root controller), 0600 otherwise.
pub(crate) fn atomic_write_engine(paths: &Paths, path: &Path, data: &[u8]) -> Result<()> {
    match engine_access(paths)? {
        Some((_, gid)) => replace(path, data, 0o640, Some(gid), true),
        None => atomic_write(path, data),
    }
}

/// Restricts an existing file the same way, in place: a link made to it
/// while it was public reads nothing more. The engine group may traverse a
/// folder of such files, never list it.
pub(crate) fn protect_for_engine(paths: &Paths, path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if metadata.file_type().is_symlink() {
        return Err(format!("Lien interdit : {}", path.display()));
    }
    let folder = metadata.is_dir();
    match engine_access(paths)? {
        Some((owner, gid)) => {
            service::chown(path, owner, gid)?;
            set_mode(path, if folder { 0o710 } else { 0o640 })
        }
        None => set_mode(path, if folder { 0o700 } else { 0o600 }),
    }
}

fn replace(path: &Path, data: &[u8], mode: u32, group: Option<u32>, durable: bool) -> Result<()> {
    // Group access only for an explicit group: a new file inherits the group
    // of its folder on macOS, such as admin under Application Support.
    if !matches!((mode, group), (0o600 | 0o644, None) | (0o640, Some(_))) {
        return Err("Mode de publication invalide.".into());
    }
    let temporary = path.with_extension(format!(
        "new-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|e| e.to_string())?;
        // Set the final group and mode on the unpublished inode, including
        // under launchd's restrictive umask. Readers must never see an
        // unreadable public status. The group changes while still private.
        if let Some(gid) = group {
            std::os::unix::fs::fchown(&file, None, Some(gid)).map_err(|e| e.to_string())?;
        }
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| e.to_string())?;
        file.write_all(data)
            .and_then(|_| if durable { file.sync_all() } else { Ok(()) })
            .map_err(|e| e.to_string())?;
        fs::rename(&temporary, path).map_err(|e| e.to_string())?;
        if let Some(parent) = path.parent().filter(|_| durable) {
            fs::File::open(parent)
                .and_then(|f| f.sync_all())
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = fs::File::open(path).map_err(|e| format!("{} : {e}", path.display()))?;
    if file.metadata().map_err(|e| e.to_string())?.len() > limit {
        return Err("Fichier trop volumineux.".into());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("Fichier trop volumineux.".into());
    }
    Ok(bytes)
}

// All external helpers are fixed binaries and argument arrays, with bounded output/time.
pub fn capture(command: &mut Command, paths: &Paths, seconds: u64) -> Result<String> {
    use crate::recovery_trace::ComponentFailure;
    let download = std::path::Path::new(command.get_program())
        .file_name()
        .is_some_and(|n| n == "curl" || n == "ldns-verify-zone");
    if download && ui_session::exiting() {
        return Err("Application shutdown in progress".into());
    }
    let temporary = paths.state.join(format!(
        "capture-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|e| e.to_string())?;
    let started = Instant::now();
    let child_result = command
        .stdin(Stdio::null())
        .stdout(file.try_clone().map_err(|e| e.to_string())?)
        .stderr(file)
        .spawn();
    let mut failure = ComponentFailure::WaitFailed;
    let result = (|| {
        let mut child = child_result.map_err(|e| {
            failure = ComponentFailure::SpawnFailed;
            format!("Impossible de lancer le composant : {e}")
        })?;
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let status = loop {
            if download && ui_session::exiting() {
                failure = ComponentFailure::Cancelled;
                let _ = child.kill();
                let _ = child.wait();
                return Err("Application shutdown in progress".into());
            }
            match child.try_wait().map_err(|e| e.to_string())? {
                Some(status) => break status,
                None if Instant::now() >= deadline => {
                    failure = ComponentFailure::TimedOut;
                    let _ = child.kill();
                    let _ = child.wait();
                    let component = std::path::Path::new(command.get_program())
                        .file_name().unwrap_or_default().to_string_lossy();
                    return Err(format!("Délai maximal du composant dépassé ({component})."));
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        let output = String::from_utf8_lossy(&read_bounded(&temporary, 128 * 1024).map_err(|error| {
            failure = ComponentFailure::OutputFailed;
            error
        })?).into_owned();
        if !status.success() {
            failure = ComponentFailure::ExitFailed;
            return Err(format!("Composant en échec ({status}) : {}", output.trim()));
        }
        Ok(output)
    })();
    if result.is_err() {
        crate::recovery_trace::component_failure(paths, command.get_program(), failure, started.elapsed());
    }
    let _ = fs::remove_file(temporary);
    result
}

pub struct Lock(std::fs::File);
impl Lock {
    pub fn acquire(paths: &Paths) -> Result<Self> {
        use std::os::fd::AsRawFd;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(paths.state.join("operation.lock"))
            .map_err(|e| e.to_string())?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("Le prototype est déjà actif ou une opération est en cours.".into());
        }
        Ok(Self(file))
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Aggregate counters from the controller's existing statistics poll. Never
/// retain raw control output: it can also contain names and per-client data.
#[derive(Clone, Default, Serialize, Deserialize, Debug)]
#[serde(default)]
pub struct ResolverMetrics {
    pub sampled_at: u64,
    #[serde(deserialize_with = "read_metric_counters")]
    counters: std::collections::BTreeMap<String, u64>,
}
fn metric_allowed(name: &str) -> bool {
    matches!(name, "total.num.queries" | "total.num.cachehits"
        | "total.num.recursivereplies" | "num.query.udpout" | "num.query.tcpout"
        | "num.answer.rcode.SERVFAIL" | "num.answer.bogus" | "total.num.queries_timed_out"
        | "total.requestlist.exceeded" | "total.requestlist.overwritten")
}
fn read_metric_counters<'de, D: serde::Deserializer<'de>>(deserializer: D)
    -> std::result::Result<std::collections::BTreeMap<String, u64>, D::Error>
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(value.as_object().into_iter().flatten().filter_map(|(key, value)| {
        metric_allowed(key).then(|| value.as_u64().map(|number| (key.clone(), number))).flatten()
    }).collect())
}
impl ResolverMetrics {
    pub fn from_stats(stats: &str, sampled_at: u64) -> Self {
        let counters = stats.lines().filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            metric_allowed(key).then(|| value.parse::<u64>().ok()
                .map(|number| (key.to_owned(), number))).flatten()
        }).collect();
        Self { sampled_at, counters }
    }
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Status {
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
    /// The network refuses direct DNS: the Mac uses its DNS for now.
    #[serde(default)]
    pub network_dns_yielded: bool,
    /// "direct", "encrypted" or "network": the path configured in Unbound
    /// and the Mac's DNS. "unconfirmed" claims none: a forward, or its
    /// answers, may remain, or the Mac may not have its network's DNS back.
    /// Meaningful only while `running`.
    #[serde(default)]
    pub resolution_mode: String,
    /// The resolver Unbound forwards to in encrypted mode, as Unbound
    /// confirmed the forward. Meaningful only while `running`.
    #[serde(default)]
    pub fallback_label: Option<String>,
    /// The selected fallback's state, independently of the effective path.
    #[serde(default)]
    pub fallback_state: Option<String>,
    #[serde(default)]
    pub fallback_retry_after_seconds: Option<u64>,
    #[serde(default)]
    pub persistent: bool,
    #[serde(default)]
    pub doh_url: Option<String>,
    #[serde(default)]
    pub queries: u64,
    #[serde(default)]
    pub cache_hits: u64,
    #[serde(default)]
    pub doh_queries: u64,
    #[serde(default)]
    pub certificate_warning: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub filters_paused_until: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dnssec_exceptions: Vec<crate::dnssec_exceptions::DnssecException>,
    #[serde(default)]
    pub controller_pid: u32,
    /// Monotonic within this controller. Changes on every engine launch,
    /// including a repair which keeps the controller process alive.
    #[serde(default)]
    pub engine_generation: u64,
    /// Optional on older services. A timestamped sample, never a promise that
    /// the engine still has these counters after a restart or a failed poll.
    #[serde(default)]
    pub resolver_metrics: Option<ResolverMetrics>,
}

pub fn status(paths: &Paths) -> Result<Status> {
    let current_root = root::load(paths).ok().map(|r| r.meta);
    let mut value = match read_bounded(&paths.state.join("status.json"), 64 * 1024) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
        Err(_) => Status {
            health: crate::health::View::default(),
            running: false,
            phase: "stopped".into(),
            message: "Prototype arrêté. Prépare la copie racine puis démarre le service.".into(),
            port: 53,
            updated_at: now(),
            root: current_root.clone(),
            root_in_use: false,
            last_refresh_error: None,
            system_dns_changed: false,
            network_dns_yielded: false,
            resolution_mode: String::new(),
            fallback_label: None,
            fallback_state: None,
            fallback_retry_after_seconds: None,
            persistent: false,
            doh_url: None,
            queries: 0,
            cache_hits: 0,
            doh_queries: 0,
            certificate_warning: None,
            filters_paused_until: 0,
            dnssec_exceptions: Vec::new(),
            controller_pid: 0,
            engine_generation: 0,
            resolver_metrics: None,
        },
    };
    if value.running
        && (!pid_alive(value.controller_pid)
            || now().saturating_sub(value.updated_at) > 20
            || std::os::unix::net::UnixStream::connect(paths.socket()).is_err())
    {
        value.running = false;
        value.root_in_use = false;
        value.phase = "supervisor_unavailable".into();
        value.message =
            "Contrôleur indisponible : le service n’est pas certifié sain. Relance le prototype."
                .into();
    }
    if !value.running && value.phase != "starting" {
        value.root = current_root;
    }
    Ok(value)
}

pub fn pid_alive(pid: u32) -> bool {
    pid > 1
        && pid <= i32::MAX as u32
        && (unsafe { libc::kill(pid as i32, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

#[cfg(test)]
mod publication_tests {
    use super::*;
    #[test]
    fn cached_metrics_keep_only_known_nonnegative_aggregate_counters() {
        let metrics = ResolverMetrics::from_stats(
            "total.num.queries=10\nnum.answer.bogus=2\nnum.answer.rcode.SERVFAIL=3\nnum.query.udpout=7\nnum.query.tcpout=-1\ntotal.num.queries_timed_out=2\nnum.queries_timed_out=17\nclient.10.0.0.1=40\nquery.private.example=12\n", 1234);
        let value = serde_json::to_value(metrics).unwrap();
        assert_eq!(value["sampled_at"], 1234);
        assert_eq!(value["counters"].as_object().unwrap().len(), 5);
        assert_eq!(value["counters"]["num.answer.bogus"], 2);
        // This is a local UDP receive-queue drop counter, not an upstream timeout.
        assert_eq!(value["counters"]["total.num.queries_timed_out"], 2);
        assert!(value["counters"].get("num.queries_timed_out").is_none());
        assert!(!value.to_string().contains("private") && !value.to_string().contains("10.0.0.1"));
        // Status from disk cannot smuggle another key or a textual value into
        // the exporter, even if another version used a broader metrics map.
        let restored: ResolverMetrics = serde_json::from_value(serde_json::json!({
            "sampled_at":42,"counters":{"total.num.queries":7,"private.example":8,
                "client_ip":"10.0.0.2","num.answer.bogus":-3,"num.query.tcpout":"bad"}
        })).unwrap();
        assert_eq!(serde_json::to_value(restored).unwrap()["counters"],
            serde_json::json!({"total.num.queries":7}));
    }
    #[test]
    fn legacy_status_without_cached_metrics_still_deserializes() {
        let status: Status = serde_json::from_value(serde_json::json!({
            "running":false,"phase":"stopped","message":"","port":53,"updated_at":0,
            "root":null,"root_in_use":false,"last_refresh_error":null,"system_dns_changed":false
        })).unwrap();
        assert!(status.resolver_metrics.is_none());
        assert_eq!(status.engine_generation, 0, "older services have no engine generation");
    }
    #[test]
    fn public_status_never_publishes_a_private_or_partial_inode() {
        let folder = std::env::temp_dir().join(format!(
            "dns-publication-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&folder).unwrap();
        let path = folder.join("status.json");
        atomic_write_mode(&path, b"first", 0o644).unwrap();
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done = finished.clone();
        let reader_path = path.clone();
        let reader = std::thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                let file = fs::File::open(&reader_path).unwrap();
                assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o644);
                let mut text = String::new();
                (&file).read_to_string(&mut text).unwrap();
                assert!(matches!(text.as_str(), "first" | "second"));
            }
        });
        for i in 0..100 {
            atomic_write_mode(&path, if i % 2 == 0 { b"second" } else { b"first" }, 0o644).unwrap();
        }
        finished.store(true, Ordering::Relaxed);
        reader.join().unwrap();
        atomic_write(&path, b"secret").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(folder).unwrap();
    }
    #[test]
    fn engine_files_get_their_group_before_publication_and_stay_private_otherwise() {
        use std::os::unix::fs::MetadataExt;
        let folder = std::env::temp_dir().join(format!(
            "dns-engine-files-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&folder).unwrap();
        let group = test_engine_group(&folder);
        let owner = unsafe { libc::geteuid() };
        let paths = Paths {
            project: folder.clone(),
            state: folder.clone(),
        };
        let path = folder.join("unbound.conf");
        atomic_write_mode(&path, b"public", 0o644).unwrap();
        as_system_engine(group, || atomic_write_engine(&paths, &path, b"first")).unwrap();
        // Races the publications below. Each inode the group may read, under
        // its final name or still temporary, already has the engine group:
        // the group comes first, then the mode, then the name.
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done = finished.clone();
        let (reader_folder, reader_path) = (folder.clone(), path.clone());
        let reader = std::thread::spawn(move || {
            let engine_only = |metadata: &fs::Metadata| {
                metadata.mode() & 0o077 == 0
                    || (metadata.uid(), metadata.gid(), metadata.mode() & 0o777)
                        == (owner, group, 0o640)
            };
            while !done.load(Ordering::Relaxed) {
                let file = fs::File::open(&reader_path).unwrap();
                let metadata = file.metadata().unwrap();
                assert_eq!((metadata.gid(), metadata.mode() & 0o777), (group, 0o640));
                let mut text = String::new();
                (&file).read_to_string(&mut text).unwrap();
                assert!(matches!(text.as_str(), "first" | "second"), "{text}");
                for entry in fs::read_dir(&reader_folder).unwrap().flatten() {
                    // A temporary name may be gone meanwhile, published.
                    if let Ok(metadata) = entry.metadata() {
                        assert!(engine_only(&metadata), "{:?}", entry.file_name());
                    }
                }
            }
        });
        as_system_engine(group, || {
            for i in 0..100 {
                let text: &[u8] = if i % 2 == 0 { b"second" } else { b"first" };
                atomic_write_engine(&paths, &path, text).unwrap();
            }
        });
        finished.store(true, Ordering::Relaxed);
        reader.join().unwrap();
        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(
            (metadata.uid(), metadata.gid(), metadata.mode() & 0o777),
            (owner, group, 0o640)
        );
        // Group access needs an explicit group; a group never gets a public mode.
        assert!(replace(&path, b"x", 0o640, None, true).is_err());
        assert!(replace(&path, b"x", 0o644, Some(group), true).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"first");
        // Outside the system service, Unbound runs as the controller's account.
        atomic_write_engine(&paths, &path, b"private").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        fs::remove_dir_all(folder).unwrap();
    }
    #[test]
    fn engine_files_left_public_are_restricted_in_place_never_through_a_link() {
        use std::os::unix::fs::MetadataExt;
        let folder = std::env::temp_dir().join(format!(
            "dns-engine-restrict-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&folder).unwrap();
        let group = test_engine_group(&folder);
        let owner = unsafe { libc::geteuid() };
        let paths = Paths {
            project: folder.clone(),
            state: folder.clone(),
        };
        let access = |path: &Path| {
            let metadata = fs::symlink_metadata(path).unwrap();
            (metadata.uid(), metadata.gid(), metadata.mode() & 0o777)
        };
        // As an earlier version left them, and a link made to the zone meanwhile.
        let filters = folder.join("filters");
        fs::create_dir(&filters).unwrap();
        let zone = filters.join("policy.zone");
        atomic_write_mode(&zone, b"zone", 0o644).unwrap();
        let copy = folder.join("copy.zone");
        fs::hard_link(&zone, &copy).unwrap();
        set_mode(&filters, 0o711).unwrap();
        as_system_engine(group, || {
            protect_for_engine(&paths, &zone).unwrap();
            protect_for_engine(&paths, &filters).unwrap();
        });
        assert_eq!(access(&zone), (owner, group, 0o640));
        assert_eq!(access(&copy), (owner, group, 0o640));
        assert_eq!(access(&filters), (owner, group, 0o710));
        // Outside the system service, Unbound runs as the controller's account.
        protect_for_engine(&paths, &zone).unwrap();
        protect_for_engine(&paths, &filters).unwrap();
        assert_eq!((access(&zone).2, access(&filters).2), (0o600, 0o700));
        // A symbolic link is refused either way, and its target left unchanged.
        let link = folder.join("link");
        std::os::unix::fs::symlink(&zone, &link).unwrap();
        set_mode(&zone, 0o644).unwrap();
        assert!(protect_for_engine(&paths, &link).is_err());
        assert!(as_system_engine(group, || protect_for_engine(&paths, &link)).is_err());
        assert_eq!(access(&zone), (owner, group, 0o644));
        fs::remove_dir_all(folder).unwrap();
    }
}
