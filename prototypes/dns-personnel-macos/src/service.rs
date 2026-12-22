//! Fixed-location system installation. No caller-selected executable is put in
//! launchd. The installed app, settings, configuration and root data are root-owned.
use crate::encrypted_fallback::Upstream;
use crate::network_yield::Mode;
use crate::{atomic_write, capture, now, read_bounded, root, runtime, tls, Paths, Result, Status};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::fd::FromRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
static ACTIVATED_CONTROL: std::sync::OnceLock<UnixListener> = std::sync::OnceLock::new();
#[cfg(target_os = "macos")]
static ACTIVATED_MACH: std::sync::OnceLock<crate::mach_control::MachServer> =
    std::sync::OnceLock::new();
unsafe extern "C" {
    fn launch_activate_socket(
        name: *const libc::c_char,
        fds: *mut *mut libc::c_int,
        count: *mut usize,
    ) -> libc::c_int;
}

#[cfg(target_os = "macos")]
fn activate_mach() -> Result<()> {
    let server = crate::mach_control::MachServer::check_in(LABEL)?;
    ACTIVATED_MACH
        .set(server)
        .map_err(|_| "Mach control service already activated".into())
}

#[cfg(target_os = "macos")]
pub fn mach_control() -> Option<&'static crate::mach_control::MachServer> {
    ACTIVATED_MACH.get()
}

fn activate_control() -> Result<()> {
    let mut fds = std::ptr::null_mut();
    let mut count = 0;
    let error = unsafe { launch_activate_socket(c"Control".as_ptr(), &mut fds, &mut count) };
    if error != 0 {
        return Err(format!("launchd control socket unavailable: {error}"));
    }
    if count != 1 {
        if !fds.is_null() {
            for fd in unsafe { std::slice::from_raw_parts(fds, count) } {
                unsafe {
                    libc::close(*fd);
                }
            }
        }
        unsafe {
            libc::free(fds.cast());
        }
        return Err("Invalid launchd control socket count".into());
    }
    let listener = unsafe { UnixListener::from_raw_fd(*fds) };
    unsafe {
        libc::free(fds.cast());
    }
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    ACTIVATED_CONTROL
        .set(listener)
        .map_err(|_| "Control socket already activated".into())
}
pub fn control_listener(p: &Paths) -> Result<UnixListener> {
    if let Some(listener) = ACTIVATED_CONTROL.get() {
        return listener.try_clone().map_err(|e| e.to_string());
    }
    let _ = fs::remove_file(p.socket());
    let listener = UnixListener::bind(p.socket()).map_err(|e| e.to_string())?;
    mode(&p.socket(), 0o600)?;
    if is_system(p) {
        let s = settings()?;
        chown(&p.socket(), s.owner_uid, s.owner_gid)?;
    }
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    Ok(listener)
}
pub fn close_control(p: &Paths) {
    if ACTIVATED_CONTROL.get().is_none() {
        let _ = fs::remove_file(p.socket());
    }
}
fn finish_session(p: &Paths) -> Result<()> {
    let requested = crate::ui_session::exiting();
    let mut prefs = crate::preferences::load(p)?;
    crate::ui_session::request_exit();
    // A crash in strict relay mode must not restore an external resolver.
    // An explicit Quit/Stop retains the existing network restore behavior.
    // Never swallow a restore error outside strict relay mode: network-original.plist
    // stays on disk so launchd KeepAlive/PathState will re-run recovery.
    if requested || prefs.relay.is_none() {
        release(p)?;
    }
    prefs.enabled = false;
    crate::preferences::save(p, prefs)?;
    Ok(())
}

pub const BASE: &str = "/Library/Application Support/DNSPersonnel";
pub const LABEL: &str = "info.korben.dnspersonnel.resolver";
pub const PLIST: &str = "/Library/LaunchDaemons/info.korben.dnspersonnel.resolver.plist";
pub const NETWORK_SNAPSHOT: &str = "network-original.plist";
pub const DOH_PORT: u16 = 8443;

const MDNS_GRACE: std::time::Duration = std::time::Duration::from_millis(300);

fn network_snapshot(p: &Paths) -> PathBuf {
    p.state.join(NETWORK_SNAPSHOT)
}

fn release_port_guard(p: &Paths, port_guard: &mut Option<crate::port_guard::PortGuard>) {
    if port_guard.is_some() {
        if is_system(p) {
            std::thread::sleep(MDNS_GRACE);
        }
        *port_guard = None;
    }
}

fn release_with_retry(p: &Paths, attempts: usize) -> Result<()> {
    let mut last = release(p);
    for _ in 1..attempts {
        if last.is_ok() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        last = release(p);
    }
    last
}

fn handle_sigterm(p: &Paths, port: u16, port_guard: &mut Option<crate::port_guard::PortGuard>) {
    if !is_system(p) {
        *port_guard = None;
        return;
    }
    let strict_relay = crate::preferences::load(p)
        .ok()
        .is_some_and(|prefs| prefs.relay.is_some());
    if !strict_relay {
        if network_snapshot(p).exists() && port_guard.is_none() {
            *port_guard = crate::port_guard::PortGuard::bind(port).ok();
        }
        if let Some(pg) = port_guard.as_ref() {
            pg.set_engine_active(false);
        }
        let _ = release(p);
        release_port_guard(p, port_guard);
    } else {
        // Strict relay mode must never leak to ISP DNS on shutdown; keep
        // network-original.plist so PathState re-arms PortGuard on next boot.
        *port_guard = None;
    }
}

fn strict_fail_closed_active(p: &Paths) -> bool {
    is_system(p)
        && !crate::ui_session::exiting()
        && network_snapshot(p).exists()
        && crate::preferences::load(p).is_ok_and(|prefs| prefs.relay.is_some())
}

fn uninstall_with(
    p: &Paths,
    bootout: impl FnOnce(&Paths) -> Result<()>,
    cleanup: impl FnOnce(&Paths) -> Result<()>,
) -> Result<()> {
    // Disable first so a still-running controller cannot re-claim localhost
    // during shutdown.
    if let Ok(mut prefs) = crate::preferences::load(p) {
        prefs.enabled = false;
        let _ = crate::preferences::save(p, prefs);
    }
    release(p)?;
    bootout(p)?;
    // Re-check after the daemon is completely unloaded: if a race re-created
    // the localhost snapshot before bootout completed, restore again before
    // deleting BASE.
    if network_snapshot(p).exists() {
        release(p)?;
    }
    cleanup(p)?;
    Ok(())
}

pub fn network(paths: &Paths, action: &str) -> Result<()> {
    // Outside the system installation nothing touches macOS: a test stages
    // a refusal of the network preferences with a `fail-network-<action>` file.
    #[cfg(test)]
    if paths.state.join(format!("fail-network-{action}")).exists() {
        return Err(format!("dns-network {action} refusé"));
    }
    if is_system(paths) && action != "stop" {
        capture(
            Command::new(paths.project.join("dns-network")).arg(action),
            paths,
            4,
        )?;
    }
    Ok(())
}

const CLAIM_PENDING: &str = "claim-on-start";
pub(crate) const YIELDED: &str = "network-yielded";
/// The resolver Unbound is told to forward to, as JSON. It is written before
/// the forward and removed only once the forward is gone and the cache
/// flushed, so no forward ever runs unrecorded. Any other content records a
/// removal, or the flush after it, still pending.
pub(crate) const ENCRYPTED: &str = "encrypted-fallback";
/// A forward the mode no longer shows, or its answers, may remain: the
/// reconciliation removes them, and a restart never resumes the forward.
pub(crate) const REMOVAL_PENDING: &[u8] = b"remove\n";

/// The resolver Unbound forwards to: set once it confirms the forward and
/// cleared once it confirms the removal. The status shows this, never the
/// record written ahead for a crash.
static FORWARDING: std::sync::Mutex<Option<Upstream>> = std::sync::Mutex::new(None);

/// The mode says the Mac has its network's DNS, but the restore a start made
/// for it did not take: a crash may have left the Mac on localhost. Cleared
/// by any restore or activation that takes.
static NETWORK_UNCONFIRMED: AtomicBool = AtomicBool::new(false);

pub fn forwarding() -> Option<Upstream> {
    FORWARDING.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// A forward, or the third party's answers, may remain in Unbound.
pub fn removal_pending(paths: &Paths) -> bool {
    read_bounded(&paths.state.join(ENCRYPTED), 64).is_ok_and(|bytes| bytes == REMOVAL_PENDING)
}

pub fn network_unconfirmed() -> bool {
    NETWORK_UNCONFIRMED.load(Ordering::Acquire)
}

fn network_confirmed(confirmed: bool) {
    NETWORK_UNCONFIRMED.store(!confirmed, Ordering::Release);
}

/// Retries a restore a start could not confirm: idempotent.
pub fn confirm_network(paths: &Paths) -> Result<()> {
    network(paths, "restore")?;
    network_confirmed(true);
    Ok(())
}

/// A new engine holds no forward.
pub fn clear_forwarding() {
    set_forwarding(None);
}

fn set_forwarding(upstream: Option<Upstream>) {
    *FORWARDING.lock().unwrap_or_else(|e| e.into_inner()) = upstream;
}

/// Removes the forward. Once Unbound confirms, nothing forwards any more.
fn remove_forward(paths: &Paths) -> Result<()> {
    control_ok(paths, &["forward_remove", "."])?;
    set_forwarding(None);
    Ok(())
}

/// The resolver the encrypted mode applied, read from its marker. None when
/// the marker is absent, records only a pending removal, or is invalid.
pub fn applied_upstream(paths: &Paths) -> Option<Upstream> {
    let bytes = read_bounded(&paths.state.join(ENCRYPTED), 64 * 1024).ok()?;
    serde_json::from_slice::<Upstream>(&bytes).ok()?.validate().ok()
}

/// Moves between direct recursion, encrypted forwarding and the network's DNS.
/// The mode changes only once Unbound and the Mac do what it says.
pub fn switch_mode(paths: &Paths, from: Mode, to: Mode, upstream: Option<&Upstream>) -> Result<()> {
    let began = std::time::Instant::now();
    let result = switch_mode_inner(paths, from, to, upstream);
    crate::recovery_trace::record(paths, crate::recovery_trace::Event::ResolutionTransition {
        from: from.into(), requested: to.into(), recorded: crate::network_yield::mode().into(),
        succeeded: result.is_ok(),
        elapsed_ms: began.elapsed().as_millis().min(u64::MAX as u128) as u64,
    });
    result
}

fn switch_mode_inner(paths: &Paths, from: Mode, to: Mode, upstream: Option<&Upstream>) -> Result<()> {
    let chosen = || upstream.ok_or_else(|| "Aucun résolveur chiffré n’est choisi.".to_owned());
    match (from, to) {
        (Mode::Direct, Mode::Network) => yield_to_network(paths),
        (Mode::Network, Mode::Direct) => reclaim(paths),
        (Mode::Direct, Mode::Encrypted) => enter_encrypted(paths, chosen()?, false),
        (Mode::Encrypted, Mode::Direct) => {
            // While Unbound keeps the forward, the mode stays encrypted.
            remove_forward(paths)?;
            crate::network_yield::set_mode(Mode::Direct);
            pending_removal(paths, forget_forward(paths))
        }
        (Mode::Encrypted, Mode::Network) => {
            // The Mac gets an answering DNS first: until it does, the forward
            // stays and localhost keeps answering.
            yield_to_network(paths)?;
            // The Mac no longer uses the engine. A forward left behind stays
            // recorded, and the reconciliation removes it.
            let _ = pending_removal(paths, leave_encrypted(paths));
            Ok(())
        }
        (Mode::Network, Mode::Encrypted) => {
            // Forward first, then point the Mac at an engine that answers.
            enter_encrypted(paths, chosen()?, false)?;
            if let Err(error) = network(paths, "activate") {
                // The Mac still uses its network's DNS, and the mode says so.
                // Without the forward, a later validated answer is direct.
                roll_back_forward(paths);
                return Err(error);
            }
            network_confirmed(true);
            let _ = fs::remove_file(paths.state.join(YIELDED));
            crate::network_yield::set_mode(Mode::Encrypted);
            Ok(())
        }
        // Another resolver is chosen. The label follows once Unbound has
        // the new forward; a rollback leaves direct recursion, or keeps a
        // forward Unbound does not remove and its label.
        (Mode::Encrypted, Mode::Encrypted) => enter_encrypted(paths, chosen()?, true),
        _ => Ok(()),
    }
}

/// After an engine restart, takes back a recorded encrypted mode with the
/// resolver still chosen in the preferences. A record without one, a pending
/// removal or the network's DNS clears the record as a leave does. Returns
/// whether the encrypted mode resumed: the configuration file must then be
/// rewritten.
pub fn resume_encrypted(paths: &Paths) -> Result<bool> {
    if !paths.state.join(ENCRYPTED).exists() {
        return Ok(false);
    }
    let recorded = applied_upstream(paths).is_some();
    match crate::preferences::load(paths)?.encrypted_fallback {
        Some(upstream) if recorded && crate::network_yield::mode() == Mode::Direct => {
            enter_encrypted(paths, &upstream, false)?;
            crate::network_yield::set_mode(Mode::Encrypted);
            Ok(true)
        }
        _ => pending_removal(paths, leave_encrypted(paths)).map(|()| false),
    }
}

/// Removes a forward that the mode does not show: one left by a failed leave
/// or rollback, whatever the preferences.
pub fn reconcile_forward(paths: &Paths) -> Result<()> {
    if crate::network_yield::mode() == Mode::Encrypted || !paths.state.join(ENCRYPTED).exists() {
        return Ok(());
    }
    remove_forward(paths)?;
    crate::health::clear_failed_work(paths)?;
    control_ok(paths, &["flush_zone", "."])?;
    // Measurements in flight may have been answered through the forward.
    crate::health::configuration_changing();
    remove_marker(paths)
}

/// Unbound forwards every query, encrypted, to `upstream`, and keeps
/// validating, filtering and serving private names. A second forward
/// replaces the first. Once Unbound confirms it, a Mac on localhost resolves
/// through it: the mode says so at once. A rollback leaves direct recursion;
/// from the network's DNS, the caller sets the mode once the Mac is back.
/// Nothing changes while Unbound could not check the resolver's certificate.
fn enter_encrypted(paths: &Paths, upstream: &Upstream, replacing: bool) -> Result<()> {
    crate::config::verifies_tls(paths)?;
    let record = serde_json::to_vec(upstream).map_err(|e| e.to_string())?;
    atomic_write(&paths.state.join(ENCRYPTED), &record)?;
    let args = upstream.forward_add();
    // A SERVFAIL cached during the interception would outlive the switch.
    // Positive answers stay on entry: until now they come from this engine's
    // own recursion. Another resolver's answers do not stay, and leaving the
    // mode flushes the whole cache.
    let applied = control_ok(paths, &args.iter().map(String::as_str).collect::<Vec<_>>())
        .and_then(|()| {
            set_forwarding(Some(upstream.clone()));
            if crate::network_yield::mode() == Mode::Direct {
                crate::network_yield::set_mode(Mode::Encrypted);
            }
            if replacing { control_ok(paths, &["flush_zone", "."]) } else { Ok(()) }
        })
        .and_then(|()| crate::health::clear_failed_work(paths));
    if let Err(error) = applied {
        // A forward the mode does not show would hide who resolves.
        roll_back_forward(paths);
        return Err(error);
    }
    Ok(())
}

/// Unbound resolves by itself again. Callers set the mode.
fn leave_encrypted(paths: &Paths) -> Result<()> {
    remove_forward(paths)?;
    forget_forward(paths)
}

/// Temporarily tries direct recursion, retaining the encrypted mode and its
/// restart record until fresh recursive validation commits the trial. With no
/// applied forward, published status is unconfirmed throughout the trial.
pub(crate) fn begin_direct_trial(paths: &Paths, previous: &Upstream, deadline: std::time::Instant) -> Result<()> {
    if crate::network_yield::mode() != Mode::Encrypted || forwarding().as_ref() != Some(previous) {
        return Err("Encrypted resolver changed before direct trial".into());
    }
    // A crash during the trial resumes the previously working resolver.
    atomic_write(&paths.state.join(ENCRYPTED), &serde_json::to_vec(previous).map_err(|e| e.to_string())?)?;
    let acknowledged = |command: &[&str]| {
        let reply = crate::runtime::trial_control(paths, command, deadline)?;
        if reply.trim_start().starts_with("ok") { Ok(()) }
        else { Err(format!("{} : {}", command[0], reply.trim())) }
    };
    // A timed-out command may have applied without returning its reply. Make
    // the provisional state explicit even in that case; the caller restores
    // the known previous forward rather than trusting an obsolete snapshot.
    set_forwarding(None);
    acknowledged(&["forward_remove", "."])?;
    // Even signed cached answers could otherwise satisfy a direct trial
    // without making a new recursive exchange. Drop third-party data first.
    for command in [["flush_requestlist"].as_slice(), &["flush_negative"], &["flush_infra", "all"], &["flush_zone", "."]] {
        acknowledged(command)?;
    }
    Ok(())
}

/// Commits only after the controller validated the candidate and rechecked its
/// configuration generation. Confirm the actual forward table once more: a
/// successful answer through a reintroduced forward is never sovereign.
pub(crate) fn commit_direct_trial(paths: &Paths, deadline: std::time::Instant) -> Result<()> {
    let forwards = crate::runtime::trial_control(paths, &["list_forwards"], deadline)?;
    if crate::network_yield::mode() != Mode::Encrypted || forwarding().is_some()
        || !crate::runtime::forwards_match_for_paths(paths, &forwards, None)
    {
        return Err("Direct recursion trial still has an encrypted forward".into());
    }
    remove_marker(paths)?;
    crate::network_yield::set_mode(Mode::Direct);
    Ok(())
}

/// Restores the previously working TLS resolver after an inconclusive,
/// cancelled or failed trial. TLS authentication remains mandatory.
pub(crate) fn rollback_direct_trial(paths: &Paths, previous: &Upstream) -> Result<()> {
    if crate::network_yield::mode() != Mode::Encrypted || forwarding().is_some()
        || crate::runtime::interrupted_requested() || crate::ui_session::exiting()
    { return Err("Direct recursion trial replaced or cancelled by shutdown".into()); }
    enter_encrypted(paths, previous, true)
}

/// Once the forward is gone. The third party supplied the answers of unsigned
/// zones: no cached one may be served as sovereign resolution, and until the
/// flush the record says they may remain.
fn forget_forward(paths: &Paths) -> Result<()> {
    let _ = atomic_write(&paths.state.join(ENCRYPTED), REMOVAL_PENDING);
    crate::health::clear_failed_work(paths)?;
    control_ok(paths, &["flush_zone", "."])?;
    remove_marker(paths)
}

/// Undoes a forward the mode is not switching to, and leaves the encrypted
/// mode it may have reached. Measurements in flight may have been answered
/// through it and are discarded. A forward Unbound confirmed and does not
/// remove keeps the encrypted mode, its label and its record: it is what
/// answers. Any other unconfirmed removal stays pending.
fn roll_back_forward(paths: &Paths) {
    let removed = remove_forward(paths);
    crate::health::configuration_changing();
    let encrypted = crate::network_yield::mode() == Mode::Encrypted;
    if removed.is_err() && encrypted && forwarding().is_some() {
        return;
    }
    if encrypted {
        crate::network_yield::set_mode(Mode::Direct);
    }
    let _ = pending_removal(paths, removed.and_then(|()| forget_forward(paths)));
}

/// A leave that failed after the mode stopped saying encrypted.
fn pending_removal(paths: &Paths, result: Result<()>) -> Result<()> {
    if result.is_err() {
        let _ = atomic_write(&paths.state.join(ENCRYPTED), REMOVAL_PENDING);
    }
    result
}

fn remove_marker(paths: &Paths) -> Result<()> {
    match fs::remove_file(paths.state.join(ENCRYPTED)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.to_string()),
        _ => Ok(()),
    }
}

fn control_ok(paths: &Paths, command: &[&str]) -> Result<()> {
    let reply = crate::runtime::health_control(paths, command)?;
    if reply.trim_start().starts_with("ok") {
        Ok(())
    } else {
        Err(format!("{} : {}", command[0], reply.trim()))
    }
}

/// The Mac's DNS moves to the engine only once it answers. A request made
/// while it is stopped is recorded and honoured by `runtime::serve` after the
/// first local answer: a start that fails leaves the network's DNS in place.
pub fn request_claim(paths: &Paths, active: bool) -> Result<()> {
    // The engine has handed the Mac to a network that refuses direct DNS.
    // It takes the Mac back itself once direct resolution validates again.
    if crate::network_yield::yielded() {
        return Ok(());
    }
    // `active` means this controller is handling an enabled session. During
    // a failed relaunch it does not mean a ready engine exists. Read the
    // controller's own last published state without probing its IPC socket.
    let ready = active && read_bounded(&paths.state.join("status.json"), 64 * 1024)
        .ok().and_then(|bytes| serde_json::from_slice::<crate::Status>(&bytes).ok())
        .is_some_and(|status| status.running
            && status.controller_pid == std::process::id()
            && now().saturating_sub(status.updated_at) <= 20);
    if !ready {
        return atomic_write(&paths.state.join(CLAIM_PENDING), b"1\n");
    }
    network(paths, "claim")?;
    let _ = fs::remove_file(paths.state.join(CLAIM_PENDING));
    Ok(())
}

pub fn claim_requested(paths: &Paths) -> bool {
    read_bounded(&paths.state.join(CLAIM_PENDING), 64).is_ok_and(|bytes| bytes == b"1\n")
}

/// Called by `runtime::serve` once the engine answers.
pub fn claim_started(paths: &Paths) -> Result<()> {
    let pending = paths.state.join(CLAIM_PENDING);
    if paths.state.join(YIELDED).exists() {
        // A restart (reconfiguration, launchd, crash) while the network
        // refuses direct DNS keeps its DNS until a validated answer. A crash
        // between taking the Mac back and removing this marker left it on
        // localhost: the restore is idempotent. One the network preferences
        // refuse is retried by the mode controller, and the status claims
        // no path meanwhile.
        crate::network_yield::set_mode(Mode::Network);
        network_confirmed(network(paths, "restore").is_ok());
    } else {
        network(paths, if pending.exists() { "claim" } else { "activate" })?;
        network_confirmed(true);
    }
    let _ = fs::remove_file(pending);
    Ok(())
}

/// Gives the Mac its network's DNS back while the network refuses direct DNS.
pub fn yield_to_network(paths: &Paths) -> Result<()> {
    network(paths, "restore")?;
    network_confirmed(true);
    atomic_write(&paths.state.join(YIELDED), b"1\n")?;
    crate::network_yield::set_mode(Mode::Network);
    Ok(())
}

/// Takes the Mac back after a validated direct resolution. The marker goes
/// after the activation: a crash in between restores at the next start.
pub fn reclaim(paths: &Paths) -> Result<()> {
    network(paths, "activate")?;
    network_confirmed(true);
    let _ = fs::remove_file(paths.state.join(YIELDED));
    crate::network_yield::set_mode(Mode::Direct);
    Ok(())
}

pub(crate) fn claim_relay(paths: &Paths) -> Result<()> {
    network(paths, "claim")?;
    network_confirmed(true);
    let _ = fs::remove_file(paths.state.join(YIELDED));
    crate::network_yield::set_mode(Mode::Direct);
    let _ = fs::remove_file(paths.state.join(CLAIM_PENDING));
    Ok(())
}

/// A stopped engine answers nothing: stopping gives the Mac its previous DNS
/// back. Only the localhost values KORBEN DNS applied itself are restored.
pub fn release(paths: &Paths) -> Result<()> {
    // Another writer can hold the network preferences for a moment. A stop
    // or a quit should not fail on that alone.
    let mut restored = network(paths, "restore");
    for _ in 0..2 {
        if restored.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        restored = network(paths, "restore");
    }
    // Unrestored, the Mac still uses the engine as it is: nothing changes.
    restored?;
    network_confirmed(true);
    if crate::network_yield::mode() == Mode::Encrypted || paths.state.join(ENCRYPTED).exists() {
        // The engine keeps running when it stops managing the Mac's DNS: it
        // must not keep forwarding while the mode says direct. A stopped
        // engine has no forward left, and its record waits for the next start.
        let _ = pending_removal(paths, leave_encrypted(paths));
    }
    let _ = fs::remove_file(paths.state.join(CLAIM_PENDING));
    let _ = fs::remove_file(paths.state.join(YIELDED));
    set_forwarding(None);
    crate::network_yield::set_mode(Mode::Direct);
    Ok(())
}

// The controller remains reachable while DNS is paused. Starting and stopping
// after installation therefore require no new administrator dialog.
pub fn manager(p: &Paths, port: u16, doh: Option<u16>) -> Result<()> {
    use std::time::Duration;
    atomic_write(&p.state.join("managed"), b"1\n")?;
    runtime::signals();
    let mut port_guard: Option<crate::port_guard::PortGuard> = None;

    // Boot or launchd KeepAlive/PathState restart after a crash/SIGKILL while
    // network-original.plist is present and no UI is attached yet.
    if is_system(p) && network_snapshot(p).exists() && !crate::ui_session::attached() {
        port_guard = Some(crate::port_guard::PortGuard::bind(port)?);
        let prefs = crate::preferences::load(p)?;
        if prefs.relay.is_none() {
            release_with_retry(p, 3)?;
            if !network_snapshot(p).exists() {
                let mut disabled = prefs;
                disabled.enabled = false;
                let _ = crate::preferences::save(p, disabled);
                release_port_guard(p, &mut port_guard);
                return Ok(());
            }
        }
        // Strict relay mode (or an unrestored localhost entry): keep PortGuard
        // active in fail-closed SERVFAIL/RST mode until the UI attaches or an
        // explicit Stop/Shutdown/restore clears network-original.plist.
    }

    let mut waiting_since = std::time::Instant::now();
    loop {
        if runtime::interrupted_requested() {
            handle_sigterm(p, port, &mut port_guard);
            return Ok(());
        }
        if is_system(p) {
            if crate::ui_session::exiting() {
                finish_session(p)?;
                release_port_guard(p, &mut port_guard);
                return Ok(());
            }
            if crate::ui_session::attached() && !crate::ui_session::alive() {
                if strict_fail_closed_active(p) {
                    if port_guard.is_none() {
                        port_guard = Some(crate::port_guard::PortGuard::bind(port)?);
                    }
                    if let Some(pg) = port_guard.as_ref() {
                        pg.set_engine_active(false);
                    }
                    crate::ui_session::detach();
                    waiting_since = std::time::Instant::now();
                } else {
                    finish_session(p)?;
                    release_port_guard(p, &mut port_guard);
                    return Ok(());
                }
            } else if !crate::ui_session::attached()
                && waiting_since.elapsed() > Duration::from_secs(30)
                && !strict_fail_closed_active(p)
                && !(port_guard.is_some() && network_snapshot(p).exists())
            {
                finish_session(p)?;
                release_port_guard(p, &mut port_guard);
                return Ok(());
            }
        }
        if crate::preferences::load(p)?.enabled && (!is_system(p) || crate::ui_session::alive()) {
            if is_system(p) {
                ensure_root_ready(p)?;
            }
            match runtime::serve_with_guard(p, port, None, false, doh, &mut port_guard) {
                Err(e) if e == "Reconfiguration demandée." => continue,
                Ok(()) => {}
                Err(e) => {
                    if is_system(p) && port_guard.is_some() && network_snapshot(p).exists() {
                        if let Some(pg) = port_guard.as_ref() {
                            pg.set_engine_active(false);
                        }
                        if !strict_fail_closed_active(p) {
                            let _ = release(p);
                            release_port_guard(p, &mut port_guard);
                            return Err(e);
                        }
                        // Strict relay mode with localhost still active: stay
                        // in the paused/control loop holding PortGuard rather
                        // than dropping the guard for ThrottleInterval (2 s).
                        let mut disabled = crate::preferences::load(p)?;
                        disabled.enabled = false;
                        let _ = crate::preferences::save(p, disabled);
                    } else {
                        return Err(e);
                    }
                }
            }
            if port_guard.is_some() && !network_snapshot(p).exists() {
                release_port_guard(p, &mut port_guard);
            }
            if runtime::interrupted_requested() {
                handle_sigterm(p, port, &mut port_guard);
                return Ok(());
            }
        }
        let _lock = crate::Lock::acquire(p)?;
        let listener = control_listener(p)?;
        loop {
            if runtime::interrupted_requested() {
                close_control(p);
                handle_sigterm(p, port, &mut port_guard);
                return Ok(());
            }
            if port_guard.is_some() && !network_snapshot(p).exists() {
                release_port_guard(p, &mut port_guard);
            }
            if crate::ui_session::exiting() {
                close_control(p);
                finish_session(p)?;
                release_port_guard(p, &mut port_guard);
                return Ok(());
            }
            if is_system(p) {
                if crate::ui_session::attached() && !crate::ui_session::alive() {
                    if strict_fail_closed_active(p) {
                        if port_guard.is_none() {
                            port_guard = Some(crate::port_guard::PortGuard::bind(port)?);
                        }
                        if let Some(pg) = port_guard.as_ref() {
                            pg.set_engine_active(false);
                        }
                        crate::ui_session::detach();
                        waiting_since = std::time::Instant::now();
                    } else {
                        close_control(p);
                        finish_session(p)?;
                        release_port_guard(p, &mut port_guard);
                        return Ok(());
                    }
                } else if !crate::ui_session::attached()
                    && waiting_since.elapsed() > Duration::from_secs(30)
                    && !strict_fail_closed_active(p)
                    && !(port_guard.is_some() && network_snapshot(p).exists())
                {
                    close_control(p);
                    finish_session(p)?;
                    release_port_guard(p, &mut port_guard);
                    return Ok(());
                }
            }
            let mut status = crate::status(p)?;
            status.running = false;
            status.root_in_use = false;
            status.phase = "paused".into();
            status.message = "DNS personnel en pause".into();
            status.controller_pid = std::process::id();
            status.updated_at = now();
            runtime::write_status(p, &status)?;
            if is_system(p) {
                // Drain liveness probes on m.sock in a bounded loop; system
                // commands arrive exclusively over Mach.
                for _ in 0..64 {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = crate::ipc::handle(p, stream, false, || Ok(()))?;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e.to_string()),
                    }
                }
            } else {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if matches!(
                            crate::ipc::handle(p, stream, false, || Ok(()))?,
                            crate::ipc::Action::Start | crate::ipc::Action::Restart
                        ) {
                            break;
                        }
                        if crate::preferences::load(p)?.enabled {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.to_string()),
                }
            }
            #[cfg(target_os = "macos")]
            if let Some(mach) = mach_control() {
                if matches!(
                    crate::ipc::handle_mach(p, mach, false, || Ok(()))?,
                    crate::ipc::Action::Start | crate::ipc::Action::Restart
                ) {
                    break;
                }
                if crate::preferences::load(p)?.enabled
                    && (!is_system(p) || crate::ui_session::alive())
                {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        close_control(p);
    }
}

#[derive(Serialize, Deserialize)]
pub struct Settings {
    pub owner_uid: u32,
    pub owner_gid: u32,
}

pub fn paths() -> Paths {
    Paths {
        project: Path::new(BASE).join("Engine.app/Contents/Resources"),
        state: Path::new(BASE).join("state"),
    }
}
pub fn is_system(paths: &Paths) -> bool {
    paths.state == Path::new(BASE).join("state") && paths.project == self::paths().project
}
fn protected(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if m.file_type().is_symlink() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(format!(
            "Installation système non protégée : {}",
            path.display()
        ));
    }
    Ok(())
}
pub fn settings() -> Result<Settings> {
    protected(Path::new(BASE))?;
    let path = Path::new(BASE).join("settings.json");
    protected(&path)?;
    let value: Settings =
        serde_json::from_slice(&read_bounded(&path, 4096)?).map_err(|e| e.to_string())?;
    if value.owner_uid == 0 {
        return Err("Un utilisateur non root est requis.".into());
    }
    Ok(value)
}
pub fn owner(paths: &Paths) -> Result<u32> {
    if is_system(paths) {
        Ok(settings()?.owner_uid)
    } else {
        Ok(fs::metadata(&paths.state).map_err(|e| e.to_string())?.uid())
    }
}
pub fn chown(path: &Path, uid: u32, gid: u32) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    if unsafe { libc::chown(name.as_ptr(), uid, gid) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}
pub fn mode(path: &Path, mode: u32) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}
fn protect_tree(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if m.file_type().is_symlink() || (!m.is_dir() && !m.is_file()) {
        return Err("Le paquet contient un lien ou fichier spécial interdit.".into());
    }
    chown(path, 0, 0)?;
    mode(
        path,
        if m.is_dir() || m.mode() & 0o111 != 0 {
            0o755
        } else {
            0o644
        },
    )?;
    if m.is_dir() {
        for item in fs::read_dir(path).map_err(|e| e.to_string())? {
            protect_tree(&item.map_err(|e| e.to_string())?.path())?;
        }
    }
    Ok(())
}
pub fn publish_root(paths: &Paths, zone: &Path) -> Result<()> {
    if is_system(paths) {
        mode(&paths.state.join("roots"), 0o755)?;
        mode(zone.parent().ok_or("Dossier racine absent")?, 0o755)?;
        mode(zone, 0o644)?;
    }
    Ok(())
}
fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
pub fn launch_plist(
    executable: &Path,
    label: &str,
    args: &[String],
    log: &Path,
    owner: u32,
) -> String {
    let args = std::iter::once(executable.to_string_lossy().into_owned())
        .chain(args.iter().cloned())
        .map(|s| format!("<string>{}</string>", xml(&s)))
        .collect::<String>();
    let snapshot = xml(&network_snapshot(&paths()).to_string_lossy());
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>{label}</string><key>ProgramArguments</key><array>{args}</array><key>RunAtLoad</key><false/><key>KeepAlive</key><dict><key>PathState</key><dict><key>{snapshot}</key><true/></dict></dict><key>MachServices</key><dict><key>{label}</key><true/></dict><key>Sockets</key><dict><key>Control</key><dict><key>SockPathName</key><string>{}</string><key>SockPathOwner</key><integer>{owner}</integer><key>SockPathMode</key><integer>384</integer></dict></dict><key>ThrottleInterval</key><integer>2</integer><key>ExitTimeOut</key><integer>10</integer><key>StandardOutPath</key><string>{}</string><key>StandardErrorPath</key><string>{}</string><key>Umask</key><integer>63</integer></dict></plist>\n", xml(&paths().socket().to_string_lossy()), xml(&log.to_string_lossy()), xml(&log.to_string_lossy()), label = xml(label))
}
fn root_required() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        Err("Autorisation administrateur requise.".into())
    } else {
        Ok(())
    }
}
// `launchctl bootout` returns before the daemon has exited; launchd keeps the
// label until then and refuses a new bootstrap (« Bootstrap failed: 5 »).
// ExitTimeOut (10 s) bounds the wait: launchd kills a daemon that lingers.
fn unloaded() -> Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let loaded = Command::new("/bin/launchctl")
            .args(["print", &format!("system/{LABEL}")])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !loaded {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err("Le service précédent ne s’arrête pas.".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}
// Trust changes belong to the foreground GUI's Security.framework APIs.
// A root command launched by AppleScript cannot service the separate native
// certificate authorization dialog. DNS installation must not depend on it.
pub fn install(source: &Path, uid: u32, source_state: &Path) -> Result<()> {
    root_required()?;
    if uid == 0 {
        return Err("Propriétaire utilisateur requis.".into());
    }
    let gid = unsafe {
        let p = libc::getpwuid(uid);
        if p.is_null() {
            return Err("Utilisateur inconnu".into());
        }
        (*p).pw_gid
    };
    let base = Path::new(BASE);
    if base.exists() {
        protected(base)?;
        if base.join("settings.json").exists() && settings()?.owner_uid != uid {
            return Err("Installation appartenant à un autre utilisateur.".into());
        }
    }
    fs::create_dir_all(base).map_err(|e| e.to_string())?;
    mode(base, 0o755)?;
    let p = paths();
    fs::create_dir_all(&p.state).map_err(|e| e.to_string())?;
    mode(&p.state, 0o755)?;
    atomic_write(
        &base.join("settings.json"),
        &serde_json::to_vec(&Settings {
            owner_uid: uid,
            owner_gid: gid,
        })
        .map_err(|e| e.to_string())?,
    )?;
    mode(&base.join("settings.json"), 0o644)?;
    let staged = base.join("Engine.new.app");
    if staged.exists() {
        fs::remove_dir_all(&staged).map_err(|e| e.to_string())?;
    }
    capture(
        Command::new("/usr/bin/ditto")
            .arg("--noqtn")
            .arg(source)
            .arg(&staged),
        &p,
        30,
    )?;
    protect_tree(&staged)?;
    capture(
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict", &format!("-R={APP_REQUIREMENT}")])
            .arg(&staged),
        &p,
        15,
    )?;
    capture(
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict", &format!("-R={HELPER_REQUIREMENT}")])
            .arg(staged.join("Contents/Resources/dns-personnel")),
        &p,
        15,
    )?;
    let existing_relay = crate::preferences::load(&p)?.relay;
    if let Some(relay) = &existing_relay {
        relay.validate().map_err(|_| "Modifiez le relais HTTPS dans l’ancienne version avant la mise à jour.")?;
    }
    let engine_gid = crate::engine_user::prepare(&p)?;
    // A bad candidate must not stop the currently installed engine.
    // Outside strict relay mode, restore system DNS before stopping the
    // existing daemon so macOS never points at an unguarded localhost:53
    // during the upgrade window.
    if existing_relay.is_none() && network_snapshot(&p).exists() {
        let _ = release(&p);
    }
    let _ = capture(
        Command::new("/bin/launchctl").args(["bootout", &format!("system/{LABEL}")]),
        &p,
        20,
    );
    unloaded()?;
    let installed = base.join("Engine.app");
    if installed.exists() {
        fs::remove_dir_all(&installed).map_err(|e| e.to_string())?;
    }
    fs::rename(staged, installed).map_err(|e| e.to_string())?;
    runtime::tools(&p)?;
    // Import an existing verified user copy when available; never copy user config.
    if root::load(&p).is_err() {
        let user = Paths {
            project: p.project.clone(),
            state: source_state.to_path_buf(),
        };
        if let Ok(old) = root::load(&user) {
            if let Ok(verified) = root::verify(&p, &old.zone, "import installation", None) {
                let active = root::promote(&p, verified)?;
                publish_root(&p, &active.zone)?;
            }
        }
    }
    if p.state.join("tls").exists()
        && (!tls::valid_for_week(&p) || !p.state.join("tls/chain.pem").is_file())
    {
        fs::remove_dir_all(p.state.join("tls")).map_err(|e| e.to_string())?;
    }
    if !p.state.join("tls/ca.pem").exists() {
        tls::prepare(&p)?;
    }
    mode(&p.state.join("tls"), 0o755)?;
    for file in ["ca.pem", "server.pem", "chain.pem", "schema-version"] {
        mode(&p.state.join("tls").join(file), 0o644)?;
    }
    crate::engine_user::protect_key(&p, engine_gid)?;
    crate::engine_user::protect_generated(&p)?;
    let mut preferences = crate::preferences::load(&p)?;
    preferences.enabled = true;
    let manage_dns = preferences.manage_system_dns;
    crate::preferences::save(&p, preferences)?;
    if manage_dns {
        request_claim(&p, false)?;
    }
    let executable = p.project.join("dns-personnel");
    let plist = launch_plist(
        &executable,
        LABEL,
        &["service".into()],
        &p.state.join("launchd.log"),
        uid,
    );
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(p.state.join("launchd.log"))
        .map_err(|e| e.to_string())?;
    chown(&p.state.join("launchd.log"), uid, gid)?;
    mode(&p.state.join("launchd.log"), 0o600)?;
    crate::authorization::install_right(&p)?;
    atomic_write(Path::new(PLIST), plist.as_bytes())?;
    mode(Path::new(PLIST), 0o644)?;
    capture(
        Command::new("/bin/launchctl").args(["enable", &format!("system/{LABEL}")]),
        &p,
        10,
    )?;
    capture(
        Command::new("/bin/launchctl").args(["bootstrap", "system", PLIST]),
        &p,
        20,
    )?;
    Ok(())
}
fn ensure_root_ready(p: &Paths) -> Result<()> {
    let old = root::load(p).ok();
    if old.as_ref().is_none_or(|r| r.meta.expires_at <= now() + 10) {
        match root::fetch(p, old.as_ref().map(|r| &r.meta)).and_then(|v| root::promote(p, v)) {
            Ok(root) => publish_root(p, &root.zone)?,
            // serve() resumes in direct root recursion and keeps refreshing.
            Err(_) if old.is_some() => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub fn run() -> Result<()> {
    root_required()?;
    let p = paths();
    settings()?;
    protected(&p.project.join("dns-personnel"))?;
    protected(&p.state)?;
    activate_control()?;
    #[cfg(target_os = "macos")]
    activate_mach()?;
    // Never run a network root::fetch() before manager() arms PortGuard and
    // handles KeepAlive/PathState boot recovery for network-original.plist.
    manager(&p, 53, Some(DOH_PORT))
}
pub fn info() -> Result<serde_json::Value> {
    if !Path::new(BASE).join("settings.json").exists()
        || !paths().project.join("dns-personnel").is_file()
        || !Path::new(PLIST).is_file()
    {
        return Ok(serde_json::json!({"installed":false}));
    }
    let s = settings()?;
    let p = paths();
    let status = read_bounded(&p.state.join("status.json"), 64 * 1024)
        .ok()
        .and_then(|b| serde_json::from_slice::<Status>(&b).ok())
        .map(|mut s| {
            if s.running
                && (!crate::pid_alive(s.controller_pid)
                    || now().saturating_sub(s.updated_at) > 20
                    || std::os::unix::net::UnixStream::connect(p.socket()).is_err())
            {
                s.running = false;
                s.root_in_use = false;
                s.phase = "supervisor_unavailable".into();
                s.message =
                    "Service indisponible ; macOS peut être en train de le relancer.".into();
            }
            s
        });
    let plist = p.project.parent().map(|v| v.join("Info.plist"));
    let metadata = plist
        .and_then(|file| {
            Command::new("/usr/bin/plutil")
                .args(["-convert", "json", "-o", "-"])
                .arg(file)
                .output()
                .ok()
        })
        .filter(|r| r.status.success())
        .and_then(|r| serde_json::from_slice::<serde_json::Value>(&r.stdout).ok());
    let version = metadata
        .as_ref()
        .and_then(|m| m.get("CFBundleShortVersionString"));
    let build = metadata.as_ref().and_then(|m| m.get("CFBundleVersion"));
    Ok(
        serde_json::json!({"installed":true,"owner_matches":s.owner_uid == unsafe { libc::getuid() },"version":version,"build":build,"status":status,"doh_url":"https://127.0.0.1:8443/dns-query","ca_path":p.state.join("tls/ca.pem")}),
    )
}
macro_rules! developer_id {
    ($identifier:literal) => {
        concat!(
            "identifier \"", $identifier, "\" and anchor apple generic and ",
            "certificate 1[field.1.2.840.113635.100.6.2.6] exists and ",
            "certificate leaf[field.1.2.840.113635.100.6.1.13] exists and ",
            "certificate leaf[subject.OU] = \"7V4Q9TGYG6\""
        )
    };
}
#[cfg(test)]
pub(crate) const APP_BUILD: &str = env!("KORBEN_DNS_MACOS_BUILD");
pub(crate) const APP_REQUIREMENT: &str = concat!(
    developer_id!("info.korben.dnspersonnel.prototype"),
    " and info[CFBundleVersion] = \"",
    env!("KORBEN_DNS_MACOS_BUILD"),
    "\""
);
const HELPER_REQUIREMENT: &str = developer_id!("info.korben.dnspersonnel.prototype.controller");

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
fn admin_script(app: &str, args: &[String]) -> String {
    let arguments = args.iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" ");
    format!(r#"set -eu
umask 077
stage=$(/usr/bin/mktemp -d /private/var/root/kdns.XXXXXXXX)
trap '/bin/rm -rf "$stage"' EXIT
app="$stage/Engine.app"
/bin/cp -R -P -X {source} "$app"
invalid=$(/usr/bin/find "$app" ! -type d ! -type f -print)
test -z "$invalid"
/bin/chmod -RN "$app"
/usr/bin/codesign --verify --deep --strict '-R={APP_REQUIREMENT}' "$app"
helper="$app/Contents/Resources/dns-personnel"
/usr/bin/codesign --verify --strict '-R={HELPER_REQUIREMENT}' "$helper"
/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/var/root "$helper" {arguments} --source-app "$app""#,
        source = shell_quote(app))
}
fn authorize(paths: &Paths, args: &[String]) -> Result<()> {
    let app = paths.project.parent().and_then(Path::parent)
        .filter(|path| path.extension().is_some_and(|ext| ext == "app"))
        .and_then(Path::to_str).ok_or("Paquet macOS requis.")?;
    let shell = admin_script(app, args);
    capture(
        Command::new("/usr/bin/osascript").args([
            "-e", "on run argv", "-e", "do shell script (item 1 of argv) with administrator privileges",
            "-e", "end run", &shell,
        ]),
        paths,
        240,
    )?;
    Ok(())
}
pub fn dispatch(args: &[String]) -> Result<bool> {
    let cmd = args.first().map(String::as_str).unwrap_or("");
    if ![
        "service",
        "service-info",
        "install-service",
        "install-service-root",
        "service-start",
        "service-start-root",
        "service-stop",
        "service-attach",
        "service-shutdown",
        "uninstall-service",
        "uninstall-service-root",
        "restore-network",
        "restore-network-root",
        "route",
        "fallback-presets",
    ]
    .contains(&cmd)
    {
        return Ok(false);
    }
    let value = |name: &str| -> Result<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
            .ok_or_else(|| format!("{name} requis"))
    };
    match cmd {
        "service" => run()?,
        "service-info" => println!("{}", info()?),
        "route" => {
            let out = Command::new("/usr/sbin/scutil")
                .arg("--dns")
                .output()
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&crate::network::parse(&String::from_utf8_lossy(
                    &out.stdout
                )))
                .map_err(|e| e.to_string())?
            );
        }
        "install-service-root" => install(
            &PathBuf::from(value("--source-app")?),
            value("--owner")?.parse().map_err(|_| "UID invalide")?,
            &PathBuf::from(value("--source-state")?),
        )?,
        "service-start-root" => {
            root_required()?;
            settings()?;
            protected(Path::new(PLIST))?;
            let p = paths();
            if capture(
                Command::new("/bin/launchctl").args(["print", &format!("system/{LABEL}")]),
                &p,
                10,
            )
            .is_err()
            {
                capture(
                    Command::new("/bin/launchctl").args(["bootstrap", "system", PLIST]),
                    &p,
                    20,
                )?;
            } else {
                capture(
                    Command::new("/bin/launchctl").args([
                        "kickstart",
                        "-k",
                        &format!("system/{LABEL}"),
                    ]),
                    &p,
                    15,
                )?;
            }
        }
        "service-stop" | "service-attach" | "service-shutdown" => {
            return Err("Le contrôle système nécessite l’application signée.".into());
        }
        "restore-network-root" => {
            root_required()?;
            settings()?;
            let p = paths();
            // Asked while the daemon does not answer: a pause, so that the
            // daemon does not take the Mac's DNS back when it recovers.
            let mut prefs = crate::preferences::load(&p)?;
            prefs.enabled = false;
            crate::preferences::save(&p, prefs)?;
            network(&p, "restore")?;
        }
        "uninstall-service-root" => {
            root_required()?;
            settings()?;
            let p = paths();
            uninstall_with(
                &p,
                |p| {
                    let _ = capture(
                        Command::new("/bin/launchctl")
                            .args(["bootout", &format!("system/{LABEL}")]),
                        p,
                        20,
                    );
                    // The daemon's files go away only once it is gone: deleting them
                    // under it slows its exit, and the next install fails to bootstrap.
                    unloaded()
                },
                |p| {
                    let _ = crate::authorization::remove_right(p);
                    fs::remove_file(PLIST).map_err(|e| e.to_string())?;
                    fs::remove_dir_all(BASE).map_err(|e| e.to_string())?;
                    Ok(())
                },
            )?;
        }
        "fallback-presets" => println!(
            "{}",
            serde_json::to_string(&crate::encrypted_fallback::presets()).map_err(|e| e.to_string())?
        ),
        _ => {
            let p = Paths::new(
                &PathBuf::from(value("--project")?),
                &PathBuf::from(value("--state")?),
            )?;
            let command = match cmd {
                "install-service" => {
                    vec![
                        "install-service-root".into(),
                        "--source-state".into(),
                        p.state.to_string_lossy().into_owned(),
                        "--owner".into(),
                        unsafe { libc::getuid() }.to_string(),
                    ]
                }
                "service-start" => vec!["service-start-root".into()],
                "restore-network" => vec!["restore-network-root".into()],
                _ => vec!["uninstall-service-root".into()],
            };
            authorize(&p, &command)?;
            println!("{}", serde_json::json!({"completed":true,"command":cmd}));
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn admin_plan_executes_only_the_verified_private_copy() {
        let script = admin_script("/a'b.app", &["install-service-root".into()]);
        assert!(script.contains("/private/var/root/kdns.XXXXXXXX"));
        assert!(script.contains("/bin/cp -R -P -X '/a'\\''b.app' \"$app\""));
        let bundle = script.find(APP_REQUIREMENT).unwrap();
        let helper = script.find(HELPER_REQUIREMENT).unwrap();
        let execution = script.find("\"$helper\" 'install-service-root'").unwrap();
        assert!(bundle < helper && helper < execution);
        assert!(script.ends_with("--source-app \"$app\""));
        assert!(Command::new("/bin/sh").args(["-n", "-c", &script]).status().unwrap().success());
    }

    #[test]
    fn daemon_plan_has_boot_restart_and_no_shell() {
        let p = paths();
        let s = launch_plist(
            &p.project.join("dns-personnel"),
            LABEL,
            &["service".into()],
            &p.state.join("launchd.log"),
            501,
        );
        assert!(
            s.contains("<key>KeepAlive</key><dict><key>PathState</key><dict><key>/Library/Application Support/DNSPersonnel/state/network-original.plist</key><true/></dict></dict>"),
            "launch_plist must guard network-original.plist with KeepAlive/PathState: {s}"
        );
        assert!(
            !s.contains("<key>KeepAlive</key><true/>"),
            "launch_plist must not use unconditional KeepAlive"
        );
        assert!(s.contains("<key>MachServices</key><dict><key>info.korben.dnspersonnel.resolver</key><true/></dict>"));
        assert!(s.contains("<key>Sockets</key>"));
        assert!(s.contains("<key>SockPathOwner</key><integer>501</integer>"));
        assert!(!s.contains("/bin/sh"));
        assert!(s.contains("<key>RunAtLoad</key><false/>"));
    }

    #[test]
    fn uninstall_restores_dns_before_bootout_and_aborts_on_restore_failure() {
        let _shared = crate::test_engine::exclusive();
        let engine = crate::test_engine::Engine::new("uninstall-restore");
        let p = &engine.paths;

        // Staging a failure on "restore" must abort uninstall before bootout or file deletion.
        engine.fail("network-restore", true);
        let steps = std::cell::RefCell::new(Vec::new());
        let failed = uninstall_with(
            p,
            |_| {
                steps.borrow_mut().push("bootout");
                Ok(())
            },
            |_| {
                steps.borrow_mut().push("cleanup");
                Ok(())
            },
        );
        assert!(failed.is_err(), "uninstall must fail when DNS restore fails");
        assert!(steps.borrow().is_empty(), "bootout/cleanup must not run when DNS restore fails");
        engine.fail("network-restore", false);

        // Staging a failure on "stop" must NOT fail uninstall (proving uninstall calls "restore", not "stop").
        engine.fail("network-stop", true);
        uninstall_with(
            p,
            |_| {
                steps.borrow_mut().push("bootout");
                Ok(())
            },
            |_| {
                steps.borrow_mut().push("cleanup");
                Ok(())
            },
        )
        .expect("uninstall must use restore, not stop");
        assert_eq!(*steps.borrow(), vec!["bootout", "cleanup"]);
        engine.fail("network-stop", false);
    }

    #[test]
    fn finish_session_propagates_restore_failure_outside_strict_relay() {
        let _shared = crate::test_engine::exclusive();
        crate::ui_session::reset_for_test();
        let engine = crate::test_engine::Engine::new("finish-session-restore");
        let p = &engine.paths;
        engine.fail("network-restore", true);
        let res = finish_session(p);
        engine.fail("network-restore", false);
        crate::ui_session::reset_for_test();
        assert!(res.is_err(), "finish_session must not swallow restore errors outside strict relay");
    }

    #[test]
    fn app_requirement_pins_the_exact_macos_build() {
        let needle = format!("info[CFBundleVersion] = \"{APP_BUILD}\"");
        assert!(
            APP_REQUIREMENT.contains(&needle),
            "APP_REQUIREMENT must pin the exact build: {APP_REQUIREMENT}"
        );
    }
    #[test]
    fn a_claim_during_engine_repair_waits_for_current_ready_status() {
        let _shared = crate::test_engine::exclusive();
        let engine = crate::test_engine::Engine::new("claim-repair-ready");
        let p = &engine.paths;
        engine.fail("network-claim", true);
        let mut status = crate::status(p).unwrap();
        status.controller_pid = std::process::id();
        status.phase = "recovering".into();
        status.running = false;
        status.updated_at = now();
        crate::runtime::write_status(p, &status).unwrap();
        request_claim(p, true).unwrap();
        assert!(claim_requested(p), "an enabled but absent engine cannot claim the network");
        status.running = true;
        status.updated_at = now().saturating_sub(30);
        crate::runtime::write_status(p, &status).unwrap();
        request_claim(p, true).unwrap();
        assert!(claim_requested(p), "stale state cannot claim the network");
        status.updated_at = now();
        status.controller_pid += 1;
        crate::runtime::write_status(p, &status).unwrap();
        request_claim(p, true).unwrap();
        assert!(claim_requested(p), "another controller's state cannot claim the network");
        status.controller_pid = std::process::id();
        crate::runtime::write_status(p, &status).unwrap();
        assert!(request_claim(p, true).is_err(), "only current ready status reaches the network helper");
        assert!(claim_requested(p), "a refused claim keeps the owner's pending request");
        engine.fail("network-claim", false);
        request_claim(p, true).unwrap();
        assert!(!claim_requested(p));
    }

    #[test]
    fn a_claim_waits_for_the_engine_and_a_yield_survives_a_restart() {
        let _shared = crate::test_engine::exclusive();
        let state = std::env::temp_dir().join(format!("kd-claim-{}-{}", std::process::id(), now()));
        fs::create_dir_all(&state).unwrap();
        // Outside the system installation `network` never touches macOS.
        let p = Paths { project: state.clone(), state: state.clone() };
        let pending = state.join(CLAIM_PENDING);
        let yielded = state.join(YIELDED);
        request_claim(&p, false).unwrap();
        assert!(pending.exists(), "a stopped engine must not take the Mac's DNS yet");
        claim_started(&p).unwrap();
        assert!(!pending.exists() && !crate::network_yield::yielded());

        yield_to_network(&p).unwrap();
        assert!(yielded.exists() && crate::network_yield::yielded());
        crate::network_yield::set_mode(Mode::Direct); // what a new `serve` does first
        request_claim(&p, false).unwrap();
        claim_started(&p).unwrap();
        assert!(crate::network_yield::yielded(), "a restart must keep the network's DNS");
        assert!(yielded.exists() && !pending.exists());
        request_claim(&p, true).unwrap();
        assert!(!pending.exists());

        reclaim(&p).unwrap();
        assert!(!yielded.exists() && !crate::network_yield::yielded());

        // Without a chosen resolver nothing moves.
        assert!(switch_mode(&p, Mode::Direct, Mode::Encrypted, None).is_err());
        assert_eq!(crate::network_yield::mode(), Mode::Direct);
        switch_mode(&p, Mode::Direct, Mode::Network, None).unwrap();
        assert!(yielded.exists() && crate::network_yield::yielded());
        switch_mode(&p, Mode::Network, Mode::Direct, None).unwrap();
        assert!(!yielded.exists() && crate::network_yield::mode() == Mode::Direct);

        yield_to_network(&p).unwrap();
        request_claim(&p, false).unwrap();
        atomic_write(&state.join(ENCRYPTED), b"1\n").unwrap();
        release(&p).unwrap();
        assert!(!yielded.exists() && !pending.exists() && !crate::network_yield::yielded());
        // No engine confirms a removal here: it stays pending, never resumable.
        assert_eq!(fs::read(state.join(ENCRYPTED)).unwrap(), REMOVAL_PENDING, "a stop forgets the encrypted mode");
        assert!(applied_upstream(&p).is_none());
        fs::remove_dir_all(state).unwrap();
    }

    use crate::test_engine::{generation, leave_calls, quad9, Engine, CLEANUP};
    use crate::network_yield::{mode, set_mode};

    #[test]
    fn entering_records_the_resolver_before_forwarding_and_keeps_the_cache() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("enter");
        switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!(applied_upstream(&engine.paths), Some(quad9()));
        assert_eq!(engine.forward().as_deref(), Some(". IN forward 9.9.9.10 149.112.112.10"));
        let mut expected = vec![quad9().forward_add().join(" ")];
        expected.extend(CLEANUP.map(str::to_owned));
        assert_eq!(engine.calls(), expected, "entering keeps the sovereign cache");

        // A failed forward leaves nothing behind and discards measurements.
        set_mode(Mode::Direct);
        engine.fail("forward_add", true);
        let before = generation();
        assert!(switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).is_err());
        assert_eq!(mode(), Mode::Direct);
        assert!(generation() > before);
        assert_eq!((engine.forward(), engine.marker()), (None, None));
        let mut expected = vec![quad9().forward_add().join(" ")];
        expected.extend(leave_calls());
        assert_eq!(engine.calls(), expected);
        engine.fail("forward_add", false);

        // A forward Unbound confirmed and does not remove keeps its mode,
        // its label and its record: it is what answers.
        engine.fail("flush_requestlist", true);
        engine.fail("forward_remove", true);
        assert!(switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).is_err());
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!((forwarding(), applied_upstream(&engine.paths)), (Some(quad9()), Some(quad9())));
        assert!(engine.forward().is_some());
        engine.fail("flush_requestlist", false);
        engine.fail("forward_remove", false);
        switch_mode(&engine.paths, Mode::Encrypted, Mode::Direct, None).unwrap();

        // An unconfirmed rollback of a forward Unbound refused stays a
        // pending removal, never resumable, that the reconciliation finishes.
        engine.fail("forward_add", true);
        engine.fail("forward_remove", true);
        assert!(switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).is_err());
        assert_eq!(mode(), Mode::Direct);
        assert_eq!(engine.marker().as_deref(), Some(REMOVAL_PENDING));
        assert!(applied_upstream(&engine.paths).is_none() && removal_pending(&engine.paths));
        assert!(reconcile_forward(&engine.paths).is_err());
        engine.fail("forward_remove", false);
        engine.fail("forward_add", false);
        engine.calls();
        let before = generation();
        reconcile_forward(&engine.paths).unwrap();
        assert!(generation() > before);
        assert_eq!((engine.forward(), engine.marker()), (None, None));
        assert_eq!(engine.calls(), leave_calls());
        reconcile_forward(&engine.paths).unwrap();
        assert!(engine.calls().is_empty(), "nothing left to reconcile");
    }

    #[test]
    fn leaving_flushes_what_the_third_party_supplied() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("leave");
        switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
        engine.calls();
        switch_mode(&engine.paths, Mode::Encrypted, Mode::Direct, None).unwrap();
        assert_eq!(mode(), Mode::Direct);
        assert_eq!(engine.calls(), leave_calls());
        assert_eq!((engine.forward(), engine.marker()), (None, None));

        // A forward Unbound keeps keeps the mode encrypted, and its label.
        switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
        engine.fail("forward_remove", true);
        assert!(switch_mode(&engine.paths, Mode::Encrypted, Mode::Direct, None).is_err());
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!(applied_upstream(&engine.paths), Some(quad9()));
        engine.fail("forward_remove", false);
        // Once the forward is gone the mode is direct, even if the flush fails.
        engine.fail("flush_zone", true);
        assert!(switch_mode(&engine.paths, Mode::Encrypted, Mode::Direct, None).is_err());
        assert_eq!(mode(), Mode::Direct);
        assert!(engine.forward().is_none());
        assert_eq!(engine.marker().as_deref(), Some(REMOVAL_PENDING));
        assert!(reconcile_forward(&engine.paths).is_err());
        engine.fail("flush_zone", false);
        engine.calls();
        reconcile_forward(&engine.paths).unwrap();
        assert_eq!(engine.calls(), leave_calls(), "the reconciliation flushes too");
        assert!(engine.marker().is_none());

        // In encrypted mode the forward is expected: nothing to reconcile.
        switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
        engine.calls();
        reconcile_forward(&engine.paths).unwrap();
        assert!(engine.calls().is_empty() && engine.forward().is_some());
        set_mode(Mode::Direct);
    }

    #[test]
    fn the_network_dns_comes_back_before_the_forward_goes() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("network");
        switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
        engine.calls();
        switch_mode(&engine.paths, Mode::Encrypted, Mode::Network, None).unwrap();
        assert_eq!(mode(), Mode::Network);
        let calls = engine.calls();
        assert_eq!(calls[0], "forward_remove . +yielded", "restored first: {calls:?}");
        assert_eq!(calls[1], "flush_requestlist +yielded");
        assert_eq!(calls.last().map(String::as_str), Some("flush_zone . +yielded"));
        assert_eq!((engine.forward(), engine.marker()), (None, None));

        // Back to encrypted from the network's DNS: the Mac returns to localhost.
        switch_mode(&engine.paths, Mode::Network, Mode::Encrypted, Some(&quad9())).unwrap();
        assert_eq!(mode(), Mode::Encrypted);
        assert!(!engine.file(YIELDED).exists() && engine.forward().is_some());

        // Without the network's DNS back, the working forward stays.
        fs::create_dir(engine.file(YIELDED)).unwrap();
        engine.calls();
        assert!(switch_mode(&engine.paths, Mode::Encrypted, Mode::Network, None).is_err());
        assert_eq!(mode(), Mode::Encrypted);
        assert!(engine.calls().is_empty() && engine.forward().is_some());
        fs::remove_dir(engine.file(YIELDED)).unwrap();

        // Restored but still forwarding: the Mac no longer uses the engine,
        // and the reconciliation removes the forward.
        engine.fail("forward_remove", true);
        switch_mode(&engine.paths, Mode::Encrypted, Mode::Network, None).unwrap();
        assert_eq!(mode(), Mode::Network);
        assert_eq!(engine.marker().as_deref(), Some(REMOVAL_PENDING));
        engine.fail("forward_remove", false);
        reconcile_forward(&engine.paths).unwrap();
        assert_eq!((engine.forward(), engine.marker()), (None, None));

        // A failed entry from the network's DNS keeps it.
        engine.fail("forward_add", true);
        assert!(switch_mode(&engine.paths, Mode::Network, Mode::Encrypted, Some(&quad9())).is_err());
        assert_eq!(mode(), Mode::Network);
        assert!(engine.file(YIELDED).exists());
        assert_eq!((engine.forward(), engine.marker()), (None, None));
        set_mode(Mode::Direct);
    }

    #[test]
    fn another_resolver_replaces_the_forward_and_its_answers() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("retarget");
        let cloudflare = crate::encrypted_fallback::presets().remove(2);
        switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
        engine.calls();
        switch_mode(&engine.paths, Mode::Encrypted, Mode::Encrypted, Some(&cloudflare)).unwrap();
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!(applied_upstream(&engine.paths), Some(cloudflare.clone()));
        assert_eq!(engine.forward().as_deref(), Some(". IN forward 1.1.1.1 1.0.0.1"));
        let mut expected = vec![cloudflare.forward_add().join(" "), "flush_zone .".to_owned()];
        expected.extend(CLEANUP.map(str::to_owned));
        assert_eq!(engine.calls(), expected);

        // A replacement Unbound refuses rolls back to direct recursion.
        engine.fail("forward_add", true);
        assert!(switch_mode(&engine.paths, Mode::Encrypted, Mode::Encrypted, Some(&quad9())).is_err());
        assert_eq!(mode(), Mode::Direct);
        assert_eq!((engine.forward(), engine.marker()), (None, None));
        engine.fail("forward_add", false);

        // An unwritable record changes nothing: the old forward keeps its label.
        switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&cloudflare)).unwrap();
        engine.calls();
        fs::set_permissions(&engine.paths.state, fs::Permissions::from_mode(0o500)).unwrap();
        let replaced = switch_mode(&engine.paths, Mode::Encrypted, Mode::Encrypted, Some(&quad9()));
        fs::set_permissions(&engine.paths.state, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(replaced.is_err());
        assert!(engine.calls().is_empty());
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!(applied_upstream(&engine.paths), Some(cloudflare));
        set_mode(Mode::Direct);
    }

    /// A running controller, as `serve` publishes it: heartbeats rewrite its status.
    fn running(p: &Paths) -> UnixListener {
        let controller = UnixListener::bind(p.socket()).unwrap();
        let mut status = crate::status(p).unwrap();
        status.running = true;
        status.controller_pid = std::process::id();
        runtime::write_status(p, &status).unwrap();
        controller
    }
    /// The resolution mode a heartbeat claimed.
    fn claimed(claim: &str) -> &'static str {
        ["direct", "encrypted", "network", crate::mode_control::UNCONFIRMED]
            .into_iter()
            .find(|mode| claim.contains(&format!("\"resolution_mode\":\"{mode}\"")))
            .unwrap_or_else(|| panic!("{claim}"))
    }
    /// A claim of forwarding names the forward in place; a claim of
    /// sovereign resolution has none.
    fn check(heartbeats: Vec<(String, String, String)>) -> Vec<(String, String, String)> {
        assert!(!heartbeats.is_empty());
        for (command, claim, forward) in &heartbeats {
            match claimed(claim) {
                "encrypted" => {
                    let upstream = crate::encrypted_fallback::presets().into_iter()
                        .find(|u| claim.contains(&format!("\"fallback_label\":\"{}\"", u.label)))
                        .unwrap_or_else(|| panic!("{command}: {claim}"));
                    let addresses = upstream.addresses.iter().map(|a| a.to_string()).collect::<Vec<_>>();
                    assert_eq!(*forward, format!(". IN forward {}", addresses.join(" ")), "{command}: {claim}");
                }
                "direct" => assert_eq!(*forward, "", "{command}: {claim}"),
                _ => {}
            }
        }
        heartbeats
    }

    #[test]
    fn a_heartbeat_never_claims_a_forward_that_is_not_in_place() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("heartbeat");
        let p = engine.paths.clone();
        let _controller = running(&p);
        let cloudflare = crate::encrypted_fallback::presets().remove(2);
        // Entering: the status says so once the forward is in place.
        switch_mode(&p, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
        let entering = check(engine.heartbeats());
        assert!(entering.iter().any(|(command, claim, _)| command == "flush_requestlist" && claim.contains("Quad9")));
        // Another resolver: the old one until the new forward is in place.
        switch_mode(&p, Mode::Encrypted, Mode::Encrypted, Some(&cloudflare)).unwrap();
        let replacing = check(engine.heartbeats());
        assert!(replacing.iter().any(|(command, claim, _)| command.starts_with("forward_add") && claim.contains("Quad9")));
        // A replacement Unbound refuses never shows the new resolver.
        engine.fail("forward_add", true);
        assert!(switch_mode(&p, Mode::Encrypted, Mode::Encrypted, Some(&quad9())).is_err());
        assert!(check(engine.heartbeats()).iter().all(|(_, claim, _)| !claim.contains("Quad9")));
        engine.fail("forward_add", false);
        // A rollback after the forward took, and a leave.
        engine.fail("flush_requestlist", true);
        assert!(switch_mode(&p, Mode::Direct, Mode::Encrypted, Some(&quad9())).is_err());
        check(engine.heartbeats());
        engine.fail("flush_requestlist", false);
        let _ = reconcile_forward(&p);
        switch_mode(&p, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
        switch_mode(&p, Mode::Encrypted, Mode::Direct, None).unwrap();
        check(engine.heartbeats());
        assert_eq!(engine.forward(), None);
    }

    #[test]
    fn a_heartbeat_never_claims_direct_while_a_forward_or_its_answers_may_remain() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("heartbeat-unconfirmed");
        let p = engine.paths.clone();
        let _controller = running(&p);
        let now_claimed = || {
            let mut status = crate::status(&p).unwrap();
            crate::mode_control::publish(&p, &mut status);
            (status.resolution_mode, status.fallback_label)
        };
        let claims = |mode: &str, label: Option<&str>| (mode.to_owned(), label.map(str::to_owned));

        // A rollback whose removal Unbound refuses, after the forward took:
        // the forward stays, and so does the claim naming it.
        engine.fail("flush_requestlist", true);
        engine.fail("forward_remove", true);
        assert!(switch_mode(&p, Mode::Direct, Mode::Encrypted, Some(&quad9())).is_err());
        let rollback = check(engine.heartbeats());
        let removal = rollback.iter().find(|(command, _, _)| command == "forward_remove").unwrap();
        assert_eq!(claimed(&removal.1), "encrypted", "{removal:?}");
        assert_eq!(now_claimed(), claims("encrypted", Some("Quad9")));
        engine.fail("flush_requestlist", false);
        engine.fail("forward_remove", false);
        switch_mode(&p, Mode::Encrypted, Mode::Direct, None).unwrap();
        engine.heartbeats();

        // A rollback whose removal Unbound refuses, after a refused forward:
        // no path is claimed until the reconciliation confirms the removal.
        engine.fail("forward_add", true);
        engine.fail("forward_remove", true);
        assert!(switch_mode(&p, Mode::Direct, Mode::Encrypted, Some(&quad9())).is_err());
        check(engine.heartbeats());
        assert_eq!(now_claimed(), claims(crate::mode_control::UNCONFIRMED, None));
        engine.fail("forward_add", false);
        assert!(reconcile_forward(&p).is_err());
        let retried = check(engine.heartbeats());
        assert!(retried.iter().all(|(_, claim, _)| claimed(claim) == crate::mode_control::UNCONFIRMED), "{retried:?}");
        engine.fail("forward_remove", false);
        reconcile_forward(&p).unwrap();
        assert!(check(engine.heartbeats()).iter().all(|(_, claim, _)| claimed(claim) != "direct"));
        assert_eq!(now_claimed(), claims("direct", None));

        // A removal Unbound confirms, then a failed flush: the third party's
        // answers may still be cached, from the flush to the reconciliation.
        switch_mode(&p, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
        engine.heartbeats();
        engine.fail("flush_zone", true);
        assert!(switch_mode(&p, Mode::Encrypted, Mode::Direct, None).is_err());
        let leaving = check(engine.heartbeats());
        assert_eq!(leaving.iter().map(|(command, claim, _)| (command.as_str(), claimed(claim))).collect::<Vec<_>>(),
            [("forward_remove", "encrypted"), ("flush_requestlist", crate::mode_control::UNCONFIRMED),
             ("flush_negative", crate::mode_control::UNCONFIRMED), ("flush_bogus", crate::mode_control::UNCONFIRMED),
             ("flush_infra", crate::mode_control::UNCONFIRMED),
             ("flush_zone", crate::mode_control::UNCONFIRMED)]);
        assert_eq!(now_claimed(), claims(crate::mode_control::UNCONFIRMED, None));
        assert!(reconcile_forward(&p).is_err());
        engine.fail("flush_zone", false);
        reconcile_forward(&p).unwrap();
        let reconciled = check(engine.heartbeats());
        assert!(reconciled.iter().all(|(_, claim, _)| claimed(claim) == crate::mode_control::UNCONFIRMED), "{reconciled:?}");
        assert_eq!(now_claimed(), claims("direct", None));
        assert_eq!((engine.forward(), engine.marker()), (None, None));
    }

    #[test]
    fn a_stop_removes_the_forward_of_an_engine_that_keeps_running() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("release");
        switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
        engine.calls();
        release(&engine.paths).unwrap();
        assert_eq!(mode(), Mode::Direct);
        assert_eq!(engine.calls(), leave_calls());
        assert_eq!((engine.forward(), engine.marker()), (None, None));

        // Unconfirmed, the removal stays pending; the next start finishes it
        // instead of resuming the encrypted mode.
        engine.choose(Some(quad9()));
        switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
        engine.fail("forward_remove", true);
        release(&engine.paths).unwrap();
        assert_eq!(mode(), Mode::Direct);
        assert_eq!(engine.marker().as_deref(), Some(REMOVAL_PENDING));
        engine.fail("forward_remove", false);
        assert!(!resume_encrypted(&engine.paths).unwrap());
        assert_eq!(mode(), Mode::Direct);
        assert_eq!((engine.forward(), engine.marker()), (None, None));
    }

    #[test]
    fn a_restart_resumes_with_the_resolver_still_chosen() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("resume");
        let cloudflare = crate::encrypted_fallback::presets().remove(2);
        assert!(!resume_encrypted(&engine.paths).unwrap(), "nothing recorded");
        engine.choose(Some(cloudflare.clone()));
        switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
        // A restarted engine starts direct and without a forward.
        set_mode(Mode::Direct);
        fs::remove_file(engine.file("forward")).unwrap();
        assert!(resume_encrypted(&engine.paths).unwrap());
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!(applied_upstream(&engine.paths), Some(cloudflare));
        assert_eq!(engine.forward().as_deref(), Some(". IN forward 1.1.1.1 1.0.0.1"));

        // No resolver chosen any more, or the network's DNS kept: a leave.
        for chosen in [false, true] {
            set_mode(Mode::Direct);
            if chosen {
                switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9())).unwrap();
                set_mode(Mode::Network);
            } else {
                engine.choose(None);
            }
            engine.calls();
            assert!(!resume_encrypted(&engine.paths).unwrap());
            assert_eq!(engine.calls(), leave_calls());
            assert_eq!((engine.forward(), engine.marker()), (None, None));
            engine.choose(Some(quad9()));
        }
        set_mode(Mode::Direct);
    }
}
