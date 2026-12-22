use crate::{atomic_write, capture, config, now, read_bounded, root, Paths, Result, Status};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

static STOP: AtomicBool = AtomicBool::new(false);
static ENGINE_GENERATION: AtomicU64 = AtomicU64::new(0);
extern "C" fn interrupted(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

pub fn signals() {
    STOP.store(false, Ordering::Relaxed);
    unsafe {
        libc::signal(libc::SIGINT, interrupted as libc::sighandler_t);
        libc::signal(libc::SIGTERM, interrupted as libc::sighandler_t);
        libc::signal(libc::SIGHUP, interrupted as libc::sighandler_t);
    }
}

pub fn tools(paths: &Paths) -> Result<()> {
    for tool in [
        paths.unbound(),
        paths.control(),
        paths.checker(),
        paths.verifier(),
        paths.anchors(),
    ] {
        if !tool.is_file() {
            return Err(format!(
                "Composant absent : {}. Lance scripts/bootstrap.py puis scripts/build.py.",
                tool.display()
            ));
        }
    }
    let version = capture(Command::new(paths.unbound()).arg("-V"), paths, 5)?;
    if !version.starts_with("Version 1.26.3\n") {
        return Err("Ce prototype exige la version privée et revue Unbound 1.26.3.".into());
    }
    Ok(())
}

fn username(uid: u32) -> Result<String> {
    unsafe {
        let entry = libc::getpwuid(uid);
        if entry.is_null() {
            return Err("Utilisateur macOS introuvable.".into());
        }
        Ok(std::ffi::CStr::from_ptr((*entry).pw_name)
            .to_string_lossy()
            .into_owned())
    }
}

pub fn control(paths: &Paths, command: &[&str]) -> Result<String> {
    capture(
        Command::new(paths.control())
            .arg("-c")
            .arg(paths.config())
            .args(command),
        paths,
        if command.first() == Some(&"fast_reload") {
            25
        } else {
            6
        },
    )
    .map_err(|error| {
        format!(
            "Commande Unbound {} : {error}",
            command.first().copied().unwrap_or("inconnue")
        )
    })
}

/// Writes the status with the resolution Unbound and the Mac use right now:
/// a step in between (a release, a switch, a resume) must not leave a stale
/// mode or label on the way.
fn write_current(paths: &Paths, value: &mut Status) -> Result<()> {
    if !value.running { value.resolver_metrics = None; }
    crate::mode_control::publish(paths, value);
    write_status(paths, value)
}

fn engine_launched(paths: &Paths, value: &mut Status) {
    // The paused manager can call serve() again in the same process with a
    // fresh Status. Its previous engine identity must never be reused.
    value.engine_generation = ENGINE_GENERATION.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    value.resolver_metrics = None;
    crate::recovery_trace::record(paths, crate::recovery_trace::Event::EngineLaunched {
        controller_pid: value.controller_pid,
        generation: value.engine_generation,
    });
}

/// Publish no verification from the old direct path after a manual switch.
/// A pending direct trial owns its generation until commit/rollback, so it
/// must not be invalidated by this immediate health refresh.
fn step_modes(paths: &Paths, modes: &mut crate::mode_control::ModeController,
    health: &mut crate::health::Monitor, value: &mut Status,
    preferences: &crate::preferences::Preferences, manage: bool, port: u16) -> bool
{
    if preferences.relay.is_some() {
        value.fallback_state = None;
        value.fallback_retry_after_seconds = None;
        return false;
    }
    let changed = modes.step(paths, &crate::mode_control::Inputs {
        manage: manage && preferences.enabled,
        fallback: preferences.encrypted_fallback.as_ref(),
        always: preferences.encrypted_fallback_always,
        network_failure: value.health.network_failure.as_deref(),
        state: &value.health.state, failures: value.health.failures, port,
    });
    if changed && preferences.encrypted_fallback_always && !modes.trial_in_progress() {
        health.engine_changed();
        value.health = health.view.clone();
    }
    (value.fallback_state, value.fallback_retry_after_seconds) = modes.fallback_status(&crate::mode_control::Inputs {
        manage: manage && preferences.enabled,
        fallback: preferences.encrypted_fallback.as_ref(),
        always: preferences.encrypted_fallback_always,
        network_failure: value.health.network_failure.as_deref(),
        state: &value.health.state, failures: value.health.failures, port,
    });
    changed
}

fn relay_readiness(paths: &Paths, manage: bool, readiness: std::result::Result<(), NotReady>) -> Result<Option<String>> {
    let note = match readiness {
        Ok(()) => None,
        Err(NotReady::Unconfirmed(_)) => Some("Relais HTTPS en attente de validation".into()),
        Err(error) => return Err(error.into()),
    };
    // Engine configuration checks passed, but it may not be able to
    // answer yet. The explicit strict choice must not retain the previous
    // network DNS override while the relay is unavailable.
    if manage { crate::service::claim_relay(paths)?; }
    Ok(note)
}

pub fn write_status(paths: &Paths, value: &Status) -> Result<()> {
    // Managers and stop IPC also publish directly. A paused or replaced
    // engine has no current sample, even if its old status was readable.
    let stopped = (!value.running && value.resolver_metrics.is_some()).then(|| {
        let mut stopped = value.clone(); stopped.resolver_metrics = None; stopped
    });
    let value = stopped.as_ref().unwrap_or(value);
    crate::atomic_write_volatile(
        &paths.state.join("status.json"),
        &serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?,
        if crate::service::is_system(paths) {
            0o644
        } else {
            0o600
        },
    )?;
    crate::recovery::progress();
    Ok(())
}

fn config_apply(
    paths: &Paths,
    port: u16,
    root: Option<&std::path::Path>,
    blocked: &[String],
    doh_port: Option<u16>,
) -> Result<()> {
    prepare_config(paths, port, root, blocked, doh_port, expected_forward(paths))?.commit(paths)
}

enum PolicyReloadError {
    Deferred(String),
    Unconfirmed(String),
}
impl PolicyReloadError {
    fn error(&self) -> &str { match self { Self::Deferred(error) | Self::Unconfirmed(error) => error } }
    fn unconfirmed(&self) -> bool { matches!(self, Self::Unconfirmed(_)) }
}
impl From<String> for PolicyReloadError {
    fn from(error: String) -> Self { Self::Deferred(error) }
}

pub(crate) fn reapply_runtime_overrides(paths: &Paths) {
    if crate::filtering::is_paused() {
        for zone in crate::filtering::PAUSE_RPZ_ZONES {
            let _ = control(paths, &["rpz_disable", zone]);
        }
    }
    for domain in crate::dnssec_exceptions::active_domains() {
        let fqdn = format!("{domain}.");
        let _ = control(paths, &["insecure_add", &fqdn]);
    }
}

fn reload_policy(
    paths: &Paths,
    port: u16,
    root: Option<&std::path::Path>,
    blocked: &[String],
    doh_port: Option<u16>,
) -> std::result::Result<(), PolicyReloadError> {
    let previous = crate::filtering::signature();
    let mut prepared = prepare_config(paths, port, root, blocked, doh_port, expected_forward(paths))?;
    prepared.publish(paths)?;
    readiness_heartbeat(paths);
    match crate::filtering::reload(paths, previous) {
        Ok(()) => {
            reapply_runtime_overrides(paths);
            prepared.finish();
            Ok(())
        }
        Err(error) => {
            prepared.restore().map_err(|rollback| PolicyReloadError::Unconfirmed(format!("{error} · restauration de la politique impossible : {rollback}")))?;
            // A helper can time out after a reload applied. Reinstall the
            // previous files and policy rather than reporting an unconfirmed
            // candidate as active; a later retry will apply the update.
            readiness_heartbeat(paths);
            let rollback = crate::filtering::reload(paths, None);
            rollback.map_err(|rollback| PolicyReloadError::Unconfirmed(format!("{error} · relecture de la politique précédente impossible : {rollback}")))?;
            Err(PolicyReloadError::Deferred(error))
        }
    }
}

/// The checker sees a candidate before it can replace the working file or
/// stop a running resolver. Generated policy state rolls back with a refused
/// candidate; it must never describe rules the current engine did not load.
struct PreparedConfig {
    text: String,
    forward: Option<crate::encrypted_fallback::Upstream>,
    paths: Paths,
    previous: Option<Vec<u8>>,
    previous_forward: Option<crate::encrypted_fallback::Upstream>,
    published: bool,
    policy: Option<crate::filtering::Checkpoint>,
}

impl PreparedConfig {
    fn publish(&mut self, paths: &Paths) -> Result<()> {
        crate::atomic_write_engine(paths, &paths.config(), self.text.as_bytes())?;
        *FILE_FORWARD.lock().unwrap_or_else(|e| e.into_inner()) = self.forward.clone();
        self.published = true;
        Ok(())
    }
    fn finish(mut self) {
        self.published = false;
        if let Some(policy) = self.policy.take() { policy.commit(); }
    }
    fn commit(mut self, paths: &Paths) -> Result<()> {
        self.publish(paths)?;
        self.finish();
        Ok(())
    }
    fn restore(&mut self) -> Result<()> {
        if self.published {
            if let Some(previous) = &self.previous {
                crate::atomic_write_engine(&self.paths, &self.paths.config(), previous)?;
            } else {
                match fs::remove_file(self.paths.config()) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.to_string()),
                }
            }
            *FILE_FORWARD.lock().unwrap_or_else(|e| e.into_inner()) = self.previous_forward.clone();
            self.published = false;
        }
        if let Some(policy) = &mut self.policy { policy.restore()?; }
        Ok(())
    }
}

impl Drop for PreparedConfig {
    fn drop(&mut self) { let _ = self.restore(); }
}

fn prepare_config(
    paths: &Paths,
    port: u16,
    root: Option<&std::path::Path>,
    blocked: &[String],
    doh_port: Option<u16>,
    forward: Option<crate::encrypted_fallback::Upstream>,
) -> Result<PreparedConfig> {
    let forward = if crate::relay::selected(paths) { None } else { forward };
    let previous = if paths.config().exists() { Some(read_bounded(&paths.config(), 4 << 20)?) } else { None };
    let previous_forward = FILE_FORWARD.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut policy = crate::filtering::checkpoint(paths)?;
    let candidate = (|| {
        crate::health::configuration_changing();
        let user = if crate::service::is_system(paths) {
            crate::engine_user::verify(paths)?;
            crate::engine_user::NAME.to_owned()
        } else {
            username(crate::service::owner(paths)?)?
        };
        let original = config::render(paths, port, root, false, &user, doh_port)?;
        let extra = blocked
            .iter()
            .map(|ip| format!("    do-not-query-address: {ip}\n"))
            .collect::<String>();
        let mut text = original.replacen("server:\n", &format!("server:\n{extra}"), 1);
        // Reloads and engine repairs keep the forward Unbound confirmed,
        // never a resolver merely chosen in the preferences.
        if let Some(upstream) = &forward { text = with_forward(text, upstream); }
        let checked = paths.state.join("unbound-check.conf");
        crate::atomic_write_engine(
            paths,
            &checked,
            crate::filtering::check_config(paths, &text)?.as_bytes(),
        )?;
        capture(Command::new(paths.checker()).arg(&checked), paths, 5)?;
        Ok(text)
    })();
    match candidate {
        Ok(text) => Ok(PreparedConfig { text, forward, paths: paths.clone(), previous,
            previous_forward, published: false, policy: Some(policy) }),
        Err(error) => {
            policy.restore().map_err(|rollback| format!("{error} · restauration de la politique impossible : {rollback}"))?;
            Err(error)
        }
    }
}

/// The forward the configuration file carries, as last written.
static FILE_FORWARD: std::sync::Mutex<Option<crate::encrypted_fallback::Upstream>> =
    std::sync::Mutex::new(None);

/// Keeps the configuration file truthful to read after a switch, without a
/// reload: only its forward section changes. Every reader regenerates the
/// whole file first anyway. Returns whether a rewrite was needed.
fn rewrite_forward(paths: &Paths) -> Result<bool> {
    let forward = expected_forward(paths);
    if *FILE_FORWARD.lock().unwrap_or_else(|e| e.into_inner()) == forward {
        return Ok(false);
    }
    let current = read_bounded(&paths.config(), 4 << 20)?;
    let mut text = without_forward(String::from_utf8(current).map_err(|e| e.to_string())?);
    if let Some(upstream) = &forward {
        text = with_forward(text, upstream);
    }
    crate::atomic_write_engine(paths, &paths.config(), text.as_bytes())?;
    *FILE_FORWARD.lock().unwrap_or_else(|e| e.into_inner()) = forward;
    Ok(true)
}

pub fn remote_root_addresses(zone: &std::path::Path) -> Result<Vec<String>> {
    let bytes = read_bounded(zone, root::MAX_ZONE)?;
    let text = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
    let lines = text
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .collect::<Vec<_>>();
    let names = lines
        .iter()
        .filter(|l| l.len() >= 5 && l[0] == "." && l[3] == "NS")
        .map(|l| l[4])
        .collect::<std::collections::BTreeSet<_>>();
    let addresses = lines
        .iter()
        .filter(|l| l.len() >= 5 && names.contains(l[0]) && matches!(l[3], "A" | "AAAA"))
        .map(|l| {
            l[4].parse::<std::net::IpAddr>()
                .map(|ip| ip.to_string())
                .map_err(|e| e.to_string())
        })
        .collect::<Result<Vec<_>>>()?;
    if names.len() < 13 || addresses.len() < names.len() {
        return Err("Adresses racine incomplètes pour le test d’isolation.".into());
    }
    Ok(addresses)
}

fn launch_guard(
    paths: &Paths,
    port: u16,
    port_guard: Option<&crate::port_guard::PortGuard>,
) -> Result<Option<std::process::Child>> {
    let executable = if unsafe { libc::geteuid() } == 0 {
        if !crate::service::is_system(paths) {
            return Err("Service installé requis.".into());
        }
        paths.project.join("dns-personnel")
    } else {
        std::env::current_exe().map_err(|e| e.to_string())?
    };
    let args = vec![
        "guard".to_owned(),
        "--project".into(),
        paths.project.to_string_lossy().into_owned(),
        "--state".into(),
        paths.state.to_string_lossy().into_owned(),
        "--parent".into(),
        std::process::id().to_string(),
    ];
    if port < 1024 && (!crate::service::is_system(paths) || unsafe { libc::geteuid() } != 0) {
        Err("Utilisez le service installé ou testez avec --port 15353.".into())
    } else {
        let mut command = Command::new(executable);
        command
            .args(args)
            .env_remove(crate::port_guard::ENV_VAR)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(pg) = port_guard {
            pg.apply_to_command(&mut command)?;
        }
        Ok(Some(command.spawn().map_err(|e| e.to_string())?))
    }
}

pub fn guard(paths: &Paths, parent: i32, daemon: bool) -> Result<()> {
    // Capture and immediately mark inherited localhost FDs FD_CLOEXEC so no
    // intermediate helper (such as the relay bridge) can inherit them.
    let mut inherited_fds = crate::port_guard::take_inherited_fds_from_env();
    let owner = crate::service::owner(paths)?;
    if owner == 0 || parent <= 1 {
        return Err("Propriétaire ou contrôleur invalide.".into());
    }
    let elevated = unsafe { libc::geteuid() } == 0;
    if !elevated && owner != unsafe { libc::geteuid() } {
        return Err("Propriétaire incorrect.".into());
    }
    if daemon {
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err("Impossible de démarrer la garde.".into());
        }
        if pid > 0 {
            return Ok(());
        }
        unsafe {
            libc::setsid();
        }
        // AppleScript must not wait on inherited capture pipes.
        let null = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .map_err(|e| e.to_string())?;
        use std::os::fd::AsRawFd;
        unsafe {
            for fd in [0, 1, 2] {
                libc::dup2(null.as_raw_fd(), fd);
            }
        }
    }
    signals();
    let log = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(paths.state.join("unbound.log"))
        .map_err(|e| e.to_string())?;
    if crate::service::is_system(paths) {
        crate::engine_user::verify(paths)?;
    }
    let selected = crate::preferences::load(paths)?.relay;
    let mut relay = selected.as_ref().map(|p| crate::relay::Bridge::launch(paths, p)).transpose()?;
    let mut engine = Command::new(paths.unbound());
    engine
        .env_remove("KORBEN_RELAY_PORT")
        .env_remove("KORBEN_RELAY_TOKEN")
        .env_remove(crate::port_guard::ENV_VAR);
    if let Some(relay) = &relay { engine.envs(relay.env()); }
    crate::port_guard::apply_owned_fds_to_command(&inherited_fds, &mut engine)?;
    let mut child = engine
        .arg("-d")
        .arg("-c")
        .arg(paths.config())
        .stdin(Stdio::null())
        .stdout(log.try_clone().map_err(|e| e.to_string())?)
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    // Unbound has inherited the localhost FDs (and the controller retains its
    // own PortGuard). Close guard's copies immediately.
    inherited_fds.clear();
    if let Some(stderr) = child.stderr.take() {
        let event_path = paths.state.join("events.sock");
        std::thread::spawn(move || {
            use std::io::BufRead;
            let socket = UnixDatagram::unbound().ok();
            if let Some(ref s) = socket {
                let _ = s.set_nonblocking(true);
            }
            let mut log = log;
            for line in std::io::BufReader::new(stderr)
                .lines()
                .map_while(std::result::Result::ok)
            {
                let mut end = line.len().min(4096);
                while !line.is_char_boundary(end) {
                    end -= 1;
                }
                let line = &line[..end];
                if line.contains(" query: ")
                    || line.contains(" reply: ")
                    || line.contains(" rpz: applied ")
                {
                    if let Some(ref s) = socket {
                        let _ = s.send_to(line.as_bytes(), &event_path);
                    }
                } else {
                    let _ = writeln!(log, "{line}");
                }
            }
        });
    }
    if elevated && !crate::service::is_system(paths) {
        // Clear supplementary groups before dropping privileges permanently.
        let entry = unsafe { libc::getpwuid(owner) };
        if entry.is_null()
            || unsafe { libc::setgroups(0, std::ptr::null()) } != 0
            || unsafe { libc::setgid((*entry).pw_gid) } != 0
            || unsafe { libc::setuid(owner) } != 0
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Abandon : réduction de privilèges impossible.".into());
        }
    }
    let started = Instant::now();
    let mut previous_time = now();
    let mut last_progress = Instant::now();
    let mut observed_heartbeat = None;
    let mut suspend = crate::recovery::Gap::default();
    let mut reason = "Unbound terminé";
    loop {
        if child.try_wait().map_err(|e| e.to_string())?.is_some() {
            break;
        }
        if relay.as_mut().is_some_and(crate::relay::Bridge::exited) {
            reason = "Relais HTTPS arrêté";
            break;
        }
        let time = now();
        if suspend.poll(true) {
            last_progress = Instant::now();
        }
        if STOP.load(Ordering::Relaxed) {
            reason = "Garde interrompue";
            break;
        }
        if unsafe { libc::kill(parent, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            reason = "Contrôleur terminé";
            break;
        }
        if time + 5 < previous_time {
            reason = "Horloge reculée";
            break;
        }
        previous_time = time;
        let status: Option<Status> = read_bounded(&paths.state.join("status.json"), 64 * 1024)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        if let Some(status) = status {
            if status.root_in_use && status.root.as_ref().is_none_or(|r| time >= r.expires_at) {
                reason = "Racine expirée";
                break;
            }
            if status.controller_pid == parent as u32
                && observed_heartbeat != Some(status.updated_at)
            {
                observed_heartbeat = Some(status.updated_at);
                last_progress = Instant::now();
            }
            if last_progress.elapsed() > Duration::from_secs(40) {
                reason = "Contrôleur sans activité";
                break;
            }
        } else if started.elapsed() > Duration::from_secs(40)
            && last_progress.elapsed() > Duration::from_secs(40)
        {
            reason = "État du contrôleur absent";
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    crate::recovery_trace::guard_stopped(paths, reason);
    // A stopped or hung controller still looks alive to launchd. Its direct
    // watchdog ends it so launchd can restart the job.
    if matches!(
        reason,
        "Contrôleur sans activité"
            | "État du contrôleur absent"
            | "Horloge reculée"
            | "Racine expirée"
    ) && unsafe { libc::getppid() } == parent
    {
        unsafe {
            libc::kill(parent, libc::SIGKILL);
        }
    }
    let _ = crate::atomic_write_mode(
        &paths.state.join("guard-last-stop.txt"),
        reason.as_bytes(),
        if crate::service::is_system(paths) {
            0o644
        } else {
            0o600
        },
    );
    Ok(())
}

/// No DNS fallback: the message names the cause and what is left untouched.
pub const CLOCK_ERROR: &str = "Horloge du système incorrecte : les signatures DNSSEC paraissent expirées ou pas encore valides. Le DNS reste indisponible jusqu’à correction de l’heure ; les réglages DNS du réseau ne sont pas modifiés.";

/// Asks the engine for a validated answer, with the extended error it gives.
fn validated_answer(port: u16, name: &str, kind: &str) -> Result<crate::wire::Answer> {
    crate::wire::read(&ask(port, &dns_query_validated(name, kind)?)?)
}

/// A validation refused for the dates of a signature, or signatures the
/// servers publish right now that all exclude this Mac's time.
fn clock_wrong(port: u16, answer: &crate::wire::Answer) -> bool {
    crate::wire::clock_rejected(&answer.errors)
        || dns_query_checking_disabled(".", "DNSKEY")
            .and_then(|query| ask(port, &query))
            .is_ok_and(|bytes| {
                crate::wire::clock_outside(now(), &crate::wire::signature_windows(&bytes))
            })
}

fn ask(port: u16, query: &[u8]) -> Result<Vec<u8>> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    socket
        .connect((std::net::Ipv4Addr::LOCALHOST, port))
        .map_err(|e| e.to_string())?;
    for timeout in [
        socket.set_read_timeout(Some(Duration::from_secs(8))),
        socket.set_write_timeout(Some(Duration::from_secs(2))),
    ] {
        timeout.map_err(|e| e.to_string())?;
    }
    socket.send(query).map_err(|e| e.to_string())?;
    let mut response = [0u8; 4096];
    let size = socket.recv(&mut response).map_err(|e| e.to_string())?;
    if size < 12 || response[..2] != query[..2] {
        return Err("Réponse DNS inattendue.".into());
    }
    Ok(response[..size].to_vec())
}

fn ready(paths: &Paths, port: u16, serial: u32) -> std::result::Result<(), NotReady> {
    ready_checked(paths, port, Some(serial))
}

fn readiness_heartbeat(paths: &Paths) {
    if let Ok(mut status) = crate::status(paths) {
        if status.controller_pid == std::process::id() {
            if status.running {
                crate::mode_control::publish(paths, &mut status);
            }
            status.updated_at = now();
            let _ = write_status(paths, &status);
        }
    }
}

/// Health transport changes are a short chain of bounded controls. Publish
/// progress between them so a slow optional recovery cannot trip the guard.
pub fn health_control(paths: &Paths, command: &[&str]) -> Result<String> {
    readiness_heartbeat(paths);
    control(paths, command)
}

/// A provisional direct path must give the working encrypted path back
/// promptly. Its controls share one deadline, rather than spending three
/// seconds on every command before the recursive measurements even begin.
pub(crate) fn trial_control(paths: &Paths, command: &[&str], deadline: Instant) -> Result<String> {
    if interrupted_requested() || crate::ui_session::exiting() {
        return Err("Direct recursion trial cancelled".into());
    }
    let seconds = deadline.saturating_duration_since(Instant::now()).as_secs().min(3);
    if seconds == 0 { return Err("Direct recursion trial deadline".into()); }
    readiness_heartbeat(paths);
    capture(Command::new(paths.control()).arg("-c").arg(paths.config()).args(command), paths, seconds)
}

// Reload and cache invalidation are idempotent. A helper can time out while
// Unbound is still applying the request, so allow a bounded retry instead of
// terminating the controller and every otherwise working DNS connection.
// Publish between requests: checkconf + fast_reload + flush_zone can exceed
// the guard's 15 second window even though each individual call is bounded.
fn control_retry(paths: &Paths, command: &[&str]) -> Result<String> {
    let mut last_error = String::new();
    for attempt in 0..3 {
        readiness_heartbeat(paths);
        match control(paths, command) {
            Ok(value) => return Ok(value),
            Err(error) => last_error = error,
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Err(last_error)
}

/// A repair belongs to this controller, including failed preparation and
/// relaunch attempts. Losing a helper must not lose the UI session, listening
/// socket, or the intention to reconnect once the machine becomes available.
#[derive(Default)]
struct EngineRecovery {
    pending: bool,
    next: Option<Instant>,
    failures: usize,
}

impl EngineRecovery {
    fn request(&mut self) { self.pending = true; }
    fn due(&self, time: Instant) -> bool {
        self.pending && self.next.is_none_or(|next| time >= next)
    }
    fn failed(&mut self, time: Instant) {
        const DELAYS: [u64; 4] = [5, 10, 30, 60];
        self.next = Some(time + Duration::from_secs(DELAYS[self.failures.min(DELAYS.len() - 1)]));
        self.failures = self.failures.saturating_add(1);
    }
    fn succeeded(&mut self) { *self = Self::default(); }
}

fn recovery_error(paths: &Paths, value: &mut Status, repair: &mut EngineRecovery, error: &str) {
    repair.failed(Instant::now());
    value.phase = "recovering".into();
    value.message = format!("Reconnexion différée · nouvel essai automatique : {error}");
    value.updated_at = now();
    let _ = write_current(paths, value);
}

fn traced_stage(paths: &Paths, stage: crate::recovery_trace::Stage, began: Instant, result: &Result<()>) {
    use crate::recovery_trace::Outcome;
    let outcome = match result {
        Ok(()) => Outcome::Succeeded,
        Err(error) if error.contains("Délai maximal du composant dépassé") => Outcome::TimedOut,
        Err(_) => Outcome::Failed,
    };
    crate::recovery_trace::stage(paths, stage, outcome, began.elapsed());
}

fn reload_root(
    paths: &Paths,
    port: u16,
    root: Option<(&std::path::Path, u32)>,
    blocked: &[String],
    doh_port: Option<u16>,
) -> std::result::Result<(), NotReady> {
    readiness_heartbeat(paths);
    config_apply(paths, port, root.map(|(zone, _)| zone), blocked, doh_port).map_err(NotReady::Preparation)?;
    control_retry(paths, &["fast_reload"]).map_err(NotReady::Failed)?;
    reapply_runtime_overrides(paths);
    control_retry(paths, &["flush_zone", "."]).map_err(NotReady::Failed)?;
    readiness_heartbeat(paths);
    ready_checked(paths, port, root.map(|(_, serial)| serial))
}

fn root_configuration_matches(zones: &str, serial: Option<u32>) -> bool {
    let root = zones.lines().find_map(|line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        (fields.first() == Some(&".")).then_some(fields)
    });
    match (root, serial) {
        (None, None) => true,
        (Some(fields), Some(serial)) => {
            fields.get(1) == Some(&"serial")
                && fields.get(2).and_then(|v| v.parse::<u32>().ok()) == Some(serial)
        }
        _ => false,
    }
}

fn remember_root(paths: &Paths, root: &root::RootVersion) -> Result<()> {
    atomic_write(
        &paths.state.join("active-root.json"),
        &serde_json::to_vec(&root.meta.sha256).map_err(|e| e.to_string())?,
    )
}

const DIRECT_HEADER: &str = "# Generated; no forward-zone and no third-party recursive resolver.\n";
const FORWARD_HEADER: &str = "# Generated; this network refuses direct DNS. Public names are forwarded over\n# TLS to the encrypted fallback at the end and validated here. Private zones and\n# local data are answered here and never forwarded.\n";
const FORWARD_MARK: &str = "# Encrypted fallback in use (the forward Unbound applied): ";

/// The configuration with the encrypted forward at its end, and a header
/// that says so.
fn with_forward(text: String, upstream: &crate::encrypted_fallback::Upstream) -> String {
    let mut text = text.replacen(DIRECT_HEADER, FORWARD_HEADER, 1);
    // The TLS name is validated to letters, digits, dots and hyphens.
    text.push_str(&format!("{FORWARD_MARK}{}\n", upstream.tls_name));
    text.push_str(&upstream.config_block());
    text
}

/// The configuration as `with_forward` received it.
fn without_forward(mut text: String) -> String {
    if let Some(start) = text.find(&format!("\n{FORWARD_MARK}")) {
        text.truncate(start + 1);
    }
    text.replacen(FORWARD_HEADER, DIRECT_HEADER, 1)
}

/// The forward Unbound must hold: the applied resolver in encrypted mode,
/// none otherwise.
fn expected_forward(paths: &Paths) -> Option<crate::encrypted_fallback::Upstream> {
    (!crate::relay::selected(paths) && crate::network_yield::mode() == crate::network_yield::Mode::Encrypted)
        .then(crate::service::forwarding)
        .flatten()
}

/// Whether `list_forwards` shows exactly `expected`: one root forward to its
/// addresses, in any order, or nothing. Unbound 1.26.3 prints neither the
/// port nor the TLS name there, so only the addresses can be compared.
#[cfg(test)]
fn forwards_match(listing: &str, expected: Option<&crate::encrypted_fallback::Upstream>) -> bool {
    crate::preferences::forwards_match_listing(listing, expected, &[])
}

pub(crate) fn forwards_match_for_paths(
    paths: &Paths,
    listing: &str,
    expected: Option<&crate::encrypted_fallback::Upstream>,
) -> bool {
    let conditional: Vec<crate::preferences::ForwardZone> = crate::preferences::load(paths)
        .ok()
        .map(|prefs| {
            let lans = crate::preferences::lan();
            let current_net = crate::preferences::current_network_id(&lans);
            prefs
                .renderable_forward_zones(paths, current_net.as_deref())
                .into_iter()
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    crate::preferences::forwards_match_listing(listing, expected, &conditional)
}

const UNCONFIRMED: &str = "Unbound n’a pas confirmé une racine validée";
const UNEXPECTED_FORWARDER: &str = "Un forwarder inattendu est configuré.";

/// Why the engine did not confirm it is ready.
#[derive(Debug, PartialEq)]
pub enum NotReady {
    /// DNSSEC rejects this Mac's time.
    Clock,
    /// Unbound forwards where the mode does not say.
    Forwarder,
    /// The root zone and forwards were as configured, but no validated root
    /// DNSKEY, or no local answer, came in time: a network can cause this.
    Unconfirmed(String),
    /// No engine command was sent: the candidate configuration could not be
    /// prepared or published. An already valid running root was untouched.
    Preparation(String),
    /// Anything else, such as a root zone not as configured (an expired root
    /// still loaded) or listings that keep failing.
    Failed(String),
}

impl From<NotReady> for String {
    fn from(error: NotReady) -> String {
        match error {
            NotReady::Clock => CLOCK_ERROR.into(),
            NotReady::Forwarder => UNEXPECTED_FORWARDER.into(),
            NotReady::Unconfirmed(detail) | NotReady::Preparation(detail) | NotReady::Failed(detail) => format!("{UNCONFIRMED} : {detail}"),
        }
    }
}

fn ready_checked(paths: &Paths, port: u16, serial: Option<u32>) -> std::result::Result<(), NotReady> {
    ready_within(paths, port, serial, Duration::from_secs(12))
}

fn ready_within(paths: &Paths, port: u16, serial: Option<u32>, wait: Duration) -> std::result::Result<(), NotReady> {
    let deadline = Instant::now() + wait;
    let mut last_error = "Le moteur n’a pas encore confirmé sa disponibilité.".to_owned();
    // The latest root zone listing: absent, failing or unexpected, an
    // unconfirmed readiness must fail shut.
    let mut zones_matched = false;
    loop {
        let result = (|| {
            readiness_heartbeat(paths);
            control(paths, &["status"])?;
            readiness_heartbeat(paths);
            let forwards = control(paths, &["list_forwards"])?;
            let forward = expected_forward(paths);
            if !forwards_match_for_paths(paths, &forwards, forward.as_ref()) {
                return Err(UNEXPECTED_FORWARDER.into());
            }
            readiness_heartbeat(paths);
            zones_matched = false;
            let zones = control(paths, &["list_auth_zones"])?;
            zones_matched = root_configuration_matches(&zones, serial);
            if !zones_matched {
                return Ok(false);
            }
            if serial.is_none() && local_health(port).is_err() {
                return Ok(false);
            }
            if forward.is_some() {
                // The root DNSKEY would come through the encrypted resolver,
                // and the local root goes unused while forwarding: reloading
                // a root must not depend on that resolver. The health
                // monitor measures it, and the mode leaves it when it fails.
                return Ok(local_health(port).is_ok());
            }
            readiness_heartbeat(paths);
            let answer = validated_answer(port, ".", "DNSKEY")?;
            if answer.rcode == 0 && answer.ad {
                return Ok(true);
            }
            if answer.rcode != 0 {
                readiness_heartbeat(paths);
                if clock_wrong(port, &answer) {
                    return Err(CLOCK_ERROR.into());
                }
            }
            Ok(false)
        })();
        match result {
            Ok(true) => return Ok(()),
            // Keep the security checks strict; a transient control timeout is
            // retried within the readiness window instead of killing the app.
            Err(error) if error == CLOCK_ERROR => return Err(NotReady::Clock),
            Err(error) if error == UNEXPECTED_FORWARDER => return Err(NotReady::Forwarder),
            Err(error) => last_error = error,
            Ok(false) => {}
        }
        if Instant::now() >= deadline {
            return Err(if zones_matched {
                NotReady::Unconfirmed(last_error)
            } else {
                NotReady::Failed(last_error)
            });
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

pub fn probe(paths: &Paths, port: u16, name: &str, kind: &str) -> Result<String> {
    if name.len() > 253
        || name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        || name.starts_with('-')
    {
        return Err("Nom de diagnostic invalide (ASCII uniquement dans ce prototype).".into());
    }
    if !matches!(kind, "A" | "AAAA" | "SOA" | "DNSKEY" | "NS" | "HTTPS") {
        return Err("Type de diagnostic invalide.".into());
    }
    capture(
        Command::new("/usr/bin/dig")
            .arg("@127.0.0.1")
            .arg("-p")
            .arg(port.to_string())
            .arg(name)
            .arg(kind)
            .args(["+dnssec", "+time=8", "+tries=2"]),
        paths,
        19,
    )
}

pub fn query_time_ms(output: &str) -> Option<u64> {
    output.lines().find_map(|line| {
        line.strip_prefix(";; Query time: ")?
            .strip_suffix(" msec")?
            .parse()
            .ok()
    })
}

pub fn stop(paths: &Paths) -> Result<()> {
    let mut stream = UnixStream::connect(paths.socket())
        .map_err(|_| "Le contrôleur est déjà arrêté ou indisponible.".to_owned())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    stream.write_all(b"stop\n").map_err(|e| e.to_string())?;
    Ok(())
}

pub fn serve(
    paths: &Paths,
    port: u16,
    lease: Option<u64>,
    isolate_root: bool,
    doh_port: Option<u16>,
) -> Result<()> {
    let mut port_guard = None;
    serve_with_guard(paths, port, lease, isolate_root, doh_port, &mut port_guard)
}

pub(crate) fn serve_with_guard(
    paths: &Paths,
    port: u16,
    lease: Option<u64>,
    isolate_root: bool,
    doh_port: Option<u16>,
    port_guard: &mut Option<crate::port_guard::PortGuard>,
) -> Result<()> {
    let _lock = crate::Lock::acquire(paths)?;
    crate::network_yield::set_mode(crate::network_yield::Mode::Direct);
    crate::service::clear_forwarding();
    tools(paths)?;
    // An installation needs a root it once verified. If that copy has since
    // expired or fails its check, resume in direct root recursion, as when it
    // expires while running, and keep refreshing: an unreachable InterNIC
    // must not leave the Mac without DNS while the root servers validate.
    let current = root::load(paths)?;
    let mut startup_error = None;
    let mut active = match root::verify(
        paths,
        &current.zone,
        &current.meta.source,
        Some(&current.meta),
    ) {
        Ok(verified) => {
            let active = root::promote(paths, verified)?;
            crate::service::publish_root(paths, &active.zone)?;
            active
        }
        Err(error) => {
            startup_error = Some(error);
            current
        }
    };
    let local = startup_error.is_none();
    if let (Some(seconds), true) = (lease, local) {
        if seconds < 10 {
            return Err("La durée de test doit être d’au moins 10 secondes.".into());
        }
        active.meta.expires_at = active.meta.expires_at.min(now().saturating_add(seconds));
    }
    if control(paths, &["status"]).is_ok() {
        return Err("Unbound est déjà actif pour ce dossier.".into());
    }
    let listener = crate::service::control_listener(paths)?;
    let event_path = paths.state.join("events.sock");
    let _ = fs::remove_file(&event_path);
    let events = UnixDatagram::bind(&event_path).map_err(|e| e.to_string())?;
    fs::set_permissions(&event_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    events.set_nonblocking(true).map_err(|e| e.to_string())?;
    let blocked = if isolate_root {
        remote_root_addresses(&active.zone)?
    } else {
        Vec::new()
    };
    config_apply(
        paths,
        port,
        local.then_some(active.zone.as_path()),
        &blocked,
        doh_port,
    )?;
    // Create the log as the ordinary user before requesting the initial bind.
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(paths.state.join("unbound.log"))
        .map_err(|e| e.to_string())?;
    if crate::service::is_system(paths) {
        let owner = crate::service::settings()?;
        crate::service::chown(
            &paths.state.join("unbound.log"),
            owner.owner_uid,
            owner.owner_gid,
        )?;
    }
    let mut value = Status {
        health: crate::health::View::default(),
        running: false,
        phase: "starting".into(),
        message: "Démarrage du résolveur personnel…".into(),
        port,
        updated_at: now(),
        root: Some(active.meta.clone()),
        root_in_use: local,
        last_refresh_error: startup_error,
        system_dns_changed: false,
        network_dns_yielded: false,
        resolution_mode: "direct".into(),
        fallback_label: None,
        fallback_state: None,
        fallback_retry_after_seconds: None,
        controller_pid: std::process::id(),
        engine_generation: 0,
        persistent: crate::service::is_system(paths),
        doh_url: doh_port.map(|p| format!("https://127.0.0.1:{p}/dns-query")),
        queries: 0,
        cache_hits: 0,
        doh_queries: 0,
        resolver_metrics: None,
        certificate_warning: if doh_port.is_some() && !crate::tls::valid_for_week(paths) {
            Some("Le certificat DoH arrive à échéance : réinstalle le service pour le renouveler et actualiser la confiance locale.".into())
        } else {
            None
        },
        filters_paused_until: crate::filtering::paused_until(),
        dnssec_exceptions: crate::dnssec_exceptions::list(),
    };
    // Acquire the explicit localhost PortGuard (fail-closed SERVFAIL/RST) BEFORE
    // pointing macOS DNS at localhost (claim_relay) and BEFORE launching Unbound.
    if port_guard.is_none() {
        *port_guard = Some(crate::port_guard::PortGuard::bind(port)?);
    }
    if let Some(pg) = port_guard.as_ref() {
        pg.set_engine_active(false);
    }
    let intent = crate::preferences::load(paths)?;
    if intent.relay.is_some() && intent.manage_system_dns && crate::preferences::managed(paths) {
        crate::service::claim_relay(paths)?;
        value.system_dns_changed = crate::service::is_system(paths);
    }
    write_current(paths, &mut value)?;
    if let Some(pg) = port_guard.as_ref() {
        pg.set_engine_active(true);
    }
    let mut guard = match launch_guard(paths, port, port_guard.as_ref()) {
        Ok(child) => child,
        Err(error) => {
            if let Some(pg) = port_guard.as_ref() {
                pg.set_engine_active(false);
            }
            value.phase = "error".into();
            value.message = error.clone();
            value.root_in_use = false;
            write_current(paths, &mut value)?;
            let _ = fs::remove_file(paths.socket());
            return Err(error);
        }
    };
    engine_launched(paths, &mut value);
    let result = (|| {
        let manage = crate::preferences::managed(paths) && crate::preferences::load(paths)?.manage_system_dns;
        let readiness = if local {
            ready(paths, port, active.meta.serial)
        } else {
            ready_remote(paths, port)
        };
        // Only a managed Mac can be kept on its network's DNS meanwhile.
        let readiness = match readiness {
            Err(error) if !manage || !matches!(error, NotReady::Unconfirmed(_)) => return Err(error.into()),
            readiness => readiness,
        };
        if let Some(doh) = doh_port {
            let (name, kind) = if local && readiness.is_ok() {
                (".", "DNSKEY")
            } else {
                ("dns-personnel.test", "A")
            };
            probe_doh(paths, doh, name, kind, &paths.state.join("tls/ca.pem"))?;
        }
        value.running = true;
        if local {
            value.phase = "recursive_local_root".into();
            value.message = "Résolveur personnel actif · racine locale vérifiée".into();
        } else {
            value.phase = "recursive_remote_root".into();
            value.message =
                "Copie locale indisponible · récursion directe via les racines publiques".into();
        }
        // Publish a heartbeat before the bounded network preference operation.
        value.updated_at = now();
        write_current(paths, &mut value)?;
        let mut modes = crate::mode_control::ModeController::default();
        let mut claim_ready = readiness.is_ok();
        if crate::relay::selected(paths) {
            if let Some(note) = relay_readiness(paths, manage, readiness)? {
                value.message = note;
            }
            value.system_dns_changed = manage && crate::service::is_system(paths);
            crate::mode_control::publish(paths, &mut value);
        } else if manage {
            // A recorded mode that does not resume gives the Mac its
            // network's DNS, and any forward left behind is removed by the
            // reconciliation.
            if let Some(note) = modes.start(paths, readiness)? {
                value.message = format!("{} · {note}", value.message);
            }
            value.system_dns_changed = crate::network_yield::mode() != crate::network_yield::Mode::Network
                && crate::service::is_system(paths);
            crate::mode_control::publish(paths, &mut value);
        }
        signals();
        let mut root_task: Option<root::Refresh<root::VerifiedRoot>> = None;
        let mut next_refresh = if local {
            now() + active.meta.refresh_seconds as u64
        } else {
            now() + 30
        };
        let mut previous_time = now();
        let mut last_health = Instant::now();
        let mut last_dns_health = Instant::now();
        let mut dns_health_failures = 0;
        let mut next_certificate_check = now() + 3600;
        let mut last_logging = crate::preferences::load(paths)?.logging();
        let mut next_logging_retry = Instant::now();
        let mut applied_zones = crate::preferences::load(paths)?.zones;
        let mut last_lan = crate::preferences::lan();
        let mut next_lan_check = now() + 10;
        let mut filters = crate::filtering::Worker::default();
        let mut recovery = crate::recovery::Recovery::default();
        let mut recursive_health = crate::health::Monitor::default();
        let mut next_config_rewrite = Instant::now();
        let mut repair = EngineRecovery::default();
        let mut filter_updates = EngineRecovery::default();
        let mut next_claim_retry = Instant::now();
        loop {
            let time = now();
            if time + 5 < previous_time {
                return Err("Horloge reculée : service arrêté par précaution.".into());
            }
            previous_time = time;
            if STOP.load(Ordering::Relaxed) {
                break;
            }
            if crate::ui_session::exiting()
                || crate::service::is_system(paths) && !crate::ui_session::alive()
            {
                let mut prefs = crate::preferences::load(paths)?;
                if crate::ui_session::exiting() || prefs.relay.is_none() {
                    crate::ui_session::request_exit();
                    let _ = crate::service::release(paths);
                }
                // Preserve the distinction until manager's finish_session
                // sees that this was an unexpected UI exit in strict mode.
                prefs.enabled = false;
                crate::preferences::save(paths, prefs)?;
                break;
            }
            let previous_route = recovery.route_generation();
            let reconnecting = recovery.poll(true);
            let route_changed = previous_route != recovery.route_generation();
            if route_changed {
                recursive_health.network_changed(paths);
                modes.network_changed();
            }
            let engine_stopped = guard
                .as_mut()
                .is_some_and(|child| child.try_wait().ok().flatten().is_some());
            if engine_stopped {
                guard = None;
                value.resolver_metrics = None;
                if let Some(pg) = port_guard.as_ref() {
                    pg.set_engine_active(false);
                }
            }
            let ipc_action = {
                let mut reload_cb = || -> Result<()> {
                    let prefs = crate::preferences::load(paths)?;
                    value.updated_at = now();
                    write_current(paths, &mut value)?;
                    let updated = reload_policy(
                        paths,
                        port,
                        value.root_in_use.then_some(active.zone.as_path()),
                        &blocked,
                        doh_port,
                    );
                    if let Err(error) = updated {
                        if error.unconfirmed() {
                            repair.request();
                            value.running = false;
                            claim_ready = false;
                            recursive_health.engine_changed();
                            value.health = recursive_health.view.clone();
                            recovery_error(paths, &mut value, &mut repair, error.error());
                        }
                        return Err(error.error().to_owned());
                    }
                    value.updated_at = now();
                    write_current(paths, &mut value)?;
                    for name in changed_private_zones(&applied_zones, &prefs.zones) {
                        value.updated_at = now();
                        write_current(paths, &mut value)?;
                        control(paths, &["flush_zone", &name])?;
                    }
                    applied_zones = prefs.zones;
                    Ok(())
                };
                let mut action = if crate::service::is_system(paths) {
                    for _ in 0..64 {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                let _ = crate::ipc::handle(paths, stream, true, &mut reload_cb)?;
                            }
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(error) => return Err(error.to_string()),
                        }
                    }
                    crate::ipc::Action::None
                } else {
                    match listener.accept() {
                        Ok((stream, _)) => crate::ipc::handle(paths, stream, true, &mut reload_cb)?,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            crate::ipc::Action::None
                        }
                        Err(error) => return Err(error.to_string()),
                    }
                };
                #[cfg(target_os = "macos")]
                if action == crate::ipc::Action::None {
                    if let Some(mach) = crate::service::mach_control() {
                        action = crate::ipc::handle_mach(paths, mach, true, &mut reload_cb)?;
                    }
                }
                action
            };
            match ipc_action {
                crate::ipc::Action::Stop => break,
                crate::ipc::Action::RestartTransport => {
                    // Do not leave a Direct engine answering while a relay
                    // selection waits for its fresh isolated process.
                    let _ = control(paths, &["stop"]);
                    if let Some(child) = guard.as_mut() {
                        if child.try_wait().map_err(|e| e.to_string())?.is_none() {
                            unsafe { libc::kill(child.id() as i32, libc::SIGTERM); }
                        }
                        let deadline = Instant::now() + Duration::from_secs(3);
                        while child.try_wait().ok().flatten().is_none() && Instant::now() < deadline {
                            std::thread::sleep(Duration::from_millis(30));
                        }
                        if child.try_wait().ok().flatten().is_some() {
                            guard = None;
                            if let Some(pg) = port_guard.as_ref() {
                                pg.set_engine_active(false);
                            }
                        }
                    }
                    modes = crate::mode_control::ModeController::default();
                    recursive_health.engine_changed();
                    value.running = false;
                    value.health = recursive_health.view.clone();
                    value.phase = "recovering".into();
                    repair.request();
                    repair.next = None;
                    write_current(paths, &mut value)?;
                }
                crate::ipc::Action::Restart => repair.request(),
                crate::ipc::Action::RefreshRoot => next_refresh = 0,
                _ => {}
            }
            let prefs = crate::preferences::load(paths)?;
            let manage = prefs.manage_system_dns && crate::preferences::managed(paths);
            if modes.trial_in_progress() {
                step_modes(paths, &mut modes, &mut recursive_health, &mut value, &prefs, manage, port);
                if modes.trial_in_progress() && !reconnecting && !engine_stopped {
                    // Optional statistics and ordinary health controls must
                    // not delay rollback of this short provisional path.
                    value.updated_at = now();
                    write_current(paths, &mut value)?;
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            }
            if filters.tick(paths, &prefs.filtering) { filter_updates.request(); }
            if filter_updates.due(Instant::now()) && value.running {
                value.updated_at = now();
                write_current(paths, &mut value)?;
                let updated = reload_policy(
                    paths,
                    port,
                    value.root_in_use.then_some(active.zone.as_path()),
                    &blocked,
                    doh_port,
                );
                value.updated_at = now();
                write_current(paths, &mut value)?;
                match updated {
                    Ok(()) => {
                        filter_updates.succeeded();
                        let _ = fs::remove_file(paths.state.join("filter-refresh-error.txt"));
                    }
                    Err(error) => {
                        filter_updates.failed(Instant::now());
                        let _ = atomic_write(&paths.state.join("filter-refresh-error.txt"), error.error().as_bytes());
                        if error.unconfirmed() {
                            repair.request();
                            value.running = false;
                            claim_ready = false;
                            recursive_health.engine_changed();
                            value.health = recursive_health.view.clone();
                            recovery_error(paths, &mut value, &mut repair, error.error());
                        }
                    }
                }
            }
            let logging = prefs.logging();
            for _ in 0..200 {
                let mut buf = [0u8; 4096];
                match events.recv(&mut buf) {
                    Ok(n) => {
                        if logging {
                            crate::activity::collect(&String::from_utf8_lossy(&buf[..n]));
                        }
                    }
                    Err(_) => break,
                }
            }
            if !logging && last_logging && Instant::now() >= next_logging_retry {
                readiness_heartbeat(paths);
                let disabled =
                    control(paths, &["set_option", "log-queries:", "no"]).and_then(|_| {
                        readiness_heartbeat(paths);
                        control(paths, &["set_option", "log-replies:", "no"])
                    });
                // Collection has already stopped above and query/reply lines
                // are never written to the persistent log by the guard. Keep
                // DNS alive if this optional control is temporarily busy.
                crate::activity::clear();
                match disabled {
                    Ok(_) => {
                        last_logging = false;
                        let _ = fs::remove_file(paths.state.join("logging-warning.txt"));
                    }
                    Err(error) => {
                        next_logging_retry = Instant::now() + Duration::from_secs(5);
                        let _ = atomic_write(
                            &paths.state.join("logging-warning.txt"),
                            error.as_bytes(),
                        );
                    }
                }
            }
            if logging {
                last_logging = true;
            }
            if time >= next_lan_check {
                next_lan_check = time + 10;
                let interfaces = crate::preferences::lan();
                let lan_changed = interfaces != last_lan;
                let net_changed = crate::preferences::current_network_id(&interfaces)
                    != crate::preferences::current_network_id(&last_lan);
                if (prefs.share_lan && lan_changed)
                    || (!prefs.forward_zones.is_empty() && net_changed)
                {
                    repair.request();
                }
                last_lan = interfaces;
            }
            // Switch before the deadline; a separate guard enforces the deadline
            // even if this controller is killed or hangs during the transition.
            if value.root_in_use && time + 5 >= active.meta.expires_at {
                // The guard stops Unbound after 15 s without a heartbeat; the
                // bounded chain below (checkconf 5 s, two controls 3 s each)
                // may exceed it on a loaded machine, so publish one first.
                value.updated_at = now();
                write_current(paths, &mut value)?;
                // An expired local root must never be kept as a rollback.
                // If all bounded attempts to remove it fail, the guard still
                // enforces its original expiry and the controller fails shut.
                // Only a removal Unbound shows done, whose validation alone
                // did not come in time, is ridden out like a repair.
                if let Err(error) = reload_root(paths, port, None, &blocked, doh_port) {
                    modes.ride_out(paths, manage, error)?;
                }
                value.root_in_use = false;
                value.phase = "recursive_remote_root".into();
                value.message =
                    "Copie locale expirée · récursion directe via les racines publiques".into();
            }
            // A completed download stays in the task while there is no
            // confirmed engine to reload. Consuming it here used to turn a
            // temporary relaunch failure into a fatal reload/rollback error.
            if let Some(update) = (!(repair.pending && !value.running))
                .then(|| root::Refresh::poll(&mut root_task)).flatten()
            {
                match update {
                    Ok(candidate) => {
                        let unchanged =
                            value.root_in_use && candidate.meta.sha256 == active.meta.sha256;
                        let promoted = root::promote(paths, candidate).and_then(|new| {
                            crate::service::publish_root(paths, &new.zone)?;
                            Ok(new)
                        });
                        match promoted {
                            Ok(new) => {
                                let switched = if unchanged {
                                    Ok(())
                                } else {
                                    reload_root(
                                        paths,
                                        port,
                                        Some((&new.zone, new.meta.serial)),
                                        &blocked,
                                        doh_port,
                                    )
                                };
                                if let Err(error) = switched {
                                    if matches!(&error, NotReady::Preparation(_))
                                        && (!value.root_in_use || now() + 5 < active.meta.expires_at)
                                    {
                                        // A refused preflight did not touch
                                        // Unbound. Rechecking the same helper
                                        // to "roll back" can fail too and used
                                        // to stop an otherwise working engine.
                                        if value.root_in_use { remember_root(paths, &active)?; }
                                        value.last_refresh_error = Some(error.into());
                                        next_refresh = now() + 30;
                                        continue;
                                    }
                                    let error = String::from(error);
                                    // Revert the config as well as the active auth
                                    // zone. A timed-out reload may already have
                                    // applied; do not claim the old serial until
                                    // Unbound confirms the rollback. Both copies
                                    // were verified; an expired one is never reused.
                                    let previous = (value.root_in_use
                                        && now() + 5 < active.meta.expires_at)
                                        .then_some((active.zone.as_path(), active.meta.serial));
                                    // Rolled back with the zone Unbound lists, but
                                    // not validated in time: claim no local root,
                                    // which a later refresh confirms again.
                                    value.root_in_use = match reload_root(paths, port, previous, &blocked, doh_port) {
                                        Ok(()) => previous.is_some(),
                                        Err(rollback) => {
                                            modes.ride_out(paths, manage, rollback)
                                                .map_err(|rollback| format!("Actualisation de la racine impossible : {error} · restauration impossible : {rollback}"))?;
                                            false
                                        }
                                    };
                                    if value.root_in_use {
                                        remember_root(paths, &active)?;
                                    }
                                    value.phase = if value.root_in_use {
                                        "recursive_local_root"
                                    } else {
                                        "recursive_remote_root"
                                    }
                                    .into();
                                    value.message = if value.root_in_use {
                                        "Résolveur actif · copie précédente de la racine conservée"
                                    } else {
                                        "Résolveur actif · récursion directe via les racines publiques"
                                    }.into();
                                    value.last_refresh_error = Some(error);
                                    next_refresh = now() + 30;
                                } else {
                                    active = new;
                                    value.root = Some(active.meta.clone());
                                    value.root_in_use = true;
                                    value.phase = "recursive_local_root".into();
                                    value.message =
                                        "Résolveur personnel actif · racine locale vérifiée".into();
                                    value.last_refresh_error = None;
                                    next_refresh = now() + active.meta.refresh_seconds as u64;
                                }
                            }
                            Err(error) => {
                                // Verification/storage trouble did not alter the
                                // running engine; retain the still-valid copy.
                                if value.root_in_use {
                                    remember_root(paths, &active)?;
                                }
                                value.last_refresh_error = Some(error);
                                next_refresh = now() + 30;
                            }
                        }
                    }
                    Err(error) => {
                        value.last_refresh_error = Some(error);
                        next_refresh = time + 300;
                    }
                }
            }
            crate::activity::prune();
            if value.running {
                if crate::filtering::take_expired_pause() {
                    for zone in crate::filtering::PAUSE_RPZ_ZONES {
                        let _ = control(paths, &["rpz_enable", zone]);
                    }
                }
                for expired in crate::dnssec_exceptions::take_expired() {
                    let fqdn = format!("{expired}.");
                    let _ = control(paths, &["insecure_remove", &fqdn]);
                    let _ = control(paths, &["flush_zone", &fqdn]);
                }
            }
            value.filters_paused_until = crate::filtering::paused_until();
            value.dnssec_exceptions = crate::dnssec_exceptions::list();
            if root_task.is_none() && time >= next_refresh {
                let task_paths = paths.clone();
                let previous = active.meta.clone();
                root_task = Some(root::Refresh::start(move || root::fetch(&task_paths, Some(&previous))));
            }
            if value.updated_at != time {
                value.updated_at = time;
                write_current(paths, &mut value)?;
            }
            let awaiting_engine = repair.pending && !value.running;
            if !awaiting_engine && last_health.elapsed() > Duration::from_secs(2) {
                // Statistics are optional telemetry, not a reason to restart DNS.
                if let Ok(stats) = control(paths, &["stats_noreset"]) {
                    recursive_health.observe_stats(&stats);
                    value.queries = statistic(&stats, "total.num.queries");
                    value.cache_hits = statistic(&stats, "total.num.cachehits");
                    value.doh_queries = statistic(&stats, "num.query.https");
                    value.resolver_metrics = Some(crate::ResolverMetrics::from_stats(&stats, now()));
                }
                last_health = Instant::now();
            }
            if !awaiting_engine && last_dns_health.elapsed() > Duration::from_secs(5) {
                if local_health(port).is_ok() {
                    dns_health_failures = 0;
                } else {
                    dns_health_failures += 1;
                }
                last_dns_health = Instant::now();
            }
            recursive_health.set_forwarding(
                prefs.relay.is_some() || crate::network_yield::mode() == crate::network_yield::Mode::Encrypted,
            );
            let recursion_failed = if awaiting_engine {
                false
            } else if recovery.offline() {
                recursive_health.wait_for_network();
                false
            } else { recursive_health.tick(paths, port) };
            value.health = recursive_health.view.clone();
            if !awaiting_engine && matches!(value.health.state.as_str(), "healthy" | "partial") {
                claim_ready = true;
            }
            if !awaiting_engine && !engine_stopped {
                step_modes(paths, &mut modes, &mut recursive_health, &mut value, &prefs, manage, port);
            }
            if manage {
                // Repairs and root reloads can hand the Mac to its network too.
                value.system_dns_changed = crate::network_yield::mode()
                    != crate::network_yield::Mode::Network
                    && crate::service::is_system(paths);
            }
            // Best effort, after a switch, a resume or a release: readers
            // regenerate the file anyway, so a failure only waits.
            if Instant::now() >= next_config_rewrite && rewrite_forward(paths).is_err() {
                next_config_rewrite = Instant::now() + Duration::from_secs(5);
            }
            if crate::mode_control::publish(paths, &mut value) {
                value.updated_at = now();
                write_current(paths, &mut value)?;
            }
            if reconnecting || recursion_failed || engine_stopped || dns_health_failures >= 3 {
                if !repair.pending {
                    crate::recovery_trace::record(paths, crate::recovery_trace::Event::RecoveryStarted {
                        network_or_resume: reconnecting,
                        route_changed,
                        recursion_unavailable: recursion_failed,
                        engine_stopped,
                        local_health_failures: dns_health_failures,
                    });
                }
                repair.request();
                // A newly available route or an explicit reconnect request
                // should not inherit a long wait from an earlier outage.
                // Merely observing the same dead engine keeps its backoff.
                if reconnecting { repair.next = None; }
            }
            if repair.due(Instant::now()) && !recovery.offline() {
                use crate::recovery_trace::{Outcome, Stage};
                // Keep answering throughout preparation. In particular a slow
                // checker is not evidence that the old resolver has failed.
                // The fallback policy is the same as before_restart(): its
                // selection must not be changed just to check a candidate.
                let forward = if crate::network_yield::mode() == crate::network_yield::Mode::Encrypted
                    && !value.root_in_use && crate::config::verifies_tls(paths).is_ok()
                {
                    crate::service::forwarding().or_else(|| crate::service::applied_upstream(paths))
                } else { None };
                value.phase = "recovering".into();
                value.message = "Préparation de la reconnexion automatique…".into();
                value.updated_at = now();
                write_current(paths, &mut value)?;
                let began = Instant::now();
                crate::recovery_trace::stage(paths, Stage::Config, Outcome::Started, Duration::ZERO);
                let prepared = prepare_config(
                    paths, port, value.root_in_use.then_some(active.zone.as_path()),
                    &blocked, doh_port, forward,
                );
                traced_stage(paths, Stage::Config, began, &prepared.as_ref().map(|_| ()).map_err(Clone::clone));
                let prepared = match prepared {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        recovery_error(paths, &mut value, &mut repair, &error);
                        continue;
                    }
                };
                if STOP.load(Ordering::Relaxed) || crate::ui_session::exiting()
                    || crate::service::is_system(paths) && !crate::ui_session::alive()
                {
                    // A preflight that completed after Quit cannot commit a
                    // policy or resurrect a resolver the owner just stopped.
                    drop(prepared);
                    break;
                }
                if let Err(error) = prepared.commit(paths) {
                    recovery_error(paths, &mut value, &mut repair, &error);
                    continue;
                }
                if prefs.relay.is_none() { modes.before_restart(paths, value.root_in_use); }
                // A cancelled provisional direct trial can have restored its
                // recorded forward during before_restart. It only changes a
                // validated, fixed-format section of the checked candidate.
                if let Err(error) = rewrite_forward(paths) {
                    recovery_error(paths, &mut value, &mut repair, &error);
                    continue;
                }
                value.running = false;
                claim_ready = false;
                recursive_health.engine_changed();
                value.health = recursive_health.view.clone();
                value.message = "Résolution indisponible · reconnexion automatique…".into();
                value.updated_at = now();
                write_current(paths, &mut value)?;
                // Keep the controller and UI session. A live local response is
                // insufficient when all uncached recursion has stopped working.
                let began = Instant::now();
                crate::recovery_trace::stage(paths, Stage::Stop, Outcome::Started, Duration::ZERO);
                let _ = control(paths, &["stop"]);
                let mut stopped = Ok(());
                if let Some(child) = guard.as_mut() {
                    // A reaped guard's numeric PID may already be reused.
                    // Only signal the child while it is still ours and alive.
                    if child.try_wait().map_err(|e| e.to_string())?.is_none() {
                        unsafe {
                            libc::kill(child.id() as i32, libc::SIGTERM);
                        }
                    }
                    let deadline = Instant::now() + Duration::from_secs(3);
                    while child.try_wait().ok().flatten().is_none() && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(30));
                    }
                    if child.try_wait().ok().flatten().is_none() {
                        stopped = Err("La garde du moteur ne s’est pas arrêtée.".into());
                    }
                }
                traced_stage(paths, Stage::Stop, began, &stopped);
                if let Err(error) = stopped {
                    recovery_error(paths, &mut value, &mut repair, &error);
                    continue;
                }
                guard = None;
                if let Some(pg) = port_guard.as_ref() {
                    pg.set_engine_active(false);
                }
                if STOP.load(Ordering::Relaxed) || crate::ui_session::exiting()
                    || crate::service::is_system(paths) && !crate::ui_session::alive()
                { break; }
                value.updated_at = now();
                write_current(paths, &mut value)?;
                if prefs.relay.is_some() && manage {
                    if let Err(error) = crate::service::claim_relay(paths) {
                        recovery_error(paths, &mut value, &mut repair, &error);
                        continue;
                    }
                    value.system_dns_changed = crate::service::is_system(paths);
                }
                let began = Instant::now();
                crate::recovery_trace::stage(paths, Stage::Launch, Outcome::Started, Duration::ZERO);
                if let Some(pg) = port_guard.as_ref() {
                    pg.set_engine_active(true);
                }
                let launched = launch_guard(paths, port, port_guard.as_ref());
                traced_stage(paths, Stage::Launch, began, &launched.as_ref().map(|_| ()).map_err(Clone::clone));
                match launched {
                    Ok(child) => {
                        guard = child;
                        engine_launched(paths, &mut value);
                    },
                    Err(error) => {
                        if let Some(pg) = port_guard.as_ref() {
                            pg.set_engine_active(false);
                        }
                        recovery_error(paths, &mut value, &mut repair, &error);
                        continue;
                    }
                }
                value.updated_at = now();
                write_current(paths, &mut value)?;
                let began = Instant::now();
                crate::recovery_trace::stage(paths, Stage::Readiness, Outcome::Started, Duration::ZERO);
                let readiness = if value.root_in_use {
                    ready(paths, port, active.meta.serial)
                } else {
                    ready_remote(paths, port)
                };
                traced_stage(paths, Stage::Readiness, began, &readiness.as_ref().map(|_| ()).map_err(|error| format!("{error:?}")));
                // Security failures still fail shut. An unavailable control
                // listing, however, is retried by this same controller: launchd
                // is not asked to throw away the UI session and start over.
                if matches!(&readiness, Err(NotReady::Clock | NotReady::Forwarder)) {
                    return Err(readiness.unwrap_err().into());
                }
                let validated_ready = readiness.is_ok();
                let note = match if prefs.relay.is_some() {
                    relay_readiness(paths, manage, readiness)
                } else {
                    modes.after_restart(paths, manage, readiness)
                } {
                    Ok(note) => note,
                    Err(error) => {
                        recovery_error(paths, &mut value, &mut repair, &error);
                        continue;
                    }
                };
                repair.succeeded();
                claim_ready = validated_ready;
                applied_zones = prefs.zones.clone();
                recursive_health.engine_changed();
                dns_health_failures = 0;
                value.running = true;
                value.phase = if value.root_in_use {
                    "recursive_local_root"
                } else {
                    "recursive_remote_root"
                }
                .into();
                value.message = match note {
                    Some(note) => format!("Résolveur local reconnecté · {note}"),
                    None => "Résolveur local reconnecté".into(),
                };
                value.updated_at = now();
                write_current(paths, &mut value)?;
            }
            if manage && value.running && claim_ready && crate::service::claim_requested(paths)
                && Instant::now() >= next_claim_retry
            {
                // An explicit Start received during a failed relaunch waits
                // here for a validated engine. A temporarily locked network
                // preference does not throw that working engine away either.
                readiness_heartbeat(paths);
                match crate::service::claim_started(paths) {
                    Ok(()) => {
                        value.system_dns_changed = crate::network_yield::mode()
                            != crate::network_yield::Mode::Network && crate::service::is_system(paths);
                    }
                    Err(error) => {
                        next_claim_retry = Instant::now() + Duration::from_secs(5);
                        value.message = format!("Le moteur répond · application des DNS différée : {error}");
                    }
                }
                value.updated_at = now();
                write_current(paths, &mut value)?;
            }
            if doh_port.is_some() && time >= next_certificate_check {
                value.certificate_warning = if crate::tls::valid_for_week(paths) {
                    None
                } else {
                    Some("Le certificat DoH arrive à échéance ou sa clé est invalide : actualise l’installation et la confiance locale.".into())
                };
                next_certificate_check = time + 3600;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    })();
    crate::recovery_trace::controller_exit(paths, result.is_err());
    let _ = control(paths, &["stop"]);
    // Activity lives only while the engine runs, as on Windows and Linux.
    crate::activity::clear();
    if let Some(ref mut child) = guard {
        if child.try_wait().ok().flatten().is_none() {
            unsafe {
                libc::kill(child.id() as i32, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while child.try_wait().ok().flatten().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        if child.try_wait().ok().flatten().is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    if let Some(pg) = port_guard.as_ref() {
        pg.set_engine_active(false);
    }
    value.running = false;
    value.root_in_use = false;
    // A network DNS handed back stays in place: nothing answers on localhost.
    // Its marker survives for a restart; a stop has already removed it.
    crate::network_yield::set_mode(crate::network_yield::Mode::Direct);
    crate::service::clear_forwarding();
    value.network_dns_yielded = false;
    value.resolution_mode = crate::network_yield::Mode::Direct.as_str().into();
    value.fallback_label = None;
    value.fallback_state = None;
    value.fallback_retry_after_seconds = None;
    value.updated_at = now();
    value.phase = if result.is_ok() { "stopped" } else { "error" }.into();
    value.message = result.as_ref().err().cloned().unwrap_or_else(|| {
        if crate::service::is_system(paths) {
            "DNS personnel en pause".into()
        } else {
            "Prototype arrêté. Les réglages DNS système n’ont pas été modifiés.".into()
        }
    });
    let _ = write_status(paths, &value);
    crate::service::close_control(paths);
    let _ = fs::remove_file(event_path);
    result
}

pub fn interrupted_requested() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// Direct root recursion takes over system DNS only once it validates the
/// root servers' answers itself. Without a network, or with a clock DNSSEC
/// rejects, it would answer SERVFAIL to every name, NTP servers included,
/// and the clock could never be corrected.
fn ready_remote(paths: &Paths, port: u16) -> std::result::Result<(), NotReady> {
    ready_checked(paths, port, None)
}

fn local_health(port: u16) -> Result<()> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    socket
        .connect((std::net::Ipv4Addr::LOCALHOST, port))
        .map_err(|e| e.to_string())?;
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|e| e.to_string())?;
    socket
        .set_write_timeout(Some(Duration::from_millis(500)))
        .map_err(|e| e.to_string())?;
    let query = dns_query("dns-personnel.test", "A")?;
    socket.send(&query).map_err(|e| e.to_string())?;
    let mut response = [0u8; 512];
    let size = socket.recv(&mut response).map_err(|e| e.to_string())?;
    if size < 16
        || response[..2] != query[..2]
        || response[2] & 0x80 == 0
        || response[3] & 15 != 0
        || !response[..size].ends_with(&[127, 0, 0, 53])
    {
        return Err("Réponse au contrôle local invalide.".into());
    }
    Ok(())
}

fn statistic(text: &str, name: &str) -> u64 {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| *k == name)
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0)
}

fn changed_private_zones(
    old: &[crate::preferences::Zone],
    new: &[crate::preferences::Zone],
) -> std::collections::BTreeSet<String> {
    old.iter()
        .filter(|zone| !new.contains(zone))
        .chain(new.iter().filter(|zone| !old.contains(zone)))
        .map(|zone| format!("{}.", zone.suffix))
        .collect()
}

pub fn dns_query(name: &str, kind: &str) -> Result<Vec<u8>> {
    let qtype: u16 = match kind {
        "A" => 1,
        "AAAA" => 28,
        "DNSKEY" => 48,
        "SOA" => 6,
        "HTTPS" => 65,
        _ => return Err("Type DNS non supporté.".into()),
    };
    let mut out = vec![0x44, 0x50, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 0];
    if name != "." {
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            {
                return Err("Nom DNS invalide.".into());
            }
            out.push(label.len() as u8);
            out.extend(label.as_bytes());
        }
    }
    out.push(0);
    out.extend(qtype.to_be_bytes());
    out.extend([0, 1]);
    if out.len() > 271 {
        return Err("Nom DNS trop long.".into());
    }
    Ok(out)
}

/// The same question with EDNS0 and the DO bit: DNSSEC records and the
/// extended error that explains a refused validation.
pub fn dns_query_validated(name: &str, kind: &str) -> Result<Vec<u8>> {
    let mut out = dns_query(name, kind)?;
    out[11] = 1;
    out.extend([0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
    Ok(out)
}

/// Checking disabled: what the servers publish, signatures included,
/// returned without validation.
pub fn dns_query_checking_disabled(name: &str, kind: &str) -> Result<Vec<u8>> {
    let mut out = dns_query_validated(name, kind)?;
    out[3] |= 0x10;
    Ok(out)
}

pub fn probe_doh(
    paths: &Paths,
    port: u16,
    name: &str,
    kind: &str,
    ca: &std::path::Path,
) -> Result<String> {
    let request = dns_query(name, kind)?;
    let prefix = paths.state.join(format!("doh-test-{}", std::process::id()));
    let input = prefix.with_extension("query");
    let output = prefix.with_extension("reply");
    let headers = prefix.with_extension("headers");
    let result = (|| {
        atomic_write(&input, &request)?;
        let http = capture(
            Command::new("/usr/bin/curl")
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
                .arg(ca)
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
        if http.trim() != "200 2" {
            return Err(format!("Réponse DoH HTTP/2 inattendue : {http}"));
        }
        let content = String::from_utf8_lossy(&read_bounded(&headers, 8192)?).to_ascii_lowercase();
        if !content
            .lines()
            .any(|l| l.starts_with("content-type:") && l.contains("application/dns-message"))
        {
            return Err("Type de contenu DoH invalide.".into());
        }
        let bytes = read_bounded(&output, 65535)?;
        if bytes.len() < 12 || bytes[..2] != request[..2] || bytes[2] & 0x80 == 0 {
            return Err("Message DNS DoH invalide.".into());
        }
        let rcode = bytes[3] & 15;
        let ad = bytes[3] & 0x20 != 0;
        if rcode != 0 {
            return Err(format!(
                "DoH HTTP/2 reçu, mais réponse DNS en erreur : RCODE {rcode}"
            ));
        }
        Ok(format!("DoH local confirmé : https://127.0.0.1:{port}/dns-query\nTLS vérifié avec l’autorité locale · HTTP/2 · application/dns-message\nNom : {name} · type : {kind} · NOERROR · DNSSEC AD : {ad}\nRéponse DNS : {} octets", bytes.len()))
    })();
    for file in [input, output, headers] {
        let _ = fs::remove_file(file);
    }
    result
}

#[cfg(test)]
mod extra_tests {
    use super::*;
    use crate::network_yield::Mode;
    #[test]
    fn an_unavailable_relay_does_not_keep_the_network_dns() {
        let _serial = crate::test_engine::exclusive();
        let engine = crate::test_engine::Engine::new("strict-relay-claim");
        crate::network_yield::set_mode(Mode::Network);
        fs::write(engine.file(crate::service::YIELDED), b"1\n").unwrap();
        fs::write(engine.file("claim-on-start"), b"1\n").unwrap();
        let note = relay_readiness(&engine.paths, true, Err(NotReady::Unconfirmed("relay offline".into()))).unwrap();
        assert!(note.is_some());
        assert_eq!(crate::network_yield::mode(), Mode::Direct);
        assert!(!engine.file(crate::service::YIELDED).exists());
        assert!(!crate::service::claim_requested(&engine.paths));
    }
    #[test]
    fn relay_never_expects_the_previous_encrypted_forward() {
        let _serial = crate::test_engine::exclusive();
        let engine = crate::test_engine::Engine::new("relay-forward");
        crate::network_yield::set_mode(Mode::Direct);
        crate::service::clear_forwarding();
        let upstream = crate::test_engine::quad9();
        crate::service::switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&upstream)).unwrap();
        assert_eq!(expected_forward(&engine.paths), Some(upstream.clone()));
        let prefs = crate::preferences::Preferences {
            relay: Some(crate::relay::Selection::Custom { url: "https://198.41.0.4".into(), bootstrap_ip: None }),
            encrypted_fallback: Some(upstream),
            encrypted_fallback_always: true,
            ..Default::default()
        };
        crate::preferences::save(&engine.paths, prefs).unwrap();
        assert_eq!(expected_forward(&engine.paths), None);
        crate::service::clear_forwarding();
        crate::network_yield::set_mode(Mode::Direct);
    }
    #[test]
    fn a_manual_forward_cannot_publish_health_from_the_previous_direct_path() {
        let _serial = crate::test_engine::exclusive();
        let engine = crate::test_engine::Engine::new("forced-fresh-health");
        let preferences = crate::preferences::Preferences {
            encrypted_fallback: Some(crate::test_engine::quad9()),
            encrypted_fallback_always: true, ..Default::default()
        };
        crate::preferences::save(&engine.paths, preferences.clone()).unwrap();
        let mut modes = crate::mode_control::ModeController::default();
        let mut health = crate::health::Monitor::default();
        health.view.state = "healthy".into();
        health.view.last_error = Some("previous diagnostic retained".into());
        let mut status = crate::status(&engine.paths).unwrap();
        status.health = health.view.clone();
        assert!(step_modes(&engine.paths, &mut modes, &mut health, &mut status, &preferences, true, 0));
        assert_eq!(crate::network_yield::mode(), Mode::Encrypted);
        assert_eq!(status.health.state, "recovering");
        assert_eq!(status.health.last_error.as_deref(), Some("previous diagnostic retained"));
        assert_eq!(status.fallback_state.as_deref(), Some("forced_checking"));
        assert_eq!(status.health.failures, 0);
    }
    #[test]
    fn a_restarted_engine_has_a_new_identity_even_with_the_same_controller() {
        let engine = crate::test_engine::Engine::new("engine-generation");
        let mut value = crate::status(&engine.paths).unwrap();
        value.controller_pid = 1234;
        value.resolver_metrics = Some(crate::ResolverMetrics::from_stats("total.num.queries=19", 1));
        engine_launched(&engine.paths, &mut value);
        let first = value.engine_generation;
        assert_eq!(value.controller_pid, 1234);
        assert!(first > 0);
        assert!(value.resolver_metrics.is_none());
        engine_launched(&engine.paths, &mut value);
        let second = value.engine_generation;
        assert_eq!(value.controller_pid, 1234);
        assert!(second > first);
        let mut fresh_status = crate::status(&engine.paths).unwrap();
        fresh_status.controller_pid = 1234;
        engine_launched(&engine.paths, &mut fresh_status);
        assert!(fresh_status.engine_generation > second, "pause/start under one manager never reuses the old identity");
        let rows = crate::recovery_trace::snapshot(&engine.paths);
        assert_eq!(rows.len(), 3);
        assert!(matches!(rows[1].event, crate::recovery_trace::Event::EngineLaunched { controller_pid:1234, generation } if generation == second));
    }
    #[test]
    fn stopped_and_repaired_engines_never_republish_old_metrics() {
        let _serial = crate::test_engine::exclusive();
        let state = std::env::temp_dir().join(format!("kd-metrics-stop-{}", std::process::id()));
        std::fs::create_dir_all(&state).unwrap();
        let paths = Paths { project:"/missing-test-project".into(), state:state.clone() };
        let mut status = crate::status(&paths).unwrap();
        status.resolver_metrics = Some(crate::ResolverMetrics::from_stats("total.num.queries=17", 100));
        write_status(&paths, &status).unwrap();
        let serialized: serde_json::Value = serde_json::from_slice(&std::fs::read(state.join("status.json")).unwrap()).unwrap();
        assert!(serialized["resolver_metrics"].is_null(), "paused-manager publication must clear it too");
        write_current(&paths, &mut status).unwrap();
        assert!(status.resolver_metrics.is_none(), "repair must clear memory before the new engine starts");
        status.running = true;
        write_current(&paths, &mut status).unwrap();
        let serialized: serde_json::Value = serde_json::from_slice(&std::fs::read(state.join("status.json")).unwrap()).unwrap();
        assert!(serialized["resolver_metrics"].is_null(), "a restart awaits its own next sample");
        std::fs::remove_dir_all(state).unwrap();
    }
    #[test]
    fn failed_repairs_keep_their_intention_without_hammering_helpers() {
        let mut repair = EngineRecovery::default();
        let now = Instant::now();
        assert!(!repair.due(now));
        repair.request();
        assert!(repair.due(now));
        for delay in [5, 10, 30, 60, 60] {
            repair.failed(now);
            repair.request(); // A still-dead guard must not erase the backoff.
            assert!(!repair.due(now + Duration::from_secs(delay - 1)));
            assert!(repair.due(now + Duration::from_secs(delay)));
        }
        repair.succeeded();
        assert!(!repair.due(now + Duration::from_secs(600)));
        repair.request();
        assert!(repair.due(now));
    }

    #[test]
    fn a_refused_candidate_never_replaces_the_running_configuration() {
        let _shared = crate::test_engine::exclusive();
        let mut engine = crate::test_engine::Engine::new("candidate-refused");
        let project = engine.paths.state.join("candidate-project");
        fs::create_dir_all(project.join(".runtime/unbound/sbin")).unwrap();
        engine.paths.project = project;
        fs::write(engine.paths.checker(), b"#!/bin/sh\necho rejected\nexit 1\n").unwrap();
        fs::set_permissions(engine.paths.checker(), fs::Permissions::from_mode(0o755)).unwrap();
        let previous = fs::read(engine.paths.config()).unwrap();
        let old_forward = FILE_FORWARD.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert!(prepare_config(&engine.paths, 15353, None, &[], None, None).is_err());
        assert_eq!(fs::read(engine.paths.config()).unwrap(), previous);
        assert_eq!(*FILE_FORWARD.lock().unwrap_or_else(|e| e.into_inner()), old_forward);
    }

    #[test]
    fn an_unconfirmed_reload_can_restore_its_published_candidate() {
        let _shared = crate::test_engine::exclusive();
        let mut engine = crate::test_engine::Engine::new("candidate-rollback");
        let project = engine.paths.state.join("candidate-project");
        fs::create_dir_all(project.join(".runtime/unbound/sbin")).unwrap();
        engine.paths.project = project;
        fs::write(engine.paths.checker(), b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(engine.paths.checker(), fs::Permissions::from_mode(0o755)).unwrap();
        let previous = fs::read(engine.paths.config()).unwrap();
        let old_forward = FILE_FORWARD.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut prepared = prepare_config(&engine.paths, 15353, None, &[], None, None).unwrap();
        assert_eq!(fs::read(engine.paths.config()).unwrap(), previous);
        prepared.publish(&engine.paths).unwrap();
        assert_ne!(fs::read(engine.paths.config()).unwrap(), previous);
        // Unbound runs as this account here: no other may read either file.
        for file in [
            engine.paths.config(),
            engine.paths.state.join("unbound-check.conf"),
        ] {
            assert_eq!(
                fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        prepared.restore().unwrap();
        assert_eq!(fs::read(engine.paths.config()).unwrap(), previous);
        assert_eq!(*FILE_FORWARD.lock().unwrap_or_else(|e| e.into_inner()), old_forward);
    }
    #[test]
    fn under_the_system_service_only_the_engine_group_reads_the_configuration() {
        use std::os::unix::fs::MetadataExt;
        let _shared = crate::test_engine::exclusive();
        let mut engine = crate::test_engine::Engine::new("engine-group");
        let group = crate::test_engine_group(&engine.paths.state);
        let access = |file: &std::path::Path| {
            let metadata = fs::metadata(file).unwrap();
            (metadata.gid(), metadata.mode() & 0o777)
        };
        let config = engine.paths.config();
        // A switch rewrites the forward of the file in place.
        let text = crate::config::render(&engine.paths, 15353, None, false, "user", None).unwrap();
        fs::write(&config, &text).unwrap();
        *FILE_FORWARD.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let quad9 = crate::test_engine::quad9();
        crate::service::switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9))
            .unwrap();
        assert!(crate::as_system_engine(group, || rewrite_forward(&engine.paths)).unwrap());
        assert_eq!(access(&config), (group, 0o640));
        crate::service::switch_mode(&engine.paths, Mode::Encrypted, Mode::Direct, None).unwrap();
        assert!(crate::as_system_engine(group, || rewrite_forward(&engine.paths)).unwrap());
        // A candidate is checked, published, then restored.
        let project = engine.paths.state.join("candidate-project");
        fs::create_dir_all(project.join(".runtime/unbound/sbin")).unwrap();
        engine.paths.project = project;
        fs::write(engine.paths.checker(), b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(engine.paths.checker(), fs::Permissions::from_mode(0o755)).unwrap();
        let checked = engine.paths.state.join("unbound-check.conf");
        crate::as_system_engine(group, || {
            let mut prepared = prepare_config(&engine.paths, 15353, None, &[], None, None).unwrap();
            assert_eq!(access(&checked), (group, 0o640));
            prepared.publish(&engine.paths).unwrap();
            assert_eq!(access(&config), (group, 0o640));
            prepared.restore().unwrap();
        });
        assert_eq!(access(&config), (group, 0o640));
        assert_eq!(fs::read_to_string(&config).unwrap(), text);
    }
    #[test]
    fn doh_wire_query_is_bounded_and_not_a_url() {
        assert_eq!(dns_query(".", "DNSKEY").unwrap().len(), 17);
        assert!(dns_query("https://example.org/", "A").is_err());
        assert!(dns_query("a..example", "A").is_err());
        assert!(dns_query(&"a".repeat(64), "A").is_err());
        assert!(dns_query("example.org", "AXFR").is_err());
    }
    #[test]
    fn private_changes_invalidate_only_changed_suffixes() {
        use crate::preferences::{Record, Zone};
        let zone = |suffix: &str, ip: &str| Zone {
            suffix: suffix.into(),
            records: vec![Record {
                host: "nas".into(),
                ip: ip.parse().unwrap(),
            }],
        };
        let old = vec![
            zone("private-test", "192.168.1.10"),
            zone("unchanged", "192.168.1.20"),
        ];
        let new = vec![
            zone("private-test", "192.168.1.11"),
            old[1].clone(),
            zone("new", "192.168.1.30"),
        ];
        assert_eq!(
            changed_private_zones(&old, &new),
            ["new.".into(), "private-test.".into()].into()
        );
        assert_eq!(
            changed_private_zones(&new, &old),
            ["new.".into(), "private-test.".into()].into()
        );
        assert!(changed_private_zones(&old, &old).is_empty());
    }
    #[test]
    fn timing_does_not_turn_missing_or_failed_response_into_zero_ms() {
        assert_eq!(query_time_ms(";; Query time: 0 msec\n"), Some(0));
        assert_eq!(query_time_ms(";; Query time: 521 msec\n"), Some(521));
        assert_eq!(query_time_ms(";; connection timed out"), None);
    }
    #[test]
    fn a_forwarding_configuration_says_so_and_comes_back_intact() {
        let paths = Paths { project: "/test".into(), state: "/private/tmp/dns-test".into() };
        let text = crate::config::render(&paths, 15353, None, false, "user", None).unwrap();
        let quad9 = crate::encrypted_fallback::presets().remove(0);
        let forwarding = with_forward(text.clone(), &quad9);
        assert!(!forwarding.contains("no forward-zone"));
        assert!(forwarding.starts_with(FORWARD_HEADER));
        assert!(forwarding.contains("Private zones and\n# local data are answered here and never forwarded."));
        assert!(forwarding.ends_with(&format!("{FORWARD_MARK}dns10.quad9.net\n{}", quad9.config_block())));
        assert_eq!(without_forward(forwarding.clone()), text);
        assert_eq!(without_forward(text.clone()), text);
        // Another resolver replaces the section, never stacks a second one.
        let cloudflare = crate::encrypted_fallback::presets().remove(2);
        let replaced = with_forward(without_forward(forwarding), &cloudflare);
        assert_eq!(replaced, with_forward(text, &cloudflare));
        assert_eq!(replaced.matches("forward-zone:").count(), 1);
    }
    /// Answers the engine's local check as Unbound's local data does, and
    /// records whether anything else was asked.
    fn local_answers() -> (u16, std::sync::Arc<AtomicBool>) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let port = socket.local_addr().unwrap().port();
        let other = std::sync::Arc::new(AtomicBool::new(false));
        let asked = other.clone();
        let local = dns_query("dns-personnel.test", "A").unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 512];
            while let Ok((size, peer)) = socket.recv_from(&mut buffer) {
                if buffer[..size] != local[..] {
                    asked.store(true, Ordering::Relaxed);
                    continue;
                }
                let mut reply = local.clone();
                reply[2] |= 0x80;
                reply[7] = 1;
                reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 53]);
                let _ = socket.send_to(&reply, peer);
            }
        });
        (port, other)
    }

    #[test]
    fn forwarding_readiness_checks_the_engine_never_the_resolver() {
        let _shared = crate::test_engine::exclusive();
        let engine = crate::test_engine::Engine::new("ready");
        let quad9 = crate::test_engine::quad9();
        let (port, asked) = local_answers();
        let wait = Duration::from_secs(1);
        crate::service::switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9)).unwrap();
        assert_eq!(ready_within(&engine.paths, port, None, wait), Ok(()));
        fs::write(engine.file("zones"), ".\tserial 2026102800\n").unwrap();
        assert_eq!(ready_within(&engine.paths, port, Some(2026102800), wait), Ok(()));
        assert!(!asked.load(Ordering::Relaxed), "no root DNSKEY through the resolver");
        // A root still loaded where none should be, or zones Unbound does
        // not list, fail shut.
        assert!(matches!(ready_within(&engine.paths, port, None, wait), Err(NotReady::Failed(_))));
        fs::remove_file(engine.file("zones")).unwrap();
        engine.fail("list_auth_zones", true);
        assert!(matches!(ready_within(&engine.paths, port, None, wait), Err(NotReady::Failed(_))));
        engine.fail("list_auth_zones", false);
        // The zones as configured, but no local answer: a network can cause it.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let unanswered = silent.local_addr().unwrap().port();
        assert!(matches!(ready_within(&engine.paths, unanswered, None, wait), Err(NotReady::Unconfirmed(_))));
        // A forward other than the one applied.
        fs::write(engine.file("forward"), ". IN forward 192.0.2.1\n").unwrap();
        assert_eq!(ready_within(&engine.paths, port, None, wait), Err(NotReady::Forwarder));
    }

    #[test]
    fn the_configuration_file_follows_the_forward_unbound_applied() {
        let _shared = crate::test_engine::exclusive();
        let engine = crate::test_engine::Engine::new("rewrite");
        let quad9 = crate::test_engine::quad9();
        let text = crate::config::render(&engine.paths, 15353, None, false, "user", None).unwrap();
        fs::write(engine.paths.config(), &text).unwrap();
        *FILE_FORWARD.lock().unwrap() = None;
        assert!(!rewrite_forward(&engine.paths).unwrap(), "direct, as the file says");
        crate::service::switch_mode(&engine.paths, Mode::Direct, Mode::Encrypted, Some(&quad9)).unwrap();
        assert!(rewrite_forward(&engine.paths).unwrap());
        assert_eq!(fs::read_to_string(engine.paths.config()).unwrap(), with_forward(text.clone(), &quad9));
        assert!(!rewrite_forward(&engine.paths).unwrap());
        crate::service::switch_mode(&engine.paths, Mode::Encrypted, Mode::Direct, None).unwrap();
        assert!(rewrite_forward(&engine.paths).unwrap());
        assert_eq!(fs::read_to_string(engine.paths.config()).unwrap(), text);
    }

    #[test]
    fn readiness_accepts_exactly_the_forward_the_mode_shows() {
        let quad9 = crate::encrypted_fallback::presets().remove(0);
        // As Unbound 1.26.3 lists it: forward_add reverses the order.
        for listing in [". IN forward 149.112.112.10 9.9.9.10\n", ". IN forward 9.9.9.10 149.112.112.10\n"] {
            assert!(forwards_match(listing, Some(&quad9)));
            assert!(!forwards_match(listing, None), "direct and network modes have no forward");
        }
        assert!(forwards_match("", None));
        assert!(forwards_match("\n", None));
        for listing in [
            "",
            ". IN forward 9.9.9.10\n",
            ". IN forward 9.9.9.10 149.112.112.10 1.1.1.1\n",
            ". IN forward +i 9.9.9.10 149.112.112.10\n",
            ". IN stub 9.9.9.10 149.112.112.10\n",
            ". IN forward 9.9.9.10 149.112.112.10\nexample.com. IN forward 192.0.2.1\n",
            "example.com. IN forward 9.9.9.10 149.112.112.10\n",
            ". IN forward 9.9.9.10 not-an-address\n",
        ] {
            assert!(!forwards_match(listing, Some(&quad9)), "{listing:?}");
        }
        let personal = crate::encrypted_fallback::Upstream {
            addresses: vec!["2001:db8::10".parse().unwrap(), "192.0.2.10".parse().unwrap()],
            ..quad9
        };
        assert!(forwards_match(". IN forward 192.0.2.10 2001:db8::10\n", Some(&personal)));
        assert!(forwards_match(". IN forward ::ffff:192.0.2.10 2001:db8::10\n", Some(&personal)));
    }
    #[test]
    fn readiness_checks_the_root_serial_and_confirms_remote_mode_removed_it() {
        assert!(root_configuration_matches(
            ".\tserial 2026102800\n",
            Some(2026102800)
        ));
        assert!(!root_configuration_matches(
            ".\tserial 20261028001\n",
            Some(2026102800)
        ));
        assert!(!root_configuration_matches(
            "rpz.\tserial 2026102800\n",
            Some(2026102800)
        ));
        assert!(!root_configuration_matches(
            ".\texpired\n",
            Some(2026102800)
        ));
        assert!(root_configuration_matches(
            ".\tserial 2026102800\nrpz.\texpired\n",
            Some(2026102800)
        ));
        assert!(!root_configuration_matches(".\tserial 2026102800\n", None));
        assert!(root_configuration_matches("rpz.\tserial 1\n", None));
        assert!(root_configuration_matches("", None));
    }
}
