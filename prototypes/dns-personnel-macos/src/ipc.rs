use crate::{activity, preferences, runtime, Paths, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Inspect,
    /// Fixed, redacted diagnostics. No helper is spawned and no policy is
    /// compiled or changed, including while the service is paused.
    DiagnosticSnapshot {},
    Start,
    Stop,
    Attach {
        pid: u32,
        #[serde(default)]
        start_enabled: Option<bool>,
    },
    Shutdown,
    ClearActivity,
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
    CheckFilter {
        domain: String,
    },
    Configure {
        preferences: preferences::Preferences,
        #[serde(default)]
        authorization: Option<String>,
    },
}
#[derive(PartialEq, Eq)]
pub enum Action {
    None,
    Start,
    Stop,
    Restart,
    RestartTransport,
    RefreshRoot,
}
pub fn snapshot(paths: &Paths) -> Result<serde_json::Value> {
    let lan = preferences::lan();
    let current_network_id = preferences::current_network_id(&lan);
    Ok(
        serde_json::json!({"preferences":preferences::load(paths)?,"lan":lan,"current_network_id":current_network_id,"activity":activity::list(),"filtering":crate::filtering::snapshot(),"dnssec_exceptions":crate::dnssec_exceptions::list(),"fallback_presets":crate::encrypted_fallback::presets(),"relay_official_available":crate::relay::official_available()}),
    )
}
fn diagnostic_snapshot(paths: &Paths, active: bool) -> Result<serde_json::Value> {
    let preferences = preferences::load(paths)?.validate_syntax()?;
    let status = crate::read_bounded(&paths.state.join("status.json"), 64 * 1024).ok()
        .and_then(|bytes| serde_json::from_slice::<crate::Status>(&bytes).ok());
    // `active` distinguishes a running controller from its paused manager.
    // During an engine repair that same controller can still accept IPC;
    // do not describe a remembered policy as currently serving requests.
    let active = active && status.as_ref().is_some_and(|status| status.running
        && status.controller_pid == std::process::id()
        && crate::now().saturating_sub(status.updated_at) <= 20);
    let selected = preferences.encrypted_fallback.as_ref().map(|chosen|
        serde_json::json!({"label":chosen.label,"tls_name":chosen.tls_name,"port":chosen.port}));
    let policy = if active && crate::filtering::signature().is_some() {
        let decision = crate::filtering::check("korben.info")?;
        // A list's name can be personal too. Only the outcome is needed here.
        serde_json::json!({"domain":"korben.info","blocked":decision.blocked,"reason":decision.reason})
    } else {
        serde_json::json!({"domain":"korben.info","unavailable":if active { "POLICY_UNKNOWN" } else { "SERVICE_INACTIVE" }})
    };
    let metrics = status.filter(|_| active).and_then(|status| status.resolver_metrics);
    Ok(serde_json::json!({"sampled_at":crate::now(),"active":active,
        "preferences":{"enabled":preferences.enabled,"manage_system_dns":preferences.manage_system_dns,
            "share_lan":preferences.share_lan,"filtering_enabled":preferences.filtering.enabled,
            "encrypted_fallback_always":preferences.encrypted_fallback_always,
            "filter_sources":preferences.filtering.sources.len(),
            "enabled_filter_sources":preferences.filtering.sources.iter().filter(|source| source.enabled).count(),
            "selected_fallback":selected},"filter_decision":policy,"resolver_metrics":metrics}))
}
pub fn client(paths: &Paths, request: &Request) -> Result<serde_json::Value> {
    if crate::service::is_system(paths) {
        return Err("Le contrôle système nécessite l’application signée.".into());
    }
    let mut s = UnixStream::connect(paths.socket()).map_err(|_| {
        "Le service ne répond pas. Active-le ou répare son installation.".to_owned()
    })?;
    s.set_read_timeout(Some(Duration::from_secs(
        if matches!(request, Request::Configure { .. }) {
            20
        } else {
            5
        },
    )))
    .map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    s.write_all(&serde_json::to_vec(request).map_err(|e| e.to_string())?)
        .map_err(control_error)?;
    s.shutdown(Shutdown::Write).map_err(|e| e.to_string())?;
    let mut data = Vec::new();
    s.take(262145)
        .read_to_end(&mut data)
        .map_err(control_error)?;
    if data.len() > 262144 {
        return Err("Réponse de contrôle trop grande.".into());
    }
    let value: serde_json::Value = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
    if let Some(error) = value.get("error").and_then(|e| e.as_str()) {
        return Err(error.into());
    }
    Ok(value)
}
fn control_error(error: std::io::Error) -> String {
    if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) {
        "Le service DNS est occupé ou ne répond pas encore. Nouvelle vérification automatique…".into()
    } else { error.to_string() }
}

#[cfg(target_os = "macos")]
mod identity {
    #[cfg(test)]
    use std::os::fd::AsRawFd;
    #[cfg(test)]
    use std::os::unix::net::UnixStream;
    use std::ptr::null;

    type Ref = *const libc::c_void;

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        static kSecGuestAttributeAudit: Ref;
        fn SecCodeCopyGuestWithAttributes(host: Ref, attrs: Ref, flags: u32, code: *mut Ref) -> i32;
        fn SecRequirementCreateWithString(text: Ref, flags: u32, requirement: *mut Ref) -> i32;
        fn SecCodeCheckValidity(code: Ref, flags: u32, requirement: Ref) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFDataCreate(allocator: Ref, bytes: *const u8, size: isize) -> Ref;
        fn CFStringCreateWithBytes(allocator: Ref, bytes: *const u8, size: isize, encoding: u32, external: u8) -> Ref;
        fn CFDictionaryCreate(allocator: Ref, keys: *const Ref, values: *const Ref, count: isize, key_callbacks: Ref, value_callbacks: Ref) -> Ref;
        fn CFRelease(value: Ref);
    }

    struct Owned(Ref);
    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    pub(crate) fn verify_audit_token(
        token: &[u32; 8],
        owner: u32,
        requirement: &str,
    ) -> Option<u32> {
        // Fast filter before touching Security.framework: reject root/other
        // local accounts and zero PID immediately.
        if owner == 0 || token[1] != owner || token[5] == 0 {
            return None;
        }
        unsafe {
            let data = Owned(CFDataCreate(
                null(),
                token.as_ptr().cast(),
                std::mem::size_of_val(token) as isize,
            ));
            let text = Owned(CFStringCreateWithBytes(
                null(),
                requirement.as_ptr(),
                requirement.len() as isize,
                0x08000100,
                0,
            ));
            if data.0.is_null() || text.0.is_null() {
                return None;
            }
            let attributes = Owned(CFDictionaryCreate(
                null(),
                &kSecGuestAttributeAudit,
                &data.0,
                1,
                null(),
                null(),
            ));
            let mut code = Owned(null());
            let mut rule = Owned(null());
            if attributes.0.is_null()
                || SecCodeCopyGuestWithAttributes(null(), attributes.0, 0, &mut code.0) != 0
                || code.0.is_null()
                || SecRequirementCreateWithString(text.0, 0, &mut rule.0) != 0
                || rule.0.is_null()
                || SecCodeCheckValidity(code.0, 0, rule.0) != 0
            {
                return None;
            }
            Some(token[5])
        }
    }

    #[cfg(test)]
    fn check_peer(stream: &UnixStream, owner: u32, requirement: &str) -> Option<u32> {
        let socket = stream.as_raw_fd();
        let mut token = [0u32; 8];
        let mut size = std::mem::size_of_val(&token) as libc::socklen_t;
        let (mut uid, mut gid) = (0, 0);
        unsafe {
            if owner == 0
                || libc::getpeereid(socket, &mut uid, &mut gid) != 0
                || uid != owner
                || libc::getsockopt(
                    socket,
                    libc::SOL_LOCAL,
                    libc::LOCAL_PEERTOKEN,
                    token.as_mut_ptr().cast(),
                    &mut size,
                ) != 0
                || size as usize != std::mem::size_of_val(&token)
            {
                return None;
            }
        }
        verify_audit_token(&token, owner, requirement)
    }

    #[test]
    fn peer_token_identifies_the_client_but_the_test_binary_is_not_the_app() {
        use std::os::unix::net::UnixListener;
        let path = std::env::temp_dir().join(format!("kd-auth-{}.sock", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let _client = UnixStream::connect(&path).unwrap();
        let (server, _) = listener.accept().unwrap();
        std::fs::remove_file(path).unwrap();
        let owner = unsafe { libc::getuid() };
        assert_eq!(check_peer(&server, owner, "always"), Some(std::process::id()));
        assert_eq!(check_peer(&server, owner + 1, "always"), None);
        assert_eq!(check_peer(&server, owner, crate::service::APP_REQUIREMENT), None);
    }
}

#[cfg(target_os = "macos")]
pub(crate) use identity::verify_audit_token;

fn dispatch_request(
    paths: &Paths,
    data: &[u8],
    peer: Option<u32>,
    system_mode: bool,
    active: bool,
    reload: &mut impl FnMut() -> Result<()>,
    verify_auth: &dyn Fn(&[u8; 32]) -> Result<()>,
) -> Result<(Action, Vec<u8>)> {
    let result: Result<(Action, serde_json::Value)> = (|| {
        let req = if !system_mode && data == b"stop\n" {
            Request::Stop
        } else {
            serde_json::from_slice(data).map_err(|_| "Demande de contrôle invalide.".to_owned())?
        };
        let mut action = Action::None;
        match req {
            Request::Inspect => {}
            Request::DiagnosticSnapshot {} => {
                return Ok((Action::None, diagnostic_snapshot(paths, active)?))
            }
            Request::Attach { pid, start_enabled } => {
                if peer.is_some_and(|sender| sender != pid) {
                    return Err("Identité de l’application incorrecte.".into());
                }
                let owner = if crate::service::is_system(paths) {
                    crate::service::settings()?.owner_uid
                } else {
                    unsafe { libc::getuid() }
                };
                crate::ui_session::attach(pid, &owner.to_string())?;
                if let Some(enabled) = start_enabled {
                    let mut p = preferences::load(paths)?;
                    if !enabled {
                        // Opening paused also clears localhost left by a
                        // forced exit: nothing would answer it.
                        crate::service::release(paths)?;
                    } else if p.manage_system_dns {
                        crate::service::request_claim(paths, active)?;
                    }
                    p.enabled = enabled;
                    preferences::save(paths, p)?;
                    if active && !enabled {
                        action = Action::Stop;
                    } else if !active && enabled {
                        action = Action::Start;
                    }
                }
            }
            Request::Shutdown => {
                crate::service::release(paths)?;
                let mut p = preferences::load(paths)?;
                p.enabled = false;
                preferences::save(paths, p)?;
                crate::ui_session::request_exit();
                action = Action::Stop;
            }
            Request::RefreshFilters => crate::filtering::request_refresh(),
            Request::PauseFilters { seconds } => {
                let until = crate::filtering::pause_for(seconds)?;
                if active {
                    let op = if until > 0 { "rpz_disable" } else { "rpz_enable" };
                    for zone in crate::filtering::PAUSE_RPZ_ZONES {
                        let _ = runtime::control(paths, &[op, zone]);
                    }
                }
            }
            Request::FlushDomain { domain } => {
                let clean = crate::filtering::domain(&domain)
                    .map_err(|_| "Nom de domaine invalide.")?;
                if !active {
                    return Err("Activez le DNS avant de vider le cache d’un domaine.".into());
                }
                let fqdn = format!("{clean}.");
                runtime::control(paths, &["flush_zone", &fqdn])?;
            }
            Request::AddDnssecException { domain, seconds } => {
                let entry = crate::dnssec_exceptions::add(&domain, seconds)?;
                if active {
                    let fqdn = format!("{}.", entry.domain);
                    if let Err(err) = runtime::control(paths, &["insecure_add", &fqdn]) {
                        let _ = crate::dnssec_exceptions::remove(&entry.domain);
                        return Err(err);
                    }
                    let _ = runtime::control(paths, &["flush_zone", &fqdn]);
                }
            }
            Request::RemoveDnssecException { domain } => {
                let clean = crate::dnssec_exceptions::validate_domain(&domain)?;
                let _ = crate::dnssec_exceptions::remove(&clean)?;
                if active {
                    let fqdn = format!("{clean}.");
                    let _ = runtime::control(paths, &["insecure_remove", &fqdn]);
                    let _ = runtime::control(paths, &["flush_zone", &fqdn]);
                }
            }
            Request::Reconnect => {
                if active {
                    crate::recovery::request();
                }
            }
            Request::CheckFilter { domain } => {
                if !active {
                    let prefs = preferences::load(paths)?.validate_syntax()?;
                    let zones: Vec<_> =
                        prefs.renderable_zones(paths).into_iter().cloned().collect();
                    crate::filtering::render(paths, &prefs.filtering, &zones)?;
                }
                return Ok((
                    Action::None,
                    serde_json::to_value(crate::filtering::check(&domain)?)
                        .map_err(|e| e.to_string())?,
                ));
            }
            Request::ClearActivity => activity::clear(),
            Request::RefreshRoot => {
                if !active {
                    return Err("Activez le DNS avant de vérifier la racine.".into());
                }
                action = Action::RefreshRoot;
            }
            Request::Start => {
                let mut p = preferences::load(paths)?;
                // Start is an explicit owner request, including repair while
                // already running. Passive recovery still respects changes.
                if p.manage_system_dns {
                    crate::service::request_claim(paths, active)?;
                }
                p.enabled = true;
                preferences::save(paths, p)?;
                if !active {
                    action = Action::Start;
                }
            }
            Request::Stop => {
                crate::service::release(paths)?;
                if preferences::managed(paths) {
                    let mut p = preferences::load(paths)?;
                    p.enabled = false;
                    preferences::save(paths, p)?;
                }
                action = Action::Stop;
            }
            Request::Configure {
                preferences: new,
                authorization,
            } => {
                let old = preferences::load(paths)?;
                let new = new.validate(paths)?;
                if system_mode && crate::authorization::requires_authorization(&old, &new) {
                    let hex = authorization
                        .as_deref()
                        .ok_or_else(|| crate::authorization::ERROR_REQUIRED.to_owned())?;
                    let form = crate::authorization::decode_external_form(hex)?;
                    verify_auth(&form)?;
                }
                if active && (!new.enabled || !new.manage_system_dns) {
                    crate::service::release(paths)?;
                } else if active && !old.manage_system_dns && new.manage_system_dns {
                    crate::service::request_claim(paths, true)?;
                }
                let new = preferences::save(paths, new)?;
                if !new.logging() {
                    activity::clear();
                }
                if !new.enabled && active {
                    action = Action::Stop;
                } else if new.enabled && !active {
                    action = Action::Start;
                } else if active && old.relay != new.relay {
                    action = Action::RestartTransport;
                } else if active && old.share_lan != new.share_lan {
                    action = Action::Restart;
                } else if active
                    && (old.zones != new.zones
                        || old.private_domains != new.private_domains
                        || old.forward_zones != new.forward_zones
                        || old.filtering != new.filtering
                        || (new.filtering.enabled && old.logging() != new.logging()))
                {
                    // Do not acknowledge new rules until Unbound uses them.
                    if let Err(error) = reload() {
                        preferences::save(paths, old)?;
                        let _ = reload();
                        return Err(error);
                    }
                } else if active {
                    let yes = if new.logging() { "yes" } else { "no" };
                    runtime::control(paths, &["set_option", "log-queries:", yes])?;
                    runtime::control(paths, &["set_option", "log-replies:", yes])?;
                }
            }
        }
        Ok((action, snapshot(paths)?))
    })();
    let (action, reply) = match result {
        Ok((a, v)) => (a, v),
        Err(e) => (Action::None, serde_json::json!({"error": e})),
    };
    if matches!(action, Action::Restart | Action::RestartTransport | Action::Stop) {
        let mut status = crate::status(paths)?;
        status.running = false;
        // A stopping engine resolves nothing: neither delegated nor yielded.
        status.resolution_mode = crate::network_yield::Mode::Direct.as_str().into();
        status.fallback_label = None;
        status.fallback_state = None;
        status.fallback_retry_after_seconds = None;
        status.network_dns_yielded = false;
        status.phase = "changing".into();
        status.message = "Application des changements…".into();
        status.updated_at = crate::now();
        runtime::write_status(paths, &status)?;
    }
    let bytes = serde_json::to_vec(&reply).map_err(|e| e.to_string())?;
    Ok((action, bytes))
}

pub fn handle(
    paths: &Paths,
    s: UnixStream,
    active: bool,
    reload: impl FnMut() -> Result<()>,
) -> Result<Action> {
    handle_unix_with_mode(paths, s, crate::service::is_system(paths), active, reload)
}

fn handle_unix_with_mode(
    paths: &Paths,
    mut s: UnixStream,
    system_mode: bool,
    active: bool,
    mut reload: impl FnMut() -> Result<()>,
) -> Result<Action> {
    // In system mode, UNIX sockets carry no control commands: m.sock is kept
    // solely for owner liveness checks, and authenticated commands arrive over
    // the kernel-stamped Mach service.
    if system_mode {
        return Ok(Action::None);
    }
    s.set_nonblocking(true).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_millis(250);
    let mut data = Vec::new();
    // Legacy stop sends a newline without closing its write side.
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                if data.len() > 65536 {
                    return Ok(Action::None);
                }
                if data == b"stop\n" {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return Ok(Action::None),
        }
    }
    if data.is_empty() {
        return Ok(Action::None);
    }
    let (action, bytes) = dispatch_request(
        paths,
        &data,
        None,
        false,
        active,
        &mut reload,
        &|_| Ok(()),
    )?;
    let deadline = Instant::now() + Duration::from_millis(250);
    let mut offset = 0;
    while offset < bytes.len() && Instant::now() < deadline {
        match s.write(&bytes[offset..]) {
            Ok(0) => break,
            Ok(n) => offset += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(_) => break,
        }
    }
    Ok(action)
}

#[cfg(target_os = "macos")]
pub fn handle_mach(
    paths: &Paths,
    server: &crate::mach_control::MachServer,
    active: bool,
    reload: impl FnMut() -> Result<()>,
) -> Result<Action> {
    let owner = match crate::service::owner(paths) {
        Ok(uid) => uid,
        Err(_) => {
            // Drain pending messages without replying so unowned state cannot
            // back up the queue.
            for _ in 0..crate::mach_control::MAX_DRAIN_PER_TICK {
                if matches!(server.poll_once(), crate::mach_control::PollOutcome::Empty) {
                    break;
                }
            }
            return Ok(Action::None);
        }
    };
    handle_mach_with_policy(
        paths,
        server,
        owner,
        crate::service::APP_REQUIREMENT,
        crate::service::is_system(paths),
        active,
        reload,
        &|form| {
            crate::authorization::verify_external_form(
                form,
                crate::authorization::RIGHT_CONFIGURE,
            )
        },
    )
}

#[cfg(target_os = "macos")]
fn handle_mach_with_policy(
    paths: &Paths,
    server: &crate::mach_control::MachServer,
    owner: u32,
    requirement: &str,
    system_mode: bool,
    active: bool,
    mut reload: impl FnMut() -> Result<()>,
    verify_auth: &dyn Fn(&[u8; 32]) -> Result<()>,
) -> Result<Action> {
    for _ in 0..crate::mach_control::MAX_DRAIN_PER_TICK {
        let request = match server.poll_once() {
            crate::mach_control::PollOutcome::Empty => break,
            crate::mach_control::PollOutcome::Discarded => continue,
            crate::mach_control::PollOutcome::Request(request) => request,
        };
        let Some(peer_pid) = verify_audit_token(request.audit_token(), owner, requirement) else {
            // Drop unauthenticated request without replying; Drop releases the
            // caller's send-once port.
            continue;
        };
        let (action, bytes) = dispatch_request(
            paths,
            request.payload(),
            Some(peer_pid),
            system_mode,
            active,
            &mut reload,
            verify_auth,
        )?;
        let _ = request.reply(&bytes);
        if action != Action::None {
            return Ok(action);
        }
    }
    Ok(Action::None)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn system_requests_cannot_use_the_cli_client() {
        let paths = crate::service::paths();
        for request in [Request::Start, Request::Stop, Request::Inspect, Request::Shutdown] {
            assert!(client(&paths, &request).unwrap_err().contains("signée"));
        }
    }

    fn diagnostic_fixture(label: &str) -> (Paths, preferences::Preferences) {
        let state = std::env::temp_dir().join(format!("kd-diag-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir(&state).unwrap();
        let paths = Paths { project: "/missing-tools-no-helper-can-run".into(), state };
        let mut prefs = preferences::Preferences::default();
        prefs.zones.push(preferences::Zone { suffix:"private".into(), records:vec![preferences::Record {
            host:"personal-service".into(), ip:"10.77.1.23".parse().unwrap(),
        }] });
        prefs.filtering.enabled = true;
        prefs.filtering.block = vec!["korben.info".into()];
        prefs.filtering.sources.push(crate::filtering::Source { name:"Secret subscription name".into(),
            url:"https://lists.example.net/private.txt".into(), enabled:true, include_subdomains:false });
        let mut fallback = crate::encrypted_fallback::presets().remove(0);
        fallback.addresses = vec!["10.88.2.34".parse().unwrap()];
        prefs.encrypted_fallback = Some(fallback);
        prefs.encrypted_fallback_always = true;
        crate::atomic_write(&paths.state.join("preferences.json"), &serde_json::to_vec(&prefs).unwrap()).unwrap();
        let status = serde_json::json!({"running":false,"phase":"stopped","message":"",
            "port":53,"updated_at":0,"root":null,"root_in_use":false,
            "last_refresh_error":null,"system_dns_changed":false,
            "resolver_metrics":crate::ResolverMetrics::from_stats("total.num.queries=17\nclient.10.1.1.1=5", 100)});
        crate::atomic_write(&paths.state.join("status.json"), &serde_json::to_vec(&status).unwrap()).unwrap();
        (paths, prefs)
    }
    #[test]
    fn paused_diagnostic_is_redacted_read_only_and_never_compiles_a_policy() {
        let (paths, _) = diagnostic_fixture("paused");
        let before: Vec<_> = std::fs::read_dir(&paths.state).unwrap().map(|f| {
            let file = f.unwrap().path(); (file.clone(), std::fs::read(file).unwrap())
        }).collect();
        let started = Instant::now();
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(br#"{"op":"diagnostic_snapshot"}"#).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        assert!(handle(&paths, server, false, || panic!("read-only diagnostic tried to reload")).unwrap() == Action::None);
        let mut reply = String::new(); client.read_to_string(&mut reply).unwrap();
        let value: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(value["filter_decision"]["unavailable"], "SERVICE_INACTIVE");
        assert!(value["resolver_metrics"].is_null());
        assert_eq!(value["preferences"]["selected_fallback"]["tls_name"], "dns10.quad9.net");
        assert_eq!(value["preferences"]["encrypted_fallback_always"], true);
        assert_eq!(value["preferences"]["filter_sources"], 1);
        let text = value.to_string();
        for private in ["personal-service", "10.77.1.23", "10.88.2.34", "private.txt", "Secret subscription", "activity", "addresses", "zones", "client.10"] {
            assert!(!text.contains(private), "leaked {private}");
        }
        assert!(!paths.state.join("filters").exists());
        assert_eq!(std::fs::read_dir(&paths.state).unwrap().count(), before.len());
        for (file, bytes) in before { assert_eq!(std::fs::read(file).unwrap(), bytes); }
        std::fs::remove_dir_all(paths.state).unwrap();
    }
    #[test]
    fn active_diagnostic_reads_known_policy_without_reloading_or_exporting_its_source() {
        let _serial = crate::health::MONITOR_GENERATION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let (paths, prefs) = diagnostic_fixture("active");
        let mut saved = crate::filtering::checkpoint(&paths).unwrap();
        crate::filtering::render(&paths, &prefs.filtering, &prefs.zones).unwrap();
        let mut status: serde_json::Value = serde_json::from_slice(&std::fs::read(paths.state.join("status.json")).unwrap()).unwrap();
        status["running"] = true.into(); status["controller_pid"] = std::process::id().into(); status["updated_at"] = crate::now().into();
        crate::atomic_write(&paths.state.join("status.json"), &serde_json::to_vec(&status).unwrap()).unwrap();
        let signature = crate::filtering::signature();
        let before = std::fs::read(paths.state.join("filters/personal.zone")).unwrap();
        let value = diagnostic_snapshot(&paths, true).unwrap();
        assert_eq!(value["resolver_metrics"]["sampled_at"], 100);
        assert_eq!(value["filter_decision"]["domain"], "korben.info");
        assert_eq!(value["filter_decision"]["blocked"], true);
        assert_eq!(value["filter_decision"]["reason"], "user_block");
        assert_eq!(value["filter_decision"].as_object().unwrap().len(), 3);
        assert_eq!(crate::filtering::signature(), signature);
        assert_eq!(std::fs::read(paths.state.join("filters/personal.zone")).unwrap(), before);
        saved.restore().unwrap();
        std::fs::remove_dir_all(paths.state).unwrap();
    }
    #[test]
    fn diagnostic_rpc_accepts_no_caller_selected_command_or_domain() {
        assert!(matches!(serde_json::from_str::<Request>(r#"{"op":"diagnostic_snapshot"}"#).unwrap(), Request::DiagnosticSnapshot {}));
        for request in [r#"{"op":"diagnostic_snapshot","domain":"secret.example"}"#,
            r#"{"op":"diagnostic_snapshot","command":"dump_cache"}"#] {
            assert!(serde_json::from_str::<Request>(request).is_err());
        }
    }
    #[test]
    fn an_old_service_can_reject_diagnostics_without_changing_the_next_request() {
        let (paths, _) = diagnostic_fixture("legacy");
        let listener = std::os::unix::net::UnixListener::bind(paths.socket()).unwrap();
        let peer = std::thread::spawn(move || {
            for reply in [r#"{"error":"Demande de contrôle invalide."}"#, r#"{"preferences":{"enabled":true}}"#] {
                let (mut socket, _) = listener.accept().unwrap();
                let mut request = Vec::new(); socket.read_to_end(&mut request).unwrap();
                socket.write_all(reply.as_bytes()).unwrap();
            }
        });
        assert!(client(&paths, &Request::DiagnosticSnapshot {}).is_err());
        assert_eq!(client(&paths, &Request::Inspect).unwrap()["preferences"]["enabled"], true);
        peer.join().unwrap();
        std::fs::remove_dir_all(paths.state).unwrap();
    }
    #[test]
    fn a_busy_socket_reports_a_timeout_then_the_next_exchange_can_succeed() {
        let state = std::env::temp_dir().join(format!("kd-ipc-{}", std::process::id()));
        std::fs::create_dir_all(&state).unwrap();
        let paths = Paths { project: "/test".into(), state: state.clone() };
        let listener = std::os::unix::net::UnixListener::bind(paths.socket()).unwrap();
        let server = std::thread::spawn(move || {
            for delay in [Duration::from_millis(5500), Duration::ZERO] {
                let (mut socket, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                socket.read_to_end(&mut request).unwrap();
                std::thread::sleep(delay);
                let _ = socket.write_all(b"{\"ok\":true}");
            }
        });
        let error = client(&paths, &Request::Inspect).unwrap_err();
        assert_eq!(error, "Le service DNS est occupé ou ne répond pas encore. Nouvelle vérification automatique…");
        assert_eq!(client(&paths, &Request::Inspect).unwrap()["ok"], true);
        server.join().unwrap();
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn system_mode_refuses_all_unix_requests_without_reply_or_side_effects() {
        let (paths, _) = diagnostic_fixture("sys-unix-refuse");
        let before = std::fs::read(paths.state.join("preferences.json")).unwrap();
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(br#"{"op":"stop"}"#).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let action = handle_unix_with_mode(&paths, server, true, true, || {
            panic!("system UNIX request must never trigger reload")
        })
        .unwrap();
        assert!(action == Action::None);
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert!(reply.is_empty(), "system UNIX socket must not send any reply");
        assert_eq!(std::fs::read(paths.state.join("preferences.json")).unwrap(), before);
        std::fs::remove_dir_all(paths.state).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mach_system_mode_enforces_authorization_on_sensitive_changes_only() {
        use crate::mach_control::test_helpers::TestMachServer;

        let state = std::env::temp_dir().join(format!("kd-mach-auth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(&state).unwrap();
        let paths = Paths {
            project: state.clone(),
            state: state.clone(),
        };
        let initial = preferences::Preferences::default();
        preferences::save(&paths, initial.clone()).unwrap();

        let owner = unsafe { libc::getuid() };
        let srv = TestMachServer::new();
        let expected_token = [0xab_u8; 32];
        let expected_hex = "ab".repeat(32);

        // 1. Routine change (adding a private zone) succeeds without authorization.
        let mut routine = initial.clone();
        routine.zones.push(preferences::Zone {
            suffix: "lab".into(),
            records: vec![],
        });
        let req_bytes = serde_json::to_vec(&Request::Configure {
            preferences: routine.clone(),
            authorization: None,
        })
        .unwrap();
        let reply_port = srv.send_request(&req_bytes);
        handle_mach_with_policy(
            &paths,
            &srv.server,
            owner,
            "always",
            true,
            false,
            || Ok(()),
            &|_| panic!("routine change must not invoke authorization verifier"),
        )
        .unwrap();
        let (reply, _) = TestMachServer::receive_reply(reply_port, 2000).expect("reply");
        let parsed: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        assert!(parsed.get("error").is_none(), "unexpected error: {parsed}");
        assert_eq!(preferences::load(&paths).unwrap().zones.len(), 1);

        // 2. Sensitive change (share_lan = true) without authorization is rejected.
        let mut sensitive = routine.clone();
        sensitive.share_lan = true;
        let req_missing = serde_json::to_vec(&Request::Configure {
            preferences: sensitive.clone(),
            authorization: None,
        })
        .unwrap();
        let reply_port = srv.send_request(&req_missing);
        handle_mach_with_policy(
            &paths,
            &srv.server,
            owner,
            "always",
            true,
            false,
            || Ok(()),
            &|_| Ok(()),
        )
        .unwrap();
        let (reply, _) = TestMachServer::receive_reply(reply_port, 2000).expect("reply");
        let parsed: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(parsed["error"], crate::authorization::ERROR_REQUIRED);
        assert!(!preferences::load(&paths).unwrap().share_lan);

        // 3. Sensitive change with rejected authorization is rejected.
        let req_bad = serde_json::to_vec(&Request::Configure {
            preferences: sensitive.clone(),
            authorization: Some("00".repeat(32)),
        })
        .unwrap();
        let reply_port = srv.send_request(&req_bad);
        handle_mach_with_policy(
            &paths,
            &srv.server,
            owner,
            "always",
            true,
            false,
            || Ok(()),
            &|form| {
                if *form == expected_token {
                    Ok(())
                } else {
                    Err(crate::authorization::ERROR_REQUIRED.into())
                }
            },
        )
        .unwrap();
        let (reply, _) = TestMachServer::receive_reply(reply_port, 2000).expect("reply");
        let parsed: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(parsed["error"], crate::authorization::ERROR_REQUIRED);
        assert!(!preferences::load(&paths).unwrap().share_lan);

        // 4. Sensitive change with valid authorization succeeds.
        let req_ok = serde_json::to_vec(&Request::Configure {
            preferences: sensitive.clone(),
            authorization: Some(expected_hex),
        })
        .unwrap();
        let reply_port = srv.send_request(&req_ok);
        handle_mach_with_policy(
            &paths,
            &srv.server,
            owner,
            "always",
            true,
            false,
            || Ok(()),
            &|form| {
                if *form == expected_token {
                    Ok(())
                } else {
                    Err(crate::authorization::ERROR_REQUIRED.into())
                }
            },
        )
        .unwrap();
        let (reply, _) = TestMachServer::receive_reply(reply_port, 2000).expect("reply");
        let parsed: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        assert!(parsed.get("error").is_none(), "unexpected error: {parsed}");
        assert!(preferences::load(&paths).unwrap().share_lan);

        // 5. Wrong owner UID gets silently dropped without reply.
        let reply_port = srv.send_request(br#"{"op":"inspect"}"#);
        handle_mach_with_policy(
            &paths,
            &srv.server,
            owner + 1,
            "always",
            true,
            false,
            || Ok(()),
            &|_| Ok(()),
        )
        .unwrap();
        assert!(TestMachServer::receive_reply(reply_port, 50).is_none());

        // 6. Burst of malformed/oversized messages ahead of a valid request is
        // drained within a single tick instead of starving the legitimate app.
        let oversized = vec![b'x'; crate::mach_control::MAX_REQUEST_BYTES + 1024];
        let mut junk_replies = Vec::new();
        for _ in 0..16 {
            junk_replies.push(srv.send_request(&oversized));
        }
        let good_reply = srv.send_request(br#"{"op":"inspect"}"#);
        handle_mach_with_policy(
            &paths,
            &srv.server,
            owner,
            "always",
            true,
            false,
            || Ok(()),
            &|_| Ok(()),
        )
        .unwrap();
        let (reply, _) = TestMachServer::receive_reply(good_reply, 2000)
            .expect("valid request behind malformed burst must be served in the same tick");
        let parsed: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        assert!(parsed.get("error").is_none());
        for port in junk_replies {
            assert!(TestMachServer::receive_reply(port, 10).is_none());
        }

        std::fs::remove_dir_all(state).unwrap();
    }
}
