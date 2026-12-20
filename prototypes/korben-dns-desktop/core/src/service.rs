use crate::{
    atomic_write, capture, ipc, os, preferences, read_bounded, runtime, tls, Paths, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};
pub const DOH_PORT: u16 = 8443;
#[derive(Serialize, Deserialize)]
pub struct Settings {
    pub owner: String,
}
pub fn base() -> PathBuf {
    #[cfg(windows)]
    {
        os::windows::machine_folder(true).join("KorbenDNS")
    }
    #[cfg(not(windows))]
    {
        "/var/lib/korben-dns".into()
    }
}
pub fn project() -> PathBuf {
    #[cfg(windows)]
    {
        os::windows::machine_folder(false).join("KORBEN DNS/engine")
    }
    #[cfg(not(windows))]
    {
        "/opt/korben-dns".into()
    }
}
pub fn paths() -> Paths {
    Paths {
        project: project(),
        state: base(),
    }
}
fn public_marker() -> PathBuf {
    if cfg!(windows) {
        base().with_file_name("KorbenDNS-installation.json")
    } else {
        "/etc/korben-dns-installation.json".into()
    }
}
#[cfg(windows)]
pub use crate::os::windows::read_trusted_file as read_trusted_windows_file;
#[derive(Deserialize)]
struct PublicSettings {
    owner: String,
    ca_sha256: Option<String>,
    #[cfg(windows)]
    crl_der: Option<Vec<u8>>,
}
#[cfg(windows)]
pub(crate) fn local_crl(pem: &[u8]) -> Result<Option<Vec<u8>>> {
    let settings = public_settings().ok_or("Invalid installation marker")?;
    if settings.ca_sha256 != Some(format!("{:x}", Sha256::digest(pem))) {
        return Err("Local certificate changed".into());
    }
    Ok(settings.crl_der)
}
fn parse_public_settings(data: &[u8]) -> Option<PublicSettings> {
    let settings: PublicSettings = serde_json::from_slice(data).ok()?;
    os::validate_owner(&settings.owner).then_some(settings)
}
pub fn installation_missing() -> Result<bool> {
    #[cfg(windows)]
    {
        match os::windows::read_registry_marker() {
            os::windows::RegistryMarker::Present(data) => parse_public_settings(&data)
                .map(|_| false)
                .ok_or_else(|| "Invalid installation marker".into()),
            os::windows::RegistryMarker::Invalid(error) => Err(error),
            os::windows::RegistryMarker::KeyAbsent => {
                // Migration fallback (0.8.18 / 0.8.19): read-only legacy file.
                let legacy = public_marker();
                match fs::symlink_metadata(&legacy) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
                    Err(error) => Err(error.to_string()),
                    // Ignore an untrusted legacy file placed in ProgramData by
                    // an unprivileged user so it cannot block remove-package;
                    // reject corrupt JSON only on a trusted SY/BA marker.
                    Ok(_) => match read_trusted_windows_file(&legacy, 4096) {
                        Ok(data) => parse_public_settings(&data)
                            .map(|_| false)
                            .ok_or_else(|| "Invalid installation marker".into()),
                        Err(_) => Ok(true),
                    },
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        match fs::symlink_metadata(public_marker()) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error.to_string()),
            Ok(_) => public_settings()
                .map(|_| false)
                .ok_or_else(|| "Invalid installation marker".into()),
        }
    }
}
fn public_settings() -> Option<PublicSettings> {
    #[cfg(windows)]
    let data = match os::windows::read_registry_marker() {
        os::windows::RegistryMarker::Present(data) => data,
        os::windows::RegistryMarker::Invalid(_) => return None,
        os::windows::RegistryMarker::KeyAbsent => {
            read_trusted_windows_file(&public_marker(), 4096).ok()?
        }
    };
    #[cfg(unix)]
    let data = {
        use std::os::unix::fs::MetadataExt;
        let path = public_marker();
        let m = fs::symlink_metadata(&path).ok()?;
        if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return None;
        }
        read_bounded(&path, 4096).ok()?
    };
    parse_public_settings(&data)
}
pub(crate) fn matches_local_ca(pem: &[u8]) -> bool {
    public_settings()
        .and_then(|settings| settings.ca_sha256)
        .is_some_and(|digest| digest == format!("{:x}", Sha256::digest(pem)))
}
fn publish_marker(paths: &Paths, owner: &str) -> Result<()> {
    let ca = paths.state.join("tls/ca.pem");
    let digest = if ca.try_exists().map_err(|error| error.to_string())? {
        Some(format!("{:x}", Sha256::digest(read_bounded(&ca, 65536)?)))
    } else {
        None
    };
    let settings = json!({"owner":owner,"ca_sha256":digest});
    #[cfg(windows)]
    let settings = {
        let mut settings = settings;
        let crl = paths.state.join("tls/issuer.crl");
        if crl.try_exists().map_err(|error| error.to_string())? {
            settings["crl_der"] = json!(read_bounded(&crl, 900)?);
        }
        settings
    };
    let data = serde_json::to_vec(&settings).map_err(|error| error.to_string())?;
    if data.len() > 4096 {
        return Err("Installation marker exceeds its size limit".into());
    }
    #[cfg(windows)]
    {
        os::windows::publish_marker(&public_marker(), &data)
    }
    #[cfg(unix)]
    {
        atomic_write(&public_marker(), &data)?;
        crate::set_mode(&public_marker(), 0o644)
    }
}
pub fn is_system(p: &Paths) -> bool {
    p.project == project() && p.state == base()
}
pub fn hint(owner: &str) -> Result<PathBuf> {
    if !os::validate_owner(owner) {
        return Err("Invalid installation owner".into());
    }
    Ok(if cfg!(windows) {
        base().join(format!("control-{owner}.json"))
    } else {
        Path::new("/run/korben-dns").join(format!("control-{owner}.json"))
    })
}
pub fn trusted_settings() -> Result<Settings> {
    let state = base();
    #[cfg(windows)]
    os::windows::verify_trusted_state_dir(&state)?;
    serde_json::from_slice(&read_bounded(&state.join("installation.json"), 4096)?)
        .map_err(|e| e.to_string())
}
pub fn settings() -> Result<Settings> {
    trusted_settings()
}
pub fn call(request: &ipc::Request) -> Result<Value> {
    ipc::client(&hint(&os::owner()?)?, request)
}
pub fn info() -> Value {
    info_with(call(&ipc::Request::Inspect), || {
        os::network(&paths(), "inspect").unwrap_or_else(|error| json!({"error":error}))
    })
}
pub fn ui_info(response: Result<Value>) -> Value {
    use std::sync::{LazyLock, Mutex};
    static FALLBACK: LazyLock<Mutex<crate::inspection::Inspector>> = LazyLock::new(Default::default);
    let result = info_with(response, || {
        let mut inspector = FALLBACK.lock().unwrap_or_else(|error| error.into_inner());
        inspector.refresh(&paths());
        inspector.view()
    });
    if result["status"]["phase"] != "unavailable" {
        FALLBACK.lock().unwrap_or_else(|error| error.into_inner()).invalidate();
    }
    result
}
fn info_with(response: Result<Value>, inspect: impl FnOnce() -> Value) -> Value {
    match response {
        Ok(v) => v,
        Err(e) => {
            let settings = public_settings();
            // The interface must know whether the system still points at a
            // service that does not answer: inspection needs no privilege.
            let network = inspect();
            json!({"installed":settings.is_some(),"owner_matches":settings.is_some_and(|s|Some(s.owner)==os::owner().ok()),"status":{"running":false,"phase":"unavailable","message":e},"network":network,"version":env!("CARGO_PKG_VERSION")})
        }
    }
}
fn control_tls(paths: &Paths) -> Result<()> {
    let folder = paths.state.join("control-tls");
    if folder.join("client.pem").is_file() && folder.join("server.pem").is_file() {
        return Ok(());
    }
    fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    crate::set_mode(&folder, 0o700)?;
    let key = folder.join("server.key");
    let cert = folder.join("server.pem");
    let clientkey = folder.join("client.key");
    let csr = folder.join("client.csr");
    let client = folder.join("client.pem");
    let req = folder.join("req.cnf");
    atomic_write(&req, b"[req]\ndistinguished_name=dn\n[dn]\n")?;
    for path in [&key, &clientkey] {
        capture(
            Command::new(crate::tool(paths, "openssl"))
                .args([
                    "ecparam",
                    "-name",
                    "prime256v1",
                    "-genkey",
                    "-noout",
                    "-out",
                ])
                .arg(path),
            paths,
            10,
        )?;
        crate::set_mode(path, 0o600)?;
    }
    capture(
        Command::new(crate::tool(paths, "openssl"))
            .arg("req")
            .arg("-config")
            .arg(&req)
            .args([
                "-new",
                "-x509",
                "-sha256",
                "-days",
                "3650",
                "-subj",
                "/CN=unbound",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-key",
            ])
            .arg(&key)
            .arg("-out")
            .arg(&cert),
        paths,
        10,
    )?;
    capture(
        Command::new(crate::tool(paths, "openssl"))
            .arg("req")
            .arg("-config")
            .arg(&req)
            .args(["-new", "-sha256", "-subj", "/CN=unbound-control", "-key"])
            .arg(&clientkey)
            .arg("-out")
            .arg(&csr),
        paths,
        10,
    )?;
    capture(
        Command::new(crate::tool(paths, "openssl"))
            .args(["x509", "-req", "-sha256", "-days", "3650", "-in"])
            .arg(&csr)
            .arg("-CA")
            .arg(&cert)
            .arg("-CAkey")
            .arg(&key)
            .args(["-CAcreateserial", "-out"])
            .arg(&client),
        paths,
        10,
    )?;
    let _ = fs::remove_file(csr);
    let _ = fs::remove_file(folder.join("server.srl"));
    Ok(())
}
pub fn prepare(paths: &Paths) -> Result<()> {
    fs::create_dir_all(&paths.state).map_err(|e| e.to_string())?;
    crate::set_mode(&paths.state, 0o700)?;
    if !paths.state.join("preferences.json").is_file() {
        preferences::save(paths, preferences::Preferences::default())?;
    }
    if !paths.state.join("tls/server.key").is_file() {
        tls::prepare(paths)?;
    }
    control_tls(paths)?;
    Ok(())
}
pub fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(source).map_err(|e| e.to_string())?;
    if metadata.file_type().is_symlink() {
        return Err("Symlink in installation payload".into());
    }
    if metadata.is_dir() {
        fs::create_dir_all(destination).map_err(|e| e.to_string())?;
        for item in fs::read_dir(source).map_err(|e| e.to_string())? {
            let item = item.map_err(|e| e.to_string())?;
            copy_tree(&item.path(), &destination.join(item.file_name()))?;
        }
    } else if metadata.is_file() {
        fs::copy(source, destination).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            crate::set_mode(
                destination,
                if metadata.permissions().mode() & 0o111 != 0 {
                    0o755
                } else {
                    0o644
                },
            )?;
        }
    } else {
        return Err("Special file in installation payload".into());
    }
    Ok(())
}
pub fn validate_payload(source: &Path) -> Result<()> {
    let manifest: Value =
        serde_json::from_slice(&read_bounded(&source.join("manifest.json"), 65536)?)
            .map_err(|e| e.to_string())?;
    if manifest["format"] != 1 || manifest["version"] != env!("CARGO_PKG_VERSION") {
        return Err("Unsupported or outdated installation payload".into());
    }
    let files = manifest["files"]
        .as_object()
        .ok_or("Installation manifest missing")?;
    if files.len() > 64 {
        return Err("Installation manifest is too large".into());
    }
    for (name, record) in files {
        let path = Path::new(name);
        if !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c))
            || path
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err("Invalid installation manifest path".into());
        }
        let path = source.join(path);
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if !meta.is_file()
            || meta.len() != record["size"].as_u64().unwrap_or(0)
            || meta.len() > 96 * 1024 * 1024
        {
            return Err(format!("Incomplete installation: {name}"));
        }
        let hash = format!(
            "{:x}",
            Sha256::digest(read_bounded(&path, 96 * 1024 * 1024)?)
        );
        if record["sha256"] != hash {
            return Err(format!("Damaged installation file: {name}"));
        }
    }
    for required in [
        "resources/root.ds",
        "helpers/network.py",
        "helpers/network.ps1",
        if cfg!(windows) {
            "tools/korben-dns-bridge.exe"
        } else {
            "tools/korben-dns-bridge"
        },
        if cfg!(windows) {
            "bin/dns-personnel.exe"
        } else {
            "bin/dns-personnel"
        },
    ] {
        if !files.contains_key(required) {
            return Err(format!("Missing installation file: {required}"));
        }
    }
    fn walk(root: &Path, dir: &Path, files: &serde_json::Map<String, Value>) -> Result<()> {
        for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if meta.is_dir() {
                walk(root, &path, files)?;
            } else if meta.is_file() {
                let name = path
                    .strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .replace('\\', "/");
                if name != "manifest.json" && !files.contains_key(&name) {
                    return Err(format!("Unexpected installation file: {name}"));
                }
            } else {
                return Err("Symlink or special file in installation payload".into());
            }
        }
        Ok(())
    }
    walk(source, source, files)?;
    Ok(())
}
pub fn install(owner: &str, repair: bool) -> Result<()> {
    install_with_intent(owner, repair, None)
}
pub fn install_with_intent(owner: &str, repair: bool, enabled: Option<bool>) -> Result<()> {
    if !os::privileged() || !os::validate_owner(owner) {
        return Err("Administrator authorization is required".into());
    }
    #[cfg(windows)]
    match os::windows::inspect_state_dir(&base()) {
        os::windows::StateDirTrust::Trusted => {
            if let Ok(existing) = trusted_settings() {
                if existing.owner != owner {
                    return Err("This resolver belongs to another user".into());
                }
                os::windows::stop_for_removal()?;
            }
        }
        os::windows::StateDirTrust::Untrusted(_) => {
            if os::windows::service_installed()? {
                return Err(crate::STATE_ENTRY_BLOCKED.into());
            }
        }
        os::windows::StateDirTrust::Blocked(_) => {
            return Err(crate::STATE_ENTRY_BLOCKED.into());
        }
        os::windows::StateDirTrust::Missing => {}
    }
    #[cfg(not(windows))]
    if let Ok(existing) = trusted_settings() {
        if existing.owner != owner {
            return Err("This resolver belongs to another user".into());
        }
        let _ = Command::new("/usr/bin/systemctl")
            .args(["stop", "korben-dns.service"])
            .output();
    }
    let source = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .parent()
        .and_then(|v| v.parent())
        .ok_or("Installation bundle missing")?
        .to_path_buf();
    validate_payload(&source)?;
    for required in [
        "resources/root.ds",
        "helpers/network.py",
        "helpers/network.ps1",
    ] {
        if !source.join(required).is_file() {
            return Err(format!("Incomplete installation payload: {required}"));
        }
    }
    let same_project = project().canonicalize().is_ok_and(|destination| {
        source
            .canonicalize()
            .is_ok_and(|origin| origin == destination)
    });
    if !same_project {
        if project().exists() {
            fs::remove_dir_all(project()).map_err(|e| e.to_string())?;
        }
        copy_tree(&source, &project())?;
    }
    let p = paths();
    #[cfg(not(windows))]
    fs::create_dir_all(&p.state).map_err(|e| e.to_string())?;
    crate::set_mode(&p.state, 0o700)?;
    #[cfg(windows)]
    {
        os::windows::claim_state_dir(&p.state)?;
    }
    #[cfg(unix)]
    {
        let exists = Command::new("/usr/bin/id")
            .args(["-u", "korben-dns"])
            .output()
            .map_err(|e| e.to_string())?
            .status
            .success();
        if !exists {
            let result = Command::new("/usr/sbin/useradd")
                .args([
                    "--system",
                    "--no-create-home",
                    "--shell",
                    "/usr/sbin/nologin",
                    "korben-dns",
                ])
                .status()
                .map_err(|e| e.to_string())?;
            if !result.success() {
                return Err("Dedicated resolver account could not be created".into());
            }
        }
        fs::create_dir_all("/run/korben-dns").map_err(|e| e.to_string())?;
        fs::create_dir_all("/etc/systemd/resolved.conf.d").map_err(|e| e.to_string())?;
        crate::set_mode(Path::new("/run/korben-dns"), 0o755)?;
    }
    atomic_write(
        &p.state.join("installation.json"),
        &serde_json::to_vec(&Settings {
            owner: owner.to_owned(),
        })
        .map_err(|e| e.to_string())?,
    )?;
    if repair && p.state.join("tls").exists() {
        // A renewed authority replaces the old one; the retired server key
        // must not linger on disk while the old CA may still be trusted.
        fs::remove_dir_all(p.state.join("tls")).map_err(|e| e.to_string())?;
    }
    for entry in fs::read_dir(&p.state).map_err(|e| e.to_string())?.flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("tls-retired-")
        {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    #[cfg(not(windows))]
    prepare(&p)?;
    if let Some(enabled) = enabled {
        let _lock = crate::Lock::acquire(&p)?;
        let mut prefs = preferences::load(&p)?;
        if prefs.enabled != enabled {
            prefs.enabled = enabled;
            preferences::save(&p, prefs)?;
        }
    }
    publish_marker(&p, owner)?;
    os::publish_for_resolver(&p)?;
    // The controller takes system DNS only after Unbound answers with DNSSEC
    // validated. In particular, Windows TLS revocation checks may need DNS
    // while the first verified root copy is being downloaded.
    #[cfg(windows)]
    {
        crate::wfp::ensure(&p.unbound())?;
        let executable = project().join("bin/dns-personnel.exe");
        os::windows::install_service(&executable, owner)?;
    }
    #[cfg(unix)]
    {
        let uid: u32 = owner.parse().map_err(|_| "Invalid owner")?;
        let user = unsafe { libc::getpwuid(uid) };
        if user.is_null() {
            return Err("Installation owner missing".into());
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*user).pw_name) }
            .to_str()
            .map_err(|e| e.to_string())?;
        let rule = format!("polkit.addRule(function(action, subject) {{ if (action.id === 'org.freedesktop.systemd1.manage-units' && action.lookup('unit') === 'korben-dns.service' && action.lookup('verb') === 'start' && subject.user === {}) return polkit.Result.YES; }});\n", serde_json::to_string(name).map_err(|e| e.to_string())?);
        fs::create_dir_all("/etc/polkit-1/rules.d").map_err(|e| e.to_string())?;
        let rule_path = Path::new("/etc/polkit-1/rules.d/49-korben-dns.rules");
        atomic_write(rule_path, rule.as_bytes())?;
        crate::set_mode(rule_path, 0o644)?;
        atomic_write(
            Path::new("/etc/systemd/system/korben-dns.service"),
            include_bytes!("../../packaging/korben-dns.service"),
        )?;
        crate::set_mode(Path::new("/etc/systemd/system/korben-dns.service"), 0o644)?;
        capture(
            Command::new("/usr/bin/systemctl").args(["daemon-reload"]),
            &p,
            10,
        )?;
        // A unit that exhausted its start limit refuses to start until the
        // counter is cleared: a repair must be able to bring it back.
        let _ = Command::new("/usr/bin/systemctl")
            .args(["reset-failed", "korben-dns.service"])
            .output();
        capture(
            Command::new("/usr/bin/systemctl").args(["disable", "korben-dns.service"]),
            &p,
            15,
        )?;
        capture(
            Command::new("/usr/bin/systemctl").args(["start", "korben-dns.service"]),
            &p,
            20,
        )?;
    }
    Ok(())
}
pub fn run() -> Result<()> {
    if !os::privileged() {
        return Err("The system controller must be started by the service manager".into());
    }
    let p = paths();
    #[cfg(windows)]
    os::windows::verify_trusted_state_dir(&p.state)?;
    let settings = trusted_settings()?;
    prepare(&p)?;
    #[cfg(windows)]
    {
        crate::wfp::ensure(&p.unbound())?;
        if let Err(error) = publish_marker(&p, &settings.owner) {
            eprintln!("Warning: could not refresh installation marker: {error}");
        }
    }
    sweep_captures(&p.state);
    #[cfg(unix)]
    {
        fs::create_dir_all("/run/korben-dns").map_err(|e| e.to_string())?;
        crate::set_mode(Path::new("/run/korben-dns"), 0o755)?;
    }
    let result = runtime::run(
        &p,
        &settings.owner,
        &hint(&settings.owner)?,
        53,
        DOH_PORT,
        true,
    );
    if let Err(ref error) = result {
        let _ = atomic_write(
            &p.state.join("last-error.json"),
            &serde_json::to_vec(&json!({"at":crate::now(),"message":error})).unwrap_or_default(),
        );
    }
    result
}
/// Wake an already installed fixed service. The installer gives only its
/// owner the start right (SCM/Polkit); configuration remains privileged.
pub fn attach_ui(pid: u32) -> Result<()> {
    open_ui(pid, None).map(|_| ())
}
pub fn open_ui(pid: u32, start_enabled: Option<bool>) -> Result<Value> {
    let current = os::owner()?;
    if public_settings().is_none_or(|s| s.owner != current) {
        return Err("This resolver belongs to another user".into());
    }
    let hint = hint(&current)?;
    let request = ipc::Request::Attach { pid, start_enabled };
    let deadline = Instant::now() + Duration::from_secs(40);
    if hint.is_file() {
        match ipc::client(&hint, &request) {
            Ok(view) => return Ok(view),
            Err(error) if Instant::now() >= deadline => return Err(error),
            Err(_) => {}
        }
    }
    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new(os::windows::system_dir().join("sc.exe"));
        c.args(["start", "KorbenDNS"]);
        c
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut c = Command::new("/usr/bin/systemctl");
        c.args(["--no-ask-password", "start", "korben-dns.service"]);
        c
    };
    os::hide_console(&mut command);
    let _ = command.output().map_err(|e| e.to_string())?;
    while Instant::now() < deadline {
        if let Ok(view) = ipc::client(&hint, &request) {
            return Ok(view);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("The DNS service did not attach to this application".into())
}
pub fn shutdown_ui() -> Result<()> {
    shutdown_for(&os::owner()?)
}
fn shutdown_for(owner: &str) -> Result<()> {
    let hint = hint(owner)?;
    if !hint.try_exists().map_err(|error| error.to_string())? {
        return Ok(());
    }
    let reply = ipc::client(&hint, &ipc::Request::Shutdown)?;
    let pid = reply["controller_pid"]
        .as_u64()
        .ok_or("Shutdown receipt missing")? as u32;
    let birth = process_birth(pid).ok();
    let deadline = Instant::now() + Duration::from_secs(45);
    while birth
        .as_ref()
        .is_some_and(|b| process_birth(pid).as_ref().is_ok_and(|v| v == b) && alive(pid))
    {
        if Instant::now() >= deadline {
            return Err("The DNS service is still stopping".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}
pub fn restore_network() -> Result<Value> {
    if !os::privileged() {
        return Err("Administrator authorization required".into());
    }
    let paths = paths();
    #[cfg(windows)]
    os::windows::verify_trusted_state_dir(&paths.state)?;
    let result = restore_exclusive(
        &paths,
        || shutdown_for(&trusted_settings()?.owner),
        || os::network(&paths, "restore"),
    )?;
    #[cfg(windows)]
    crate::wfp::remove()?;
    Ok(result)
}
fn restore_exclusive(
    paths: &Paths,
    shutdown: impl FnOnce() -> Result<()>,
    restore: impl FnOnce() -> Result<Value>,
) -> Result<Value> {
    let _lock = match crate::Lock::acquire(paths) {
        Ok(lock) => lock,
        Err(_) => {
            shutdown()?;
            crate::Lock::acquire(paths)?
        }
    };
    let mut prefs = preferences::load(paths)?;
    if prefs.enabled {
        prefs.enabled = false;
        preferences::save(paths, prefs)?;
    }
    let result = restore()?;
    if result["restored"] != true {
        return Err("Network restoration was not acknowledged".into());
    }
    Ok(result)
}
pub fn can_restore() -> bool {
    public_settings().is_some_and(|settings| os::owner().as_ref() == Ok(&settings.owner))
}
pub fn is_korben_loopback(address: std::net::IpAddr) -> bool {
    match address.to_canonical() {
        std::net::IpAddr::V4(ip) => {
            ip == std::net::Ipv4Addr::LOCALHOST || ip == std::net::Ipv4Addr::new(127, 0, 0, 53)
        }
        std::net::IpAddr::V6(ip) => ip == std::net::Ipv6Addr::LOCALHOST,
    }
}
/// Returns the first third-party loopback DNS server configured on active
/// interfaces (such as `127.0.0.2` or Cloudflare WARP `127.0.2.2`), ignoring
/// KORBEN DNS's own `127.0.0.1` / `::1` and Linux's `127.0.0.53` stub.
pub fn third_party_loopback_dns(network: &Value) -> Option<std::net::IpAddr> {
    let servers = network["route"]["default_servers"].as_array()?;
    for server in servers {
        let Some(address) = server
            .as_str()
            .and_then(|text| text.split('%').next()?.parse::<std::net::IpAddr>().ok())
        else {
            continue;
        };
        let canonical = address.to_canonical();
        if canonical.is_loopback() && !is_korben_loopback(canonical) {
            return Some(canonical);
        }
    }
    None
}
/// Whether KORBEN DNS's own localhost addresses (`127.0.0.1` / `::1`) are still
/// present in the active system DNS configuration.
pub fn korben_dns_active(network: &Value) -> bool {
    if network["route"]["local_default"] == true {
        return true;
    }
    network["route"]["default_servers"]
        .as_array()
        .is_some_and(|servers| {
            servers.iter().any(|server| {
                server
                    .as_str()
                    .and_then(|text| text.split('%').next()?.parse::<std::net::IpAddr>().ok())
                    .is_some_and(is_korben_loopback)
            })
        })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreCheck {
    Confirmed, InspectionFailed, Pending, MissingRoute, LocalDefault, NoServers, InvalidServer, LoopbackServer,
}
pub fn restore_check(network: &Value) -> RestoreCheck {
    use RestoreCheck::*;
    if network["pending"] == true { return Pending; }
    if !network["error"].is_null() { return InspectionFailed; }
    let route = &network["route"];
    match route["local_default"].as_bool() {
        Some(true) => return LocalDefault,
        None => return MissingRoute,
        Some(false) => {}
    }
    let Some(servers) = route["default_servers"].as_array() else { return MissingRoute };
    if servers.is_empty() { return NoServers; }
    for server in servers {
        let Some(address) = server.as_str().and_then(|text| text.split('%').next()?.parse::<std::net::IpAddr>().ok()) else {
            return InvalidServer;
        };
        let address = address.to_canonical();
        if is_korben_loopback(address) { return LoopbackServer; }
        if address.is_unspecified() || address.is_multicast() || address == std::net::Ipv4Addr::BROADCAST {
            return InvalidServer;
        }
    }
    Confirmed
}
fn confirm_removal(state: &Path, result: &Value) -> Result<()> {
    if result["restored"] != true || state.join("network.json").try_exists().map_err(|error| error.to_string())? {
        return Err("DNS restoration incomplete; installation retained".into());
    }
    Ok(())
}
pub fn uninstall(owner: &str) -> Result<()> {
    if !os::privileged() {
        return Err("Installation owner authorization is required".into());
    }
    let p = paths();
    #[cfg(windows)]
    os::windows::verify_trusted_state_dir(&p.state)?;
    if trusted_settings()?.owner != owner {
        return Err("Installation owner authorization is required".into());
    }
    let control = hint(owner)?;
    #[cfg(windows)]
    os::windows::stop_for_removal()?;
    #[cfg(unix)]
    {
        capture(
            Command::new("/usr/bin/systemctl").args(["disable", "--now", "korben-dns.service"]),
            &p,
            120,
        )?;
    }
    let _lock = crate::Lock::acquire(&p)?;
    confirm_removal(&p.state, &os::network(&p, "restore")?)?;
    crate::trust::system(false)?;
    #[cfg(windows)]
    {
        crate::wfp::remove()?;
        os::windows::delete_service()?;
    }
    #[cfg(unix)]
    {
        let _ = fs::remove_file("/etc/systemd/system/korben-dns.service");
        let _ = fs::remove_file("/etc/polkit-1/rules.d/49-korben-dns.rules");
        let _ = Command::new("/usr/bin/systemctl")
            .arg("daemon-reload")
            .output();
    }
    let _ = fs::remove_file(control);
    let _ = fs::remove_file(p.state.join("installation.json"));
    #[cfg(windows)]
    {
        let _ = os::windows::remove_registry_marker();
        let _ = os::windows::remove_trusted_legacy_marker(&public_marker());
    }
    #[cfg(not(windows))]
    {
        let _ = fs::remove_file(public_marker());
    }
    // Nothing of the installation outlives its removal: the keys of the local
    // CA, of the DoH server and of the control channel, the root copy, the
    // preferences and the logs go with it, as the macOS support folder does.
    let _ = fs::remove_dir_all(&p.state);
    Ok(())
}
/// `capture` leaves its scratch file behind when its process is killed; files
/// of processes that no longer run are stale.
pub fn sweep_captures(state: &Path) {
    let Ok(entries) = fs::read_dir(state) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix("capture-")) else {
            continue;
        };
        let owner = rest
            .split('-')
            .next()
            .and_then(|pid| pid.parse::<u32>().ok());
        if owner.is_some_and(|pid| pid != std::process::id() && !alive(pid)) {
            let _ = fs::remove_file(entry.path());
        }
    }
}
pub fn process_birth(pid: u32) -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        let text = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|e| e.to_string())?;
        let (_, tail) = text.rsplit_once(')').ok_or("Invalid process metadata")?;
        Ok(tail
            .split_whitespace()
            .nth(19)
            .ok_or("Process birth missing")?
            .to_owned())
    }
    #[cfg(windows)]
    {
        os::windows::process_birth(pid)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Ok(pid.to_string())
    }
}
fn alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        pid > 1
            && pid <= i32::MAX as u32
            && (unsafe { libc::kill(pid as i32, 0) } == 0
                || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
    }
    #[cfg(windows)]
    {
        os::windows::alive(pid)
    }
}
fn terminate(pid: u32, birth: &str) {
    if process_birth(pid).is_ok_and(|v| v == birth) {
        #[cfg(unix)]
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        };
        #[cfg(windows)]
        os::windows::terminate(pid);
    }
}
pub fn guard(state: &Path, parent: u32, child: u32, birth: &str) -> Result<()> {
    let parent_birth = process_birth(parent)?;
    let mut wall = crate::now();
    let mut heartbeat = Instant::now();
    let mut last_update = 0;
    let mut suspend = crate::recovery::Gap::default();
    loop {
        let now = crate::now();
        if suspend.poll(true) { heartbeat = Instant::now(); }
        let status = read_bounded(&state.join("status.json"), 65536)
            .and_then(|v| serde_json::from_slice::<crate::Status>(&v).map_err(|e| e.to_string()));
        if let Ok(ref status) = status {
            if status.updated_at != last_update {
                last_update = status.updated_at;
                heartbeat = Instant::now();
            }
        }
        let expired = status
            .as_ref()
            .is_ok_and(|s| s.root_in_use && s.root.as_ref().is_none_or(|r| now >= r.expires_at));
        if !alive(parent)
            || process_birth(parent).ok().as_deref() != Some(&parent_birth)
            || now + 5 < wall
            || heartbeat.elapsed() > Duration::from_secs(30)
            || expired
        {
            let reason = if !alive(parent) {
                "Controller exited; resolver stopped"
            } else if now + 5 < wall {
                "System clock moved backwards; resolver stopped"
            } else if expired {
                "Verified root expired; resolver stopped"
            } else {
                "Controller stopped responding; resolver stopped"
            };
            let _ = atomic_write(
                &state.join("last-error.json"),
                &serde_json::to_vec(&json!({"at":now,"message":reason})).unwrap_or_default(),
            );
            terminate(child, birth);
            if alive(parent) {
                terminate(parent, &parent_birth);
            }
            return Ok(());
        }
        wall = now;
        std::thread::sleep(Duration::from_millis(150));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn removal_needs_confirmation_and_a_consumed_snapshot() {
        let state = std::env::temp_dir().join(format!("kdns-removal-{}", std::process::id()));
        fs::create_dir(&state).unwrap();
        assert!(confirm_removal(&state, &json!({"stopped":true})).is_err());
        let receipt = json!({"restored":true});
        assert!(confirm_removal(&state, &receipt).is_ok());
        fs::write(state.join("network.json"), b"{}").unwrap();
        assert!(confirm_removal(&state, &receipt).is_err());
        fs::remove_dir_all(state).unwrap();
    }
    #[test]
    fn restore_waits_for_exclusive_control_and_leaves_restart_disabled() {
        let directory = std::env::temp_dir().join(format!("kdns-restore-{}-{}", std::process::id(), crate::now()));
        fs::create_dir_all(&directory).unwrap();
        let paths = Paths { project: directory.clone(), state: directory.clone() };
        let controller = crate::Lock::acquire(&paths).unwrap();
        assert!(restore_exclusive(&paths, || Err("still running".into()), || panic!("raced the controller")).is_err());
        assert!(restore_exclusive(&paths, || Ok(()), || panic!("controller still owns lock")).is_err());
        assert!(preferences::load(&paths).unwrap().enabled);
        assert!(restore_exclusive(&paths, || { drop(controller); Ok(()) }, || {
            assert!(crate::Lock::acquire(&paths).is_err());
            assert!(!preferences::load(&paths).unwrap().enabled);
            Ok(json!({"restored":false}))
        }).is_err());
        assert!(!preferences::load(&paths).unwrap().enabled);
        assert!(restore_exclusive(&paths, || panic!("inactive controller"), || Ok(json!({"restored":true}))).is_ok());
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn restoration_requires_an_explicit_route_without_local_resolver_entries() {
        let network_restored = |value: &Value| restore_check(value) == RestoreCheck::Confirmed;
        let network = |servers: Value| json!({"route":{"local_default":false,"default_servers":servers}});
        assert_eq!(restore_check(&network(json!(["192.0.2.1","192.0.2.2","::ffff:127.0.0.1"]))), RestoreCheck::LoopbackServer);
        assert_eq!(restore_check(&network(json!(["192.0.2.1","192.0.2.2","::"]))), RestoreCheck::InvalidServer);
        assert_eq!(restore_check(&json!({"error":"private"})), RestoreCheck::InspectionFailed);
        for servers in [json!([]), json!([null]), json!(["invalid"]), json!(["192.0.2.1","127.0.0.1"]),
            json!(["0:0:0:0:0:0:0:1"]), json!(["::ffff:127.0.0.1"]), json!(["::"]),
            json!(["127.0.0.53"]), json!(["255.255.255.255"]), json!(["ff02::1"])] {
            assert!(!network_restored(&network(servers)));
        }
        assert!(!network_restored(&json!({"pending":true})));
        assert!(!network_restored(&json!({"error":"incomplete","route":{"local_default":false,"default_servers":["192.0.2.1"]}})));
        assert!(!network_restored(&json!({"route":{"local_default":true,"default_servers":["192.0.2.1"]}})));
        assert!(network_restored(&network(json!(["192.0.2.1", "fe80::1%12"]))));
        // Third-party loopback proxies (e.g. 127.0.0.2 or Cloudflare WARP 127.0.2.2)
        // are distinct from KORBEN DNS's 127.0.0.1 / ::1 and must not block restoration.
        let with_third_party = network(json!(["192.0.2.1", "127.0.0.2", "192.0.2.2"]));
        assert_eq!(restore_check(&with_third_party), RestoreCheck::Confirmed);
        assert_eq!(
            third_party_loopback_dns(&with_third_party),
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)))
        );
        assert!(!korben_dns_active(&with_third_party));
        assert_eq!(restore_check(&network(json!(["127.0.2.2", "127.0.2.3"]))), RestoreCheck::Confirmed);
        assert!(korben_dns_active(&network(json!(["192.0.2.1", "127.0.0.1"]))));
        assert!(korben_dns_active(&network(json!(["192.0.2.1", "::ffff:127.0.0.1"]))));
        assert_eq!(third_party_loopback_dns(&network(json!(["127.0.0.1", "::1", "127.0.0.53"]))), None);
    }
    #[test]
    fn stale_capture_files_are_swept_and_live_ones_kept() {
        let state = std::env::temp_dir().join(format!("kdns-sweep-{}", std::process::id()));
        fs::create_dir_all(&state).unwrap();
        let stale = state.join("capture-4294967295-7");
        let live = state.join(format!("capture-{}-1", std::process::id()));
        let other = state.join("capture-notapid");
        let unrelated = state.join("status.json");
        for path in [&stale, &live, &other, &unrelated] {
            fs::write(path, b"x").unwrap();
        }
        sweep_captures(&state);
        assert!(!stale.exists(), "a capture of a dead process is removed");
        assert!(live.exists(), "a capture of a live process is kept");
        assert!(other.exists(), "an unparsable name is left alone");
        assert!(unrelated.exists());
        let _ = fs::remove_dir_all(&state);
    }
}
