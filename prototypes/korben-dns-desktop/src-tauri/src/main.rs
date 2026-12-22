#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use korben_dns_core::{ipc, os, preferences, runtime, service, trust, Paths};
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use tauri::{
    image::Image,
    menu::{Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter, Manager,
};
use tauri_plugin_autostart::ManagerExt;
static SESSION_OPENED: AtomicBool = AtomicBool::new(false);
const PATREON_URL: &str = "https://www.patreon.com/Korben";
const KORBEN_SITE_URL: &str = "https://korben.info";
const DNS_SITE_URL: &str = "https://dns.korben.info/";
const DNS_RELEASES_URL: &str = "https://dns.korben.info/versions/";

const TRAY_ICON_ACTIVE: &[u8] = include_bytes!("../icons/tray-active.png");
const TRAY_ICON_DOT: &[u8] = include_bytes!("../icons/tray-dot.png");
const TRAY_ICON_WARNING: &[u8] = include_bytes!("../icons/tray-warning.png");
const TRAY_ICON_OFF: &[u8] = include_bytes!("../icons/tray-off.png");
const TRAY_ICON_ERROR: &[u8] = include_bytes!("../icons/tray-error.png");

#[derive(Clone, Copy, PartialEq, Eq)]
enum TrayVisual {
    Active,
    Dot,
    Warning,
    Off,
    Error,
}

struct TrayControls {
    fr: bool,
    status_item: MenuItem<tauri::Wry>,
    enable_item: MenuItem<tauri::Wry>,
    disable_item: MenuItem<tauri::Wry>,
    pause_sub: Submenu<tauri::Wry>,
    resume_filters_item: MenuItem<tauri::Wry>,
    last_visual: std::sync::Mutex<Option<TrayVisual>>,
}

fn classify_tray(snapshot: &Value, fr: bool) -> (TrayVisual, String, bool, bool, u64) {
    let installed = snapshot["installed"].as_bool().unwrap_or(false);
    let status = &snapshot["status"];
    let running = status["running"].as_bool().unwrap_or(false);
    let phase = status["phase"].as_str().unwrap_or("");
    let mode = status["resolution_mode"].as_str().unwrap_or("direct");
    let yielded = status["network_dns_yielded"].as_bool().unwrap_or(false);
    let fb_label = status["fallback_label"].as_str();
    let health = status["health"]["state"].as_str().unwrap_or("");
    let filters_enabled = snapshot["preferences"]["filtering"]["enabled"]
        .as_bool()
        .unwrap_or(false);
    let now_s = korben_dns_core::now();
    let paused_until = status["filters_paused_until"].as_u64().unwrap_or(0);
    let paused_remaining = paused_until.saturating_sub(now_s);
    let filters_paused = filters_enabled && paused_remaining > 0;

    if !installed || (!running && matches!(phase, "paused" | "stopped" | "")) {
        let label = if fr { "DNS désactivé" } else { "DNS disabled" }.to_owned();
        return (TrayVisual::Off, label, false, filters_enabled, 0);
    }
    if matches!(phase, "error" | "unavailable")
        || status["clock_wrong"].as_bool().unwrap_or(false)
        || matches!(health, "degraded" | "recovering")
    {
        let label = if fr {
            "Erreur DNS · Ouvrir pour vérifier"
        } else {
            "DNS error · Open to check"
        }
        .to_owned();
        return (TrayVisual::Error, label, running, filters_enabled, 0);
    }
    if yielded || mode == "network" {
        let label = if fr {
            "DNS du réseau (temporaire)"
        } else {
            "Network DNS (temporary)"
        }
        .to_owned();
        return (TrayVisual::Warning, label, true, filters_enabled, 0);
    }
    if filters_paused {
        let mins = (paused_remaining + 59) / 60;
        let label = if fr {
            format!("Filtres en pause ({mins} min)")
        } else {
            format!("Filters paused ({mins} min)")
        };
        return (TrayVisual::Warning, label, true, true, mins);
    }
    if mode == "encrypted" {
        let name = fb_label.unwrap_or("DoT");
        let label = if fr {
            format!("DNS actif · {name} (DoT)")
        } else {
            format!("DNS active · {name} (DoT)")
        };
        return (TrayVisual::Dot, label, true, filters_enabled, 0);
    }
    let label = if fr {
        "DNS actif · Résolution directe"
    } else {
        "DNS active · Direct recursion"
    }
    .to_owned();
    (TrayVisual::Active, label, true, filters_enabled, 0)
}

fn update_tray_from_snapshot(app: &tauri::AppHandle, snapshot: &Value) {
    let Some(ctrl) = app.try_state::<TrayControls>() else {
        return;
    };
    let (visual, label, running, filters_enabled, paused_mins) = classify_tray(snapshot, ctrl.fr);
    let _ = ctrl.status_item.set_text(format!("● {label}"));
    let _ = ctrl.enable_item.set_enabled(!running);
    let _ = ctrl.disable_item.set_enabled(running);
    let _ = ctrl
        .pause_sub
        .set_enabled(running && filters_enabled && paused_mins == 0);
    let _ = ctrl
        .resume_filters_item
        .set_enabled(running && filters_enabled && paused_mins > 0);
    let resume_text = if paused_mins > 0 {
        if ctrl.fr {
            format!("Reprendre les filtres ({paused_mins} min)")
        } else {
            format!("Resume filters ({paused_mins} min)")
        }
    } else if ctrl.fr {
        "Reprendre les filtres".to_owned()
    } else {
        "Resume filters".to_owned()
    };
    let _ = ctrl.resume_filters_item.set_text(resume_text);
    if let Some(tray) = app.tray_by_id("korben-dns") {
        let _ = tray.set_tooltip(Some(format!("KORBEN DNS — {label}")));
        let mut prev = ctrl.last_visual.lock().unwrap_or_else(|e| e.into_inner());
        if *prev != Some(visual) {
            let bytes = match visual {
                TrayVisual::Active => TRAY_ICON_ACTIVE,
                TrayVisual::Dot => TRAY_ICON_DOT,
                TrayVisual::Warning => TRAY_ICON_WARNING,
                TrayVisual::Off => TRAY_ICON_OFF,
                TrayVisual::Error => TRAY_ICON_ERROR,
            };
            if let Ok(img) = Image::from_bytes(bytes) {
                let _ = tray.set_icon(Some(img));
                *prev = Some(visual);
            }
        }
    }
}

#[tauri::command]
fn open_support_url(target: Option<String>) -> Result<()> {
    let url = match target.as_deref() {
        None | Some("patreon") => PATREON_URL,
        Some("site") => KORBEN_SITE_URL,
        Some("download") => DNS_SITE_URL,
        Some("releases") => DNS_RELEASES_URL,
        _ => return Err("Unsupported link target".into()),
    };
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut c = std::process::Command::new(os::windows::system_dir().join("rundll32.exe"));
        c.args(["url.dll,FileProtocolHandler", url]);
        os::hide_console(&mut c);
        c
    };
    #[cfg(target_os = "linux")]
    let mut command = {
        let bin = if std::path::Path::new("/usr/bin/xdg-open").is_file() {
            "/usr/bin/xdg-open"
        } else {
            "xdg-open"
        };
        let mut c = std::process::Command::new(bin);
        c.arg(url);
        c
    };
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut c = std::process::Command::new("/usr/bin/open");
        c.arg(url);
        c
    };
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn startup_dns(app: &tauri::AppHandle) -> bool {
    // User-owned UI preference; privileged services never read this path.
    let Ok(dir) = app.path().app_config_dir() else {
        return false;
    };
    let file = dir.join("startup-dns.json");
    if !file.exists() {
        return true;
    }
    korben_dns_core::read_bounded(&file, 1024)
        .ok()
        .and_then(|data| serde_json::from_slice::<bool>(&data).ok())
        .unwrap_or(false)
}
#[tauri::command]
fn set_startup_dns(app: tauri::AppHandle, enabled: bool) -> Result<bool> {
    let _op = Operation::take()?;
    let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    korben_dns_core::atomic_write(
        &dir.join("startup-dns.json"),
        if enabled { b"true" } else { b"false" },
    )?;
    Ok(enabled)
}
fn window_at_login(app: &tauri::AppHandle) -> bool {
    // User-owned UI preference. Off by default: automatic launches stay in the tray.
    let Ok(dir) = app.path().app_config_dir() else {
        return false;
    };
    korben_dns_core::read_bounded(&dir.join("window-at-login.json"), 1024)
        .ok()
        .and_then(|data| serde_json::from_slice::<bool>(&data).ok())
        .unwrap_or(false)
}
#[tauri::command]
fn set_window_at_login(app: tauri::AppHandle, enabled: bool) -> Result<bool> {
    let _op = Operation::take()?;
    let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    korben_dns_core::atomic_write(
        &dir.join("window-at-login.json"),
        if enabled { b"true" } else { b"false" },
    )?;
    Ok(enabled)
}
fn auto_check_updates(app: &tauri::AppHandle) -> bool {
    // Opt-in only (off by default): zero unrequested outbound connections.
    let Ok(dir) = app.path().app_config_dir() else {
        return false;
    };
    korben_dns_core::read_bounded(&dir.join("auto-check-updates.json"), 1024)
        .ok()
        .and_then(|data| serde_json::from_slice::<bool>(&data).ok())
        .unwrap_or(false)
}
#[tauri::command]
fn set_auto_check_updates(app: tauri::AppHandle, enabled: bool) -> Result<bool> {
    let _op = Operation::take()?;
    let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    korben_dns_core::atomic_write(
        &dir.join("auto-check-updates.json"),
        if enabled { b"true" } else { b"false" },
    )?;
    Ok(enabled)
}
#[tauri::command]
async fn check_updates(app: tauri::AppHandle) -> Result<Value> {
    worker(move || {
        let p = cache(&app)?;
        let res = korben_dns_core::updates::check_now(&p, env!("CARGO_PKG_VERSION"))?;
        serde_json::to_value(res).map_err(|e| e.to_string())
    })
    .await
}
/// Returns true when a StatusNotifier watcher is owned on the session bus and
/// reports a registered host (e.g. xfce4-panel Status Tray, Plasma, AppIndicator).
/// Creating a libayatana-appindicator tray icon before the watcher/host is ready
/// at session login triggers its legacy GtkStatusIcon fallback, leaving duplicate
/// icons in XFCE's Status Tray plugin once the panel finishes starting.
#[cfg(target_os = "linux")]
fn tray_host_ready_on(connection: &zbus::blocking::Connection) -> bool {
    use zbus::{
        blocking::fdo::{DBusProxy, PropertiesProxy},
        names::{BusName, InterfaceName},
    };
    let Ok(proxy) = DBusProxy::new(connection) else {
        return false;
    };
    let Ok(name) = BusName::try_from("org.kde.StatusNotifierWatcher") else {
        return false;
    };
    if !proxy.name_has_owner(name).unwrap_or(false) {
        return false;
    }
    let Ok(props) = PropertiesProxy::new(
        connection,
        "org.kde.StatusNotifierWatcher",
        "/StatusNotifierWatcher",
    ) else {
        return true;
    };
    let Ok(iface) = InterfaceName::try_from("org.kde.StatusNotifierWatcher") else {
        return true;
    };
    match props.get(iface, "IsStatusNotifierHostRegistered") {
        Ok(value) => bool::try_from(value).unwrap_or(true),
        Err(_) => true,
    }
}
#[cfg(target_os = "linux")]
fn tray_host_ready_now() -> bool {
    zbus::blocking::Connection::session()
        .map(|connection| tray_host_ready_on(&connection))
        .unwrap_or(false)
}
/// Waits for a StatusNotifier host, the D-Bus service that displays tray icons
/// on Linux desktops. GNOME has none without an extension, and at login the
/// shell can register its host shortly after autostart applications begin.
#[cfg(target_os = "linux")]
fn tray_host_appears(timeout: std::time::Duration) -> bool {
    let Ok(connection) = zbus::blocking::Connection::session() else {
        return false;
    };
    let deadline = std::time::Instant::now() + timeout;
    let mut waited = false;
    loop {
        if QUITTING.load(Ordering::Acquire) {
            return false;
        }
        if tray_host_ready_on(&connection) {
            if waited {
                // Give a freshly-started panel a moment to wire its SNI host
                // before libayatana-appindicator registers our item.
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        waited = true;
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}
use tauri_plugin_dialog::DialogExt;
static MUTATING: AtomicBool = AtomicBool::new(false);
static QUITTING: AtomicBool = AtomicBool::new(false);
static EXIT_ALLOWED: AtomicBool = AtomicBool::new(false);
static SERVICE_ACCESS: std::sync::Mutex<()> = std::sync::Mutex::new(());
static LAST_RESTORE_CHECK: std::sync::Mutex<Option<service::RestoreCheck>> = std::sync::Mutex::new(None);
struct ClipboardState(std::sync::Mutex<Option<arboard::Clipboard>>);
type Result<T> = std::result::Result<T, String>;
struct Operation;
impl Operation {
    fn take() -> Result<Self> {
        if QUITTING.load(Ordering::Acquire) {
            return Err("Application shutdown in progress".into());
        }
        if MUTATING.swap(true, Ordering::AcqRel) {
            Err("Another action is in progress".into())
        } else {
            Ok(Self)
        }
    }
}
impl Drop for Operation {
    fn drop(&mut self) {
        MUTATING.store(false, Ordering::Release);
    }
}
async fn worker<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
}
fn cache(app: &tauri::AppHandle) -> Result<Paths> {
    Paths::new(
        &app.path()
            .resource_dir()
            .map_err(|e| e.to_string())?
            .join("engine"),
        &app.path().app_cache_dir().map_err(|e| e.to_string())?,
    )
}
fn executable(app: &tauri::AppHandle) -> Result<PathBuf> {
    let p = cache(app)?;
    let name = if cfg!(windows) {
        "bin/dns-personnel.exe"
    } else {
        "bin/dns-personnel"
    };
    if cfg!(target_os = "linux") && std::env::var_os("APPIMAGE").is_some() {
        // An AppImage lives in a user-writable FUSE mount. Extracting the
        // payload into the user's cache and asking pkexec to run it would let
        // any process of the same account swap the binary between the manifest
        // check and the authorization dialog. Only the packaged installation
        // (root-owned /usr/lib/KORBEN DNS/engine) is allowed to be elevated.
        return Err("KORBEN DNS must be installed from its .deb or .rpm package; the AppImage form cannot install the system service.".into());
    }
    Ok(p.project.join(name))
}
fn install(app: &tauri::AppHandle, repair: bool) -> Result<()> {
    let exe = executable(app)?;
    if !exe.is_file() {
        return Err("The installation is incomplete. Reinstall KORBEN DNS.".into());
    }
    let mut args = vec!["install-service".into(), "--owner".into(), os::owner()?];
    if repair {
        args.push("--repair".into());
    }
    os::elevate(&exe, &args)
}
fn attached_view(app: &tauri::AppHandle) -> Result<Value> {
    let mode = (!SESSION_OPENED.load(Ordering::Acquire)).then(|| startup_dns(app));
    let view = service::open_ui(std::process::id(), mode)?;
    SESSION_OPENED.store(true, Ordering::Release);
    if view.get("status").is_some() {
        Ok(view)
    } else {
        service::call(&ipc::Request::Inspect)
    }
}
fn snapshot_sync(app: &tauri::AppHandle) -> Value {
    let _access = SERVICE_ACCESS.lock().unwrap_or_else(|e| e.into_inner());
    let response = if QUITTING.load(Ordering::Acquire) {
        service::call(&ipc::Request::Inspect)
    } else {
        attached_view(app)
    };
    with_app_settings(app, service::ui_info(response))
}
fn with_app_settings(app: &tauri::AppHandle, mut snapshot: Value) -> Value {
    use korben_dns_core::startup_diagnostics::{observe, Failure};
    static LAST_FAILURE: std::sync::Mutex<Option<Failure>> = std::sync::Mutex::new(None);
    snapshot["startup_diagnostics"] = observe(&snapshot, &mut LAST_FAILURE.lock().unwrap_or_else(|error| error.into_inner()));
    let mut check = LAST_RESTORE_CHECK.lock().unwrap_or_else(|error| error.into_inner());
    if snapshot["installed"] == false || snapshot["owner_matches"] == false || snapshot["status"]["running"] == true {
        *check = None;
    }
    snapshot["startup_diagnostics"]["last_restore_check"] = json!(*check);
    drop(check);
    snapshot["language"] = json!(if os::french(&os::current_language()) {
        "fr"
    } else {
        "en"
    });
    snapshot["platform"] = json!(std::env::consts::OS);
    snapshot["app_version"] = json!(env!("CARGO_PKG_VERSION"));
    snapshot["autostart"] = json!(app.autolaunch().is_enabled().ok());
    snapshot["startup_dns"] = json!(startup_dns(app));
    snapshot["window_at_login"] = json!(window_at_login(app));
    snapshot["auto_check_updates"] = json!(auto_check_updates(app));
    update_tray_from_snapshot(app, &snapshot);
    snapshot
}
#[tauri::command]
async fn snapshot(app: tauri::AppHandle) -> Result<Value> {
    worker(move || Ok(snapshot_sync(&app))).await
}
#[tauri::command]
async fn power(app: tauri::AppHandle, enabled: bool) -> Result<Value> {
    worker(move || {
        let _op = Operation::take()?;
        let _access = SERVICE_ACCESS.lock().unwrap_or_else(|error| error.into_inner());
        SESSION_OPENED.store(true, Ordering::Release);
        if enabled && service::installation_missing()? {
            install(&app, false)?;
        }
        let snapshot = if enabled {
            let view = service::open_ui(std::process::id(), Some(true))?;
            if view.get("status").is_some() {
                view
            } else {
                service::call(&ipc::Request::Start)?
            }
        } else {
            service::attach_ui(std::process::id())?;
            service::call(&ipc::Request::Stop)?
        };
        Ok(with_app_settings(&app, snapshot))
    })
    .await
}
#[tauri::command]
async fn configure(preferences: preferences::Preferences) -> Result<Value> {
    worker(move || {
        let _op = Operation::take()?;
        service::call(&ipc::Request::Configure { preferences })
    })
    .await
}
#[tauri::command]
async fn refresh_filters() -> Result<Value> {
    worker(|| service::call(&ipc::Request::RefreshFilters)).await
}
#[tauri::command]
async fn pause_filters(app: tauri::AppHandle, seconds: u64) -> Result<Value> {
    worker(move || {
        let _op = Operation::take()?;
        let view = service::call(&ipc::Request::PauseFilters { seconds })?;
        Ok(with_app_settings(&app, view))
    })
    .await
}
#[tauri::command]
async fn flush_domain(domain: String) -> Result<Value> {
    worker(move || service::call(&ipc::Request::FlushDomain { domain })).await
}
#[tauri::command]
async fn add_dnssec_exception(app: tauri::AppHandle, domain: String, seconds: u64) -> Result<Value> {
    worker(move || {
        let _op = Operation::take()?;
        let view = service::call(&ipc::Request::AddDnssecException { domain, seconds })?;
        Ok(with_app_settings(&app, view))
    })
    .await
}
#[tauri::command]
async fn remove_dnssec_exception(app: tauri::AppHandle, domain: String) -> Result<Value> {
    worker(move || {
        let _op = Operation::take()?;
        let view = service::call(&ipc::Request::RemoveDnssecException { domain })?;
        Ok(with_app_settings(&app, view))
    })
    .await
}
#[tauri::command]
async fn check_filter(domain: String) -> Result<Value> {
    worker(move || service::call(&ipc::Request::CheckFilter { domain })).await
}
#[tauri::command]
async fn connection_test(domain: Option<String>) -> Result<Value> {
    worker(move || Ok(runtime::connection_test_domain(domain.as_deref()))).await
}
#[tauri::command]
async fn repair_system_dns(app: tauri::AppHandle) -> Result<Value> {
    worker(move || {
        let _op = Operation::take()?;
        let _access = SERVICE_ACCESS.lock().unwrap_or_else(|error| error.into_inner());
        let view = service::call(&ipc::Request::RepairSystemDns)?;
        Ok(with_app_settings(&app, view))
    })
    .await
}
#[tauri::command]
async fn doh_test(app: tauri::AppHandle) -> Result<Value> {
    worker(move || {
        let p = cache(&app)?;
        let cert = service::call(&ipc::Request::Certificate)?;
        let ca = p.state.join("test-ca.pem");
        korben_dns_core::atomic_write(
            &ca,
            cert["ca_pem"]
                .as_str()
                .ok_or("Certificate unavailable")?
                .as_bytes(),
        )?;
        let result = runtime::doh_test(&p, 8443, "korben.info", "A", &ca);
        let _ = std::fs::remove_file(ca);
        result
    })
    .await
}
#[tauri::command]
async fn enroll_doh(app: tauri::AppHandle, enabled: bool) -> Result<Value> {
    worker(move || {
        let _op = Operation::take()?;
        let p = cache(&app)?;
        let cert = service::call(&ipc::Request::Certificate)?;
        #[cfg(not(windows))]
        os::elevate(
            &executable(&app)?,
            &[if enabled {
                "trust-system"
            } else {
                "untrust-system"
            }
            .into()],
        )?;
        trust::user(
            &p,
            cert["ca_pem"].as_str().ok_or("Certificate unavailable")?,
            enabled,
        )
    })
    .await
}
#[tauri::command]
async fn clear_activity() -> Result<Value> {
    worker(|| service::call(&ipc::Request::ClearActivity)).await
}
#[tauri::command]
async fn repair(app: tauri::AppHandle) -> Result<Value> {
    worker(move || {
        let _op = Operation::take()?;
        let _access = SERVICE_ACCESS.lock().unwrap_or_else(|error| error.into_inner());
        install(&app, true)?;
        Ok(with_app_settings(&app, attached_view(&app)?))
    })
    .await
}
/// Offered when the service stopped answering while the system still points
/// at it: pauses the service and restores the previous network DNS settings.
#[tauri::command]
async fn restore_network(app: tauri::AppHandle, quit_after: bool) -> Result<Value> {
    worker(move || {
        let _op = Operation::take()?;
        let _access = SERVICE_ACCESS.lock().unwrap_or_else(|error| error.into_inner());
        if !service::can_restore() {
            return Err("This resolver belongs to another user".into());
        }
        SESSION_OPENED.store(true, Ordering::Release);
        *LAST_RESTORE_CHECK.lock().unwrap_or_else(|error| error.into_inner()) = None;
        os::elevate(&executable(&app)?, &["restore-network".into()]).map_err(|error| {
            if error == korben_dns_core::STATE_ENTRY_BLOCKED {
                error
            } else {
                "RESTORE_FAILED".to_owned()
            }
        })?;
        let check = os::network(&service::paths(), "inspect")
            .map(|network| service::restore_check(&network))
            .unwrap_or(service::RestoreCheck::InspectionFailed);
        *LAST_RESTORE_CHECK.lock().unwrap_or_else(|error| error.into_inner()) = Some(check);
        if matches!(check, service::RestoreCheck::LoopbackServer | service::RestoreCheck::LocalDefault) {
            return Err("RESTORE_LOCAL_DNS".into());
        }
        if check != service::RestoreCheck::Confirmed {
            return Err("RESTORE_UNCONFIRMED".into());
        }
        if quit_after {
            QUITTING.store(true, Ordering::Release);
            EXIT_ALLOWED.store(true, Ordering::Release);
            app.exit(0);
        }
        Ok(json!({"restored":true}))
    })
    .await
}
#[tauri::command]
async fn uninstall(app: tauri::AppHandle) -> Result<Value> {
    worker(move || {
        let _op = Operation::take()?;
        if let (Ok(p), Ok(cert)) = (cache(&app), service::call(&ipc::Request::Certificate)) {
            let _ = trust::user(&p, cert["ca_pem"].as_str().unwrap_or_default(), false);
        }
        os::elevate(
            &executable(&app)?,
            &["uninstall-service".into(), "--owner".into(), os::owner()?],
        )?;
        let _ = app.autolaunch().disable();
        Ok(snapshot_sync(&app))
    })
    .await
}
#[tauri::command]
fn autostart(app: tauri::AppHandle, enabled: bool) -> Result<bool> {
    if enabled {
        app.autolaunch().enable()
    } else {
        app.autolaunch().disable()
    }
    .map_err(|e| e.to_string())?;
    Ok(enabled)
}
#[tauri::command]
async fn export_diagnostics(app: tauri::AppHandle) -> Result<Value> {
    worker(move || {
        let _op = Operation::take()?;
        let snapshot = snapshot_sync(&app);
        let trusted = cache(&app).ok().and_then(|paths| {
            let certificate = service::call(&ipc::Request::Certificate).ok()?;
            Some(trust::enrolled(&paths, certificate["ca_pem"].as_str()?))
        });
        let port = snapshot["status"]["port"].as_u64()
            .and_then(|value| u16::try_from(value).ok()).filter(|port| *port != 0).unwrap_or(53);
        let mut report = korben_dns_core::network_diagnostics::summary(&snapshot, &snapshot["network"]);
        report["startup_diagnostics"] = snapshot["startup_diagnostics"].clone();
        let network = korben_dns_core::network_diagnostics::capture(&service::paths(), port);
        report["authority_network"] = json!(network);
        report["doh_trusted"] = json!(trusted);
        let file = app.dialog().file().set_file_name("KORBEN-DNS-diagnostic.json")
            .add_filter("JSON", &["json"]).blocking_save_file();
        let Some(file) = file else { return Ok(Value::Null) };
        let path = file.into_path().map_err(|error| error.to_string())?;
        korben_dns_core::atomic_write(&path, &serde_json::to_vec_pretty(&report).map_err(|error| error.to_string())?)?;
        Ok(json!({"authority_access_denied_10013":network.authority_access_denied_10013}))
    }).await
}
#[tauri::command]
fn hide(app: tauri::AppHandle) -> Result<()> {
    app.get_webview_window("main")
        .ok_or("Window unavailable")?
        .hide()
        .map_err(|e| e.to_string())
}
#[tauri::command]
async fn quit(app: tauri::AppHandle) -> Result<()> {
    let handle = app.clone();
    let result = worker(move || {
        let _op = Operation::take()?;
        if QUITTING.swap(true, Ordering::AcqRel) {
            return Err("Application is already stopping".into());
        }
        let _ = handle.emit("quit-intent", ());
        let _access = SERVICE_ACCESS.lock().unwrap_or_else(|error| error.into_inner());
        let shutdown = service::shutdown_ui();
        if let Err(error) = shutdown {
            // If the service is already down or unreachable, only require an
            // elevated recovery when KORBEN DNS's localhost DNS is still active.
            let paths = service::paths();
            let needs_restore = os::network(&paths, "inspect")
                .map(|network| service::korben_dns_active(&network))
                .unwrap_or(true);
            if needs_restore {
                if service::can_restore() {
                    if let Err(restore_err) = executable(&handle)
                        .and_then(|exe| os::elevate(&exe, &["restore-network".into()]))
                    {
                        QUITTING.store(false, Ordering::Release);
                        return Err(if restore_err == korben_dns_core::STATE_ENTRY_BLOCKED {
                            restore_err
                        } else {
                            "RESTORE_FAILED".to_owned()
                        });
                    }
                } else {
                    QUITTING.store(false, Ordering::Release);
                    return Err(error);
                }
            }
        }
        EXIT_ALLOWED.store(true, Ordering::Release);
        handle.exit(0);
        Ok(())
    })
    .await;
    if let Err(ref error) = result {
        show(&app, false);
        let _ = app.emit("quit-error", error);
    }
    result
}
fn request_quit(app: &tauri::AppHandle) {
    if QUITTING.load(Ordering::Acquire) { return; }
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = quit(handle).await;
    });
}
#[tauri::command]
fn copy(value: String, state: tauri::State<'_, ClipboardState>) -> Result<()> {
    if value.len() > 4096 {
        return Err("Clipboard value too long".into());
    }
    let mut clipboard = state.0.lock().map_err(|e| e.to_string())?;
    if clipboard.is_none() {
        *clipboard = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
    }
    clipboard
        .as_mut()
        .unwrap()
        .set_text(value)
        .map_err(|e| e.to_string())
}
#[cfg(target_os = "linux")]
fn is_wayland() -> bool {
    if std::env::var("GDK_BACKEND")
        .map(|v| v.eq_ignore_ascii_case("x11"))
        .unwrap_or(false)
    {
        return false;
    }
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var("XDG_SESSION_TYPE")
            .map(|v| v.eq_ignore_ascii_case("wayland"))
            .unwrap_or(false)
}
#[tauri::command]
fn resize(app: tauri::AppHandle, settings: bool) -> Result<()> {
    if let Some(w) = app.get_webview_window("main") {
        let wanted: (f64, f64) = if settings { (900., 720.) } else { (400., 720.) };
        let monitor = w
            .current_monitor()
            .ok()
            .flatten()
            .or_else(|| w.primary_monitor().ok().flatten());
        let available = monitor
            .as_ref()
            .map(|m| {
                (
                    m.work_area().size.width as f64 / m.scale_factor() - 16.,
                    m.work_area().size.height as f64 / m.scale_factor() - 48.,
                )
            })
            .unwrap_or((1920., 1080.));
        let size = (
            wanted.0.min(available.0.max(320.)),
            wanted.1.min(available.1.max(320.)),
        );
        w.set_min_size(Some(tauri::LogicalSize::new(
            (if settings { 700_f64 } else { 360_f64 }).min(size.0),
            420_f64.min(size.1),
        )))
        .map_err(|e| e.to_string())?;
        if w.is_maximized().unwrap_or(false) {
            return Ok(());
        }
        w.set_size(tauri::LogicalSize::new(size.0, size.1))
            .map_err(|e| e.to_string())?;
        #[cfg(target_os = "linux")]
        let can_position = !is_wayland();
        #[cfg(not(target_os = "linux"))]
        let can_position = true;
        if can_position {
            if let Some(monitor) = monitor {
                let area = monitor.work_area();
                let outer = w.outer_size().map_err(|e| e.to_string())?;
                let position = w.outer_position().map_err(|e| e.to_string())?;
                let max_x = area.position.x + area.size.width as i32 - outer.width as i32;
                let max_y = area.position.y + area.size.height as i32 - outer.height as i32;
                w.set_position(tauri::PhysicalPosition::new(
                    position
                        .x
                        .clamp(area.position.x, max_x.max(area.position.x)),
                    position
                        .y
                        .clamp(area.position.y, max_y.max(area.position.y)),
                ))
                .map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}
fn show(app: &tauri::AppHandle, settings: bool) {
    if let Some(w) = app.get_webview_window("main") {
        #[cfg(target_os = "linux")]
        let was_visible = w.is_visible().unwrap_or(false);
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
        #[cfg(target_os = "linux")]
        if is_wayland() && !was_visible && !w.is_maximized().unwrap_or(false) {
            // Refresh GTK3/tao CSD headerbar input regions after showing a hidden Wayland window.
            let _ = w.set_resizable(false);
            let _ = w.set_resizable(true);
        }
        let _ = w.emit("navigate", if settings { "general" } else { "home" });
    }
}
fn install_tray(app: &tauri::AppHandle) -> Result<()> {
    if app.tray_by_id("korben-dns").is_some() {
        return Ok(());
    }
    let fr = os::french(&os::current_language());
    let status_item = MenuItem::with_id(app, "status", "● KORBEN DNS", false, None::<&str>)
        .map_err(|e| e.to_string())?;
    let sep1 = PredefinedMenuItem::separator(app).map_err(|e| e.to_string())?;
    let open = MenuItem::with_id(
        app,
        "open",
        if fr {
            "Ouvrir KORBEN DNS"
        } else {
            "Open KORBEN DNS"
        },
        true,
        None::<&str>,
    )
    .map_err(|e| e.to_string())?;
    let settings = MenuItem::with_id(
        app,
        "settings",
        if fr { "Réglages…" } else { "Settings…" },
        true,
        None::<&str>,
    )
    .map_err(|e| e.to_string())?;
    let on = MenuItem::with_id(
        app,
        "on",
        if fr { "Activer le DNS" } else { "Enable DNS" },
        true,
        None::<&str>,
    )
    .map_err(|e| e.to_string())?;
    let off = MenuItem::with_id(
        app,
        "off",
        if fr {
            "Désactiver le DNS"
        } else {
            "Disable DNS"
        },
        true,
        None::<&str>,
    )
    .map_err(|e| e.to_string())?;
    let sep2 = PredefinedMenuItem::separator(app).map_err(|e| e.to_string())?;
    let pause_5 =
        MenuItem::with_id(app, "pause-5", "5 min", true, None::<&str>).map_err(|e| e.to_string())?;
    let pause_15 = MenuItem::with_id(app, "pause-15", "15 min", true, None::<&str>)
        .map_err(|e| e.to_string())?;
    let pause_60 = MenuItem::with_id(
        app,
        "pause-60",
        if fr { "1 heure" } else { "1 hour" },
        true,
        None::<&str>,
    )
    .map_err(|e| e.to_string())?;
    let pause_sub = Submenu::with_id_and_items(
        app,
        "pause-filters",
        if fr {
            "Suspendre les filtres"
        } else {
            "Pause filters"
        },
        false,
        &[&pause_5, &pause_15, &pause_60],
    )
    .map_err(|e| e.to_string())?;
    let resume_filters_item = MenuItem::with_id(
        app,
        "resume-filters",
        if fr {
            "Reprendre les filtres"
        } else {
            "Resume filters"
        },
        false,
        None::<&str>,
    )
    .map_err(|e| e.to_string())?;
    let sep3 = PredefinedMenuItem::separator(app).map_err(|e| e.to_string())?;
    let exit = MenuItem::with_id(
        app,
        "quit",
        if fr {
            "Quitter KORBEN DNS"
        } else {
            "Quit KORBEN DNS"
        },
        true,
        None::<&str>,
    )
    .map_err(|e| e.to_string())?;
    let menu = Menu::with_items(
        app,
        &[
            &status_item,
            &sep1,
            &open,
            &settings,
            &on,
            &off,
            &sep2,
            &pause_sub,
            &resume_filters_item,
            &sep3,
            &exit,
        ],
    )
    .map_err(|e| e.to_string())?;
    app.manage(TrayControls {
        fr,
        status_item,
        enable_item: on,
        disable_item: off,
        pause_sub,
        resume_filters_item,
        last_visual: std::sync::Mutex::new(None),
    });
    let mut tray = TrayIconBuilder::with_id("korben-dns")
        .menu(&menu)
        .tooltip("KORBEN DNS")
        .show_menu_on_left_click(false);
    if let Ok(icon) = Image::from_bytes(TRAY_ICON_OFF) {
        tray = tray.icon(icon);
    } else if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.on_menu_event(|app, event| match event.id.as_ref() {
        "open" => show(app, false),
        "settings" => show(app, true),
        "quit" => request_quit(app),
        "pause-5" | "pause-15" | "pause-60" | "resume-filters" => {
            let secs = match event.id.as_ref() {
                "pause-5" => 300,
                "pause-15" => 900,
                "pause-60" => 3600,
                _ => 0,
            };
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = pause_filters(handle, secs).await;
            });
        }
        "on" | "off" => {
            show(app, false);
            let enabled = event.id.as_ref() == "on";
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = handle.emit("power-intent", enabled);
                let result = power(handle.clone(), enabled).await;
                let _ = handle.emit(
                    "power-result",
                    json!({"ok":result.is_ok(),"error":result.err()}),
                );
            });
        }
        _ => {}
    })
    .on_tray_icon_event(|tray, event| {
        if matches!(
            event,
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
        ) {
            show(tray.app_handle(), false);
        }
    })
    .build(app)
    .map_err(|e| e.to_string())?;
    Ok(())
}
fn main() {
    #[cfg(target_os = "linux")]
    if is_wayland() && std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        // WebKitGTK's DMA-BUF renderer can stall GTK3/Wayland titlebar button
        // input on recent GNOME/Mutter releases unless explicitly overridden.
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }
    tauri::Builder::default()
        .manage(ClipboardState(std::sync::Mutex::new(None)))
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            show(app, false)
        }))
        .plugin(
            tauri_plugin_autostart::Builder::new()
                .arg("--background")
                .app_name("KORBEN DNS")
                .build(),
        )
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            snapshot,
            power,
            configure,
            refresh_filters,
            pause_filters,
            flush_domain,
            add_dnssec_exception,
            remove_dnssec_exception,
            check_filter,
            connection_test,
            repair_system_dns,
            doh_test,
            enroll_doh,
            clear_activity,
            repair,
            uninstall,
            restore_network,
            autostart,
            set_startup_dns,
            set_window_at_login,
            set_auto_check_updates,
            check_updates,
            export_diagnostics,
            hide,
            quit,
            copy,
            open_support_url,
            resize
        ])
        .setup(|app| {
            #[cfg(not(target_os = "linux"))]
            let _ = resize(app.handle().clone(), false);
            // Keep the tray icon and menu state in sync even while the window stays hidden.
            {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    loop {
                        if QUITTING.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = snapshot_sync(&handle);
                        std::thread::sleep(std::time::Duration::from_secs(3));
                    }
                });
            }
            // A launch at login stays in the tray unless the user asked for the
            // window or no tray icon can be shown.
            let background = std::env::args().any(|v| v == "--background");
            let open_window_now = !background || window_at_login(app.handle());
            #[cfg(not(target_os = "linux"))]
            {
                let tray_result = install_tray(app.handle());
                if tray_result.is_err() || open_window_now {
                    show(app.handle(), false);
                }
            }
            #[cfg(target_os = "linux")]
            {
                if tray_host_ready_now() {
                    let tray_result = install_tray(app.handle());
                    if tray_result.is_err() || open_window_now {
                        show(app.handle(), false);
                        let _ = resize(app.handle().clone(), false);
                    }
                } else {
                    if open_window_now {
                        show(app.handle(), false);
                        let _ = resize(app.handle().clone(), false);
                    }
                    // Defer tray creation until the desktop's StatusNotifier host is
                    // ready on D-Bus so libayatana-appindicator never spawns a legacy
                    // GtkStatusIcon fallback alongside the SNI item (duplicate tray
                    // icon on XFCE session reopen).
                    let handle = app.handle().clone();
                    std::thread::spawn(move || {
                        let host_ready = tray_host_appears(std::time::Duration::from_secs(10));
                        if QUITTING.load(Ordering::Acquire) {
                            return;
                        }
                        let main_handle = handle.clone();
                        let _ = handle.run_on_main_thread(move || {
                            let tray_result = install_tray(&main_handle);
                            if tray_result.is_ok() {
                                let refresh_handle = main_handle.clone();
                                tauri::async_runtime::spawn_blocking(move || {
                                    let _ = snapshot_sync(&refresh_handle);
                                });
                            }
                            if (!host_ready || tray_result.is_err()) && !open_window_now {
                                show(&main_handle, false);
                                let _ = resize(main_handle.clone(), false);
                            }
                        });
                    });
                }
            }
            // An entry written by an earlier version may lack --background or point
            // to a former path. Rewrite it only if the user kept it enabled.
            if app.autolaunch().is_enabled().unwrap_or(false) {
                let _ = app.autolaunch().enable();
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("KORBEN DNS could not start")
        .run(|app, event| {
            if let tauri::RunEvent::ExitRequested { api, .. } = event {
                if !EXIT_ALLOWED.load(Ordering::Acquire) {
                    api.prevent_exit();
                    request_quit(app);
                }
            }
        });
}
