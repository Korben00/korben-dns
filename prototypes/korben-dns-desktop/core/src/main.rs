#![cfg_attr(windows, windows_subsystem = "windows")]
use korben_dns_core::{ipc, os, preferences, runtime, service, Paths, Result};
use std::path::PathBuf;
fn main() {
    if let Err(error) = execute() {
        eprintln!("{}", serde_json::json!({"error":error}));
        let code = if error == korben_dns_core::STATE_ENTRY_BLOCKED {
            korben_dns_core::STATE_ENTRY_BLOCKED_EXIT_CODE
        } else {
            1
        };
        std::process::exit(code);
    }
}
fn execute() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("info");
    let value = |flag: &str| -> Result<String> {
        args.iter()
            .position(|v| v == flag)
            .and_then(|i| args.get(i + 1))
            .cloned()
            .ok_or_else(|| format!("Missing {flag}"))
    };
    #[cfg(unix)]
    if let Some(caller) = std::env::var_os("PKEXEC_UID") {
        let owner = value("--owner").ok();
        if !os::elevated_request_allowed(&caller.to_string_lossy(), command, owner.as_deref()) {
            return Err("Operation not available through pkexec".into());
        }
    }
    let output = match command {
        "service" => {
            #[cfg(windows)]
            {
                os::windows::dispatch()?;
            }
            #[cfg(not(windows))]
            {
                service::run()?;
            }
            return Ok(());
        }
        "install-service" => {
            service::install(&value("--owner")?, args.iter().any(|v| v == "--repair"))?;
            serde_json::json!({"installed":true})
        }
        "uninstall-service" => {
            service::uninstall(&value("--owner")?)?;
            serde_json::json!({"uninstalled":true})
        }
        "remove-package" => {
            let state = service::base();
            #[cfg(windows)]
            {
                match os::windows::inspect_state_dir(&state) {
                    os::windows::StateDirTrust::Missing => {
                        if !service::installation_missing()? || os::windows::service_installed()? {
                            return Err(
                                "Repair the installation before removing its DNS settings".into(),
                            );
                        }
                    }
                    os::windows::StateDirTrust::Trusted => {
                        if state
                            .join("installation.json")
                            .try_exists()
                            .map_err(|error| error.to_string())?
                        {
                            service::uninstall(&service::trusted_settings()?.owner)?;
                        } else if state
                            .join("network.json")
                            .try_exists()
                            .map_err(|error| error.to_string())?
                            || !service::installation_missing()?
                            || os::windows::service_installed()?
                        {
                            return Err(
                                "Repair the installation before removing its DNS settings".into(),
                            );
                        }
                    }
                    os::windows::StateDirTrust::Untrusted(_)
                    | os::windows::StateDirTrust::Blocked(_) => {
                        if !service::installation_missing()? || os::windows::service_installed()? {
                            return Err(korben_dns_core::STATE_ENTRY_BLOCKED.into());
                        }
                    }
                }
            }
            #[cfg(not(windows))]
            {
                if state
                    .join("installation.json")
                    .try_exists()
                    .map_err(|error| error.to_string())?
                {
                    service::uninstall(&service::trusted_settings()?.owner)?;
                } else if state
                    .join("network.json")
                    .try_exists()
                    .map_err(|error| error.to_string())?
                    || !service::installation_missing()?
                {
                    return Err("Repair the installation before removing its DNS settings".into());
                }
            }
            serde_json::json!({"uninstalled":true})
        }
        "upgrade-service" => {
            let enabled = if cfg!(windows) && args.iter().any(|arg| arg == "--enabled") {
                Some(value("--enabled")?.parse::<bool>().map_err(|_| "Invalid DNS state")?)
            } else {
                None
            };
            #[cfg(windows)]
            {
                match os::windows::inspect_state_dir(&service::base()) {
                    os::windows::StateDirTrust::Missing => {
                        if enabled.is_some() {
                            return Err("Service state directory is missing".into());
                        }
                    }
                    os::windows::StateDirTrust::Trusted => match service::trusted_settings() {
                        Ok(settings) => {
                            service::install_with_intent(&settings.owner, false, enabled)?
                        }
                        Err(error) if enabled.is_some() => return Err(error),
                        Err(_) => (),
                    },
                    os::windows::StateDirTrust::Untrusted(_) => {
                        if enabled.is_some() || os::windows::service_installed()? {
                            return Err(korben_dns_core::STATE_ENTRY_BLOCKED.into());
                        }
                        os::windows::claim_state_dir(&service::base())?;
                    }
                    os::windows::StateDirTrust::Blocked(_) => {
                        return Err(korben_dns_core::STATE_ENTRY_BLOCKED.into());
                    }
                }
            }
            #[cfg(not(windows))]
            match service::trusted_settings() {
                Ok(settings) => service::install_with_intent(&settings.owner, false, enabled)?,
                Err(error) if enabled.is_some() => return Err(error),
                Err(_) => (),
            }
            serde_json::json!({"upgraded":true})
        }
        "remove-wfp-filters" => {
            #[cfg(windows)]
            {
                if !os::privileged() {
                    return Err("Administrator authorization is required".into());
                }
                korben_dns_core::wfp::remove()?;
                serde_json::json!({"removed":true})
            }
            #[cfg(not(windows))]
            {
                return Err("WFP filters are only supported on Windows".into());
            }
        }
        "trust-system" => korben_dns_core::trust::system(true)?,
        "untrust-system" => korben_dns_core::trust::system(false)?,
        "restore-network" => service::restore_network()?,
        "guard" => {
            service::guard(
                &PathBuf::from(value("--state")?),
                value("--parent")?.parse().map_err(|_| "Invalid PID")?,
                value("--child")?.parse().map_err(|_| "Invalid PID")?,
                &value("--birth")?,
            )?;
            return Ok(());
        }
        "info" | "service-info" => service::info(),
        "start" | "service-start" => service::call(&ipc::Request::Start)?,
        "stop" | "service-stop" => service::call(&ipc::Request::Stop)?,
        "attach-ui" => {
            service::open_ui(
                value("--pid")?
                    .parse()
                    .map_err(|_| "Invalid application PID")?,
                args.iter()
                    .position(|v| v == "--start-enabled")
                    .map(|_| {
                        value("--start-enabled").and_then(|v| {
                            v.parse::<bool>().map_err(|_| "Invalid startup mode".into())
                        })
                    })
                    .transpose()?,
            )?;
            serde_json::json!({"attached":true})
        }
        "shutdown-ui" => {
            service::shutdown_ui()?;
            serde_json::json!({"stopped":true})
        }
        "inspect" => service::call(&ipc::Request::Inspect)?,
        "refresh-root" => service::call(&ipc::Request::RefreshRoot)?,
        "refresh-filters" => service::call(&ipc::Request::RefreshFilters)?,
        "pause-filters" => service::call(&ipc::Request::PauseFilters {
            seconds: value("--seconds")
                .unwrap_or_else(|_| "0".into())
                .parse()
                .map_err(|_| "Invalid duration")?,
        })?,
        "flush-domain" => service::call(&ipc::Request::FlushDomain {
            domain: value("--name")?,
        })?,
        "add-dnssec-exception" => service::call(&ipc::Request::AddDnssecException {
            domain: value("--name")?,
            seconds: value("--seconds")
                .unwrap_or_else(|_| "900".into())
                .parse()
                .map_err(|_| "Invalid duration")?,
        })?,
        "remove-dnssec-exception" => service::call(&ipc::Request::RemoveDnssecException {
            domain: value("--name")?,
        })?,
        "check-updates" => serde_json::to_value(korben_dns_core::updates::check_now(
            &service::paths(),
            env!("CARGO_PKG_VERSION"),
        )?)
        .map_err(|e| e.to_string())?,
        "check-filter" => service::call(&ipc::Request::CheckFilter {
            domain: value("--name")?,
        })?,
        "configure" => {
            let prefs: preferences::Preferences = serde_json::from_slice(
                &korben_dns_core::read_bounded(&PathBuf::from(value("--file")?), 65536)?,
            )
            .map_err(|e| e.to_string())?;
            service::call(&ipc::Request::Configure { preferences: prefs })?
        }
        "run" => {
            let project = PathBuf::from(value("--project")?);
            let state = PathBuf::from(value("--state")?);
            let paths = Paths::new(&project, &state)?;
            let port: u16 = value("--port")?.parse().map_err(|_| "Invalid port")?;
            let doh: u16 = value("--doh-port")?
                .parse()
                .map_err(|_| "Invalid DoH port")?;
            if port < 1024 || doh < 1024 {
                return Err("Development mode uses unprivileged ports".into());
            }
            service::prepare(&paths)?;
            runtime::run(
                &paths,
                &os::owner()?,
                &state.join("control.json"),
                port,
                doh,
                false,
            )?;
            return Ok(());
        }
        "probe" => runtime::probe(
            value("--port")?.parse().map_err(|_| "Invalid port")?,
            &value("--name")?,
            &value("--type").unwrap_or_else(|_| "A".into()),
        )?,
        "system-test" => serde_json::json!({"system_uses_app":runtime::system_test()}),
        _ => return Err("Unknown operation".into()),
    };
    use std::io::Write;
    let _ = writeln!(std::io::stdout(), "{output}");
    Ok(())
}
