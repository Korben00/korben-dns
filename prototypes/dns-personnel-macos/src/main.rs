use dns_personnel::{root, runtime, Paths, Result};
use std::path::PathBuf;

fn main() {
    if let Err(message) = execute() {
        eprintln!("{}", serde_json::json!({"error":message}));
        std::process::exit(1);
    }
}

fn execute() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if dns_personnel::service::dispatch(&args)? {
        return Ok(());
    }
    let command = args.first().map(String::as_str).unwrap_or("help");
    if command == "help" || command == "--help" {
        println!("dns-personnel {} <prepare|import|verify|serve|manage|status|start|stop|probe|inspect|configure|diagnose|tls-prepare|doh-test|route> [--project DIR] [--state DIR]\nprepare : télécharge et vérifie la racine\nimport/verify --file FILE : vérification hors ligne DNSSEC + ZONEMD\nmanage --port 15353 : contrôleur de test avec pause/reprise\ninspect/configure --file JSON : réglages du contrôleur temporaire\ndiagnose : rapport d’état, erreurs et contrôles DNS\nserve --port 15353 --doh-port 18443 : essai DNS + DoH après tls-prepare\nDepuis le paquet : install-service | service-info | restore-network | uninstall-service\nLe service système installé peut appliquer et restaurer les DNS du Mac.", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let value = |flag: &str| -> Result<Option<String>> {
        match args.iter().position(|a| a == flag) {
            Some(index) => args
                .get(index + 1)
                .filter(|s| !s.starts_with("--"))
                .cloned()
                .map(Some)
                .ok_or_else(|| format!("Valeur manquante : {flag}")),
            None => Ok(None),
        }
    };
    for a in args.iter().filter(|a| a.starts_with("--")) {
        if command == "diagnose" && a == "--summary" {
            continue;
        }
        if ![
            "--project",
            "--state",
            "--port",
            "--file",
            "--name",
            "--type",
            "--seconds",
            "--parent",
            "--daemon",
            "--root-lease-seconds",
            "--isolate-root",
            "--doh-port",
            "--ca-file",
            "--system",
        ]
        .contains(&a.as_str())
        {
            return Err(format!("Option inconnue : {a}"));
        }
    }
    let project = PathBuf::from(value("--project")?.unwrap_or_else(|| ".".into()))
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let state = PathBuf::from(
        value("--state")?.unwrap_or_else(|| project.join("state").to_string_lossy().into_owned()),
    );
    let elevated = unsafe { libc::geteuid() } == 0;
    if elevated && matches!(command, "serve" | "manage") {
        return Err("Le mode temporaire doit être lancé sans privilèges.".into());
    }
    let paths = if args.iter().any(|s| s == "--system") {
        return Err("Le contrôle système nécessite l’application signée.".into());
    } else if command == "guard" && elevated {
        let installed = dns_personnel::service::paths();
        if project != installed.project || state != installed.state {
            return Err("La garde privilégiée nécessite le service installé.".into());
        }
        dns_personnel::service::settings()?;
        installed
    } else {
        Paths::new(&project, &state)?
    };
    let port = value("--port")?
        .unwrap_or_else(|| "53".into())
        .parse::<u16>()
        .map_err(|_| "Port invalide".to_owned())?;
    if port == 0 {
        return Err("Port nul interdit.".into());
    }
    match command {
        "inspect" | "configure" | "start" | "stop" | "refresh-root" | "refresh-filters"
        | "pause-filters" | "flush-domain" | "add-dnssec-exception" | "remove-dnssec-exception"
        | "check-filter" | "reconnect"
            if command != "stop" || dns_personnel::preferences::managed(&paths) =>
        {
            use dns_personnel::ipc::Request;
            let request = match command {
                "inspect" => Request::Inspect,
                "configure" => Request::Configure {
                    preferences: serde_json::from_slice(&dns_personnel::read_bounded(
                        &PathBuf::from(value("--file")?.ok_or("--file requis")?),
                        65536,
                    )?)
                    .map_err(|e| e.to_string())?,
                    authorization: None,
                },
                "start" => Request::Start,
                "refresh-root" => Request::RefreshRoot,
                "refresh-filters" => Request::RefreshFilters,
                "pause-filters" => Request::PauseFilters {
                    seconds: value("--seconds")?
                        .unwrap_or_else(|| "0".into())
                        .parse::<u64>()
                        .map_err(|_| "Durée invalide".to_owned())?,
                },
                "flush-domain" => Request::FlushDomain {
                    domain: value("--name")?.ok_or("--name requis")?,
                },
                "add-dnssec-exception" => Request::AddDnssecException {
                    domain: value("--name")?.ok_or("--name requis")?,
                    seconds: value("--seconds")?
                        .unwrap_or_else(|| "900".into())
                        .parse::<u64>()
                        .map_err(|_| "Durée invalide".to_owned())?,
                },
                "remove-dnssec-exception" => Request::RemoveDnssecException {
                    domain: value("--name")?.ok_or("--name requis")?,
                },
                "reconnect" => Request::Reconnect,
                "check-filter" => Request::CheckFilter {
                    domain: value("--name")?.ok_or("--name requis")?,
                },
                _ => Request::Stop,
            };
            println!("{}", dns_personnel::ipc::client(&paths, &request)?);
        }
        "check-updates" => {
            let result = dns_personnel::updates::check_now(&paths, env!("CARGO_PKG_VERSION"))?;
            println!("{}", serde_json::to_string(&result).map_err(|e| e.to_string())?);
        }
        "manage" => dns_personnel::service::manager(
            &paths,
            port,
            value("--doh-port")?
                .map(|v| v.parse::<u16>().map_err(|_| "Port invalide".to_owned()))
                .transpose()?,
        )?,
        "diagnose" => {
            let diagnostic_started_at = dns_personnel::now();
            let installed = dns_personnel::service::info()?;
            let service_snapshot_at = dns_personnel::now();
            let target = if installed["installed"] == true {
                dns_personnel::service::paths()
            } else {
                paths.clone()
            };
            let controller_diagnostic = dns_personnel::ipc::client(
                &target, &dns_personnel::ipc::Request::DiagnosticSnapshot {},
            ).unwrap_or_else(|_| serde_json::json!({"unavailable":"CONTROLLER_DIAGNOSTIC_UNAVAILABLE"}));
            let resolver_metrics = controller_diagnostic.get("resolver_metrics")
                .filter(|value| !value.is_null()).cloned()
                .or_else(|| installed.get("status").filter(|status| status["running"] == true)
                    .and_then(|status| status.get("resolver_metrics"))
                    .filter(|value| !value.is_null()).cloned())
                .unwrap_or_else(|| serde_json::json!({"unavailable":"CACHED_METRICS_UNAVAILABLE"}));
            let network = std::process::Command::new("/usr/sbin/scutil")
                .arg("--dns")
                .output()
                .map_err(|e| e.to_string())?;
            let route = dns_personnel::network::parse(&String::from_utf8_lossy(&network.stdout));
            if args.iter().any(|arg| arg == "--summary") {
                use dns_personnel::network_diagnostics;
                use serde_json::json;
                let routing = if network.status.success() {
                    json!({"route":route, "checked_at":dns_personnel::now()})
                } else {
                    json!({"error":true})
                };
                let mut report = network_diagnostics::summary(&installed, &routing);
                report["diagnostic_started_at"] = json!(diagnostic_started_at);
                report["service_snapshot_at"] = json!(service_snapshot_at);
                report["resolver_metrics"] = json!(serde_json::from_value::<dns_personnel::ResolverMetrics>(resolver_metrics).ok());
                report["recovery_events"] = json!(dns_personnel::recovery_trace::snapshot(&target));
                if dns_personnel::relay::selected(&target) {
                    report["authority_network"] = json!(network_diagnostics::capture(&target, port));
                } else {
                    std::thread::scope(|scope| {
                        let authorities = scope.spawn(|| network_diagnostics::capture(&target, port));
                        report["local_domain_probes"] = json!(network_diagnostics::capture_test_domain(port));
                        report["authority_network"] = json!(authorities.join().ok());
                    });
                }
                report["diagnostic_completed_at"] = json!(dns_personnel::now());
                println!("{report}");
                return Ok(());
            }
            let mut logs = serde_json::Map::new();
            for name in ["launchd.log", "unbound.log", "guard-last-stop.txt"] {
                // Tail bounded bytes without retaining DNS query history in a report.
                use std::io::{Read, Seek, SeekFrom};
                if let Ok(mut f) = std::fs::File::open(target.state.join(name)) {
                    let len = f.metadata().map_err(|e| e.to_string())?.len();
                    f.seek(SeekFrom::Start(len.saturating_sub(16384)))
                        .map_err(|e| e.to_string())?;
                    let mut bytes = Vec::new();
                    f.take(16384)
                        .read_to_end(&mut bytes)
                        .map_err(|e| e.to_string())?;
                    let text = String::from_utf8_lossy(&bytes);
                    let lines = text
                        .lines()
                        .filter(|l| {
                            !l.contains(" query: ")
                                && !l.contains(" reply: ")
                                && !l.contains(" rpz: applied ")
                        })
                        .collect::<Vec<_>>();
                    logs.insert(
                        name.into(),
                        lines
                            .into_iter()
                            .rev()
                            .take(40)
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .collect::<Vec<_>>()
                            .join("\n")
                            .into(),
                    );
                }
            }
            let network_plan = std::process::Command::new(paths.project.join("dns-network"))
                .arg("plan")
                .output()
                .ok()
                .filter(|r| r.status.success())
                .and_then(|r| serde_json::from_slice::<serde_json::Value>(&r.stdout).ok());
            let (probes, authority_network, local_domain_probes) = std::thread::scope(|scope| {
                let network = scope.spawn(|| dns_personnel::network_diagnostics::capture(&target, port));
                let local_domain = scope.spawn(|| dns_personnel::network_diagnostics::capture_test_domain(port));
                let probes = [".", "example.org", "korben.info"].into_iter().map(|name| {
                    let paths = &paths;
                    scope.spawn(move || {
                        let r = runtime::probe(paths, port, name,
                            if name == "." { "DNSKEY" } else { "A" });
                        serde_json::json!({"name":name,"result":r.unwrap_or_else(|e| e)})
                    })
                }).collect::<Vec<_>>().into_iter().map(|worker|
                    worker.join().unwrap_or_else(|_| serde_json::json!({"error":"DIAGNOSTIC_WORKER_FAILED"}))
                ).collect::<Vec<_>>();
                (probes, network.join().ok(), local_domain.join().ok())
            });
            let doh_check = if installed["installed"] == true {
                Some(
                    runtime::probe_doh(
                        &paths,
                        dns_personnel::service::DOH_PORT,
                        ".",
                        "DNSKEY",
                        &target.state.join("tls/ca.pem"),
                    )
                    .unwrap_or_else(|e| e),
                )
            } else {
                None
            };
            println!(
                "{}",
                serde_json::json!({"app_version":env!("CARGO_PKG_VERSION"),"diagnostic_started_at":diagnostic_started_at,"service_snapshot_at":service_snapshot_at,"diagnostic_completed_at":dns_personnel::now(),"service":installed,"temporary_status":dns_personnel::status(&paths).ok(),"route":route,"network_plan":network_plan,"checks":probes,"authority_network":authority_network,"local_domain_probes":local_domain_probes,"controller_diagnostic":controller_diagnostic,"resolver_metrics":resolver_metrics,"doh_check":doh_check,"errors":logs,"recovery_events":dns_personnel::recovery_trace::snapshot(&target)})
            );
        }
        "prepare" | "import" | "verify" => {
            let _lock = dns_personnel::Lock::acquire(&paths)?;
            runtime::tools(&paths)?;
            let previous = root::load(&paths).ok();
            let candidate = if command == "prepare" {
                root::fetch(&paths, previous.as_ref().map(|r| &r.meta))?
            } else {
                let file = PathBuf::from(value("--file")?.ok_or("--file requis")?);
                root::verify(
                    &paths,
                    &file,
                    "import local",
                    previous.as_ref().map(|r| &r.meta),
                )?
            };
            if command == "verify" {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&candidate.meta).map_err(|e| e.to_string())?
                );
            } else {
                let root = root::promote(&paths, candidate)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&root.meta).map_err(|e| e.to_string())?
                );
            }
        }
        "serve" => runtime::serve(
            &paths,
            port,
            value("--root-lease-seconds")?
                .map(|s| s.parse::<u64>().map_err(|_| "Durée invalide".to_owned()))
                .transpose()?,
            args.iter().any(|a| a == "--isolate-root"),
            value("--doh-port")?
                .map(|p| p.parse::<u16>().map_err(|_| "Port DoH invalide".to_owned()))
                .transpose()?,
        )?,
        "tls-prepare" => {
            dns_personnel::tls::prepare(&paths)?;
            println!(
                "{}",
                serde_json::json!({"generated":true,"ca":paths.state.join("tls/ca.pem"),"system_trust_changed":false})
            );
        }
        "doh-test" => {
            let ca = value("--ca-file")?
                .map(PathBuf::from)
                .unwrap_or_else(|| paths.state.join("tls/ca.pem"));
            let output = runtime::probe_doh(
                &paths,
                port,
                &value("--name")?.unwrap_or_else(|| "example.org".into()),
                &value("--type")?.unwrap_or_else(|| "A".into()),
                &ca,
            )?;
            println!("{}", serde_json::json!({"output":output}));
        }
        "guard" => runtime::guard(
            &paths,
            value("--parent")?
                .ok_or("parent requis")?
                .parse()
                .map_err(|_| "parent invalide")?,
            args.iter().any(|a| a == "--daemon"),
        )?,
        "status" => println!(
            "{}",
            serde_json::to_string_pretty(&dns_personnel::status(&paths)?)
                .map_err(|e| e.to_string())?
        ),
        "stop" => {
            runtime::stop(&paths)?;
            println!("{}", serde_json::json!({"stopping":true}));
        }
        "probe" => {
            let state = dns_personnel::status(&paths)?;
            let output = runtime::probe(
                &paths,
                if state.running { state.port } else { port },
                &value("--name")?.unwrap_or_else(|| "example.org".into()),
                &value("--type")?.unwrap_or_else(|| "A".into()),
            )?;
            println!(
                "{}",
                serde_json::json!({"duration_ms":runtime::query_time_ms(&output),"output":output,"system_dns_changed":false})
            );
        }
        _ => return Err("Commande inconnue ; utilise help.".into()),
    }
    Ok(())
}
