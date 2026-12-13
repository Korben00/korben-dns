//! Bounded, non-sensitive recovery evidence. Only closed enums, timestamps,
//! booleans and counters are recorded: no queried names, addresses, paths or
//! helper error text. A trace failure must never affect DNS or delay its guard.
use crate::{Paths, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::time::Duration;

const FILE: &str = "recovery-events.jsonl";
const LIMIT: u64 = 32 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Config,
    Stop,
    Launch,
    Readiness,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Started,
    Succeeded,
    Failed,
    TimedOut,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardReason {
    EngineExited,
    Interrupted,
    ControllerExited,
    ClockReversed,
    RootExpired,
    ControllerStalled,
    StateMissing,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Component {
    Checker,
    Control,
    ZoneVerifier,
    Download,
    NetworkHelper,
    EngineHelper,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentFailure {
    SpawnFailed,
    WaitFailed,
    TimedOut,
    ExitFailed,
    OutputFailed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionPath { Direct, Encrypted, Network }

impl From<crate::network_yield::Mode> for ResolutionPath {
    fn from(value: crate::network_yield::Mode) -> Self {
        use crate::network_yield::Mode;
        match value {
            Mode::Direct => Self::Direct,
            Mode::Encrypted => Self::Encrypted,
            Mode::Network => Self::Network,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    EngineLaunched { controller_pid: u32, generation: u64 },
    ResolutionTransition {
        from: ResolutionPath,
        requested: ResolutionPath,
        /// Controller record after the attempt; a failed attempt does not
        /// establish that this path is verified. Public Status distinguishes
        /// an unconfirmed forward removal or network hand-over.
        recorded: ResolutionPath,
        succeeded: bool,
        elapsed_ms: u64,
    },
    RecoveryStarted {
        network_or_resume: bool,
        route_changed: bool,
        recursion_unavailable: bool,
        engine_stopped: bool,
        local_health_failures: u32,
    },
    RecoveryStage {
        stage: Stage,
        outcome: Outcome,
        elapsed_ms: u64,
    },
    GuardStopped {
        reason: GuardReason,
    },
    ControllerExit {
        failed: bool,
    },
    ComponentFailed {
        component: Component,
        failure: ComponentFailure,
        elapsed_ms: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub at: u64,
    #[serde(flatten)]
    pub event: Event,
}

/// Diagnostics re-serialize typed records, never arbitrary lines from a file.
/// An unavailable, oversized or malformed trace provides no evidence.
pub fn snapshot(paths: &Paths) -> Vec<Record> {
    crate::read_bounded(&paths.state.join(FILE), LIMIT)
        .map(|bytes| records(&bytes))
        .unwrap_or_default()
}

fn records(bytes: &[u8]) -> Vec<Record> {
    bytes
        .split(|&byte| byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<Record>(line).ok())
        .collect()
}

struct TraceLock(fs::File);
impl TraceLock {
    fn acquire(paths: &Paths) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(paths.state.join("recovery-events.lock"))
            .map_err(|e| e.to_string())?;
        // The guard must never wait behind a stalled or descheduled controller.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("Recovery trace busy".into());
        }
        Ok(Self(file))
    }
}
impl Drop for TraceLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn record(paths: &Paths, event: Event) {
    let _ = write(paths, event);
}

fn write(paths: &Paths, event: Event) -> Result<()> {
    let _lock = TraceLock::acquire(paths)?;
    let mut rows = snapshot(paths);
    rows.push(Record {
        at: crate::now(),
        event,
    });
    let mut encoded: Vec<Vec<u8>> = rows
        .iter()
        .map(|row| {
            let mut line = serde_json::to_vec(row).map_err(|e| e.to_string())?;
            line.push(b'\n');
            Ok(line)
        })
        .collect::<Result<_>>()?;
    let mut size: usize = encoded.iter().map(Vec::len).sum();
    let mut first = 0;
    while size as u64 > LIMIT && first < encoded.len() {
        size -= encoded[first].len();
        first += 1;
    }
    let bytes: Vec<u8> = encoded.drain(first..).flatten().collect();
    crate::atomic_write_volatile(
        &paths.state.join(FILE),
        &bytes,
        if crate::service::is_system(paths) {
            0o644
        } else {
            0o600
        },
    )
}

pub fn stage(paths: &Paths, stage: Stage, outcome: Outcome, elapsed: Duration) {
    record(
        paths,
        Event::RecoveryStage {
            stage,
            outcome,
            elapsed_ms: elapsed.as_millis().min(u64::MAX as u128) as u64,
        },
    );
}

/// These are the guard's fixed internal reasons. Unknown input is never saved.
pub fn guard_stopped(paths: &Paths, reason: &str) {
    let reason = match reason {
        "Unbound terminé" => GuardReason::EngineExited,
        "Garde interrompue" => GuardReason::Interrupted,
        "Contrôleur terminé" => GuardReason::ControllerExited,
        "Horloge reculée" => GuardReason::ClockReversed,
        "Racine expirée" => GuardReason::RootExpired,
        "Contrôleur sans activité" => GuardReason::ControllerStalled,
        "État du contrôleur absent" => GuardReason::StateMissing,
        _ => GuardReason::Unknown,
    };
    record(paths, Event::GuardStopped { reason });
}

pub fn controller_exit(paths: &Paths, failed: bool) {
    record(paths, Event::ControllerExit { failed });
}

/// Only a whitelist of executable basenames becomes an enum. Neither the
/// actual executable path nor any command argument or error is retained.
pub fn component_failure(
    paths: &Paths,
    program: &std::ffi::OsStr,
    failure: ComponentFailure,
    elapsed: Duration,
) {
    let component = match std::path::Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
    {
        Some("unbound-checkconf") => Component::Checker,
        Some("unbound-control") => Component::Control,
        Some("ldns-verify-zone") => Component::ZoneVerifier,
        Some("curl") => Component::Download,
        Some("dns-network") => Component::NetworkHelper,
        Some("unbound") => Component::EngineHelper,
        _ => Component::Other,
    };
    record(
        paths,
        Event::ComponentFailed {
            component,
            failure,
            elapsed_ms: elapsed.as_millis().min(u64::MAX as u128) as u64,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestPaths(Paths);
    impl TestPaths {
        fn new() -> Self {
            static SEQUENCE: AtomicU64 = AtomicU64::new(0);
            let state = std::env::temp_dir().join(format!(
                "kd-trace-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&state).unwrap();
            Self(Paths {
                project: state.clone(),
                state,
            })
        }
    }
    impl Drop for TestPaths {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0.state);
        }
    }

    #[test]
    fn evidence_has_a_timestamp_and_only_structured_recovery_fields() {
        let paths = TestPaths::new();
        record(
            &paths.0,
            Event::RecoveryStarted {
                network_or_resume: true,
                route_changed: false,
                recursion_unavailable: false,
                engine_stopped: false,
                local_health_failures: 3,
            },
        );
        stage(
            &paths.0,
            Stage::Config,
            Outcome::Failed,
            Duration::from_millis(5001),
        );
        guard_stopped(&paths.0, "Garde interrompue");
        controller_exit(&paths.0, true);
        let rows = snapshot(&paths.0);
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|row| row.at > 0 && row.at <= crate::now()));
        assert_eq!(
            rows[1].event,
            Event::RecoveryStage {
                stage: Stage::Config,
                outcome: Outcome::Failed,
                elapsed_ms: 5001
            }
        );
        assert_eq!(
            rows[2].event,
            Event::GuardStopped {
                reason: GuardReason::Interrupted
            }
        );
        let mode = fs::metadata(paths.0.state.join(FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn diagnostic_drops_unknown_lines_and_does_not_copy_personal_fields() {
        let paths = TestPaths::new();
        fs::write(paths.0.state.join(FILE), concat!(
            "{\"at\":1,\"event\":\"unknown\",\"domain\":\"private.example\"}\n",
            "{\"at\":2,\"event\":\"controller_exit\",\"failed\":true,\"domain\":\"private.example\"}\n",
            "not json\n")).unwrap();
        let rows = snapshot(&paths.0);
        assert_eq!(rows.len(), 1);
        assert!(!serde_json::to_string(&rows)
            .unwrap()
            .contains("private.example"));
        guard_stopped(&paths.0, "private.example: an unexpected error");
        assert!(!fs::read_to_string(paths.0.state.join(FILE))
            .unwrap()
            .contains("private.example"));
        assert_eq!(
            snapshot(&paths.0).last().unwrap().event,
            Event::GuardStopped {
                reason: GuardReason::Unknown
            }
        );
    }

    #[test]
    fn rotation_keeps_newest_complete_records_within_the_limit() {
        let paths = TestPaths::new();
        let record = Record {
            at: 1,
            event: Event::ControllerExit { failed: false },
        };
        let mut line = serde_json::to_vec(&record).unwrap();
        line.push(b'\n');
        let count = LIMIT as usize / line.len();
        fs::write(paths.0.state.join(FILE), line.repeat(count)).unwrap();
        write(&paths.0, Event::ControllerExit { failed: true }).unwrap();
        let bytes = fs::read(paths.0.state.join(FILE)).unwrap();
        assert!(bytes.len() as u64 <= LIMIT);
        assert_eq!(bytes.last(), Some(&b'\n'));
        let rows = records(&bytes);
        assert_eq!(
            rows.last().unwrap().event,
            Event::ControllerExit { failed: true }
        );
        assert!(rows.iter().skip(1).any(|row| row.at == 1));
    }

    #[test]
    fn oversized_or_missing_trace_is_ignored_and_replaced_safely() {
        let paths = TestPaths::new();
        assert!(snapshot(&paths.0).is_empty());
        fs::write(paths.0.state.join(FILE), vec![b'x'; LIMIT as usize + 1]).unwrap();
        assert!(snapshot(&paths.0).is_empty());
        record(&paths.0, Event::ControllerExit { failed: false });
        assert_eq!(snapshot(&paths.0).len(), 1);
    }

    #[test]
    fn an_existing_lock_drops_evidence_without_waiting() {
        let paths = TestPaths::new();
        let _lock = TraceLock::acquire(&paths.0).unwrap();
        let started = std::time::Instant::now();
        assert!(write(&paths.0, Event::ControllerExit { failed: false }).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(snapshot(&paths.0).is_empty());
    }

    #[test]
    fn a_symlink_lock_is_not_followed_and_failures_leave_dns_to_the_caller() {
        let paths = TestPaths::new();
        let target = paths.0.state.join("unrelated");
        fs::write(&target, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&target, paths.0.state.join("recovery-events.lock")).unwrap();
        record(&paths.0, Event::ControllerExit { failed: false });
        assert_eq!(fs::read(&target).unwrap(), b"unchanged");
        assert!(snapshot(&paths.0).is_empty());
    }

    #[test]
    fn helper_failures_keep_neither_executable_paths_nor_unknown_names() {
        let paths = TestPaths::new();
        component_failure(
            &paths.0,
            std::ffi::OsStr::new("/private/personal.example/unbound-checkconf"),
            ComponentFailure::TimedOut,
            Duration::from_millis(5010),
        );
        component_failure(
            &paths.0,
            std::ffi::OsStr::new("/private/personal.example/user-named-program"),
            ComponentFailure::SpawnFailed,
            Duration::from_millis(1),
        );
        let rows = snapshot(&paths.0);
        assert_eq!(
            rows[0].event,
            Event::ComponentFailed {
                component: Component::Checker,
                failure: ComponentFailure::TimedOut,
                elapsed_ms: 5010
            }
        );
        assert_eq!(
            rows[1].event,
            Event::ComponentFailed {
                component: Component::Other,
                failure: ComponentFailure::SpawnFailed,
                elapsed_ms: 1
            }
        );
        let encoded = fs::read_to_string(paths.0.state.join(FILE)).unwrap();
        assert!(
            !encoded.contains("personal.example")
                && !encoded.contains("private")
                && !encoded.contains("user-named-program")
        );
    }

    #[test]
    fn capture_records_only_failures_and_keeps_its_result_when_tracing_is_busy() {
        use std::process::Command;
        let paths = TestPaths::new();
        assert!(crate::capture(&mut Command::new("/usr/bin/true"), &paths.0, 1).is_ok());
        assert!(
            snapshot(&paths.0).is_empty(),
            "successful telemetry stays unrecorded"
        );
        assert!(crate::capture(
            Command::new("/usr/bin/false").arg("private.example"),
            &paths.0,
            1
        )
        .is_err());
        assert!(crate::capture(
            &mut Command::new("/nonexistent/private.example"),
            &paths.0,
            1
        )
        .is_err());
        assert!(crate::capture(Command::new("/bin/sleep").arg("10"), &paths.0, 0).is_err());
        let rows = snapshot(&paths.0);
        assert_eq!(rows.len(), 3);
        for (row, expected) in rows.iter().zip([
            ComponentFailure::ExitFailed,
            ComponentFailure::SpawnFailed,
            ComponentFailure::TimedOut,
        ]) {
            assert!(
                matches!(row.event, Event::ComponentFailed { component: Component::Other, failure, .. }
                if failure == expected)
            );
        }
        assert!(!fs::read_to_string(paths.0.state.join(FILE))
            .unwrap()
            .contains("private.example"));
        let _lock = TraceLock::acquire(&paths.0).unwrap();
        assert!(crate::capture(&mut Command::new("/usr/bin/false"), &paths.0, 1).is_err());
        assert_eq!(
            snapshot(&paths.0).len(),
            3,
            "trace contention never changes a helper result"
        );
    }
}
