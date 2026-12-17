//! Check actual recursion, not a cached root or a synthetic local answer.
//! Only fixed public infrastructure domains are queried; no browsing data is sent.
use crate::{Paths, Result};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    sync::{atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicU8, Ordering}, mpsc, Arc},
    time::{Duration, Instant},
};

// Separate authoritative operators as well as separate parent zones. The three
// example.* domains share an authoritative provider: their simultaneous failure
// must never be mistaken for evidence that every public domain is unreachable.
pub const NAMES: [&str; 4] = ["example.com", "iana.org", "ripe.net", "nlnetlabs.nl"];
const INTERVAL: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(5);
const CACHE_RETRY: Duration = Duration::from_secs(30);
static ID: AtomicU16 = AtomicU16::new(0x4b44);
// Only the controller thread commits a selection. Workers measure; they never
// change the running engine or this process-local configuration. A config
// reload or engine generation invalidates their observations before use.
static UPSTREAM: AtomicU8 = AtomicU8::new(0);
pub(crate) static GENERATION: AtomicU64 = AtomicU64::new(1);
static MONITOR_SEQUENCE: AtomicU64 = AtomicU64::new(1);
static UPSTREAM_OWNER: AtomicU64 = AtomicU64::new(0);
const TRANSPORT_RETRY: Duration = Duration::from_secs(300);
const NETWORK_RECHECK: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Choice { tcp: bool, family: u8 }
impl Choice {
    fn current() -> Self {
        let value = UPSTREAM.load(Ordering::Acquire);
        Self { tcp: value & 1 != 0, family: value >> 1 }
    }
    fn commit(self) { UPSTREAM.store(u8::from(self.tcp) | self.family << 1, Ordering::Release); }
    fn mode(self) -> &'static str { if self.tcp { "tcp" } else { "udp" } }
    fn family(self) -> &'static str { match self.family { 1 => "ipv4", 2 => "ipv6", _ => "automatic" } }
}

/// Only a verified selection is replayed by root/filter reloads and restarts.
/// A provisional transport trial is never persisted, even in the config file.
pub fn upstream_config() -> (&'static str, &'static str, &'static str) {
    let choice = Choice::current();
    (if choice.tcp { "yes" } else { "no" },
        if choice.family == 1 { "yes" } else { "no" },
        if choice.family == 2 { "yes" } else { "no" })
}

pub fn configuration_changing() { GENERATION.fetch_add(1, Ordering::AcqRel); }

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Probe {
    pub name: String,
    pub result: String,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    pub transport: Option<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CheckFailure {
    pub at: u64,
    pub probes: Vec<Probe>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct View {
    pub state: String,
    pub checked_at: u64,
    pub last_success_at: u64,
    pub failures: u32,
    pub recoveries: u32,
    pub cache_repairs: u32,
    pub last_error: Option<String>,
    pub probes: Vec<Probe>,
    pub last_failure: Option<CheckFailure>,
    pub upstream_mode: String,
    pub upstream_family: String,
    pub upstream_verified: bool,
    pub upstream_attempts: u32,
    pub upstream_attempted_at: u64,
    pub upstream_attempt_reason: Option<String>,
    pub upstream_attempt_mode: Option<String>,
    pub upstream_observations: Option<serde_json::Value>,
    /// A measured external DNS path failure, independent from a recovery
    /// attempt's progress. It never identifies a carrier, VPN or interceptor.
    pub network_failure: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Outcome { Healthy, Partial, Failed, PolicyLimited, Inconclusive }

fn outcome(probes: &[Probe]) -> Outcome {
    let good = probes.iter().filter(|p| p.result == "validated").count();
    let failed = probes.iter().filter(|p| p.result == "dns_failure").count();
    if good == probes.len() && good > 0 { Outcome::Healthy }
    // A policy can leave only one eligible domain. Its authority alone cannot
    // diagnose a global outage; local listener checks still detect a dead engine.
    else if failed == probes.len() && failed >= 2 { Outcome::Failed }
    else if good > 0 && failed > 0 { Outcome::Partial }
    else { Outcome::Inconclusive }
}

#[derive(Clone, Copy, PartialEq)]
enum TaskKind { Health, Authorities, Verify(u8) }
enum Measurement {
    Probes { probes: Vec<Probe>, repaired: bool },
    Authorities(crate::network_diagnostics::Report),
}
struct Task {
    started: Instant,
    receiver: mpsc::Receiver<Measurement>,
    cancel: Arc<AtomicBool>,
    kind: TaskKind,
    generation: u64,
    policy: Option<[u8; 32]>,
    private: Vec<String>,
}
impl Drop for Task {
    fn drop(&mut self) { self.cancel.store(true, Ordering::Release); }
}

pub struct Monitor {
    pub view: View,
    next: Instant,
    repair_after: Instant,
    backoff: u32,
    task: Option<Task>,
    servfails: Option<u64>,
    last_probe: Option<Instant>,
    maintenance_due: bool,
    last_maintenance: Option<Instant>,
    generation: u64,
    // Per-direction cooldown: a newly failing TCP path must not hold a first
    // verified return to UDP hostage for five minutes (or conversely).
    transport_after: [Instant; 2],
    // Measuring a lossy path is not an applied transport trial. Unknown or
    // mixed evidence gets another bounded measurement after fresh DNS failure.
    authority_after: Instant,
    authority_failures: u32,
    authority_repair_evidence: u8,
    trial: Option<Choice>,
    force_restart: bool,
    network_failure_until: Option<Instant>,
    // Unbound forwards to a chosen resolver: authority measurements,
    // transport trials and evidence-based restarts would act on a direct
    // recursion the engine does not use.
    forwarding: bool,
    id: u64,
    #[cfg(test)]
    direct_targets: Option<Vec<(&'static str, &'static str, SocketAddr)>>,
}
impl Default for Monitor {
    fn default() -> Self {
        let time = Instant::now();
        let choice = Choice::current();
        Self { view: View { state: "checking".into(), upstream_mode: choice.mode().into(),
                upstream_family: choice.family().into(), ..View::default() },
            next: time + Duration::from_secs(10), repair_after: time,
            backoff: 0, task: None, servfails: None, last_probe: None,
            maintenance_due: false, last_maintenance: None,
            generation: GENERATION.load(Ordering::Acquire), transport_after: [time; 2],
            authority_after: time, authority_failures: 0, authority_repair_evidence: 0,
            trial: None, force_restart: false, network_failure_until: None, forwarding: false,
            id: MONITOR_SEQUENCE.fetch_add(1, Ordering::Relaxed),
            #[cfg(test)] direct_targets: None }
    }
}
impl Monitor {
    /// Whether Unbound forwards instead of recursing. Probes and liveness
    /// checks still run; repairs of direct recursion do not.
    pub fn set_forwarding(&mut self, forwarding: bool) {
        self.forwarding = forwarding;
    }
    pub fn wait_for_network(&mut self) {
        self.task = None;
        self.clear_network_failure();
        self.reset_authority_measurements(Instant::now());
        self.maintenance_due = false;
        self.view.state = "offline".into();
        self.view.failures = 0;
        self.view.last_error = Some("NETWORK_UNAVAILABLE".into());
        self.next = Instant::now() + RETRY;
    }
    pub fn engine_changed(&mut self) {
        configuration_changing();
        self.generation = GENERATION.load(Ordering::Acquire);
        self.task = None;
        self.trial = None;
        self.force_restart = false;
        self.show_choice(Choice::current(), false);
        self.servfails = None;
        self.maintenance_due = false;
        self.last_maintenance = None;
        self.reset_authority_measurements(Instant::now());
        self.view.state = if self.view.last_error.is_some() { "recovering" } else { "checking" }.into();
        self.view.failures = 0;
        self.next = Instant::now() + RETRY;
    }
    /// A wake notification alone does not revoke a working transport. The
    /// caller invokes this only when the kernel-selected route/source changes.
    pub fn network_changed(&mut self, paths: &Paths) {
        self.task = None;
        self.clear_network_failure();
        let restore = Choice::current() != Choice::default() || self.trial.is_some();
        Choice::default().commit();
        UPSTREAM_OWNER.store(0, Ordering::Release);
        configuration_changing();
        self.generation = GENERATION.load(Ordering::Acquire);
        self.trial = None;
        self.force_restart = restore && apply_choice(paths, Choice::default()).is_err();
        self.show_choice(Choice::default(), false);
        self.view.upstream_attempt_reason = Some("NETWORK_ROUTE_CHANGED".into());
        self.transport_after = [Instant::now(); 2];
        self.reset_authority_measurements(Instant::now());
        self.view.failures = 0;
        self.maintenance_due = false;
        self.next = Instant::now() + RETRY;
    }
    fn show_choice(&mut self, choice: Choice, verified: bool) {
        self.view.upstream_mode = choice.mode().into();
        self.view.upstream_family = choice.family().into();
        self.view.upstream_verified = verified;
    }
    fn clear_network_failure(&mut self) {
        self.view.network_failure = None;
        self.network_failure_until = None;
    }
    fn invalidate_network_failure(&mut self, time: Instant) {
        self.clear_network_failure();
        // Reconfiguration invalidates measurements, never the cooldown of an
        // actual applied, cancelled or failed transport trial.
        self.reset_authority_measurements(time);
    }
    fn reset_authority_measurements(&mut self, time: Instant) {
        self.authority_after = time;
        self.authority_failures = 0;
        self.authority_repair_evidence = 0;
    }
    fn start_authorities(&mut self, paths: &Paths, port: u16, time: Instant) {
        self.note_authority_measurement(time);
        self.start_task(paths, port, TaskKind::Authorities, false);
    }
    fn note_authority_measurement(&mut self, time: Instant) {
        self.view.upstream_attempts = self.view.upstream_attempts.saturating_add(1);
        self.view.upstream_attempted_at = crate::now();
        self.view.upstream_attempt_mode = Some(if Choice::current().tcp { "udp" } else { "tcp" }.into());
        if self.view.network_failure.is_none() {
            self.view.upstream_attempt_reason = Some("CHECKING_AUTHORITY_TRANSPORTS".into());
        }
        self.authority_after = time + NETWORK_RECHECK;
    }
    fn authority_measurement_due(&self, time: Instant) -> bool {
        time >= self.authority_after && self.view.failures > self.authority_failures
    }
    fn record_engine_repair_evidence(&mut self, probes: &[crate::network_diagnostics::Probe]) {
        self.authority_repair_evidence = if authority_engine_repair_evidence(probes, Choice::current()) {
            self.authority_repair_evidence.saturating_add(1)
        } else { 0 };
    }
    fn rollback_trial(&mut self, paths: &Paths, reason: &str) {
        if let Some(candidate) = self.trial.take() {
            self.transport_after[usize::from(candidate.tcp)] = Instant::now() + TRANSPORT_RETRY;
            let previous = Choice::current();
            if let Err(error) = apply_choice(paths, previous) {
                self.force_restart = true;
                self.view.last_error = Some(format!("UPSTREAM_ROLLBACK_UNCONFIRMED: {error}"));
            }
            self.show_choice(previous, false);
            self.view.upstream_attempt_reason = Some(reason.into());
        }
    }
    fn record_probes(&mut self, probes: Vec<Probe>, time: Instant) {
        let result = outcome(&probes);
        let validated = probes.iter().filter(|p| p.result == "validated").count();
        // A fresh signed answer disproves the earlier blanket path failure,
        // even if another authority still fails. No route event is required.
        if validated > 0 { self.clear_network_failure(); }
        let choice = Choice::current();
        if self.trial.is_none() && validated >= if choice.tcp { 2 } else { 1 } {
            self.show_choice(choice, true);
        } else if result == Outcome::Failed {
            self.view.upstream_verified = false;
        }
        if result != Outcome::Healthy {
            self.view.last_failure = Some(CheckFailure { at: crate::now(), probes: probes.clone() });
        }
        self.view.probes = probes;
        self.complete(result, time);
    }
    fn complete(&mut self, result: Outcome, time: Instant) {
        self.view.checked_at = crate::now();
        // A pending cleanup from an earlier outage must not fire a minute
        // after independent fresh resolution has already recovered, or after
        // a user's new policy makes the previous result inapplicable.
        if result != Outcome::Failed { self.maintenance_due = false; }
        match result {
            Outcome::Healthy => {
                self.clear_network_failure();
                self.reset_authority_measurements(time);
                self.view.state = "healthy".into();
                self.view.last_success_at = crate::now();
                self.view.failures = 0;
                self.view.last_error = None;
                if time >= self.repair_after { self.backoff = 0; }
                self.next = time + INTERVAL;
            }
            Outcome::Failed => {
                self.view.state = "degraded".into();
                self.view.failures = self.view.failures.saturating_add(1);
                self.view.last_error = Some("RECURSION_UNAVAILABLE".into());
                // Clearing failed caches cannot repair a measured refusal or
                // blackhole outside this engine. Preserve its remaining cache.
                self.maintenance_due = self.view.network_failure.is_none();
                self.next = time + RETRY;
            }
            Outcome::Partial => {
                self.clear_network_failure();
                self.reset_authority_measurements(time);
                self.view.state = "partial".into();
                self.view.failures = 0;
                self.view.last_error = Some("PARTIAL_RECURSION_UNAVAILABLE".into());
                // One independently validated recursive answer proves service
                // is available. Do not hammer a separately failing authority.
                self.next = time + INTERVAL;
            }
            Outcome::Inconclusive => {
                // A slow/unavailable control command is not proof of failed DNS.
                self.view.state = "inconclusive".into();
                self.view.failures = 0;
                self.view.last_error = Some("HEALTH_CONTROL_UNAVAILABLE".into());
                self.authority_repair_evidence = 0;
                self.authority_failures = 0;
                self.next = time + RETRY;
            }
            Outcome::PolicyLimited => {
                // Never bypass a user's block or mistake it for a DNS outage.
                self.view.state = "policy_limited".into();
                self.view.failures = 0;
                self.view.last_error = None;
                self.clear_network_failure();
                self.reset_authority_measurements(time);
                self.next = time + INTERVAL;
            }
        }
    }
    /// A failed statistic is not evidence of failed DNS. Actual SERVFAIL bursts
    /// bring checks forward; they never clear caches or restart
    /// an engine on their own, since bogus DNSSEC can legitimately SERVFAIL.
    pub fn observe_stats(&mut self, stats: &str) {
        let current = stats.lines().find_map(|line| {
            line.strip_prefix("num.answer.rcode.SERVFAIL=")?.parse::<u64>().ok()
        });
        if let Some(current) = current {
            if self.servfails.is_some_and(|old| current.saturating_sub(old) >= 3)
                && self.last_probe.is_none_or(|at| at.elapsed() >= Duration::from_secs(15)) {
                self.next = self.next.min(Instant::now());
            }
            self.servfails = Some(current);
        }
    }
    pub fn tick(&mut self, paths: &Paths, port: u16) -> bool {
        let time = Instant::now();
        if self.task.is_none() && self.trial.is_some() {
            // Offline cancellation (or a future caller cancelling a task)
            // must not strand an unverified mode after the route returns.
            self.rollback_trial(paths, "UPSTREAM_TRIAL_INTERRUPTED");
            self.complete(Outcome::Inconclusive, time);
        }
        let generation = GENERATION.load(Ordering::Acquire);
        if self.generation != generation {
            self.task = None;
            self.rollback_trial(paths, "UPSTREAM_TRIAL_CANCELLED_BY_RECONFIGURATION");
            self.generation = generation;
            self.maintenance_due = false;
            self.view.failures = 0;
            self.invalidate_network_failure(time);
            self.view.state = "checking".into();
            self.next = time + RETRY;
        }
        if let Some(task) = self.task.as_ref() {
            match task.receiver.try_recv() {
                Ok(measurement) => {
                    let kind = task.kind;
                    let unchanged = task.generation == GENERATION.load(Ordering::Acquire)
                        && task.policy == crate::filtering::signature()
                        && private_suffixes(paths).is_ok_and(|private| private == task.private);
                    self.task = None;
                    if unchanged {
                        match measurement {
                            Measurement::Probes { probes, repaired } => {
                                if repaired { self.view.cache_repairs = self.view.cache_repairs.saturating_add(1); }
                                if let TaskKind::Verify(round) = kind {
                                    if probes.iter().filter(|p| p.result == "validated").count() >= 2 {
                                        if let Some(choice) = self.trial.take() {
                                            choice.commit();
                                            UPSTREAM_OWNER.store(self.id, Ordering::Release);
                                            self.transport_after[usize::from(choice.tcp)] = Instant::now() + TRANSPORT_RETRY;
                                            self.show_choice(choice, true);
                                            self.view.upstream_attempt_reason = Some("UPSTREAM_RECURSION_VERIFIED".into());
                                        }
                                        self.record_probes(probes, time);
                                    } else if round == 0 {
                                        // A second bounded round handles a cold DNSSEC chain.
                                        // Old UDP transactions were removed at the switch;
                                        // negative answers from that interval must not linger.
                                        let _ = crate::runtime::health_control(paths, &["flush_negative"]);
                                        self.start_task(paths, port, TaskKind::Verify(1), false);
                                    } else {
                                        self.rollback_trial(paths, "UPSTREAM_RECURSION_NOT_CONFIRMED");
                                        self.view.last_failure = Some(CheckFailure { at: crate::now(), probes: probes.clone() });
                                        self.view.probes = probes;
                                        // These answers used the abandoned trial. They
                                        // cannot mark the restored UDP mode as healthy.
                                        self.complete(Outcome::Failed, time);
                                    }
                                } else {
                                    self.record_probes(probes, time);
                                }
                            }
                            Measurement::Authorities(report) => {
                                self.authority_failures = self.view.failures;
                                let was_network_failure = self.view.network_failure.is_some();
                                let choice = if Choice::current().tcp {
                                    udp_advantage(&report.probes)
                                } else { tcp_advantage(&report.probes) };
                                let reachable = report.probes.iter().any(|p| p.response_received);
                                let network_failure = authority_network_failure(&report.probes);
                                let usable_tlds = ["com", "org"].into_iter().all(|name|
                                    report.probes.iter().any(|p| p.name == name
                                        && (valid_authority(p) || p.transport == "udp" && reachable_udp_authority(p))));
                                self.view.upstream_observations = serde_json::to_value(&report).ok();
                                if let Some(choice) = choice {
                                    self.clear_network_failure();
                                    self.authority_repair_evidence = 0;
                                    if time < self.transport_after[usize::from(choice.tcp)] {
                                        self.view.upstream_attempt_reason = Some("UPSTREAM_TRIAL_COOLDOWN".into());
                                        self.next = self.next.min(time + RETRY);
                                    } else {
                                        self.trial = Some(choice);
                                        // Charge the long deadline only when the
                                        // candidate is actually about to be applied.
                                        self.transport_after[usize::from(choice.tcp)] = time + TRANSPORT_RETRY;
                                        self.show_choice(choice, false);
                                        self.view.upstream_attempt_reason = Some("UPSTREAM_AUTHORITY_ADVANTAGE_VERIFIED".into());
                                        self.view.state = "recovering".into();
                                        if let Err(error) = apply_choice(paths, choice) {
                                            self.view.last_error = Some(format!("UPSTREAM_SWITCH_FAILED: {error}"));
                                            self.rollback_trial(paths, "UPSTREAM_SWITCH_FAILED");
                                        } else {
                                            self.start_task(paths, port, TaskKind::Verify(0), false);
                                        }
                                    }
                                } else if let Some(reason) = network_failure {
                                    self.authority_repair_evidence = 0;
                                    self.view.network_failure = Some(reason.into());
                                    self.network_failure_until = Some(time + NETWORK_RECHECK);
                                    self.maintenance_due = false;
                                    self.view.upstream_attempt_reason = Some(reason.into());
                                } else {
                                    self.record_engine_repair_evidence(&report.probes);
                                    self.clear_network_failure();
                                    self.view.upstream_attempt_reason = Some(if reachable {
                                        "NO_VERIFIED_ALTERNATIVE_TRANSPORT"
                                    } else { "AUTHORITATIVE_DNS_UNREACHABLE" }.into());
                                    if was_network_failure {
                                        // A same-address network can start answering
                                        // again. Drop only failed/in-flight work so
                                        // old infra backoff cannot hide its return.
                                        // Fresh DNSSEC probes still decide health.
                                        self.complete(Outcome::Inconclusive, time);
                                        if usable_tlds && clear_failed_work(paths).is_ok() {
                                            self.view.cache_repairs = self.view.cache_repairs.saturating_add(1);
                                            self.view.state = "checking".into();
                                            self.start_task(paths, port, TaskKind::Health, false);
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        self.invalidate_network_failure(time);
                        self.rollback_trial(paths, "UPSTREAM_TRIAL_CANCELLED_BY_POLICY");
                        self.complete(Outcome::Inconclusive, time);
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.task = None;
                    self.clear_network_failure();
                    self.rollback_trial(paths, "UPSTREAM_TRIAL_WORKER_UNAVAILABLE");
                    self.complete(Outcome::Inconclusive, time);
                }
                Err(mpsc::TryRecvError::Empty) if task.started.elapsed() >= Duration::from_secs(35) => {
                    self.task = None;
                    self.clear_network_failure();
                    self.rollback_trial(paths, "UPSTREAM_TRIAL_DEADLINE_EXCEEDED");
                    self.complete(Outcome::Inconclusive, time);
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if self.force_restart {
            self.force_restart = false;
            self.restarting(time);
            return true;
        }
        if self.task.is_none() && self.trial.is_none() && self.view.failures >= 2 && !self.forwarding
            && self.authority_measurement_due(time)
            && self.network_failure_until.is_some_and(|until| time >= until) {
            // Re-measure after fifteen seconds before allowing
            // a recursion-only engine restart; an unchanged route can recover.
            self.start_authorities(paths, port, time);
            return false;
        }
        if self.task.is_none() && self.trial.is_none() && self.view.failures >= 2 && time >= self.repair_after
            && self.view.network_failure.is_none() && !self.forwarding {
            let candidate_tcp = !Choice::current().tcp;
            if time < self.transport_after[usize::from(candidate_tcp)] || self.authority_repair_evidence >= 2 {
                self.restarting(time);
                return true;
            }
            if self.authority_measurement_due(time) {
                // Two consecutive globally failed fresh checks are required.
                // Neither a slow statistic nor one failing domain can change
                // the upstream transport or bypass the user's filtering policy.
                self.start_authorities(paths, port, time);
                return false;
            }
        }
        if self.task.is_none() && self.trial.is_none() && time >= self.next {
            self.last_probe = Some(time);
            let maintenance = self.maintenance_due && self.last_maintenance.is_none_or(|at| time.duration_since(at) >= CACHE_RETRY);
            if maintenance { self.maintenance_due = false; self.last_maintenance = Some(time); }
            self.start_task(paths, port, TaskKind::Health, maintenance);
        }
        false
    }
    fn start_task(&mut self, paths: &Paths, port: u16, kind: TaskKind, maintenance: bool) {
        let time = Instant::now();
        let Ok(private) = private_suffixes(paths) else {
            self.rollback_trial(paths, "UPSTREAM_TRIAL_POLICY_UNAVAILABLE");
            self.complete(Outcome::Inconclusive, time);
            return;
        };
        let names: Vec<_> = NAMES.into_iter().filter(|name|
            !privately_owned(name, &private) && crate::filtering::health_allows(name)
        ).collect();
        if names.is_empty() || kind != TaskKind::Health && names.len() < 2 {
            self.rollback_trial(paths, "UPSTREAM_TRIAL_POLICY_LIMITED");
            self.complete(Outcome::PolicyLimited, time);
            return;
        }
        let task_paths = paths.clone();
        let (sender, receiver) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let generation = GENERATION.load(Ordering::Acquire);
        self.task = Some(Task { started: time, receiver, cancel: cancel.clone(), kind, generation,
            policy: crate::filtering::signature(), private });
        #[cfg(test)] let targets = self.direct_targets.clone();
        let spawned = std::thread::Builder::new().name("dns-health".into()).spawn(move || {
            let paths = task_paths;
            let measurement = if kind == TaskKind::Authorities {
                #[cfg(test)] let report = targets.map_or_else(crate::network_diagnostics::capture_authorities,
                    |targets| crate::network_diagnostics::capture_authorities_test(&targets));
                #[cfg(not(test))] let report = crate::network_diagnostics::capture_authorities();
                Measurement::Authorities(report)
            } else {
                let repaired = maintenance && !cancelled(&cancel)
                    && crate::runtime::control(&paths, &["flush_negative"]).is_ok()
                    && !cancelled(&cancel)
                    && crate::runtime::control(&paths, &["flush_infra", "all"]).is_ok();
                Measurement::Probes { probes: fresh_probes(&paths, port, names, &cancel), repaired }
            };
            if !cancelled(&cancel) && generation == GENERATION.load(Ordering::Acquire) {
                let _ = sender.send(measurement);
            }
        });
        if spawned.is_err() {
            self.task = None;
            self.rollback_trial(paths, "UPSTREAM_TRIAL_WORKER_UNAVAILABLE");
            self.complete(Outcome::Inconclusive, time);
        }
    }
    fn restarting(&mut self, time: Instant) {
        self.task = None;
        self.view.state = "recovering".into();
        self.view.failures = 0;
        self.view.recoveries = self.view.recoveries.saturating_add(1);
        self.servfails = None;
        self.reset_authority_measurements(time);
        // A real network outage must not create an endless restart loop.
        self.repair_after = time + Duration::from_secs((120u64 << self.backoff.min(3)).min(900));
        self.backoff = self.backoff.saturating_add(1);
        self.next = time + RETRY;
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.task = None;
        if UPSTREAM_OWNER.compare_exchange(self.id, 0, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            configuration_changing();
            Choice::default().commit();
        }
    }
}

fn apply_choice(paths: &Paths, choice: Choice) -> Result<()> {
    for command in [
        vec!["set_option", "tcp-upstream:", if choice.tcp { "yes" } else { "no" }],
        vec!["set_option", "prefer-ip6:", if choice.family == 2 { "yes" } else { "no" }],
        vec!["set_option", "prefer-ip4:", if choice.family == 1 { "yes" } else { "no" }],
    ] {
        if crate::ui_session::exiting() { return Err("Application shutdown in progress".into()); }
        let response = crate::runtime::health_control(paths, &command)?;
        if !response.trim_start().starts_with("ok") {
            return Err(format!("Upstream transport control {} was not acknowledged", command[0]));
        }
    }
    clear_failed_work(paths)
}

pub(crate) fn clear_failed_work(paths: &Paths) -> Result<()> {
    // A new query must not join a transaction created before a transport or
    // path change. flush_negative removes bad key entries but can retain bogus
    // RRsets/messages that still return SERVFAIL on the new path. Drop those
    // failed validation results too; authenticated positive data stays cached
    // and every freshly fetched answer still undergoes DNSSEC validation.
    for command in [vec!["flush_requestlist"], vec!["flush_negative"], vec!["flush_bogus"], vec!["flush_infra", "all"]] {
        if crate::ui_session::exiting() { return Err("Application shutdown in progress".into()); }
        let response = crate::runtime::health_control(paths, &command)?;
        if !response.trim_start().starts_with("ok") {
            return Err(format!("Failed-work cleanup {} was not acknowledged", command[0]));
        }
    }
    Ok(())
}

fn valid_authority(probe: &crate::network_diagnostics::Probe) -> bool {
    probe.scope == "authoritative" && matches!(probe.name, "com" | "org")
        && probe.query_type == "DNSKEY" && !probe.recursion_desired && !probe.checking_disabled
        && probe.response_received && probe.error.is_none() && probe.rcode == Some(0)
        && probe.authoritative == Some(true) && probe.truncated == Some(false)
        && probe.answer_types.contains(&48)
}

/// Direct, non-recursive DNSKEY answers from both .com and .org authorities:
/// the network no longer refuses the path a full resolver uses.
pub fn direct_authorities_usable(probes: &[crate::network_diagnostics::Probe]) -> bool {
    ["com", "org"].into_iter().all(|name| probes.iter().any(|p| p.name == name && valid_authority(p)))
}

fn reachable_udp_authority(probe: &crate::network_diagnostics::Probe) -> bool {
    valid_authority(probe) || probe.scope == "authoritative" && matches!(probe.name, "com" | "org")
        && probe.query_type == "DNSKEY" && !probe.recursion_desired && !probe.checking_disabled
        && probe.response_received && probe.error.is_none() && probe.rcode == Some(0)
        && probe.authoritative == Some(true) && probe.truncated == Some(true)
}

/// Direct, non-recursive observations can identify an unavailable DNS path,
/// never its responsible operator. Be deliberately conservative: every
/// supplied family needs both transports for two independent TLDs, all
/// observations must be actual DNS failures or specifically measured network
/// errors, and at least one family must have attempted all four TLD exchanges.
/// Worker, parser, bind/resource and other unknown failures do not qualify.
fn no_authority_route(probe: &crate::network_diagnostics::Probe) -> bool {
    !probe.response_received && probe.error.as_deref() == Some("diagnostic network unreachable")
}
fn actual_authority_failure(probe: &crate::network_diagnostics::Probe) -> bool {
    if probe.scope != "authoritative" || probe.query_type != "DNSKEY" || probe.recursion_desired || probe.checking_disabled {
        return false;
    }
    if probe.response_received {
        return probe.error.is_none() && probe.rcode.is_some_and(|rcode| rcode != 0)
            && probe.truncated == Some(false);
    }
    matches!(probe.error.as_deref(), Some("diagnostic UDP timeout" | "diagnostic TCP timeout"
        | "diagnostic TCP connection closed" | "diagnostic connection refused"
        | "diagnostic socket access denied (os error 10013)" | "diagnostic socket access denied"))
}
pub fn authority_network_failure(probes: &[crate::network_diagnostics::Probe]) -> Option<&'static str> {
    let direct: Vec<_> = probes.iter().filter(|p| p.scope == "authoritative").collect();
    if direct.is_empty() { return None; }
    // A normal or truncated authoritative answer is a usable path. A malformed
    // reply, an absent worker or an OS resource error is unknown, not blocked.
    if direct.iter().any(|p| !actual_authority_failure(p) && !no_authority_route(p)) { return None; }
    let mut attempted_family = false;
    for family in ["ipv4", "ipv6"] {
        if !direct.iter().any(|p| p.family == family) { continue; }
        let mut attempted_all = true;
        for name in ["com", "org"] {
            for transport in ["udp", "tcp"] {
                let matching: Vec<_> = direct.iter().filter(|p|
                    p.family == family && p.name == name && p.transport == transport).collect();
                if matching.len() != 1 { return None; }
                attempted_all &= actual_authority_failure(matching[0]);
            }
        }
        attempted_family |= attempted_all;
    }
    if !attempted_family { return None; }
    let active: Vec<_> = direct.iter().filter(|p| !no_authority_route(p)).collect();
    let refused = active.iter().all(|p| p.response_received && p.error.is_none() && p.rcode == Some(5))
        || active.iter().any(|p| matches!(
            p.error.as_deref(),
            Some("diagnostic socket access denied (os error 10013)" | "diagnostic socket access denied")
        ));
    Some(if refused { "AUTHORITATIVE_DNS_REFUSED" } else { "AUTHORITATIVE_DNS_UNREACHABLE" })
}

/// A repair needs repeated complete observations of the currently selected
/// path and a complete alternative observation. A partially working
/// alternative (or a worker/resource failure) calls for another measurement,
/// not an engine restart. Repeated success on both parent transports while
/// fresh recursion fails can also justify repairing an internally stuck engine.
fn authority_engine_repair_evidence(probes: &[crate::network_diagnostics::Probe], current: Choice) -> bool {
    let current_usable = ["com", "org"].into_iter().all(|name| probes.iter().any(|p|
        p.name == name && p.transport == current.mode()
            && (valid_authority(p) || !current.tcp && reachable_udp_authority(p))));
    if !current_usable { return false; }
    let alternative = if current.tcp { "udp" } else { "tcp" };
    let alternative_usable = ["com", "org"].into_iter().all(|name| probes.iter().any(|p|
        p.name == name && p.transport == alternative
            && (valid_authority(p) || alternative == "udp" && reachable_udp_authority(p))));
    if alternative_usable { return true; }
    for family in ["ipv4", "ipv6"] {
        if !probes.iter().any(|p| p.scope == "authoritative" && p.family == family) { continue; }
        for name in ["com", "org"] {
            let matching: Vec<_> = probes.iter().filter(|p| p.scope == "authoritative"
                && p.name == name && p.family == family && p.transport == alternative).collect();
            if matching.len() != 1 || !actual_authority_failure(matching[0]) && !no_authority_route(matching[0]) {
                return false;
            }
        }
    }
    true
}

fn tcp_advantage(probes: &[crate::network_diagnostics::Probe]) -> Option<Choice> {
    let tld = |p: &&crate::network_diagnostics::Probe| p.scope == "authoritative" && matches!(p.name, "com" | "org");
    // A usable UDP authority response disproves a blanket UDP path failure.
    // A captive/mobile DNS proxy may instead return REFUSED, SERVFAIL or a
    // non-authoritative fabricated answer. A working TCP path is still useful
    // in that case, but the complete recursive DNSSEC checks below must pass.
    // A root-only TCP answer, TC flag, REFUSED reply, duplicated target or just
    // a connected socket can never justify changing recursive transport.
    if probes.iter().filter(tld).any(|p| p.transport == "udp" && reachable_udp_authority(p)) { return None; }
    let successes: Vec<_> = probes.iter().filter(tld)
        .filter(|p| p.transport == "tcp" && valid_authority(p)
            && probes.iter().any(|udp| udp.name == p.name && udp.address == p.address
                && udp.scope == "authoritative" && udp.transport == "udp"
                // Only the diagnostic UDP reader emits this after sending
                // the question and exhausting its receive deadline. A failed
                // thread, bind or route inspection is unknown, not UDP loss.
                && ((!udp.response_received && udp.error.as_deref() == Some("diagnostic UDP timeout"))
                    || udp.response_received && udp.error.is_none() && !valid_authority(udp)
                        && udp.truncated == Some(false)))).collect();
    if !["com", "org"].into_iter().all(|name| successes.iter().any(|p| p.name == name)) { return None; }
    let only4 = successes.iter().all(|p| p.family == "ipv4");
    let only6 = successes.iter().all(|p| p.family == "ipv6");
    Some(Choice { tcp: true, family: if only4 { 1 } else if only6 { 2 } else { 0 } })
}

fn udp_advantage(probes: &[crate::network_diagnostics::Probe]) -> Option<Choice> {
    // This is reached only after two globally failed checks while TCP is
    // selected. Parent servers may still answer TCP while child authorities
    // are unreachable over it, so do not require every TCP parent to fail.
    // Two reachable UDP TLD replies merely authorize a trial; two fresh recursive
    // DNSSEC answers are still required before committing the return to UDP.
    // An AA/NOERROR truncated DNSKEY reply also proves this path is reachable.
    // It is normal for a large TLD key RRset and is never itself considered a
    // validated or complete DNS answer. If keys cannot subsequently be obtained,
    // the recursive checks fail and the previously verified mode is restored.
    let successes: Vec<_> = probes.iter().filter(|p| p.transport == "udp" && reachable_udp_authority(p)).collect();
    if !["com", "org"].into_iter().all(|name| successes.iter().any(|p| p.name == name)) { return None; }
    let only4 = successes.iter().all(|p| p.family == "ipv4");
    let only6 = successes.iter().all(|p| p.family == "ipv6");
    Some(Choice { tcp: false, family: if only4 { 1 } else if only6 { 2 } else { 0 } })
}

/// A candidate direct path must resolve independent signed public zones, not
/// merely reach their parents. Reuses the normal fresh health probes and their
/// policy exclusions; no private or blocked name is sent as a probe.
pub fn verify_direct_recursion(paths: &Paths, port: u16, cancel: &AtomicBool, deadline: Instant) -> Result<Vec<Probe>> {
    if port == 0 || cancelled(cancel) { return Err("Direct recursion trial cancelled or unavailable".into()); }
    let private = private_suffixes(paths)?;
    let names: Vec<_> = NAMES.into_iter().filter(|name|
        !privately_owned(name, &private) && crate::filtering::health_allows(name)
    ).collect();
    if names.len() < 2 { return Err("Direct recursion trial limited by policy".into()); }
    Ok(fresh_probes_until(paths, port, names, cancel, Some(deadline)))
}

fn fresh_probes(paths: &Paths, port: u16, names: Vec<&'static str>, cancel: &AtomicBool) -> Vec<Probe> {
    fresh_probes_until(paths, port, names, cancel, None)
}

fn fresh_probes_until(paths: &Paths, port: u16, names: Vec<&'static str>, cancel: &AtomicBool, deadline: Option<Instant>) -> Vec<Probe> {
    std::thread::scope(|scope| {
        let workers: Vec<_> = names.into_iter().map(|name| {
            let worker = std::thread::Builder::new().name("dns-soa".into()).spawn_scoped(scope, move || {
                let started = Instant::now();
                let (result, error, transport) = if cancelled(cancel) {
                    ("control_unavailable", Some("CANCELLED".into()), None)
                } else {
                    let fresh = crate::runtime::control(paths, &["flush_type", name, "SOA"])
                        .is_ok_and(|reply| reply.trim_start().starts_with("ok"));
                    let checked = match deadline {
                        Some(deadline) => {
                            let remaining = deadline.saturating_duration_since(Instant::now());
                            // A failed trial restores the encrypted path quickly;
                            // it does not inherit the normal 8 + 4 s health wait.
                            let udp = remaining.min(Duration::from_secs(2));
                            let tcp = remaining.saturating_sub(udp).min(Duration::from_millis(500));
                            if remaining.is_zero() { Err("Direct recursion trial deadline".into()) }
                            else { check_at(([127, 0, 0, 1], port).into(), name, cancel, udp, tcp) }
                        }
                        None => check(port, name, cancel),
                    };
                    match checked {
                        Ok(transport) if fresh => ("validated", None, Some(transport.into())),
                        Ok(transport) => ("control_unavailable", Some("CACHE_CONTROL_UNAVAILABLE".into()), Some(transport.into())),
                        Err(error) => ("dns_failure", Some(error), None),
                    }
                };
                Probe { name: name.into(), result: result.into(),
                    elapsed_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64, error, transport }
            });
            (name, worker)
        }).collect();
        workers.into_iter().map(|(name, worker)| {
            worker.ok().and_then(|worker| worker.join().ok()).unwrap_or_else(|| Probe {
                name: name.into(), result: "control_unavailable".into(),
                error: Some("PROBE_WORKER_UNAVAILABLE".into()), ..Probe::default()
            })
        }).collect()
    })
}

fn cancelled(cancel: &AtomicBool) -> bool {
    cancel.load(Ordering::Acquire) || crate::ui_session::exiting()
}

fn private_suffixes(paths: &Paths) -> Result<Vec<String>> {
    let mut suffixes: Vec<_> = crate::preferences::load(paths)?.zones.into_iter()
        .map(|zone| zone.suffix.trim_matches('.').to_ascii_lowercase()).collect();
    suffixes.sort();
    suffixes.dedup();
    Ok(suffixes)
}

fn privately_owned(name: &str, private: &[String]) -> bool {
    private.iter().any(|suffix| name == suffix
        || name.strip_suffix(suffix).is_some_and(|prefix| prefix.ends_with('.')))
}

fn question(name: &str) -> Vec<u8> {
    let id = ID.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    let mut bytes = vec![id[0], id[1], 1, 0x20, 0, 1, 0, 0, 0, 0, 0, 1];
    for label in name.split('.') { bytes.push(label.len() as u8); bytes.extend(label.as_bytes()); }
    bytes.extend([0, 0, 6, 0, 1]);
    bytes.extend([0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
    bytes
}

fn validate(bytes: &[u8], query: &[u8]) -> Result<()> {
    let question_end = query.len() - 11;
    if bytes.len() < question_end || bytes[..2] != query[..2]
        || bytes[2] & 0x7a != 0 || bytes[4..6] != [0, 1]
        || bytes[12..question_end] != query[12..question_end]
    { return Err("Invalid recursive health reply".into()); }
    let answer = crate::wire::read(bytes)?;
    if answer.rcode != 0 || !answer.ad || !answer.answer_types.contains(&6) {
        return Err(format!("DNS rcode={} DNSSEC_AD={} SOA={} EDE={:?}",
            answer.rcode, answer.ad, answer.answer_types.contains(&6), answer.errors));
    }
    Ok(())
}

fn read_until(stream: &mut TcpStream, mut buffer: &mut [u8], deadline: Instant, cancel: &AtomicBool) -> Result<()> {
    while !buffer.is_empty() && !cancelled(cancel) && Instant::now() < deadline {
        match stream.read(buffer) {
            Ok(0) => return Err("Recursive TCP health connection closed".into()),
            Ok(n) => buffer = &mut buffer[n..],
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    if !buffer.is_empty() || cancelled(cancel) { return Err("Recursive TCP health deadline exceeded".into()); }
    Ok(())
}

fn tcp_check(address: SocketAddr, query: &[u8], cancel: &AtomicBool, budget: Duration) -> Result<()> {
    if cancelled(cancel) { return Err("Recursive health check cancelled".into()); }
    let deadline = Instant::now() + budget;
    let mut stream = TcpStream::connect_timeout(&address, budget.min(Duration::from_millis(500)))
        .map_err(|e| format!("Recursive TCP health connection: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_millis(200))).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(budget.min(Duration::from_millis(500)))).map_err(|e| e.to_string())?;
    if cancelled(cancel) { return Err("Recursive health check cancelled".into()); }
    stream.write_all(&(query.len() as u16).to_be_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(query).map_err(|e| e.to_string())?;
    let mut length = [0; 2];
    read_until(&mut stream, &mut length, deadline, cancel)?;
    let mut reply = vec![0; u16::from_be_bytes(length) as usize];
    if reply.len() > 4096 { return Err("Oversized recursive health reply".into()); }
    read_until(&mut stream, &mut reply, deadline, cancel)?;
    validate(&reply, query)
}

fn check_at(address: SocketAddr, name: &str, cancel: &AtomicBool, udp_budget: Duration, tcp_budget: Duration) -> Result<&'static str> {
    if cancelled(cancel) { return Err("Recursive health check cancelled".into()); }
    let query = question(name);
    let bind = if address.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" };
    let socket = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    socket.connect(address).map_err(|e| e.to_string())?;
    socket.set_read_timeout(Some(Duration::from_millis(200))).map_err(|e| e.to_string())?;
    socket.set_write_timeout(Some(Duration::from_millis(200))).map_err(|e| e.to_string())?;
    socket.send(&query).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + udp_budget;
    let mut bytes = [0u8; 4096];
    while !cancelled(cancel) && Instant::now() < deadline {
        match socket.recv(&mut bytes) {
            Ok(n) if n >= 12 && bytes[..2] == query[..2] => {
                if bytes[2] & 2 == 0 { return validate(&bytes[..n], &query).map(|()| "udp"); }
                // DNSSEC can require TCP; never call a truncated UDP reply healthy.
                return tcp_check(address, &query, cancel, tcp_budget).map(|()| "tcp");
            }
            Ok(_) => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            // A datagram/socket failure alone does not prove recursion failed.
            // A separate TCP connection also gives a busy lookup time to finish.
            Err(_) => break,
        }
    }
    if cancelled(cancel) { return Err("Recursive health check cancelled".into()); }
    tcp_check(address, &query, cancel, tcp_budget)
        .map(|()| "tcp")
        .map_err(|error| format!("Recursive UDP health unavailable; {error}"))
}

fn check(port: u16, name: &str, cancel: &AtomicBool) -> Result<&'static str> {
    check_at(([127, 0, 0, 1], port).into(), name, cancel,
        Duration::from_secs(8), Duration::from_secs(4))
}

// Tests that exercise the process-wide engine generation, here or through
// a mode switch, run one at a time: a monitor must not interpret another
// test's engine event as its own.
#[cfg(test)]
pub(crate) static MONITOR_GENERATION_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    fn direct(name: &'static str, transport: &'static str, family: &'static str) -> crate::network_diagnostics::Probe {
        crate::network_diagnostics::Probe {
            scope: "authoritative", target: format!("authority-{name}"), address: "127.0.0.1:15353".parse().unwrap(),
            family, transport, name, query_type: "DNSKEY", recursion_desired: false, checking_disabled: false,
            elapsed_ms: 1, response_received: true, rcode: Some(0), authoritative: Some(true),
            truncated: Some(false), authenticated_data: Some(false), answer_types: vec![48],
            extended_errors: vec![], error: None,
        }
    }
    fn silent_udp(name: &'static str, family: &'static str) -> crate::network_diagnostics::Probe {
        let mut probe = direct(name, "udp", family);
        probe.response_received = false;
        probe.rcode = None;
        probe.error = Some("diagnostic UDP timeout".into());
        probe.elapsed_ms = 3000;
        probe
    }
    fn comparison(mut probes: Vec<crate::network_diagnostics::Probe>) -> Vec<crate::network_diagnostics::Probe> {
        let udp: Vec<_> = probes.iter().filter(|p| p.transport == "tcp")
            .map(|p| silent_udp(p.name, p.family)).collect();
        probes.extend(udp);
        probes
    }
    fn refused_paths() -> Vec<crate::network_diagnostics::Probe> {
        let mut probes = Vec::new();
        for family in ["ipv4", "ipv6"] {
            for name in [".", ".", "com", "org"] {
                for transport in ["udp", "tcp"] {
                    let mut probe = direct(name, transport, family);
                    probe.rcode = Some(5);
                    probe.authoritative = Some(false);
                    probe.answer_types.clear();
                    if family == "ipv6" {
                        probe.response_received = false;
                        probe.rcode = None;
                        probe.error = Some("diagnostic network unreachable".into());
                    }
                    probes.push(probe);
                }
            }
        }
        probes
    }
    #[test]
    fn external_refusal_requires_two_tlds_both_transports_and_no_unknown_path() {
        let probes = refused_paths();
        assert_eq!(authority_network_failure(&probes), Some("AUTHORITATIVE_DNS_REFUSED"));
        for variant in 0..8 {
            let mut changed = probes.clone();
            let probe = &mut changed[7]; // IPv4 org/TCP.
            match variant {
                0 => { probe.response_received = false; probe.error = Some("diagnostic worker unavailable".into()); }
                1 => { probe.response_received = false; probe.error = Some("Resource temporarily unavailable (os error 35)".into()); }
                2 => { probe.response_received = false; probe.error = Some("diagnostic reply ID, flags or question mismatch".into()); }
                3 => { probe.rcode = Some(0); probe.authoritative = Some(true); probe.answer_types = vec![48]; }
                4 => { probe.rcode = Some(0); probe.authoritative = Some(true); probe.truncated = Some(true); }
                5 => { changed.remove(7); }
                6 => { probe.checking_disabled = true; }
                _ => { probe.scope = "local"; }
            }
            assert_eq!(authority_network_failure(&changed), None, "variant {variant}");
        }
        let mut no_routes = probes;
        for probe in &mut no_routes {
            probe.response_received = false;
            probe.rcode = None;
            probe.error = Some("diagnostic network unreachable".into());
        }
        assert_eq!(authority_network_failure(&no_routes), None);
    }
    #[test]
    fn measured_timeouts_are_external_unavailability_not_a_worker_failure() {
        let mut probes = refused_paths();
        for probe in probes.iter_mut().filter(|p| p.family == "ipv4") {
            probe.response_received = false;
            probe.rcode = None;
            probe.error = Some(if probe.transport == "udp" { "diagnostic UDP timeout" }
                else { "diagnostic TCP timeout" }.into());
        }
        assert_eq!(authority_network_failure(&probes), Some("AUTHORITATIVE_DNS_UNREACHABLE"));
        // Windows socket access denied (10013) on TCP with UDP timeout classifies as refused.
        let mut denied = probes.clone();
        for probe in denied.iter_mut().filter(|p| p.family == "ipv4" && p.transport == "tcp") {
            probe.error = Some("diagnostic socket access denied (os error 10013)".into());
        }
        assert_eq!(authority_network_failure(&denied), Some("AUTHORITATIVE_DNS_REFUSED"));
        // A root or TLD that returns a genuine DNSKEY disproves a blanket
        // unavailable path, including a legitimate large-key UDP TC response.
        for truncated in [false, true] {
            let mut changed = probes.clone();
            changed[0] = direct(".", "udp", "ipv4");
            changed[0].truncated = Some(truncated);
            assert_eq!(authority_network_failure(&changed), None);
        }
    }
    #[test]
    fn a_proven_external_outage_preserves_engine_intent_and_rechecks_without_restarting() {
        let _generation_test = MONITOR_GENERATION_TEST.lock().unwrap();
        let mut monitor = Monitor::default();
        let paths = Paths { project: "/nonexistent-kdns-test-project".into(),
            state: "/nonexistent-kdns-test-state".into() };
        let now = Instant::now();
        monitor.complete(Outcome::Failed, now);
        monitor.complete(Outcome::Failed, now);
        monitor.next = now + Duration::from_secs(3600);
        monitor.transport_after = [now + TRANSPORT_RETRY; 2];
        let (sender, receiver) = mpsc::channel();
        sender.send(Measurement::Authorities(crate::network_diagnostics::Report {
            authority_access_denied_10013: 0,
            checked_at: crate::now(), elapsed_ms: 100, probe_budget_ms: 3000,
            direct_answers_dnssec_validated: false, capabilities: vec![],
            local_validation_difference: vec![], local_policy_skipped: vec![], probes: refused_paths(),
        })).unwrap();
        monitor.task = Some(Task { started: now, receiver, cancel: Arc::new(AtomicBool::new(false)),
            kind: TaskKind::Authorities, generation: GENERATION.load(Ordering::Acquire),
            policy: crate::filtering::signature(), private: vec![] });
        assert!(!monitor.tick(&paths, 0));
        assert_eq!(monitor.view.network_failure.as_deref(), Some("AUTHORITATIVE_DNS_REFUSED"));
        for _ in 0..100 { assert!(!monitor.tick(&paths, 0)); }
        assert_eq!(monitor.view.recoveries, 0);
        assert_eq!(monitor.view.cache_repairs, 0);
        assert!(!monitor.maintenance_due);
        // Re-measuring also needs a new failed fresh recursive round, rather
        // than recycling the failure that preceded the previous measurement.
        monitor.complete(Outcome::Failed, now + RETRY);
        // Advance only the private deadline; an empty test target set ensures
        // this unit test cannot send production network packets.
        monitor.direct_targets = Some(vec![]);
        monitor.network_failure_until = Some(Instant::now() - Duration::from_secs(1));
        assert!(!monitor.tick(&paths, 0));
        assert_eq!(monitor.view.upstream_attempts, 1);
        // Another parallel unit test may install a restrictive compiled
        // filtering policy. Respecting it is also a valid safe outcome.
        assert!(monitor.task.as_ref().is_some_and(|task| task.kind == TaskKind::Authorities)
            || monitor.view.state == "policy_limited");
        assert_eq!(monitor.view.recoveries, 0);
        monitor.task = None;
        monitor.record_probes(vec![Probe { result: "validated".into(), ..Probe::default() }], Instant::now());
        assert_eq!(monitor.view.state, "healthy");
        assert!(monitor.view.network_failure.is_none());
        assert!(monitor.network_failure_until.is_none());
    }
    #[test]
    fn offline_and_policy_changes_do_not_keep_an_obsolete_network_failure() {
        let mut monitor = Monitor::default();
        monitor.view.network_failure = Some("AUTHORITATIVE_DNS_REFUSED".into());
        monitor.network_failure_until = Some(Instant::now() + NETWORK_RECHECK);
        monitor.wait_for_network();
        assert!(monitor.view.network_failure.is_none());
        monitor.view.network_failure = Some("AUTHORITATIVE_DNS_REFUSED".into());
        monitor.complete(Outcome::PolicyLimited, Instant::now());
        assert!(monitor.view.network_failure.is_none());
    }
    #[test]
    fn config_changes_recheck_external_evidence_without_relaxing_a_trial_cooldown() {
        let mut monitor = Monitor::default();
        let now = Instant::now();
        let deadline = now + TRANSPORT_RETRY;
        monitor.transport_after = [deadline; 2];
        monitor.view.network_failure = Some("AUTHORITATIVE_DNS_REFUSED".into());
        monitor.network_failure_until = Some(now + NETWORK_RECHECK);
        monitor.invalidate_network_failure(now);
        assert_eq!(monitor.authority_after, now);
        assert_eq!(monitor.authority_failures, 0);
        assert_eq!(monitor.transport_after, [deadline; 2]);
        assert!(monitor.view.network_failure.is_none());
        assert!(monitor.network_failure_until.is_none());
        // A real failed/cancelled trial has already cleared network_failure.
        // A later config event must retain that actual trial's cooldown.
        monitor.transport_after = [deadline; 2];
        monitor.trial = Some(Choice { tcp: true, family: 1 });
        monitor.invalidate_network_failure(now);
        assert_eq!(monitor.transport_after, [deadline; 2]);
        monitor.trial = None;
    }
    #[test]
    fn an_uncommitted_measurement_uses_a_short_retry_and_requires_new_failed_health() {
        let mut monitor = Monitor::default();
        let now = Instant::now();
        let trial_deadlines = monitor.transport_after;
        monitor.note_authority_measurement(now);
        assert_eq!(monitor.transport_after, trial_deadlines);
        assert_eq!(monitor.authority_after, now + NETWORK_RECHECK);
        monitor.view.failures = 2;
        monitor.authority_failures = 2;
        assert!(!monitor.authority_measurement_due(now + NETWORK_RECHECK));
        monitor.complete(Outcome::Failed, now + RETRY);
        assert!(!monitor.authority_measurement_due(now + NETWORK_RECHECK - Duration::from_millis(1)));
        assert!(monitor.authority_measurement_due(now + NETWORK_RECHECK));
        assert_eq!(monitor.view.recoveries, 0);
        assert_eq!(monitor.transport_after, trial_deadlines);
    }
    #[test]
    fn partial_or_unknown_alternative_paths_never_supply_engine_repair_evidence() {
        let current = Choice { tcp: true, family: 1 };
        let mut probes = vec![direct("com", "tcp", "ipv4"), direct("org", "tcp", "ipv4"),
            silent_udp("com", "ipv4"), silent_udp("org", "ipv4")];
        assert!(authority_engine_repair_evidence(&probes, current));
        probes[2] = direct("com", "udp", "ipv4");
        assert!(!authority_engine_repair_evidence(&probes, current));
        probes[2] = silent_udp("com", "ipv4");
        probes[3].error = Some("diagnostic worker unavailable".into());
        assert!(!authority_engine_repair_evidence(&probes, current));
        probes[3].error = Some("Resource temporarily unavailable (os error 35)".into());
        assert!(!authority_engine_repair_evidence(&probes, current));
        probes.pop();
        assert!(!authority_engine_repair_evidence(&probes, current));
        let all_working = vec![direct("com", "tcp", "ipv4"), direct("org", "tcp", "ipv4"),
            direct("com", "udp", "ipv4"), direct("org", "udp", "ipv4")];
        assert!(authority_engine_repair_evidence(&all_working, Choice { tcp: false, family: 1 }));
        assert!(authority_engine_repair_evidence(&all_working, current));
    }
    #[test]
    fn one_complete_authority_measurement_cannot_restart_a_live_engine_but_two_can_repair_it() {
        let _generation_test = MONITOR_GENERATION_TEST.lock().unwrap();
        let mut monitor = Monitor::default();
        let paths = Paths { project: "/nonexistent-kdns-test-project".into(),
            state: "/nonexistent-kdns-test-state".into() };
        let now = Instant::now();
        let all_working = vec![direct("com", "tcp", "ipv4"), direct("org", "tcp", "ipv4"),
            direct("com", "udp", "ipv4"), direct("org", "udp", "ipv4")];
        monitor.complete(Outcome::Failed, now);
        monitor.complete(Outcome::Failed, now);
        monitor.authority_after = now + NETWORK_RECHECK;
        monitor.authority_failures = monitor.view.failures;
        monitor.record_engine_repair_evidence(&all_working);
        assert_eq!(monitor.authority_repair_evidence, 1);
        assert!(!monitor.tick(&paths, 0));
        assert_eq!(monitor.view.recoveries, 0);
        // A later independent report follows another globally failed fresh
        // recursive round. Both transports still answer the parent zones.
        monitor.complete(Outcome::Failed, now + RETRY);
        monitor.authority_failures = monitor.view.failures;
        monitor.record_engine_repair_evidence(&all_working);
        assert_eq!(monitor.authority_repair_evidence, 2);
        assert!(monitor.tick(&paths, 0));
        assert_eq!(monitor.view.recoveries, 1);
        assert_eq!(monitor.authority_repair_evidence, 0);
    }
    #[test]
    fn forwarding_measures_no_authority_and_restarts_nothing_on_evidence() {
        let _generation_test = MONITOR_GENERATION_TEST.lock().unwrap();
        let paths = Paths { project: "/nonexistent-kdns-test-project".into(),
            state: "/nonexistent-kdns-test-state".into() };
        let failing = |forwarding: bool| {
            let mut monitor = Monitor::default();
            let now = Instant::now();
            monitor.complete(Outcome::Failed, now);
            monitor.complete(Outcome::Failed, now);
            monitor.next = now + Duration::from_secs(3600);
            // An empty target set: this unit test sends no network packet.
            monitor.direct_targets = Some(vec![]);
            monitor.set_forwarding(forwarding);
            monitor
        };
        let mut direct = failing(false);
        assert!(!direct.tick(&paths, 0));
        assert_eq!(direct.view.upstream_attempts, 1, "direct recursion measures its authorities");
        let mut forwarding = failing(true);
        for _ in 0..10 { assert!(!forwarding.tick(&paths, 0)); }
        assert_eq!(forwarding.view.upstream_attempts, 0);
        assert!(forwarding.task.is_none());
        // A refusal measured before the forward is not re-measured through it.
        forwarding.view.network_failure = Some("AUTHORITATIVE_DNS_REFUSED".into());
        forwarding.network_failure_until = Some(Instant::now() - Duration::from_secs(1));
        assert!(!forwarding.tick(&paths, 0));
        forwarding.view.network_failure = None;
        forwarding.network_failure_until = None;
        // Neither repeated evidence nor a transport cooldown restarts it.
        forwarding.authority_repair_evidence = 2;
        assert!(!forwarding.tick(&paths, 0));
        forwarding.authority_repair_evidence = 0;
        forwarding.transport_after = [Instant::now() + TRANSPORT_RETRY; 2];
        assert!(!forwarding.tick(&paths, 0));
        assert_eq!((forwarding.view.upstream_attempts, forwarding.view.recoveries), (0, 0));
        // Back to direct recursion, the same evidence repairs the engine.
        forwarding.set_forwarding(false);
        assert!(forwarding.tick(&paths, 0));
        assert_eq!(forwarding.view.recoveries, 1);
    }
    #[test]
    fn tcp_requires_two_distinct_tlds_and_no_usable_udp_authority() {
        let com = direct("com", "tcp", "ipv4");
        let org = direct("org", "tcp", "ipv4");
        assert_eq!(tcp_advantage(&comparison(vec![com.clone(), org.clone()])), Some(Choice { tcp: true, family: 1 }));
        assert!(tcp_advantage(&comparison(vec![com.clone(), com.clone()])).is_none());
        assert!(tcp_advantage(&comparison(vec![direct(".", "tcp", "ipv4"), org.clone()])).is_none());
        assert!(tcp_advantage(&comparison(vec![com.clone(), org.clone(), direct("com", "udp", "ipv4")])).is_none());
        let mut refused_udp = direct("org", "udp", "ipv4");
        refused_udp.rcode = Some(5);
        assert!(tcp_advantage(&comparison(vec![com, org, refused_udp])).is_some());
    }
    #[test]
    fn mobile_proxy_rejections_do_not_hide_a_working_tcp_path() {
        for variant in 0..3 {
            let mut probes = comparison(vec![direct("com", "tcp", "ipv4"), direct("org", "tcp", "ipv4")]);
            for udp in probes.iter_mut().filter(|p| p.transport == "udp") {
                udp.response_received = true;
                udp.error = None;
                udp.rcode = Some(match variant { 0 => 5, 1 => 2, _ => 0 });
                udp.authoritative = Some(false);
                udp.answer_types.clear();
            }
            assert!(tcp_advantage(&probes).is_some());
            probes.push(direct("com", "udp", "ipv4"));
            assert!(tcp_advantage(&probes).is_none());
        }
    }
    #[test]
    fn malformed_truncated_or_non_authoritative_tcp_is_never_evidence() {
        for variant in 0..7 {
            let mut org = direct("org", "tcp", "ipv4");
            match variant {
                0 => org.truncated = Some(true),
                1 => org.authoritative = Some(false),
                2 => org.rcode = Some(2),
                3 => org.answer_types.clear(),
                4 => org.error = Some("deadline".into()),
                5 => org.response_received = false,
                _ => org.scope = "local",
            }
            assert!(tcp_advantage(&comparison(vec![direct("com", "tcp", "ipv4"), org])).is_none());
        }
    }
    #[test]
    fn family_preference_requires_actual_dns_responses() {
        assert_eq!(tcp_advantage(&comparison(vec![direct("com", "tcp", "ipv6"), direct("org", "tcp", "ipv6")])),
            Some(Choice { tcp: true, family: 2 }));
        assert_eq!(tcp_advantage(&comparison(vec![direct("com", "tcp", "ipv4"), direct("org", "tcp", "ipv6")])),
            Some(Choice { tcp: true, family: 0 }));
        let mut missing_udp = direct("com", "udp", "ipv4");
        missing_udp.response_received = false;
        missing_udp.rcode = None;
        missing_udp.error = Some("deadline".into());
        assert!(tcp_advantage(&comparison(vec![direct("com", "tcp", "ipv4"), direct("org", "tcp", "ipv4"), missing_udp])).is_some());
    }
    #[test]
    fn absent_udp_workers_or_local_socket_errors_are_unknown_not_a_tcp_advantage() {
        let mut probes = comparison(vec![direct("com", "tcp", "ipv4"), direct("org", "tcp", "ipv4")]);
        assert!(tcp_advantage(&probes).is_some());
        for error in ["diagnostic worker unavailable", "No route to host", "Resource temporarily unavailable"] {
            probes.last_mut().unwrap().error = Some(error.into());
            assert!(tcp_advantage(&probes).is_none());
        }
        probes.retain(|p| p.transport != "udp");
        assert!(tcp_advantage(&probes).is_none());
    }
    #[test]
    fn returning_to_udp_requires_two_real_tld_answers_even_if_tcp_parents_work() {
        let com = direct("com", "udp", "ipv4");
        let org = direct("org", "udp", "ipv4");
        assert_eq!(udp_advantage(&[com.clone(), org.clone(), direct("com", "tcp", "ipv4"), direct("org", "tcp", "ipv4")]),
            Some(Choice { tcp: false, family: 1 }));
        assert!(udp_advantage(&[com.clone(), com.clone()]).is_none());
        for variant in 0..4 {
            let mut bad = org.clone();
            match variant {
                0 => bad.authoritative = Some(false),
                1 => bad.rcode = Some(3),
                2 => bad.answer_types.clear(),
                _ => bad.rcode = Some(2),
            }
            assert!(udp_advantage(&[com.clone(), bad]).is_none());
        }
        assert_eq!(udp_advantage(&[direct("com", "udp", "ipv6"), direct("org", "udp", "ipv6")]),
            Some(Choice { tcp: false, family: 2 }));
    }
    #[test]
    fn truncated_tld_keys_prove_udp_reachability_but_never_dnssec_validation() {
        let mut org = direct("org", "udp", "ipv4");
        org.truncated = Some(true);
        org.answer_types.clear();
        assert!(!valid_authority(&org));
        assert!(reachable_udp_authority(&org));
        assert_eq!(udp_advantage(&[direct("com", "udp", "ipv4"), org.clone()]), Some(Choice { tcp: false, family: 1 }));
        org.authoritative = Some(false);
        assert!(!reachable_udp_authority(&org));
        assert!(udp_advantage(&[direct("com", "udp", "ipv4"), org]).is_none());
    }
    /// JSON driver exists only in a test executable. Production never accepts
    /// authority destinations, timing overrides or transport commands from
    /// preferences, environment variables or IPC.
    #[test]
    #[ignore]
    fn upstream_transport_driver() {
        use std::io::BufRead;
        let Some(state) = std::env::var_os("KORBEN_DNS_UPSTREAM_LAB") else { return; };
        let project = std::env::var_os("KORBEN_DNS_UPSTREAM_ENGINE").expect("engine project");
        let paths = Paths::new(std::path::Path::new(&project), std::path::Path::new(&state)).unwrap();
        let mut monitor = Monitor::default();
        let mut port = 0;
        for line in std::io::stdin().lock().lines() {
            let command: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
            let result: Result<serde_json::Value> = (|| {
                match command["op"].as_str().unwrap_or("") {
                    "render" => {
                        let port = command["port"].as_u64().ok_or("port")? as u16;
                        let root = command["root_file"].as_str().map(std::path::Path::new);
                        let user = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_else(|_| "test".into());
                        Ok(serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"config": crate::config::render(&paths, port, root, false, &user, None)?}))
                    }
                    "init" => {
                        port = command["port"].as_u64().ok_or("port")? as u16;
                        monitor = Monitor::default();
                        monitor.generation = GENERATION.load(Ordering::Acquire);
                        let mut targets = Vec::new();
                        for value in command["authorities"].as_array().ok_or("authorities")? {
                            let (label, name) = match value["name"].as_str() {
                                Some("com") => ("laboratory-com", "com"),
                                Some("org") => ("laboratory-org", "org"),
                                _ => return Err("only com/org laboratory authorities".into()),
                            };
                            let address: SocketAddr = value["address"].as_str().ok_or("address")?.parse().map_err(|_| "address")?;
                            if !address.ip().is_loopback() || address.port() == 0 { return Err("loopback laboratory only".into()); }
                            targets.push((label, name, address));
                        }
                        monitor.direct_targets = Some(targets);
                        monitor.next = Instant::now();
                        Ok(serde_json::json!({"initialized":true,"version":env!("CARGO_PKG_VERSION")}))
                    }
                    "tick" => {
                        let restart = monitor.tick(&paths, port);
                        Ok(serde_json::json!({"health": monitor.view, "restart_requested": restart,
                            "upstream_mode": Choice::current().mode()}))
                    }
                    "check_now" => {
                        monitor.next = Instant::now();
                        Ok(serde_json::json!({"scheduled":true}))
                    }
                    "transport_check_now" => {
                        monitor.next = Instant::now();
                        monitor.transport_after = [Instant::now(); 2];
                        Ok(serde_json::json!({"scheduled":true,"laboratory_cooldown_override":true}))
                    }
                    "network_changed" => {
                        monitor.network_changed(&paths);
                        Ok(serde_json::json!({"health":monitor.view,"upstream_mode":Choice::current().mode()}))
                    }
                    "reconfigured" => {
                        configuration_changing();
                        Ok(serde_json::json!({"generation": GENERATION.load(Ordering::Acquire)}))
                    }
                    "engine_changed" => {
                        monitor.engine_changed();
                        Ok(serde_json::json!({"health":monitor.view,"upstream_mode":Choice::current().mode()}))
                    }
                    "quit" => Ok(serde_json::json!({"quitting":true})),
                    _ => Err("unknown driver operation".into()),
                }
            })();
            match result {
                Ok(value) => println!("KDNS_UPSTREAM {value}"),
                Err(error) => println!("KDNS_UPSTREAM {}", serde_json::json!({"error":error})),
            }
            std::io::stdout().flush().unwrap();
            if command["op"] == "quit" { break; }
        }
    }
    #[test]
    fn local_success_and_an_isolated_bad_domain_cannot_trigger_a_restart() {
        let mut m = Monitor::default();
        let time = Instant::now();
        m.complete(Outcome::Failed, time);
        assert_eq!(m.view.failures, 1);
        m.complete(Outcome::Healthy, time + RETRY);
        assert_eq!(m.view.failures, 0);
        assert_eq!(m.view.state, "healthy");
        m.complete(Outcome::PolicyLimited, time + INTERVAL);
        assert_eq!(m.view.state, "policy_limited");
        assert_eq!(m.view.recoveries, 0);
    }
    #[test]
    fn prolonged_outage_backs_off_without_losing_recovery_intent() {
        let mut m = Monitor::default();
        let time = Instant::now();
        for (i, delay) in [120, 240, 480, 900, 900].into_iter().enumerate() {
            m.restarting(time);
            assert_eq!(m.repair_after.duration_since(time).as_secs(), delay);
            assert_eq!(m.view.recoveries as usize, i + 1);
            m.complete(Outcome::Failed, time + RETRY);
            m.complete(Outcome::Failed, time + RETRY * 2);
            assert!(time + RETRY * 2 < m.repair_after);
        }
        m.complete(Outcome::Healthy, time + Duration::from_secs(1000));
        assert_eq!(m.backoff, 0);
    }
    #[test]
    fn servfail_statistics_only_schedule_a_probe_and_reset_safely() {
        let mut m = Monitor::default();
        m.maintenance_due = false;
        m.observe_stats("num.answer.rcode.SERVFAIL=5\n");
        assert!(!m.maintenance_due);
        m.observe_stats("num.answer.rcode.SERVFAIL=9\n");
        assert!(!m.maintenance_due);
        assert!(m.next <= Instant::now());
        assert_eq!(m.view.failures, 0);
        m.observe_stats("unavailable");
        m.observe_stats("num.answer.rcode.SERVFAIL=1\n");
        assert_eq!(m.view.failures, 0);
    }
    #[test]
    fn partial_resolution_is_visible_without_restarting_for_one_bad_authority() {
        let mut m = Monitor::default();
        let time = Instant::now();
        m.complete(Outcome::Partial, time);
        assert_eq!(m.view.state, "partial");
        assert_eq!(m.view.failures, 0);
        assert_eq!(m.view.recoveries, 0);
        assert!(!m.maintenance_due);
        assert_eq!(m.next.duration_since(time), INTERVAL);
        m.complete(Outcome::Healthy, time + RETRY);
        assert_eq!(m.view.state, "healthy");
        assert!(m.view.last_error.is_none());
    }
    #[test]
    fn recovered_or_policy_limited_checks_cancel_obsolete_cache_maintenance() {
        for result in [Outcome::Healthy, Outcome::Partial, Outcome::Inconclusive, Outcome::PolicyLimited] {
            let mut monitor = Monitor::default();
            let time = Instant::now();
            monitor.complete(Outcome::Failed, time);
            assert!(monitor.maintenance_due);
            monitor.complete(result, time + RETRY);
            assert!(!monitor.maintenance_due);
            assert_eq!(monitor.view.failures, 0);
        }
    }
    #[test]
    fn no_route_preserves_cache_and_does_not_count_as_an_engine_failure() {
        let _generation_test = MONITOR_GENERATION_TEST.lock().unwrap();
        let mut monitor = Monitor::default();
        monitor.complete(Outcome::Failed, Instant::now());
        for _ in 0..20 { monitor.wait_for_network(); }
        assert_eq!(monitor.view.state, "offline");
        assert_eq!(monitor.view.failures, 0);
        assert_eq!(monitor.view.recoveries, 0);
        assert!(!monitor.maintenance_due);
        monitor.engine_changed();
        monitor.complete(Outcome::Healthy, Instant::now());
        assert_eq!(monitor.view.state, "healthy");
        assert!(monitor.view.last_error.is_none());
    }
    #[test]
    fn failed_control_is_not_evidence_of_a_dns_outage() {
        let probe = |result: &str| Probe { result: result.into(), ..Probe::default() };
        assert_eq!(outcome(&[probe("control_unavailable"), probe("control_unavailable")]), Outcome::Inconclusive);
        assert_eq!(outcome(&[probe("dns_failure"), probe("control_unavailable")]), Outcome::Inconclusive);
        assert_eq!(outcome(&[probe("validated"), probe("control_unavailable")]), Outcome::Inconclusive);
        assert_eq!(outcome(&[probe("validated"), probe("dns_failure")]), Outcome::Partial);
        assert_eq!(outcome(&[probe("dns_failure"), probe("dns_failure")]), Outcome::Failed);
        assert_eq!(outcome(&[probe("dns_failure")]), Outcome::Inconclusive);
        assert_eq!(outcome(&[]), Outcome::Inconclusive);
        assert_eq!(outcome(&[probe("validated"), probe("dns_failure"), probe("dns_failure"), probe("dns_failure")]), Outcome::Partial);
        let mut monitor = Monitor::default();
        for _ in 0..8 { monitor.complete(Outcome::Inconclusive, Instant::now()); }
        assert_eq!(monitor.view.failures, 0);
        assert_eq!(monitor.view.recoveries, 0);
        assert!(!monitor.maintenance_due);
    }
    #[test]
    fn reply_requires_matching_question_dnssec_and_an_actual_soa() {
        let q = question("org");
        let mut a = q[..q.len()-11].to_vec();
        a[2] = 0x81; a[3] = 0xa0; a[7] = 1; a[11] = 0;
        a.extend([0xc0,12,0,6,0,1,0,0,0,60,0,22]);
        a.extend([0,0]); a.extend([0;20]);
        assert!(validate(&a, &q).is_ok());
        let mut invalid = a.clone(); invalid[3] &= !32;
        assert!(validate(&invalid, &q).is_err());
        let mut invalid = a.clone(); invalid[0] ^= 1;
        assert!(validate(&invalid, &q).is_err());
        let mut invalid = a.clone(); invalid[2] |= 2;
        assert!(validate(&invalid, &q).is_err());
        let mut invalid = a.clone(); invalid[7] = 0;
        assert!(validate(&invalid, &q).is_err());
        let mut invalid = a.clone(); invalid[13] ^= 1;
        assert!(validate(&invalid, &q).is_err());
        assert!(validate(&a[..14], &q).is_err());
    }

    #[test]
    fn private_domains_use_dns_label_boundaries_and_are_never_external_probes() {
        let private = vec!["net".into(), "nlnetlabs.nl".into()];
        assert!(privately_owned("ripe.net", &private));
        assert!(privately_owned("nlnetlabs.nl", &private));
        assert!(privately_owned("www.nlnetlabs.nl", &private));
        assert!(!privately_owned("othernet", &private));
        assert!(!privately_owned("notnlnetlabs.nl", &private));
        assert!(!privately_owned("iana.org", &private));
    }

    fn signed_soa(query: &[u8]) -> Vec<u8> {
        let mut response = query[..query.len() - 11].to_vec();
        response[2] = 0x81;
        response[3] = 0xa0;
        response[7] = 1;
        response[11] = 0;
        response.extend([0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 60, 0, 22]);
        response.extend([0; 22]);
        response
    }

    // Isolated DNS wire peers: no installed resolver, network settings, public
    // DNS or wall-clock changes. The port is allocated by the kernel.
    fn tcp_fallback_peer(ip: &str, truncate_udp: bool, fragmented: bool) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind((ip, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let socket = UdpSocket::bind(address).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        listener.set_nonblocking(true).unwrap();
        let worker = std::thread::spawn(move || {
            let mut query = [0; 512];
            let (n, peer) = socket.recv_from(&mut query).unwrap();
            if truncate_udp {
                let mut response = signed_soa(&query[..n]);
                response[2] |= 2;
                socket.send_to(&response, peer).unwrap();
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            let (mut stream, _) = loop {
                match listener.accept() {
                    Ok(connection) => break connection,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("TCP fallback was not attempted: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            let mut length = [0; 2];
            stream.read_exact(&mut length).unwrap();
            let mut query = vec![0; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut query).unwrap();
            let response = signed_soa(&query);
            let frame = [&(response.len() as u16).to_be_bytes()[..], &response].concat();
            if fragmented {
                // TCP is a byte stream; the length and message may be split.
                for part in frame.chunks(3) { stream.write_all(part).unwrap(); }
            } else {
                stream.write_all(&frame).unwrap();
            }
        });
        (address, worker)
    }

    #[test]
    fn udp_silence_falls_back_to_a_fresh_signed_tcp_answer() {
        let (address, peer) = tcp_fallback_peer("127.0.0.1", false, false);
        let cancel = AtomicBool::new(false);
        assert_eq!(check_at(address, "iana.org", &cancel, Duration::from_millis(30), Duration::from_secs(1)).unwrap(), "tcp");
        peer.join().unwrap();
    }

    #[test]
    fn truncated_udp_and_fragmented_tcp_are_handled_on_both_loopback_families() {
        for ip in ["127.0.0.1", "::1"] {
            let (address, peer) = tcp_fallback_peer(ip, true, true);
            let cancel = AtomicBool::new(false);
            assert_eq!(check_at(address, "ripe.net", &cancel, Duration::from_secs(1), Duration::from_secs(1)).unwrap(), "tcp");
            peer.join().unwrap();
        }
    }

    #[test]
    fn tcp_fallback_keeps_dnssec_validation_and_question_matching() {
        let query = question("iana.org");
        let mut response = signed_soa(&query);
        response[3] &= !32;
        assert!(validate(&response, &query).is_err());
        response = signed_soa(&query);
        response[13] ^= 1;
        assert!(validate(&response, &query).is_err());
    }

    #[test]
    fn cancellation_and_tcp_read_deadlines_are_bounded() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let cancelled = AtomicBool::new(true);
        let start = Instant::now();
        assert!(check_at(address, "iana.org", &cancelled, Duration::from_secs(8), Duration::from_secs(4)).is_err());
        assert!(start.elapsed() < Duration::from_millis(200));
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut query = [0; 512];
            assert!(stream.read(&mut query).unwrap() > 0);
            std::thread::sleep(Duration::from_millis(400));
        });
        let cancel = AtomicBool::new(false);
        let start = Instant::now();
        assert!(tcp_check(address, &question("iana.org"), &cancel, Duration::from_millis(40)).is_err());
        assert!(start.elapsed() < Duration::from_millis(350));
        peer.join().unwrap();
    }
    #[test]
    fn direct_authorities_are_usable_only_when_com_and_org_answer_with_authority() {
        let mut refused = direct("org", "udp", "ipv4");
        refused.rcode = Some(5);
        refused.authoritative = Some(false);
        assert!(direct_authorities_usable(&[direct("com", "udp", "ipv4"), direct("org", "tcp", "ipv4")]));
        assert!(!direct_authorities_usable(&[direct("com", "udp", "ipv4"), refused]));
        assert!(!direct_authorities_usable(&[direct("com", "udp", "ipv4")]));
        assert!(!direct_authorities_usable(&[]));
    }
}
