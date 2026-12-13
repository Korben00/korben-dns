//! What a running engine does with its resolution mode: when to leave direct
//! recursion, when to come back, and what to do when a step fails. Every
//! transition goes through `service::switch_mode`, which changes the mode only
//! once Unbound and the Mac do what it says. A Mac pointed at a localhost that
//! cannot resolve gets its network's DNS within a detection cycle.
use crate::encrypted_fallback::Upstream;
use crate::network_yield::{self, Mode, Observation};
use crate::runtime::NotReady;
use crate::{service, Paths, Result, Status};
use std::sync::{atomic::{AtomicBool, Ordering}, mpsc, Arc};
use std::time::{Duration, Instant};

/// While forwarding, how often direct recursion is measured again.
const DIRECT_CHECK: Duration = Duration::from_secs(600);
/// Before another attempt at a transition that failed.
const RETRY: Duration = Duration::from_secs(5);
const DIRECT_TRIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// Applying a forward does not prove its TLS connection works. Keep a failed
/// manual trial bounded even while the asynchronous health probe is pending.
const FORCED_VERIFY_TIMEOUT: Duration = Duration::from_secs(20);

/// A failed resolver is not permanently blacklisted by a mobile network whose
/// source address stays unchanged. Retry only the explicitly selected resolver,
/// with a bounded delay to avoid toggling the Mac's DNS on every health cycle.
#[derive(Default)]
struct FallbackRetry {
    next: Option<Instant>,
    failures: usize,
}
impl FallbackRetry {
    fn failed(&mut self, now: Instant) {
        const DELAYS: [u64; 3] = [60, 120, 300];
        self.next = Some(now + Duration::from_secs(DELAYS[self.failures.min(2)]));
        self.failures = self.failures.saturating_add(1);
    }
    fn remaining(&self, now: Instant) -> Option<u64> {
        self.next.map(|at| at.saturating_duration_since(now).as_secs().saturating_add(u64::from(at > now)))
    }
}

type DirectVerification = fn(&Paths, u16, &AtomicBool, Instant) -> Result<Vec<crate::health::Probe>>;

struct DirectTrial {
    previous: Upstream,
    preferences: crate::preferences::Preferences,
    policy: Option<[u8; 32]>,
    generation: u64,
    route: u64,
    started: Instant,
    receiver: mpsc::Receiver<Result<Vec<crate::health::Probe>>>,
    cancel: Arc<AtomicBool>,
}
impl Drop for DirectTrial {
    fn drop(&mut self) { self.cancel.store(true, Ordering::Release); }
}

fn direct_validated(probes: &[crate::health::Probe]) -> bool {
    // Repeated answers for one zone are not independent evidence. Workers use
    // only these fixed public health names and require an uncached signed SOA.
    probes.iter().filter(|p| p.result == "validated" && p.error.is_none()
        && matches!(p.transport.as_deref(), Some("udp" | "tcp"))
        && crate::health::NAMES.contains(&p.name.as_str()))
        .map(|p| p.name.as_str()).collect::<std::collections::BTreeSet<_>>().len() >= 2
}

/// A growing delay between failed attempts: 5, 10, 30, then 60 s.
#[derive(Default)]
struct Backoff {
    next: Option<Instant>,
    failures: usize,
}
impl Backoff {
    fn due(&self, now: Instant) -> bool {
        self.next.is_none_or(|next| now >= next)
    }
    fn failed(&mut self, now: Instant) {
        const DELAYS: [u64; 4] = [5, 10, 30, 60];
        self.next = Some(now + Duration::from_secs(DELAYS[self.failures.min(DELAYS.len() - 1)]));
        self.failures += 1;
    }
    fn succeeded(&mut self) {
        *self = Self::default();
    }
}

/// What the loop measured this iteration.
pub struct Inputs<'a> {
    /// The engine manages the Mac's DNS: installation and preference.
    pub manage: bool,
    /// The encrypted resolver chosen in the preferences.
    pub fallback: Option<&'a Upstream>,
    /// Explicit, saved request to keep the selected encrypted resolver in use.
    pub always: bool,
    pub network_failure: Option<&'a str>,
    pub state: &'a str,
    pub failures: u32,
    pub port: u16,
}

pub struct ModeController {
    /// The chosen resolver failed a measurement and is cooling down.
    encrypted_failed: bool,
    fallback_retry: FallbackRetry,
    fallback_transition_failed: bool,
    last_fallback: Option<Upstream>,
    last_always: bool,
    forced_verify_until: Option<Instant>,
    next_decision: Instant,
    reconcile: Backoff,
    /// A step left the Mac on a localhost that cannot resolve: it gets its
    /// network's DNS as soon as the network preferences accept it.
    pending_network: bool,
    /// Between attempts at that hand-over: a locked network preference makes
    /// each one wait for its helper's deadline.
    handover: Backoff,
    /// A repair restarted the engine direct and takes the encrypted mode back.
    resume_after_restart: bool,
    next_direct_check: Instant,
    direct_check: Option<mpsc::Receiver<bool>>,
    direct_usable: bool,
    direct_probe: fn() -> bool,
    direct_verify: DirectVerification,
    direct_trial: Option<DirectTrial>,
    route: u64,
}

/// `.com` and `.org` authorities answer this Mac directly, with authority.
fn authorities_answer() -> bool {
    crate::health::direct_authorities_usable(&crate::network_diagnostics::capture_authorities().probes)
}

fn retargeting(mode: Mode, fallback: Option<&Upstream>) -> bool {
    mode == Mode::Encrypted && fallback.is_some_and(|new| service::forwarding().as_ref() != Some(new))
}

fn manual_requested(paths: &Paths) -> bool {
    manual_provider(paths).is_some()
}
fn manual_provider(paths: &Paths) -> Option<Upstream> {
    crate::preferences::load(paths).ok().filter(|p| p.enabled && p.manage_system_dns
        && p.encrypted_fallback_always).and_then(|p| p.encrypted_fallback)
}

impl Default for ModeController {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            encrypted_failed: false,
            fallback_retry: FallbackRetry::default(),
            fallback_transition_failed: false,
            last_fallback: None,
            last_always: false,
            forced_verify_until: None,
            next_decision: now,
            reconcile: Backoff::default(),
            pending_network: false,
            handover: Backoff::default(),
            resume_after_restart: false,
            next_direct_check: now + DIRECT_CHECK,
            direct_check: None,
            direct_usable: false,
            direct_probe: authorities_answer,
            direct_verify: crate::health::verify_direct_recursion,
            direct_trial: None,
            route: 0,
        }
    }
}

impl ModeController {
    pub fn trial_in_progress(&self) -> bool { self.direct_trial.is_some() }

    /// A new route: an earlier failure of the resolver says nothing about
    /// it, and direct recursion may work again.
    pub fn network_changed(&mut self) {
        self.route = self.route.wrapping_add(1);
        if let Some(trial) = &self.direct_trial { trial.cancel.store(true, Ordering::Release); }
        self.encrypted_failed = false;
        self.fallback_retry = FallbackRetry::default();
        self.fallback_transition_failed = false;
        self.forced_verify_until = None;
        self.direct_check = None;
        self.direct_usable = false;
        self.next_direct_check = Instant::now();
    }

    /// Once the engine answers in direct recursion, takes back a recorded
    /// encrypted mode with the resolver still chosen. A recorded mode that
    /// does not resume gives the Mac its network's DNS: that network refused
    /// direct DNS.
    pub fn resume(&mut self, paths: &Paths) -> Result<()> {
        let recorded = service::applied_upstream(paths).is_some();
        let manual_provider = manual_provider(paths);
        let manual = manual_provider.is_some();
        if manual {
            self.last_always = true;
            self.last_fallback = manual_provider;
        }
        let resumed = service::resume_encrypted(paths);
        match resumed {
            Ok(true) => {
                // Measured through direct recursion until now.
                crate::health::configuration_changing();
                // Whether the refusal still holds is unknown.
                self.direct_check = None;
                self.direct_usable = false;
                self.next_direct_check = Instant::now();
                if manual { self.forced_verify_until = Some(Instant::now() + FORCED_VERIFY_TIMEOUT); }
            }
            Err(_) if recorded && manual => {
                self.encrypted_failed = true;
                self.fallback_retry.failed(Instant::now());
                self.fallback_transition_failed = true;
                if network_yield::mode() == Mode::Encrypted {
                    let _ = self.transition(paths, Mode::Encrypted, Mode::Direct, None);
                }
            }
            _ if recorded && !manual => self.go_network(paths),
            _ => {}
        }
        resumed.map(|_| ())
    }

    /// At engine start, once it answers and only while it manages the Mac's
    /// DNS. Takes the Mac, or keeps it on its network's DNS while this
    /// network leaves the engine unable to validate, or gives it back when
    /// this network refused direct DNS before the start, then takes back a
    /// recorded encrypted mode. Returns a note for the status, or the error
    /// that must stop the engine.
    pub fn start(&mut self, paths: &Paths, readiness: std::result::Result<(), NotReady>) -> Result<Option<String>> {
        let mut note = None;
        match readiness {
            Ok(()) => {
                service::claim_started(paths)?;
                if service::network_unconfirmed() {
                    // The restore just failed: the next attempt waits.
                    self.handover.failed(Instant::now());
                    note = Some("DNS du réseau non confirmé, nouvel essai".to_owned());
                }
            }
            Err(NotReady::Unconfirmed(_)) => {
                if manual_requested(paths) {
                    note = Some("Résolution directe non confirmée, essai du résolveur choisi.".to_owned());
                } else {
                    self.go_network(paths);
                    note = Some("DNS du réseau en attendant une racine validée".to_owned());
                }
            }
            Err(error) => return Err(error.into()),
        }
        if let Err(error) = self.resume(paths) {
            note = Some(format!("secours chiffré non repris : {error}"));
        }
        Ok(note)
    }

    /// Before an engine repair. With a local root to validate, Unbound
    /// restarts as at a start, direct and without the forward, so that its
    /// readiness does not depend on the encrypted resolver; the forward then
    /// resumes. Without one, direct readiness would need the recursion this
    /// network refuses: the forward stays, and readiness checks the engine
    /// and the forward only, unless the restarted Unbound could not check the
    /// resolver's certificate. The record stays either way.
    pub fn before_restart(&mut self, paths: &Paths, local_root: bool) {
        // Restore the recorded fallback before rebuilding an engine that was
        // only temporarily direct. A late worker cannot commit after restart.
        if let Some(trial) = self.direct_trial.take() {
            trial.cancel.store(true, Ordering::Release);
            if network_yield::mode() == Mode::Encrypted && service::forwarding().is_none() {
                let manual = manual_provider(paths);
                if manual.as_ref().is_some_and(|chosen| chosen != &trial.previous) {
                    let _ = self.transition(paths, Mode::Encrypted, Mode::Direct, None);
                } else if service::rollback_direct_trial(paths, &trial.previous).is_err() {
                    if manual.is_some() {
                        let _ = self.transition(paths, Mode::Encrypted, Mode::Direct, None);
                    } else { self.go_network(paths); }
                }
            }
            crate::health::configuration_changing();
        }
        let mode = network_yield::mode();
        if mode == Mode::Encrypted && !local_root && crate::config::verifies_tls(paths).is_ok() {
            return;
        }
        // A restarted Unbound holds only the forward its configuration names.
        service::clear_forwarding();
        if mode == Mode::Encrypted {
            network_yield::set_mode(Mode::Direct);
            self.resume_after_restart = true;
        }
    }

    /// After an engine repair, given its readiness. Returns a note for the
    /// status, or the error that must stop the engine.
    pub fn after_restart(
        &mut self,
        paths: &Paths,
        manage: bool,
        readiness: std::result::Result<(), NotReady>,
    ) -> Result<Option<String>> {
        if let Err(error) = readiness {
            // A forward record left unresumed is removed by the reconciliation.
            self.ride_out(paths, manage, error)?;
            self.resume_after_restart = false;
            return Ok(Some(if manual_requested(paths) {
                "Résolution directe conservée, nouvel essai du résolveur choisi à venir."
            } else { "DNS du réseau en attendant une racine validée" }.into()));
        }
        // A temporary readiness/control failure can now be retried by the
        // controller. Keep the selected fallback's resume intent until such a
        // retry actually has an engine ready to receive it.
        if std::mem::take(&mut self.resume_after_restart) {
            if let Err(error) = self.resume(paths) {
                return Ok(Some(format!("secours chiffré non repris : {error}")));
            }
        }
        Ok(None)
    }

    /// A readiness a network can cause (the root zone and forwards as
    /// configured, but no validated answer in time) no longer stops an
    /// engine that manages the Mac's DNS: the Mac gets its network's DNS and
    /// the engine keeps measuring. A wrong clock, an unexpected forwarder, a
    /// root zone not as configured or failing listings still stop it.
    pub fn ride_out(&mut self, paths: &Paths, manage: bool, error: NotReady) -> Result<()> {
        if crate::relay::selected(paths) && matches!(error, NotReady::Unconfirmed(_)) {
            return Ok(());
        }
        if !manage || !matches!(error, NotReady::Unconfirmed(_)) {
            return Err(error.into());
        }
        if let Some(provider) = manual_provider(paths) {
            self.last_always = true;
            self.last_fallback = Some(provider);
            self.encrypted_failed = true;
            self.fallback_retry.failed(Instant::now());
            self.fallback_transition_failed = true;
            if network_yield::mode() == Mode::Encrypted {
                let _ = self.transition(paths, Mode::Encrypted, Mode::Direct, None);
            }
        } else { self.go_network(paths); }
        Ok(())
    }

    /// The Mac gets its network's DNS now, or at a later attempt.
    fn go_network(&mut self, paths: &Paths) {
        let current = network_yield::mode();
        if current != Mode::Network && self.transition(paths, current, Mode::Network, None).is_err() {
            self.pending_network = true;
            self.handover.failed(Instant::now());
        }
    }

    fn transition(&mut self, paths: &Paths, from: Mode, to: Mode, upstream: Option<&Upstream>) -> Result<()> {
        let switched = service::switch_mode(paths, from, to, upstream);
        let reached = network_yield::mode();
        // A failed attempt may still have changed the forward.
        let forward_changed = if reached == Mode::Encrypted {
            from != reached || switched.is_ok()
        } else {
            from == Mode::Encrypted
        };
        if forward_changed {
            // Measurements in flight used the previous path. Every reader of
            // the configuration file regenerates it from the mode first.
            crate::health::configuration_changing();
        }
        if reached != Mode::Direct {
            // The Mac has an answering DNS: its network's, or the forward.
            self.pending_network = false;
            self.handover.succeeded();
        }
        switched
    }

    /// One loop iteration, after the health monitor's. Returns whether a
    /// transition was attempted.
    pub fn step(&mut self, paths: &Paths, input: &Inputs) -> bool {
        self.step_at(paths, input, Instant::now())
    }

    fn step_at(&mut self, paths: &Paths, input: &Inputs, now: Instant) -> bool {
        if self.direct_trial.is_some() {
            return self.poll_direct_trial(paths, input, now);
        }
        // Another resolver, or none, than the last one decided on: an earlier
        // failure says nothing of it.
        let chosen_changed = input.fallback != self.last_fallback.as_ref();
        if chosen_changed || input.always && !self.last_always {
            self.encrypted_failed = false;
            self.fallback_retry = FallbackRetry::default();
            self.fallback_transition_failed = false;
            self.forced_verify_until = None;
            if input.always { self.next_decision = now; }
        } else if self.encrypted_failed && self.fallback_retry.next.is_some_and(|at| now >= at) {
            // The route can change upstream of an iPhone while the Mac keeps
            // exactly the same local address. A fresh measured direct-path
            // failure is still required by the policy before retrying TLS.
            self.encrypted_failed = false;
        }
        if input.always {
            // An explicit choice must not be undone by a parent-only probe,
            // including a reply from a worker started before the choice.
            self.direct_check = None;
            self.direct_usable = false;
        } else {
            self.poll_direct_check(now);
        }
        // A forward left behind by a failed leave or rollback goes, whatever
        // the preferences. Its own backoff never holds decisions back.
        if self.reconcile.due(now) {
            match service::reconcile_forward(paths) {
                Ok(()) => self.reconcile.succeeded(),
                Err(_) => self.reconcile.failed(now),
            }
        }
        let current = network_yield::mode();
        if input.always {
            return self.step_forced(paths, input, now, chosen_changed);
        }
        if self.last_always && input.manage {
            // Returning to automatic mode immediately requests the existing
            // transactional verification, rather than waiting ten minutes.
            // A stale iteration cannot undo a newer saved manual request.
            let current_preferences = crate::preferences::load(paths);
            if current_preferences.as_ref().is_ok_and(|p| p.enabled
                && !p.encrypted_fallback_always && p.encrypted_fallback.as_ref() == input.fallback)
            {
                self.last_always = false;
                self.encrypted_failed = false;
                self.fallback_retry = FallbackRetry::default();
                self.fallback_transition_failed = false;
                self.forced_verify_until = None;
                self.next_decision = now;
                if current == Mode::Encrypted && input.fallback.is_some() {
                    return self.start_direct_trial(paths, input.port, now);
                }
            } else { return false; }
        }
        let validated = matches!(input.state, "healthy" | "partial");
        if validated && current != Mode::Network && !retargeting(current, input.fallback) {
            self.fallback_retry = FallbackRetry::default();
            self.encrypted_failed = false;
            self.fallback_transition_failed = false;
        }
        if !input.manage || validated && current != Mode::Network {
            // Not ours to move, or localhost resolves after all.
            self.pending_network = false;
            self.handover.succeeded();
        }
        if !input.manage {
            return false;
        }
        if current == Mode::Network && service::network_unconfirmed() && self.handover.due(now) {
            // A restore a start could not confirm: the Mac may still use a
            // localhost that cannot resolve here.
            match service::confirm_network(paths) {
                Ok(()) => self.handover.succeeded(),
                Err(_) => self.handover.failed(now),
            }
        }
        // Another resolver chosen while forwarding replaces the forward.
        let retarget = retargeting(current, input.fallback);
        let decided = match network_yield::next(&Observation {
            mode: current,
            network_failure: input.network_failure,
            state: input.state,
            failures: input.failures,
            fallback: input.fallback.is_some(),
            encrypted_failed: self.encrypted_failed,
            direct_usable: self.direct_usable,
        }) {
            // The failure measured is the previous resolver's: the new
            // choice is tried before it can be condemned.
            Some(Mode::Network) if retarget && chosen_changed => Some(Mode::Encrypted),
            decided => decided.or(retarget.then_some(Mode::Encrypted)),
        };
        // A usable fallback also gives localhost an answering resolver: it
        // goes first, rather than another attempt at a stuck hand-over.
        let handing_over = self.pending_network && current != Mode::Network && decided != Some(Mode::Encrypted);
        let target = if handing_over {
            if !self.handover.due(now) {
                return false;
            }
            Some(Mode::Network)
        } else if now < self.next_decision {
            return false;
        } else {
            decided
        };
        // Decided on: a delay above keeps a new choice new until then.
        self.last_fallback = input.fallback.cloned();
        let Some(target) = target else {
            return false;
        };
        if current == Mode::Encrypted && target == Mode::Direct {
            // DNSKEY parents only authorize a trial. They never prove that a
            // child authority can be reached or that direct DNSSEC works.
            return self.start_direct_trial(paths, input.port, now);
        }
        if current == Mode::Encrypted
            && target == Mode::Network
            && input.fallback.is_some()
            && input.state == "degraded"
            && input.failures >= 2
        {
            // A measured failure of the chosen resolver, not a command hiccup
            // or the user turning it off. Even a half-done switch must not
            // bring it back before its bounded retry delay, a route change or
            // another choice.
            self.encrypted_failed = true;
            self.fallback_retry.failed(now);
        }
        let mut switched = self.transition(paths, current, target, input.fallback);
        if target == Mode::Encrypted {
            self.fallback_transition_failed = switched.is_err();
            // Preserve this error even if restoring the network's DNS works.
            // Configuration/control errors are not proof of a TLS failure.
            if self.fallback_transition_failed { self.next_decision = now + RETRY; }
        }
        let mut handed = target == Mode::Network;
        if switched.is_err() && target == Mode::Encrypted && network_yield::mode() == Mode::Direct {
            // The forward did not take on a network that refuses direct
            // recursion: the Mac gets its network's DNS now, rather than a
            // localhost that answers nothing.
            switched = self.transition(paths, Mode::Direct, Mode::Network, None);
            handed = true;
        }
        if switched.is_err() {
            if handed && network_yield::mode() != Mode::Network {
                self.pending_network = true;
                self.handover.failed(now);
            }
            // Another writer can hold the network preferences, or the engine
            // can be busy. Retry without hammering them.
            self.next_decision = now + RETRY;
        }
        true
    }

    /// Manual use is an explicit routing choice, not evidence that every
    /// direct DNS path is broken. A failure therefore never hands the Mac to
    /// its previous/network resolver. The original automatic policy above
    /// remains unchanged.
    fn step_forced(&mut self, paths: &Paths, input: &Inputs, now: Instant, chosen_changed: bool) -> bool {
        if !input.manage || crate::ui_session::exiting() || crate::runtime::interrupted_requested() {
            return false;
        }
        let Some(chosen) = input.fallback else { return false; };
        // Stop/configure can have arrived after the loop read preferences.
        // Recheck the saved request before any selected-provider mutation.
        if !crate::preferences::load(paths).is_ok_and(|p| p.enabled && p.manage_system_dns
            && p.encrypted_fallback_always && p.encrypted_fallback.as_ref() == Some(chosen))
        { return false; }
        self.last_always = true;
        self.last_fallback = Some(chosen.clone());
        self.pending_network = false;
        self.handover.succeeded();
        if now < self.next_decision { return false; }
        let current = network_yield::mode();
        let applied = current == Mode::Encrypted && service::forwarding().as_ref() == Some(chosen);
        if applied && !chosen_changed && matches!(input.state, "healthy" | "partial") {
            // Only fresh health through the applied encrypted path resets its
            // penalty. Healthy direct recursion cannot erase a TLS cooldown.
            self.encrypted_failed = false;
            self.fallback_retry = FallbackRetry::default();
            self.fallback_transition_failed = false;
            self.forced_verify_until = None;
            return false;
        }
        if current == Mode::Encrypted && self.encrypted_failed {
            // A failed rollback is retried on its short control backoff; it
            // never causes a box-DNS handover or a new provider attempt.
            self.fallback_transition_failed = self.transition(paths, current, Mode::Direct, None).is_err();
            self.next_decision = now + RETRY;
            return true;
        }
        if applied && !chosen_changed {
            let deadline = *self.forced_verify_until.get_or_insert(now + FORCED_VERIFY_TIMEOUT);
            if (input.state != "degraded" || input.failures < 2) && now < deadline { return false; }
            self.encrypted_failed = true;
            self.forced_verify_until = None;
            self.fallback_retry.failed(now);
            self.fallback_transition_failed = self.transition(paths, current, Mode::Direct, None).is_err();
            self.next_decision = now + RETRY;
            return true;
        }
        if self.encrypted_failed { return false; }
        if input.state == "offline" { return false; }
        let changed = self.transition(paths, current, Mode::Encrypted, Some(chosen));
        if changed.is_err() {
            self.encrypted_failed = true;
            self.fallback_retry.failed(now);
            self.fallback_transition_failed = true;
            // enter_encrypted already rolls back a partial application. If
            // that cleanup failed, retain truthful state and retry Direct.
            if network_yield::mode() == Mode::Encrypted {
                let _ = self.transition(paths, Mode::Encrypted, Mode::Direct, None);
            }
            self.next_decision = now + RETRY;
        } else {
            self.fallback_transition_failed = false;
            self.forced_verify_until = Some(now + FORCED_VERIFY_TIMEOUT);
        }
        true
    }

    /// User-visible evidence, separate from the effective resolution path.
    /// No raw helper output or speculative TLS failure is exposed as a cause.
    pub fn fallback_status(&self, input: &Inputs) -> (Option<String>, Option<u64>) {
        let mut retry_after = None;
        let state = input.fallback.filter(|_| input.manage).map(|chosen| {
            if input.state == "offline" { "offline" }
            else if self.encrypted_failed {
                retry_after = self.fallback_retry.remaining(Instant::now());
                "retry_wait"
            }
            else if self.fallback_transition_failed { "transition_failed" }
            else if network_yield::mode() == Mode::Encrypted && !self.trial_in_progress()
                && service::forwarding().as_ref() == Some(chosen) {
                if input.always && !matches!(input.state, "healthy" | "partial") { "forced_checking" }
                else { "active" }
            }
            else if input.always { "requested" }
            else if matches!(input.state, "healthy" | "partial") { "standby" }
            else { "waiting_direct_probe" }
        }.to_owned());
        (state, retry_after)
    }

    fn start_direct_trial(&mut self, paths: &Paths, port: u16, now: Instant) -> bool {
        self.direct_usable = false;
        self.next_direct_check = now + DIRECT_CHECK;
        let Some(previous) = service::forwarding() else { return false; };
        let Ok(preferences) = crate::preferences::load(paths) else { return false; };
        if !preferences.enabled || !preferences.manage_system_dns || preferences.encrypted_fallback_always { return false; }
        let started = Instant::now();
        let deadline = started + DIRECT_TRIAL_TIMEOUT;
        crate::health::configuration_changing();
        if service::begin_direct_trial(paths, &previous, deadline).is_err() {
            if network_yield::mode() == Mode::Encrypted && !crate::ui_session::exiting()
                && !crate::runtime::interrupted_requested() && service::forwarding().is_none()
                && service::rollback_direct_trial(paths, &previous).is_err()
            { self.go_network(paths); }
            crate::health::configuration_changing();
            self.next_decision = now + RETRY;
            return true;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = mpsc::channel();
        let generation = crate::health::GENERATION.load(Ordering::Acquire);
        let task_paths = paths.clone();
        let task_cancel = cancel.clone();
        let verify = self.direct_verify;
        let spawned = std::thread::Builder::new().name("dns-direct-trial".into()).spawn(move || {
            let result = verify(&task_paths, port, &task_cancel, deadline);
            if !task_cancel.load(Ordering::Acquire) { let _ = sender.send(result); }
        });
        if spawned.is_err() {
            cancel.store(true, Ordering::Release);
            if network_yield::mode() == Mode::Encrypted && !crate::ui_session::exiting()
                && !crate::runtime::interrupted_requested()
                && service::rollback_direct_trial(paths, &previous).is_err()
            { self.go_network(paths); }
            crate::health::configuration_changing();
            return true;
        }
        self.direct_trial = Some(DirectTrial { previous, preferences,
            policy: crate::filtering::signature(), generation, route: self.route,
            started, receiver, cancel });
        true
    }

    fn poll_direct_trial(&mut self, paths: &Paths, input: &Inputs, now: Instant) -> bool {
        let trial = self.direct_trial.as_ref().expect("direct trial");
        // Stop/release and an engine restart take precedence. No late result
        // may restore forwarding or re-enable DNS after an explicit stop.
        let replaced = network_yield::mode() != Mode::Encrypted || service::forwarding().is_some();
        let preferences = crate::preferences::load(paths).ok();
        let unchanged = trial.generation == crate::health::GENERATION.load(Ordering::Acquire)
            && trial.route == self.route && trial.policy == crate::filtering::signature()
            && preferences.as_ref() == Some(&trial.preferences)
            && input.fallback == Some(&trial.previous);
        let cancelled = !input.manage || input.always || crate::ui_session::exiting()
            || crate::runtime::interrupted_requested() || !unchanged;
        let measurement = trial.receiver.try_recv();
        let pending = matches!(&measurement, Err(mpsc::TryRecvError::Empty));
        if !replaced && !cancelled && pending && trial.started.elapsed() < DIRECT_TRIAL_TIMEOUT {
            return false;
        }
        let trial = self.direct_trial.take().expect("direct trial");
        trial.cancel.store(true, Ordering::Release);
        self.direct_usable = false;
        self.next_direct_check = if trial.route != self.route { now } else { now + DIRECT_CHECK };
        if replaced || !input.manage || crate::ui_session::exiting()
            || crate::runtime::interrupted_requested()
        {
            return true;
        }
        if !preferences.as_ref().is_some_and(|p| p.enabled && p.manage_system_dns) {
            // Stop may have been saved after this iteration read its input.
            // A cleanup is safe; reapplying the old provider is not.
            let _ = self.transition(paths, Mode::Encrypted, Mode::Direct, None);
            return true;
        }
        if input.always {
            // A manual request cancels a pending return to direct. Restore
            // only the still-chosen provider; a newly selected provider must
            // never temporarily re-enable the previous one.
            let still_chosen = input.fallback == Some(&trial.previous)
                && crate::preferences::load(paths).is_ok_and(|p| p.enabled
                    && p.manage_system_dns && p.encrypted_fallback_always
                    && p.encrypted_fallback.as_ref() == Some(&trial.previous));
            if !still_chosen || service::rollback_direct_trial(paths, &trial.previous).is_err() {
                let _ = self.transition(paths, Mode::Encrypted, Mode::Direct, None);
            }
            crate::health::configuration_changing();
            self.next_decision = now;
            return true;
        }
        let validated = !cancelled && trial.started.elapsed() < DIRECT_TRIAL_TIMEOUT
            && matches!(measurement, Ok(Ok(ref probes)) if direct_validated(probes));
        if validated && service::commit_direct_trial(paths, trial.started + DIRECT_TRIAL_TIMEOUT).is_ok() {
            crate::health::configuration_changing();
            return true;
        }
        // A disabled fallback is not silently re-enabled. Any other failure
        // restores the previously working encrypted resolver transactionally.
        if input.fallback.is_none()
            || service::rollback_direct_trial(paths, &trial.previous).is_err()
        { self.go_network(paths); }
        crate::health::configuration_changing();
        self.next_decision = now + RETRY;
        true
    }

    fn poll_direct_check(&mut self, now: Instant) {
        if network_yield::mode() != Mode::Encrypted {
            // Entering the encrypted mode follows a measured refusal: the
            // first check waits a full period.
            self.direct_check = None;
            self.direct_usable = false;
            self.next_direct_check = now + DIRECT_CHECK;
            return;
        }
        match self.direct_check.as_ref().map(|check| check.try_recv()) {
            Some(Ok(usable)) => {
                self.direct_check = None;
                self.direct_usable = usable;
            }
            Some(Err(mpsc::TryRecvError::Disconnected)) => self.direct_check = None,
            Some(Err(mpsc::TryRecvError::Empty)) => {}
            None if now >= self.next_direct_check => {
                self.next_direct_check = now + DIRECT_CHECK;
                let (sender, receiver) = mpsc::channel();
                let probe = self.direct_probe;
                // A few seconds of bounded direct probes, off the controller thread.
                let spawned = std::thread::Builder::new()
                    .name("dns-direct-check".into())
                    .spawn(move || {
                        let _ = sender.send(probe());
                    });
                self.direct_check = spawned.is_ok().then_some(receiver);
            }
            None => {}
        }
    }
}

/// The published resolution mode while what Unbound or the Mac does cannot be
/// confirmed: it claims no path.
pub const UNCONFIRMED: &str = "unconfirmed";

/// Sets the status to what Unbound and the Mac do now. Returns whether it
/// changed. The forward is the one Unbound confirmed, never the record
/// written ahead of it, nor a resolver chosen but not yet applied: halfway
/// through a switch, the status still shows the path in place. Direct
/// resolution is claimed only once no forward, and none of its answers, can
/// remain; the network's DNS only once the Mac is known to have it.
pub fn publish(paths: &Paths, value: &mut Status) -> bool {
    if let Some(selection) = crate::preferences::load(paths).ok().and_then(|p| p.relay) {
        let mode = if value.running { "relay" } else { UNCONFIRMED };
        let label = Some(selection.label().to_owned());
        let changed = value.resolution_mode != mode || value.fallback_label != label || value.network_dns_yielded;
        value.resolution_mode = mode.into();
        value.fallback_label = label;
        value.network_dns_yielded = false;
        return changed;
    }
    let forward = service::forwarding();
    let mode = network_yield::mode();
    let unconfirmed = match mode {
        // A removal Unbound confirmed, the flush still to come.
        Mode::Encrypted => forward.is_none(),
        Mode::Direct => forward.is_some() || service::removal_pending(paths),
        Mode::Network => service::network_unconfirmed(),
    };
    let label = if mode == Mode::Encrypted && !unconfirmed { forward.map(|u| u.label) } else { None };
    let yielded = mode == Mode::Network && !unconfirmed;
    let resolution = if unconfirmed { UNCONFIRMED } else { mode.as_str() };
    let changed = value.resolution_mode != resolution
        || value.fallback_label != label
        || value.network_dns_yielded != yielded;
    value.resolution_mode = resolution.into();
    value.network_dns_yielded = yielded;
    value.fallback_label = label;
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_yield::{mode, set_mode};
    use crate::test_engine::{leave_calls, quad9, Engine};
    use std::fs;

    const REFUSED: Option<&str> = Some("AUTHORITATIVE_DNS_REFUSED");

    /// Never sends a packet: the direct check answers what the test says.
    fn quiet() -> ModeController {
        ModeController { direct_probe: || false, ..Default::default() }
    }
    fn signed_direct(_: &Paths, _: u16, _: &AtomicBool, _: Instant) -> Result<Vec<crate::health::Probe>> {
        Ok(["example.com", "iana.org"].into_iter().map(|name| crate::health::Probe {
            name: name.into(), result: "validated".into(), transport: Some("udp".into()),
            ..Default::default()
        }).collect())
    }
    fn failed_children(_: &Paths, _: u16, _: &AtomicBool, _: Instant) -> Result<Vec<crate::health::Probe>> {
        Ok(crate::health::NAMES.into_iter().map(|name| crate::health::Probe {
            name: name.into(), result: "dns_failure".into(), error: Some("DNS rcode=2".into()),
            ..Default::default()
        }).collect())
    }
    fn one_signed(paths: &Paths, port: u16, cancel: &AtomicBool, deadline: Instant) -> Result<Vec<crate::health::Probe>> {
        let mut probes = signed_direct(paths, port, cancel, deadline)?;
        probes.pop();
        Ok(probes)
    }
    fn cancelled_signed(paths: &Paths, port: u16, cancel: &AtomicBool, deadline: Instant) -> Result<Vec<crate::health::Probe>> {
        while !cancel.load(Ordering::Acquire) { std::thread::sleep(Duration::from_millis(1)); }
        signed_direct(paths, port, cancel, deadline)
    }
    fn finish_trial(modes: &mut ModeController, engine: &Engine, input: &Inputs) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while modes.direct_trial.is_some() && Instant::now() < deadline {
            modes.step(&engine.paths, input);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(modes.direct_trial.is_none(), "bounded direct trial finished");
    }
    fn measured<'a>(fallback: Option<&'a Upstream>, failure: Option<&'a str>, state: &'a str, failures: u32) -> Inputs<'a> {
        Inputs { manage: true, fallback, always: false, network_failure: failure, state, failures, port: 0 }
    }
    fn refused(fallback: Option<&Upstream>) -> Inputs<'_> {
        measured(fallback, REFUSED, "degraded", 2)
    }
    fn label(engine: &Engine) -> Option<String> {
        published(engine).1
    }
    /// What the status claims: the resolution mode and the forward's label.
    fn published(engine: &Engine) -> (String, Option<String>) {
        let mut status = crate::status(&engine.paths).unwrap();
        publish(&engine.paths, &mut status);
        (status.resolution_mode, status.fallback_label)
    }
    fn claims(mode: &str, label: Option<&str>) -> (String, Option<String>) {
        (mode.to_owned(), label.map(str::to_owned))
    }
    fn cloudflare() -> Upstream {
        crate::encrypted_fallback::presets().remove(2)
    }
    fn choose_manual(engine: &Engine, provider: Option<&Upstream>, always: bool) {
        let preferences = crate::preferences::Preferences {
            encrypted_fallback: provider.cloned(), encrypted_fallback_always: always,
            ..Default::default()
        };
        crate::preferences::save(&engine.paths, preferences).unwrap();
    }
    fn forced<'a>(provider: &'a Upstream, state: &'a str, failures: u32) -> Inputs<'a> {
        Inputs { always: true, ..measured(Some(provider), None, state, failures) }
    }

    #[test]
    fn manual_routing_uses_only_the_saved_provider_even_when_direct_is_healthy() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-forced-healthy");
        let chosen = quad9();
        choose_manual(&engine, Some(&chosen), true);
        let mut modes = quiet();
        modes.direct_usable = true;
        assert!(modes.step(&engine.paths, &forced(&chosen, "healthy", 0)));
        assert_eq!(service::forwarding(), Some(chosen.clone()));
        assert_eq!(mode(), Mode::Encrypted);
        assert!(!modes.direct_usable && modes.direct_check.is_none());
        assert_eq!(modes.fallback_status(&forced(&chosen, "checking", 0)).0.as_deref(), Some("forced_checking"));
        assert!(!modes.step(&engine.paths, &forced(&chosen, "healthy", 0)));
        modes.network_changed();
        for _ in 0..3 { assert!(!modes.step(&engine.paths, &forced(&chosen, "healthy", 0))); }
        assert!(modes.direct_check.is_none(), "no automatic direct-return worker in manual mode");
        assert_eq!(service::forwarding(), Some(chosen));
    }

    #[test]
    fn manual_unverified_tls_has_a_clock_bounded_deadline_and_same_provider_backoff() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-forced-deadline");
        let chosen = quad9();
        choose_manual(&engine, Some(&chosen), true);
        let mut modes = quiet();
        let initial = Instant::now();
        assert!(modes.step_at(&engine.paths, &forced(&chosen, "healthy", 0), initial));
        for (attempt, delay) in [(0, 60), (1, 120), (2, 300), (3, 300)] {
            let started = if attempt == 0 { initial } else { modes.fallback_retry.next.unwrap() };
            if attempt != 0 { assert!(modes.step_at(&engine.paths, &forced(&chosen, "healthy", 0), started)); }
            assert_eq!(mode(), Mode::Encrypted);
            assert!(!modes.step_at(&engine.paths, &forced(&chosen, "checking", 0), started + Duration::from_secs(19)));
            let expired = started + FORCED_VERIFY_TIMEOUT;
            assert!(modes.step_at(&engine.paths, &forced(&chosen, "checking", 0), expired));
            assert_eq!(mode(), Mode::Direct, "a pending TLS measurement never selects the box DNS");
            assert_eq!((engine.forward(), engine.marker()), (None, None));
            assert_eq!(modes.fallback_retry.next.unwrap() - expired, Duration::from_secs(delay));
            assert!(!modes.step_at(&engine.paths, &forced(&chosen, "healthy", 0), expired + RETRY));
            assert_eq!(modes.fallback_retry.failures, attempt + 1, "healthy Direct cannot erase the TLS penalty");
        }
    }

    #[test]
    fn a_route_change_gives_the_manual_path_a_new_bounded_verification_window() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-forced-route");
        let chosen = quad9();
        choose_manual(&engine, Some(&chosen), true);
        let mut modes = quiet();
        let now = Instant::now();
        modes.step_at(&engine.paths, &forced(&chosen, "healthy", 0), now);
        assert!(!modes.step_at(&engine.paths, &forced(&chosen, "checking", 0), now + Duration::from_secs(19)));
        modes.network_changed();
        assert!(!modes.step_at(&engine.paths, &forced(&chosen, "checking", 0), now + Duration::from_secs(19)));
        assert!(!modes.step_at(&engine.paths, &forced(&chosen, "checking", 0), now + Duration::from_secs(20)));
        assert!(modes.step_at(&engine.paths, &forced(&chosen, "checking", 0), now + Duration::from_secs(39)));
        assert_eq!(mode(), Mode::Direct);
    }

    #[test]
    fn failed_manual_resume_keeps_its_retry_penalty_on_the_first_healthy_direct_sample() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-forced-resume");
        let chosen = quad9();
        choose_manual(&engine, Some(&chosen), true);
        let mut original = quiet();
        original.step(&engine.paths, &forced(&chosen, "healthy", 0));
        engine.restart();
        engine.fail("forward_add", true);
        let mut resumed = quiet();
        assert!(resumed.resume(&engine.paths).is_err());
        assert_eq!(mode(), Mode::Direct);
        assert!(resumed.encrypted_failed);
        engine.calls();
        assert!(!resumed.step(&engine.paths, &forced(&chosen, "healthy", 0)));
        assert_eq!(resumed.fallback_retry.failures, 1);
        assert!(!engine.calls().iter().any(|c| c.starts_with("forward_add")));
        assert!(!engine.file(service::YIELDED).exists());
    }

    #[test]
    fn manual_failure_and_invalid_tls_configuration_keep_direct_without_box_handover() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-forced-failed");
        let chosen = quad9();
        choose_manual(&engine, Some(&chosen), true);
        let mut modes = quiet();
        engine.trust(false);
        assert!(modes.step(&engine.paths, &forced(&chosen, "healthy", 0)));
        assert_eq!(mode(), Mode::Direct);
        assert!(modes.encrypted_failed);
        assert_eq!(modes.fallback_status(&forced(&chosen, "healthy", 0)).0.as_deref(), Some("retry_wait"));
        assert!(!engine.file(service::YIELDED).exists());
        engine.trust(true);
        let replacement = cloudflare();
        choose_manual(&engine, Some(&replacement), true);
        assert!(modes.step(&engine.paths, &forced(&replacement, "healthy", 0)));
        assert_eq!(service::forwarding(), Some(replacement.clone()));
        assert!(!modes.step(&engine.paths, &forced(&replacement, "degraded", 1)));
        assert!(modes.step(&engine.paths, &forced(&replacement, "degraded", 2)));
        assert_eq!(mode(), Mode::Direct);
        assert_eq!(modes.fallback_retry.failures, 1, "a different provider has its own fresh penalty");
        assert!(!engine.file(service::YIELDED).exists());
    }

    #[test]
    fn manual_request_never_starts_when_stopped_unmanaged_missing_or_stale() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-forced-scope");
        let chosen = quad9();
        let mut modes = quiet();
        choose_manual(&engine, Some(&chosen), true);
        assert!(!modes.step(&engine.paths, &Inputs { manage: false, ..forced(&chosen, "healthy", 0) }));
        let mut saved = crate::preferences::load(&engine.paths).unwrap();
        saved.enabled = false;
        crate::preferences::save(&engine.paths, saved.clone()).unwrap();
        assert!(!modes.step(&engine.paths, &forced(&chosen, "healthy", 0)));
        saved.enabled = true;
        saved.manage_system_dns = false;
        crate::preferences::save(&engine.paths, saved).unwrap();
        assert!(!modes.step(&engine.paths, &forced(&chosen, "healthy", 0)));
        choose_manual(&engine, None, false);
        assert!(!modes.step(&engine.paths, &forced(&chosen, "healthy", 0)), "stale provider snapshot cannot reactivate");
        assert!(!modes.step(&engine.paths, &Inputs { fallback: None, ..forced(&chosen, "healthy", 0) }));
        choose_manual(&engine, Some(&cloudflare()), true);
        assert!(!modes.step(&engine.paths, &forced(&chosen, "healthy", 0)), "a newer provider supersedes stale input");
        assert_eq!(mode(), Mode::Direct);
        assert!(engine.forward().is_none());
    }

    #[test]
    fn disabling_manual_routing_immediately_verifies_direct_before_committing_it() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-forced-auto");
        let chosen = quad9();
        choose_manual(&engine, Some(&chosen), true);
        let mut modes = ModeController { direct_verify: signed_direct, ..quiet() };
        modes.step(&engine.paths, &forced(&chosen, "healthy", 0));
        choose_manual(&engine, Some(&chosen), false);
        let automatic = measured(Some(&chosen), None, "healthy", 0);
        assert!(modes.step(&engine.paths, &automatic));
        assert!(modes.trial_in_progress(), "automatic resumes now, without a ten-minute delay");
        assert_eq!(published(&engine), claims(UNCONFIRMED, None));
        finish_trial(&mut modes, &engine, &automatic);
        assert_eq!(published(&engine), claims("direct", None));
    }

    #[test]
    fn a_new_manual_request_cancels_a_pending_direct_return_without_reviving_an_old_provider() {
        let _shared = crate::test_engine::exclusive();
        for replace in [false, true] {
            let engine = Engine::new(if replace { "mc-force-cancel-replace" } else { "mc-force-cancel" });
            let old = quad9();
            let new = if replace { cloudflare() } else { old.clone() };
            engine.choose(Some(old.clone()));
            let mut modes = ModeController { direct_verify: cancelled_signed, ..quiet() };
            modes.step(&engine.paths, &refused(Some(&old)));
            modes.direct_usable = true;
            modes.step(&engine.paths, &measured(Some(&old), None, "healthy", 0));
            assert!(modes.trial_in_progress());
            choose_manual(&engine, Some(&new), true);
            engine.calls();
            assert!(modes.step(&engine.paths, &forced(&new, "checking", 0)));
            assert!(!modes.trial_in_progress());
            if replace {
                assert_eq!(mode(), Mode::Direct);
                assert!(!engine.calls().iter().any(|c| c.starts_with("forward_add")), "old provider never reapplied");
                assert!(modes.step(&engine.paths, &forced(&new, "checking", 0)));
            }
            assert_eq!(service::forwarding(), Some(new));
            engine.restart();
        }
    }

    #[test]
    fn a_saved_stop_during_direct_verification_beats_a_stale_loop_snapshot() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-direct-saved-stop");
        let chosen = quad9();
        engine.choose(Some(chosen.clone()));
        let mut modes = ModeController { direct_verify: cancelled_signed, ..quiet() };
        modes.step(&engine.paths, &refused(Some(&chosen)));
        let stale = measured(Some(&chosen), None, "healthy", 0);
        modes.direct_usable = true;
        modes.step(&engine.paths, &stale);
        assert!(modes.trial_in_progress());
        let mut saved = crate::preferences::load(&engine.paths).unwrap();
        saved.enabled = false;
        crate::preferences::save(&engine.paths, saved).unwrap();
        engine.calls();
        assert!(modes.step(&engine.paths, &stale));
        assert_eq!(mode(), Mode::Direct);
        assert_eq!((engine.forward(), engine.marker()), (None, None));
        assert!(!engine.calls().iter().any(|c| c.starts_with("forward_add")), "saved Stop cannot resurrect a provider");
    }
    impl ModeController {
        /// Skips the delays before another attempt.
        fn again(&mut self) -> &mut Self {
            self.next_decision = Instant::now();
            if self.handover.next.is_some() {
                self.handover.next = Some(Instant::now());
            }
            self
        }
    }

    #[test]
    fn a_measured_failure_of_the_resolver_waits_for_retry_choice_or_route() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-failure");
        let mut modes = quiet();
        assert!(modes.step(&engine.paths, &refused(Some(&quad9()))));
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!(label(&engine).as_deref(), Some("Quad9"));
        // A choice not yet applied is not shown.
        assert!(!modes.step(&engine.paths, &measured(Some(&quad9()), None, "healthy", 0)));
        assert!(modes.step(&engine.paths, &measured(Some(&quad9()), None, "degraded", 2)));
        assert_eq!(mode(), Mode::Network);
        assert_eq!(label(&engine), None);
        assert!(!modes.step(&engine.paths, &measured(Some(&quad9()), REFUSED, "degraded", 3)));
        assert_eq!(mode(), Mode::Network, "a resolver that failed is not retried immediately");
        // Another choice is not condemned by the first one's failure.
        assert!(modes.step(&engine.paths, &measured(Some(&cloudflare()), REFUSED, "degraded", 3)));
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!(label(&engine).as_deref(), Some("Cloudflare"));
        assert!(modes.step(&engine.paths, &measured(Some(&cloudflare()), None, "degraded", 2)));
        assert_eq!(mode(), Mode::Network);
        // Nor is the resolver on a new route.
        modes.network_changed();
        assert!(modes.step(&engine.paths, &measured(Some(&cloudflare()), REFUSED, "degraded", 3)));
        assert_eq!(mode(), Mode::Encrypted);
        // Turned off, it gives way to the network's DNS without failing.
        assert!(modes.step(&engine.paths, &measured(None, None, "healthy", 0)));
        assert_eq!(mode(), Mode::Network);
        assert!(!modes.encrypted_failed);
        set_mode(Mode::Direct);
    }

    #[test]
    fn selected_fallback_recovers_on_a_same_address_network_after_a_bounded_delay() {
        let _shared = crate::test_engine::exclusive();
        for chosen in crate::encrypted_fallback::presets() {
            let engine = Engine::new("mc-same-address");
            let mut modes = quiet();
            assert!(modes.step(&engine.paths, &refused(Some(&chosen))));
            assert_eq!(label(&engine).as_deref(), Some(chosen.label.as_str()));
            assert!(modes.step(&engine.paths, &measured(Some(&chosen), None, "degraded", 2)));
            assert_eq!(mode(), Mode::Network);
            let report = modes.fallback_status(&refused(Some(&chosen)));
            assert_eq!(report.0.as_deref(), Some("retry_wait"));
            assert!(report.1.is_some_and(|seconds| seconds > 0 && seconds <= 61));
            assert!(!modes.step(&engine.paths, &refused(Some(&chosen))));
            // No route event or provider change. Expiry permits a new attempt,
            // but a bare offline/unknown state is never enough to send to TLS.
            modes.fallback_retry.next = Some(Instant::now());
            assert!(!modes.step(&engine.paths, &measured(Some(&chosen), None, "offline", 0)));
            assert_eq!(modes.fallback_status(&measured(Some(&chosen), None, "offline", 0)).0.as_deref(), Some("offline"));
            assert!(modes.step(&engine.paths, &refused(Some(&chosen))));
            assert_eq!(label(&engine).as_deref(), Some(chosen.label.as_str()));
            assert!(modes.step(&engine.paths, &measured(Some(&chosen), None, "degraded", 2)));
            assert_eq!(modes.fallback_retry.failures, 2);
            let remaining = modes.fallback_retry.remaining(Instant::now()).unwrap();
            assert!(remaining > 60 && remaining <= 121, "second failure backs off: {remaining}");
            // Restored validated TLS resets the backoff, rather than retaining
            // the old outage penalty indefinitely.
            modes.fallback_retry.next = Some(Instant::now());
            modes.step(&engine.paths, &refused(Some(&chosen)));
            modes.step(&engine.paths, &measured(Some(&chosen), None, "healthy", 0));
            assert_eq!(modes.fallback_retry.failures, 0);
            assert_eq!(modes.fallback_status(&refused(Some(&chosen))), (Some("active".into()), None));
        }
    }

    #[test]
    fn retry_delay_is_bounded_and_disabled_fallback_never_returns() {
        let mut retry = FallbackRetry::default();
        let now = Instant::now();
        for delay in [60, 120, 300, 300, 300] {
            retry.failed(now);
            assert_eq!(retry.next.unwrap() - now, Duration::from_secs(delay));
        }
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-disabled-retry");
        let mut modes = quiet();
        modes.step(&engine.paths, &refused(Some(&quad9())));
        modes.step(&engine.paths, &measured(Some(&quad9()), None, "degraded", 2));
        modes.fallback_retry.next = Some(Instant::now());
        assert!(!modes.step(&engine.paths, &refused(None)));
        assert_eq!(mode(), Mode::Network);
        assert_eq!(modes.fallback_status(&refused(None)), (None, None));
        assert!(engine.forward().is_none());
    }

    #[test]
    fn fallback_transition_error_survives_successful_network_restore() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-transition-status");
        let mut modes = quiet();
        engine.fail("forward_add", true);
        modes.step(&engine.paths, &refused(Some(&quad9())));
        assert_eq!(mode(), Mode::Network);
        assert_eq!(modes.fallback_status(&refused(Some(&quad9()))), (Some("transition_failed".into()), None));
        assert!(!modes.step(&engine.paths, &refused(Some(&quad9()))), "failed switch backs off even when network restore succeeded");
        engine.fail("forward_add", false);
        modes.again().step(&engine.paths, &refused(Some(&quad9())));
        assert_eq!(modes.fallback_status(&refused(Some(&quad9()))), (Some("active".into()), None));
    }

    #[test]
    fn fallback_status_never_claims_an_unapplied_or_unmanaged_provider() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-status-confirmed");
        let mut modes = quiet();
        modes.step(&engine.paths, &refused(Some(&quad9())));
        assert_eq!(modes.fallback_status(&refused(Some(&quad9()))).0.as_deref(), Some("active"));
        assert_ne!(modes.fallback_status(&refused(Some(&cloudflare()))).0.as_deref(), Some("active"));
        let chosen = quad9();
        let mut unmanaged = refused(Some(&chosen));
        unmanaged.manage = false;
        assert_eq!(modes.fallback_status(&unmanaged), (None, None));
        service::clear_forwarding();
        assert_eq!(mode(), Mode::Encrypted);
        assert_ne!(modes.fallback_status(&refused(Some(&quad9()))).0.as_deref(), Some("active"));
    }

    #[test]
    fn another_resolver_chosen_while_forwarding_replaces_the_forward() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-retarget");
        let mut modes = quiet();
        modes.step(&engine.paths, &refused(Some(&quad9())));
        let before = crate::test_engine::generation();
        assert!(modes.step(&engine.paths, &measured(Some(&cloudflare()), None, "healthy", 0)));
        assert_eq!(mode(), Mode::Encrypted);
        assert!(crate::test_engine::generation() > before, "measurements of the old resolver are discarded");
        assert_eq!(engine.forward().as_deref(), Some(". IN forward 1.1.1.1 1.0.0.1"));
        assert_eq!(label(&engine).as_deref(), Some("Cloudflare"));
        assert!(!modes.step(&engine.paths, &measured(Some(&cloudflare()), None, "healthy", 0)));
        set_mode(Mode::Direct);
    }

    #[test]
    fn a_command_hiccup_falls_back_without_condemning_the_resolver() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-hiccup");
        let mut modes = quiet();
        engine.fail("forward_add", true);
        assert!(modes.step(&engine.paths, &refused(Some(&quad9()))));
        assert_eq!(mode(), Mode::Network, "the Mac gets an answering DNS at once");
        assert!(!modes.encrypted_failed && !modes.pending_network);
        engine.fail("forward_add", false);
        assert!(modes.again().step(&engine.paths, &measured(Some(&quad9()), REFUSED, "degraded", 3)));
        assert_eq!(mode(), Mode::Encrypted);
        // A replacement Unbound refuses rolls back, and the Mac gets its
        // network's DNS rather than a localhost resolving nothing.
        engine.fail("forward_add", true);
        assert!(modes.step(&engine.paths, &measured(Some(&cloudflare()), None, "healthy", 0)));
        assert_eq!(mode(), Mode::Network);
        assert_eq!((engine.forward(), engine.marker()), (None, None));
        assert!(!modes.encrypted_failed);
        engine.fail("forward_add", false);
        set_mode(Mode::Direct);
    }

    #[test]
    fn the_network_dns_is_retried_until_the_mac_gets_it() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-pending");
        let mut modes = quiet();
        // Neither the forward nor the network's DNS takes.
        engine.fail("forward_add", true);
        fs::create_dir(engine.file(service::YIELDED)).unwrap();
        assert!(modes.step(&engine.paths, &refused(Some(&quad9()))));
        assert_eq!(mode(), Mode::Direct);
        assert!(modes.pending_network);
        engine.fail("forward_add", false);
        // The rollback discarded the measured refusal: the retry needs none.
        let chosen = quad9();
        let unmeasured = measured(Some(&chosen), None, "checking", 0);
        assert!(!modes.step(&engine.paths, &unmeasured), "not before the delay");
        assert!(modes.again().step(&engine.paths, &unmeasured));
        assert_eq!(mode(), Mode::Direct);
        assert!(modes.pending_network);
        fs::remove_dir(engine.file(service::YIELDED)).unwrap();
        assert!(modes.again().step(&engine.paths, &unmeasured));
        assert_eq!(mode(), Mode::Network);
        assert!(!modes.pending_network);
        assert!(engine.forward().is_none());

        // A localhost that validates after all keeps the Mac.
        set_mode(Mode::Direct);
        modes.pending_network = true;
        assert!(!modes.again().step(&engine.paths, &measured(Some(&quad9()), None, "healthy", 0)));
        assert_eq!(mode(), Mode::Direct);
        assert!(!modes.pending_network);
    }

    #[test]
    fn a_failing_reconciliation_holds_no_decision_back() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-reconcile");
        let mut modes = quiet();
        fs::write(engine.file(service::ENCRYPTED), service::REMOVAL_PENDING).unwrap();
        engine.fail("forward_remove", true);
        assert!(modes.step(&engine.paths, &refused(None)));
        assert_eq!(mode(), Mode::Network);
        assert_eq!(engine.calls(), ["forward_remove ."]);
        modes.step(&engine.paths, &measured(None, None, "degraded", 2));
        assert!(engine.calls().is_empty(), "the reconciliation backs off");
        engine.fail("forward_remove", false);
        modes.reconcile.next = Some(Instant::now());
        modes.step(&engine.paths, &measured(None, None, "degraded", 2));
        assert_eq!(engine.calls(), leave_calls().into_iter().map(|c| c + " +yielded").collect::<Vec<_>>());
        assert!(engine.marker().is_none());

        let mut backoff = Backoff::default();
        let now = Instant::now();
        let delays: Vec<_> = (0..5).map(|_| {
            backoff.failed(now);
            backoff.next.unwrap() - now
        }).collect();
        assert_eq!(delays, [5, 10, 30, 60, 60].map(Duration::from_secs));
        assert!(!backoff.due(now));
        backoff.succeeded();
        assert!(backoff.due(now));
        set_mode(Mode::Direct);
    }

    #[test]
    fn authorities_answering_directly_end_forwarding() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-direct");
        let mut modes = ModeController { direct_probe: || true, direct_verify: signed_direct, ..Default::default() };
        modes.step(&engine.paths, &refused(Some(&quad9())));
        assert_eq!(mode(), Mode::Encrypted);
        let chosen = quad9();
        let forwarding = measured(Some(&chosen), None, "healthy", 0);
        assert!(!modes.step(&engine.paths, &forwarding));
        assert!(modes.direct_check.is_none(), "a refusal was just measured: the check waits");
        modes.network_changed();
        let deadline = Instant::now() + Duration::from_secs(5);
        while mode() == Mode::Encrypted && Instant::now() < deadline {
            modes.step(&engine.paths, &forwarding);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(mode(), Mode::Direct);
        assert_eq!((engine.forward(), engine.marker()), (None, None));
    }

    #[test]
    fn reachable_parents_and_failing_children_keep_the_working_tls_resolver() {
        let _shared = crate::test_engine::exclusive();
        for verification in [failed_children as DirectVerification, one_signed] {
            let engine = Engine::new("mc-direct-child-failure");
            let mut modes = ModeController { direct_verify: verification, ..quiet() };
            let chosen = quad9();
            modes.step(&engine.paths, &refused(Some(&chosen)));
            let original_deadline = modes.next_direct_check;
            engine.calls();
            // The fixed parent probes succeeded, but this is only a candidate.
            modes.direct_usable = true;
            let forwarding = measured(Some(&chosen), None, "healthy", 0);
            assert!(modes.step(&engine.paths, &forwarding));
            assert_eq!(mode(), Mode::Encrypted);
            assert_eq!(published(&engine), claims(UNCONFIRMED, None));
            assert!(engine.forward().is_none());
            assert_eq!(service::applied_upstream(&engine.paths), Some(chosen.clone()), "restart record retained");
            finish_trial(&mut modes, &engine, &forwarding);
            assert_eq!(mode(), Mode::Encrypted, "parent DNSKEYs cannot commit direct resolution");
            assert_eq!(service::forwarding(), Some(chosen));
            assert_eq!(published(&engine), claims("encrypted", Some("Quad9")));
            assert!(engine.forward().is_some());
            assert!(modes.next_direct_check >= original_deadline, "no immediate trial loop");
            let calls = engine.calls();
            let cancel_old = calls.iter().position(|c| c == "flush_requestlist").unwrap();
            let flush_old = calls.iter().position(|c| c == "flush_zone .").unwrap();
            assert!(cancel_old < flush_old, "old third-party requests are cancelled before cache purge");
            set_mode(Mode::Direct);
            service::clear_forwarding();
        }
    }

    #[test]
    fn two_fresh_independent_signed_soas_commit_direct_only_after_the_trial() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-direct-validated");
        let mut modes = ModeController { direct_verify: signed_direct, ..quiet() };
        let chosen = quad9();
        modes.step(&engine.paths, &refused(Some(&chosen)));
        modes.direct_usable = true;
        let forwarding = measured(Some(&chosen), None, "healthy", 0);
        assert!(modes.step(&engine.paths, &forwarding));
        assert_eq!(published(&engine), claims(UNCONFIRMED, None));
        finish_trial(&mut modes, &engine, &forwarding);
        assert_eq!(mode(), Mode::Direct);
        assert_eq!(published(&engine), claims("direct", None));
        assert_eq!((engine.forward(), engine.marker()), (None, None));
        let signed = signed_direct(&engine.paths, 0, &AtomicBool::new(false), Instant::now()).unwrap();
        assert!(direct_validated(&signed));
        assert!(!direct_validated(&[signed[0].clone(), signed[0].clone()]));
        assert!(!direct_validated(&signed[..1]));
        let mut wrong = signed;
        wrong[1].name = "private.user-domain".into();
        assert!(!direct_validated(&wrong));
    }

    #[test]
    fn cancelled_direct_trials_discard_late_success_without_resurrecting_a_stopped_dns() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-direct-cancelled");
        let chosen = quad9();
        let mut modes = ModeController { direct_verify: cancelled_signed, ..quiet() };
        modes.step(&engine.paths, &refused(Some(&chosen)));
        let forwarding = measured(Some(&chosen), None, "healthy", 0);
        modes.direct_usable = true;
        assert!(modes.step(&engine.paths, &forwarding));
        crate::health::configuration_changing();
        assert!(modes.step(&engine.paths, &forwarding));
        assert_eq!(published(&engine), claims("encrypted", Some("Quad9")));
        assert!(engine.forward().is_some(), "reconfiguration rolled back the provisional path");

        modes.direct_usable = true;
        modes.again().step(&engine.paths, &forwarding);
        assert!(modes.direct_trial.is_some());
        service::release(&engine.paths).unwrap(); // the real Stop operation
        engine.calls();
        let stopped = Inputs { manage: false, ..measured(None, None, "checking", 0) };
        assert!(modes.step(&engine.paths, &stopped));
        std::thread::sleep(Duration::from_millis(10));
        assert_eq!((mode(), service::forwarding()), (Mode::Direct, None));
        assert_eq!((engine.forward(), engine.marker()), (None, None));
        assert!(!engine.calls().iter().any(|c| c.starts_with("forward_add")), "late success cannot re-enable a stopped fallback");
    }

    #[test]
    fn disabling_a_fallback_during_a_direct_trial_does_not_reenable_it() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-direct-disabled");
        let mut modes = ModeController { direct_verify: cancelled_signed, ..quiet() };
        let chosen = quad9();
        modes.step(&engine.paths, &refused(Some(&chosen)));
        modes.direct_usable = true;
        modes.step(&engine.paths, &measured(Some(&chosen), None, "healthy", 0));
        assert!(modes.direct_trial.is_some());
        engine.calls();
        assert!(modes.step(&engine.paths, &measured(None, None, "healthy", 0)));
        assert_eq!(mode(), Mode::Network);
        assert_eq!((engine.forward(), engine.marker()), (None, None));
        assert!(!engine.calls().iter().any(|c| c.starts_with("forward_add")));
    }

    #[test]
    fn a_direct_trial_deadline_discards_late_success_and_keeps_the_encrypted_path() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-direct-deadline");
        let mut modes = ModeController { direct_verify: cancelled_signed, ..quiet() };
        let chosen = quad9();
        modes.step(&engine.paths, &refused(Some(&chosen)));
        let forwarding = measured(Some(&chosen), None, "healthy", 0);
        modes.direct_usable = true;
        modes.step(&engine.paths, &forwarding);
        let trial = modes.direct_trial.as_mut().unwrap();
        trial.started = Instant::now() - DIRECT_TRIAL_TIMEOUT;
        assert!(modes.step(&engine.paths, &forwarding));
        assert!(!modes.trial_in_progress());
        assert_eq!(published(&engine), claims("encrypted", Some("Quad9")));
        assert!(engine.forward().is_some());
        assert!(modes.next_direct_check > Instant::now() + Duration::from_secs(590));
        set_mode(Mode::Direct);
        service::clear_forwarding();
    }

    #[test]
    fn a_temporary_control_failure_preserves_fallback_resume_across_repair_retry() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-repair-control-retry");
        let mut modes = quiet();
        engine.choose(Some(quad9()));
        modes.step(&engine.paths, &refused(Some(&quad9())));
        modes.before_restart(&engine.paths, true);
        fs::remove_file(engine.file("forward")).unwrap();
        assert!(modes.after_restart(&engine.paths, true, Err(NotReady::Failed("control temporarily unavailable".into()))).is_err());
        assert!(modes.resume_after_restart);
        // A second preparation of the same repair must not forget the choice.
        modes.before_restart(&engine.paths, true);
        assert_eq!(modes.after_restart(&engine.paths, true, Ok(())).unwrap(), None);
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!(label(&engine).as_deref(), Some("Quad9"));
        assert!(!modes.resume_after_restart);
    }

    #[test]
    fn a_repair_with_a_local_root_restarts_direct_then_forwards_again() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-repair");
        let mut modes = quiet();
        engine.choose(Some(quad9()));
        modes.step(&engine.paths, &refused(Some(&quad9())));
        modes.before_restart(&engine.paths, true);
        // Readiness expects no forward and validates the local root.
        assert_eq!(mode(), Mode::Direct);
        assert_eq!(service::forwarding(), None);
        assert_eq!(service::applied_upstream(&engine.paths), Some(quad9()), "the record stays");
        fs::remove_file(engine.file("forward")).unwrap(); // a fresh Unbound
        assert_eq!(modes.after_restart(&engine.paths, true, Ok(())).unwrap(), None);
        assert_eq!(mode(), Mode::Encrypted);
        assert!(engine.forward().is_some());
        assert_eq!(label(&engine).as_deref(), Some("Quad9"));

        // A resume that fails gives the Mac its network's DNS.
        modes.before_restart(&engine.paths, true);
        engine.fail("forward_add", true);
        let note = modes.after_restart(&engine.paths, true, Ok(())).unwrap();
        assert!(note.is_some_and(|note| note.starts_with("secours chiffré non repris")));
        assert_eq!(mode(), Mode::Network);
        engine.fail("forward_add", false);

        // So does a resolver no longer chosen.
        set_mode(Mode::Direct);
        modes.again().step(&engine.paths, &refused(Some(&quad9())));
        assert_eq!(mode(), Mode::Encrypted);
        engine.choose(None);
        modes.before_restart(&engine.paths, true);
        assert_eq!(modes.after_restart(&engine.paths, true, Ok(())).unwrap(), None);
        assert_eq!(mode(), Mode::Network);
        assert_eq!((engine.forward(), engine.marker()), (None, None));
    }

    #[test]
    fn a_repair_without_a_local_root_keeps_the_forward() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-remote");
        let mut modes = quiet();
        engine.choose(Some(quad9()));
        modes.step(&engine.paths, &refused(Some(&quad9())));
        // Direct readiness would need the recursion this network refuses.
        modes.before_restart(&engine.paths, false);
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!(service::forwarding(), Some(quad9()), "the configuration keeps the forward");
        engine.calls();
        assert_eq!(modes.after_restart(&engine.paths, true, Ok(())).unwrap(), None);
        assert_eq!(mode(), Mode::Encrypted);
        assert!(engine.calls().is_empty(), "nothing to resume");
        assert_eq!(label(&engine).as_deref(), Some("Quad9"));
        // Without even a local answer, the Mac gets its network's DNS.
        modes.before_restart(&engine.paths, false);
        let unanswered = Err(NotReady::Unconfirmed("délai".into()));
        assert!(modes.after_restart(&engine.paths, true, unanswered).unwrap().is_some());
        assert_eq!(mode(), Mode::Network);
        assert_eq!(engine.forward(), None);
    }

    #[test]
    fn a_readiness_the_network_can_cause_no_longer_stops_the_engine() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-ready");
        let mut modes = quiet();
        let timeout = || Err(NotReady::Unconfirmed("délai".into()));
        assert!(modes.after_restart(&engine.paths, true, timeout()).unwrap().is_some());
        assert_eq!(mode(), Mode::Network);
        // A root zone not as listed (an expired root still loaded), a wrong
        // clock or an unexpected forwarder stop it as before.
        for fatal in [NotReady::Clock, NotReady::Forwarder, NotReady::Failed("zone".into())] {
            set_mode(Mode::Direct);
            let message = String::from(match &fatal {
                NotReady::Clock => NotReady::Clock,
                NotReady::Forwarder => NotReady::Forwarder,
                _ => NotReady::Failed("zone".into()),
            });
            assert_eq!(modes.after_restart(&engine.paths, true, Err(fatal)), Err(message));
            assert_eq!(mode(), Mode::Direct);
        }
        assert!(modes.after_restart(&engine.paths, false, timeout()).is_err(), "an unmanaged Mac is not ours to move");

        // A repair from the encrypted mode: the unresumed record is reconciled.
        engine.choose(Some(quad9()));
        modes.again().step(&engine.paths, &refused(Some(&quad9())));
        assert_eq!(mode(), Mode::Encrypted);
        modes.before_restart(&engine.paths, true);
        assert!(modes.after_restart(&engine.paths, true, timeout()).unwrap().is_some());
        assert_eq!(mode(), Mode::Network);
        modes.step(&engine.paths, &measured(Some(&quad9()), None, "checking", 0));
        assert_eq!((engine.forward(), engine.marker()), (None, None));
    }

    #[test]
    fn a_start_takes_the_mac_or_keeps_its_network_dns() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-start");
        engine.choose(Some(quad9()));
        // Readiness confirmed: the Mac is taken, a recorded mode resumes.
        let mut modes = quiet();
        modes.step(&engine.paths, &refused(Some(&quad9())));
        engine.restart();
        let mut started = quiet();
        assert_eq!(started.start(&engine.paths, Ok(())).unwrap(), None);
        assert_eq!(mode(), Mode::Encrypted);
        // This network leaves the new engine unable to validate: the Mac keeps
        // its network's DNS instead of a localhost that answers nothing.
        engine.restart();
        let mut started = quiet();
        let note = started.start(&engine.paths, Err(NotReady::Unconfirmed("délai".into()))).unwrap();
        assert!(note.is_some());
        assert_eq!(mode(), Mode::Network);
        assert!(engine.file(service::YIELDED).exists());
        assert_eq!((engine.forward(), engine.marker()), (None, None), "the record cannot resume there");
        // Anything else still stops it.
        engine.restart();
        assert!(quiet().start(&engine.paths, Err(NotReady::Failed("zone".into()))).is_err());
        assert_eq!(mode(), Mode::Direct);
    }

    #[test]
    fn a_recorded_mode_that_cannot_resume_at_start_yields_to_the_network() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-resume");
        let mut modes = quiet();
        engine.choose(Some(quad9()));
        modes.step(&engine.paths, &refused(Some(&quad9())));
        // A new `serve` starts direct, after `claim_started` took the Mac.
        engine.restart();
        engine.fail("forward_add", true);
        let mut started = quiet();
        assert!(started.start(&engine.paths, Ok(())).unwrap().is_some_and(|note| note.starts_with("secours")));
        assert_eq!(mode(), Mode::Network);
        engine.fail("forward_add", false);
        // Nothing recorded: nothing moves.
        set_mode(Mode::Direct);
        started.resume(&engine.paths).unwrap();
        assert_eq!(mode(), Mode::Direct);
    }

    #[test]
    fn a_stuck_hand_over_backs_off_and_gives_way_to_the_fallback() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-handover");
        let mut modes = quiet();
        fs::create_dir(engine.file(service::YIELDED)).unwrap();
        // No fallback: a refusal hands the Mac to its network's DNS, which
        // the network preferences refuse for now.
        assert!(modes.step(&engine.paths, &refused(None)));
        assert!(modes.pending_network);
        let unmeasured = measured(None, None, "checking", 0);
        let mut delays = Vec::new();
        for _ in 0..3 {
            let next = modes.handover.next.unwrap();
            delays.push(next - Instant::now());
            assert!(!modes.step(&engine.paths, &unmeasured), "not before its delay");
            modes.handover.next = Some(Instant::now());
            assert!(modes.step(&engine.paths, &unmeasured));
        }
        assert!(delays[0] <= Duration::from_secs(5) && delays[1] > Duration::from_secs(5)
            && delays[2] > Duration::from_secs(10), "{delays:?}");
        // A usable fallback answers on localhost: it goes first.
        assert!(modes.again().step(&engine.paths, &refused(Some(&quad9()))));
        assert_eq!(mode(), Mode::Encrypted);
        assert!(!modes.pending_network, "localhost resolves through the forward");
        fs::remove_dir(engine.file(service::YIELDED)).unwrap();
    }

    #[test]
    fn a_forward_unbound_does_not_remove_keeps_the_mode_that_shows_it() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-unremoved");
        let mut modes = quiet();
        // The forward takes, a cleanup fails, the rollback is refused, and
        // the network preferences refuse the hand-over.
        engine.fail("flush_requestlist", true);
        engine.fail("forward_remove", true);
        fs::create_dir(engine.file(service::YIELDED)).unwrap();
        assert!(modes.step(&engine.paths, &refused(Some(&quad9()))));
        assert_eq!(mode(), Mode::Encrypted, "Unbound still forwards");
        assert_eq!(published(&engine), claims("encrypted", Some("Quad9")));
        assert_eq!(engine.forward().as_deref(), Some(". IN forward 9.9.9.10 149.112.112.10"));
        assert!(!modes.pending_network, "localhost answers through the forward");
        engine.fail("flush_requestlist", false);
        // A healthy answer through it changes nothing of what is claimed.
        assert!(!modes.again().step(&engine.paths, &measured(Some(&quad9()), None, "healthy", 0)));
        assert_eq!(published(&engine), claims("encrypted", Some("Quad9")));
        // A replacement Unbound refuses keeps the forward in place and its label.
        engine.fail("forward_add", true);
        assert!(modes.step(&engine.paths, &measured(Some(&cloudflare()), None, "healthy", 0)));
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!(published(&engine), claims("encrypted", Some("Quad9")));
        assert_eq!(engine.forward().as_deref(), Some(". IN forward 9.9.9.10 149.112.112.10"));
        engine.fail("forward_add", false);
        assert!(modes.again().step(&engine.paths, &measured(Some(&cloudflare()), None, "healthy", 0)));
        assert_eq!(published(&engine), claims("encrypted", Some("Cloudflare")));
        engine.fail("forward_remove", false);
        fs::remove_dir(engine.file(service::YIELDED)).unwrap();
        set_mode(Mode::Direct);
    }

    #[test]
    fn a_removal_unbound_does_not_confirm_claims_no_direct_resolution() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-unconfirmed");
        let mut modes = quiet();
        // The forward is refused, so is its removal, so is the hand-over.
        engine.fail("forward_add", true);
        engine.fail("forward_remove", true);
        fs::create_dir(engine.file(service::YIELDED)).unwrap();
        assert!(modes.step(&engine.paths, &refused(Some(&quad9()))));
        assert_eq!(mode(), Mode::Direct);
        assert!(modes.pending_network);
        assert_eq!(published(&engine), claims("unconfirmed", None));
        engine.fail("forward_add", false);
        // A healthy answer, maybe through a forward Unbound kept, claims
        // nothing either.
        let chosen = quad9();
        let healthy = measured(Some(&chosen), None, "healthy", 0);
        assert!(!modes.again().step(&engine.paths, &healthy));
        assert!(!modes.pending_network, "localhost resolves");
        assert_eq!(published(&engine), claims("unconfirmed", None));
        // Once the reconciliation removes it and flushes, direct.
        engine.fail("forward_remove", false);
        modes.reconcile.next = Some(Instant::now());
        modes.step(&engine.paths, &healthy);
        assert_eq!((engine.forward(), engine.marker()), (None, None));
        assert_eq!(published(&engine), claims("direct", None));

        // A removal Unbound confirms, then a failed flush: the third party's
        // answers may still be cached.
        modes.again().step(&engine.paths, &refused(Some(&quad9())));
        assert_eq!(mode(), Mode::Encrypted);
        engine.fail("flush_zone", true);
        assert!(service::switch_mode(&engine.paths, Mode::Encrypted, Mode::Direct, None).is_err());
        assert_eq!(mode(), Mode::Direct);
        assert_eq!(published(&engine), claims("unconfirmed", None));
        engine.fail("flush_zone", false);
        modes.reconcile.next = Some(Instant::now());
        modes.step(&engine.paths, &healthy);
        assert_eq!(published(&engine), claims("direct", None));
        fs::remove_dir(engine.file(service::YIELDED)).unwrap();
    }

    #[test]
    fn a_new_choice_is_not_condemned_by_the_previous_resolver_failure() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-newchoice");
        let mut modes = quiet();
        modes.step(&engine.paths, &refused(Some(&quad9())));
        assert_eq!(mode(), Mode::Encrypted);
        // Cloudflare is chosen in the iteration where Quad9's second failure lands.
        assert!(modes.step(&engine.paths, &measured(Some(&cloudflare()), None, "degraded", 2)));
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!(label(&engine).as_deref(), Some("Cloudflare"));
        assert!(!modes.encrypted_failed);
        // Even when a retry delay holds the new choice back.
        modes.again().step(&engine.paths, &measured(Some(&quad9()), None, "healthy", 0));
        assert_eq!(label(&engine).as_deref(), Some("Quad9"));
        modes.next_decision = Instant::now() + Duration::from_secs(60);
        assert!(!modes.step(&engine.paths, &measured(Some(&cloudflare()), None, "degraded", 2)));
        assert!(modes.again().step(&engine.paths, &measured(Some(&cloudflare()), None, "degraded", 2)));
        assert_eq!(mode(), Mode::Encrypted);
        assert_eq!(label(&engine).as_deref(), Some("Cloudflare"));
        assert!(!modes.encrypted_failed);
        // Measured on the resolver in place, the failure still counts.
        assert!(modes.step(&engine.paths, &measured(Some(&cloudflare()), None, "degraded", 2)));
        assert_eq!(mode(), Mode::Network);
        assert!(modes.encrypted_failed);
        set_mode(Mode::Direct);
    }

    #[test]
    fn without_the_system_certificates_nothing_is_forwarded() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-bundle");
        let mut modes = quiet();
        // Unbound could not check the resolver's certificate: the network's
        // DNS, rather than a resolver an intercepting network could pose as.
        engine.trust(false);
        assert!(modes.step(&engine.paths, &refused(Some(&quad9()))));
        assert_eq!(mode(), Mode::Network);
        assert!(engine.calls().is_empty(), "nothing asked of Unbound");
        assert_eq!((engine.forward(), engine.marker()), (None, None));
        assert!(!modes.encrypted_failed);
        assert!(modes.again().step(&engine.paths, &refused(Some(&quad9()))));
        assert_eq!(mode(), Mode::Network);
        // A recorded mode does not resume at start.
        engine.trust(true);
        engine.choose(Some(quad9()));
        assert!(modes.again().step(&engine.paths, &refused(Some(&quad9()))));
        assert_eq!(mode(), Mode::Encrypted);
        engine.restart();
        engine.trust(false);
        let note = quiet().start(&engine.paths, Ok(())).unwrap();
        assert!(note.is_some_and(|note| note.contains("/etc/ssl/cert.pem")), "the note says why");
        assert_eq!(mode(), Mode::Network);
        assert_eq!(engine.forward(), None);
        // Nor does a repair without a local root keep it.
        engine.restart();
        engine.trust(true);
        let mut repaired = quiet();
        repaired.step(&engine.paths, &refused(Some(&quad9())));
        assert_eq!(mode(), Mode::Encrypted);
        engine.trust(false);
        repaired.before_restart(&engine.paths, false);
        assert_eq!((mode(), service::forwarding()), (Mode::Direct, None));
        fs::remove_file(engine.file("forward")).unwrap(); // a fresh Unbound
        assert!(repaired.after_restart(&engine.paths, true, Ok(())).unwrap().is_some());
        assert_eq!(mode(), Mode::Network);
        assert_eq!(engine.forward(), None);
        set_mode(Mode::Direct);
    }

    #[test]
    fn a_restore_refused_at_start_claims_no_path_until_it_takes() {
        let _shared = crate::test_engine::exclusive();
        let engine = Engine::new("mc-restore");
        // The network refused direct DNS before this start, and a crash may
        // have taken the Mac back since: the start restores, and the
        // network preferences refuse.
        fs::write(engine.file(service::YIELDED), b"1\n").unwrap();
        engine.fail("network-restore", true);
        let mut started = quiet();
        assert!(started.start(&engine.paths, Ok(())).unwrap().is_some());
        assert_eq!(mode(), Mode::Network);
        assert_eq!(published(&engine), claims(UNCONFIRMED, None));
        let unmeasured = measured(None, None, "checking", 0);
        assert!(!started.step(&engine.paths, &unmeasured));
        assert_eq!(published(&engine), claims(UNCONFIRMED, None), "not before its delay");
        started.handover.next = Some(Instant::now());
        started.step(&engine.paths, &unmeasured);
        assert_eq!(published(&engine), claims(UNCONFIRMED, None));
        engine.fail("network-restore", false);
        started.handover.next = Some(Instant::now());
        started.step(&engine.paths, &unmeasured);
        assert_eq!(published(&engine), claims("network", None));

        // A validated answer takes the Mac back instead: that settles it too.
        engine.restart();
        engine.fail("network-restore", true);
        let mut started = quiet();
        started.start(&engine.paths, Ok(())).unwrap();
        assert_eq!(published(&engine), claims(UNCONFIRMED, None));
        assert!(started.step(&engine.paths, &measured(None, None, "healthy", 0)));
        assert_eq!(published(&engine), claims("direct", None));
        assert!(!engine.file(service::YIELDED).exists());
        engine.fail("network-restore", false);

        // A restore that takes: the network's DNS, as before.
        engine.restart();
        fs::write(engine.file(service::YIELDED), b"1\n").unwrap();
        assert_eq!(quiet().start(&engine.paths, Ok(())).unwrap(), None);
        assert_eq!(published(&engine), claims("network", None));
        set_mode(Mode::Direct);
    }
}
