//! Some networks answer every port 53 exchange themselves, whatever the
//! destination address, and refuse the non-recursive queries a full resolver
//! sends to authorities. No local recursion can work there. While that refusal
//! is measured, the Mac gets its network's DNS back instead of a resolver that
//! only fails. The engine keeps measuring and takes the Mac back after a fresh
//! validated answer. With an encrypted fallback chosen, Unbound forwards over
//! TLS instead and the Mac keeps the engine. A selected encrypted fallback can
//! also handle independently measured authoritative timeouts after repeated
//! failed recursion checks; an unknown or offline path is not such evidence.
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Full local recursion.
    Direct,
    /// Unbound forwards over TLS to the chosen resolver; the Mac keeps localhost.
    Encrypted,
    /// The Mac uses the network's DNS; the engine keeps measuring.
    Network,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Direct => "direct",
            Mode::Encrypted => "encrypted",
            Mode::Network => "network",
        }
    }
}

static MODE: AtomicU8 = AtomicU8::new(0);

/// Tests that change the shared mode run one at a time.
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn mode() -> Mode {
    match MODE.load(Ordering::Acquire) {
        1 => Mode::Encrypted,
        2 => Mode::Network,
        _ => Mode::Direct,
    }
}

pub fn set_mode(mode: Mode) {
    MODE.store(match mode { Mode::Direct => 0, Mode::Encrypted => 1, Mode::Network => 2 }, Ordering::Release)
}

pub fn yielded() -> bool {
    mode() == Mode::Network
}

pub struct Observation<'a> {
    pub mode: Mode,
    pub network_failure: Option<&'a str>,
    pub state: &'a str,
    pub failures: u32,
    /// An encrypted resolver is chosen in the preferences.
    pub fallback: bool,
    /// It already failed since the last route change.
    pub encrypted_failed: bool,
    /// While forwarding, parents answered directly: this requests a trial,
    /// never a committed return before fresh recursive validation succeeds.
    pub direct_usable: bool,
}

/// The next resolution mode, or None to keep the current one. A measured
/// refusal leaves direct recursion for the chosen fallback or the network's
/// DNS. Measured authoritative unavailability can try only a chosen fallback,
/// and only after repeated degraded checks; it never authorizes an otherwise
/// unrequested hand-over to the network. Only a validated answer returns to
/// direct recursion from the network's DNS, and
/// authorities answering directly request a transactional direct trial from
/// the fallback, which still needs fresh signed recursive SOAs to commit. A
/// failing fallback, or one the user turns off, gives way to the network's
/// DNS: the network still refuses direct recursion.
pub fn next(o: &Observation) -> Option<Mode> {
    let refused = o.network_failure == Some("AUTHORITATIVE_DNS_REFUSED");
    // This reason is published only after complete, independent authoritative
    // observations. A local timeout, no route, failed health/control worker or
    // one failing domain cannot produce it. Require the repeated failed fresh
    // recursive checks as well, rather than act on stale evidence or a merely
    // inconclusive health check.
    let unreachable = o.network_failure == Some("AUTHORITATIVE_DNS_UNREACHABLE")
        && o.state == "degraded" && o.failures >= 2;
    let validated = matches!(o.state, "healthy" | "partial");
    let encrypted = o.fallback && !o.encrypted_failed;
    match o.mode {
        Mode::Direct if refused => Some(if encrypted { Mode::Encrypted } else { Mode::Network }),
        Mode::Direct if encrypted && unreachable => Some(Mode::Encrypted),
        Mode::Encrypted if o.direct_usable => Some(Mode::Direct),
        Mode::Encrypted if !o.fallback => Some(Mode::Network),
        Mode::Encrypted if o.state == "degraded" && o.failures >= 2 => Some(Mode::Network),
        Mode::Network if validated => Some(Mode::Direct),
        Mode::Network if encrypted && (refused || unreachable) => Some(Mode::Encrypted),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observe(mode: Mode, failure: Option<&'static str>, state: &'static str, failures: u32, fallback: bool, encrypted_failed: bool) -> Option<Mode> {
        next(&Observation { mode, network_failure: failure, state, failures, fallback, encrypted_failed, direct_usable: false })
    }
    const REFUSED: Option<&str> = Some("AUTHORITATIVE_DNS_REFUSED");
    const UNREACHABLE: Option<&str> = Some("AUTHORITATIVE_DNS_UNREACHABLE");

    #[test]
    fn a_measured_refusal_uses_the_fallback_when_chosen_else_the_network() {
        assert_eq!(observe(Mode::Direct, REFUSED, "degraded", 2, false, false), Some(Mode::Network));
        assert_eq!(observe(Mode::Direct, REFUSED, "degraded", 2, true, false), Some(Mode::Encrypted));
        assert_eq!(observe(Mode::Direct, REFUSED, "degraded", 2, true, true), Some(Mode::Network));
        for failure in [None, Some("HEALTH_CONTROL_UNAVAILABLE")] {
            for state in ["checking", "degraded", "offline", "inconclusive"] {
                assert_eq!(observe(Mode::Direct, failure, state, 2, true, false), None, "{failure:?} {state}");
            }
        }
    }

    #[test]
    fn the_encrypted_mode_ends_when_disabled_or_failing() {
        assert_eq!(observe(Mode::Encrypted, None, "healthy", 0, true, false), None);
        assert_eq!(observe(Mode::Encrypted, REFUSED, "degraded", 1, true, false), None);
        assert_eq!(observe(Mode::Encrypted, REFUSED, "degraded", 2, true, false), Some(Mode::Network));
        // Turned off on a network that still refuses: its DNS, not localhost.
        assert_eq!(observe(Mode::Encrypted, None, "healthy", 0, false, false), Some(Mode::Network));
    }

    #[test]
    fn the_network_mode_ends_on_a_validated_answer_or_a_usable_fallback() {
        assert_eq!(observe(Mode::Network, None, "healthy", 0, false, false), Some(Mode::Direct));
        assert_eq!(observe(Mode::Network, None, "partial", 0, true, true), Some(Mode::Direct));
        assert_eq!(observe(Mode::Network, REFUSED, "degraded", 3, true, false), Some(Mode::Encrypted));
        assert_eq!(observe(Mode::Network, REFUSED, "degraded", 3, true, true), None);
        assert_eq!(observe(Mode::Network, REFUSED, "degraded", 3, false, false), None);
        // Only a measured refusal: a fresh start or a new route is unmeasured.
        assert_eq!(observe(Mode::Network, None, "checking", 0, true, false), None);
        assert_eq!(observe(Mode::Network, UNREACHABLE, "degraded", 2, true, false), Some(Mode::Encrypted));
    }

    #[test]
    fn measured_authoritative_timeouts_try_only_a_chosen_usable_fallback() {
        for mode in [Mode::Direct, Mode::Network] {
            for failures in [2, 3, u32::MAX] {
                assert_eq!(observe(mode, UNREACHABLE, "degraded", failures, true, false),
                    Some(Mode::Encrypted), "{mode:?} failures={failures}");
                for (chosen, failed) in [(false, false), (false, true), (true, true)] {
                    assert_eq!(observe(mode, UNREACHABLE, "degraded", failures, chosen, failed),
                        None, "{mode:?} chosen={chosen} failed={failed}");
                }
            }
        }
    }

    #[test]
    fn uncertain_or_working_paths_do_not_start_an_encrypted_fallback() {
        for mode in [Mode::Direct, Mode::Network] {
            for failure in [None, UNREACHABLE, Some("HEALTH_CONTROL_UNAVAILABLE"), Some("UNKNOWN")] {
                for state in ["healthy", "partial", "checking", "inconclusive", "offline", "policy_limited", "recovering", "degraded"] {
                    for failures in [0, 1, 2, 3] {
                        let expected = if mode == Mode::Network && matches!(state, "healthy" | "partial") {
                            Some(Mode::Direct)
                        } else if failure == UNREACHABLE && state == "degraded" && failures >= 2 {
                            Some(Mode::Encrypted)
                        } else { None };
                        assert_eq!(observe(mode, failure, state, failures, true, false), expected,
                            "{mode:?} {failure:?} {state} failures={failures}");
                    }
                }
            }
        }
    }

    #[test]
    fn authorities_answering_directly_end_the_encrypted_mode_only() {
        let usable = |mode, fallback, state| next(&Observation { mode, network_failure: None, state,
            failures: 0, fallback, encrypted_failed: false, direct_usable: true });
        assert_eq!(usable(Mode::Encrypted, true, "healthy"), Some(Mode::Direct));
        assert_eq!(usable(Mode::Encrypted, false, "degraded"), Some(Mode::Direct));
        // The network's DNS needs a validated answer through the engine.
        assert_eq!(usable(Mode::Network, true, "degraded"), None);
        assert_eq!(usable(Mode::Direct, true, "healthy"), None);
    }

    #[test]
    fn the_mode_is_shared_by_the_controller() {
        let _shared = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_mode(Mode::Encrypted);
        assert_eq!(mode(), Mode::Encrypted);
        assert!(!yielded());
        set_mode(Mode::Network);
        assert!(yielded());
        set_mode(Mode::Direct);
        assert_eq!(mode().as_str(), "direct");
    }
}
