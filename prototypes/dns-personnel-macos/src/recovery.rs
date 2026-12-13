//! Detect resume independently of the UI and of wall-clock corrections.
//! A resolver must discard old outbound sockets, infrastructure failures and
//! in-flight queries after suspend or a change of network, even in local mode.
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use std::time::{Duration, Instant};

static REQUESTED: AtomicBool = AtomicBool::new(false);
static LAST_RECOVERY: Mutex<Option<Instant>> = Mutex::new(None);
static PROGRESS: Mutex<Option<Instant>> = Mutex::new(None);
pub fn request() {
    REQUESTED.store(true, Ordering::Release);
}
pub fn progress() {
    if let Ok(mut value) = PROGRESS.lock() {
        *value = Some(Instant::now());
    }
}

#[derive(Clone, Copy)]
struct Sample {
    awake: Duration,
    continuous: Duration,
}
fn sample() -> Option<Sample> {
    #[cfg(target_os = "macos")]
    unsafe {
        #[repr(C)]
        struct Timebase {
            numer: u32,
            denom: u32,
        }
        unsafe extern "C" {
            fn mach_continuous_time() -> u64;
            fn mach_absolute_time() -> u64;
            fn mach_timebase_info(base: *mut Timebase) -> i32;
        }
        let mut base = Timebase { numer: 0, denom: 0 };
        if mach_timebase_info(&mut base) != 0 || base.denom == 0 {
            return None;
        }
        let nanos = |ticks: u64| {
            Duration::from_nanos(
                ((ticks as u128 * base.numer as u128) / base.denom as u128).min(u64::MAX as u128)
                    as u64,
            )
        };
        Some(Sample {
            awake: nanos(mach_absolute_time()),
            continuous: nanos(mach_continuous_time()),
        })
    }
    #[cfg(target_os = "linux")]
    unsafe {
        let mut awake: libc::timespec = std::mem::zeroed();
        let mut continuous: libc::timespec = std::mem::zeroed();
        if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut awake) != 0
            || libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut continuous) != 0
        {
            return None;
        }
        let duration = |v: libc::timespec| Duration::new(v.tv_sec as u64, v.tv_nsec as u32);
        Some(Sample {
            awake: duration(awake),
            continuous: duration(continuous),
        })
    }
    #[cfg(windows)]
    unsafe {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn QueryUnbiasedInterruptTime(value: *mut u64) -> i32;
            fn GetTickCount64() -> u64;
        }
        let mut awake = 0;
        if QueryUnbiasedInterruptTime(&mut awake) == 0 {
            return None;
        }
        Some(Sample {
            awake: Duration::from_nanos(awake.saturating_mul(100)),
            continuous: Duration::from_millis(GetTickCount64()),
        })
    }
}

pub struct Gap {
    previous: Option<Sample>,
}
impl Default for Gap {
    fn default() -> Self {
        Self { previous: sample() }
    }
}
impl Gap {
    pub fn poll(&mut self, guard: bool) -> bool {
        self.observe(sample(), guard)
    }
    fn observe(&mut self, current: Option<Sample>, guard: bool) -> bool {
        let previous = self.previous;
        self.previous = current;
        let (Some(old), Some(new)) = (previous, current) else {
            return false;
        };
        let awake = new.awake.saturating_sub(old.awake);
        let continuous = new.continuous.saturating_sub(old.continuous);
        continuous.saturating_sub(awake) >= Duration::from_millis(500)
            // Also cover VM pauses / processes descheduled together. A guard
            // that itself kept running must still reject a hung controller.
            || guard && continuous >= Duration::from_secs(5)
    }
}

/// Ask the kernel which source it would use for public DNS destinations.
/// UDP connect selects a route without sending a query. Enumerating every UP
/// interface instead also watched AirDrop, VM bridges and unused temporary IPv6
/// addresses: their harmless changes repeatedly restarted a working resolver.
/// A gateway change retaining all source addresses is left to the DNS checks.
fn network() -> Option<Vec<String>> {
    let mut result = Vec::new();
    let mut inspected = false;
    for target in ["198.41.0.4:53", "170.247.170.2:53", "[2001:503:ba3e::2:30]:53", "[2001:7fd::1]:53"] {
        let target: std::net::SocketAddr = target.parse().expect("Fixed numeric DNS address");
        let bind = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let Ok(socket) = std::net::UdpSocket::bind(bind) else { continue; };
        inspected = true;
        if socket.connect(target).is_ok() {
            if let Ok(source) = socket.local_addr() {
                if usable_source(source.ip()) {
                    result.push(format!("{}:{}", target.ip(), source.ip()));
                }
            }
        }
    }
    result.sort();
    result.dedup();
    inspected.then_some(result)
}
fn usable_source(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_loopback() && !ip.is_link_local(),
        // A selected ULA source can legitimately reach a public destination
        // through NAT66 or a VPN. Treat it like private IPv4 behind NAT; only
        // reject sources that cannot represent a routed upstream connection.
        std::net::IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_loopback()
            && !ip.is_multicast() && ip.segments()[0] & 0xffc0 != 0xfe80,
    }
}

pub struct Recovery {
    gap: Gap,
    interfaces: Option<Vec<String>>,
    next_network: Instant,
    pending: Option<Instant>,
    route_generation: u64,
}
impl Default for Recovery {
    fn default() -> Self {
        REQUESTED.store(false, Ordering::Release);
        progress();
        Self {
            gap: Gap::default(),
            interfaces: network(),
            next_network: Instant::now(),
            pending: None,
            route_generation: 0,
        }
    }
}
impl Recovery {
    /// Wake and explicit reconnect requests do not change this generation.
    /// Only a changed kernel-selected route/source snapshot invalidates an
    /// upstream transport choice established on the previous network.
    pub fn route_generation(&self) -> u64 { self.route_generation }
    pub fn offline(&self) -> bool {
        self.interfaces.as_ref().is_some_and(Vec::is_empty)
    }
    fn observe_network(&mut self, current: Option<Vec<String>>, now: Instant) {
        if let Some(current) = current {
            if self.interfaces.as_ref().is_some_and(|old| *old != current) {
                self.pending = Some(now);
                self.route_generation = self.route_generation.wrapping_add(1);
            }
            self.interfaces = Some(current);
        }
    }
    pub fn poll(&mut self, active: bool) -> bool {
        let now = Instant::now();
        let resumed = self.gap.poll(false)
            // Bounded operations can legitimately add up to a long iteration
            // on Windows. Each published heartbeat proves real progress;
            // only a long gap without any such progress represents a stall.
            || PROGRESS.lock().is_ok_and(|last| last.is_some_and(|at| at.elapsed() >= Duration::from_secs(45)));
        let explicit = REQUESTED.swap(false, Ordering::AcqRel)
            && LAST_RECOVERY
                .lock()
                .is_ok_and(|last| last.is_none_or(|at| at.elapsed() >= Duration::from_secs(5)));
        if resumed || explicit {
            self.pending = Some(now);
        }
        if now >= self.next_network {
            self.next_network = now + Duration::from_secs(2);
            self.observe_network(network(), now);
        }
        if !active {
            self.pending = None;
            return false;
        }
        // Keep warm local/cache answers during an offline interval. When the
        // route comes back (even with the same IP), the stored empty snapshot
        // schedules one recovery; it is not lost while waiting for connectivity.
        if self.offline() {
            return false;
        }
        if self
            .pending
            .is_some_and(|at| at.elapsed() >= Duration::from_secs(1))
        {
            self.pending = None;
            if let Ok(mut last) = LAST_RECOVERY.lock() {
                *last = Some(now);
            }
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn at(awake: u64, continuous: u64) -> Option<Sample> {
        Some(Sample {
            awake: Duration::from_millis(awake),
            continuous: Duration::from_millis(continuous),
        })
    }
    #[test]
    fn resume_short_long_and_repeated_is_distinct_from_busy_iteration_time() {
        for sleep in [500, 1000, 10_000, 3_600_000, 604_800_000] {
            let mut gap = Gap {
                previous: at(1000, 1000),
            };
            assert!(gap.observe(at(1100, 1100 + sleep), false));
            assert!(!gap.observe(at(1200, 1200 + sleep), false));
            assert!(gap.observe(at(1300, 1300 + 2 * sleep), false));
        }
        let mut gap = Gap {
            previous: at(1000, 1000),
        };
        assert!(!gap.observe(at(50_000, 50_000), false));
    }
    #[test]
    fn a_busy_or_hung_controller_does_not_get_guard_grace() {
        let mut guard = Gap { previous: at(0, 0) };
        for i in 1..=400 {
            assert!(!guard.observe(at(i * 100, i * 100), true));
        }
        assert!(guard.observe(at(60_000, 60_000), true));
        let mut controller = Gap { previous: at(0, 0) };
        assert!(!controller.observe(at(20_000, 20_000), false));
    }
    #[test]
    fn missing_clock_read_and_counter_reset_do_not_trigger_repair() {
        let mut gap = Gap {
            previous: at(1000, 1000),
        };
        assert!(!gap.observe(None, false));
        assert!(!gap.observe(at(500, 500), false));
        assert!(!gap.observe(at(0, 0), false));
    }
    #[test]
    fn native_clock_sample_is_available_and_ordered() {
        let first = sample().expect("Supported OS clock");
        let next = sample().unwrap();
        assert!(next.awake >= first.awake && next.continuous >= first.continuous);
    }
    #[test]
    fn long_operations_with_heartbeats_are_not_resume_and_pause_cancels_pending_repair() {
        let mut recovery = Recovery::default();
        let current = sample().unwrap();
        recovery.gap.previous = Some(Sample {
            awake: current.awake.saturating_sub(Duration::from_secs(50)),
            continuous: current.continuous.saturating_sub(Duration::from_secs(50)),
        });
        progress();
        assert!(!recovery.poll(true));
        assert!(recovery.pending.is_none());
        recovery.pending = Some(Instant::now() - Duration::from_secs(2));
        assert!(!recovery.poll(false));
        assert!(recovery.pending.is_none());
    }
    #[test]
    fn route_loss_return_and_failed_inspection_preserve_one_recovery() {
        let now = Instant::now();
        let route = vec!["198.41.0.4:192.168.1.4".to_owned()];
        let mut recovery = Recovery {
            interfaces: Some(route.clone()), next_network: now + Duration::from_secs(60),
            ..Recovery::default()
        };
        recovery.observe_network(Some(route.clone()), now);
        assert!(recovery.pending.is_none());
        assert_eq!(recovery.route_generation(), 0);
        recovery.observe_network(None, now);
        assert_eq!(recovery.interfaces, Some(route.clone()));
        assert!(recovery.pending.is_none());
        assert_eq!(recovery.route_generation(), 0);
        recovery.observe_network(Some(vec![]), now - Duration::from_secs(2));
        assert_eq!(recovery.route_generation(), 1);
        assert!(!recovery.poll(true));
        assert!(recovery.pending.is_some());
        recovery.observe_network(Some(route), now - Duration::from_secs(2));
        assert_eq!(recovery.route_generation(), 2);
        assert!(recovery.poll(true));
        assert!(!recovery.poll(true));
    }
    #[cfg(unix)]
    #[test]
    fn only_selected_public_route_sources_count() {
        for ip in ["192.168.1.4", "100.64.2.1", "2001:db8::1", "fd00::1"] {
            assert!(usable_source(ip.parse().unwrap()));
        }
        for ip in ["0.0.0.0", "127.0.0.1", "169.254.1.4", "::", "::1", "fe80::1", "ff02::1"] {
            assert!(!usable_source(ip.parse().unwrap()));
        }
    }
}
