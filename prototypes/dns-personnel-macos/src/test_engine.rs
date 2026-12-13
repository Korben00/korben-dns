//! Unit-test support: a stand-in for the engine's control tool.
use crate::encrypted_fallback::Upstream;
use crate::{now, Paths};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

/// A stand-in for unbound-control, working in the folder of the
/// configuration it is given. It keeps the root forward as
/// `list_forwards` prints it, lists the auth zones of a `zones` file, logs
/// each command (with ` +yielded` once the Mac has its network's DNS back)
/// and fails a command while `fail-<command>` exists. With a `status.json`,
/// it also logs what the status claims when each command arrives, next to
/// the forward then in place. Outside the system installation `network`
/// never touches macOS: `fail("network-restore")` or
/// `fail("network-activate")` stages a refusal of the network preferences.
/// Its configuration trusts the system bundle, as a running engine's does.
pub(crate) struct Engine {
    pub(crate) paths: Paths,
}
const FAKE_CONTROL: &str = r#"#!/bin/sh
cd "$(dirname "$2")" || exit 1
shift 2
suffix=''
if [ -e network-yielded ]; then suffix=' +yielded'; fi
echo "$*$suffix" >> calls
if [ -e status.json ]; then
    claim=$(grep -E '"(resolution_mode|fallback_label)"' status.json | tr -d ' \n')
    echo "$1|$claim|$(cat forward 2>/dev/null)" >> heartbeats
fi
if [ -e "fail-$1" ]; then echo "error $1"; exit 1; fi
if [ -e "reply-$1" ]; then cat "reply-$1"; exit 0; fi
case "$1" in
forward_add)
    shift 3
    listing='. IN forward'
    for a in "$@"; do listing="$listing ${a%%@*}"; done
    echo "$listing" > forward
    echo ok ;;
forward_remove) rm -f forward; echo ok ;;
list_forwards) if [ -e forward ]; then cat forward; fi ;;
list_auth_zones) if [ -e zones ]; then cat zones; fi ;;
flush_zone) echo 'ok removed 0 rrsets, 0 messages and 0 key entries' ;;
*) echo ok ;;
esac
"#;
/// One script per test process, run once without a deadline: the first
/// launch of a new executable can exceed the 3 s control deadline.
fn fake_control() -> PathBuf {
    static PROJECT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    PROJECT.get_or_init(|| {
        let project = std::env::temp_dir().join(format!("kd-control-{}-{}", std::process::id(), now()));
        let sbin = project.join(".runtime/unbound/sbin");
        fs::create_dir_all(&sbin).unwrap();
        let control = sbin.join("unbound-control");
        fs::write(&control, FAKE_CONTROL).unwrap();
        fs::set_permissions(&control, fs::Permissions::from_mode(0o755)).unwrap();
        let warm = Command::new(&control).arg("-c").arg(project.join("unbound.conf")).arg("status").status();
        assert!(warm.unwrap().success());
        project
    }).clone()
}
impl Engine {
    pub(crate) fn new(tag: &str) -> Self {
        let state = std::env::temp_dir().join(format!("kd-{tag}-{}-{}", std::process::id(), now()));
        fs::create_dir_all(&state).unwrap();
        let engine = Engine { paths: Paths { project: fake_control(), state } };
        engine.trust(true);
        engine
    }
    /// Whether the configuration the engine runs checks forwarded TLS.
    pub(crate) fn trust(&self, trusted: bool) {
        #[cfg(target_os = "macos")]
        let directive = if trusted { crate::config::ca_bundle_directive().unwrap() } else { String::new() };
        #[cfg(not(target_os = "macos"))]
        let directive = { let _ = trusted; String::new() };
        fs::write(self.paths.config(), format!("server:\n{directive}")).unwrap();
    }
    pub(crate) fn file(&self, name: &str) -> PathBuf {
        self.paths.state.join(name)
    }
    pub(crate) fn calls(&self) -> Vec<String> {
        let calls = fs::read_to_string(self.file("calls")).unwrap_or_default();
        let _ = fs::remove_file(self.file("calls"));
        calls.lines().map(str::to_owned).collect()
    }
    pub(crate) fn forward(&self) -> Option<String> {
        fs::read_to_string(self.file("forward")).ok().map(|s| s.trim().to_owned())
    }
    pub(crate) fn fail(&self, command: &str, failing: bool) {
        if failing {
            fs::write(self.file(&format!("fail-{command}")), b"").unwrap();
        } else {
            fs::remove_file(self.file(&format!("fail-{command}"))).unwrap();
        }
    }
    pub(crate) fn marker(&self) -> Option<Vec<u8>> {
        fs::read(self.file(crate::service::ENCRYPTED)).ok()
    }
    /// What a new `serve` starts from: direct, and an Unbound without forward.
    pub(crate) fn restart(&self) {
        crate::network_yield::set_mode(crate::network_yield::Mode::Direct);
        crate::service::clear_forwarding();
        let _ = fs::remove_file(self.file("forward"));
    }
    /// Each command as it arrived: (command, status claim, forward in place).
    pub(crate) fn heartbeats(&self) -> Vec<(String, String, String)> {
        let log = fs::read_to_string(self.file("heartbeats")).unwrap_or_default();
        let _ = fs::remove_file(self.file("heartbeats"));
        log.lines()
            .map(|line| {
                let mut fields = line.splitn(3, '|').map(str::to_owned);
                (fields.next().unwrap(), fields.next().unwrap_or_default(), fields.next().unwrap_or_default())
            })
            .collect()
    }
    pub(crate) fn choose(&self, upstream: Option<Upstream>) {
        let prefs = crate::preferences::Preferences { encrypted_fallback: upstream, ..Default::default() };
        fs::write(self.file("preferences.json"), serde_json::to_vec(&prefs).unwrap()).unwrap();
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.paths.state);
    }
}
/// Tests that move the shared mode or bump the engine generation run one at
/// a time, from a direct engine that forwards nothing.
pub(crate) fn exclusive() -> (std::sync::MutexGuard<'static, ()>, std::sync::MutexGuard<'static, ()>) {
    let mode = crate::network_yield::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let generation = crate::health::MONITOR_GENERATION_TEST.lock().unwrap_or_else(|e| e.into_inner());
    crate::network_yield::set_mode(crate::network_yield::Mode::Direct);
    crate::service::clear_forwarding();
    (mode, generation)
}

pub(crate) fn quad9() -> Upstream {
    crate::encrypted_fallback::presets().remove(0)
}
pub(crate) fn generation() -> u64 {
    crate::health::GENERATION.load(std::sync::atomic::Ordering::Acquire)
}
pub(crate) const CLEANUP: [&str; 4] = ["flush_requestlist", "flush_negative", "flush_bogus", "flush_infra all"];
pub(crate) fn leave_calls() -> Vec<String> {
    ["forward_remove ."].into_iter().chain(CLEANUP).chain(["flush_zone ."]).map(str::to_owned).collect()
}

// The control-tool fixture belongs only to the native crate. health.rs is
// shared by the portable core, so fixture-dependent checks must stay here.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_work_cleanup_clears_bogus_after_negative_without_flushing_valid_data() {
        let _locks = exclusive();
        let engine = Engine::new("health-failed-cache-order");
        crate::health::clear_failed_work(&engine.paths).unwrap();
        assert_eq!(engine.calls(), ["flush_requestlist", "flush_negative", "flush_bogus", "flush_infra all"]);
    }

    #[test]
    fn failed_work_cleanup_stops_at_a_failed_or_unacknowledged_command() {
        let _locks = exclusive();
        for (index, command) in ["flush_requestlist", "flush_negative", "flush_bogus", "flush_infra"].into_iter().enumerate() {
            for acknowledged_exit in [false, true] {
                let engine = Engine::new(&format!("health-cache-ack-{index}-{acknowledged_exit}"));
                if acknowledged_exit {
                    fs::write(engine.file(&format!("reply-{command}")), "not acknowledged\n").unwrap();
                } else {
                    engine.fail(command, true);
                }
                let error = crate::health::clear_failed_work(&engine.paths).unwrap_err();
                assert!(error.contains(command), "{error}");
                assert_eq!(engine.calls(), CLEANUP[..=index],
                    "commands after an unconfirmed cleanup must not run");
            }
        }
    }
}
