#![cfg(unix)]

use korben_dns_core::{ipc, os, preferences, runtime, Paths};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

struct Lab(PathBuf);

impl Drop for Lab {
    fn drop(&mut self) {
        runtime::request_shutdown();
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn paused_controller_serves_ipc_until_a_stalled_inspection_recovers() {
    let project = std::env::temp_dir().join(format!(
        "kdns-inspection-{}-{}",
        std::process::id(),
        korben_dns_core::now()
    ));
    fs::DirBuilder::new().mode(0o700).create(&project).unwrap();
    let _lab = Lab(project.clone());
    let paths = Paths::new(&project, &project.join("state")).unwrap();
    preferences::save(
        &paths,
        preferences::Preferences {
            enabled: false,
            manage_system_dns: false,
            ..Default::default()
        },
    )
    .unwrap();
    fs::create_dir(project.join("helpers")).unwrap();
    fs::write(
        project.join("helpers/network.py"),
        r#"import sys, time
from pathlib import Path
assert sys.argv[1] == 'inspect'
state = Path(sys.argv[-1])
with (state / 'calls').open('a') as calls:
    calls.write('inspect\n')
if (state / 'calls').read_text() == 'inspect\n':
    deadline = time.monotonic() + 30
    while state.exists() and not (state / 'release').exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    print('{"lan":[],"route":{"local_default":true}}')
else:
    print('{"lan":[],"route":{"local_default":false}}')
"#,
    )
    .unwrap();
    let hint = paths.state.join("control.json");
    let calls = paths.state.join("calls");
    let release = paths.state.join("release");
    let endpoint = hint.clone();
    let controller =
        thread::spawn(move || runtime::run(&paths, &os::owner()?, &endpoint, 15353, 18443, false));
    let deadline = Instant::now() + Duration::from_secs(8);
    let wait = || {
        assert!(Instant::now() < deadline && !controller.is_finished());
        thread::sleep(Duration::from_millis(10));
    };
    while !hint.exists() {
        wait();
    }
    let first = ipc::client(&hint, &ipc::Request::Inspect).unwrap();
    assert_eq!(first["network"]["pending"], true);
    while !calls.exists() {
        wait();
    }
    let started = Instant::now();
    let paused = ipc::client(&hint, &ipc::Request::Stop).unwrap();
    let pause = started.elapsed();
    assert_eq!(paused["status"]["phase"], "paused");
    assert!(pause < Duration::from_secs(1), "pause took {pause:?}");
    let timeout = std::env::var_os("KORBEN_DNS_INSPECTION_TIMEOUT_TEST").is_some();
    let mut readings = Vec::new();
    loop {
        let start = Instant::now();
        let reply = ipc::client(&hint, &ipc::Request::Inspect).unwrap();
        readings.push(start.elapsed());
        assert_eq!(reply["status"]["controller_pid"], std::process::id());
        assert_eq!(reply["status"]["running"], false);
        assert_eq!(reply["preferences"]["enabled"], false);
        if reply["network"]["pending"] != true {
            assert_eq!(reply["network"]["route"]["local_default"], false);
            break;
        }
        if readings.len() == 40 && !timeout {
            fs::write(&release, []).unwrap();
        }
        assert!(started.elapsed() < Duration::from_secs(28));
    }
    assert!(readings.len() >= 40);
    if timeout {
        assert!(started.elapsed() >= Duration::from_secs(19));
    } else {
        assert!(release.exists());
    }
    assert_eq!(fs::read_to_string(calls).unwrap(), "inspect\ninspect\n");
    ipc::client(&hint, &ipc::Request::Shutdown).unwrap();
    controller.join().unwrap().unwrap();
    readings.sort_unstable();
    let count = readings.len();
    let p95 = readings[(count * 95 - 1) / 100];
    let p99 = readings[(count * 99 - 1) / 100];
    println!("{count} IPC inspections: p95={p95:?}, p99={p99:?}; already paused Stop={pause:?}");
    assert!(p95 < Duration::from_millis(250));
}
