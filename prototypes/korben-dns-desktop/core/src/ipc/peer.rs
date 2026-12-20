use super::{Hello, Request, TcpStream};

#[cfg_attr(not(any(windows, target_os = "linux", test)), allow(dead_code))]
pub(super) enum Identity {
    Desktop(u32),
    Maintenance,
}

impl Identity {
    pub(super) fn allows(&self, request: &Request) -> bool {
        match self {
            Self::Desktop(process) => match request {
                Request::Attach { pid, .. } => pid == process,
                _ => true,
            },
            Self::Maintenance => matches!(request, Request::Stop | Request::Shutdown),
        }
    }
}

#[cfg(windows)]
pub(super) fn identify(stream: &TcpStream, _: &Hello, owner: &str) -> Option<Identity> {
    let (pid, sid, privileged, image) = crate::os::windows::peer_process(stream)?;
    let engine = crate::service::project();
    if sid == owner && image == engine.parent()?.join("korben-dns-desktop.exe") {
        Some(Identity::Desktop(pid))
    } else if privileged && image == engine.join("bin/dns-personnel.exe") {
        Some(Identity::Maintenance)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn trusted_root_mode(uid: u32, gid: u32, mode: u32, is_symlink: bool) -> bool {
    // Allow root:root 0775 (used by Fedora Btrfs root '/') while still
    // rejecting world-writable or non-root-group-writable paths and symlinks.
    uid == 0 && !is_symlink && mode & 0o002 == 0 && (mode & 0o020 == 0 || gid == 0)
}

#[cfg(target_os = "linux")]
fn installed_image(process: &std::path::Path, expected: &str) -> bool {
    use std::{fs, os::unix::fs::MetadataExt, path::Path};
    let expected = Path::new(expected);
    let executable = process.join("exe");
    if fs::read_link(&executable).ok().as_deref() != Some(expected) {
        return false;
    }
    for path in expected.ancestors() {
        let Ok(metadata) = fs::symlink_metadata(path) else {
            return false;
        };
        if !trusted_root_mode(
            metadata.uid(),
            metadata.gid(),
            metadata.mode(),
            metadata.is_symlink(),
        ) {
            return false;
        }
        if path == expected
            && !fs::metadata(&executable).is_ok_and(|running| {
                running.is_file()
                    && running.dev() == metadata.dev()
                    && running.ino() == metadata.ino()
            })
        {
            return false;
        }
    }
    true
}

#[cfg(target_os = "linux")]
pub(super) fn identify(stream: &TcpStream, hello: &Hello, owner: &str) -> Option<Identity> {
    use std::{fs, net::SocketAddr, os::unix::fs::MetadataExt, path::PathBuf};
    fn endpoint(address: SocketAddr) -> Option<String> {
        let SocketAddr::V4(address) = address else {
            return None;
        };
        Some(format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(address.ip().octets()),
            address.port()
        ))
    }
    let (pid, descriptor) = hello.socket?;
    let process = PathBuf::from(format!("/proc/{pid}"));
    let uid = fs::metadata(&process).ok()?.uid();
    let identity =
        if uid.to_string() == owner && installed_image(&process, "/usr/bin/korben-dns-desktop") {
            Identity::Desktop(pid)
        } else if uid == 0
            && (installed_image(&process, "/opt/korben-dns/bin/dns-personnel")
                || installed_image(&process, "/usr/lib/KORBEN DNS/engine/bin/dns-personnel"))
        {
            Identity::Maintenance
        } else {
            return None;
        };
    let peer = endpoint(stream.peer_addr().ok()?)?;
    let local = endpoint(stream.local_addr().ok()?)?;
    let table = fs::read_to_string("/proc/net/tcp").ok()?;
    let inode = table.lines().skip(1).find_map(|line| {
        let fields: Vec<_> = line.split_whitespace().take(10).collect();
        (fields.len() == 10
            && fields[1] == peer
            && fields[2] == local
            && fields[3] == "01"
            && fields[7].parse::<u32>().ok() == Some(uid))
        .then(|| fields[9].parse::<u64>().ok())
        .flatten()
    })?;
    let socket = fs::read_link(process.join(format!("fd/{descriptor}"))).ok()?;
    (inode != 0 && socket == PathBuf::from(format!("socket:[{inode}]"))).then_some(identity)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub(super) fn identify(_: &TcpStream, _: &Hello, _: &str) -> Option<Identity> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_attaches_only_itself() {
        let attach = |pid| Request::Attach {
            pid,
            start_enabled: Some(true),
        };
        let desktop = Identity::Desktop(23);
        assert!(desktop.allows(&attach(23)));
        assert!(!desktop.allows(&attach(24)));
        assert!(desktop.allows(&Request::Start));
        assert!(desktop.allows(&Request::Certificate));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn root_group_writable_ancestor_is_allowed_only_for_root_gid() {
        assert!(trusted_root_mode(0, 0, 0o40755, false));
        assert!(trusted_root_mode(0, 0, 0o40775, false));
        assert!(!trusted_root_mode(0, 1000, 0o40775, false));
        assert!(!trusted_root_mode(0, 0, 0o40777, false));
        assert!(!trusted_root_mode(1000, 0, 0o40755, false));
        assert!(!trusted_root_mode(0, 0, 0o120755, true));
    }

    #[test]
    fn maintenance_only_stops_or_shuts_down() {
        let maintenance = Identity::Maintenance;
        assert!(maintenance.allows(&Request::Stop));
        assert!(maintenance.allows(&Request::Shutdown));
        for request in [
            Request::Start,
            Request::Attach {
                pid: 23,
                start_enabled: None,
            },
            Request::Inspect,
            Request::Certificate,
            Request::RefreshRoot,
            Request::RefreshFilters,
            Request::Reconnect,
            Request::ClearActivity,
            Request::CheckFilter {
                domain: String::new(),
            },
            Request::Configure {
                preferences: Default::default(),
            },
        ] {
            assert!(!maintenance.allows(&request));
        }
    }
}
