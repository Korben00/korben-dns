use crate::{read_bounded, Paths, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

pub const OFFICIAL_URL: &str = "https://relaydns.korben.info";
const INVALID: &str = "RELAY_INVALID_CONFIGURATION";
const UNAVAILABLE: &str = "RELAY_OFFICIAL_UNAVAILABLE";
const BRIDGE: &str = "RELAY_BRIDGE_UNAVAILABLE";

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Selection {
    Official,
    Custom {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bootstrap_ip: Option<IpAddr>,
    },
}

impl Selection {
    pub fn label(&self) -> &'static str {
        match self { Self::Official => "Relais officiel", Self::Custom { .. } => "Relais personnalisé" }
    }

    fn endpoint(&self) -> Result<(&str, Option<IpAddr>)> {
        match self {
            Self::Official => Ok((OFFICIAL_URL, Some(official_ip().ok_or(UNAVAILABLE)?))),
            Self::Custom { url, bootstrap_ip } => Ok((url, *bootstrap_ip)),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let (url, bootstrap) = self.endpoint()?;
        if url.len() > 350 || !url.is_ascii() || url.bytes().any(|c| c.is_ascii_control() || c == b' ') ||
            url.contains(['@', '#', '?', '%', '\\'])
        { return Err(INVALID.into()); }
        let rest = url.strip_prefix("https://").ok_or(INVALID)?;
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        let (host, numeric, port) = if let Some(raw) = authority.strip_prefix('[') {
            let (host, suffix) = raw.split_once(']').ok_or(INVALID)?;
            let ip = host.parse::<std::net::Ipv6Addr>().map_err(|_| INVALID)?;
            (host, Some(IpAddr::V6(ip)), if suffix.is_empty() { None } else { Some(suffix.strip_prefix(':').ok_or(INVALID)?) })
        } else {
            let (host, port) = authority.split_once(':').map_or((authority, None), |(h, p)| (h, Some(p)));
            (host, host.parse::<std::net::Ipv4Addr>().ok().map(IpAddr::V4), port)
        };
        if port.is_some_and(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) ||
            !p.parse::<u16>().is_ok_and(|n| n > 0))
        { return Err(INVALID.into()); }
        if numeric.is_none() && (host.len() > 253 || !host.split('.').all(|label|
            !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-') &&
            label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')))
        { return Err(INVALID.into()); }
        if numeric.is_none() && bootstrap.is_none() || host.eq_ignore_ascii_case("localhost")
            || host.to_ascii_lowercase().ends_with(".localhost")
            || numeric.into_iter().chain(bootstrap).any(|address| {
                let ip = address.to_canonical();
                ip.is_unspecified() || ip.is_multicast() || ip.is_loopback()
                    || matches!(ip, IpAddr::V4(value) if value.is_broadcast() || value.octets()[0] == 0 || value.is_link_local())
                    || matches!(ip, IpAddr::V6(value) if value.is_unicast_link_local())
            }) {
            return Err(INVALID.into());
        }
        Ok(())
    }
}

fn official_ip() -> Option<IpAddr> {
    option_env!("KORBEN_DNS_OFFICIAL_RELAY_IP").and_then(|raw| raw.parse::<IpAddr>().ok())
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast())
}
pub fn official_available() -> bool { official_ip().is_some() }

/// A stored invalid choice is treated as strict, not as Direct. This helper
/// is only used to suppress independent probes, not to start an engine.
pub fn selected(paths: &Paths) -> bool {
    crate::preferences::load(paths).map_or(true, |prefs| prefs.relay.is_some())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Access {
    url: String,
    bootstrap_ip: Option<IpAddr>,
    token: String,
}

fn token(paths: &Paths, url: &str, bootstrap_ip: Option<IpAddr>) -> Result<String> {
    // Privileged installation only: never part of preferences, IPC snapshots,
    // process arguments, diagnostics or status. Bind to the exact destination.
    let path = paths.state.join("relay-access.json");
    if !path.exists() { return Ok(String::new()); }
    let metadata = std::fs::symlink_metadata(&path).map_err(|_| INVALID)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() { return Err(INVALID.into()); }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(INVALID.into());
        }
    }
    let access: Access = serde_json::from_slice(&read_bounded(&path, 1024).map_err(|_| INVALID)?)
        .map_err(|_| INVALID)?;
    if access.url != url || access.bootstrap_ip != bootstrap_ip { return Ok(String::new()); }
    if !hex_key(&access.token) { return Err(INVALID.into()); }
    Ok(access.token)
}

fn hex_key(s: &str) -> bool { s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()) }

enum Worker {
    Child(Child),
    #[cfg(windows)]
    LocalService(crate::os::windows::NativeProcess),
}

type Input = Box<dyn Write + Send>;
type Output = Box<dyn Read + Send>;

fn spawn_bridge(paths: &Paths, mut command: Command) -> Result<(Worker, Input, Output)> {
    #[cfg(windows)]
    if crate::os::privileged() {
        let (child, input, output) = crate::os::windows::spawn_bridge(std::path::Path::new(command.get_program()), paths)?;
        return Ok((Worker::LocalService(child), Box::new(input), Box::new(output)));
    }
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        use std::os::unix::process::CommandExt;
        #[cfg(target_os = "macos")]
        let (uid, gid) = {
            let id = crate::bridge_identity()?;
            (id, id)
        };
        #[cfg(not(target_os = "macos"))]
        let (uid, gid) = unsafe {
            let mut record = std::mem::zeroed();
            let mut found = std::ptr::null_mut();
            let mut buffer = [0u8; 16384];
            if libc::getpwnam_r(c"korben-dns".as_ptr(), &mut record, buffer.as_mut_ptr().cast(), buffer.len(), &mut found) != 0
                || found.is_null() || record.pw_uid == 0 || record.pw_gid == 0 {
                return Err(BRIDGE.into());
            }
            (record.pw_uid, record.pw_gid)
        };
        command.env_clear().current_dir(&paths.project).gid(gid).uid(uid);
    }
    let mut child = command.spawn().map_err(|_| BRIDGE)?;
    let input = child.stdin.take().ok_or(BRIDGE)?;
    let output = child.stdout.take().ok_or(BRIDGE)?;
    Ok((Worker::Child(child), Box::new(input), Box::new(output)))
}

pub struct Bridge {
    child: Worker,
    // Keep open for the whole lifetime; EOF is the crash-cleanup signal.
    input: Option<Input>,
    port: String,
    key: String,
}

impl Bridge {
    pub fn launch(paths: &Paths, selection: &Selection) -> Result<Self> {
        selection.validate()?;
        let (url, bootstrap) = selection.endpoint()?;
        let token = token(paths, url, bootstrap)?;
        let bin = paths.project.join(if cfg!(windows) { "tools/korben-dns-bridge.exe" } else { "tools/korben-dns-bridge" });
        let mut command = Command::new(bin);
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        #[cfg(not(target_os = "macos"))]
        {
            crate::os::trusted_process(&mut command, paths);
            crate::os::hide_console(&mut command);
        }
        for key in ["SSLKEYLOGFILE", "SSL_CERT_FILE", "SSL_CERT_DIR", "GODEBUG"] {
            command.env_remove(key);
        }
        let (child, stdin, stdout) = spawn_bridge(paths, command)?;
        let mut bridge = Self { child, input: Some(stdin), port: String::new(), key: String::new() };
        let input = bridge.input.as_mut().ok_or(BRIDGE)?;
        let mut settings = serde_json::to_vec(&serde_json::json!({
            "url":url, "bootstrap_ip":bootstrap.map(|ip| ip.to_string()).unwrap_or_default(), "token":token
        })).map_err(|_| INVALID)?;
        settings.push(b'\n');
        input.write_all(&settings).map_err(|_| BRIDGE)?;
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(stdout).take(100).read_line(&mut line);
            let _ = sender.send(line);
        });
        let line = receiver.recv_timeout(Duration::from_secs(3)).map_err(|_| BRIDGE)?;
        let mut fields = line.strip_suffix('\n').ok_or(BRIDGE)?.split(' ');
        if fields.next() != Some("PORT") { return Err(BRIDGE.into()); }
        let port = fields.next().ok_or(BRIDGE)?;
        let key = fields.next().ok_or(BRIDGE)?;
        if fields.next().is_some() || !port.parse::<u16>().is_ok_and(|p| p >= 1024) || !hex_key(key) {
            return Err(BRIDGE.into());
        }
        bridge.port = port.to_owned();
        bridge.key = key.to_owned();
        Ok(bridge)
    }
    pub fn env(&self) -> [(String, String); 2] {
        [("KORBEN_RELAY_PORT".into(), self.port.clone()), ("KORBEN_RELAY_TOKEN".into(), self.key.clone())]
    }
    pub fn exited(&mut self) -> bool {
        match &mut self.child {
            Worker::Child(child) => child.try_wait().map_or(true, |status| status.is_some()),
            #[cfg(windows)]
            Worker::LocalService(child) => child.exited(),
        }
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        self.input.take();
        match &mut self.child {
            Worker::Child(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            #[cfg(windows)]
            Worker::LocalService(child) => child.kill(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bootstrap_and_https_authority_are_validated_without_dns() {
        let custom = |url: &str, ip: Option<&str>| Selection::Custom {
            url: url.into(), bootstrap_ip: ip.map(|i| i.parse().unwrap())
        };
        for (url, ip) in [("https://relay.example", None), ("http://8.8.8.8", None),
            ("https://a@relay.example", Some("8.8.8.8")), ("https://1.2.3.4/path", None),
            ("https://[::]:443", None), ("https://relay.example:0", Some("8.8.8.8"))] {
            assert!(custom(url, ip).validate().is_err(), "{url}");
        }
        assert!(custom("https://relay.example:8443", Some("8.8.8.8")).validate().is_ok());
        for address in ["127.1.2.3", "::1", "::ffff:127.0.0.1", "169.254.1.1", "fe80::1", "::ffff:0.0.0.0"] {
            assert!(custom("https://relay.example", Some(address)).validate().is_err());
        }
        assert!(custom("https://[::1]:8443/", None).validate().is_err());
        assert!(custom("https://127.0.0.1", Some("8.8.8.8")).validate().is_err());
        assert!(custom("https://192.168.10.3:8443", None).validate().is_ok());
        assert_eq!(Selection::Official.validate().is_ok(), official_available());
    }
}
