//! Explicit certificate enrollment. No private key is exported to the UI.
use crate::service;
use crate::{atomic_write, capture, os, read_bounded, Paths, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(not(windows))]
use std::path::{Path, PathBuf};
use std::{fs, process::Command};

#[cfg(windows)]
const USER_CONFIRMATION_SECONDS: u64 = 180;

fn fingerprint(pem: &[u8]) -> String {
    format!("{:x}", Sha256::digest(pem))
}
fn local_profile(text: &str) -> bool {
    let mut lines = text.lines().map(str::trim);
    lines
        .next()
        .and_then(|line| line.strip_prefix("subject=CN=DNSPersonnel Local CA "))
        .is_some_and(|id| id.len() == 24 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        && lines.eq([
            "X509v3 Basic Constraints: critical",
            "CA:TRUE, pathlen:0",
            "X509v3 Key Usage: critical",
            "Certificate Sign, CRL Sign",
            "X509v3 Name Constraints: critical",
            "Permitted:",
            "DNS:localhost",
            "IP:127.0.0.1/255.255.255.255",
            "IP:0:0:0:0:0:0:0:1/FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF",
        ])
}
fn validate_ca(paths: &Paths, file: &std::path::Path, pem: &[u8]) -> Result<()> {
    if !service::matches_local_ca(pem) {
        return Err("Certificate does not match the installed resolver".into());
    }
    let openssl = crate::tool(paths, "openssl");
    let canonical = capture(
        Command::new(&openssl).args(["x509", "-in"]).arg(file),
        paths,
        5,
    )?;
    if canonical.replace("\r\n", "\n") != String::from_utf8_lossy(pem).replace("\r\n", "\n") {
        return Err("Expected one local CA certificate".into());
    }
    let profile = capture(
        Command::new(&openssl)
            .args([
                "x509",
                "-noout",
                "-subject",
                "-nameopt",
                "RFC2253",
                "-ext",
                "basicConstraints,keyUsage,nameConstraints",
                "-in",
            ])
            .arg(file),
        paths,
        5,
    )?;
    if !local_profile(&profile) {
        return Err("Expected a localhost-only DNSPersonnel CA".into());
    }
    capture(
        Command::new(openssl)
            .args(["verify", "-check_ss_sig", "-trusted"])
            .arg(file)
            .arg(file),
        paths,
        5,
    )?;
    Ok(())
}
#[cfg(not(windows))]
const SYSTEM_CA_ANCHOR_PATHS: &[&str] = &[
    "/usr/local/share/ca-certificates/korben-dns-local.crt",
    "/etc/pki/trust/anchors/korben-dns-local.crt",
    "/etc/ca-certificates/trust-source/anchors/korben-dns-local.crt",
    "/etc/pki/ca-trust/source/anchors/korben-dns-local.crt",
];

#[cfg(not(windows))]
fn select_system_ca_folder(
    has_update_ca_certificates: bool,
    has_update_ca_trust: bool,
    has_suse_anchors: bool,
    has_arch_anchors: bool,
) -> Option<&'static Path> {
    if has_update_ca_certificates {
        if has_suse_anchors {
            Some(Path::new("/etc/pki/trust/anchors"))
        } else {
            Some(Path::new("/usr/local/share/ca-certificates"))
        }
    } else if has_update_ca_trust {
        if has_arch_anchors {
            Some(Path::new("/etc/ca-certificates/trust-source/anchors"))
        } else {
            Some(Path::new("/etc/pki/ca-trust/source/anchors"))
        }
    } else {
        None
    }
}

#[allow(clippy::needless_return)]
pub fn system(enable: bool) -> Result<Value> {
    if !os::privileged() {
        return Err(
            "Administrator authorization is required to change system certificate trust".into(),
        );
    }
    #[cfg(windows)]
    {
        let _ = enable;
        return Ok(json!({"system_trust":false,"scope":"current_user"}));
    }
    #[cfg(not(windows))]
    {
        let p = service::paths();
        let marker = p.state.join("system-trust.json");
        if !enable {
            if let Ok(data) = read_bounded(&marker, 4096) {
                let v: Value = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
                let path =
                    PathBuf::from(v["path"].as_str().ok_or("Trust enrollment path missing")?);
                if SYSTEM_CA_ANCHOR_PATHS
                    .iter()
                    .any(|allowed| path == Path::new(allowed))
                    && fs::read(&path)
                        .is_ok_and(|b| fingerprint(&b) == v["fingerprint"].as_str().unwrap_or(""))
                {
                    fs::remove_file(path).map_err(|e| e.to_string())?;
                    update_system(&p)?;
                }
                let _ = fs::remove_file(marker);
            }
            return Ok(json!({"trusted":false}));
        }
        let file = p.state.join("tls/ca.pem");
        let pem = read_bounded(&file, 65536)?;
        validate_ca(&p, &file, &pem)?;
        let folder = select_system_ca_folder(
            Path::new("/usr/sbin/update-ca-certificates").exists(),
            Path::new("/usr/bin/update-ca-trust").exists(),
            Path::new("/etc/pki/trust/anchors").is_dir(),
            Path::new("/etc/ca-certificates/trust-source/anchors").is_dir(),
        )
        .ok_or("System certificate installation is unavailable on this distribution")?;
        fs::create_dir_all(folder).map_err(|e| e.to_string())?;
        let path = folder.join("korben-dns-local.crt");
        atomic_write(&path, &pem)?;
        crate::set_mode(&path, 0o644)?;
        update_system(&p)?;
        atomic_write(
            &marker,
            &serde_json::to_vec(&json!({"path":path,"fingerprint":fingerprint(&pem)}))
                .map_err(|e| e.to_string())?,
        )?;
        Ok(json!({"trusted":true,"scope":"system"}))
    }
}
#[cfg(not(windows))]
fn update_system(p: &Paths) -> Result<()> {
    if Path::new("/usr/sbin/update-ca-certificates").exists() {
        capture(&mut Command::new("/usr/sbin/update-ca-certificates"), p, 30)?;
    } else {
        capture(
            Command::new("/usr/bin/update-ca-trust").arg("extract"),
            p,
            30,
        )?;
    }
    Ok(())
}
#[cfg(not(windows))]
fn nss_profiles() -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    for root in [
        home.join(".mozilla/firefox"),
        home.join("snap/firefox/common/.mozilla/firefox"),
        home.join(".var/app/org.mozilla.firefox/.mozilla/firefox"),
    ] {
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !entry.file_type().is_ok_and(|t| t.is_symlink())
                    && path.join("cert9.db").is_file()
                {
                    profiles.push(path);
                }
            }
        }
    }
    profiles.truncate(30);
    profiles
}
#[cfg(windows)]
fn remove_crl(cache: &Paths, crl: &std::path::Path) -> Result<()> {
    let output = capture(
        Command::new(crate::tool(cache, "openssl"))
            .args(["dgst", "-sha1", "-r"])
            .arg(crl),
        cache,
        5,
    )?;
    let thumb = output
        .split_whitespace()
        .next()
        .filter(|value| value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or("Invalid CRL fingerprint")?;
    capture(
        Command::new(os::windows::system_dir().join("certutil.exe")).args([
            "-user",
            "-delstore",
            "CA",
            thumb,
        ]),
        cache,
        15,
    )?;
    Ok(())
}
pub fn user(cache: &Paths, pem: &str, enable: bool) -> Result<Value> {
    if pem.len() > 65536 || !pem.starts_with("-----BEGIN CERTIFICATE-----") {
        return Err("Invalid local certificate".into());
    }
    let marker = cache.state.join("trust.json");
    let file = cache.state.join("local-ca.pem");
    atomic_write(&file, pem.as_bytes())?;
    if enable {
        validate_ca(cache, &file, pem.as_bytes())?;
    }
    let digest = fingerprint(pem.as_bytes());
    let nickname = format!("KORBEN DNS local {}", &digest[..16]);
    #[cfg(windows)]
    {
        let certutil = os::windows::system_dir().join("certutil.exe");
        let crl = cache.state.join("local-issuer.crl");
        if enable {
            let list = service::local_crl(pem.as_bytes())?;
            if let Some(bytes) = &list {
                atomic_write(&crl, bytes)?;
                capture(
                    Command::new(crate::tool(cache, "openssl"))
                        .args(["crl", "-inform", "DER", "-in"])
                        .arg(&crl)
                        .args(["-noout", "-verify", "-CAfile"])
                        .arg(&file),
                    cache,
                    5,
                )?;
                capture(
                    Command::new(&certutil)
                        .args(["-user", "-f", "-addstore", "CA"])
                        .arg(&crl),
                    cache,
                    15,
                )?;
            }
            if let Err(error) = capture(
                Command::new(&certutil)
                    .args(["-user", "-f", "-addstore", "Root"])
                    .arg(&file),
                cache,
                USER_CONFIRMATION_SECONDS,
            ) {
                if list.is_some() && !enrolled(cache, pem) {
                    remove_crl(cache, &crl)?;
                }
                return Err(error);
            }
        } else {
            // Windows certutil deletes by the certificate's SHA-1 thumbprint,
            // derived locally; never by a broad subject-name match.
            let text = capture(
                Command::new(crate::tool(cache, "openssl"))
                    .args(["x509", "-noout", "-fingerprint", "-sha1", "-in"])
                    .arg(&file),
                cache,
                5,
            )?;
            let thumb = text
                .split_once('=')
                .ok_or("Certificate fingerprint missing")?
                .1
                .trim()
                .replace(':', "");
            capture(
                Command::new(&certutil).args(["-user", "-delstore", "Root", &thumb]),
                cache,
                USER_CONFIRMATION_SECONDS,
            )?;
            if let Ok(Some(bytes)) = service::local_crl(pem.as_bytes()) {
                atomic_write(&crl, &bytes)?;
                remove_crl(cache, &crl)?;
                let _ = fs::remove_file(crl);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let profiles = nss_profiles();
        if !profiles.is_empty() && !Path::new("/usr/bin/certutil").exists() {
            return Err("Install the distribution package libnss3-tools (Debian/Ubuntu), nss-tools (Fedora), or mozilla-nss-tools (openSUSE) for Firefox certificate enrollment".into());
        }
        // Explicit action by the user; enroll only this app's constrained CA.
        for profile in profiles {
            let database = format!("sql:{}", profile.display());
            if let Ok(previous) = read_bounded(&marker, 4096)
                .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string()))
            {
                if let Some(old) = previous["nickname"].as_str() {
                    let _ = capture(
                        Command::new("/usr/bin/certutil").args(["-D", "-d", &database, "-n", old]),
                        cache,
                        5,
                    );
                }
            }
            if enable {
                capture(
                    Command::new("/usr/bin/certutil")
                        .args(["-A", "-d", &database, "-n", &nickname, "-t", "C,,", "-i"])
                        .arg(&file),
                    cache,
                    10,
                )?;
            } else {
                let _ = capture(
                    Command::new("/usr/bin/certutil")
                        .args(["-D", "-d", &database, "-n", &nickname]),
                    cache,
                    5,
                );
            }
        }
    }
    if enable {
        atomic_write(
            &marker,
            &serde_json::to_vec(&json!({"fingerprint":digest,"nickname":nickname}))
                .map_err(|e| e.to_string())?,
        )?;
    } else {
        let _ = fs::remove_file(marker);
    }
    Ok(json!({"trusted":enable,"browser_restart_required":enable}))
}
pub fn enrolled(cache: &Paths, pem: &str) -> bool {
    read_bounded(&cache.state.join("trust.json"), 4096)
        .ok()
        .and_then(|v| serde_json::from_slice::<Value>(&v).ok())
        .is_some_and(|v| v["fingerprint"].as_str() == Some(&fingerprint(pem.as_bytes())))
}

#[cfg(test)]
mod tests {
    #[test]
    fn requires_exact_local_ca_constraints() {
        let profile = "subject=CN=DNSPersonnel Local CA 0123456789abcdef01234567
X509v3 Basic Constraints: critical
    CA:TRUE, pathlen:0
X509v3 Key Usage: critical
    Certificate Sign, CRL Sign
X509v3 Name Constraints: critical
    Permitted:
      DNS:localhost
      IP:127.0.0.1/255.255.255.255
      IP:0:0:0:0:0:0:0:1/FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF";
        assert!(super::local_profile(&profile.replace('\n', "\r\n")));
        for invalid in [
            profile.replace("critical", ""),
            profile.replace("pathlen:0", "pathlen:1"),
            profile.replace("localhost", "localhost\nDNS:example.org"),
            profile.replace("255.255.255.255", "255.0.0.0"),
        ] {
            assert!(!super::local_profile(&invalid));
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn selects_system_ca_anchor_folder_per_linux_family() {
        use std::path::Path;
        assert_eq!(
            super::select_system_ca_folder(true, false, false, false),
            Some(Path::new("/usr/local/share/ca-certificates"))
        );
        assert_eq!(
            super::select_system_ca_folder(true, false, true, false),
            Some(Path::new("/etc/pki/trust/anchors"))
        );
        assert_eq!(
            super::select_system_ca_folder(false, true, false, false),
            Some(Path::new("/etc/pki/ca-trust/source/anchors"))
        );
        assert_eq!(
            super::select_system_ca_folder(false, true, false, true),
            Some(Path::new("/etc/ca-certificates/trust-source/anchors"))
        );
        assert_eq!(
            super::select_system_ca_folder(false, false, false, false),
            None
        );
    }
}
