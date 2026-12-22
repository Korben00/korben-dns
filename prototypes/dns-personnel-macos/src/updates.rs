//! Opt-in signed update check against https://dns.korben.info/downloads/latest.json
//! and its detached Ed25519 signature (latest.json.sig).
//! Never runs automatically unless the user explicitly enables it, sends no
//! identifier or telemetry, refuses redirects, and fails closed if the Ed25519
//! signature does not verify against the pinned public key.
use crate::{Paths, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;

pub const LATEST_MANIFEST_URL: &str = "https://dns.korben.info/downloads/latest.json";
pub const LATEST_SIGNATURE_URL: &str = "https://dns.korben.info/downloads/latest.json.sig";
pub const UPDATE_PUBLIC_KEY_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA42qW1XVEsu4jQMzq6IL9DM7MyaiaMaqZLVJWzJWgpB8=
-----END PUBLIC KEY-----
";
const MAX_MANIFEST_BYTES: usize = 32 * 1024;
const SIGNATURE_BYTES: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub version: String,
    #[serde(default)]
    pub macos_build: Option<u32>,
    #[serde(default)]
    pub released_at: String,
    pub url: String,
    #[serde(default)]
    pub releases_url: String,
    #[serde(default)]
    pub notes_fr: Vec<String>,
    #[serde(default)]
    pub notes_en: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub available: bool,
    pub released_at: String,
    pub url: String,
    pub releases_url: String,
    pub notes_fr: Vec<String>,
    pub notes_en: Vec<String>,
    pub checked_at: u64,
}

fn parse_version(value: &str) -> Option<Vec<u32>> {
    let trimmed = value.trim().trim_start_matches('v');
    if trimmed.is_empty() || trimmed.len() > 32 {
        return None;
    }
    let parts: Option<Vec<u32>> = trimmed.split('.').map(|p| p.parse::<u32>().ok()).collect();
    let parts = parts?;
    (!parts.is_empty() && parts.len() <= 4).then_some(parts)
}

pub fn version_is_newer(current: &str, candidate: &str) -> bool {
    let (Some(mut a), Some(mut b)) = (parse_version(current), parse_version(candidate)) else {
        return false;
    };
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    b > a
}

fn safe_site_url(value: &str) -> bool {
    value == "https://dns.korben.info/"
        || (value.starts_with("https://dns.korben.info/")
            && value.len() <= 200
            && !value.chars().any(|c| c.is_control() || c.is_whitespace()))
}

fn curl_binary() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "/usr/bin/curl"
    }
    #[cfg(target_os = "windows")]
    {
        "curl.exe"
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        if Path::new("/usr/bin/curl").is_file() {
            "/usr/bin/curl"
        } else {
            "curl"
        }
    }
}

fn fetch_bounded(url: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let mut cmd = Command::new(curl_binary());
    cmd.args([
        "--fail",
        "--silent",
        "--show-error",
        "--max-time",
        "10",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--max-filesize",
        &max_bytes.to_string(),
        "--user-agent",
        "KORBEN-DNS",
        url,
    ]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().map_err(|e| format!("UPDATE_FETCH: {e}"))?;
    if !out.status.success() {
        return Err("UPDATE_UNAVAILABLE".into());
    }
    if out.stdout.is_empty() || out.stdout.len() > max_bytes {
        return Err("UPDATE_INVALID".into());
    }
    Ok(out.stdout)
}

fn verify_ed25519(openssl: &Path, pubkey_pem: &str, payload: &[u8], sig: &[u8]) -> Result<()> {
    if sig.len() != SIGNATURE_BYTES {
        return Err("UPDATE_SIGNATURE".into());
    }
    let dir = std::env::temp_dir().join(format!(
        "kdns-upd-{}-{}",
        std::process::id(),
        crate::now()
    ));
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let pub_path = dir.join("pub.pem");
    let data_path = dir.join("latest.json");
    let sig_path = dir.join("latest.json.sig");
    let res = (|| -> Result<()> {
        fs::write(&pub_path, pubkey_pem.as_bytes()).map_err(|e| e.to_string())?;
        fs::write(&data_path, payload).map_err(|e| e.to_string())?;
        fs::write(&sig_path, sig).map_err(|e| e.to_string())?;
        let mut cmd = Command::new(openssl);
        cmd.args([
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
        ])
        .arg(&pub_path)
        .arg("-rawin")
        .arg("-in")
        .arg(&data_path)
        .arg("-sigfile")
        .arg(&sig_path);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let out = cmd.output().map_err(|e| format!("UPDATE_VERIFY: {e}"))?;
        if !out.status.success() {
            return Err("UPDATE_SIGNATURE".into());
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&dir);
    res
}

pub fn parse_and_verify(
    openssl: &Path,
    pubkey_pem: &str,
    payload: &[u8],
    sig: &[u8],
    current_version: &str,
) -> Result<UpdateCheckResult> {
    verify_ed25519(openssl, pubkey_pem, payload, sig)?;
    let manifest: ReleaseManifest =
        serde_json::from_slice(payload).map_err(|_| "UPDATE_INVALID")?;
    if parse_version(&manifest.version).is_none() || !safe_site_url(&manifest.url) {
        return Err("UPDATE_INVALID".into());
    }
    let releases_url = if safe_site_url(&manifest.releases_url) {
        manifest.releases_url
    } else {
        manifest.url.clone()
    };
    let available = version_is_newer(current_version, &manifest.version);
    Ok(UpdateCheckResult {
        current_version: current_version.to_owned(),
        latest_version: manifest.version,
        available,
        released_at: manifest.released_at,
        url: manifest.url,
        releases_url,
        notes_fr: manifest.notes_fr.into_iter().take(8).collect(),
        notes_en: manifest.notes_en.into_iter().take(8).collect(),
        checked_at: crate::now(),
    })
}

pub fn check_now(paths: &Paths, current_version: &str) -> Result<UpdateCheckResult> {
    let payload = fetch_bounded(LATEST_MANIFEST_URL, MAX_MANIFEST_BYTES)?;
    let sig = fetch_bounded(LATEST_SIGNATURE_URL, SIGNATURE_BYTES + 16)?;
    let openssl = crate::tool(paths, "openssl");
    parse_and_verify(&openssl, UPDATE_PUBLIC_KEY_PEM, &payload, &sig, current_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions_numerically() {
        assert!(version_is_newer("0.8.34", "0.8.35"));
        assert!(version_is_newer("0.8.9", "0.8.10"));
        assert!(version_is_newer("0.8.34", "0.9.0"));
        assert!(!version_is_newer("0.8.34", "0.8.34"));
        assert!(!version_is_newer("0.8.35", "0.8.34"));
        assert!(!version_is_newer("0.8.34", "bad"));
    }

    #[test]
    fn verifies_signed_manifest_and_rejects_tampering() {
        let local_openssl = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".runtime/openssl/bin/openssl");
        let candidates = [
            local_openssl.as_path(),
            Path::new("/opt/homebrew/opt/openssl@3/bin/openssl"),
            Path::new("/usr/bin/openssl"),
        ];
        let Some(openssl) = candidates.into_iter().find(|p| p.is_file()) else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("kdns-upd-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let priv_path = dir.join("priv.pem");
        let pub_path = dir.join("pub.pem");
        let data_path = dir.join("latest.json");
        let sig_path = dir.join("latest.json.sig");

        assert!(Command::new(openssl)
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(&priv_path)
            .status()
            .unwrap()
            .success());
        assert!(Command::new(openssl)
            .args(["pkey", "-in"])
            .arg(&priv_path)
            .args(["-pubout", "-out"])
            .arg(&pub_path)
            .status()
            .unwrap()
            .success());
        let pub_pem = fs::read_to_string(&pub_path).unwrap();
        let payload = br#"{"version":"0.8.35","macos_build":53,"released_at":"2026-12-23","url":"https://dns.korben.info/","releases_url":"https://dns.korben.info/versions/","notes_fr":["Note FR"],"notes_en":["Note EN"]}"#;
        fs::write(&data_path, payload).unwrap();
        assert!(Command::new(openssl)
            .args(["pkeyutl", "-sign", "-inkey"])
            .arg(&priv_path)
            .args(["-rawin", "-in"])
            .arg(&data_path)
            .args(["-out"])
            .arg(&sig_path)
            .status()
            .unwrap()
            .success());
        let sig = fs::read(&sig_path).unwrap();

        let ok = parse_and_verify(openssl, &pub_pem, payload, &sig, "0.8.34").unwrap();
        assert!(ok.available);
        assert_eq!(ok.latest_version, "0.8.35");

        let mut tampered = payload.to_vec();
        tampered[15] = b'6';
        assert_eq!(
            parse_and_verify(openssl, &pub_pem, &tampered, &sig, "0.8.34").unwrap_err(),
            "UPDATE_SIGNATURE"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
