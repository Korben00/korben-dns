//! macOS Authorization Services verification for high-impact configuration
//! changes (custom/official HTTPS relay, encrypted fallback, LAN sharing).
//!
//! Even if a same-user process hijacked the GUI process, it cannot forge a
//! fresh user authorization for a non-shared, short-timeout right.

use crate::preferences::Preferences;
use crate::{Paths, Result};
use std::io::Write;
use std::process::{Command, Stdio};

pub const RIGHT_CONFIGURE: &str = "info.korben.dnspersonnel.configure";
pub const ERROR_REQUIRED: &str = "AUTHORIZATION_REQUIRED";

/// Returns whether changing preferences from `old` to `new` alters a
/// high-impact network setting requiring explicit user presence.
pub fn requires_authorization(old: &Preferences, new: &Preferences) -> bool {
    old.relay != new.relay
        || old.encrypted_fallback != new.encrypted_fallback
        || old.encrypted_fallback_always != new.encrypted_fallback_always
        || old.share_lan != new.share_lan
}

/// Non-shared custom right requiring session-owner or admin authentication with
/// a short 30-second timeout (Apple's built-in rule uses an unbounded timeout).
pub fn rule_plist() -> &'static str {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>allow-root</key>
	<false/>
	<key>authenticate-user</key>
	<true/>
	<key>class</key>
	<string>user</string>
	<key>comment</key>
	<string>Confirm sensitive KORBEN DNS network changes.</string>
	<key>group</key>
	<string>admin</string>
	<key>session-owner</key>
	<true/>
	<key>shared</key>
	<false/>
	<key>timeout</key>
	<integer>30</integer>
	<key>tries</key>
	<integer>3</integer>
</dict>
</plist>
"#
}

fn wait_bounded(child: &mut std::process::Child, timeout_secs: u64) -> Result<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Ok(status);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Délai dépassé pour security authorizationdb.".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

/// Registers the custom non-shared right in macOS's authorization database.
/// Called as root during `service::install`.
pub fn install_right(_paths: &Paths) -> Result<()> {
    let mut child = Command::new("/usr/bin/security")
        .args(["authorizationdb", "write", RIGHT_CONFIGURE])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("security authorizationdb introuvable : {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(rule_plist().as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let status = wait_bounded(&mut child, 10)?;
    if !status.success() {
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            use std::io::Read;
            let _ = pipe.read_to_string(&mut stderr);
        }
        return Err(format!(
            "Impossible d’enregistrer le droit d’autorisation macOS : {}",
            stderr.trim()
        ));
    }
    Ok(())
}

/// Removes the custom right during `uninstall-service-root`.
pub fn remove_right(_paths: &Paths) -> Result<()> {
    if let Ok(mut child) = Command::new("/usr/bin/security")
        .args(["authorizationdb", "remove", RIGHT_CONFIGURE])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        let _ = wait_bounded(&mut child, 10);
    }
    Ok(())
}

/// Decodes a 64-character hex-encoded 32-byte `AuthorizationExternalForm`.
pub fn decode_external_form(hex: &str) -> Result<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(ERROR_REQUIRED.into());
    }
    let mut out = [0u8; 32];
    for (index, chunk) in bytes.chunks_exact(2).enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| ERROR_REQUIRED.to_owned())?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| ERROR_REQUIRED.to_owned())?;
        out[index] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
pub fn verify_external_form(form: &[u8; 32], right: &str) -> Result<()> {
    use std::ffi::CString;
    use std::ptr::{null, null_mut};

    type AuthorizationRef = *const libc::c_void;
    const K_AUTHORIZATION_FLAG_EXTEND_RIGHTS: u32 = 1 << 1;
    const K_AUTHORIZATION_FLAG_DESTROY_RIGHTS: u32 = 1 << 3;

    #[repr(C)]
    struct AuthorizationItem {
        name: *const libc::c_char,
        value_length: usize,
        value: *mut libc::c_void,
        flags: u32,
    }

    #[repr(C)]
    struct AuthorizationItemSet {
        count: u32,
        items: *mut AuthorizationItem,
    }

    #[repr(C)]
    struct AuthorizationExternalForm {
        bytes: [u8; 32],
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn AuthorizationCreateFromExternalForm(
            ext_form: *const AuthorizationExternalForm,
            authorization: *mut AuthorizationRef,
        ) -> i32;
        fn AuthorizationCopyRights(
            authorization: AuthorizationRef,
            rights: *const AuthorizationItemSet,
            environment: *const AuthorizationItemSet,
            flags: u32,
            authorized_rights: *mut *mut AuthorizationItemSet,
        ) -> i32;
        fn AuthorizationFree(authorization: AuthorizationRef, flags: u32) -> i32;
    }

    let c_right = CString::new(right).map_err(|_| ERROR_REQUIRED.to_owned())?;
    let ext = AuthorizationExternalForm { bytes: *form };
    let mut auth: AuthorizationRef = null();
    let status = unsafe { AuthorizationCreateFromExternalForm(&ext, &mut auth) };
    if status != 0 || auth.is_null() {
        return Err(ERROR_REQUIRED.into());
    }
    let mut item = AuthorizationItem {
        name: c_right.as_ptr(),
        value_length: 0,
        value: null_mut(),
        flags: 0,
    };
    let set = AuthorizationItemSet {
        count: 1,
        items: &mut item,
    };
    // Explicitly no interaction flag: the daemon verifies an already-granted
    // user authorization and never displays a dialog itself.
    let copy_status = unsafe {
        AuthorizationCopyRights(
            auth,
            &set,
            null(),
            K_AUTHORIZATION_FLAG_EXTEND_RIGHTS,
            null_mut(),
        )
    };
    // Destroy the right server-side upon successful verification so even a
    // compromised GUI omitting `.destroyRights` cannot replay the form.
    let free_flags = if copy_status == 0 {
        K_AUTHORIZATION_FLAG_DESTROY_RIGHTS
    } else {
        0
    };
    unsafe {
        AuthorizationFree(auth, free_flags);
    }
    if copy_status != 0 {
        return Err(ERROR_REQUIRED.into());
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn verify_external_form(_form: &[u8; 32], _right: &str) -> Result<()> {
    Err(ERROR_REQUIRED.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_high_impact_network_changes_require_authorization() {
        let base = Preferences::default();

        // Low-impact / routine settings remain dialog-free.
        let mut routine = base.clone();
        routine.enabled = false;
        routine.manage_system_dns = false;
        routine.activity_until = 12345;
        routine.filtering.enabled = true;
        routine.filtering.block.push("example.com".into());
        routine.zones.push(crate::preferences::Zone {
            suffix: "home".into(),
            records: vec![],
        });
        assert!(!requires_authorization(&base, &routine));

        // share_lan
        let mut lan = base.clone();
        lan.share_lan = true;
        assert!(requires_authorization(&base, &lan));

        // encrypted_fallback
        let mut fallback = base.clone();
        fallback.encrypted_fallback = Some(crate::encrypted_fallback::presets().remove(0));
        assert!(requires_authorization(&base, &fallback));

        // encrypted_fallback_always
        let mut forced = fallback.clone();
        forced.encrypted_fallback_always = true;
        assert!(requires_authorization(&fallback, &forced));

        // relay
        let mut relay = base.clone();
        relay.relay = Some(crate::relay::Selection::Custom {
            url: "https://relay.example.net/dns-query".into(),
            bootstrap_ip: Some("198.51.100.10".parse().unwrap()),
        });
        assert!(requires_authorization(&base, &relay));
    }

    #[test]
    fn external_form_hex_decoder_is_strict() {
        let valid = "0123456789abcdef".repeat(4);
        let decoded = decode_external_form(&valid).unwrap();
        assert_eq!(decoded[0], 0x01);
        assert_eq!(decoded[7], 0xef);
        for bad in [
            "",
            "abcd",
            &"0".repeat(63),
            &"0".repeat(65),
            &format!("{}zz", "0".repeat(62)),
            &format!(" {}", "0".repeat(63)),
        ] {
            assert_eq!(decode_external_form(bad).unwrap_err(), ERROR_REQUIRED);
        }
    }

    #[test]
    fn bogus_external_form_is_rejected_by_security_framework() {
        assert_eq!(
            verify_external_form(&[0u8; 32], RIGHT_CONFIGURE).unwrap_err(),
            ERROR_REQUIRED
        );
        assert_eq!(
            verify_external_form(&[0x42u8; 32], RIGHT_CONFIGURE).unwrap_err(),
            ERROR_REQUIRED
        );
    }

    #[test]
    fn custom_authorization_rule_plist_is_valid_non_shared_and_short_timeout() {
        let plist = rule_plist();
        assert!(plist.contains("<key>shared</key>\n\t<false/>"));
        assert!(plist.contains("<key>timeout</key>\n\t<integer>30</integer>"));
        assert!(plist.contains("<key>allow-root</key>\n\t<false/>"));
        assert!(plist.contains("<key>session-owner</key>\n\t<true/>"));

        let mut child = Command::new("/usr/bin/plutil")
            .args(["-lint", "-s", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(plist.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
}
