//! A resolver session belongs to a live UI process, never to a remembered PID.
use crate::Result;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
static SESSION: Mutex<Option<(u32, String)>> = Mutex::new(None);
static EXIT: AtomicBool = AtomicBool::new(false);

fn identity(pid: u32) -> Result<(String, String)> {
    if pid <= 1 || pid > i32::MAX as u32 || pid == std::process::id() {
        return Err("Invalid application process".into());
    }
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of_val(&info) as i32;
        if unsafe {
            libc::proc_pidinfo(
                pid as i32,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        } != size
            || info.pbi_status == 5
        {
            return Err("Application is no longer running".into());
        }
        Ok((
            info.pbi_uid.to_string(),
            format!("{}:{}", info.pbi_start_tvsec, info.pbi_start_tvusec),
        ))
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let path = format!("/proc/{pid}");
        let uid = std::fs::metadata(&path).map_err(|e| e.to_string())?.uid();
        let stat = std::fs::read_to_string(format!("{path}/stat")).map_err(|e| e.to_string())?;
        let fields: Vec<_> = stat
            .rsplit_once(')')
            .ok_or("Invalid process")?
            .1
            .split_whitespace()
            .collect();
        if fields.first() == Some(&"Z") {
            return Err("Application is no longer running".into());
        }
        Ok((
            uid.to_string(),
            fields.get(19).ok_or("Process birth missing")?.to_string(),
        ))
    }
    #[cfg(windows)]
    {
        // Windows retains a terminated process object while another process
        // still has a handle to it. A birth time and SID alone are not a live
        // session: explicitly check the exit state before trusting them.
        if !crate::os::windows::alive(pid) {
            return Err("Application is no longer running".into());
        }
        Ok((
            crate::os::windows::process_owner(pid).ok_or("Application owner unavailable")?,
            crate::os::windows::process_birth(pid)?,
        ))
    }
}
pub fn attach(pid: u32, owner: &str) -> Result<()> {
    let (uid, birth) = identity(pid)?;
    if uid != owner {
        return Err("Application belongs to another user".into());
    }
    if EXIT.load(Ordering::Acquire) {
        return Err("Application shutdown in progress".into());
    }
    let mut session = SESSION
        .lock()
        .map_err(|_| "Application session unavailable")?;
    if let Some((existing, expected)) = session.as_ref() {
        if *existing != pid && identity(*existing).is_ok_and(|(_, b)| b == *expected) {
            return Err("Another application session is active".into());
        }
    }
    *session = Some((pid, birth));
    Ok(())
}
pub fn attached() -> bool {
    SESSION.lock().is_ok_and(|s| s.is_some())
}
pub fn detach() {
    if let Ok(mut session) = SESSION.lock() {
        *session = None;
    }
}
pub fn alive() -> bool {
    SESSION.lock().is_ok_and(|s| {
        s.as_ref()
            .is_some_and(|(pid, birth)| identity(*pid).is_ok_and(|(_, current)| current == *birth))
    })
}
pub fn request_exit() {
    EXIT.store(true, Ordering::Release);
}
pub fn exiting() -> bool {
    EXIT.load(Ordering::Acquire)
}
#[cfg(test)]
pub fn reset_for_test() {
    EXIT.store(false, Ordering::Release);
    detach();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_dead_or_unrelated_process_cannot_own_the_resolver_session() {
        assert!(identity(0).is_err());
        assert!(identity(std::process::id()).is_err());
        let mut child = std::process::Command::new(if cfg!(windows) { "ping" } else { "sleep" })
            .args(if cfg!(windows) {
                vec!["-n", "10", "127.0.0.1"]
            } else {
                vec!["10"]
            })
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let (owner, birth) = identity(pid).unwrap();
        assert!(attach(pid, "not-the-owner").is_err());
        assert_ne!(owner, "not-the-owner");
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(identity(pid).is_err());
        assert!(!birth.is_empty());
    }
}
