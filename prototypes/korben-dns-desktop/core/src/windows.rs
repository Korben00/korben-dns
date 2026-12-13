use crate::{os, Result};
use std::{
    ffi::c_void,
    path::Path,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::Authorization::*,
    Security::*,
    System::{Services::*, Threading::*},
    UI::{Shell::*, WindowsAndMessaging::*},
};
pub fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}
pub fn machine_folder(data: bool) -> std::path::PathBuf {
    use std::os::windows::ffi::OsStringExt;
    unsafe {
        let id = if data {
            &FOLDERID_ProgramData
        } else {
            &FOLDERID_ProgramFiles
        };
        let mut text = std::ptr::null_mut();
        if SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut text) >= 0 && !text.is_null() {
            let mut n = 0;
            while *text.add(n) != 0 {
                n += 1;
            }
            let result = std::path::PathBuf::from(std::ffi::OsString::from_wide(
                std::slice::from_raw_parts(text, n),
            ));
            windows_sys::Win32::System::Com::CoTaskMemFree(text.cast());
            return result;
        }
    }
    std::path::PathBuf::from(if data {
        "C:\\ProgramData"
    } else {
        "C:\\Program Files"
    })
}
pub fn system_dir() -> std::path::PathBuf {
    use std::os::windows::ffi::OsStringExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buffer = vec![0u16; 32768];
    let n = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if n > 0 && n < buffer.len() {
        std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..n]))
    } else {
        "C:\\Windows\\System32".into()
    }
}
pub fn read_trusted_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_SHARE_READ,
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|error| error.to_string())?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err("Invalid service file".into());
    }
    unsafe {
        let mut owner = std::ptr::null_mut();
        let mut acl = std::ptr::null_mut();
        let mut descriptor = std::ptr::null_mut();
        if GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut acl,
            std::ptr::null_mut(),
            &mut descriptor,
        ) != 0
        {
            return Err("Cannot verify service file permissions".into());
        }
        let trusted = |sid: PSID| {
            !sid.is_null()
                && (IsWellKnownSid(sid, WinLocalSystemSid) != 0
                    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0)
        };
        let valid = trusted(owner)
            && !acl.is_null()
            && IsValidAcl(acl) != 0
            && (0..u32::from((*acl).AceCount)).all(|index| {
                let mut entry = std::ptr::null_mut();
                if GetAce(acl, index, &mut entry) == 0 || (*entry.cast::<ACE_HEADER>()).AceType != 0
                {
                    return false;
                }
                let ace = entry.cast::<ACCESS_ALLOWED_ACE>();
                (*ace).Mask & !FILE_GENERIC_READ == 0
                    || trusted(std::ptr::addr_of_mut!((*ace).SidStart).cast())
            });
        LocalFree(descriptor.cast());
        if !valid {
            return Err("Untrusted service file owner or ACL".into());
        }
    }
    let mut data = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|error| error.to_string())?;
    if data.len() as u64 > limit {
        return Err("Service file too large".into());
    }
    Ok(data)
}
pub fn publish_marker(path: &Path, data: &[u8]) -> Result<()> {
    let staged = crate::service::base().join("installation-public.tmp");
    crate::atomic_write(&staged, data)?;
    apply_acl(&staged, Some("(A;;FR;;;BU)"))?;
    std::fs::rename(staged, path).map_err(|error| error.to_string())
}
pub fn prepare_state_dir(path: &Path) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.is_dir() || meta.file_attributes() & 0x400 != 0 {
            return Err("Invalid service state directory".into());
        }
        unsafe {
            let mut owner = std::ptr::null_mut();
            let mut descriptor = std::ptr::null_mut();
            let code = GetNamedSecurityInfoW(
                wide(&path.to_string_lossy()).as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            );
            if code != 0 {
                return Err("Cannot verify service state ownership".into());
            }
            let mut text = std::ptr::null_mut();
            let ok = ConvertSidToStringSidW(owner, &mut text);
            let sid = if ok != 0 {
                let mut n = 0;
                while *text.add(n) != 0 {
                    n += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(text, n))
            } else {
                String::new()
            };
            if !text.is_null() {
                LocalFree(text.cast());
            }
            LocalFree(descriptor.cast());
            if sid != "S-1-5-18" && sid != "S-1-5-32-544" {
                return Err(
                    "The existing service folder is not owned by the system or administrators"
                        .into(),
                );
            }
        }
    } else {
        unsafe {
            let mut descriptor = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;RC;;;OW)").as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let ok = windows_sys::Win32::Storage::FileSystem::CreateDirectoryW(
                wide(&path.to_string_lossy()).as_ptr(),
                &attributes,
            );
            let error = std::io::Error::last_os_error();
            LocalFree(descriptor.cast());
            if ok == 0 {
                return Err(error.to_string());
            }
        }
    }
    protect_state(path)
}
/// System and administrators only, on the whole state tree.
pub fn protect_state(path: &Path) -> Result<()> {
    protect_tree(path, path, false)
}
pub fn owner() -> Result<String> {
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut needed = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        let mut buffer = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ) == 0
        {
            CloseHandle(token);
            return Err(std::io::Error::last_os_error().to_string());
        }
        let user = &*(buffer.as_ptr().cast::<TOKEN_USER>());
        let mut text = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            CloseHandle(token);
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut size = 0;
        while *text.add(size) != 0 {
            size += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, size));
        LocalFree(text.cast());
        CloseHandle(token);
        Ok(result)
    }
}
pub fn privileged() -> bool {
    admin_token(std::ptr::null_mut())
}
pub fn language() -> String {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetUserPreferredUILanguages(
            flags: u32,
            count: *mut u32,
            buffer: *mut u16,
            capacity: *mut u32,
        ) -> i32;
    }
    let mut count = 0;
    let mut capacity = 0;
    unsafe {
        GetUserPreferredUILanguages(8, &mut count, std::ptr::null_mut(), &mut capacity);
    }
    let mut buffer = vec![0u16; capacity as usize];
    if capacity > 0
        && unsafe { GetUserPreferredUILanguages(8, &mut count, buffer.as_mut_ptr(), &mut capacity) }
            != 0
    {
        let n = buffer.iter().position(|v| *v == 0).unwrap_or(0);
        String::from_utf16_lossy(&buffer[..n])
    } else {
        "en".into()
    }
}
fn quote(value: &str) -> String {
    // CommandLineToArgvW quoting, including backslashes before a quote/end.
    let mut out = String::from("\"");
    let mut slashes = 0;
    for ch in value.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        if ch == '"' {
            out.push_str(&"\\".repeat(slashes * 2 + 1));
            out.push('"');
        } else {
            out.push_str(&"\\".repeat(slashes));
            out.push(ch);
        }
        slashes = 0;
    }
    out.push_str(&"\\".repeat(slashes * 2));
    out.push('"');
    out
}
pub fn elevate(executable: &Path, arguments: &[String]) -> Result<()> {
    unsafe {
        let exe = wide(&executable.to_string_lossy());
        let verb = wide("runas");
        let arguments = wide(
            &arguments
                .iter()
                .map(|v| quote(v))
                .collect::<Vec<_>>()
                .join(" "),
        );
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of_val(&info) as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = exe.as_ptr();
        info.lpParameters = arguments.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            return Err("Installation authorization was declined or failed".into());
        }
        let wait = WaitForSingleObject(info.hProcess, 120000);
        let mut exit = 1;
        GetExitCodeProcess(info.hProcess, &mut exit);
        CloseHandle(info.hProcess);
        if wait == WAIT_OBJECT_0 && exit == 0 {
            Ok(())
        } else {
            Err("The installation did not complete successfully".into())
        }
    }
}
static STOP: AtomicBool = AtomicBool::new(false);
static mut STATUS_HANDLE: SERVICE_STATUS_HANDLE = std::ptr::null_mut();
unsafe fn report(state: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 30000,
    };
    SetServiceStatus(STATUS_HANDLE, &status);
}
unsafe extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    if code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN {
        STOP.store(true, Ordering::Relaxed);
        crate::runtime::request_shutdown();
        report(SERVICE_STOP_PENDING);
    }
    0
}
unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let name = wide("KorbenDNS");
    STATUS_HANDLE = RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), std::ptr::null());
    if STATUS_HANDLE.is_null() {
        return;
    }
    report(SERVICE_RUNNING);
    if let Err(error) = crate::service::run() {
        eprintln!("{error}");
        // A stop the service manager asked for is a stop, even when the
        // previous DNS settings could not be restored on the way out: the
        // failure is already in status.json and last-error.json for the
        // interface. Exiting without SERVICE_STOPPED here made the manager
        // count the stop as a crash (event 7031) and schedule its recovery
        // restart in the middle of an upgrade or an uninstallation (D19,
        // measured on an emulated x64 host where the restoration helper hit
        // its bound).
        if STOP.load(Ordering::Relaxed) {
            report(SERVICE_STOPPED);
            return;
        }
        std::process::exit(1);
    }
    report(SERVICE_STOPPED);
}
pub fn dispatch() -> Result<()> {
    unsafe {
        let mut name = wide("KorbenDNS");
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: std::ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    }
}
pub fn install_service(executable: &Path, owner: &str) -> Result<()> {
    let bin = format!("{} service", quote(&executable.to_string_lossy()));
    let sc = system_dir().join("sc.exe");
    let exists = service_state()?.is_some();
    if exists {
        stop_for_removal()?;
    }
    for args in [
        vec![
            if exists { "config" } else { "create" },
            "KorbenDNS",
            "binPath=",
            &bin,
            "start=",
            "demand",
            "DisplayName=",
            "KORBEN DNS",
        ],
        vec![
            "failure",
            "KorbenDNS",
            "reset=",
            "86400",
            "actions=",
            "restart/5000/restart/10000/restart/30000",
        ],
        vec!["failureflag", "KorbenDNS", "1"],
    ] {
        let mut command = Command::new(&sc);
        command.args(&args);
        os::hide_console(&mut command);
        let output = command.output().map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "Windows service configuration failed: {}",
                String::from_utf8_lossy(&output.stdout).trim()
            ));
        }
    }
    // The installation owner may start this fixed service without UAC. This
    // does not grant stop/configuration, executable replacement or admin rights.
    let sddl = format!("D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;LCRPRC;;;{owner})");
    let mut access = Command::new(&sc);
    access.args(["sdset", "KorbenDNS", &sddl]);
    os::hide_console(&mut access);
    if !access.output().map_err(|e| e.to_string())?.status.success() {
        return Err("Service start permission could not be set".into());
    }
    for _ in 0..30 {
        let mut start = Command::new(&sc);
        start.args(["start", "KorbenDNS"]);
        os::hide_console(&mut start);
        if start.output().map_err(|e| e.to_string())?.status.success() {
            return Ok(());
        }
        // The service manager's own recovery action may have restarted the
        // service meanwhile; the installed binary is then already running.
        if service_state()? == Some(SERVICE_RUNNING) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    Err("Windows could not start the DNS service".into())
}
fn removal_command(verb: &str) -> Result<Option<u32>> {
    let mut command = Command::new(system_dir().join("sc.exe"));
    command.args([verb, "KorbenDNS"]);
    os::hide_console(&mut command);
    command
        .output()
        .map(|output| output.status.code().map(|code| code as u32))
        .map_err(|error| error.to_string())
}
pub fn stop_for_removal() -> Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while std::time::Instant::now() < deadline {
        match service_state()? {
            None | Some(SERVICE_STOPPED) => return Ok(()),
            Some(SERVICE_STOP_PENDING | SERVICE_START_PENDING) => (),
            Some(_) => match removal_command("stop")? {
                Some(ERROR_SERVICE_DOES_NOT_EXIST | ERROR_SERVICE_NOT_ACTIVE) => return Ok(()),
                Some(0 | ERROR_SERVICE_CANNOT_ACCEPT_CTRL) => (),
                code => return Err(format!("Could not stop the DNS service: {code:?}")),
            },
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Err("Could not confirm DNS service shutdown".into())
}
pub fn delete_service() -> Result<()> {
    match removal_command("delete")? {
        Some(0 | ERROR_SERVICE_DOES_NOT_EXIST) => Ok(()),
        _ => Err("Could not delete the DNS service".into()),
    }
}
fn service_state() -> Result<Option<u32>> {
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let service = OpenServiceW(manager, wide("KorbenDNS").as_ptr(), SERVICE_QUERY_STATUS);
        let error = GetLastError();
        CloseServiceHandle(manager);
        if service.is_null() {
            return if error == ERROR_SERVICE_DOES_NOT_EXIST {
                Ok(None)
            } else {
                Err(std::io::Error::from_raw_os_error(error as i32).to_string())
            };
        }
        let mut status = SERVICE_STATUS::default();
        let result = if QueryServiceStatus(service, &mut status) == 0 {
            Err(std::io::Error::last_os_error().to_string())
        } else {
            Ok(Some(status.dwCurrentState))
        };
        CloseServiceHandle(service);
        result
    }
}
pub fn process_birth(pid: u32) -> Result<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut created: FILETIME = std::mem::zeroed();
        let mut exited: FILETIME = std::mem::zeroed();
        let mut kernel: FILETIME = std::mem::zeroed();
        let mut user: FILETIME = std::mem::zeroed();
        let ok = GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user);
        CloseHandle(handle);
        if ok == 0 {
            Err(std::io::Error::last_os_error().to_string())
        } else {
            Ok(format!(
                "{}:{}",
                created.dwHighDateTime, created.dwLowDateTime
            ))
        }
    }
}
pub fn terminate(pid: u32) {
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !handle.is_null() {
            TerminateProcess(handle, 1);
            CloseHandle(handle);
        }
    }
}
pub fn alive(pid: u32) -> bool {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut code = 0;
        let ok = GetExitCodeProcess(handle, &mut code) != 0 && code == STILL_ACTIVE as u32;
        CloseHandle(handle);
        ok
    }
}

// ---------------------------------------------------------------------------
// Resolver under NT AUTHORITY\LocalService
//
// The controller keeps LocalSystem because the DNS client settings, the
// firewall rules and the machine certificate store require an administrator.
// Unbound, the component that parses untrusted network data, does not: it is
// created below under LocalService with a minimal environment, and only the
// state files it has to read are opened to that account (see `publish_state`).
// ---------------------------------------------------------------------------
#[link(name = "advapi32")]
unsafe extern "system" {
    fn LogonUserW(
        user: *const u16,
        domain: *const u16,
        password: *const u16,
        logon_type: u32,
        provider: u32,
        token: *mut HANDLE,
    ) -> BOOL;
    fn CreateProcessAsUserW(
        token: HANDLE,
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const SECURITY_ATTRIBUTES,
        thread_attributes: *const SECURITY_ATTRIBUTES,
        inherit_handles: BOOL,
        creation_flags: u32,
        environment: *const c_void,
        current_directory: *const u16,
        startup: *const STARTUPINFOW,
        information: *mut PROCESS_INFORMATION,
    ) -> BOOL;
    fn DuplicateToken(token: HANDLE, level: i32, duplicate: *mut HANDLE) -> BOOL;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreatePipe(
        read: *mut HANDLE,
        write: *mut HANDLE,
        attributes: *const SECURITY_ATTRIBUTES,
        size: u32,
    ) -> BOOL;
    fn SetHandleInformation(handle: HANDLE, mask: u32, flags: u32) -> BOOL;
}
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        table: *mut c_void,
        size: *mut u32,
        order: BOOL,
        family: u32,
        class: i32,
        reserved: u32,
    ) -> u32;
}
use windows_sys::core::BOOL;
const LOGON32_LOGON_SERVICE: u32 = 5;
const LOGON32_PROVIDER_DEFAULT: u32 = 0;
const HANDLE_FLAG_INHERIT: u32 = 1;
const SECURITY_IDENTIFICATION: i32 = 1;

pub struct NativeProcess {
    pub pid: u32,
    handle: HANDLE,
    pub stderr: Option<std::fs::File>,
}
// The process handle is a kernel object usable from any thread.
unsafe impl Send for NativeProcess {}
impl NativeProcess {
    pub fn exited(&self) -> bool {
        unsafe {
            let mut code = 0;
            GetExitCodeProcess(self.handle, &mut code) == 0 || code != STILL_ACTIVE as u32
        }
    }
    pub fn kill(&mut self) {
        unsafe {
            TerminateProcess(self.handle, 1);
            WaitForSingleObject(self.handle, 5000);
        }
    }
}
impl Drop for NativeProcess {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}
/// Environment handed to the resolver: no inherited variable from the service
/// manager, a temp folder the account may write, and a private OpenSSL that
/// loads nothing from outside the installation.
pub fn engine_environment(paths: &crate::Paths) -> Vec<(String, String)> {
    let system = system_dir();
    let windows = system
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| "C:\\Windows".into());
    let text = |p: &Path| p.to_string_lossy().into_owned();
    let temp = text(&windows.join("ServiceProfiles\\LocalService\\AppData\\Local\\Temp"));
    vec![
        ("SystemRoot".into(), text(&windows)),
        ("WINDIR".into(), text(&windows)),
        ("PATH".into(), text(&system)),
        ("TEMP".into(), temp.clone()),
        ("TMP".into(), temp),
        ("OPENSSL_CONF".into(), "NUL".into()),
        ("OPENSSL_MODULES".into(), text(&paths.project.join("tools"))),
        ("OPENSSL_ENGINES".into(), text(&paths.project.join("tools"))),
    ]
}
pub fn spawn_as_local_service(
    program: &Path,
    arguments: &[String],
    directory: &Path,
    environment: &[(String, String)],
) -> Result<NativeProcess> {
    spawn_worker(program, arguments, directory, environment, None)
}

pub fn spawn_bridge(program: &Path, paths: &crate::Paths) -> Result<(NativeProcess, std::io::PipeWriter, std::io::PipeReader)> {
    use std::os::windows::io::AsRawHandle;
    let (input, writer) = std::io::pipe().map_err(|error| error.to_string())?;
    let (reader, output) = std::io::pipe().map_err(|error| error.to_string())?;
    let handles = (input.as_raw_handle(), output.as_raw_handle());
    for handle in [handles.0, handles.1] {
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
    }
    let child = spawn_worker(program, &[], &paths.project, &engine_environment(paths), Some(handles))?;
    Ok((child, writer, reader))
}

fn spawn_worker(
    program: &Path,
    arguments: &[String],
    directory: &Path,
    environment: &[(String, String)],
    bridge: Option<(HANDLE, HANDLE)>,
) -> Result<NativeProcess> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if LogonUserW(
            wide("LocalService").as_ptr(),
            wide("NT AUTHORITY").as_ptr(),
            std::ptr::null(),
            LOGON32_LOGON_SERVICE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        ) == 0
        {
            return Err(format!(
                "LocalService logon for the resolver failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let inheritable = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };
        let (mut read, mut write): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
        if CreatePipe(&mut read, &mut write, &inheritable, 0) == 0 {
            let error = std::io::Error::last_os_error();
            CloseHandle(token);
            return Err(format!("Resolver log pipe failed: {error}"));
        }
        if SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0) == 0 {
            let error = std::io::Error::last_os_error();
            CloseHandle(read);
            CloseHandle(write);
            CloseHandle(token);
            return Err(error.to_string());
        }
        let nul = CreateFileW(
            wide("NUL").as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &inheritable,
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        );
        let mut line = quote(&program.to_string_lossy());
        for argument in arguments {
            line.push(' ');
            line.push_str(&quote(argument));
        }
        let mut line = wide(&line);
        let mut sorted = environment.to_vec();
        sorted.sort();
        let mut block: Vec<u16> = Vec::new();
        for (key, value) in &sorted {
            block.extend(format!("{key}={value}").encode_utf16());
            block.push(0);
        }
        block.push(0);
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = nul;
        startup.hStdOutput = nul;
        startup.hStdError = write;
        if let Some((input, output)) = bridge {
            startup.hStdInput = input;
            startup.hStdOutput = output;
            startup.hStdError = nul;
        }
        let mut information: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessAsUserW(
            token,
            wide(&program.to_string_lossy()).as_ptr(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            block.as_ptr().cast(),
            wide(&directory.to_string_lossy()).as_ptr(),
            &startup,
            &mut information,
        );
        let error = std::io::Error::last_os_error();
        CloseHandle(write);
        if nul != INVALID_HANDLE_VALUE {
            CloseHandle(nul);
        }
        CloseHandle(token);
        if ok == 0 {
            CloseHandle(read);
            return Err(format!(
                "The resolver could not be started under LocalService: {error}"
            ));
        }
        CloseHandle(information.hThread);
        Ok(NativeProcess {
            pid: information.dwProcessId,
            handle: information.hProcess,
            stderr: Some(std::fs::File::from_raw_handle(read.cast())),
        })
    }
}
/// Base protection of the service state: system and administrators only.
const BASE_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;RC;;;OW)";
/// Additional access the resolver account needs on one entry of the state
/// tree: read on the files Unbound opens, traverse on their folders. The
/// control credentials of the controller (`control-tls/client.key`), the
/// IPC hints, preferences and status stay closed to it.
fn engine_access(root: &Path, path: &Path, directory: bool) -> Option<&'static str> {
    let relative = path.strip_prefix(root).ok()?;
    let parts: Vec<String> = relative
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    if directory {
        // Traverse everywhere on the path; listing only where the C runtime
        // stat() of a file (FindFirstFile) needs it, i.e. the folders holding
        // files the resolver opens. The state root keeps its names private.
        return match parts.as_slice() {
            [] | ["roots"] => Some("(A;;0x1200A0;;;LS)"),
            ["tls"] | ["control-tls"] | ["roots", _] | ["filters"] => Some("(A;;0x1200A1;;;LS)"),
            _ => None,
        };
    }
    match parts.as_slice() {
        ["unbound.conf"]
        | ["tls", "server.key"]
        | ["tls", "chain.pem"]
        | ["control-tls", "server.key"]
        | ["control-tls", "server.pem"]
        | ["control-tls", "client.pem"]
        | ["filters", "exceptions.zone"]
        | ["filters", "personal.zone"]
        | ["filters", "list-exceptions.zone"]
        | ["filters", "policy.zone"]
        | ["roots", _, "root.zone"] => Some("(A;;FR;;;LS)"),
        _ => None,
    }
}
fn apply_acl(path: &Path, extra: Option<&str>) -> Result<()> {
    unsafe {
        let sddl = wide(&format!("{BASE_SDDL}{}", extra.unwrap_or("")));
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error().to_string());
        }
        use std::os::windows::ffi::OsStrExt;
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let ok = SetFileSecurityW(
            name.as_ptr(),
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        );
        let error = std::io::Error::last_os_error();
        LocalFree(descriptor.cast());
        if ok == 0 {
            return Err(format!("Service state protection failed: {error}"));
        }
    }
    Ok(())
}
/// The IPC hint (`control-<SID>.json`) carries its own DACL, set by
/// `protect_control_file`: read for its owner, who runs the interface without
/// elevation. Rewriting it with the state's base DACL would lock that owner
/// out of the service at the first configuration publication.
fn control_hint(root: &Path, path: &Path) -> bool {
    path.parent() == Some(root)
        && path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .is_some_and(|n| n.starts_with("control-s-1-") && n.ends_with(".json"))
}
fn protect_tree(root: &Path, path: &Path, engine: bool) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    let meta = match std::fs::symlink_metadata(path) {
        // A verification copy or a purged generation the root refresh removed
        // meanwhile needs no protection.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        meta => meta.map_err(|e| e.to_string())?,
    };
    if meta.file_attributes() & 0x400 != 0 || !(meta.is_file() || meta.is_dir()) {
        return Err("Reparse point or special file in protected service state".into());
    }
    if meta.is_file() && control_hint(root, path) {
        return Ok(());
    }
    // Replace the complete DACL and owner. Merely removing inherited entries
    // would retain explicit permissions on a pre-existing ProgramData folder.
    let extra = if engine {
        engine_access(root, path, meta.is_dir())
    } else {
        None
    };
    apply_acl(path, extra)?;
    if meta.is_dir() {
        for item in std::fs::read_dir(path).map_err(|e| e.to_string())? {
            protect_tree(root, &item.map_err(|e| e.to_string())?.path(), engine)?;
        }
    }
    Ok(())
}
/// Opens to the resolver account exactly the files it reads; everything else
/// in the state tree stays system/administrators only.
pub fn publish_state(state: &Path) -> Result<()> {
    protect_tree(state, state, true)
}
/// Identity of a loopback TCP peer: the account owning the connecting socket
/// and whether its token is an administrator one. Resolved from the kernel
/// connection table before any byte of the request is read.
#[repr(C)]
struct TcpRow {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    pid: u32,
}
fn owning_pid(local: std::net::SocketAddr, peer: std::net::SocketAddr) -> Option<u32> {
    let (std::net::SocketAddr::V4(local), std::net::SocketAddr::V4(peer)) = (local, peer) else {
        return None;
    };
    // Addresses are stored in network byte order, ports in the low 16 bits.
    let want_local = u32::from_ne_bytes(peer.ip().octets());
    let want_remote = u32::from_ne_bytes(local.ip().octets());
    unsafe {
        let mut size = 0u32;
        GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, 2, 5, 0);
        let mut buffer = vec![0u8; size as usize + 8192];
        let mut capacity = buffer.len() as u32;
        if GetExtendedTcpTable(buffer.as_mut_ptr().cast(), &mut capacity, 0, 2, 5, 0) != 0 {
            return None;
        }
        let count = u32::from_ne_bytes(buffer[..4].try_into().ok()?) as usize;
        if 4 + count * std::mem::size_of::<TcpRow>() > buffer.len() {
            return None;
        }
        let rows = buffer.as_ptr().add(4).cast::<TcpRow>();
        (0..count)
            .map(|i| std::ptr::read_unaligned(rows.add(i)))
            .find_map(|row| {
                (row.state == 5
                    && row.local_addr == want_local
                    && u16::from_be(row.local_port as u16) == peer.port()
                    && row.remote_addr == want_remote
                    && u16::from_be(row.remote_port as u16) == local.port())
                .then_some(row.pid)
            })
    }
}
fn token_user(token: HANDLE) -> Result<String> {
    unsafe {
        let mut needed = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        let mut buffer = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ) == 0
        {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let user = &*(buffer.as_ptr().cast::<TOKEN_USER>());
        let mut text = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut size = 0;
        while *text.add(size) != 0 {
            size += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, size));
        LocalFree(text.cast());
        Ok(result)
    }
}
fn admin_token(token: HANDLE) -> bool {
    unsafe {
        let mut admin = std::ptr::null_mut();
        let authority = SID_IDENTIFIER_AUTHORITY {
            Value: [0, 0, 0, 0, 0, 5],
        };
        let mut member = 0;
        if AllocateAndInitializeSid(&authority, 2, 32, 544, 0, 0, 0, 0, 0, 0, &mut admin) == 0 {
            return false;
        }
        CheckTokenMembership(token, admin, &mut member);
        FreeSid(admin);
        member != 0
    }
}
fn process_identity(pid: u32) -> Option<(String, bool)> {
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let identity = handle_identity(process);
        CloseHandle(process);
        identity
    }
}
fn handle_identity(process: HANDLE) -> Option<(String, bool)> {
    unsafe {
        let mut token = std::ptr::null_mut();
        let opened = OpenProcessToken(process, TOKEN_QUERY | TOKEN_DUPLICATE, &mut token);
        if opened == 0 {
            return None;
        }
        let user = token_user(token);
        // CheckTokenMembership needs an impersonation token.
        let mut duplicate = std::ptr::null_mut();
        let admin = DuplicateToken(token, SECURITY_IDENTIFICATION, &mut duplicate) != 0 && {
            let member = admin_token(duplicate);
            CloseHandle(duplicate);
            member
        };
        CloseHandle(token);
        user.ok().map(|sid| (sid, admin))
    }
}
pub(crate) fn peer_process(
    stream: &std::net::TcpStream,
) -> Option<(u32, String, bool, std::path::PathBuf)> {
    use std::os::windows::{
        ffi::OsStringExt,
        io::{FromRawHandle, OwnedHandle},
    };
    let local = stream.local_addr().ok()?;
    let remote = stream.peer_addr().ok()?;
    let pid = owning_pid(local, remote)?;
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let _handle = OwnedHandle::from_raw_handle(process);
        let (sid, admin) = handle_identity(process)?;
        let mut buffer = vec![0u16; 32768];
        let mut size = buffer.len() as u32;
        let mut status = 0;
        if QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size) == 0
            || owning_pid(local, remote)? != pid
            || GetExitCodeProcess(process, &mut status) == 0
            || status != STILL_ACTIVE as u32
        {
            return None;
        }
        let image = std::ffi::OsString::from_wide(&buffer[..size as usize]);
        let privileged = admin || sid == "S-1-5-18";
        Some((pid, sid, privileged, image.into()))
    }
}
pub fn process_owner(pid: u32) -> Option<String> {
    process_identity(pid).map(|(owner, _)| owner)
}
pub fn peer_allowed(local: std::net::SocketAddr, peer: std::net::SocketAddr, owner: &str) -> bool {
    let Some(pid) = owning_pid(local, peer) else {
        return false;
    };
    match process_identity(pid) {
        Some((sid, admin)) => sid == owner || sid == "S-1-5-18" || admin,
        None => false,
    }
}
