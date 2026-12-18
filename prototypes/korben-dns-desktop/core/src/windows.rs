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
pub const REGISTRY_MARKER_SUBKEY: &str = "SOFTWARE\\KORBEN DNS";
pub const REGISTRY_MARKER_VALUE: &str = "Installation";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryMarker {
    KeyAbsent,
    Present(Vec<u8>),
    Invalid(String),
}

pub fn read_registry_marker() -> RegistryMarker {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        KEY_WOW64_64KEY, RRF_RT_REG_SZ,
    };
    let subkey = wide(REGISTRY_MARKER_SUBKEY);
    let value_name = wide(REGISTRY_MARKER_VALUE);
    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        let open = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        );
        if open == ERROR_FILE_NOT_FOUND || open == ERROR_PATH_NOT_FOUND {
            return RegistryMarker::KeyAbsent;
        }
        if open != ERROR_SUCCESS || hkey.is_null() {
            return RegistryMarker::Invalid(format!(
                "Cannot open installation registry key (error {open})"
            ));
        }
        let mut bytes: u32 = 0;
        let query_len = RegGetValueW(
            hkey,
            std::ptr::null(),
            value_name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut bytes,
        );
        if query_len != ERROR_SUCCESS || bytes == 0 || bytes > 8194 || bytes % 2 != 0 {
            RegCloseKey(hkey);
            return RegistryMarker::Invalid(format!(
                "Invalid installation registry marker (error {query_len})"
            ));
        }
        let mut buffer = vec![0u16; (bytes as usize) / 2];
        let mut capacity = bytes;
        let read = RegGetValueW(
            hkey,
            std::ptr::null(),
            value_name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut capacity,
        );
        RegCloseKey(hkey);
        if read != ERROR_SUCCESS {
            return RegistryMarker::Invalid(format!(
                "Cannot read installation registry marker (error {read})"
            ));
        }
        let units = (capacity as usize / 2).min(buffer.len());
        let trimmed = buffer[..units]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(units);
        let text = String::from_utf16_lossy(&buffer[..trimmed]);
        let raw = text.into_bytes();
        if raw.len() > 4096 {
            return RegistryMarker::Invalid("Installation registry marker too large".into());
        }
        RegistryMarker::Present(raw)
    }
}

pub fn publish_marker(legacy_path: &Path, data: &[u8]) -> Result<()> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetKeySecurity, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_ALL_ACCESS, KEY_WOW64_64KEY, REG_OPENED_EXISTING_KEY, REG_OPTION_NON_VOLATILE, REG_SZ,
    };
    let text = std::str::from_utf8(data).map_err(|_| "Installation marker is not valid UTF-8")?;
    if let RegistryMarker::Present(existing) = read_registry_marker() {
        if existing == data {
            let _ = remove_trusted_legacy_marker(legacy_path);
            return Ok(());
        }
    }
    let subkey = wide(REGISTRY_MARKER_SUBKEY);
    let value_name = wide(REGISTRY_MARKER_VALUE);
    let value_wide = wide(text);
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(os::WINDOWS_REGISTRY_MARKER_SDDL).as_ptr(),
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
        let mut hkey: HKEY = std::ptr::null_mut();
        let mut disposition: u32 = 0;
        let created = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_ALL_ACCESS | KEY_WOW64_64KEY,
            &attributes,
            &mut hkey,
            &mut disposition,
        );
        if created != ERROR_SUCCESS || hkey.is_null() {
            LocalFree(descriptor.cast());
            return Err(format!("Cannot create installation registry key (error {created})"));
        }
        let sec_code = if disposition == REG_OPENED_EXISTING_KEY {
            RegSetKeySecurity(
                hkey,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor,
            )
        } else {
            ERROR_SUCCESS
        };
        LocalFree(descriptor.cast());
        if sec_code != ERROR_SUCCESS {
            RegCloseKey(hkey);
            return Err(format!(
                "Cannot secure installation registry key (error {sec_code})"
            ));
        }
        let written = RegSetValueExW(
            hkey,
            value_name.as_ptr(),
            0,
            REG_SZ,
            value_wide.as_ptr().cast::<u8>(),
            (value_wide.len() * 2) as u32,
        );
        RegCloseKey(hkey);
        if written != ERROR_SUCCESS {
            return Err(format!(
                "Cannot write installation registry marker (error {written})"
            ));
        }
    }
    let _ = remove_trusted_legacy_marker(legacy_path);
    Ok(())
}

pub fn remove_registry_marker() -> Result<()> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteKeyExW, RegDeleteTreeW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_ALL_ACCESS, KEY_WOW64_64KEY,
    };
    let subkey = wide(REGISTRY_MARKER_SUBKEY);
    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        let open = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_ALL_ACCESS | KEY_WOW64_64KEY,
            &mut hkey,
        );
        if open == ERROR_FILE_NOT_FOUND || open == ERROR_PATH_NOT_FOUND {
            return Ok(());
        }
        if open != ERROR_SUCCESS || hkey.is_null() {
            return Err(format!(
                "Cannot open installation registry key for removal (error {open})"
            ));
        }
        let _ = RegDeleteTreeW(hkey, std::ptr::null());
        RegCloseKey(hkey);
        let del = RegDeleteKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), KEY_WOW64_64KEY, 0);
        if del != ERROR_SUCCESS && del != ERROR_FILE_NOT_FOUND && del != ERROR_PATH_NOT_FOUND {
            return Err(format!(
                "Cannot remove installation registry key (error {del})"
            ));
        }
    }
    Ok(())
}

fn sid_is_admin_or_system(sid: PSID) -> bool {
    !sid.is_null()
        && unsafe {
            IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
        }
}

/// Removes the legacy ProgramData marker file by handle only if it is a
/// regular, non-reparse-point file owned by SYSTEM/Administrators with no
/// untrusted write/control ACE.
pub fn remove_trusted_legacy_marker(path: &Path) -> Result<()> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, FileDispositionInfo, GetFileInformationByHandleEx,
        SetFileInformationByHandle, DELETE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_INFO,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
    };
    let name = wide(&path.to_string_lossy());
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
            return Ok(());
        }
        return Err(std::io::Error::from_raw_os_error(err as i32).to_string());
    }
    let _owned = unsafe { OwnedHandle::from_raw_handle(handle) };
    unsafe {
        let mut tag: FILE_ATTRIBUTE_TAG_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            std::ptr::addr_of_mut!(tag).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        ) == 0
        {
            return Err("Cannot inspect legacy installation marker".into());
        }
        if (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
            || (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err("Untrusted legacy installation marker".into());
        }
        let mut owner = std::ptr::null_mut();
        let mut acl = std::ptr::null_mut();
        let mut descriptor = std::ptr::null_mut();
        if GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut acl,
            std::ptr::null_mut(),
            &mut descriptor,
        ) != 0
        {
            return Err("Cannot verify legacy marker permissions".into());
        }
        let valid = sid_is_admin_or_system(owner)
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
                    || sid_is_admin_or_system(std::ptr::addr_of_mut!((*ace).SidStart).cast())
            });
        LocalFree(descriptor.cast());
        if !valid {
            return Err("Untrusted legacy installation marker owner or ACL".into());
        }
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        if SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            std::ptr::addr_of!(disposition).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        ) == 0
        {
            return Err(std::io::Error::last_os_error().to_string());
        }
    }
    Ok(())
}

#[repr(C)]
struct TokenPrivileges2 {
    privilege_count: u32,
    privileges: [LUID_AND_ATTRIBUTES; 2],
}

/// Temporarily enables `SeBackupPrivilege` and `SeRestorePrivilege` strictly
/// around `CreateFileW` on the state root so deny ACEs such as
/// Isolates `SeBackupPrivilege` and `SeRestorePrivilege` to the calling thread
/// using `ImpersonateSelf` + `OpenThreadToken` so concurrent threads and child
/// processes never inherit elevated backup/restore privileges.
struct BackupRestorePrivilegeGuard {
    token: HANDLE,
    previous: TokenPrivileges2,
    impersonating: bool,
    adjusted: bool,
}

impl BackupRestorePrivilegeGuard {
    fn acquire() -> Option<Self> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::Security::{ImpersonateSelf, RevertToSelf, SecurityImpersonation};
        use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

        unsafe {
            if ImpersonateSelf(SecurityImpersonation) == 0 {
                return None;
            }
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenThreadToken(
                GetCurrentThread(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                1,
                &mut token,
            ) == 0
                || token.is_null()
            {
                let _ = RevertToSelf();
                return None;
            }
            let mut backup_luid: LUID = std::mem::zeroed();
            let mut restore_luid: LUID = std::mem::zeroed();
            if LookupPrivilegeValueW(std::ptr::null(), SE_BACKUP_NAME, &mut backup_luid) == 0
                || LookupPrivilegeValueW(std::ptr::null(), SE_RESTORE_NAME, &mut restore_luid) == 0
            {
                CloseHandle(token);
                let _ = RevertToSelf();
                return None;
            }
            let new_state = TokenPrivileges2 {
                privilege_count: 2,
                privileges: [
                    LUID_AND_ATTRIBUTES {
                        Luid: backup_luid,
                        Attributes: SE_PRIVILEGE_ENABLED,
                    },
                    LUID_AND_ATTRIBUTES {
                        Luid: restore_luid,
                        Attributes: SE_PRIVILEGE_ENABLED,
                    },
                ],
            };
            let mut previous: TokenPrivileges2 = std::mem::zeroed();
            let mut return_len: u32 = 0;
            let ok = AdjustTokenPrivileges(
                token,
                0,
                std::ptr::addr_of!(new_state).cast::<TOKEN_PRIVILEGES>(),
                std::mem::size_of::<TokenPrivileges2>() as u32,
                std::ptr::addr_of_mut!(previous).cast::<TOKEN_PRIVILEGES>(),
                &mut return_len,
            );
            let err = GetLastError();
            if ok == 0 || err != ERROR_SUCCESS {
                if ok != 0 && previous.privilege_count > 0 {
                    AdjustTokenPrivileges(
                        token,
                        0,
                        std::ptr::addr_of!(previous).cast::<TOKEN_PRIVILEGES>(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    );
                }
                CloseHandle(token);
                let _ = RevertToSelf();
                return None;
            }
            Some(Self {
                token,
                previous,
                impersonating: true,
                adjusted: true,
            })
        }
    }
}

impl Drop for BackupRestorePrivilegeGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Security::RevertToSelf;
        unsafe {
            if self.adjusted && !self.token.is_null() {
                if self.previous.privilege_count > 0 {
                    AdjustTokenPrivileges(
                        self.token,
                        0,
                        std::ptr::addr_of!(self.previous).cast::<TOKEN_PRIVILEGES>(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    );
                }
                CloseHandle(self.token);
            }
            if self.impersonating {
                let _ = RevertToSelf();
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateDirTrust {
    Missing,
    Trusted,
    Untrusted(String),
    Blocked(String),
}

fn inspect_state_handle(handle: HANDLE) -> std::result::Result<(), &'static str> {
    use windows_sys::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    };
    unsafe {
        let mut tag: FILE_ATTRIBUTE_TAG_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            std::ptr::addr_of_mut!(tag).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        ) == 0
        {
            return Err("Cannot inspect service state directory attributes");
        }
        let is_dir = (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        let is_reparse_point = (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

        let mut owner = std::ptr::null_mut();
        let mut acl = std::ptr::null_mut();
        let mut descriptor = std::ptr::null_mut();
        if GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut acl,
            std::ptr::null_mut(),
            &mut descriptor,
        ) != 0
        {
            return Err("Cannot read service state directory security descriptor");
        }
        let mut control: u16 = 0;
        let mut revision: u32 = 0;
        let control_ok = GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) != 0;
        let dacl_protected = control_ok && (control & SE_DACL_PROTECTED) != 0;
        let owner_trusted = sid_is_admin_or_system(owner);
        let dacl_valid = !acl.is_null() && IsValidAcl(acl) != 0;
        let mut aces = Vec::new();
        if dacl_valid {
            for index in 0..u32::from((*acl).AceCount) {
                let mut entry = std::ptr::null_mut();
                if GetAce(acl, index, &mut entry) == 0 || entry.is_null() {
                    LocalFree(descriptor.cast());
                    return Err("Cannot read service state directory ACL entry");
                }
                let header = &*entry.cast::<ACE_HEADER>();
                if header.AceType == os::WINDOWS_ACCESS_ALLOWED_ACE_TYPE {
                    let ace = entry.cast::<ACCESS_ALLOWED_ACE>();
                    aces.push(os::WindowsAceSummary {
                        ace_type: header.AceType,
                        mask: (*ace).Mask,
                        trusted_sid: sid_is_admin_or_system(
                            std::ptr::addr_of_mut!((*ace).SidStart).cast(),
                        ),
                    });
                } else {
                    aces.push(os::WindowsAceSummary {
                        ace_type: header.AceType,
                        mask: 0,
                        trusted_sid: false,
                    });
                }
            }
        }
        LocalFree(descriptor.cast());
        os::evaluate_windows_state_dir(&os::WindowsStateDirDescriptor {
            is_dir,
            is_reparse_point,
            owner_trusted,
            dacl_protected,
            dacl_valid,
            aces: &aces,
        })
    }
}

fn open_state_handle(path: &Path, access: u32) -> std::result::Result<HANDLE, u32> {
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    let name = wide(&path.to_string_lossy());
    let try_open = || unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    // First attempt without touching token privileges; only enable thread-local
    // SeBackupPrivilege/SeRestorePrivilege when blocked by a deny ACE.
    let handle = try_open();
    if handle != INVALID_HANDLE_VALUE {
        return Ok(handle);
    }
    let first_error = unsafe { GetLastError() };
    if first_error != ERROR_ACCESS_DENIED {
        return Err(first_error);
    }
    let Some(_privileges) = BackupRestorePrivilegeGuard::acquire() else {
        return Err(first_error);
    };
    let retry_handle = try_open();
    if retry_handle == INVALID_HANDLE_VALUE {
        Err(unsafe { GetLastError() })
    } else {
        Ok(retry_handle)
    }
}

pub fn inspect_state_dir(path: &Path) -> StateDirTrust {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, READ_CONTROL};
    match open_state_handle(path, FILE_READ_ATTRIBUTES | READ_CONTROL) {
        Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => StateDirTrust::Missing,
        Err(code) => StateDirTrust::Blocked(format!("Cannot open service state directory (error {code})")),
        Ok(handle) => {
            let _owned = unsafe { OwnedHandle::from_raw_handle(handle) };
            match inspect_state_handle(handle) {
                Ok(()) => StateDirTrust::Trusted,
                Err(reason) => StateDirTrust::Untrusted(reason.to_owned()),
            }
        }
    }
}

pub fn verify_trusted_state_dir(path: &Path) -> Result<()> {
    match inspect_state_dir(path) {
        StateDirTrust::Trusted => Ok(()),
        StateDirTrust::Blocked(_) => Err(crate::STATE_ENTRY_BLOCKED.into()),
        StateDirTrust::Missing => Err("Service state directory is missing".into()),
        StateDirTrust::Untrusted(reason) => {
            eprintln!("Untrusted service state directory: {reason}");
            Err(crate::STATE_ENTRY_BLOCKED.into())
        }
    }
}

pub fn is_trusted_state_dir(path: &Path) -> bool {
    matches!(inspect_state_dir(path), StateDirTrust::Trusted)
}

fn untrusted_quarantine_name(base_name: &str, attempt: usize) -> String {
    use sha2::{Digest, Sha256};
    use std::sync::atomic::AtomicU64;
    use std::time::{SystemTime, UNIX_EPOCH};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(now.as_nanos().to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update((attempt as u64).to_le_bytes());
    hasher.update(COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let digest = hasher.finalize();
    let suffix: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("{base_name}.untrusted-{}-{suffix}", now.as_secs())
}

fn rename_handle_aside(handle: HANDLE, target_path: &Path) -> std::result::Result<(), u32> {
    use windows_sys::Win32::Storage::FileSystem::{
        FileRenameInfo, SetFileInformationByHandle, FILE_RENAME_INFO,
    };
    let name_units: Vec<u16> = target_path.to_string_lossy().encode_utf16().collect();
    let header_len = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let name_bytes = name_units.len() * 2;
    let total_len = header_len + name_bytes + 2;
    let word_count = total_len.div_ceil(std::mem::size_of::<u64>());
    let mut buffer = vec![0u64; word_count];
    unsafe {
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        (*info).Anonymous.ReplaceIfExists = false;
        (*info).RootDirectory = std::ptr::null_mut();
        (*info).FileNameLength = name_bytes as u32;
        let dest = buffer.as_mut_ptr().cast::<u8>().add(header_len).cast::<u16>();
        std::ptr::copy_nonoverlapping(name_units.as_ptr(), dest, name_units.len());
        *dest.add(name_units.len()) = 0;
        if SetFileInformationByHandle(
            handle,
            FileRenameInfo,
            buffer.as_ptr().cast(),
            total_len as u32,
        ) == 0
        {
            return Err(GetLastError());
        }
    }
    Ok(())
}

fn create_protected_state_dir(path: &Path) -> std::result::Result<(), u32> {
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(BASE_SDDL).as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(GetLastError());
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
        let err = GetLastError();
        LocalFree(descriptor.cast());
        if ok == 0 {
            Err(err)
        } else {
            Ok(())
        }
    }
}

/// Safely claims `%ProgramData%\KorbenDNS` on a single handle:
/// - If already trusted, hardens its tree and confirms trust.
/// - If untrusted (wrong owner, unprotected DACL, untrusted write/deny ACE,
///   reparse point or regular file), renames it aside on the same handle to
///   `KorbenDNS.untrusted-<timestamp>-<random>` without following reparse
///   points, creates a fresh protected directory, and hardens its tree.
/// - If locked by an active handle without `FILE_SHARE_DELETE` or caught in a
///   recreation race, returns `STATE_ENTRY_BLOCKED`.
pub fn claim_state_dir(path: &Path) -> Result<()> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_READ_ATTRIBUTES, READ_CONTROL};
    const MAX_CLAIM_ATTEMPTS: usize = 5;
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("KorbenDNS");

    for attempt in 0..MAX_CLAIM_ATTEMPTS {
        match open_state_handle(path, DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL) {
            Ok(handle) => {
                let owned = unsafe { OwnedHandle::from_raw_handle(handle) };
                if inspect_state_handle(handle).is_ok() {
                    drop(owned);
                    protect_state(path)?;
                    verify_trusted_state_dir(path)?;
                    return Ok(());
                }
                let quarantine = untrusted_quarantine_name(base_name, attempt);
                let quarantine_path = path
                    .parent()
                    .map(|p| p.join(&quarantine))
                    .unwrap_or_else(|| std::path::PathBuf::from(&quarantine));
                let renamed = rename_handle_aside(handle, &quarantine_path);
                drop(owned);
                match renamed {
                    Ok(()) => {}
                    Err(ERROR_ALREADY_EXISTS) => continue,
                    Err(_) => return Err(crate::STATE_ENTRY_BLOCKED.into()),
                }
            }
            Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => {}
            Err(ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED) => {
                return Err(crate::STATE_ENTRY_BLOCKED.into());
            }
            Err(code) => {
                return Err(std::io::Error::from_raw_os_error(code as i32).to_string());
            }
        }
        match create_protected_state_dir(path) {
            Ok(()) => {
                protect_state(path)?;
                verify_trusted_state_dir(path)?;
                return Ok(());
            }
            Err(ERROR_ALREADY_EXISTS) => continue,
            Err(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION) => {
                return Err(crate::STATE_ENTRY_BLOCKED.into());
            }
            Err(code) => {
                return Err(std::io::Error::from_raw_os_error(code as i32).to_string());
            }
        }
    }
    Err(crate::STATE_ENTRY_BLOCKED.into())
}

pub fn prepare_state_dir(path: &Path) -> Result<()> {
    claim_state_dir(path)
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
        } else if wait == WAIT_OBJECT_0 && exit == crate::STATE_ENTRY_BLOCKED_EXIT_CODE as u32 {
            Err(crate::STATE_ENTRY_BLOCKED.into())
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
pub fn service_installed() -> Result<bool> {
    service_state().map(|state| state.is_some())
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
    fn GetExtendedUdpTable(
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
#[repr(C)]
struct Tcp6Row {
    local_addr: [u8; 16],
    local_scope_id: u32,
    local_port: u32,
    remote_addr: [u8; 16],
    remote_scope_id: u32,
    remote_port: u32,
    state: u32,
    pid: u32,
}
#[repr(C)]
struct UdpRow {
    local_addr: u32,
    local_port: u32,
    pid: u32,
}
#[repr(C)]
struct Udp6Row {
    local_addr: [u8; 16],
    local_scope_id: u32,
    local_port: u32,
    pid: u32,
}

fn query_iphlp_table(mut fetch: impl FnMut(*mut c_void, *mut u32) -> u32) -> Option<Vec<u8>> {
    let mut size = 0u32;
    fetch(std::ptr::null_mut(), &mut size);
    if size == 0 {
        return None;
    }
    for _ in 0..4 {
        let mut buffer = vec![0u8; size as usize + 4096];
        let mut capacity = buffer.len() as u32;
        let code = fetch(buffer.as_mut_ptr().cast(), &mut capacity);
        if code == ERROR_SUCCESS {
            return Some(buffer);
        }
        if code != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        size = capacity;
    }
    None
}

pub fn dns_listener(port: u16, engine: u32, tcp: bool) -> Option<crate::startup_diagnostics::Listener> {
    use crate::startup_diagnostics::Listener;
    use std::mem::{offset_of, size_of};
    let (table, size, address, pid) = if tcp {
        (query_iphlp_table(|ptr, len| unsafe { GetExtendedTcpTable(ptr, len, 0, 2, 3, 0) })?,
         size_of::<TcpRow>(), offset_of!(TcpRow, local_addr), offset_of!(TcpRow, pid))
    } else {
        (query_iphlp_table(|ptr, len| unsafe { GetExtendedUdpTable(ptr, len, 0, 2, 1, 0) })?,
         size_of::<UdpRow>(), offset_of!(UdpRow, local_addr), offset_of!(UdpRow, pid))
    };
    let count = u32::from_ne_bytes(table.get(..4)?.try_into().ok()?) as usize;
    let rows = table.get(4..)?.get(..count.checked_mul(size)?)?;
    let mut listener = Listener::Missing;
    for row in rows.chunks_exact(size) {
        let ip = std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&row[address..address + 4]).ok()?);
        let local_port = u16::from_be_bytes([row[address + 4], row[address + 5]]);
        if !crate::wfp::conflicts_with_local_dns(ip.into(), local_port, port) { continue; }
        let owner = u32::from_ne_bytes(row[pid..pid + 4].try_into().ok()?);
        if !tcp
            && owner != engine
            && ip.is_unspecified()
            && is_ics_wildcard_udp(ip.into(), local_port, port, owner, process_image(owner).as_deref())
        {
            continue;
        }
        let current = if owner == engine { Listener::Engine } else { Listener::Other };
        if listener != Listener::Missing && listener != current { return Some(Listener::Mixed); }
        listener = current;
    }
    Some(listener)
}

fn process_image(pid: u32) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut buffer = vec![0u16; 32768];
        let mut size = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size);
        CloseHandle(process);
        if ok == 0 || size == 0 {
            return None;
        }
        Some(std::ffi::OsString::from_wide(&buffer[..size as usize]).into())
    }
}

fn image_matches(actual: Option<&Path>, expected: &Path) -> bool {
    let Some(actual) = actual else {
        return false;
    };
    let normalize = |p: &Path| {
        dunce::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .to_ascii_lowercase()
    };
    normalize(actual) == normalize(expected)
}

unsafe fn read_wide_z(ptr: *const u16, limit: usize) -> Option<String> {
    use std::os::windows::ffi::OsStringExt;
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < limit && *ptr.add(len) != 0 {
        len += 1;
    }
    if len == 0 {
        return None;
    }
    Some(
        std::ffi::OsString::from_wide(std::slice::from_raw_parts(ptr, len))
            .to_string_lossy()
            .into_owned(),
    )
}

/// Returns `(service_name, display_name)` for every active Win32 service hosted
/// by `pid`.
fn services_for_pid(pid: u32) -> Vec<(String, Option<String>)> {
    if pid == 0 {
        return Vec::new();
    }
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return Vec::new();
        }
        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut resume: u32 = 0;
        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            std::ptr::null_mut(),
            0,
            &mut needed,
            &mut count,
            &mut resume,
            std::ptr::null(),
        );
        if needed == 0 || needed > 4 * 1024 * 1024 {
            CloseServiceHandle(scm);
            return Vec::new();
        }
        let mut buf = vec![0u8; needed as usize + 4096];
        let mut returned: u32 = 0;
        let mut resume2: u32 = 0;
        let ok = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut needed,
            &mut returned,
            &mut resume2,
            std::ptr::null(),
        );
        let mut found = Vec::new();
        if ok != 0 && returned > 0 {
            let entries = buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
            for i in 0..returned as usize {
                let entry = std::ptr::read_unaligned(entries.add(i));
                if entry.ServiceStatusProcess.dwProcessId != pid {
                    continue;
                }
                let service_name = read_wide_z(entry.lpServiceName, 256).unwrap_or_default();
                let display_name = read_wide_z(entry.lpDisplayName, 256);
                if !service_name.is_empty() || display_name.is_some() {
                    found.push((service_name, display_name));
                }
            }
        }
        CloseServiceHandle(scm);
        found
    }
}

fn service_display_name(pid: u32) -> Option<String> {
    for (service_name, display_name) in services_for_pid(pid) {
        let candidate = display_name.as_deref().unwrap_or(service_name.as_str());
        if let Some(clean) = crate::os::sanitize_program_name(candidate) {
            return Some(clean);
        }
    }
    None
}

fn is_ics_wildcard_udp(
    addr: std::net::IpAddr,
    local_port: u16,
    target_port: u16,
    pid: u32,
    image: Option<&Path>,
) -> bool {
    if !addr.is_unspecified()
        || local_port != crate::wfp::DNS_PORT
        || target_port != crate::wfp::DNS_PORT
        || pid == 0
    {
        return false;
    }
    let owner_sid = process_owner(pid);
    let is_svchost = image_matches(image, &system_dir().join("svchost.exe"));
    let services = services_for_pid(pid);
    let service_names: Vec<&str> = services.iter().map(|(name, _)| name.as_str()).collect();
    crate::wfp::is_coexisting_ics_wildcard_udp(
        true,
        addr,
        local_port,
        target_port,
        owner_sid.as_deref(),
        is_svchost,
        &service_names,
    )
}

fn friendly_program_name(pid: u32, image: Option<&Path>) -> Option<String> {
    if let Some(service) = service_display_name(pid) {
        return Some(service);
    }
    let stem = image.and_then(|p| p.file_stem())?.to_string_lossy();
    crate::os::sanitize_program_name(&stem)
}

/// Looks up the friendly program or service name listening on a specific
/// address and port (such as `127.0.0.2:53` or `127.0.2.2:53`).
pub fn dns_program_on_address(target: std::net::IpAddr, port: u16) -> Option<String> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const UDP_TABLE_OWNER_PID: i32 = 1;
    const TCP_TABLE_OWNER_PID_LISTENER: i32 = 3;
    let target = target.to_canonical();
    let matches_target = |ip: IpAddr, local_port: u16| -> bool {
        local_port == port && (ip.to_canonical() == target || ip.is_unspecified())
    };
    let resolve = |pid: u32| -> Option<String> {
        let image = process_image(pid);
        friendly_program_name(pid, image.as_deref())
    };

    if let Some(buf) = query_iphlp_table(|ptr, len| unsafe {
        GetExtendedUdpTable(ptr, len, 0, AF_INET, UDP_TABLE_OWNER_PID, 0)
    }) {
        let count = u32::from_ne_bytes(buf[..4].try_into().unwrap_or([0; 4])) as usize;
        if 4 + count * std::mem::size_of::<UdpRow>() <= buf.len() {
            let rows = unsafe { buf.as_ptr().add(4).cast::<UdpRow>() };
            for i in 0..count {
                let row = unsafe { std::ptr::read_unaligned(rows.add(i)) };
                let ip = IpAddr::V4(Ipv4Addr::from(row.local_addr.to_ne_bytes()));
                let local_port = u16::from_be(row.local_port as u16);
                if matches_target(ip, local_port) {
                    if ip.is_unspecified()
                        && is_ics_wildcard_udp(ip, local_port, port, row.pid, process_image(row.pid).as_deref())
                    {
                        continue;
                    }
                    if let Some(name) = resolve(row.pid) {
                        return Some(name);
                    }
                }
            }
        }
    }
    if let Some(buf) = query_iphlp_table(|ptr, len| unsafe {
        GetExtendedTcpTable(ptr, len, 0, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0)
    }) {
        let count = u32::from_ne_bytes(buf[..4].try_into().unwrap_or([0; 4])) as usize;
        if 4 + count * std::mem::size_of::<TcpRow>() <= buf.len() {
            let rows = unsafe { buf.as_ptr().add(4).cast::<TcpRow>() };
            for i in 0..count {
                let row = unsafe { std::ptr::read_unaligned(rows.add(i)) };
                let ip = IpAddr::V4(Ipv4Addr::from(row.local_addr.to_ne_bytes()));
                let local_port = u16::from_be(row.local_port as u16);
                if matches_target(ip, local_port) {
                    if let Some(name) = resolve(row.pid) {
                        return Some(name);
                    }
                }
            }
        }
    }
    if let Some(buf) = query_iphlp_table(|ptr, len| unsafe {
        GetExtendedUdpTable(ptr, len, 0, AF_INET6, UDP_TABLE_OWNER_PID, 0)
    }) {
        let count = u32::from_ne_bytes(buf[..4].try_into().unwrap_or([0; 4])) as usize;
        if 4 + count * std::mem::size_of::<Udp6Row>() <= buf.len() {
            let rows = unsafe { buf.as_ptr().add(4).cast::<Udp6Row>() };
            for i in 0..count {
                let row = unsafe { std::ptr::read_unaligned(rows.add(i)) };
                let ip = IpAddr::V6(Ipv6Addr::from(row.local_addr));
                let local_port = u16::from_be(row.local_port as u16);
                if matches_target(ip, local_port) {
                    if ip.is_unspecified()
                        && is_ics_wildcard_udp(ip, local_port, port, row.pid, process_image(row.pid).as_deref())
                    {
                        continue;
                    }
                    if let Some(name) = resolve(row.pid) {
                        return Some(name);
                    }
                }
            }
        }
    }
    if let Some(buf) = query_iphlp_table(|ptr, len| unsafe {
        GetExtendedTcpTable(ptr, len, 0, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0)
    }) {
        let count = u32::from_ne_bytes(buf[..4].try_into().unwrap_or([0; 4])) as usize;
        if 4 + count * std::mem::size_of::<Tcp6Row>() <= buf.len() {
            let rows = unsafe { buf.as_ptr().add(4).cast::<Tcp6Row>() };
            for i in 0..count {
                let row = unsafe { std::ptr::read_unaligned(rows.add(i)) };
                let ip = IpAddr::V6(Ipv6Addr::from(row.local_addr));
                let local_port = u16::from_be(row.local_port as u16);
                if matches_target(ip, local_port) {
                    if let Some(name) = resolve(row.pid) {
                        return Some(name);
                    }
                }
            }
        }
    }
    None
}

/// Verifies that no foreign process occupies local port 53 (or `port`) on
/// UDP or TCP, IPv4 or IPv6, including wildcard listeners `0.0.0.0:53` and
/// `[::]:53` as well as `127.0.0.1:53`, `[::1]:53` and `[::ffff:127.0.0.1]:53`.
pub fn ensure_port_free(port: u16, expected_image: &Path) -> Result<()> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const UDP_TABLE_OWNER_PID: i32 = 1;
    const TCP_TABLE_OWNER_PID_LISTENER: i32 = 3;

    let report = |proto: &str, addr: IpAddr, pid: u32| -> Result<()> {
        let image = process_image(pid);
        // On local DNS port 53, only exempt the installed unbound.exe when it
        // runs under LocalService (S-1-5-19), preventing a standard user from
        // bypassing this check by launching unbound.exe with a hostile config.
        let owner_ok = port != crate::wfp::DNS_PORT
            || process_owner(pid).as_deref() == Some("S-1-5-19");
        if image_matches(image.as_deref(), expected_image) && owner_ok {
            return Ok(());
        }
        // Windows Internet Connection Sharing (SharedAccess / WSL2 / Hyper-V)
        // binds UDP 0.0.0.0:53 (or [::]:53) under LocalSystem in svchost.exe
        // without blocking Unbound's exact loopback bind on 127.0.0.1:53 / ::1:53.
        if proto == "UDP" && is_ics_wildcard_udp(addr, port, port, pid, image.as_deref()) {
            return Ok(());
        }
        let program_text = friendly_program_name(pid, image.as_deref())
            .or_else(|| image.as_ref().map(|p| p.display().to_string()))
            .unwrap_or_else(|| "unknown".into());
        Err(format!(
            "Port {port} is already occupied on {proto} {addr}:{port} by PID {pid} ({program_text})"
        ))
    };

    if let Some(buf) = query_iphlp_table(|ptr, len| unsafe {
        GetExtendedUdpTable(ptr, len, 0, AF_INET, UDP_TABLE_OWNER_PID, 0)
    }) {
        let count = u32::from_ne_bytes(buf[..4].try_into().unwrap_or([0; 4])) as usize;
        if 4 + count * std::mem::size_of::<UdpRow>() <= buf.len() {
            let rows = unsafe { buf.as_ptr().add(4).cast::<UdpRow>() };
            for i in 0..count {
                let row = unsafe { std::ptr::read_unaligned(rows.add(i)) };
                let ip = IpAddr::V4(Ipv4Addr::from(row.local_addr.to_ne_bytes()));
                let local_port = u16::from_be(row.local_port as u16);
                if crate::wfp::conflicts_with_local_dns(ip, local_port, port) {
                    report("UDP", ip, row.pid)?;
                }
            }
        }
    }

    if let Some(buf) = query_iphlp_table(|ptr, len| unsafe {
        GetExtendedUdpTable(ptr, len, 0, AF_INET6, UDP_TABLE_OWNER_PID, 0)
    }) {
        let count = u32::from_ne_bytes(buf[..4].try_into().unwrap_or([0; 4])) as usize;
        if 4 + count * std::mem::size_of::<Udp6Row>() <= buf.len() {
            let rows = unsafe { buf.as_ptr().add(4).cast::<Udp6Row>() };
            for i in 0..count {
                let row = unsafe { std::ptr::read_unaligned(rows.add(i)) };
                let ip = IpAddr::V6(Ipv6Addr::from(row.local_addr));
                let local_port = u16::from_be(row.local_port as u16);
                if crate::wfp::conflicts_with_local_dns(ip, local_port, port) {
                    report("UDP", ip, row.pid)?;
                }
            }
        }
    }

    if let Some(buf) = query_iphlp_table(|ptr, len| unsafe {
        GetExtendedTcpTable(ptr, len, 0, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0)
    }) {
        let count = u32::from_ne_bytes(buf[..4].try_into().unwrap_or([0; 4])) as usize;
        if 4 + count * std::mem::size_of::<TcpRow>() <= buf.len() {
            let rows = unsafe { buf.as_ptr().add(4).cast::<TcpRow>() };
            for i in 0..count {
                let row = unsafe { std::ptr::read_unaligned(rows.add(i)) };
                let ip = IpAddr::V4(Ipv4Addr::from(row.local_addr.to_ne_bytes()));
                let local_port = u16::from_be(row.local_port as u16);
                if crate::wfp::conflicts_with_local_dns(ip, local_port, port) {
                    report("TCP", ip, row.pid)?;
                }
            }
        }
    }

    if let Some(buf) = query_iphlp_table(|ptr, len| unsafe {
        GetExtendedTcpTable(ptr, len, 0, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0)
    }) {
        let count = u32::from_ne_bytes(buf[..4].try_into().unwrap_or([0; 4])) as usize;
        if 4 + count * std::mem::size_of::<Tcp6Row>() <= buf.len() {
            let rows = unsafe { buf.as_ptr().add(4).cast::<Tcp6Row>() };
            for i in 0..count {
                let row = unsafe { std::ptr::read_unaligned(rows.add(i)) };
                let ip = IpAddr::V6(Ipv6Addr::from(row.local_addr));
                let local_port = u16::from_be(row.local_port as u16);
                if crate::wfp::conflicts_with_local_dns(ip, local_port, port) {
                    report("TCP", ip, row.pid)?;
                }
            }
        }
    }

    Ok(())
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
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut token = std::ptr::null_mut();
        let owner = if OpenProcessToken(process, TOKEN_QUERY, &mut token) != 0 {
            let sid = token_user(token).ok();
            CloseHandle(token);
            sid
        } else {
            None
        };
        CloseHandle(process);
        owner
    }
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
