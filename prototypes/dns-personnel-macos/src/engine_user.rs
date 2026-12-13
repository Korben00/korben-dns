use crate::{capture, service, Paths, Result};
use std::ffi::CStr;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;
use std::process::Command;

pub const NAME: &str = "_korbendns";
const INVALID: &str = "Compte système KORBEN DNS non conforme. Réparez l’installation.";

pub fn identity() -> Result<u32> {
    let mut buffer = [0u8; 16384];
    unsafe {
        let mut record = std::mem::zeroed();
        let mut found = std::ptr::null_mut();
        if libc::getpwnam_r(
            c"_korbendns".as_ptr(),
            &mut record,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut found,
        ) != 0
            || found.is_null()
            || !(400..500).contains(&record.pw_uid)
            || record.pw_uid != record.pw_gid
            || CStr::from_ptr(record.pw_shell) != c"/usr/bin/false"
            || CStr::from_ptr(record.pw_dir) != c"/var/empty"
        {
            return Err(INVALID.into());
        }
        let mut group = std::mem::zeroed();
        let mut result = std::ptr::null_mut();
        if libc::getgrgid_r(
            record.pw_gid,
            &mut group,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        ) != 0
            || result.is_null()
            || CStr::from_ptr(group.gr_name) != c"_korbendns"
            || (!group.gr_mem.is_null() && !(*group.gr_mem).is_null())
        {
            return Err(INVALID.into());
        }
        Ok(record.pw_uid)
    }
}

fn provision(paths: &Paths) -> Result<u32> {
    let directory =
        |args: &[&str]| capture(Command::new("/usr/bin/dscl").arg(".").args(args), paths, 10);
    let users = directory(&["-list", "/Users", "UniqueID"])?;
    let groups = directory(&["-list", "/Groups", "PrimaryGroupID"])?;
    if users
        .lines()
        .chain(groups.lines())
        .any(|line| line.split_whitespace().next() == Some(NAME))
    {
        return identity();
    }
    let number = (400..500)
        .rev()
        .find(|&id| unsafe { libc::getpwuid(id).is_null() && libc::getgrgid(id).is_null() })
        .ok_or(INVALID)?
        .to_string();
    let user = "/Users/_korbendns";
    let group = "/Groups/_korbendns";
    directory(&["-create", group])?;
    let mut created_user = false;
    let result = (|| {
        directory(&["-create", group, "PrimaryGroupID", &number])?;
        directory(&["-create", user])?;
        created_user = true;
        for (attribute, value) in [
            ("UserShell", "/usr/bin/false"),
            ("NFSHomeDirectory", "/var/empty"),
            ("IsHidden", "1"),
            ("Password", "*"),
            ("PrimaryGroupID", &number),
            ("UniqueID", &number),
        ] {
            directory(&["-create", user, attribute, value])?;
        }
        identity()
    })();
    if result.is_err() {
        if created_user {
            let _ = directory(&["-delete", user]);
        }
        let _ = directory(&["-delete", group]);
    }
    result
}

pub fn prepare(paths: &Paths) -> Result<u32> {
    if !service::is_system(paths) || unsafe { libc::geteuid() } != 0 {
        return Err(INVALID.into());
    }
    let control = paths.state.join("control");
    match fs::DirBuilder::new().mode(0o700).create(&control) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.to_string()),
    }
    check_control(paths)?;
    provision(paths)
}

fn check_control(paths: &Paths) -> Result<()> {
    let metadata =
        fs::symlink_metadata(paths.state.join("control")).map_err(|error| error.to_string())?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o777 != 0o700 {
        return Err("Dossier de contrôle Unbound non protégé.".into());
    }
    Ok(())
}

pub fn protect_key(paths: &Paths, gid: u32) -> Result<()> {
    let key = paths.state.join("tls/server.key");
    if !fs::symlink_metadata(&key)
        .map_err(|error| error.to_string())?
        .is_file()
    {
        return Err(INVALID.into());
    }
    crate::atomic_write(&key, &crate::read_bounded(&key, 16384)?)?;
    service::chown(&key, 0, gid)?;
    service::mode(&key, 0o640)?;
    verify(paths)
}

/// Earlier versions published the configuration and the filtering policies
/// to every local account, and they remain while the service is paused.
/// Restricted in place, a link made to one of them reads nothing more.
pub fn protect_generated(paths: &Paths) -> Result<()> {
    let folder = paths.state.join("filters");
    let generated = [
        folder.clone(),
        paths.config(),
        paths.state.join("unbound-check.conf"),
    ]
    .into_iter()
    .chain(
        crate::filtering::ZONE_FILES
            .iter()
            .map(|(_, file)| folder.join(file)),
    );
    for path in generated {
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => crate::protect_for_engine(paths, &path)?,
        }
    }
    // An interrupted write leaves its temporary file behind. Earlier versions
    // gave it its final mode before the data: public for the configuration.
    let configuration = |stem: &str| matches!(stem, "unbound" | "unbound-check");
    remove_leftovers(&paths.state, configuration)?;
    remove_leftovers(&folder, |_| true)
}

/// The stem of `<stem>.new-<pid>-<sequence>`, the temporary name under which
/// `replace()` writes `<stem>.<extension>`.
fn temporary_stem(name: &std::ffi::OsStr) -> Option<&str> {
    let (stem, suffix) = name.to_str()?.rsplit_once(".new-")?;
    let (pid, sequence) = suffix.split_once('-')?;
    let number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    (number(pid) && number(sequence)).then_some(stem)
}

/// Removes the temporary files of `folder` whose stem is `ours`, each made
/// private first: a link made to one reads nothing more either. Only the
/// controller writes there: a link or a special file is refused, never followed.
fn remove_leftovers(folder: &Path, ours: impl Fn(&str) -> bool) -> Result<()> {
    let refused = |path: &Path| format!("Lien ou fichier spécial interdit : {}", path.display());
    match fs::symlink_metadata(folder) {
        Ok(metadata) if metadata.is_dir() => (),
        Ok(_) => return Err(refused(folder)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
    }
    for entry in fs::read_dir(folder).map_err(|error| error.to_string())? {
        let path = entry.map_err(|error| error.to_string())?.path();
        if !path.file_name().and_then(temporary_stem).is_some_and(&ours) {
            continue;
        }
        if !fs::symlink_metadata(&path)
            .map_err(|error| error.to_string())?
            .is_file()
        {
            return Err(refused(&path));
        }
        service::mode(&path, 0o600)?;
        fs::remove_file(&path).map_err(|error| error.to_string())?;
    }
    Ok(())
}

pub fn verify(paths: &Paths) -> Result<()> {
    check_control(paths)?;
    let gid = identity()?;
    let key = fs::symlink_metadata(paths.state.join("tls/server.key"))
        .map_err(|error| error.to_string())?;
    if !key.is_file() || key.uid() != 0 || key.gid() != gid || key.mode() & 0o777 != 0o640 {
        return Err("Clé DoH locale non protégée.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn system_control_is_separate_from_user_ipc() {
        let paths = crate::service::paths();
        assert_eq!(paths.control_endpoint(), paths.state.join("control/u.sock"));
        assert_ne!(paths.control_endpoint().parent(), paths.socket().parent());
        assert!(paths.control_endpoint().as_os_str().len() <= 100);
    }
    #[test]
    fn earlier_public_files_are_restricted_in_place() {
        use std::fs;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::path::Path;
        // What earlier versions generated for Unbound: the configuration, the
        // copy checked before each load and every policy zone.
        let generated = |paths: &crate::Paths| {
            let folder = paths.state.join("filters");
            let zones = crate::filtering::ZONE_FILES.map(|(_, file)| folder.join(file));
            [paths.config(), paths.state.join("unbound-check.conf")]
                .into_iter()
                .chain(zones)
                .collect::<Vec<_>>()
        };
        for system in [false, true] {
            let state =
                std::env::temp_dir().join(format!("kd-generated-{}-{system}", std::process::id()));
            let _ = fs::remove_dir_all(&state);
            let folder = state.join("filters");
            fs::create_dir_all(&folder).unwrap();
            let paths = crate::Paths {
                project: state.clone(),
                state: state.clone(),
            };
            let group = crate::test_engine_group(&state);
            let inherited = fs::metadata(&state).unwrap().gid();
            let protect = |paths: &crate::Paths| {
                if system {
                    crate::as_system_engine(group, || super::protect_generated(paths))
                } else {
                    super::protect_generated(paths)
                }
            };
            let public = |path: &Path| {
                fs::write(path, b"private.example").unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
            };
            // Writes of an earlier version, some interrupted.
            let published = generated(&paths);
            let leftovers = [
                state.join("unbound.new-17-0"),
                state.join("unbound-check.new-17-1"),
                folder.join("policy.new-17-2"),
                folder.join("exceptions.new-17-5"),
                folder.join("list-exceptions.new-17-6"),
            ];
            for path in published.iter().chain(&leftovers) {
                public(path);
            }
            // Links made while they were public.
            let link = state.join("link.zone");
            fs::hard_link(folder.join("personal.zone"), &link).unwrap();
            let copy = state.join("copy.conf");
            fs::hard_link(&leftovers[0], &copy).unwrap();
            // The temporary name of another file: not the engine's to remove.
            let status = state.join("status.new-17-3");
            public(&status);
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o711)).unwrap();
            protect(&paths).unwrap();
            let access = |path: &Path| {
                let metadata = fs::symlink_metadata(path).unwrap();
                (metadata.gid(), metadata.mode() & 0o777)
            };
            // Under the system service, Unbound reads them through the engine
            // group; elsewhere it runs as the controller's account.
            let (gid, file, directory) = if system {
                (group, 0o640, 0o710)
            } else {
                (inherited, 0o600, 0o700)
            };
            assert_eq!(access(&folder), (gid, directory));
            for path in published.iter().chain([&link]) {
                assert_eq!(access(path), (gid, file), "{}", path.display());
            }
            for path in &leftovers {
                assert!(fs::symlink_metadata(path).is_err(), "{}", path.display());
            }
            assert_eq!(access(&copy), (inherited, 0o600));
            assert_eq!(access(&status), (inherited, 0o644));
            // Without filtering, no policy was ever generated: nothing is
            // created, and the configuration is restricted all the same.
            let fresh = crate::Paths {
                project: state.join("fresh"),
                state: state.join("fresh"),
            };
            fs::create_dir(&fresh.state).unwrap();
            let files = generated(&fresh);
            // At the first installation, nothing exists yet: nothing is created.
            protect(&fresh).unwrap();
            for path in &files {
                assert!(fs::symlink_metadata(path).is_err(), "{}", path.display());
            }
            let (configuration, policies) = files.split_at(2);
            // An interrupted write of the configuration is removed all the same.
            let interrupted = fresh.state.join("unbound.new-18-0");
            for path in configuration.iter().chain([&interrupted]) {
                public(path);
            }
            protect(&fresh).unwrap();
            for path in configuration {
                assert_eq!(access(path), (gid, file), "{}", path.display());
            }
            assert!(fs::symlink_metadata(&interrupted).is_err());
            let filters = fresh.state.join("filters");
            for path in policies.iter().chain([&filters]) {
                assert!(fs::symlink_metadata(path).is_err(), "{}", path.display());
            }
            // A missing zone stops the restriction of no other.
            fs::create_dir(&filters).unwrap();
            let (last, others) = policies.split_last().unwrap();
            public(last);
            protect(&fresh).unwrap();
            assert_eq!(access(last), (gid, file), "{}", last.display());
            for path in others {
                assert!(fs::symlink_metadata(path).is_err(), "{}", path.display());
            }
            // A link under a temporary name is refused, never followed.
            let target = state.join("target");
            public(&target);
            let forged = folder.join("personal.new-17-4");
            std::os::unix::fs::symlink(&target, &forged).unwrap();
            assert!(protect(&paths).is_err());
            assert!(fs::symlink_metadata(&forged).is_ok());
            assert_eq!(access(&target), (inherited, 0o644));
            // So is a link in place of a generated file.
            let config = fresh.config();
            fs::remove_file(&config).unwrap();
            std::os::unix::fs::symlink(&target, &config).unwrap();
            assert!(protect(&fresh).is_err());
            assert_eq!(fs::read_link(&config).unwrap(), target);
            assert_eq!(access(&target), (inherited, 0o644));
            // And a link in place of a zone, even one that leads nowhere.
            fs::remove_file(&config).unwrap();
            for to in [target.clone(), state.join("nowhere")] {
                fs::remove_file(last).unwrap();
                std::os::unix::fs::symlink(&to, last).unwrap();
                assert!(protect(&fresh).is_err(), "{}", to.display());
                assert_eq!(fs::read_link(last).unwrap(), to);
            }
            assert_eq!(access(&target), (inherited, 0o644));
            fs::remove_dir_all(state).unwrap();
        }
    }
    #[test]
    fn under_the_system_service_generated_policies_reach_only_the_engine_group() {
        use std::fs;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let _shared = crate::health::MONITOR_GENERATION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let state = std::env::temp_dir().join(format!("kd-engine-policies-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        let folder = state.join("filters");
        fs::create_dir_all(&folder).unwrap();
        // As an earlier version left it, public.
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o711)).unwrap();
        let paths = crate::Paths {
            project: state.clone(),
            state: state.clone(),
        };
        let group = crate::test_engine_group(&state);
        let settings = crate::filtering::Settings {
            enabled: true,
            block: vec!["blocked.example.org".into()],
            ..Default::default()
        };
        crate::as_system_engine(group, || crate::filtering::render(&paths, &settings, &[]))
            .unwrap();
        let owner = unsafe { libc::geteuid() };
        let access = |path: &std::path::Path| {
            let metadata = fs::metadata(path).unwrap();
            (metadata.uid(), metadata.gid(), metadata.mode() & 0o777)
        };
        assert_eq!(access(&folder), (owner, group, 0o710));
        for (_, file) in crate::filtering::ZONE_FILES {
            assert_eq!(access(&folder.join(file)), (owner, group, 0o640), "{file}");
        }
        fs::remove_dir_all(state).unwrap();
    }
}
