use crate::{atomic_write, capture, now, read_bounded, Paths, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const MAX_ZONE: u64 = 8 * 1024 * 1024;
pub const ROOT_URL: &str = "https://www.internic.net/domain/root.zone";
// TLS authenticates www.internic.net even when the bootstrap address changes owner.
// No DNS lookup, HTTP proxy, recursive third party or certificate bypass is used.
pub const BOOTSTRAP: &str = "www.internic.net:443:192.0.46.9";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootMeta {
    pub serial: u32,
    pub sha256: String,
    pub acquired_at: u64,
    pub verified_at: u64,
    pub expires_at: u64,
    pub signatures_expire_at: u64,
    pub soa_expire_seconds: u32,
    pub refresh_seconds: u32,
    pub source: String,
    pub verification: String,
}

#[derive(Clone)]
pub struct VerifiedRoot {
    pub meta: RootMeta,
    pub bytes: Vec<u8>,
    /// Entity tag InterNIC served with these bytes, kept beside the
    /// generation so the next refresh can be a conditional request.
    pub etag: Option<String>,
}
pub struct RootVersion {
    pub meta: RootMeta,
    pub zone: PathBuf,
}

pub struct Refresh<T>(std::io::Result<std::thread::JoinHandle<Result<T>>>);

impl<T: Send + 'static> Refresh<T> {
    pub fn start(work: impl FnOnce() -> Result<T> + Send + 'static) -> Self {
        Self(std::thread::Builder::new().name("dns-root".into()).spawn(work))
    }

    pub fn poll(slot: &mut Option<Self>) -> Option<Result<T>> {
        let task = slot.take_if(|job| match &job.0 {
            Ok(worker) => worker.is_finished(),
            Err(_) => true,
        })?;
        Some(match task.0 {
            Ok(worker) => worker.join().unwrap_or_else(|_| Err("ROOT_REFRESH_INTERRUPTED".into())),
            Err(error) => Err(format!("ROOT_REFRESH_START: {error}")),
        })
    }
}

#[derive(Debug)]
pub struct Shape {
    pub serial: u32,
    pub refresh: u32,
    pub expire: u32,
    pub signature_expiry: u64,
}

pub fn dns_time(text: &str) -> Result<u64> {
    if text.len() != 14 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Date DNSSEC invalide.".into());
    }
    let part = |a, b| {
        text[a..b]
            .parse::<u64>()
            .map_err(|_| "Date invalide".to_owned())
    };
    let (year, month, day, hour, minute, second) = (
        part(0, 4)?,
        part(4, 6)?,
        part(6, 8)?,
        part(8, 10)?,
        part(10, 12)?,
        part(12, 14)?,
    );
    let leap = |y: u64| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let months = [
        31u64,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1970..=2099).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > months[(month - 1) as usize]
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err("Date DNSSEC hors limites.".into());
    }
    let days: u64 = (1970..year)
        .map(|y| if leap(y) { 366 } else { 365 })
        .sum::<u64>()
        + months[..(month - 1) as usize].iter().sum::<u64>()
        + day
        - 1;
    Ok(days * 86400 + hour * 3600 + minute * 60 + second)
}

pub fn shape(bytes: &[u8], at: u64) -> Result<Shape> {
    if bytes.len() as u64 > MAX_ZONE || bytes.is_empty() {
        return Err("Taille de zone invalide.".into());
    }
    // The published root zone is ASCII. ldns splits fields on space and tab
    // only: a Unicode space would make the checks below read other fields
    // than the ones ldns parses.
    if !bytes.is_ascii() {
        return Err("La zone racine doit être en ASCII.".into());
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| "La zone doit être du texte UTF-8.".to_owned())?;
    let mut soa = None;
    let mut zonemd = Vec::new();
    let mut expiry = u64::MAX;
    let mut signatures = 0;
    let mut root_dnskeys = 0;
    for line in text.lines() {
        if line.len() > 16384 {
            return Err("Ligne de zone trop longue.".into());
        }
        let line = line.split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        // Official flat presentation only: no $INCLUDE/local file access or macros.
        if line.contains(['$', '(', ')', '"', '\\'])
            || line.chars().any(|c| c.is_control() && c != '\t')
        {
            return Err(
                "Seul le format texte plat officiel est accepté (aucune directive/include).".into(),
            );
        }
        let fields: Vec<_> = line.split([' ', '\t']).filter(|f| !f.is_empty()).collect();
        if fields.len() < 5
            || fields[2] != "IN"
            || fields[1].parse::<u32>().is_err()
            || !fields[0].ends_with('.')
        {
            return Err("Enregistrement de zone invalide.".into());
        }
        // Only the types the root zone carries reach ldns, which parses as
        // root before any signature is checked: rdata parsers of other types
        // (SVCB/HTTPS among them) stay out of reach of a forged file. A new
        // type at the root fails here and the resolver falls back to direct
        // root recursion until the application learns it.
        if !matches!(
            fields[3],
            "SOA" | "NS" | "A" | "AAAA" | "DS" | "DNSKEY" | "RRSIG" | "NSEC" | "ZONEMD"
        ) {
            return Err(format!(
                "Type d’enregistrement inattendu dans la zone racine : {}.",
                fields[3].chars().take(16).collect::<String>()
            ));
        }
        match fields[3] {
            "SOA" => {
                if fields[0] != "." || fields.len() != 11 || soa.is_some() {
                    return Err("Une unique zone racine est requise.".into());
                }
                let number = |i: usize| {
                    fields[i]
                        .parse::<u32>()
                        .map_err(|_| "SOA invalide".to_owned())
                };
                let (serial, refresh, expire) = (number(6)?, number(7)?, number(9)?);
                if refresh == 0 || expire == 0 || refresh > expire || expire > 31 * 86400 {
                    return Err("Délais SOA hors limites.".into());
                }
                soa = Some((serial, refresh, expire));
            }
            "DNSKEY" if fields[0] == "." => root_dnskeys += 1,
            "ZONEMD" if fields[0] == "." => {
                if fields.len() != 8
                    || fields[5] != "1"
                    || !matches!(fields[6], "1" | "2")
                    || !fields[7].bytes().all(|b| b.is_ascii_hexdigit())
                    || fields[7].len() != if fields[6] == "1" { 96 } else { 128 }
                {
                    return Err("ZONEMD absent ou non supporté.".into());
                }
                zonemd.push(
                    fields[4]
                        .parse::<u32>()
                        .map_err(|_| "Série ZONEMD invalide".to_owned())?,
                );
            }
            "RRSIG" => {
                if fields.len() < 13 {
                    return Err("Signature tronquée.".into());
                }
                let end = dns_time(fields[8])?;
                let begin = dns_time(fields[9])?;
                if begin > at || end <= at || end <= begin {
                    return Err(
                        "Signature expirée ou pas encore valide ; vérifie aussi l’horloge.".into(),
                    );
                }
                expiry = expiry.min(end);
                signatures += 1;
            }
            _ => {}
        }
    }
    let (serial, refresh, expire) = soa.ok_or("SOA racine manquant")?;
    if !zonemd.contains(&serial) || signatures == 0 || root_dnskeys == 0 {
        return Err(
            "Racine incomplète : SOA, DNSKEY, signatures et ZONEMD cohérents requis.".into(),
        );
    }
    Ok(Shape {
        serial,
        refresh,
        expire,
        signature_expiry: expiry,
    })
}

pub fn serial_newer(new: u32, old: u32) -> bool {
    let delta = new.wrapping_sub(old);
    delta != 0 && delta < 0x8000_0000
}

pub fn verify(
    paths: &Paths,
    zone: &Path,
    source: &str,
    previous: Option<&RootMeta>,
) -> Result<VerifiedRoot> {
    let bytes = read_bounded(zone, MAX_ZONE)?;
    let at = now();
    let record = shape(&bytes, at)?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    if let Some(old) = previous {
        if record.serial == old.serial && digest != old.sha256 {
            return Err("Même série mais fichier différent : mise à jour refusée.".into());
        }
        if record.serial != old.serial && !serial_newer(record.serial, old.serial) {
            return Err("Retour à une ancienne série racine refusé.".into());
        }
    }
    // ldns reads a private copy of exactly the bytes checked above and
    // promoted later: the caller's path may be replaced between two reads.
    let copy = paths.state.join(format!(
        "verify-{}-{}.zone",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let checked = atomic_write(&copy, &bytes).and_then(|_| {
        // -ZZ, never -Z alone: require both a matching ZONEMD and valid DNSSEC.
        // -S is deliberately absent: this verifier performs no DNS/network chase.
        capture(
            Command::new(paths.verifier())
                .arg("-ZZ")
                .arg("-V")
                .arg("0")
                .arg("-k")
                .arg(paths.anchors())
                .arg(&copy),
            paths,
            30,
        )
    });
    let _ = fs::remove_file(&copy);
    checked?;
    let acquired = previous
        .filter(|old| old.serial == record.serial)
        .map(|old| old.acquired_at)
        .unwrap_or(at);
    let expires = acquired
        .saturating_add(record.expire as u64)
        .min(record.signature_expiry);
    if acquired > at + 5 || expires <= at + 5 {
        return Err("Copie racine expirée ou trop proche de son expiration.".into());
    }
    Ok(VerifiedRoot {
        bytes,
        etag: None,
        meta: RootMeta {
            serial: record.serial,
            sha256: digest,
            acquired_at: acquired,
            verified_at: at,
            expires_at: expires,
            signatures_expire_at: record.signature_expiry,
            soa_expire_seconds: record.expire,
            refresh_seconds: record.refresh,
            source: source.to_owned(),
            verification: "ldns-1.9.2: DNSSEC trusted DS + mandatory ZONEMD (-ZZ), offline".into(),
        },
    })
}

fn valid_etag(text: &str) -> bool {
    !text.is_empty() && text.len() <= 256 && text.bytes().all(|b| (0x21..0x7f).contains(&b))
}

fn read_etag(path: &Path) -> Option<String> {
    let text = String::from_utf8(read_bounded(path, 1024).ok()?).ok()?;
    let text = text.trim();
    valid_etag(text).then(|| text.to_owned())
}

pub fn fetch(paths: &Paths, previous: Option<&RootMeta>) -> Result<VerifiedRoot> {
    fetch_with(paths, &crate::tool(paths, "curl"), previous)
}

fn fetch_with(paths: &Paths, curl: &Path, previous: Option<&RootMeta>) -> Result<VerifiedRoot> {
    let zone = paths
        .state
        .join(format!("download-{}.zone", std::process::id()));
    let saved = zone.with_extension("etag");
    // Conditional request only against a copy that recorded its ETag and is
    // far from expiry: an unchanged answer then re-verifies that copy.
    let current = previous
        .filter(|old| old.expires_at > now() + 3600)
        .map(|old| paths.state.join("roots").join(&old.sha256))
        .filter(|dir| read_etag(&dir.join("etag")).is_some() && dir.join("root.zone").is_file());
    let result = (|| {
        let mut command = Command::new(curl);
        // --disable must stay first: no .curlrc of the account running this.
        command.args([
            "--disable",
            "--globoff",
            "--fail",
            "--silent",
            "--show-error",
            "--noproxy",
            "*",
            "--proxy",
            "",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--connect-timeout",
            "8",
            "--max-time",
            "30",
            "--max-filesize",
            "8388608",
            "--resolve",
            BOOTSTRAP,
            "--write-out",
            "\nhttp-status:%{http_code}",
        ]);
        if let Some(dir) = &current {
            command.arg("--etag-compare").arg(dir.join("etag"));
        }
        command
            .arg("--etag-save")
            .arg(&saved)
            .arg("--output")
            .arg(&zone)
            .arg(ROOT_URL);
        // As for the filtering lists, the kernel bounds every file curl
        // writes, whatever length the server announces.
        #[cfg(unix)]
        crate::filtering::limit_file_size(&mut command, MAX_ZONE + 1);
        let output = capture(&mut command, paths, 35)?;
        if output.trim_end().ends_with("http-status:304") {
            let dir = current
                .as_ref()
                .ok_or("Réponse 304 sans copie de référence.")?;
            let mut root = verify(paths, &dir.join("root.zone"), ROOT_URL, previous)?;
            root.etag = read_etag(&dir.join("etag"));
            return Ok(root);
        }
        let mut root = verify(paths, &zone, ROOT_URL, previous)?;
        root.etag = read_etag(&saved);
        Ok(root)
    })();
    let _ = fs::remove_file(zone);
    let _ = fs::remove_file(saved);
    result
}

pub fn promote(paths: &Paths, root: VerifiedRoot) -> Result<RootVersion> {
    let replaced: Option<String> = read_bounded(&paths.state.join("active-root.json"), 1024)
        .ok()
        .and_then(|v| serde_json::from_slice(&v).ok());
    let generation = paths.state.join("roots").join(&root.meta.sha256);
    fs::create_dir_all(&generation).map_err(|e| e.to_string())?;
    // Existing immutable content must match; metadata may record a new verification.
    let zone = generation.join("root.zone");
    if zone.exists() && read_bounded(&zone, MAX_ZONE)? != root.bytes {
        return Err("Génération racine altérée.".into());
    }
    atomic_write(&zone, &root.bytes)?;
    atomic_write(
        &generation.join("metadata.json"),
        &serde_json::to_vec_pretty(&root.meta).map_err(|e| e.to_string())?,
    )?;
    if let Some(etag) = root.etag.as_deref().filter(|e| valid_etag(e)) {
        atomic_write(&generation.join("etag"), etag.as_bytes())?;
    }
    atomic_write(
        &paths.state.join("active-root.json"),
        &serde_json::to_vec(&root.meta.sha256).map_err(|e| e.to_string())?,
    )?;
    // A new copy every refresh would otherwise fill the disk. Keep the new
    // generation and the one the engine may serve until its reload.
    if let Ok(entries) = fs::read_dir(paths.state.join("roots")) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.len() == 64
                && name.bytes().all(|b| b.is_ascii_hexdigit())
                && name != root.meta.sha256
                && replaced.as_deref() != Some(name.as_str())
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
    Ok(RootVersion {
        meta: root.meta,
        zone,
    })
}

pub fn load(paths: &Paths) -> Result<RootVersion> {
    let hash: String =
        serde_json::from_slice(&read_bounded(&paths.state.join("active-root.json"), 1024)?)
            .map_err(|e| e.to_string())?;
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Identifiant racine invalide.".into());
    }
    let dir = paths.state.join("roots").join(&hash);
    let meta: RootMeta =
        serde_json::from_slice(&read_bounded(&dir.join("metadata.json"), 16 * 1024)?)
            .map_err(|e| e.to_string())?;
    let zone = dir.join("root.zone");
    let digest = format!("{:x}", Sha256::digest(read_bounded(&zone, MAX_ZONE)?));
    if meta.sha256 != hash
        || digest != hash
        || meta.expires_at
            > meta
                .acquired_at
                .saturating_add(meta.soa_expire_seconds as u64)
        || meta.expires_at > meta.signatures_expire_at
    {
        return Err("Copie ou métadonnées racine incohérentes.".into());
    }
    Ok(RootVersion { meta, zone })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_refresh_releases_its_slot_and_allows_retry() {
        let (sender, receiver) = std::sync::mpsc::channel::<()>();
        let mut slot = Some(Refresh::<u32>::start(move || {
            receiver.recv().unwrap();
            panic!("interrupted root worker")
        }));
        assert!(Refresh::poll(&mut slot).is_none());
        assert!(slot.is_some());
        sender.send(()).unwrap();
        let finish = |slot: &mut Option<Refresh<u32>>| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                if let Some(result) = Refresh::poll(slot) {
                    return result;
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::yield_now();
            }
        };
        assert_eq!(finish(&mut slot).unwrap_err(), "ROOT_REFRESH_INTERRUPTED");
        assert!(slot.is_none());
        slot = Some(Refresh(Err(std::io::Error::other("no worker"))));
        assert!(finish(&mut slot).unwrap_err().starts_with("ROOT_REFRESH_START:"));
        assert!(slot.is_none());
        slot = Some(Refresh::start(|| Err("offline".into())));
        assert_eq!(finish(&mut slot).unwrap_err(), "offline");
        slot = Some(Refresh::start(|| Ok(42)));
        assert_eq!(finish(&mut slot), Ok(42));
        assert!(Refresh::poll(&mut slot).is_none());
    }

    #[test]
    fn dns_dates_are_strict() {
        assert_eq!(dns_time("19700101000000").unwrap(), 0);
        assert_eq!(dns_time("20261024000000").unwrap(), 1792800000);
        for text in [
            "20260229000000",
            "20260001000000",
            "20261301000000",
            "20261024240000",
            "2030010100000x",
            "20261024",
        ] {
            assert!(dns_time(text).is_err(), "{text}");
        }
        assert!(dns_time("20240229000000").is_ok());
    }
    #[test]
    fn serial_arithmetic_handles_wraparound() {
        assert!(serial_newer(1, u32::MAX));
        assert!(!serial_newer(u32::MAX, 1));
        assert!(!serial_newer(5, 5));
        assert!(!serial_newer(0x8000_0000, 0));
    }
    fn scratch(name: &str) -> Paths {
        let base = std::env::temp_dir().join(format!("kdns-root-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("state/roots")).unwrap();
        fs::create_dir_all(base.join("project")).unwrap();
        Paths {
            project: base.join("project"),
            state: base.join("state"),
        }
    }
    /// Passes `shape()`; signatures are fake, so only the native verifier rejects it.
    fn synthetic_zone() -> String {
        format!(
            ". 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. 2026102600 1800 900 604800 86400\n\
             . 172800 IN DNSKEY 257 3 8 AwEAAa==\n\
             . 86400 IN RRSIG SOA 8 0 86400 20991231000000 20200101000000 12345 . c2ln\n\
             . 86400 IN ZONEMD 2026102600 1 1 {}\n",
            "ab".repeat(48)
        )
    }
    #[test]
    fn a_complete_zone_with_an_unexpected_type_never_reaches_ldns() {
        let zone = synthetic_zone();
        assert!(shape(zone.as_bytes(), now()).is_ok());
        for extra in [
            "example. 86400 IN SVCB 1 . ipv6hint=::1",
            "example. 86400 IN HTTPS 1 . alpn=h2",
            "example. 86400 IN TXT abc",
        ] {
            let forged = format!("{zone}{extra}\n");
            assert!(shape(forged.as_bytes(), now()).is_err(), "{extra}");
        }
    }
    #[test]
    fn a_unicode_space_cannot_hide_a_type_from_the_allow_list() {
        // ldns reads "a.\u{a0}1\u{a0}IN\u{a0}A." as one owner name, then SVCB.
        let forged = format!(
            "{}a.\u{a0}1\u{a0}IN\u{a0}A 86400 IN SVCB 1 . alpn=h2\n",
            synthetic_zone()
        );
        assert!(shape(forged.as_bytes(), now()).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn the_verifier_reads_a_private_copy_not_the_callers_path() {
        use std::os::unix::fs::PermissionsExt;
        let paths = scratch("toctou");
        let verifier = paths.verifier();
        fs::create_dir_all(verifier.parent().unwrap()).unwrap();
        // Records the zone path ldns would read; the bytes there must be the
        // ones checked, so they have to be a copy the caller cannot replace.
        fs::write(&verifier, "#!/bin/sh\nfor a; do last=$a; done\nprintf %s \"$last\" > \"$(dirname \"$0\")/seen\"\ncmp -s \"$last\" \"$(dirname \"$0\")/expected\"\n").unwrap();
        fs::set_permissions(&verifier, fs::Permissions::from_mode(0o755)).unwrap();
        let zone = synthetic_zone();
        fs::write(verifier.with_file_name("expected"), &zone).unwrap();
        let caller = paths.state.parent().unwrap().join("caller.zone");
        fs::write(&caller, &zone).unwrap();
        let root = verify(&paths, &caller, "test", None).unwrap();
        assert_eq!(root.bytes, zone.as_bytes());
        let seen = PathBuf::from(fs::read_to_string(verifier.with_file_name("seen")).unwrap());
        assert_ne!(seen, caller);
        assert!(seen.starts_with(&paths.state));
        assert!(
            !seen.exists(),
            "the private copy is removed after the check"
        );
        let _ = fs::remove_dir_all(paths.state.parent().unwrap());
    }
    #[cfg(unix)]
    #[test]
    fn the_root_download_stops_at_its_size_bound_even_of_unknown_length() {
        use std::os::unix::fs::PermissionsExt;
        let paths = scratch("bound");
        // Stands in for curl, without any network: streams more than a zone
        // may hold, with no announced length, and records what landed.
        let curl = paths.state.parent().unwrap().join("curl");
        fs::write(
            &curl,
            "#!/bin/sh\n\
             for a; do [ \"$previous\" = --output ] && output=$a; previous=$a; done\n\
             /bin/dd if=/dev/zero of=\"$output\" bs=1048576 count=9 2>/dev/null\n\
             status=$?\n\
             wc -c < \"$output\" > \"$(dirname \"$0\")/written\"\n\
             exit $status\n",
        )
        .unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(fetch_with(&paths, &curl, None).is_err());
        let written: u64 = fs::read_to_string(curl.with_file_name("written"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!((MAX_ZONE..=MAX_ZONE + 1).contains(&written), "{written}");
        let _ = fs::remove_dir_all(paths.state.parent().unwrap());
    }
    #[test]
    fn promote_keeps_only_the_new_and_the_replaced_generations() {
        let paths = scratch("prune");
        let roots = paths.state.join("roots");
        let hash = |c: char| c.to_string().repeat(64);
        for name in [hash('a'), hash('b'), hash('c'), "notes".into()] {
            fs::create_dir_all(roots.join(name)).unwrap();
        }
        atomic_write(
            &paths.state.join("active-root.json"),
            format!("\"{}\"", hash('b')).as_bytes(),
        )
        .unwrap();
        let meta = RootMeta {
            serial: 1,
            sha256: hash('d'),
            acquired_at: 0,
            verified_at: 0,
            expires_at: 0,
            signatures_expire_at: 0,
            soa_expire_seconds: 0,
            refresh_seconds: 0,
            source: "test".into(),
            verification: "test".into(),
        };
        promote(
            &paths,
            VerifiedRoot {
                meta,
                bytes: b"zone".to_vec(),
                etag: Some("\"224739-65eb8f9e82d00\"".into()),
            },
        )
        .unwrap();
        let mut left: Vec<String> = fs::read_dir(&roots)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, [hash('b'), hash('d'), "notes".into()]);
        assert_eq!(
            read_etag(&roots.join(hash('d')).join("etag")).as_deref(),
            Some("\"224739-65eb8f9e82d00\"")
        );
        let _ = fs::remove_dir_all(paths.state.parent().unwrap());
    }
    #[test]
    fn entity_tags_cannot_carry_header_or_argument_injection() {
        assert!(valid_etag("\"224739-65eb8f9e82d00\""));
        assert!(valid_etag("W/\"x\""));
        for bad in ["", "a b", "a\r\nX-Injected: 1", "é", &"x".repeat(257)] {
            assert!(!valid_etag(bad), "{bad:?}");
        }
    }
    #[test]
    fn includes_and_unsupported_shapes_are_rejected_before_native_parser() {
        for text in [
            "$INCLUDE /etc/passwd",
            ". 1 IN SOA ns. host. (1 2 3 4 5)",
            ". 1 CH SOA ns. host. 1 2 3 4 5",
            "example. 1 IN SVCB 1 . ipv6hint=::1",
            "example. 1 IN HTTPS 1 . alpn=h2",
            "example. 1 IN TYPE64 \\# 0",
        ] {
            assert!(shape(text.as_bytes(), now()).is_err());
        }
    }
}
