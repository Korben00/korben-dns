//! Manual, time-bounded DNSSEC exceptions (`insecure_add` / `insecure_remove`).
//! Never persisted to disk and never automatic: each exception expires after at
//! most one hour and is re-applied only if Unbound reloads before expiry.
use crate::{now, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Mutex;

pub const MAX_EXCEPTIONS: usize = 16;
pub const MIN_DURATION_SECONDS: u64 = 60;
pub const MAX_DURATION_SECONDS: u64 = 3600;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnssecException {
    pub domain: String,
    pub expires_at: u64,
}

static EXCEPTIONS: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());

pub fn validate_domain(name: &str) -> Result<String> {
    let domain = crate::filtering::domain(name).map_err(|_| "Nom de domaine invalide.")?;
    if domain == "dns-personnel.test" || domain.ends_with(".dns-personnel.test") {
        return Err("Domaine interne réservé.".into());
    }
    Ok(domain)
}

pub fn validate_duration(seconds: u64) -> Result<u64> {
    if !(MIN_DURATION_SECONDS..=MAX_DURATION_SECONDS).contains(&seconds) {
        return Err("Durée d’exception DNSSEC invalide (entre 1 et 60 minutes).".into());
    }
    Ok(seconds)
}

pub fn add(name: &str, seconds: u64) -> Result<DnssecException> {
    add_at(name, seconds, now())
}

fn add_at(name: &str, seconds: u64, at: u64) -> Result<DnssecException> {
    let domain = validate_domain(name)?;
    let seconds = validate_duration(seconds)?;
    let expires_at = at.saturating_add(seconds);
    let mut map = EXCEPTIONS.lock().map_err(|_| "DNSSEC_BUSY")?;
    map.retain(|_, exp| *exp > at);
    if !map.contains_key(&domain) && map.len() >= MAX_EXCEPTIONS {
        return Err("16 exceptions DNSSEC temporaires au maximum.".into());
    }
    map.insert(domain.clone(), expires_at);
    Ok(DnssecException { domain, expires_at })
}

pub fn remove(name: &str) -> Result<bool> {
    let domain = validate_domain(name)?;
    let mut map = EXCEPTIONS.lock().map_err(|_| "DNSSEC_BUSY")?;
    Ok(map.remove(&domain).is_some())
}

pub fn list() -> Vec<DnssecException> {
    list_at(now())
}

fn list_at(at: u64) -> Vec<DnssecException> {
    let Ok(map) = EXCEPTIONS.lock() else {
        return Vec::new();
    };
    map.iter()
        .filter(|(_, exp)| **exp > at)
        .map(|(domain, &expires_at)| DnssecException {
            domain: domain.clone(),
            expires_at,
        })
        .collect()
}

/// Removes and returns domains whose exception expired at or before `now()`.
pub fn take_expired() -> Vec<String> {
    take_expired_at(now())
}

fn take_expired_at(at: u64) -> Vec<String> {
    let Ok(mut map) = EXCEPTIONS.lock() else {
        return Vec::new();
    };
    let expired: Vec<String> = map
        .iter()
        .filter(|(_, exp)| **exp <= at)
        .map(|(d, _)| d.clone())
        .collect();
    for d in &expired {
        map.remove(d);
    }
    expired
}

pub fn active_domains() -> Vec<String> {
    list().into_iter().map(|e| e.domain).collect()
}

pub fn clear() {
    if let Ok(mut map) = EXCEPTIONS.lock() {
        map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_bounds_and_expires_entries() {
        clear();
        assert!(validate_domain("com").is_err());
        assert!(validate_domain("dns-personnel.test").is_err());
        assert!(validate_duration(30).is_err());
        assert!(validate_duration(7200).is_err());

        let e = add_at("Broken.Example.ORG.", 900, 1_000).unwrap();
        assert_eq!(e.domain, "broken.example.org");
        assert_eq!(e.expires_at, 1_900);
        assert_eq!(list_at(1_500).len(), 1);
        assert!(take_expired_at(1_899).is_empty());
        assert_eq!(take_expired_at(1_900), vec!["broken.example.org"]);
        assert!(list_at(1_901).is_empty());
    }
}
