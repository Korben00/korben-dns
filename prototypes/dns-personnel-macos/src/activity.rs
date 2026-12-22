use crate::now;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::Mutex;
static ENTRIES: Mutex<VecDeque<Entry>> = Mutex::new(VecDeque::new());
static PENDING_RPZ: Mutex<VecDeque<RpzHit>> = Mutex::new(VecDeque::new());

#[derive(Clone, Debug)]
struct RpzHit {
    at: u64,
    client_ip: String,
    qtype: String,
    zone: String,
    rule_domain: String,
    chased_domain: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    pub at: u64,
    pub client: String,
    pub domain: String,
    pub kind: String,
    pub result: String,
    pub duration_ms: Option<f64>,
    pub source: String,
    pub blocked_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_alias: Option<String>,
}

/// Parses Unbound `rpz-log: yes` lines produced by `log_rpz_apply`:
/// `... rpz: applied [filters] track.adnet.example. rpz-nxdomain 127.0.0.1@54321 track.adnet.example. A IN`
fn parse_rpz_line(line: &str) -> Option<RpzHit> {
    let (_, body) = line.split_once("rpz: applied ")?;
    let rest = body.trim();
    let (zone, after_zone) = if let Some(inner) = rest.strip_prefix('[') {
        let (name, tail) = inner.split_once("] ")?;
        (name.to_owned(), tail.trim())
    } else {
        (String::new(), rest)
    };
    let f: Vec<_> = after_zone.split_whitespace().collect();
    // Optional trigger prefix ("clientip", "nsip", "nsdname") is absent for "qname".
    // Expected tokens for qname: <rule_dname> <action> <ip@port> <chased_qname> <qtype> <qclass>
    if f.len() < 6 {
        return None;
    }
    let idx = if ["clientip", "nsip", "nsdname", "ip"].contains(&f[0]) {
        1
    } else {
        0
    };
    if f.len() < idx + 6 {
        return None;
    }
    let rule_raw = f[idx];
    let action = f[idx + 1];
    if action != "rpz-nxdomain" && action != "rpz-nodata" {
        return None;
    }
    let client_ip = f[idx + 2].split('@').next()?.to_owned();
    let chased_domain = f[idx + 3].trim_end_matches('.').to_ascii_lowercase();
    let qtype = f[idx + 4].to_owned();
    let rule_domain = rule_raw
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .to_ascii_lowercase();
    if chased_domain.is_empty() || chased_domain.len() > 254 {
        return None;
    }
    Some(RpzHit {
        at: now(),
        client_ip,
        qtype,
        zone,
        rule_domain,
        chased_domain,
    })
}

fn take_rpz_hit(client_ip: &str, qtype: &str, at: u64) -> Option<RpzHit> {
    let mut hits = PENDING_RPZ.lock().ok()?;
    while hits.front().is_some_and(|h| h.at + 3 < at) {
        hits.pop_front();
    }
    let pos = hits
        .iter()
        .rposition(|h| h.client_ip == client_ip && h.qtype == qtype)?;
    hits.remove(pos)
}

fn resolve_rpz_source(hit: &RpzHit) -> Option<String> {
    if let Ok(d) = crate::filtering::check(&hit.chased_domain) {
        if d.blocked && d.source.is_some() {
            return d.source;
        }
    }
    if !hit.rule_domain.is_empty() {
        if let Ok(d) = crate::filtering::check(&hit.rule_domain) {
            if d.blocked && d.source.is_some() {
                return d.source;
            }
        }
    }
    match hit.zone.as_str() {
        "personal" => Some("KORBEN DNS".into()),
        "filters" => Some("Filtres".into()),
        _ => None,
    }
}

pub fn parse(line: &str) -> Option<Entry> {
    let (_, body) = line.split_once(" reply: ")?;
    let f: Vec<_> = body.split_whitespace().collect();
    if f.len() < 5 || f[1] == "." || f[1].len() > 254 {
        return None;
    }
    let at = now();
    let client: String = f[0].into();
    let domain: String = f[1].trim_end_matches('.').to_ascii_lowercase();
    let kind: String = f[2].into();
    let result: String = f[4].into();
    let mut blocked_by = (result == "NXDOMAIN")
        .then(|| crate::filtering::check(&domain).ok())
        .flatten()
        .filter(|d| d.blocked)
        .and_then(|d| d.source);
    let mut blocked_alias = None;
    if result == "NXDOMAIN" {
        if let Some(hit) = take_rpz_hit(&client, &kind, at) {
            if hit.chased_domain != domain {
                blocked_alias = Some(hit.chased_domain.clone());
            }
            if blocked_by.is_none() || blocked_alias.is_some() {
                if let Some(src) = resolve_rpz_source(&hit) {
                    blocked_by = Some(src);
                }
            }
        }
    }
    Some(Entry {
        at,
        client,
        domain,
        kind,
        result,
        blocked_by,
        blocked_alias,
        duration_ms: f
            .get(5)
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|s| s.is_finite() && *s >= 0.0)
            .map(|s| s * 1000.0),
        // Unbound also sets the cached flag for immediate local answers.
        // Keep that distinction explicit rather than reporting a false hit.
        source: match f.get(6).copied() {
            Some("1") => "cache_or_local",
            Some("0") => "recursive",
            _ => "unknown",
        }
        .into(),
    })
}
/// Five minutes is a limit on what stays in memory, not only on what the
/// interface shows: entries also age out without anyone reading them.
fn expire(q: &mut VecDeque<Entry>, at: u64) {
    while q.front().is_some_and(|e| e.at + 300 < at) {
        q.pop_front();
    }
}
pub fn collect(line: &str) {
    if let Some(hit) = parse_rpz_line(line) {
        if let Ok(mut hits) = PENDING_RPZ.lock() {
            while hits.front().is_some_and(|h| h.at + 3 < hit.at) {
                hits.pop_front();
            }
            hits.push_back(hit);
            while hits.len() > 64 {
                hits.pop_front();
            }
        }
        return;
    }
    if let Some(e) = parse(line) {
        if let Ok(mut q) = ENTRIES.lock() {
            expire(&mut q, e.at);
            q.push_back(e);
            while q.len() > 200 {
                q.pop_front();
            }
        }
    }
}
/// Called from the controller loop so idle entries do not outlive the limit.
pub fn prune() {
    let at = now();
    if let Ok(mut q) = ENTRIES.lock() {
        expire(&mut q, at);
    }
    if let Ok(mut hits) = PENDING_RPZ.lock() {
        while hits.front().is_some_and(|h| h.at + 3 < at) {
            hits.pop_front();
        }
    }
}
pub fn clear() {
    if let Ok(mut q) = ENTRIES.lock() {
        q.clear();
    }
    if let Ok(mut hits) = PENDING_RPZ.lock() {
        hits.clear();
    }
}
/// Look up the most recent CNAME blocking alias observed for `domain` in memory.
pub fn observed_alias(domain: &str) -> Option<(String, Option<String>)> {
    let target = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let q = ENTRIES.lock().ok()?;
    let at = now();
    q.iter()
        .rev()
        .find(|e| e.at + 300 >= at && e.domain == target && e.blocked_alias.is_some())
        .and_then(|e| Some((e.blocked_alias.clone()?, e.blocked_by.clone())))
}
pub fn list() -> Vec<Entry> {
    if let Ok(mut q) = ENTRIES.lock() {
        expire(&mut q, now());
        q.iter().rev().cloned().collect()
    } else {
        Vec::new()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn entries_older_than_five_minutes_leave_memory_without_a_reader() {
        let entry = |at| Entry {
            at,
            client: "127.0.0.1".into(),
            domain: "example.test".into(),
            kind: "A".into(),
            result: "NOERROR".into(),
            duration_ms: None,
            source: "recursive".into(),
            blocked_by: None,
            blocked_alias: None,
        };
        let mut q: VecDeque<Entry> = [entry(1_000), entry(1_200), entry(1_350)].into();
        expire(&mut q, 1_400);
        assert_eq!(q.iter().map(|e| e.at).collect::<Vec<_>>(), [1_200, 1_350]);
        expire(&mut q, 2_000);
        assert!(q.is_empty());
    }
    #[test]
    fn only_actual_replies_become_resolutions() {
        assert!(parse("[1] unbound: query: 127.0.0.1 nas.private-test. A IN").is_none());
        let r =
            parse("[1] unbound: reply: 127.0.0.1 nas.private-test. A IN NOERROR 0.01 1 50").unwrap();
        assert_eq!(r.domain, "nas.private-test");
        assert_eq!(r.result, "NOERROR");
        assert_eq!(r.duration_ms, Some(10.0));
        assert_eq!(r.source, "cache_or_local");
        let r = parse("[1] unbound: reply: 127.0.0.1 example.org. AAAA IN NOERROR 0.162345 0 150")
            .unwrap();
        assert_eq!(r.source, "recursive");
        assert!((r.duration_ms.unwrap() - 162.345).abs() < 0.001);
        let r = parse("[1] unbound: reply: 127.0.0.1 example.org. A IN SERVFAIL - - -").unwrap();
        assert_eq!(r.duration_ms, None);
        assert_eq!(r.source, "unknown");
    }
    #[test]
    fn correlates_rpz_cname_log_with_nxdomain_reply() {
        clear();
        collect("[1] unbound: info: rpz: applied [filters] *.adnet.example. rpz-nxdomain 127.0.0.1@54321 track.adnet.example. A IN");
        collect("[1] unbound: info: reply: 127.0.0.1 promo.site.example. A IN NXDOMAIN 0.018 0 64");
        let items = list();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].domain, "promo.site.example");
        assert_eq!(items[0].blocked_alias.as_deref(), Some("track.adnet.example"));
        assert!(items[0].blocked_by.is_some());
        assert_eq!(
            observed_alias("promo.site.example").map(|(a, _)| a),
            Some("track.adnet.example".to_owned())
        );
        clear();
    }
}
