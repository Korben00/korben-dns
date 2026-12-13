use crate::now;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::Mutex;
static ENTRIES: Mutex<VecDeque<Entry>> = Mutex::new(VecDeque::new());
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
}
pub fn parse(line: &str) -> Option<Entry> {
    let (_, body) = line.split_once(" reply: ")?;
    let f: Vec<_> = body.split_whitespace().collect();
    if f.len() < 5 || f[1] == "." || f[1].len() > 254 {
        return None;
    }
    Some(Entry {
        at: now(),
        client: f[0].into(),
        domain: f[1].trim_end_matches('.').into(),
        kind: f[2].into(),
        result: f[4].into(),
        blocked_by: (f[4] == "NXDOMAIN")
            .then(|| crate::filtering::check(f[1]).ok())
            .flatten()
            .filter(|d| d.blocked)
            .and_then(|d| d.source),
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
    if let Ok(mut q) = ENTRIES.lock() {
        expire(&mut q, now());
    }
}
pub fn clear() {
    if let Ok(mut q) = ENTRIES.lock() {
        q.clear();
    }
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
}
