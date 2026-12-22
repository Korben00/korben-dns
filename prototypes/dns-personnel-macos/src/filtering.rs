//! Shared, opt-in DNS filtering. Lists are data, never Unbound directives.
//! Network work stays off the controller/watchdog thread. Unbound applies the
//! resulting RPZ to UDP, TCP, DoH and LAN clients through the same engine.
use crate::{atomic_write, now, read_bounded, Paths, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, ToSocketAddrs},
    process::Command,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    time::Duration,
};

pub const ADGUARD_DNS: &str = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt";
const MAX_BYTES: u64 = 8 * 1024 * 1024;
const MAX_RULES: usize = 500_000;
const REFRESH: u64 = 24 * 3600;
static FORCE: AtomicBool = AtomicBool::new(false);
static PAUSED_UNTIL: AtomicU64 = AtomicU64::new(0);
static ACTIVE: Mutex<Option<Arc<Policy>>> = Mutex::new(None);
static SIGNATURE: Mutex<Option<[u8; 32]>> = Mutex::new(None);
static VIEW: Mutex<View> = Mutex::new(View {
    updating: false,
    sources: Vec::new(),
    rules: 0,
    paused_until: 0,
});
/// RPZ zones suspended during a temporary filter pause (user allowlists stay
/// enabled so private names and exceptions remain untouched).
pub const PAUSE_RPZ_ZONES: [&str; 2] = [
    "personal.korben-dns.invalid",
    "filters.korben-dns.invalid",
];
pub const MAX_PAUSE_SECONDS: u64 = 3600;

pub fn pause_for(seconds: u64) -> Result<u64> {
    if seconds == 0 {
        PAUSED_UNTIL.store(0, Ordering::Relaxed);
        if let Ok(mut view) = VIEW.lock() {
            view.paused_until = 0;
        }
        return Ok(0);
    }
    if seconds > MAX_PAUSE_SECONDS {
        return Err("Durée de pause invalide (60 minutes maximum).".into());
    }
    let until = now().saturating_add(seconds);
    PAUSED_UNTIL.store(until, Ordering::Relaxed);
    if let Ok(mut view) = VIEW.lock() {
        view.paused_until = until;
    }
    Ok(until)
}

pub fn paused_until() -> u64 {
    let until = PAUSED_UNTIL.load(Ordering::Relaxed);
    if until > now() {
        until
    } else {
        0
    }
}

pub fn is_paused() -> bool {
    paused_until() > 0
}

/// Returns true once when a previously active pause has reached its deadline.
pub fn take_expired_pause() -> bool {
    let until = PAUSED_UNTIL.load(Ordering::Relaxed);
    if until > 0 && until <= now() {
        if PAUSED_UNTIL
            .compare_exchange(until, 0, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            if let Ok(mut view) = VIEW.lock() {
                view.paused_until = 0;
            }
            return true;
        }
    }
    false
}

fn is_false(v: &bool) -> bool {
    !*v
}
fn is_zero(v: &u64) -> bool {
    *v == 0
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    pub sources: Vec<Source>,
    /// User exceptions include the named domain and its subdomains.
    pub allow: Vec<String>,
    /// Personal domain rules; independent of downloaded subscriptions.
    pub block: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub name: String,
    pub url: String,
    pub enabled: bool,
    /// When enabled, bare domains/hosts entries in this list also cover their
    /// subdomains. Disabled by default to avoid unexpected overblocking.
    #[serde(default, skip_serializing_if = "is_false")]
    pub include_subdomains: bool,
}

pub fn domain(value: &str) -> Result<String> {
    let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
    // Leave room for the local RPZ origin in the DNS wire-name limit.
    if value.len() > 220
        || !value.contains('.')
        || value.parse::<IpAddr>().is_ok()
        || value
            .rsplit('.')
            .next()
            .is_some_and(|s| ["rpz-client-ip", "rpz-ip", "rpz-nsdname", "rpz-nsip"].contains(&s))
        || !value.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return Err("FILTER_DOMAIN".into());
    }
    Ok(value)
}
/// Strict HTTPS URLs without credentials, fragments, alternate ports or IP
/// literals. No redirects: a public list cannot redirect an elevated service
/// to localhost, a router, cloud metadata or an arbitrary file.
pub fn url(value: &str) -> Result<(String, String)> {
    let value = value.trim();
    if value.len() > 2048
        || !value.is_ascii()
        || value.bytes().any(|b| b <= 32 || b >= 127)
        || value.contains(['\\', '#'])
    {
        return Err("FILTER_URL".into());
    }
    let tail = value.strip_prefix("https://").ok_or("FILTER_URL")?;
    let (host, path) = tail.split_once('/').ok_or("FILTER_URL")?;
    if host.contains('@') {
        return Err("FILTER_URL".into());
    }
    let host = host.strip_suffix(":443").unwrap_or(host);
    let host = domain(host)?;
    if host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".test")
        || host.ends_with(".invalid")
    {
        return Err("FILTER_URL".into());
    }
    Ok((format!("https://{host}/{path}"), host))
}
impl Settings {
    pub fn validate(mut self) -> Result<Self> {
        if self.sources.len() > 8 || self.allow.len() > 512 || self.block.len() > 512 {
            return Err("FILTER_LIMIT".into());
        }
        let mut seen = BTreeSet::new();
        for source in &mut self.sources {
            source.name = source.name.trim().to_owned();
            if source.name.is_empty()
                || source.name.len() > 100
                || source.name.chars().any(char::is_control)
            {
                return Err("FILTER_NAME".into());
            }
            source.url = url(&source.url)?.0;
            if !seen.insert(source.url.clone()) {
                return Err("FILTER_DUPLICATE".into());
            }
        }
        self.allow = self
            .allow
            .iter()
            .map(|s| domain(s))
            .collect::<Result<Vec<_>>>()?;
        self.allow.sort();
        self.allow.dedup();
        self.block = self
            .block
            .iter()
            .map(|s| personal_rule(s).map(|r| r.pattern))
            .collect::<Result<Vec<_>>>()?;
        self.block.sort();
        self.block.dedup();
        Ok(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Scope {
    Exact,
    Subtree,
    Descendants,
}
#[derive(Clone, Debug)]
struct PersonalRule {
    pattern: String,
    domain: String,
    scope: Scope,
}
fn personal_rule(value: &str) -> Result<PersonalRule> {
    let value = value.trim();
    let (name, scope) = if let Some(n) = value.strip_prefix("||").and_then(|s| s.strip_suffix('^'))
    {
        (n, Scope::Subtree)
    } else if let Some(n) = value.strip_prefix("*.") {
        (n, Scope::Descendants)
    } else if let Some(n) = value.strip_prefix('|').and_then(|s| s.strip_suffix('|')) {
        (n, Scope::Exact)
    } else {
        (value, Scope::Exact)
    };
    // Reject regexes, URL patterns, modifiers and arbitrary globs. RPZ cannot
    // represent them faithfully; never silently widen a user's rule.
    let name = domain(name).map_err(|_| "FILTER_RULE")?;
    let pattern = match scope {
        Scope::Exact => name.clone(),
        Scope::Subtree => format!("||{name}^"),
        Scope::Descendants => format!("*.{name}"),
    };
    Ok(PersonalRule {
        pattern,
        domain: name,
        scope,
    })
}
impl PersonalRule {
    fn matches(&self, name: &str) -> bool {
        (name == self.domain && self.scope != Scope::Descendants)
            || (self.scope != Scope::Exact
                && name
                    .strip_suffix(&self.domain)
                    .is_some_and(|s| s.ends_with('.')))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Rule {
    domain: String,
    subtree: bool,
    allow: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cached {
    url: String,
    updated_at: u64,
    ignored: usize,
    rules: Vec<Rule>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SourceView {
    pub url: String,
    pub rules: usize,
    pub ignored: usize,
    pub updated_at: u64,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_exact_only: bool,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct View {
    pub updating: bool,
    pub sources: Vec<SourceView>,
    pub rules: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub paused_until: u64,
}
pub fn snapshot() -> View {
    let mut v = VIEW.lock().map(|v| v.clone()).unwrap_or_default();
    v.paused_until = paused_until();
    v
}
pub fn request_refresh() {
    FORCE.store(true, Ordering::Relaxed);
}
pub fn signature() -> Option<[u8; 32]> {
    SIGNATURE.lock().ok().and_then(|v| *v)
}
/// A changed policy must not inherit cached CNAME answers or in-flight
/// passthrough decisions made under the previous rules. Metadata-only updates
/// retain the cache and outstanding requests.
pub fn reload(paths: &Paths, previous: Option<[u8; 32]>) -> Result<()> {
    if signature() != previous {
        crate::runtime::control(paths, &["fast_reload", "+d"])?;
        crate::runtime::control(paths, &["flush_zone", "."])?;
    } else {
        crate::runtime::control(paths, &["fast_reload"])?;
    }
    Ok(())
}

fn key(source: &str) -> String {
    format!("{:x}", Sha256::digest(source.as_bytes()))
}
fn cache_path(paths: &Paths, source: &str) -> std::path::PathBuf {
    paths
        .state
        .join("filters")
        .join(format!("{}.json", key(source)))
}
fn read_cache(paths: &Paths, source: &str) -> Option<Cached> {
    let cached: Cached =
        serde_json::from_slice(&read_bounded(&cache_path(paths, source), MAX_BYTES * 8).ok()?)
            .ok()?;
    if cached.url != source
        || cached.rules.len() > MAX_RULES
        || cached
            .rules
            .iter()
            .any(|r| domain(&r.domain).ok().as_deref() != Some(&r.domain))
    {
        return None;
    }
    Some(cached)
}
fn parse_line(line: &str) -> Option<Vec<Rule>> {
    let line = line.trim();
    // Wildcard domain lists (`*.ads.example`): accept only a single leading
    // `*.` before a valid domain, never arbitrary globs or modifiers.
    if let Some(rest) = line.strip_prefix("*.") {
        if !rest.contains(['$', '/', '*', '#']) {
            return Some(vec![Rule {
                domain: domain(rest).ok()?,
                subtree: true,
                allow: false,
            }]);
        }
        return None;
    }
    // Never approximate a browser-only rule, modifier, regex, path or rewrite
    // by a wider domain rule. Report it as unsupported instead.
    if line.contains(['$', '/', '*', '#']) {
        // hosts comments are removed below
        if line
            .split_whitespace()
            .next()
            .is_none_or(|s| s.parse::<IpAddr>().is_err())
        {
            return None;
        }
    }
    let (allow, pattern) = line
        .strip_prefix("@@")
        .map(|s| (true, s))
        .unwrap_or((false, line));
    if let Some(pattern) = pattern.strip_prefix("||").and_then(|s| s.strip_suffix('^')) {
        return Some(vec![Rule {
            domain: domain(pattern).ok()?,
            subtree: true,
            allow,
        }]);
    }
    if let Some(pattern) = pattern.strip_prefix('|').and_then(|s| s.strip_suffix('|')) {
        return Some(vec![Rule {
            domain: domain(pattern).ok()?,
            subtree: false,
            allow,
        }]);
    }
    if allow {
        return None;
    }
    let fields: Vec<_> = line.split('#').next()?.split_whitespace().collect();
    if fields.len() > 1 {
        let ip: IpAddr = fields[0].parse().ok()?;
        // Redirects to arbitrary addresses are not a DNS blocklist. Only the
        // conventional sinkhole/loopback hosts entries become NXDOMAIN.
        if !ip.is_unspecified() && !ip.is_loopback() {
            return None;
        }
        return fields[1..]
            .iter()
            .map(|s| {
                Some(Rule {
                    domain: domain(s).ok()?,
                    subtree: false,
                    allow: false,
                })
            })
            .collect();
    }
    Some(vec![Rule {
        domain: domain(line).ok()?,
        subtree: false,
        allow: false,
    }])
}
fn parse(text: &str) -> Result<(Vec<Rule>, usize)> {
    let mut rules = Vec::new();
    let mut ignored = 0;
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['!', '#', '[']) {
            continue;
        }
        if line.len() > 4096 {
            ignored += 1;
            continue;
        }
        match parse_line(line) {
            Some(mut found) => rules.append(&mut found),
            None => ignored += 1,
        }
        if rules.len() > MAX_RULES {
            return Err("FILTER_LIMIT".into());
        }
    }
    if rules.is_empty() {
        return Err("FILTER_EMPTY".into());
    }
    Ok((rules, ignored))
}

#[derive(Clone)]
struct Match {
    source: String,
    rule: Rule,
}
#[derive(Default)]
struct Policy {
    exact: BTreeMap<String, Match>,
    subtree: BTreeMap<String, Match>,
    user: BTreeSet<String>,
    personal: Vec<PersonalRule>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Decision {
    pub domain: String,
    pub blocked: bool,
    pub reason: String,
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub paused: bool,
}
fn ancestor(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |n| n.split_once('.').map(|(_, parent)| parent))
}
impl Policy {
    fn decide(&self, name: &str) -> Decision {
        if ancestor(name).any(|n| self.user.contains(n)) {
            return Decision {
                domain: name.into(),
                blocked: false,
                reason: "user_exception".into(),
                source: None,
                alias: None,
                paused: false,
            };
        }
        // Explicit personal blocks take precedence over downloaded list
        // exceptions. Always-allow/private names above remain authoritative.
        if self.personal.iter().any(|r| r.matches(name)) {
            return Decision {
                domain: name.into(),
                blocked: true,
                reason: "user_block".into(),
                source: Some("KORBEN DNS".into()),
                alias: None,
                paused: false,
            };
        }
        let found = self
            .exact
            .get(name)
            .into_iter()
            .chain(ancestor(name).filter_map(|n| self.subtree.get(n)));
        let mut blocked = None;
        for m in found {
            if m.rule.allow {
                return Decision {
                    domain: name.into(),
                    blocked: false,
                    reason: "list_exception".into(),
                    source: Some(m.source.clone()),
                    alias: None,
                    paused: false,
                };
            }
            if blocked.is_none() {
                blocked = Some(m);
            }
        }
        Decision {
            domain: name.into(),
            blocked: blocked.is_some(),
            reason: if blocked.is_some() {
                "blocked"
            } else {
                "allowed"
            }
            .into(),
            source: blocked.map(|m| m.source.clone()),
            alias: None,
            paused: false,
        }
    }
}
pub fn check(name: &str) -> Result<Decision> {
    let name = domain(name)?;
    let paused = is_paused();
    let current = ACTIVE.lock().map_err(|_| "FILTER_BUSY")?;
    let mut decision = current
        .as_ref()
        .map(|p| p.decide(&name))
        .unwrap_or(Decision {
            domain: name.clone(),
            blocked: false,
            reason: "disabled".into(),
            source: None,
            alias: None,
            paused,
        });
    decision.paused = paused;
    if !decision.blocked && decision.reason == "allowed" {
        if let Some((alias, source)) = crate::activity::observed_alias(&name) {
            let alias_decision = current.as_ref().map(|p| p.decide(&alias));
            if alias_decision.as_ref().is_some_and(|d| d.blocked) {
                decision.blocked = true;
                decision.reason = "cname_blocked".into();
                decision.source = alias_decision
                    .and_then(|d| d.source)
                    .or(source);
                decision.alias = Some(alias);
            }
        }
    }
    Ok(decision)
}
/// The health monitor uses bare TLDs. The public rule-input validator rejects
/// single labels; inspect the compiled policy without relaxing that validator.
pub(crate) fn health_allows(name: &str) -> bool {
    ACTIVE.lock().is_ok_and(|policy| policy.as_ref().is_none_or(|p| !p.decide(name).blocked))
}
fn zone_header(name: &str) -> String {
    format!("$ORIGIN {name}.\n$TTL 30\n@ IN SOA localhost. hostmaster.localhost. (1 3600 600 86400 30)\n@ IN NS localhost.\n")
}
fn record(text: &mut String, name: &str, subtree: bool, allow: bool) {
    let target = if allow { "rpz-passthru." } else { "." };
    text.push_str(&format!("{name} CNAME {target}\n"));
    if subtree {
        text.push_str(&format!("*.{name} CNAME {target}\n"));
    }
}
/// Only externally submitted client questions are filtered. Iterator and
/// validator dependency queries have no client tag and must remain untouched.
pub(crate) const CLIENT_POLICY_TAG: &str = "korben-dns-client";
/// Materialise validated local data, never fetched configuration. Exceptions
/// are a first RPZ, so a specific rule in any list cannot override a user.
pub fn render(
    paths: &Paths,
    settings: &Settings,
    private: &[crate::preferences::Zone],
) -> Result<String> {
    render_with_log(paths, settings, private, false)
}

pub fn render_with_log(
    paths: &Paths,
    settings: &Settings,
    private: &[crate::preferences::Zone],
    rpz_log: bool,
) -> Result<String> {
    let settings = settings.clone().validate()?;
    let mut policy = Policy {
        personal: settings
            .block
            .iter()
            .map(|s| personal_rule(s))
            .collect::<Result<Vec<_>>>()?,
        ..Policy::default()
    };
    let mut reports = Vec::new();
    let mut count = if settings.enabled {
        policy.personal.len()
    } else {
        0
    };
    for source in &settings.sources {
        let cached = read_cache(paths, &source.url);
        let old_error = snapshot()
            .sources
            .into_iter()
            .find(|v| v.url == source.url)
            .and_then(|v| v.error)
            // This error describes the previous compilation, not a failed
            // download. Recompute it after enabling/removing subscriptions.
            .filter(|e| e != "FILTER_TOTAL");
        let has_exact_only = cached
            .as_ref()
            .is_some_and(|c| c.rules.iter().any(|r| !r.allow && !r.subtree));
        reports.push(SourceView {
            url: source.url.clone(),
            rules: cached.as_ref().map_or(0, |c| c.rules.len()),
            ignored: cached.as_ref().map_or(0, |c| c.ignored),
            updated_at: cached.as_ref().map_or(0, |c| c.updated_at),
            error: if cached.is_none() && cache_path(paths, &source.url).exists() {
                Some("FILTER_CACHE".into())
            } else {
                old_error
            },
            has_exact_only,
        });
        if !settings.enabled || !source.enabled {
            continue;
        }
        if let Some(cached) = cached {
            if count + cached.rules.len() > MAX_RULES {
                // A new subscription must never take the resolver down.
                // Skip this whole source, visibly, instead of silently applying
                // a prefix of its rules or failing an engine restart.
                reports.last_mut().unwrap().error = Some("FILTER_TOTAL".into());
                continue;
            }
            count += cached.rules.len();
            for mut rule in cached.rules {
                if source.include_subdomains && !rule.allow {
                    rule.subtree = true;
                }
                let entries = if rule.subtree {
                    &mut policy.subtree
                } else {
                    &mut policy.exact
                };
                // Equal patterns: exceptions win regardless of list order.
                if entries.get(&rule.domain).is_some_and(|m| m.rule.allow) {
                    continue;
                }
                entries.insert(
                    rule.domain.clone(),
                    Match {
                        source: source.name.clone(),
                        rule,
                    },
                );
            }
        }
    }
    if let Ok(mut view) = VIEW.lock() {
        view.sources = reports;
        view.rules = count;
    }
    if !settings.enabled {
        *ACTIVE.lock().map_err(|_| "FILTER_BUSY")? = None;
        *SIGNATURE.lock().map_err(|_| "FILTER_BUSY")? = Some(Sha256::digest(b"disabled").into());
        return Ok(String::new());
    }
    policy.user.extend(settings.allow);
    policy.user.insert("dns-personnel.test".into());
    // Private zones and the routing probe are always owned by this app.
    for zone in private {
        policy.user.insert(zone.suffix.clone());
    }
    let folder = paths.state.join("filters");
    std::fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    // The generated policies hold private names, blocks and exceptions: on
    // macOS only the resolver may reach them, under its own account when the
    // system service runs it. Download caches stay private to the controller.
    #[cfg(target_os = "macos")]
    crate::protect_for_engine(paths, &folder)?;
    let mut exceptions = zone_header("exceptions.korben-dns.invalid");
    for name in &policy.user {
        if ancestor(name)
            .skip(1)
            .any(|parent| policy.user.contains(parent))
        {
            continue;
        }
        record(&mut exceptions, name, true, true);
    }
    let mut personal = zone_header("personal.korben-dns.invalid");
    let mut personal_records = BTreeSet::new();
    for r in &policy.personal {
        // A covered descendant is redundant. Dropping it also prevents DNS
        // closest-encloser wildcard holes from a more specific RPZ owner.
        if policy.personal.iter().any(|parent| {
            parent.domain != r.domain && parent.scope != Scope::Exact && parent.matches(&r.domain)
        }) {
            continue;
        }
        if r.scope != Scope::Descendants {
            personal_records.insert(r.domain.clone());
        }
        if r.scope != Scope::Exact {
            personal_records.insert(format!("*.{}", r.domain));
        }
    }
    for name in personal_records {
        record(&mut personal, &name, false, false);
    }
    // A separate RPZ for list exceptions is essential: an exact passthrough
    // inside a wildcard block would otherwise become the closest encloser and
    // create an unintended hole for its descendants. Each RPZ below contains
    // one action only, with all entries covered by an ancestor pruned.
    let list_allow: BTreeSet<_> = policy
        .subtree
        .iter()
        .filter(|(_, m)| m.rule.allow)
        .map(|(n, _)| n.clone())
        .collect();
    let list_block: BTreeSet<_> = policy
        .subtree
        .iter()
        .filter(|(_, m)| !m.rule.allow)
        .map(|(n, _)| n.clone())
        .collect();
    let mut zone = zone_header("filters.korben-dns.invalid");
    // Keep the origin no longer than exceptions.korben-dns.invalid: a
    // 220-character trigger plus '*.' must still fit the DNS wire limit.
    let mut list_exceptions = zone_header("list-allow.korben-dns.invalid");
    let mut records: BTreeSet<String> = BTreeSet::new();
    let mut exception_records: BTreeSet<String> = BTreeSet::new();
    for m in policy.exact.values().chain(policy.subtree.values()) {
        let r = &m.rule;
        let covering = if r.allow { &list_allow } else { &list_block };
        if ancestor(&r.domain).skip(1).any(|n| covering.contains(n))
            || !r.allow && ancestor(&r.domain).any(|n| list_allow.contains(n))
        {
            continue;
        }
        let destination = if r.allow {
            &mut exception_records
        } else {
            &mut records
        };
        for name in
            std::iter::once(r.domain.clone()).chain(r.subtree.then(|| format!("*.{}", r.domain)))
        {
            destination.insert(name);
        }
    }
    for name in records {
        record(&mut zone, &name, false, false);
    }
    for name in exception_records {
        record(&mut list_exceptions, &name, false, true);
    }
    let mut hasher = Sha256::new();
    for (file, text) in [
        ("exceptions.zone", exceptions),
        ("personal.zone", personal),
        ("list-exceptions.zone", list_exceptions),
        ("policy.zone", zone),
    ] {
        hasher.update(file.as_bytes());
        hasher.update([0]);
        hasher.update(text.as_bytes());
        // macOS Unbound reads them again after dropping its privileges.
        #[cfg(target_os = "macos")]
        crate::atomic_write_engine(paths, &folder.join(file), text.as_bytes())?;
        #[cfg(not(target_os = "macos"))]
        atomic_write(&folder.join(file), text.as_bytes())?;
    }
    let mut config = String::new();
    for (name, file) in ZONE_FILES {
        let log_this = rpz_log && matches!(name, "personal" | "filters");
        let log_line = if log_this {
            format!("    rpz-log: yes\n    rpz-log-name: \"{name}\"\n")
        } else {
            "    rpz-log: no\n".to_owned()
        };
        config.push_str(&format!(
            "rpz:\n    name: \"{name}.korben-dns.invalid\"\n    zonefile: {}\n{log_line}    tags: \"{CLIENT_POLICY_TAG}\"\n",
            crate::config::quote(&folder.join(file).to_string_lossy())?
        ));
    }
    *ACTIVE.lock().map_err(|_| "FILTER_BUSY")? = Some(Arc::new(policy));
    *SIGNATURE.lock().map_err(|_| "FILTER_BUSY")? = Some(hasher.finalize().into());
    Ok(config)
}

/// RPZ names and zone files, in the priority order of the configuration.
pub(crate) const ZONE_FILES: [(&str, &str); 4] = [
    ("exceptions", "exceptions.zone"),
    ("personal", "personal.zone"),
    ("list-allow", "list-exceptions.zone"),
    ("filters", "policy.zone"),
];

/// A configuration preflight must not change the policy of the engine still
/// serving requests. Generated files are atomically replaced, so hard links
/// preserve their previous contents without copying large subscriptions.
#[cfg(target_os = "macos")]
pub struct Checkpoint {
    active: Option<Arc<Policy>>,
    signature: Option<[u8; 32]>,
    view: View,
    folder: std::path::PathBuf,
    backup: std::path::PathBuf,
    present: [bool; 4],
    completed: bool,
}

#[cfg(target_os = "macos")]
pub fn checkpoint(paths: &Paths) -> Result<Checkpoint> {
    use std::sync::atomic::AtomicU64;
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let active = ACTIVE.lock().map_err(|_| "FILTER_BUSY")?.clone();
    let signature = *SIGNATURE.lock().map_err(|_| "FILTER_BUSY")?;
    let view = VIEW.lock().map_err(|_| "FILTER_BUSY")?.clone();
    let folder = paths.state.join("filters");
    std::fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    let backup = folder.join(format!(".preflight-{}-{}", std::process::id(), SEQUENCE.fetch_add(1, Ordering::Relaxed)));
    // The parent is private to the controller/installation owner; snapshots
    // contain no download caches and are never passed to Unbound.
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&backup).map_err(|e| e.to_string())?;
    }
    let mut present = [false; 4];
    for (index, (_, file)) in ZONE_FILES.iter().enumerate() {
        match std::fs::hard_link(folder.join(file), backup.join(file)) {
            Ok(()) => present[index] = true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                let _ = std::fs::remove_dir_all(&backup);
                return Err(error.to_string());
            }
        }
    }
    Ok(Checkpoint { active, signature, view, folder, backup, present, completed: false })
}

#[cfg(target_os = "macos")]
impl Checkpoint {
    pub fn commit(mut self) {
        self.completed = true;
        let _ = std::fs::remove_dir_all(&self.backup);
    }

    pub fn restore(&mut self) -> Result<()> {
        if self.completed { return Ok(()); }
        let mut failure = None;
        for (index, (_, file)) in ZONE_FILES.iter().enumerate() {
            let result = if self.present[index] {
                std::fs::rename(self.backup.join(file), self.folder.join(file))
            } else {
                std::fs::remove_file(self.folder.join(file))
            };
            if let Err(error) = result {
                if error.kind() != std::io::ErrorKind::NotFound {
                    failure = Some(error.to_string());
                }
            }
        }
        *ACTIVE.lock().map_err(|_| "FILTER_BUSY")? = self.active.clone();
        *SIGNATURE.lock().map_err(|_| "FILTER_BUSY")? = self.signature;
        // A download worker may have changed its progress flag meanwhile.
        let mut view = VIEW.lock().map_err(|_| "FILTER_BUSY")?;
        let updating = view.updating;
        *view = self.view.clone();
        view.updating = updating;
        self.completed = true;
        let _ = std::fs::remove_dir_all(&self.backup);
        failure.map_or(Ok(()), Err)
    }
}

#[cfg(target_os = "macos")]
impl Drop for Checkpoint {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// `config` for unbound-checkconf, with each policy zone replaced by a copy
/// holding only its header. The checker parses every zone in full: a large
/// subscribed list alone took 4.8 s of its 5 s deadline, and a timeout stops
/// the engine. Those zones are generated above from validated names, and
/// Unbound still loads the real files.
pub fn check_config(paths: &Paths, config: &str) -> Result<String> {
    let folder = paths.state.join("filters");
    let copies = folder.join("check");
    std::fs::create_dir_all(&copies).map_err(|e| e.to_string())?;
    let mut text = config.to_owned();
    for (name, file) in ZONE_FILES {
        let real = format!(
            "zonefile: {}\n",
            crate::config::quote(&folder.join(file).to_string_lossy())?
        );
        if !text.contains(&real) {
            continue;
        }
        let copy = copies.join(file);
        atomic_write(&copy, zone_header(&format!("{name}.korben-dns.invalid")).as_bytes())?;
        text = text.replace(
            &real,
            &format!("zonefile: {}\n", crate::config::quote(&copy.to_string_lossy())?),
        );
    }
    Ok(text)
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_unspecified()
                && !v.is_multicast()
                && !v.is_broadcast()
                && a != 0
                && a < 224
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 192 && b == 0)
                && !(a == 198 && (b == 18 || b == 19 || b == 51 && c == 100))
                && !(a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && (s[1] == 0xdb8 || s[1] < 0x200))
                && s[0] != 0x2002
                && !(s[0] == 0x3fff && (s[1] & 0xf000) == 0)
        }
    }
}
fn download(paths: &Paths, source: &Source) -> Result<Cached> {
    let (address, host) = url(&source.url)?;
    // DNS can block independently of curl. Its deadline also belongs to the
    // background worker; it cannot consume the controller's heartbeat budget.
    let (tx, rx) = mpsc::channel();
    let resolve_host = host.clone();
    std::thread::Builder::new()
        .name("filter-host".into())
        .spawn(move || {
            let _ = tx.send(
                (resolve_host.as_str(), 443)
                    .to_socket_addrs()
                    .map(|v| v.map(|a| a.ip()).collect::<Vec<_>>()),
            );
        })
        .map_err(|_| "FILTER_DOWNLOAD")?;
    let addresses = rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_| "FILTER_DOWNLOAD")?
        .map_err(|_| "FILTER_DOWNLOAD")?;
    if addresses.is_empty() || addresses.iter().any(|ip| !public_ip(*ip)) {
        return Err("FILTER_ADDRESS".into());
    }
    let ip = addresses
        .iter()
        .find(|ip| ip.is_ipv4())
        .unwrap_or(&addresses[0]);
    let ip = match ip {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => format!("[{v}]"),
    };
    let folder = paths.state.join("filters");
    std::fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    let file = folder.join(format!("download-{}.txt", key(&address)));
    let result = (|| {
        let curl = crate::tool(paths, "curl");
        let bytes = fetch_list(paths, &curl, &address, &format!("{host}:443:{ip}"), &file)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "FILTER_FORMAT")?;
        let (rules, ignored) = parse(text)?;
        Ok(Cached {
            url: address,
            updated_at: now(),
            ignored,
            rules,
        })
    })();
    let _ = std::fs::remove_file(file);
    result
}

/// Transfers one list into `file`, from the address `pinned` gives its host,
/// and reads it back within the size bound.
fn fetch_list(
    paths: &Paths,
    curl: &std::path::Path,
    address: &str,
    pinned: &str,
    file: &std::path::Path,
) -> Result<Vec<u8>> {
    // Precreate privately. curl never receives user-configurable options.
    atomic_write(file, b"")?;
    let mut command = Command::new(curl);
    command
        .args([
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
            "5",
            "--max-time",
            "20",
            "--max-filesize",
            "8388608",
            "--resolve",
        ])
        .arg(pinned)
        .arg("--output")
        .arg(file)
        .arg("--url")
        .arg(address);
    // No --location, no cookies, credentials, referer or DNS query history.
    // Before curl 8.4.0, --max-filesize lets a body without Content-Length
    // through: the kernel bounds what lands on disk (curl exit code 23).
    #[cfg(unix)]
    limit_file_size(&mut command, MAX_BYTES + 1);
    crate::capture(&mut command, paths, 23).map_err(|_| "FILTER_DOWNLOAD")?;
    read_bounded(file, MAX_BYTES)
}

/// Caps every file the child writes at `bytes`: past it, the write fails
/// with EFBIG instead of raising SIGXFSZ. A lower inherited limit stays.
#[cfg(unix)]
pub(crate) fn limit_file_size(command: &mut Command, bytes: u64) {
    use std::os::unix::process::CommandExt;
    let bytes = bytes as libc::rlim_t;
    let mut limit = libc::rlimit {
        rlim_cur: bytes,
        rlim_max: bytes,
    };
    let mut current = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut current) } == 0 {
        limit.rlim_cur = limit.rlim_cur.min(current.rlim_cur);
        limit.rlim_max = limit.rlim_max.min(current.rlim_max);
    }
    // Between fork and exec: system calls only, no allocation or lock.
    unsafe {
        command.pre_exec(move || {
            if libc::signal(libc::SIGXFSZ, libc::SIG_IGN) == libc::SIG_ERR
                || libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[derive(Default)]
pub struct Worker {
    task: Option<mpsc::Receiver<Vec<SourceView>>>,
    next: u64,
    signature: Vec<Source>,
}
impl Worker {
    /// True means caches changed or a fetch completed: reload policies using
    /// the latest preferences, so removing a source in flight stays effective.
    pub fn tick(&mut self, paths: &Paths, settings: &Settings) -> bool {
        let mut done = false;
        if let Some(task) = &self.task {
            match task.try_recv() {
                Ok(reports) => {
                    if let Ok(mut view) = VIEW.lock() {
                        view.updating = false;
                        view.sources = reports;
                    }
                    self.task = None;
                    self.next = now() + 3600;
                    done = true;
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    // A failed worker must not leave an endless progress state.
                    // Existing verified caches remain in use until the next try.
                    if let Ok(mut view) = VIEW.lock() {
                        view.updating = false;
                        for source in &mut view.sources {
                            source.error = Some("FILTER_DOWNLOAD".into());
                        }
                    }
                    self.task = None;
                    self.next = now() + 3600;
                    done = true;
                }
            }
        }
        let force = FORCE.swap(false, Ordering::Relaxed);
        if settings.enabled
            && self.task.is_none()
            && (force || self.signature != settings.sources || now() >= self.next)
        {
            self.signature = settings.sources.clone();
            self.next = now() + 3600;
            let paths = paths.clone();
            let sources = settings.sources.clone();
            let (tx, rx) = mpsc::channel();
            self.task = Some(rx);
            if let Ok(mut view) = VIEW.lock() {
                view.updating = true;
            }
            let _ = std::thread::Builder::new()
                .name("filter-lists".into())
                .spawn(move || {
                    let mut reports = Vec::new();
                    for source in sources {
                        let old = read_cache(&paths, &source.url);
                        let mut report = SourceView {
                            url: source.url.clone(),
                            rules: old.as_ref().map_or(0, |c| c.rules.len()),
                            ignored: old.as_ref().map_or(0, |c| c.ignored),
                            updated_at: old.as_ref().map_or(0, |c| c.updated_at),
                            error: None,
                            has_exact_only: old
                                .as_ref()
                                .is_some_and(|c| c.rules.iter().any(|r| !r.allow && !r.subtree)),
                        };
                        if source.enabled
                            && (force
                                || old
                                    .as_ref()
                                    .is_none_or(|c| now().saturating_sub(c.updated_at) >= REFRESH))
                        {
                            match download(&paths, &source).and_then(|cached| {
                                atomic_write(
                                    &cache_path(&paths, &source.url),
                                    &serde_json::to_vec(&cached).map_err(|e| e.to_string())?,
                                )?;
                                Ok(cached)
                            }) {
                                Ok(cached) => {
                                    report.rules = cached.rules.len();
                                    report.ignored = cached.ignored;
                                    report.updated_at = cached.updated_at;
                                }
                                Err(error) => report.error = Some(error),
                            }
                        }
                        reports.push(report);
                    }
                    let _ = tx.send(reports);
                });
        }
        done
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    #[test]
    fn rejected_preflight_restores_policy_files_and_memory_then_commit_keeps_candidate() {
        let _shared = crate::health::MONITOR_GENERATION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let state = std::env::temp_dir().join(format!("kd-preflight-{}", std::process::id()));
        let paths = Paths { project: state.clone(), state: state.clone() };
        std::fs::create_dir_all(&state).unwrap();
        // Dropping a rejected first configuration must remove files it created.
        {
            let original = checkpoint(&paths).unwrap();
            render(&paths, &Settings { enabled: true, block: vec!["first.example.org".into()], ..Settings::default() }, &[]).unwrap();
            assert!(!health_allows("first.example.org"));
            drop(original);
            assert!(ZONE_FILES.iter().all(|(_, file)| !state.join("filters").join(file).exists()));
        }
        let old = Settings { enabled: true, block: vec!["old.example.org".into()], ..Settings::default() };
        render(&paths, &old, &[]).unwrap();
        let previous_signature = signature();
        let files: Vec<_> = ZONE_FILES.iter().map(|(_, file)| std::fs::read(state.join("filters").join(file)).unwrap()).collect();
        {
            let mut original = checkpoint(&paths).unwrap();
            render(&paths, &Settings { enabled: true, block: vec!["new.example.org".into()], ..Settings::default() }, &[]).unwrap();
            assert!(!health_allows("new.example.org"));
            assert_ne!(signature(), previous_signature);
            original.restore().unwrap();
            // Restore is idempotent, including the following destructor.
            original.restore().unwrap();
        }
        assert_eq!(signature(), previous_signature);
        assert!(!health_allows("old.example.org"));
        assert!(health_allows("new.example.org"));
        for ((_, file), bytes) in ZONE_FILES.iter().zip(files.iter()) {
            assert_eq!(&std::fs::read(state.join("filters").join(file)).unwrap(), bytes);
        }
        {
            let original = checkpoint(&paths).unwrap();
            render(&paths, &Settings::default(), &[]).unwrap();
            assert!(health_allows("old.example.org"));
            drop(original);
        }
        assert!(!health_allows("old.example.org"));
        let original = checkpoint(&paths).unwrap();
        render(&paths, &Settings { enabled: true, block: vec!["new.example.org".into()], ..Settings::default() }, &[]).unwrap();
        original.commit();
        assert!(!health_allows("new.example.org"));
        assert!(health_allows("old.example.org"));
        assert!(std::fs::read_dir(state.join("filters")).unwrap().all(|entry| !entry.unwrap().file_name().to_string_lossy().starts_with(".preflight-")));
        std::fs::remove_dir_all(state).unwrap();
    }
    /// Private test-binary protocol, never compiled into the shipped engine.
    /// The Python matrix supplies raw lists and compares this policy's
    /// diagnostic with real DNS answers from the bundled Unbound executable.
    #[test]
    fn policy_matrix_driver() {
        use std::io::{BufRead, Write};
        let Some(state) = std::env::var_os("KORBEN_DNS_POLICY_LAB") else {
            return;
        };
        let paths = Paths {
            project: std::path::PathBuf::from(
                std::env::var_os("KORBEN_DNS_POLICY_ENGINE").unwrap(),
            ),
            state: state.into(),
        };
        std::fs::create_dir_all(&paths.state).unwrap();
        let mut stdout = std::io::stdout().lock();
        for line in std::io::stdin().lock().lines() {
            let line = line.unwrap();
            let reply: Result<serde_json::Value> = (|| {
                let value: serde_json::Value =
                    serde_json::from_str(&line).map_err(|e| e.to_string())?;
                if value["op"] == "tls" {
                    crate::tls::prepare(&paths)?;
                    return Ok(serde_json::json!({"ok":true}));
                }
                if value["op"] == "reload" {
                    let previous: Option<[u8; 32]> =
                        serde_json::from_value(value["previous"].clone())
                            .map_err(|e| e.to_string())?;
                    reload(&paths, previous)?;
                    return Ok(serde_json::json!({"ok":true}));
                }
                let settings: Settings =
                    serde_json::from_value(value["settings"].clone()).map_err(|e| e.to_string())?;
                let settings = settings.validate()?;
                let private: Vec<crate::preferences::Zone> = serde_json::from_value(
                    value
                        .get("private")
                        .cloned()
                        .unwrap_or_else(|| serde_json::json!([])),
                )
                .map_err(|e| e.to_string())?;
                std::fs::create_dir_all(paths.state.join("filters")).map_err(|e| e.to_string())?;
                for list in value["lists"].as_array().ok_or("lists required")? {
                    let address = list["url"].as_str().ok_or("url required")?;
                    let file = cache_path(&paths, address);
                    if list["missing"] == true {
                        let _ = std::fs::remove_file(file);
                        continue;
                    }
                    if let Some(text) = list["corrupt"].as_str() {
                        atomic_write(&file, text.as_bytes())?;
                        continue;
                    }
                    let (rules, ignored) = parse(list["text"].as_str().ok_or("text required")?)?;
                    let cached = Cached {
                        url: address.into(),
                        updated_at: now(),
                        ignored,
                        rules,
                    };
                    atomic_write(
                        &file,
                        &serde_json::to_vec(&cached).map_err(|e| e.to_string())?,
                    )?;
                }
                if value["refresh"] == true {
                    let mut worker = Worker::default();
                    request_refresh();
                    worker.tick(&paths, &settings);
                    let deadline = std::time::Instant::now() + Duration::from_secs(35);
                    while worker.task.is_some() {
                        if std::time::Instant::now() > deadline {
                            return Err("worker timeout".into());
                        }
                        std::thread::sleep(Duration::from_millis(10));
                        worker.tick(&paths, &settings);
                    }
                }
                let config = render(&paths, &settings, &private)?;
                let decisions: Vec<_> = value["names"]
                    .as_array()
                    .ok_or("names required")?
                    .iter()
                    .map(|n| check(n.as_str().unwrap()))
                    .collect::<Result<_>>()?;
                Ok(
                    serde_json::json!({"config":config,"decisions":decisions,"view":snapshot(),"settings":settings,"signature":signature()}),
                )
            })();
            writeln!(
                stdout,
                "KDNS_MATRIX {}",
                match reply {
                    Ok(v) => v,
                    Err(e) => serde_json::json!({"error":e}),
                }
            )
            .unwrap();
            stdout.flush().unwrap();
        }
    }
    #[cfg(unix)]
    #[test]
    fn the_kernel_bounds_every_file_a_download_helper_writes() {
        use std::os::unix::process::ExitStatusExt;
        use std::process::Stdio;
        let folder =
            std::env::temp_dir().join(format!("kd-fsize-{}-{}", std::process::id(), now()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("download.txt");
        let size = || std::fs::metadata(&file).unwrap().len();
        let dd = |blocks: u32| {
            let mut command = Command::new("/bin/dd");
            command
                .arg("if=/dev/zero")
                .arg(format!("of={}", file.display()))
                .args(["bs=1024", &format!("count={blocks}")])
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            limit_file_size(&mut command, 10_000);
            command.status().unwrap()
        };
        assert!(dd(9).success(), "writes within the limit are untouched");
        assert_eq!(size(), 9 * 1024);
        let refused = dd(64);
        // The write fails: SIGXFSZ, ignored, does not kill the helper.
        assert_eq!(refused.signal(), None, "{refused}");
        assert!(!refused.success());
        assert!((9 * 1024..=10_000).contains(&size()), "{}", size());
        // curl reports it as a write error, even for a body of unknown size.
        let curl = std::path::Path::new("/usr/bin/curl");
        if curl.is_file() {
            let mut command = Command::new(curl);
            command
                .args(["--disable", "--silent", "--max-time", "10", "--output"])
                .arg(&file)
                .arg("file:///dev/zero")
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            limit_file_size(&mut command, 10_000);
            assert_eq!(command.status().unwrap().code(), Some(23));
            assert!(size() <= 10_000, "{}", size());
        }
        std::fs::remove_dir_all(folder).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn a_list_download_stops_at_its_size_bound_even_of_unknown_length() {
        use std::os::unix::fs::PermissionsExt;
        let state =
            std::env::temp_dir().join(format!("kd-list-bound-{}-{}", std::process::id(), now()));
        std::fs::create_dir_all(&state).unwrap();
        let paths = Paths {
            project: state.clone(),
            state: state.clone(),
        };
        // Stands in for curl, without any network: writes the list its URL
        // names, the large one streamed with no announced length.
        let curl = state.join("curl");
        std::fs::write(
            &curl,
            "#!/bin/sh\n\
             while [ $# -gt 1 ]; do\n\
             case $1 in --output) output=$2 ;; --url) address=$2 ;; esac\n\
             shift\n\
             done\n\
             case $address in\n\
             */small.txt) printf '0.0.0.0 ads.example.org\\n' > \"$output\" ;;\n\
             *) exec /bin/dd if=/dev/zero of=\"$output\" bs=1048576 count=9 ;;\n\
             esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o755)).unwrap();
        let file = state.join("download.txt");
        let pinned = "lists.example:443:192.0.2.1";
        let list = |name: &str| {
            let address = format!("https://lists.example/{name}");
            fetch_list(&paths, &curl, &address, pinned, &file)
        };
        assert_eq!(list("small.txt").unwrap(), b"0.0.0.0 ads.example.org\n");
        // Stopped at the bound by the kernel: curl fails, the list is refused.
        assert_eq!(list("large.txt"), Err("FILTER_DOWNLOAD".to_owned()));
        let size = std::fs::metadata(&file).unwrap().len();
        assert!((MAX_BYTES..=MAX_BYTES + 1).contains(&size), "{size}");
        std::fs::remove_dir_all(state).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn generated_policies_stay_private_to_the_resolver_account() {
        use std::os::unix::fs::PermissionsExt;
        let _shared = crate::health::MONITOR_GENERATION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let state =
            std::env::temp_dir().join(format!("kd-private-{}-{}", std::process::id(), now()));
        let paths = Paths {
            project: state.clone(),
            state: state.clone(),
        };
        let folder = state.join("filters");
        std::fs::create_dir_all(&folder).unwrap();
        // As an earlier version left it, public.
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o711)).unwrap();
        let settings = Settings {
            enabled: true,
            block: vec!["blocked.example.org".into()],
            ..Settings::default()
        };
        render(&paths, &settings, &[]).unwrap();
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        // Outside the macOS system service, the resolver runs as this account.
        #[cfg(target_os = "macos")]
        assert_eq!(mode(&folder), 0o700);
        for (_, file) in ZONE_FILES {
            assert_eq!(mode(&folder.join(file)), 0o600, "{file}");
        }
        assert!(std::fs::read_to_string(folder.join("personal.zone"))
            .unwrap()
            .contains("blocked.example.org CNAME ."));
        std::fs::remove_dir_all(state).unwrap();
    }
    #[test]
    fn failed_worker_releases_progress_and_keeps_a_bounded_retry() {
        let (tx, rx) = mpsc::channel();
        drop(tx);
        let mut worker = Worker {
            task: Some(rx),
            ..Worker::default()
        };
        let paths = Paths {
            project: std::env::temp_dir(),
            state: std::env::temp_dir(),
        };
        assert!(worker.tick(&paths, &Settings::default()));
        assert!(worker.task.is_none());
        assert!(worker.next > now());
    }
    #[test]
    fn parses_only_dns_semantics_without_widening_browser_rules() {
        let (r,ignored)=parse("! title\n||ads.example^\n@@||ok.ads.example^\n0.0.0.0 exact.example # x\n:: multi.example second.example\nplain.example\n|only.example|\n||bad.example^$third-party\nfoo##.ad\n/regex/\n||bad.example/path\n1.2.3.4 redirect.example\n").unwrap();
        assert_eq!(r.len(), 7);
        assert_eq!(ignored, 5);
        assert!(r[0].subtree);
        assert!(r[1].allow);
        assert!(!r[2].subtree);
    }
    #[test]
    fn subscription_urls_preserve_cdn_versions_without_accepting_credentials() {
        let address = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt";
        let (normalized, host) = url(address).unwrap();
        assert_eq!(normalized, address);
        assert_eq!(host, "cdn.jsdelivr.net");
        for prefix in ["@", "reader@", "reader:password@"] {
            let invalid = address.replace("://", &format!("://{prefix}"));
            assert_eq!(url(&invalid).unwrap_err(), "FILTER_URL");
        }
    }
    #[test]
    fn hostile_urls_and_rules_never_become_directives_or_internal_requests() {
        for u in [
            "http://example.org/f",
            "https://user:pw@example.org/f",
            "https://127.0.0.1/f",
            "https://localhost/f",
            "https://router.local/f",
            "https://[::1]/f",
            "https://example.org:8443/f",
            "https://example.org/f\n--insecure",
            "https://example.org/f#x",
        ] {
            assert!(url(u).is_err(), "{u}");
        }
        for d in [
            "x.\nserver:",
            "*.example.org",
            "https://example.org",
            "foo_bar.example",
            ".example.org",
            "127.0.0.1",
        ] {
            assert!(domain(d).is_err(), "{d}");
        }
        for ip in [
            "0.0.0.1",
            "127.0.0.1",
            "10.1.1.1",
            "100.100.100.100",
            "169.254.169.254",
            "192.0.2.1",
            "198.18.0.1",
            "203.0.113.1",
            "224.0.0.1",
            "::1",
            "::ffff:8.8.8.8",
            "2001:db8::1",
            "fc00::1",
            "2002:a00:1::1",
        ] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(public_ip("185.199.108.153".parse().unwrap()));
    }
    #[test]
    fn user_and_list_exceptions_win_across_specific_blocks() {
        let mut p = Policy::default();
        for (name, allow) in [
            ("example.org", false),
            ("ok.example.org", true),
            ("ads.ok.example.org", false),
        ] {
            p.subtree.insert(
                name.into(),
                Match {
                    source: "test".into(),
                    rule: Rule {
                        domain: name.into(),
                        subtree: true,
                        allow,
                    },
                },
            );
        }
        assert!(p.decide("ads.example.org").blocked);
        assert!(!p.decide("ads.ok.example.org").blocked);
        p.user.insert("example.org".into());
        assert!(!p.decide("ads.example.org").blocked);
        assert!(!p.decide("notexample.org").blocked);
    }
    #[test]
    fn personal_rules_normalize_and_preserve_exact_wildcard_and_adblock_scope() {
        for (input, canonical) in [
            (" Ads.Example.ORG. ", "ads.example.org"),
            ("|ADS.example.org|", "ads.example.org"),
            ("*.Example.ORG.", "*.example.org"),
            ("||Example.ORG.^", "||example.org^"),
        ] {
            assert_eq!(personal_rule(input).unwrap().pattern, canonical);
        }
        for (pattern, apex, child) in [
            ("example.org", true, false),
            ("*.example.org", false, true),
            ("||example.org^", true, true),
        ] {
            let r = personal_rule(pattern).unwrap();
            assert_eq!(r.matches("example.org"), apex);
            assert_eq!(r.matches("a.b.example.org"), child);
            assert!(!r.matches("notexample.org"));
            assert!(!r.matches("example.org.attacker.net"));
        }
        for input in [
            "*",
            "*.com",
            "ad*.example.org",
            "example.*",
            "||*.example.org^",
            "/ads.*/",
            "@@||example.org^",
            "||example.org^$important",
            "https://example.org/ads",
            "example.org\nserver:",
            "x.rpz-ip",
            "127.0.0.1",
        ] {
            assert_eq!(personal_rule(input).unwrap_err(), "FILTER_RULE", "{input}");
        }
        let old: Settings =
            serde_json::from_str(r#"{"enabled":true,"sources":[],"allow":["ok.example.org"]}"#)
                .unwrap();
        assert!(old.block.is_empty());
        let mut settings = old;
        settings.block = vec!["|Example.ORG|".into(), "example.org.".into()];
        assert_eq!(settings.validate().unwrap().block, ["example.org"]);
        let settings = Settings {
            block: vec!["example.org".into(); 513],
            ..Settings::default()
        };
        assert_eq!(settings.validate().unwrap_err(), "FILTER_LIMIT");
    }
    #[test]
    fn personal_blocks_override_list_allow_but_never_user_exceptions() {
        let mut p = Policy::default();
        p.personal.push(personal_rule("||example.org^").unwrap());
        p.subtree.insert(
            "example.org".into(),
            Match {
                source: "list".into(),
                rule: Rule {
                    domain: "example.org".into(),
                    subtree: true,
                    allow: true,
                },
            },
        );
        assert_eq!(p.decide("a.example.org").reason, "user_block");
        p.user.insert("a.example.org".into());
        assert_eq!(p.decide("child.a.example.org").reason, "user_exception");
        assert!(p.decide("b.example.org").blocked);
    }
    #[test]
    fn rendered_personal_policy_is_ordered_deduplicated_and_does_not_shadow_wildcards() {
        let _shared = crate::health::MONITOR_GENERATION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let state =
            std::env::temp_dir().join(format!("kd-personal-{}-{}", std::process::id(), now()));
        let paths = Paths {
            project: state.clone(),
            state: state.clone(),
        };
        let settings = Settings {
            enabled: true,
            allow: vec!["example.org".into(), "nested.example.org".into()],
            block: vec![
                "*.example.org".into(),
                "exact.deep.example.org".into(),
                "||both.example.net^".into(),
                "both.example.net".into(),
            ],
            ..Settings::default()
        };
        let config = render(&paths, &settings, &[]).unwrap();
        assert!(
            config.find("exceptions.korben-dns").unwrap()
                < config.find("personal.korben-dns").unwrap()
        );
        assert!(
            config.find("personal.korben-dns").unwrap()
                < config.find("filters.korben-dns").unwrap()
        );
        let zone = std::fs::read_to_string(state.join("filters/personal.zone")).unwrap();
        let exceptions = std::fs::read_to_string(state.join("filters/exceptions.zone")).unwrap();
        assert!(exceptions.contains("*.example.org CNAME rpz-passthru."));
        assert!(!exceptions.contains("nested.example.org"));
        assert!(zone.contains("*.example.org CNAME .\n"));
        assert!(!zone.contains("\nexample.org CNAME"));
        assert!(!zone.contains("deep.example.org"));
        assert_eq!(zone.matches("\nboth.example.net CNAME").count(), 1);
        std::fs::remove_dir_all(state).unwrap();
    }
    #[test]
    fn configuration_checks_read_header_only_copies_of_the_policy_zones() {
        let _shared = crate::health::MONITOR_GENERATION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let state =
            std::env::temp_dir().join(format!("kd-check-{}-{}", std::process::id(), now()));
        let paths = Paths {
            project: state.clone(),
            state: state.clone(),
        };
        let settings = Settings {
            enabled: true,
            block: vec!["blocked.example.org".into()],
            ..Settings::default()
        };
        let rpz = render(&paths, &settings, &[]).unwrap();
        let clauses: Vec<_> = rpz.split("rpz:\n").skip(1).collect();
        assert_eq!(clauses.len(), ZONE_FILES.len());
        for ((name, _), clause) in ZONE_FILES.iter().zip(clauses) {
            assert!(clause.contains(&format!("name: \"{name}.korben-dns.invalid\"")));
            assert_eq!(clause.matches("    tags:").count(), 1);
            assert!(clause.contains(&format!("    tags: \"{CLIENT_POLICY_TAG}\"\n")));
        }
        let config = format!("server:\n    verbosity: 1\n{rpz}");
        let checked = check_config(&paths, &config).unwrap();
        // Every directive except the four zone files is identical.
        let differing: Vec<_> = config.lines().zip(checked.lines()).filter(|(a, b)| a != b).collect();
        assert_eq!(config.lines().count(), checked.lines().count());
        assert_eq!(differing.len(), 4);
        for (name, file) in ZONE_FILES {
            let real = state.join("filters").join(file);
            let copy = state.join("filters").join("check").join(file);
            let quoted = |p: &std::path::Path| crate::config::quote(&p.to_string_lossy()).unwrap();
            assert!(config.contains(&format!("zonefile: {}\n", quoted(&real))));
            assert!(checked.contains(&format!("zonefile: {}\n", quoted(&copy))));
            assert!(!checked.contains(&quoted(&real)));
            assert_eq!(
                std::fs::read_to_string(&copy).unwrap(),
                zone_header(&format!("{name}.korben-dns.invalid"))
            );
            assert!(std::fs::read_to_string(&real).unwrap().starts_with(&std::fs::read_to_string(&copy).unwrap()));
        }
        assert!(std::fs::read_to_string(state.join("filters/personal.zone")).unwrap().contains("blocked.example.org CNAME ."));
        std::fs::remove_dir_all(state).unwrap();
    }
    #[test]
    fn parses_wildcards_and_supports_per_list_include_subdomains_and_pause() {
        let (rules, ignored) = parse("*.wild.example\nbare.example\n*bad.example\n").unwrap();
        assert_eq!(ignored, 1);
        assert_eq!(rules.len(), 2);
        assert!(rules[0].subtree && rules[0].domain == "wild.example");
        assert!(!rules[1].subtree && rules[1].domain == "bare.example");

        let state = std::env::temp_dir().join(format!("dns-filter-sub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(state.join("filters")).unwrap();
        let paths = Paths { project: state.clone(), state: state.clone() };
        let url_str = "https://lists.example.org/domains.txt";
        let cached = Cached {
            url: url_str.into(),
            updated_at: now(),
            ignored: 0,
            rules: vec![Rule { domain: "tracker.example".into(), subtree: false, allow: false }],
        };
        std::fs::write(cache_path(&paths, url_str), serde_json::to_vec(&cached).unwrap()).unwrap();

        let mut settings = Settings {
            enabled: true,
            sources: vec![Source {
                name: "BareList".into(),
                url: url_str.into(),
                enabled: true,
                include_subdomains: false,
            }],
            ..Settings::default()
        };
        render(&paths, &settings, &[]).unwrap();
        assert!(check("tracker.example").unwrap().blocked);
        assert!(!check("sub.tracker.example").unwrap().blocked);

        settings.sources[0].include_subdomains = true;
        render(&paths, &settings, &[]).unwrap();
        assert!(check("sub.tracker.example").unwrap().blocked);

        pause_for(300).unwrap();
        assert!(is_paused());
        assert!(check("sub.tracker.example").unwrap().paused);
        pause_for(0).unwrap();
        assert!(!is_paused());
        let _ = std::fs::remove_dir_all(state);
    }
}
