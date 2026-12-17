use serde_json::{json, Value};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    ControlStatus, ListForwards, UnexpectedForwarder, ListAuthZones, ZoneMissing,
    ZoneSerialMismatch, UnexpectedZone, RootProbe, RootRcode, RootNotAuthenticated,
    RootSerialMismatch, EngineExited, Ready,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    Timeout, AccessDenied, Refused, InvalidResponse, Other, Bind, Permission,
    TrustAnchor, Certificate, ZoneLoad, Validation, Configuration, ExpectedAnswer, UnexpectedAnswer,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Stage { Bind, Connect, Configure, Send, Receive, Decode }

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Listener { Missing, Engine, Other, Mixed }

#[derive(Default, Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Trace {
    pub attempts: u32,
    pub step: Option<Step>,
    pub error: Option<Observation>,
    pub root_rcode: Option<u8>,
    pub root_ad: Option<bool>,
    pub root_serial: Option<u32>,
    pub local_canary: Option<Observation>,
    pub root_io: Option<Stage>,
    pub udp_io: Option<Stage>,
    pub tcp_io: Option<Stage>,
    pub local_canary_tcp: Option<Observation>,
    pub udp_listener: Option<Listener>,
    pub tcp_listener: Option<Listener>,
    pub wfp_rules_verified: Option<bool>,
    pub engine_local_service: Option<bool>,
    pub third_party_loopback_dns: Option<bool>,
    pub udp_query_delta: Option<u64>,
    pub tcp_query_delta: Option<u64>,
    pub unbound_error: Option<Observation>,
}

pub fn unbound_error(line: &str) -> Option<Observation> {
    let text = line.to_ascii_lowercase();
    if !text.contains("error:") && !text.contains("fatal error") { return None; }
    Some(if text.contains("bind") || text.contains("address already in use") { Observation::Bind }
    else if text.contains("permission denied") || text.contains("access is denied") { Observation::Permission }
    else if text.contains("trust anchor") || text.contains("trust-anchor") { Observation::TrustAnchor }
    else if text.contains("certificate") || text.contains("ssl") { Observation::Certificate }
    else if text.contains("auth zone") || text.contains("zonefile") || text.contains("auth-zone") { Observation::ZoneLoad }
    else if text.contains("validation") || text.contains("dnssec") { Observation::Validation }
    else if text.contains("config") { Observation::Configuration }
    else { Observation::Other })
}

impl Trace {
    pub fn control(&mut self, step: Step, result: crate::Result<String>) -> Option<String> {
        self.step = Some(step);
        result.map_err(|message| {
            self.error = Some(if message.starts_with("Component timed out:") { Observation::Timeout }
                else if message.ends_with("(os error 10013)") { Observation::AccessDenied }
                else if message.to_ascii_lowercase().contains("connection refused") { Observation::Refused }
                else { unbound_error(&message).unwrap_or(Observation::Other) });
        }).ok()
    }

    pub fn root_answer(&mut self, answer: &Value, serial: Option<u32>) -> bool {
        self.root_rcode = answer["rcode"].as_u64().and_then(|code| code.try_into().ok());
        self.root_ad = answer["ad"].as_bool();
        self.root_serial = answer["serial"].as_u64().and_then(|value| value.try_into().ok());
        self.step = Some(if answer["rcode"] != 0 { Step::RootRcode }
            else if answer["ad"] != true { Step::RootNotAuthenticated }
            else if serial.is_some_and(|expected| answer["serial"] != expected) { Step::RootSerialMismatch }
            else { Step::Ready });
        self.step == Some(Step::Ready)
    }
}

fn failure_code(message: &str) -> &'static str {
    match message {
        text if text.starts_with("Port 53 is already occupied on ") => "local_port_53_in_use",
        text if text.starts_with("Local DNS access on port 53 is blocked") => "local_dns_blocked",
        text if text.starts_with("Direct DNS access on port 53 is ") => "port_53_blocked",
        crate::runtime::CLOCK_ERROR => "clock_wrong",
        "Unbound exited during startup; see diagnostics" => "engine_exited",
        "Unbound did not confirm a DNSSEC-validated root zone" => "local_root_unconfirmed",
        "Unbound validated no answer from the root servers: no network or a wrong clock" => "remote_root_unconfirmed",
        "Unexpected DNS forwarder configured" => "unexpected_forwarder",
        "STATE_ENTRY_BLOCKED" => "state_unavailable",
        "The local service is unavailable" => "service_unreachable",
        "The DNS service did not attach to this application" => "attach_failed",
        "Control request timed out" => "control_timeout",
        "Controller stopped responding; resolver stopped" => "controller_timeout",
        "DNS engine stopped unexpectedly; restarting" | "The DNS engine stopped unexpectedly" => "engine_stopped",
        "RELAY_BRIDGE_UNAVAILABLE" => "relay_unavailable",
        text if text.ends_with("(os error 10013)") => "access_denied_10013",
        _ => "unknown",
    }
}

#[derive(Clone, Copy)]
pub struct Failure {
    code: &'static str,
    updated_at: Option<u64>,
    trace: Option<Trace>,
}

pub fn observe(snapshot: &Value, last: &mut Option<Failure>) -> Value {
    let status = &snapshot["status"];
    let phase = status["phase"].as_str();
    if snapshot["installed"] == false || snapshot["owner_matches"] == false
        || status["running"] == true
    {
        *last = None;
    } else if phase == Some("error") {
        let message = status["message"].as_str().unwrap_or_default();
        if message != "Resolver startup cancelled" && !message.starts_with("Stopped;") {
            *last = Some(Failure {
                code: failure_code(message),
                updated_at: status["updated_at"].as_u64(),
                trace: serde_json::from_value(status["startup_trace"].clone()).ok(),
            });
        }
    }
    json!({
        "service_error": (phase == Some("unavailable")).then(|| failure_code(status["message"].as_str().unwrap_or_default())),
        "last_engine_failure": last.map(|failure| json!({
            "code": failure.code, "updated_at": failure.updated_at, "trace": failure.trace,
        })),
        "previous_service_error": snapshot["previous_error"]["message"].as_str().map(failure_code),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_still_requires_authenticated_matching_root() {
        let mut trace = Trace::default();
        for (rcode, ad, serial, step) in [
            (2, false, 1, Step::RootRcode), (0, false, 1, Step::RootNotAuthenticated),
            (0, true, 2, Step::RootSerialMismatch), (0, true, 1, Step::Ready),
        ] {
            let answer = json!({"rcode":rcode,"ad":ad,"serial":serial});
            assert_eq!(trace.root_answer(&answer, Some(1)), step == Step::Ready);
            assert_eq!(trace.step, Some(step));
        }
    }

    #[test]
    fn cached_trace_only_contains_typed_observations() {
        let mut trace = Trace::default();
        trace.control(Step::ListAuthZones, Err("Component timed out: private.exe".into()));
        trace.unbound_error = unbound_error("fatal error: cannot bind private.invalid");
        trace.local_canary = Some(Observation::ExpectedAnswer);
        let mut status = json!({"phase":"error", "startup_trace":trace});
        status["startup_trace"]["raw"] = json!("private.invalid");
        let mut last = None;
        observe(&json!({"status":status}), &mut last);
        for phase in ["unavailable", "stopped", "paused"] {
            observe(&json!({"status":{"phase":phase}}), &mut last);
        }
        let report = observe(&json!({"status":{"phase":"paused"}}), &mut last);
        let exported = &report["last_engine_failure"]["trace"];
        assert_eq!(exported["step"], "list_auth_zones");
        assert_eq!(exported["error"], "timeout");
        assert_eq!(exported["unbound_error"], "bind");
        assert_eq!(exported["local_canary"], "expected_answer");
        assert!(!report.to_string().contains("private"));
    }

    #[test]
    fn failed_start_survives_retry_and_ipc_loss_without_free_text() {
        let mut last = None;
        let unavailable = json!({"installed":true,"status":{"phase":"unavailable","running":false,
            "message":"The local service is unavailable"}});
        assert!(observe(&unavailable, &mut last)["last_engine_failure"].is_null());
        let failed = json!({"status":{"phase":"error","updated_at":42,
            "message":"Port 53 is already occupied on TCP 127.0.0.1:53 by PID 789 (private.exe)"},
            "previous_error":{"message":"private.invalid"}});
        let report = observe(&failed, &mut last);
        assert_eq!(report["previous_service_error"], "unknown");
        assert!(!report.to_string().contains("private"));
        observe(&json!({"status":{"phase":"starting"}}), &mut last);
        let retry = observe(&unavailable, &mut last);
        assert_eq!(retry["service_error"], "service_unreachable");
        assert_eq!(retry["last_engine_failure"], json!({"code":"local_port_53_in_use","updated_at":42,"trace":null}));
        for snapshot in [json!({"status":{"running":true}}), json!({"installed":false}), json!({"owner_matches":false})] {
            observe(&failed, &mut last);
            observe(&snapshot, &mut last);
            assert!(observe(&unavailable, &mut last)["last_engine_failure"].is_null());
        }
    }

    #[test]
    fn socket_denial_does_not_imply_a_local_conflict() {
        assert_eq!(failure_code("Accès refusé (os error 10013)"), "access_denied_10013");
        assert_eq!(failure_code("Local DNS access on port 53 is blocked"), "local_dns_blocked");
        assert_eq!(failure_code("Direct DNS access on port 53 is blocked or unreachable"), "port_53_blocked");
        assert_eq!(failure_code("Direct DNS access on port 53 is refused by the network"), "port_53_blocked");
        assert_eq!(failure_code("Port 5353 is already occupied on UDP"), "unknown");
        assert_eq!(failure_code("Unbound exited during startup; see diagnostics"), "engine_exited");
    }
}
