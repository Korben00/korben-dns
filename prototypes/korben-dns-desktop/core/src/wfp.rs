//! Persistent Windows Filtering Platform (WFP) lock for local DNS port 53.
//!
//! The sublayer and filter specifications live outside `#[cfg(windows)]` so
//! GUID uniqueness, address scope, SDDL strings and weight ordering are
//! verified by unit tests on every host platform.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DNS_PORT: u16 = 53;

/// Fixed sublayer GUID for KORBEN DNS. Not tied to any WFP provider or
/// Windows service name so BFE loads the persistent filters at boot.
pub const SUBLAYER_KEY: u128 = 0x6b6f_7262_656e_444e_9353_7766_7073_7562;
pub const SUBLAYER_NAME: &str = "KORBEN DNS";
pub const SUBLAYER_DESCRIPTION: &str = "Restricts local DNS port 53 to KORBEN DNS";
pub const SUBLAYER_WEIGHT: u16 = 0xFF00;

pub const WEIGHT_PERMIT: u8 = 12;
pub const WEIGHT_BLOCK: u8 = 8;

/// Permit only LocalService (combined with `ALE_APP_ID == unbound.exe`).
/// `O:SYG:SY` satisfies `SeAccessCheck`'s owner/group requirement without
/// granting `FWP_ACTRL_MATCH_FILTER` (`CC`) to SYSTEM.
pub const LOCAL_SERVICE_USER_SDDL: &str = "O:SYG:SYD:(A;;CC;;;LS)";

/// Match non-service accounts (interactive users, AppContainers and LPAC) while
/// explicitly excluding SYSTEM, LocalService and NetworkService so services
/// such as Hyper-V or Internet Connection Sharing can still wildcard-bind.
pub const NON_SERVICE_USER_SDDL: &str =
    "O:SYG:SYD:(D;;CC;;;SY)(D;;CC;;;LS)(D;;CC;;;NS)(A;;CC;;;WD)(A;;CC;;;AC)(A;;CC;;;S-1-15-2-2)";

pub const IPV4_LOOPBACK: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
pub const IPV4_EXACT_MASK: u32 = 0xFFFF_FFFF;
pub const IPV6_LOOPBACK: Ipv6Addr = Ipv6Addr::LOCALHOST;
pub const IPV6_MAPPED_LOOPBACK: Ipv6Addr = Ipv6Addr::new(0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 0x0001);
pub const IPV6_EXACT_PREFIX: u8 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    AleResourceAssignmentV4,
    AleResourceAssignmentV6,
    AleAuthRecvAcceptV4,
    AleAuthRecvAcceptV6,
    AleAuthListenV4,
    AleAuthListenV6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Permit,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleKind {
    /// Permit installed `unbound.exe` running as `LocalService` on local port 53.
    PermitUnboundLocalService,
    /// Block exact IPv4 `127.0.0.1/32` on local port 53.
    BlockIpv4Exact(Ipv4Addr),
    /// Block exact IPv6 `/128` (`::1` or `::ffff:127.0.0.1`) on local port 53.
    BlockIpv6Exact(Ipv6Addr),
    /// Block wildcard bind (`0.0.0.0:53` or `[::]:53`) for non-service accounts.
    BlockWildcardNonService,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilterSpec {
    pub key: u128,
    pub name: &'static str,
    pub layer: Layer,
    pub action: Action,
    pub weight: u8,
    pub kind: RuleKind,
}

pub const FILTER_SPECS: &[FilterSpec] = &[
    // ALE_RESOURCE_ASSIGNMENT_V4
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0001_0000_0001,
        name: "KORBEN DNS Permit Unbound Bind V4",
        layer: Layer::AleResourceAssignmentV4,
        action: Action::Permit,
        weight: WEIGHT_PERMIT,
        kind: RuleKind::PermitUnboundLocalService,
    },
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0001_0000_0002,
        name: "KORBEN DNS Block Loopback Bind V4",
        layer: Layer::AleResourceAssignmentV4,
        action: Action::Block,
        weight: WEIGHT_BLOCK,
        kind: RuleKind::BlockIpv4Exact(IPV4_LOOPBACK),
    },
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0001_0000_0003,
        name: "KORBEN DNS Block Wildcard Bind V4",
        layer: Layer::AleResourceAssignmentV4,
        action: Action::Block,
        weight: WEIGHT_BLOCK,
        kind: RuleKind::BlockWildcardNonService,
    },
    // ALE_RESOURCE_ASSIGNMENT_V6
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0002_0000_0001,
        name: "KORBEN DNS Permit Unbound Bind V6",
        layer: Layer::AleResourceAssignmentV6,
        action: Action::Permit,
        weight: WEIGHT_PERMIT,
        kind: RuleKind::PermitUnboundLocalService,
    },
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0002_0000_0002,
        name: "KORBEN DNS Block Loopback Bind V6",
        layer: Layer::AleResourceAssignmentV6,
        action: Action::Block,
        weight: WEIGHT_BLOCK,
        kind: RuleKind::BlockIpv6Exact(IPV6_LOOPBACK),
    },
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0002_0000_0003,
        name: "KORBEN DNS Block Mapped Loopback Bind V6",
        layer: Layer::AleResourceAssignmentV6,
        action: Action::Block,
        weight: WEIGHT_BLOCK,
        kind: RuleKind::BlockIpv6Exact(IPV6_MAPPED_LOOPBACK),
    },
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0002_0000_0004,
        name: "KORBEN DNS Block Wildcard Bind V6",
        layer: Layer::AleResourceAssignmentV6,
        action: Action::Block,
        weight: WEIGHT_BLOCK,
        kind: RuleKind::BlockWildcardNonService,
    },
    // ALE_AUTH_RECV_ACCEPT_V4
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0003_0000_0001,
        name: "KORBEN DNS Permit Unbound RecvAccept V4",
        layer: Layer::AleAuthRecvAcceptV4,
        action: Action::Permit,
        weight: WEIGHT_PERMIT,
        kind: RuleKind::PermitUnboundLocalService,
    },
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0003_0000_0002,
        name: "KORBEN DNS Block Loopback RecvAccept V4",
        layer: Layer::AleAuthRecvAcceptV4,
        action: Action::Block,
        weight: WEIGHT_BLOCK,
        kind: RuleKind::BlockIpv4Exact(IPV4_LOOPBACK),
    },
    // ALE_AUTH_RECV_ACCEPT_V6
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0004_0000_0001,
        name: "KORBEN DNS Permit Unbound RecvAccept V6",
        layer: Layer::AleAuthRecvAcceptV6,
        action: Action::Permit,
        weight: WEIGHT_PERMIT,
        kind: RuleKind::PermitUnboundLocalService,
    },
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0004_0000_0002,
        name: "KORBEN DNS Block Loopback RecvAccept V6",
        layer: Layer::AleAuthRecvAcceptV6,
        action: Action::Block,
        weight: WEIGHT_BLOCK,
        kind: RuleKind::BlockIpv6Exact(IPV6_LOOPBACK),
    },
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0004_0000_0003,
        name: "KORBEN DNS Block Mapped Loopback RecvAccept V6",
        layer: Layer::AleAuthRecvAcceptV6,
        action: Action::Block,
        weight: WEIGHT_BLOCK,
        kind: RuleKind::BlockIpv6Exact(IPV6_MAPPED_LOOPBACK),
    },
    // ALE_AUTH_LISTEN_V4
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0005_0000_0001,
        name: "KORBEN DNS Permit Unbound Listen V4",
        layer: Layer::AleAuthListenV4,
        action: Action::Permit,
        weight: WEIGHT_PERMIT,
        kind: RuleKind::PermitUnboundLocalService,
    },
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0005_0000_0002,
        name: "KORBEN DNS Block Loopback Listen V4",
        layer: Layer::AleAuthListenV4,
        action: Action::Block,
        weight: WEIGHT_BLOCK,
        kind: RuleKind::BlockIpv4Exact(IPV4_LOOPBACK),
    },
    // ALE_AUTH_LISTEN_V6
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0006_0000_0001,
        name: "KORBEN DNS Permit Unbound Listen V6",
        layer: Layer::AleAuthListenV6,
        action: Action::Permit,
        weight: WEIGHT_PERMIT,
        kind: RuleKind::PermitUnboundLocalService,
    },
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0006_0000_0002,
        name: "KORBEN DNS Block Loopback Listen V6",
        layer: Layer::AleAuthListenV6,
        action: Action::Block,
        weight: WEIGHT_BLOCK,
        kind: RuleKind::BlockIpv6Exact(IPV6_LOOPBACK),
    },
    FilterSpec {
        key: 0x6b6f_7262_656e_444e_9353_0006_0000_0003,
        name: "KORBEN DNS Block Mapped Loopback Listen V6",
        layer: Layer::AleAuthListenV6,
        action: Action::Block,
        weight: WEIGHT_BLOCK,
        kind: RuleKind::BlockIpv6Exact(IPV6_MAPPED_LOOPBACK),
    },
];

/// Host-byte-order representation expected by `FWP_V4_ADDR_AND_MASK`.
pub fn ipv4_host_order(ip: Ipv4Addr) -> u32 {
    u32::from(ip)
}

/// Whether a local socket `(addr, port)` conflicts with KORBEN DNS's port 53
/// loopback listeners, including wildcard binds (`0.0.0.0:53`, `[::]:53`) and
/// IPv4-mapped IPv6 loopback (`[::ffff:127.0.0.1]:53`), while leaving distinct
/// loopback addresses such as `127.0.2.2` (Cloudflare WARP) untouched.
pub fn conflicts_with_local_dns(addr: IpAddr, port: u16, target_port: u16) -> bool {
    if port != target_port {
        return false;
    }
    match addr {
        IpAddr::V4(ip) => ip == IPV4_LOOPBACK || ip.is_unspecified(),
        IpAddr::V6(ip) => {
            ip == IPV6_LOOPBACK || ip.is_unspecified() || ip == IPV6_MAPPED_LOOPBACK
        }
    }
}

/// Windows SID for `NT AUTHORITY\SYSTEM` (`LocalSystem`).
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

/// Whether a Windows socket on `local_port` is the built-in Internet Connection
/// Sharing (`SharedAccess`) wildcard UDP DNS proxy (`0.0.0.0:53` or `[::]:53`)
/// hosted in `%SystemRoot%\System32\svchost.exe` under `LocalSystem`.
///
/// Windows 10/11 runs `SharedAccess` for WSL2, Hyper-V and Mobile Hotspot.
/// Unbound (`LocalService`) binds strictly to `127.0.0.1:53` and `[::1]:53` and
/// coexists with `SharedAccess`'s wildcard UDP socket while WFP
/// `ALE_AUTH_RECV_ACCEPT` restricts loopback port 53 traffic to Unbound.
/// Exact loopback binds, TCP listeners, non-LocalSystem processes, non-svchost
/// binaries, and any other service remain hard conflicts.
pub fn is_coexisting_ics_wildcard_udp(
    is_udp: bool,
    addr: IpAddr,
    local_port: u16,
    target_port: u16,
    owner_sid: Option<&str>,
    is_svchost: bool,
    service_names: &[&str],
) -> bool {
    is_udp
        && target_port == DNS_PORT
        && local_port == DNS_PORT
        && addr.is_unspecified()
        && owner_sid == Some(LOCAL_SYSTEM_SID)
        && is_svchost
        && service_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case("SharedAccess"))
}

/// Whether `ip` is matched by one of our exact WFP loopback block filters.
pub fn blocked_exact_address(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(ip) => (ipv4_host_order(ip) & IPV4_EXACT_MASK) == ipv4_host_order(IPV4_LOOPBACK),
        IpAddr::V6(ip) => ip == IPV6_LOOPBACK || ip == IPV6_MAPPED_LOOPBACK,
    }
}

/// Platform-independent summary of a WFP filter inspected after a port 53
/// startup block, allowing unit tests on every host OS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WfpFilterSummary {
    pub provider_name: Option<String>,
    pub provider_description: Option<String>,
    pub filter_name: String,
    pub filter_description: String,
    pub is_block: bool,
    pub is_connect_layer: bool,
    pub targets_port_53: bool,
    pub is_korben_dns: bool,
    pub is_builtin_microsoft: bool,
}

pub fn is_builtin_microsoft_provider(
    provider_name: Option<&str>,
    provider_description: Option<&str>,
) -> bool {
    if let Some(name) = provider_name.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = name.to_ascii_lowercase();
        for prefix in [
            "microsoft",
            "windows",
            "tcp/ip",
            "ipsec",
            "ike",
            "wfplwfs",
            "bfe",
            "pare-feu",
            "fournisseur",
            "service ",
            "qos",
            "teredo",
            "directaccess",
            "nrpt",
        ] {
            if lower.starts_with(prefix) {
                return true;
            }
        }
    }
    if let Some(desc) = provider_description.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = desc.to_ascii_lowercase();
        if lower.contains("microsoft windows") || lower.contains("microsoft corporation") {
            return true;
        }
    }
    false
}

fn strip_suffix_ci<'a>(value: &'a str, suffix: &str) -> Option<&'a str> {
    if value.len() < suffix.len() {
        return None;
    }
    let split = value.len() - suffix.len();
    if !value.is_char_boundary(split) {
        return None;
    }
    if value[split..].eq_ignore_ascii_case(suffix) {
        Some(value[..split].trim_end())
    } else {
        None
    }
}

fn clean_filter_name(raw: &str) -> String {
    let mut text = raw.trim().to_owned();
    loop {
        let next = [
            "(authconnect v4)",
            "(authconnect v6)",
            "(authrecvaccept v4)",
            "(authrecvaccept v6)",
            "(datagramdata v4)",
            "(datagramdata v6)",
            "- dns block",
            "- application-layer block",
            "- outbound block",
            "filter",
            "v4",
            "v6",
        ]
        .iter()
        .find_map(|suffix| strip_suffix_ci(&text, suffix).map(str::to_owned));
        match next {
            Some(trimmed) if !trimmed.is_empty() && trimmed.len() < text.len() => {
                text = trimmed.trim_end_matches(['-', ':', ' ']).trim().to_owned();
            }
            _ => break,
        }
    }
    text
}

fn clean_provider_name(raw: &str) -> String {
    let mut text = raw.trim().to_owned();
    for suffix in [" provider", " service", " wfp provider", " wfp"] {
        if let Some(trimmed) = strip_suffix_ci(&text, suffix) {
            if !trimmed.is_empty() {
                text = trimmed.to_owned();
            }
        }
    }
    text
}

fn is_low_level_driver_provider(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "ndivert" | "windivert" | "wintun" | "tap" | "ndis" | "bfe" | "wfp"
    )
}

fn is_generic_filter_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    for generic in [
        "dns",
        "dns block",
        "block dns",
        "block outbound dns",
        "block port 53",
        "port 53",
        "dns leak protection",
        "outbound block",
        "application-layer block",
        "firewall",
        "block all",
        "default block",
        "permanent filters",
        "permanent",
        "leakblock",
    ] {
        if lower == generic {
            return true;
        }
    }
    lower.starts_with("block ") || lower.starts_with("deny ")
}

fn mentions_dns(name: &str, description: &str) -> bool {
    let combined = format!("{} {}", name.to_ascii_lowercase(), description.to_ascii_lowercase());
    combined.contains("dns") || combined.contains("port 53")
}

pub fn format_blocker_label(provider_name: Option<&str>, filter_name: &str) -> Option<String> {
    let clean_provider = provider_name
        .map(clean_provider_name)
        .and_then(|s| crate::os::sanitize_program_name(&s));
    let clean_filter = crate::os::sanitize_program_name(&clean_filter_name(filter_name));

    let raw = match (clean_provider, clean_filter) {
        (Some(provider), Some(filter)) if !is_generic_filter_name(&filter) => {
            let filter_lower = filter.to_ascii_lowercase();
            let provider_lower = provider.to_ascii_lowercase();
            if filter_lower.contains(&provider_lower) || is_low_level_driver_provider(&provider) {
                filter
            } else {
                format!("{provider} ({filter})")
            }
        }
        (Some(provider), _) if !is_low_level_driver_provider(&provider) => provider,
        (_, Some(filter)) => filter,
        (Some(provider), None) => provider,
        (None, None) => return None,
    };
    crate::os::sanitize_program_name(&raw)
}

/// Identifies the third-party Windows WFP blocker responsible for a port 53
/// startup refusal.
///
/// Tier 1 (always enabled): explicit non-Microsoft `BLOCK` filters targeting
/// remote port 53 or mentioning DNS on outbound connect/transport layers.
/// Tier 2 (only when `allow_broad_block` is true, e.g. after `os error 10013`):
/// generic non-Microsoft `BLOCK` filters on `ALE_AUTH_CONNECT` (such as a VPN
/// kill switch without a separate port-53 rule).
pub fn identify_port_53_blocker(
    filters: &[WfpFilterSummary],
    allow_broad_block: bool,
) -> Option<String> {
    let mut tier1_port: Vec<String> = Vec::new();
    let mut tier1_dns: Vec<String> = Vec::new();
    let mut tier2_broad: Vec<String> = Vec::new();

    for filter in filters {
        if !filter.is_block
            || !filter.is_connect_layer
            || filter.is_korben_dns
            || filter.is_builtin_microsoft
        {
            continue;
        }
        if is_builtin_microsoft_provider(
            filter.provider_name.as_deref(),
            filter.provider_description.as_deref(),
        ) {
            continue;
        }
        let Some(label) = format_blocker_label(
            filter.provider_name.as_deref(),
            &filter.filter_name,
        ) else {
            continue;
        };
        if filter.targets_port_53 {
            tier1_port.push(label);
        } else if mentions_dns(&filter.filter_name, &filter.filter_description) {
            tier1_dns.push(label);
        } else if allow_broad_block {
            tier2_broad.push(label);
        }
    }

    for mut bucket in [tier1_port, tier1_dns, tier2_broad] {
        if !bucket.is_empty() {
            bucket.sort();
            return bucket.into_iter().next();
        }
    }
    None
}

#[cfg(windows)]
mod platform {
    use super::*;
    use crate::{os::windows::wide, Result};
    use std::{ffi::c_void, path::Path};
    use windows_sys::core::GUID;
    use windows_sys::Win32::{
        Foundation::{
            LocalFree, ERROR_SUCCESS, FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
        },
        NetworkManagement::WindowsFilteringPlatform::*,
        Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
        Security::PSECURITY_DESCRIPTOR,
        System::Rpc::RPC_C_AUTHN_DEFAULT,
    };

    const SDDL_REVISION_1: u32 = 1;
    /// `NL_ADDRESS_TYPE::NlatUnspecified` (`0`): matches wildcard binds
    /// (`0.0.0.0` and `::`) on `ALE_RESOURCE_ASSIGNMENT_V4/V6` without
    /// matching loopback addresses such as `127.0.2.2` (Cloudflare WARP).
    /// Note: Windows 11 does not set `FWP_CONDITION_FLAG_IS_WILDCARD_BIND`
    /// on explicit port 53 wildcard binds (`FLAGS == 0x0`).
    const NLAT_UNSPECIFIED: u8 = 0;

    fn to_guid(value: u128) -> GUID {
        GUID::from_u128(value)
    }

    fn guid_eq(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    impl Layer {
        fn guid(self) -> GUID {
            match self {
                Self::AleResourceAssignmentV4 => FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
                Self::AleResourceAssignmentV6 => FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
                Self::AleAuthRecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                Self::AleAuthRecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                Self::AleAuthListenV4 => FWPM_LAYER_ALE_AUTH_LISTEN_V4,
                Self::AleAuthListenV6 => FWPM_LAYER_ALE_AUTH_LISTEN_V6,
            }
        }
    }

    struct WfpEngine(HANDLE);
    impl WfpEngine {
        fn open() -> Result<Self> {
            let mut handle: HANDLE = std::ptr::null_mut();
            let code = unsafe {
                FwpmEngineOpen0(
                    std::ptr::null(),
                    RPC_C_AUTHN_DEFAULT as u32,
                    std::ptr::null(),
                    std::ptr::null(),
                    &mut handle,
                )
            };
            if code != ERROR_SUCCESS || handle.is_null() {
                return Err(format!("WFP engine open failed (0x{code:08x})"));
            }
            Ok(Self(handle))
        }
        fn handle(&self) -> HANDLE {
            self.0
        }
    }
    impl Drop for WfpEngine {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    FwpmEngineClose0(self.0);
                }
            }
        }
    }

    struct WfpTransaction<'a> {
        engine: &'a WfpEngine,
        active: bool,
    }
    impl<'a> WfpTransaction<'a> {
        fn begin(engine: &'a WfpEngine) -> Result<Self> {
            let code = unsafe { FwpmTransactionBegin0(engine.handle(), 0) };
            if code != ERROR_SUCCESS {
                return Err(format!("WFP transaction begin failed (0x{code:08x})"));
            }
            Ok(Self {
                engine,
                active: true,
            })
        }
        fn commit(mut self) -> Result<()> {
            let code = unsafe { FwpmTransactionCommit0(self.engine.handle()) };
            self.active = false;
            if code != ERROR_SUCCESS {
                unsafe {
                    FwpmTransactionAbort0(self.engine.handle());
                }
                return Err(format!("WFP transaction commit failed (0x{code:08x})"));
            }
            Ok(())
        }
    }
    impl Drop for WfpTransaction<'_> {
        fn drop(&mut self) {
            if self.active {
                unsafe {
                    FwpmTransactionAbort0(self.engine.handle());
                }
            }
        }
    }

    struct WfpPtr<T>(*mut T);
    impl<T> WfpPtr<T> {
        fn as_ptr(&self) -> *mut T {
            self.0
        }
    }
    impl<T> Drop for WfpPtr<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                let mut ptr: *mut c_void = self.0.cast();
                unsafe {
                    FwpmFreeMemory0(&mut ptr);
                }
            }
        }
    }

    struct WfpEnumHandle<'a> {
        engine: &'a WfpEngine,
        handle: HANDLE,
    }
    impl<'a> WfpEnumHandle<'a> {
        fn create(engine: &'a WfpEngine) -> Result<Self> {
            let mut handle: HANDLE = std::ptr::null_mut();
            let code = unsafe {
                FwpmFilterCreateEnumHandle0(engine.handle(), std::ptr::null(), &mut handle)
            };
            if code != ERROR_SUCCESS || handle.is_null() {
                return Err(format!("WFP filter enum handle failed (0x{code:08x})"));
            }
            Ok(Self { engine, handle })
        }
    }
    impl Drop for WfpEnumHandle<'_> {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    FwpmFilterDestroyEnumHandle0(self.engine.handle(), self.handle);
                }
            }
        }
    }

    struct LocalSd {
        ptr: PSECURITY_DESCRIPTOR,
        size: u32,
    }
    impl LocalSd {
        fn from_sddl(sddl: &str) -> Result<Self> {
            let wide_sddl = wide(sddl);
            let mut ptr: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let mut size: u32 = 0;
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide_sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut ptr,
                    &mut size,
                )
            };
            if ok == 0 || ptr.is_null() || size == 0 {
                return Err(format!(
                    "WFP security descriptor conversion failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self { ptr, size })
        }
        fn as_slice(&self) -> &[u8] {
            unsafe { std::slice::from_raw_parts(self.ptr.cast::<u8>(), self.size as usize) }
        }
        fn as_blob(&self) -> FWP_BYTE_BLOB {
            FWP_BYTE_BLOB {
                size: self.size,
                data: self.ptr.cast::<u8>(),
            }
        }
    }
    impl Drop for LocalSd {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    LocalFree(self.ptr.cast());
                }
            }
        }
    }

    fn app_id_from_path(unbound_path: &Path) -> Result<WfpPtr<FWP_BYTE_BLOB>> {
        let canonical = dunce::canonicalize(unbound_path).unwrap_or_else(|_| unbound_path.to_path_buf());
        let wide_path = wide(&canonical.to_string_lossy());
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let code = unsafe { FwpmGetAppIdFromFileName0(wide_path.as_ptr(), &mut blob) };
        if code != ERROR_SUCCESS || blob.is_null() {
            return Err(format!(
                "WFP app ID lookup failed for {} (0x{code:08x})",
                canonical.display()
            ));
        }
        Ok(WfpPtr(blob))
    }

    fn blob_slice<'a>(blob: *const FWP_BYTE_BLOB) -> Option<&'a [u8]> {
        if blob.is_null() {
            return None;
        }
        unsafe {
            let b = &*blob;
            if b.size == 0 || b.data.is_null() {
                return None;
            }
            Some(std::slice::from_raw_parts(b.data, b.size as usize))
        }
    }

    fn delete_sublayer_filters(engine: &WfpEngine) -> Result<()> {
        let sublayer = to_guid(SUBLAYER_KEY);
        // Delete known keys directly first.
        for spec in FILTER_SPECS {
            let key = to_guid(spec.key);
            let code = unsafe { FwpmFilterDeleteByKey0(engine.handle(), &key) };
            if code != ERROR_SUCCESS && code != FWP_E_FILTER_NOT_FOUND as u32 {
                return Err(format!("WFP filter delete failed (0x{code:08x})"));
            }
        }
        // Also enumerate and remove any remaining filters attached to our sublayer
        // (handles filters left behind by an earlier or newer version).
        let enumerator = WfpEnumHandle::create(engine)?;
        let mut ids = Vec::new();
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut returned: u32 = 0;
            let code = unsafe {
                FwpmFilterEnum0(
                    engine.handle(),
                    enumerator.handle,
                    128,
                    &mut entries,
                    &mut returned,
                )
            };
            if code != ERROR_SUCCESS {
                return Err(format!("WFP filter enumeration failed (0x{code:08x})"));
            }
            let _guard = WfpPtr(entries);
            if returned == 0 || entries.is_null() {
                break;
            }
            for i in 0..returned as usize {
                let filter = unsafe { *entries.add(i) };
                if !filter.is_null() && unsafe { guid_eq(&(*filter).subLayerKey, &sublayer) } {
                    ids.push(unsafe { (*filter).filterId });
                }
            }
        }
        drop(enumerator);
        for id in ids {
            let code = unsafe { FwpmFilterDeleteById0(engine.handle(), id) };
            if code != ERROR_SUCCESS && code != FWP_E_FILTER_NOT_FOUND as u32 {
                return Err(format!("WFP filter delete by ID failed (0x{code:08x})"));
            }
        }
        Ok(())
    }

    fn add_sublayer(engine: &WfpEngine) -> Result<()> {
        let mut name = wide(SUBLAYER_NAME);
        let mut description = wide(SUBLAYER_DESCRIPTION);
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: to_guid(SUBLAYER_KEY),
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: description.as_mut_ptr(),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: std::ptr::null_mut(),
            providerData: FWP_BYTE_BLOB {
                size: 0,
                data: std::ptr::null_mut(),
            },
            weight: SUBLAYER_WEIGHT,
        };
        let code = unsafe { FwpmSubLayerAdd0(engine.handle(), &sublayer, std::ptr::null_mut()) };
        if code != ERROR_SUCCESS {
            return Err(format!("WFP sublayer add failed (0x{code:08x})"));
        }
        Ok(())
    }

    fn add_filter(
        engine: &WfpEngine,
        spec: &FilterSpec,
        app_id: *mut FWP_BYTE_BLOB,
        local_service_sd: &LocalSd,
        non_service_sd: &LocalSd,
    ) -> Result<()> {
        let mut name = wide(spec.name);
        let mut description = wide(SUBLAYER_DESCRIPTION);
        let mut v4_mask = FWP_V4_ADDR_AND_MASK {
            addr: 0,
            mask: IPV4_EXACT_MASK,
        };
        let mut v6_mask = FWP_V6_ADDR_AND_MASK {
            addr: [0u8; 16],
            prefixLength: IPV6_EXACT_PREFIX,
        };
        let mut sd_blob: FWP_BYTE_BLOB;

        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(3);
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: DNS_PORT },
            },
        });

        match spec.kind {
            RuleKind::PermitUnboundLocalService => {
                sd_blob = local_service_sd.as_blob();
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                    },
                });
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_USER_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { sd: &mut sd_blob },
                    },
                });
            }
            RuleKind::BlockIpv4Exact(ip) => {
                v4_mask.addr = ipv4_host_order(ip);
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &mut v4_mask,
                        },
                    },
                });
            }
            RuleKind::BlockIpv6Exact(ip) => {
                v6_mask.addr = ip.octets();
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut v6_mask,
                        },
                    },
                });
            }
            RuleKind::BlockWildcardNonService => {
                sd_blob = non_service_sd.as_blob();
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_ADDRESS_TYPE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint8: NLAT_UNSPECIFIED,
                        },
                    },
                });
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_USER_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { sd: &mut sd_blob },
                    },
                });
            }
        }

        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.filterKey = to_guid(spec.key);
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: description.as_mut_ptr(),
        };
        filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
        filter.providerKey = std::ptr::null_mut();
        filter.layerKey = spec.layer.guid();
        filter.subLayerKey = to_guid(SUBLAYER_KEY);
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: spec.weight },
        };
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = conditions.as_mut_ptr();
        filter.action.r#type = match spec.action {
            Action::Permit => FWP_ACTION_PERMIT,
            Action::Block => FWP_ACTION_BLOCK,
        };

        let mut filter_id: u64 = 0;
        let code = unsafe {
            FwpmFilterAdd0(
                engine.handle(),
                &filter,
                std::ptr::null_mut(),
                &mut filter_id,
            )
        };
        if code != ERROR_SUCCESS {
            return Err(format!(
                "WFP filter add failed for '{}' (0x{code:08x})",
                spec.name
            ));
        }
        Ok(())
    }

    fn verify_in_engine(
        engine: &WfpEngine,
        app_id: *const FWP_BYTE_BLOB,
        local_service_sd: &LocalSd,
        non_service_sd: &LocalSd,
    ) -> Result<()> {
        let sublayer_key = to_guid(SUBLAYER_KEY);
        let mut raw_sublayer: *mut FWPM_SUBLAYER0 = std::ptr::null_mut();
        let code = unsafe {
            FwpmSubLayerGetByKey0(engine.handle(), &sublayer_key, &mut raw_sublayer)
        };
        if code != ERROR_SUCCESS || raw_sublayer.is_null() {
            return Err(format!("WFP sublayer missing (0x{code:08x})"));
        }
        let sublayer_guard = WfpPtr(raw_sublayer);
        let sublayer = unsafe { &*sublayer_guard.as_ptr() };
        if (sublayer.flags & FWPM_SUBLAYER_FLAG_PERSISTENT) == 0
            || !sublayer.providerKey.is_null()
            || sublayer.weight != SUBLAYER_WEIGHT
        {
            return Err("WFP sublayer configuration drifted".into());
        }

        let expected_app_bytes =
            blob_slice(app_id).ok_or_else(|| "WFP expected app ID is empty".to_owned())?;

        for spec in FILTER_SPECS {
            let key = to_guid(spec.key);
            let mut raw_filter: *mut FWPM_FILTER0 = std::ptr::null_mut();
            let code = unsafe { FwpmFilterGetByKey0(engine.handle(), &key, &mut raw_filter) };
            if code != ERROR_SUCCESS || raw_filter.is_null() {
                return Err(format!("WFP filter '{}' missing (0x{code:08x})", spec.name));
            }
            let filter_guard = WfpPtr(raw_filter);
            let filter = unsafe { &*filter_guard.as_ptr() };

            let expected_action = match spec.action {
                Action::Permit => FWP_ACTION_PERMIT,
                Action::Block => FWP_ACTION_BLOCK,
            };
            let weight_matches = filter.weight.r#type == FWP_UINT8
                && unsafe { filter.weight.Anonymous.uint8 } == spec.weight;
            if !guid_eq(&filter.subLayerKey, &sublayer_key)
                || !guid_eq(&filter.layerKey, &spec.layer.guid())
                || (filter.flags & FWPM_FILTER_FLAG_PERSISTENT) == 0
                || filter.action.r#type != expected_action
                || !weight_matches
            {
                return Err(format!("WFP filter '{}' properties drifted", spec.name));
            }

            let conditions = if filter.numFilterConditions == 0 || filter.filterCondition.is_null()
            {
                &[][..]
            } else {
                unsafe {
                    std::slice::from_raw_parts(
                        filter.filterCondition,
                        filter.numFilterConditions as usize,
                    )
                }
            };
            let has_port = conditions.iter().any(|c| {
                guid_eq(&c.fieldKey, &FWPM_CONDITION_IP_LOCAL_PORT)
                    && c.matchType == FWP_MATCH_EQUAL
                    && c.conditionValue.r#type == FWP_UINT16
                    && unsafe { c.conditionValue.Anonymous.uint16 } == DNS_PORT
            });
            if !has_port {
                return Err(format!("WFP filter '{}' missing port 53 condition", spec.name));
            }

            let matches_kind = match spec.kind {
                RuleKind::PermitUnboundLocalService => {
                    conditions.len() == 3
                        && conditions.iter().any(|c| {
                            guid_eq(&c.fieldKey, &FWPM_CONDITION_ALE_APP_ID)
                                && c.matchType == FWP_MATCH_EQUAL
                                && c.conditionValue.r#type == FWP_BYTE_BLOB_TYPE
                                && blob_slice(unsafe { c.conditionValue.Anonymous.byteBlob })
                                    == Some(expected_app_bytes)
                        })
                        && conditions.iter().any(|c| {
                            guid_eq(&c.fieldKey, &FWPM_CONDITION_ALE_USER_ID)
                                && c.matchType == FWP_MATCH_EQUAL
                                && c.conditionValue.r#type == FWP_SECURITY_DESCRIPTOR_TYPE
                                && blob_slice(unsafe { c.conditionValue.Anonymous.sd })
                                    == Some(local_service_sd.as_slice())
                        })
                }
                RuleKind::BlockIpv4Exact(ip) => {
                    conditions.len() == 2
                        && conditions.iter().any(|c| {
                            guid_eq(&c.fieldKey, &FWPM_CONDITION_IP_LOCAL_ADDRESS)
                                && c.matchType == FWP_MATCH_EQUAL
                                && c.conditionValue.r#type == FWP_V4_ADDR_MASK
                                && unsafe {
                                    let m = c.conditionValue.Anonymous.v4AddrMask;
                                    !m.is_null()
                                        && (*m).addr == ipv4_host_order(ip)
                                        && (*m).mask == IPV4_EXACT_MASK
                                }
                        })
                }
                RuleKind::BlockIpv6Exact(ip) => {
                    conditions.len() == 2
                        && conditions.iter().any(|c| {
                            guid_eq(&c.fieldKey, &FWPM_CONDITION_IP_LOCAL_ADDRESS)
                                && c.matchType == FWP_MATCH_EQUAL
                                && c.conditionValue.r#type == FWP_V6_ADDR_MASK
                                && unsafe {
                                    let m = c.conditionValue.Anonymous.v6AddrMask;
                                    !m.is_null()
                                        && (*m).addr == ip.octets()
                                        && (*m).prefixLength == IPV6_EXACT_PREFIX
                                }
                        })
                }
                RuleKind::BlockWildcardNonService => {
                    conditions.len() == 3
                        && conditions.iter().any(|c| {
                            guid_eq(&c.fieldKey, &FWPM_CONDITION_IP_LOCAL_ADDRESS_TYPE)
                                && c.matchType == FWP_MATCH_EQUAL
                                && c.conditionValue.r#type == FWP_UINT8
                                && unsafe { c.conditionValue.Anonymous.uint8 } == NLAT_UNSPECIFIED
                        })
                        && conditions.iter().any(|c| {
                            guid_eq(&c.fieldKey, &FWPM_CONDITION_ALE_USER_ID)
                                && c.matchType == FWP_MATCH_EQUAL
                                && c.conditionValue.r#type == FWP_SECURITY_DESCRIPTOR_TYPE
                                && blob_slice(unsafe { c.conditionValue.Anonymous.sd })
                                    == Some(non_service_sd.as_slice())
                        })
                }
            };
            if !matches_kind {
                return Err(format!("WFP filter '{}' conditions drifted", spec.name));
            }
        }
        Ok(())
    }

    pub fn ensure(unbound_path: &Path) -> Result<()> {
        let engine = WfpEngine::open()?;
        let app_id = app_id_from_path(unbound_path)?;
        let local_service_sd = LocalSd::from_sddl(LOCAL_SERVICE_USER_SDDL)?;
        let non_service_sd = LocalSd::from_sddl(NON_SERVICE_USER_SDDL)?;

        if verify_in_engine(&engine, app_id.as_ptr(), &local_service_sd, &non_service_sd).is_ok() {
            return Ok(());
        }

        let tx = WfpTransaction::begin(&engine)?;
        delete_sublayer_filters(&engine)?;
        let sublayer_key = to_guid(SUBLAYER_KEY);
        let code = unsafe { FwpmSubLayerDeleteByKey0(engine.handle(), &sublayer_key) };
        if code != ERROR_SUCCESS && code != FWP_E_SUBLAYER_NOT_FOUND as u32 {
            return Err(format!("WFP sublayer delete failed (0x{code:08x})"));
        }
        add_sublayer(&engine)?;
        for spec in FILTER_SPECS {
            add_filter(
                &engine,
                spec,
                app_id.as_ptr(),
                &local_service_sd,
                &non_service_sd,
            )?;
        }
        tx.commit()
    }

    pub fn remove() -> Result<()> {
        let engine = WfpEngine::open()?;
        let tx = WfpTransaction::begin(&engine)?;
        delete_sublayer_filters(&engine)?;
        let sublayer_key = to_guid(SUBLAYER_KEY);
        let code = unsafe { FwpmSubLayerDeleteByKey0(engine.handle(), &sublayer_key) };
        if code != ERROR_SUCCESS && code != FWP_E_SUBLAYER_NOT_FOUND as u32 {
            return Err(format!("WFP sublayer delete failed (0x{code:08x})"));
        }
        tx.commit()
    }

    pub fn verify(unbound_path: &Path) -> Result<()> {
        let engine = WfpEngine::open()?;
        let app_id = app_id_from_path(unbound_path)?;
        let local_service_sd = LocalSd::from_sddl(LOCAL_SERVICE_USER_SDDL)?;
        let non_service_sd = LocalSd::from_sddl(NON_SERVICE_USER_SDDL)?;
        verify_in_engine(&engine, app_id.as_ptr(), &local_service_sd, &non_service_sd)
    }

    fn guid_bytes(g: &GUID) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&g.data1.to_le_bytes());
        out[4..6].copy_from_slice(&g.data2.to_le_bytes());
        out[6..8].copy_from_slice(&g.data3.to_le_bytes());
        out[8..16].copy_from_slice(&g.data4);
        out
    }

    fn read_pwstr(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 512 {
            let unit = unsafe { *ptr.add(len) };
            if unit == 0 {
                break;
            }
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice).trim().to_owned()
    }

    fn is_connect_layer(layer: &GUID) -> bool {
        guid_eq(layer, &FWPM_LAYER_ALE_AUTH_CONNECT_V4)
            || guid_eq(layer, &FWPM_LAYER_ALE_AUTH_CONNECT_V6)
            || guid_eq(layer, &FWPM_LAYER_OUTBOUND_TRANSPORT_V4)
            || guid_eq(layer, &FWPM_LAYER_OUTBOUND_TRANSPORT_V6)
    }

    fn condition_targets_port_53(condition: &FWPM_FILTER_CONDITION0) -> bool {
        if !guid_eq(&condition.fieldKey, &FWPM_CONDITION_IP_REMOTE_PORT) {
            return false;
        }
        if condition.matchType == FWP_MATCH_EQUAL && condition.conditionValue.r#type == FWP_UINT16 {
            return unsafe { condition.conditionValue.Anonymous.uint16 } == DNS_PORT;
        }
        if condition.matchType == FWP_MATCH_RANGE
            && condition.conditionValue.r#type == FWP_RANGE_TYPE
        {
            let range = unsafe { condition.conditionValue.Anonymous.rangeValue };
            if range.is_null() {
                return false;
            }
            let r = unsafe { &*range };
            if r.valueLow.r#type == FWP_UINT16 && r.valueHigh.r#type == FWP_UINT16 {
                let low = unsafe { r.valueLow.Anonymous.uint16 };
                let high = unsafe { r.valueHigh.Anonymous.uint16 };
                return low <= DNS_PORT && DNS_PORT <= high && !(low <= 1 && high == u16::MAX);
            }
        }
        false
    }

    fn is_builtin_filter_name(name: &str) -> bool {
        let lower = name.trim().to_ascii_lowercase();
        lower.is_empty()
            || lower == "appcontainerloopback"
            || lower.starts_with("quarantine default ")
            || lower.starts_with("boot-time")
            || lower.starts_with("filtre de d")
    }

    pub fn detect_port_53_blocker(allow_broad_block: bool) -> Option<String> {
        let engine = WfpEngine::open().ok()?;
        let enumerator = WfpEnumHandle::create(&engine).ok()?;
        let own_sublayer = to_guid(SUBLAYER_KEY);
        let mut provider_cache: std::collections::HashMap<
            [u8; 16],
            (Option<String>, Option<String>),
        > = std::collections::HashMap::new();
        let mut summaries: Vec<WfpFilterSummary> = Vec::new();

        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut returned: u32 = 0;
            let code = unsafe {
                FwpmFilterEnum0(
                    engine.handle(),
                    enumerator.handle,
                    128,
                    &mut entries,
                    &mut returned,
                )
            };
            if code != ERROR_SUCCESS {
                break;
            }
            let _guard = WfpPtr(entries);
            if returned == 0 || entries.is_null() {
                break;
            }
            for i in 0..returned as usize {
                let raw = unsafe { *entries.add(i) };
                if raw.is_null() {
                    continue;
                }
                let filter = unsafe { &*raw };
                if filter.action.r#type != FWP_ACTION_BLOCK || !is_connect_layer(&filter.layerKey) {
                    continue;
                }
                let is_korben_dns = guid_eq(&filter.subLayerKey, &own_sublayer);
                let filter_name = read_pwstr(filter.displayData.name);
                let filter_description = read_pwstr(filter.displayData.description);

                let (provider_name, provider_description) = if filter.providerKey.is_null() {
                    (None, None)
                } else {
                    let key = unsafe { *filter.providerKey };
                    let cache_key = guid_bytes(&key);
                    provider_cache
                        .entry(cache_key)
                        .or_insert_with(|| {
                            let mut raw_provider: *mut FWPM_PROVIDER0 = std::ptr::null_mut();
                            let pcode = unsafe {
                                FwpmProviderGetByKey0(engine.handle(), &key, &mut raw_provider)
                            };
                            if pcode != ERROR_SUCCESS || raw_provider.is_null() {
                                return (None, None);
                            }
                            let pguard = WfpPtr(raw_provider);
                            let provider = unsafe { &*pguard.as_ptr() };
                            let name = read_pwstr(provider.displayData.name);
                            let desc = read_pwstr(provider.displayData.description);
                            (
                                (!name.is_empty()).then_some(name),
                                (!desc.is_empty()).then_some(desc),
                            )
                        })
                        .clone()
                };

                let conditions =
                    if filter.numFilterConditions == 0 || filter.filterCondition.is_null() {
                        &[][..]
                    } else {
                        unsafe {
                            std::slice::from_raw_parts(
                                filter.filterCondition,
                                filter.numFilterConditions as usize,
                            )
                        }
                    };
                let targets_port_53 = conditions.iter().any(condition_targets_port_53);
                let is_builtin_microsoft = is_builtin_microsoft_provider(
                    provider_name.as_deref(),
                    provider_description.as_deref(),
                ) || (provider_name.is_none()
                    && is_builtin_filter_name(&filter_name));

                summaries.push(WfpFilterSummary {
                    provider_name,
                    provider_description,
                    filter_name,
                    filter_description,
                    is_block: true,
                    is_connect_layer: true,
                    targets_port_53,
                    is_korben_dns,
                    is_builtin_microsoft,
                });
            }
        }
        identify_port_53_blocker(&summaries, allow_broad_block)
    }
}

#[cfg(windows)]
pub use platform::{detect_port_53_blocker, ensure, remove, verify};

#[cfg(not(windows))]
pub fn detect_port_53_blocker(_allow_broad_block: bool) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn guids_are_fixed_nonzero_and_unique() {
        let mut keys = HashSet::new();
        assert_ne!(SUBLAYER_KEY, 0);
        assert!(keys.insert(SUBLAYER_KEY));
        assert_eq!(FILTER_SPECS.len(), 17);
        for spec in FILTER_SPECS {
            assert_ne!(spec.key, 0);
            assert!(keys.insert(spec.key), "duplicate WFP key for {}", spec.name);
        }
    }

    #[test]
    fn exact_loopback_scope_excludes_cloudflare_warp_and_other_loopbacks() {
        assert_eq!(ipv4_host_order(IPV4_LOOPBACK), 0x7F00_0001);
        assert!(blocked_exact_address(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(blocked_exact_address(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(blocked_exact_address(IpAddr::V6(IPV6_MAPPED_LOOPBACK)));
        // Cloudflare WARP uses 127.0.2.2 / 127.0.2.3 and must never be blocked.
        for allowed in [
            IpAddr::V4(Ipv4Addr::new(127, 0, 2, 2)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 2, 3)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6("::ffff:127.0.2.2".parse().unwrap()),
        ] {
            assert!(!blocked_exact_address(allowed), "{allowed} should not be matched");
        }
    }

    #[test]
    fn port_conflict_detection_covers_exact_loopbacks_and_wildcards_without_warp() {
        for addr in [
            "127.0.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(conflicts_with_local_dns(ip, 53, 53), "{addr}:53 must conflict");
            assert!(!conflicts_with_local_dns(ip, 5353, 53), "{addr}:5353 must not conflict");
        }
        for addr in ["127.0.2.2", "127.0.2.3", "192.168.1.10", "fe80::1"] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(!conflicts_with_local_dns(ip, 53, 53), "{addr}:53 must not conflict");
        }
    }

    #[test]
    fn ics_wildcard_udp_coexistence_exemption_is_strictly_scoped() {
        let v4_any: IpAddr = "0.0.0.0".parse().unwrap();
        let v6_any: IpAddr = "::".parse().unwrap();

        // Legitimate Windows SharedAccess (ICS) UDP wildcard listeners under LocalSystem.
        assert!(is_coexisting_ics_wildcard_udp(
            true,
            v4_any,
            53,
            53,
            Some(LOCAL_SYSTEM_SID),
            true,
            &["SharedAccess"],
        ));
        assert!(is_coexisting_ics_wildcard_udp(
            true,
            v6_any,
            53,
            53,
            Some(LOCAL_SYSTEM_SID),
            true,
            &["Winmgmt", "sharedaccess"],
        ));

        // TCP must never be exempted.
        assert!(!is_coexisting_ics_wildcard_udp(
            false,
            v4_any,
            53,
            53,
            Some(LOCAL_SYSTEM_SID),
            true,
            &["SharedAccess"],
        ));

        // Exact loopback or specific interface binds must never be exempted.
        for addr in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "192.168.137.1"] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(!is_coexisting_ics_wildcard_udp(
                true,
                ip,
                53,
                53,
                Some(LOCAL_SYSTEM_SID),
                true,
                &["SharedAccess"],
            ));
        }

        // Non-53 ports, non-LocalSystem SIDs, non-svchost images, or other services must fail.
        assert!(!is_coexisting_ics_wildcard_udp(
            true,
            v4_any,
            5353,
            5353,
            Some(LOCAL_SYSTEM_SID),
            true,
            &["SharedAccess"],
        ));
        assert!(!is_coexisting_ics_wildcard_udp(
            true,
            v4_any,
            53,
            53,
            Some("S-1-5-19"),
            true,
            &["SharedAccess"],
        ));
        assert!(!is_coexisting_ics_wildcard_udp(
            true,
            v4_any,
            53,
            53,
            None,
            true,
            &["SharedAccess"],
        ));
        assert!(!is_coexisting_ics_wildcard_udp(
            true,
            v4_any,
            53,
            53,
            Some(LOCAL_SYSTEM_SID),
            false,
            &["SharedAccess"],
        ));
        assert!(!is_coexisting_ics_wildcard_udp(
            true,
            v4_any,
            53,
            53,
            Some(LOCAL_SYSTEM_SID),
            true,
            &["Dnscache", "SharedAccessFake"],
        ));
        assert!(!is_coexisting_ics_wildcard_udp(
            true,
            v4_any,
            53,
            53,
            Some(LOCAL_SYSTEM_SID),
            true,
            &[],
        ));
    }

    #[test]
    fn every_layer_has_higher_weight_permit_and_exact_blocks_plus_wildcard_non_service_guards() {
        assert!(WEIGHT_PERMIT > WEIGHT_BLOCK);
        assert!(LOCAL_SERVICE_USER_SDDL.contains("D:(A;;CC;;;LS)"));
        assert!(NON_SERVICE_USER_SDDL
            .contains("D:(D;;CC;;;SY)(D;;CC;;;LS)(D;;CC;;;NS)(A;;CC;;;WD)(A;;CC;;;AC)"));

        let layers = [
            Layer::AleResourceAssignmentV4,
            Layer::AleResourceAssignmentV6,
            Layer::AleAuthRecvAcceptV4,
            Layer::AleAuthRecvAcceptV6,
            Layer::AleAuthListenV4,
            Layer::AleAuthListenV6,
        ];
        for layer in layers {
            let rules: Vec<&FilterSpec> = FILTER_SPECS.iter().filter(|s| s.layer == layer).collect();
            assert!(
                rules.iter().any(|r| r.action == Action::Permit
                    && r.weight == WEIGHT_PERMIT
                    && r.kind == RuleKind::PermitUnboundLocalService),
                "missing permit rule on {layer:?}"
            );
            match layer {
                Layer::AleResourceAssignmentV4
                | Layer::AleAuthRecvAcceptV4
                | Layer::AleAuthListenV4 => {
                    assert!(rules.iter().any(|r| r.action == Action::Block
                        && r.weight == WEIGHT_BLOCK
                        && r.kind == RuleKind::BlockIpv4Exact(IPV4_LOOPBACK)));
                }
                Layer::AleResourceAssignmentV6
                | Layer::AleAuthRecvAcceptV6
                | Layer::AleAuthListenV6 => {
                    assert!(rules.iter().any(|r| r.action == Action::Block
                        && r.weight == WEIGHT_BLOCK
                        && r.kind == RuleKind::BlockIpv6Exact(IPV6_LOOPBACK)));
                    assert!(rules.iter().any(|r| r.action == Action::Block
                        && r.weight == WEIGHT_BLOCK
                        && r.kind == RuleKind::BlockIpv6Exact(IPV6_MAPPED_LOOPBACK)));
                }
            }
            let has_wildcard = rules.iter().any(|r| {
                r.action == Action::Block
                    && r.weight == WEIGHT_BLOCK
                    && r.kind == RuleKind::BlockWildcardNonService
            });
            let expects_wildcard = matches!(
                layer,
                Layer::AleResourceAssignmentV4 | Layer::AleResourceAssignmentV6
            );
            assert_eq!(has_wildcard, expects_wildcard, "wildcard rule mismatch on {layer:?}");
        }
    }

    #[test]
    fn identifies_nordvpn_dns_leak_protection_over_kaspersky_and_microsoft() {
        let filters = vec![
            WfpFilterSummary {
                provider_name: Some("Microsoft Corporation".into()),
                provider_description: None,
                filter_name: "AppContainerLoopback".into(),
                filter_description: String::new(),
                is_block: true,
                is_connect_layer: true,
                targets_port_53: false,
                is_korben_dns: false,
                is_builtin_microsoft: true,
            },
            WfpFilterSummary {
                provider_name: None,
                provider_description: None,
                filter_name: "KORBEN DNS Block Loopback Bind V4".into(),
                filter_description: String::new(),
                is_block: true,
                is_connect_layer: false,
                targets_port_53: false,
                is_korben_dns: true,
                is_builtin_microsoft: false,
            },
            WfpFilterSummary {
                provider_name: Some("Kaspersky Lab Provider".into()),
                provider_description: Some("Kaspersky Lab WFP Traffic processing filter Provider".into()),
                filter_name: "Kaspersky Lab Permanent Filters Filter".into(),
                filter_description: String::new(),
                is_block: true,
                is_connect_layer: true,
                targets_port_53: false,
                is_korben_dns: false,
                is_builtin_microsoft: false,
            },
            WfpFilterSummary {
                provider_name: Some("NDivert".into()),
                provider_description: Some("NDivert service".into()),
                filter_name: "NordVPN DNS Leak Protection - DNS block (AuthConnect v4)".into(),
                filter_description: String::new(),
                is_block: true,
                is_connect_layer: true,
                targets_port_53: true,
                is_korben_dns: false,
                is_builtin_microsoft: false,
            },
            WfpFilterSummary {
                provider_name: Some("NDivert".into()),
                provider_description: Some("NDivert service".into()),
                filter_name: "NordVPN LeakBlock - Application-layer block (AuthConnect v4)".into(),
                filter_description: String::new(),
                is_block: true,
                is_connect_layer: true,
                targets_port_53: false,
                is_korben_dns: false,
                is_builtin_microsoft: false,
            },
        ];

        assert_eq!(
            identify_port_53_blocker(&filters, true),
            Some("NordVPN DNS Leak Protection".into())
        );
        assert_eq!(
            identify_port_53_blocker(&filters, false),
            Some("NordVPN DNS Leak Protection".into())
        );
    }

    #[test]
    fn clean_windows_and_isp_timeout_do_not_produce_false_positives() {
        let clean = vec![
            WfpFilterSummary {
                provider_name: Some("Microsoft Corporation".into()),
                provider_description: Some("Fournisseur intégré à Microsoft Windows".into()),
                filter_name: "AppContainerLoopback".into(),
                filter_description: String::new(),
                is_block: true,
                is_connect_layer: true,
                targets_port_53: true,
                is_korben_dns: false,
                is_builtin_microsoft: false,
            },
            WfpFilterSummary {
                provider_name: None,
                provider_description: None,
                filter_name: "KORBEN DNS Block Loopback Bind V4".into(),
                filter_description: String::new(),
                is_block: true,
                is_connect_layer: true,
                targets_port_53: true,
                is_korben_dns: true,
                is_builtin_microsoft: false,
            },
        ];
        assert_eq!(identify_port_53_blocker(&clean, true), None);

        // Kaspersky broad TCP block alone must NOT be blamed on an ISP timeout
        // (allow_broad_block = false), only when a real local 10013 occurred.
        let broad_only = vec![WfpFilterSummary {
            provider_name: Some("Kaspersky Lab Provider".into()),
            provider_description: None,
            filter_name: "Kaspersky Lab Permanent Filters Filter".into(),
            filter_description: String::new(),
            is_block: true,
            is_connect_layer: true,
            targets_port_53: false,
            is_korben_dns: false,
            is_builtin_microsoft: false,
        }];
        assert_eq!(identify_port_53_blocker(&broad_only, false), None);
        assert_eq!(
            identify_port_53_blocker(&broad_only, true),
            Some("Kaspersky Lab Permanent Filters".into())
        );
    }

    #[test]
    fn formats_third_party_vpn_and_firewall_labels_cleanly() {
        assert_eq!(
            format_blocker_label(
                Some("NDivert"),
                "NordVPN DNS Leak Protection - DNS block (AuthConnect v4)"
            ),
            Some("NordVPN DNS Leak Protection".into())
        );
        assert_eq!(
            format_blocker_label(Some("ProtonVPN"), "Block DNS"),
            Some("ProtonVPN".into())
        );
        assert_eq!(
            format_blocker_label(Some("Mullvad VPN"), "Mullvad VPN DNS block"),
            Some("Mullvad VPN DNS block".into())
        );
        assert_eq!(
            format_blocker_label(Some("AdGuard"), "DNS"),
            Some("AdGuard".into())
        );
        assert_eq!(
            format_blocker_label(Some("ProtonVPN"), "Split Tunnel DNS Guard"),
            Some("ProtonVPN (Split Tunnel DNS Guard)".into())
        );
    }
}
