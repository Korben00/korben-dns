import AppKit
import CryptoKit
import SwiftUI
import Darwin
import Security
import ServiceManagement

struct RootInfo: Decodable { let serial: UInt32; let expires_at: Double }
struct RecursiveHealth: Decodable {
    let state: String
    var upstream_attempt_reason: String? = nil
    var network_failure: String? = nil
    var checked_at: Double? = nil
}
struct ResolverStatus: Decodable {
    let running: Bool; let phase: String; let message: String; let root: RootInfo?
    let last_refresh_error: String?; let queries: UInt64; let cache_hits: UInt64; let doh_queries: UInt64; let certificate_warning: String?
    // Absent from services older than 0.5.1.
    var root_in_use: Bool? = nil
    var health: RecursiveHealth? = nil
    // Absent from services that never hand the network's DNS back.
    var network_dns_yielded: Bool? = nil
    // Absent from services without the encrypted fallback; meaningful only while running.
    var resolution_mode: String? = nil
    var fallback_label: String? = nil
    // The chosen fallback and the path actually in use are separate: a saved
    // provider is not evidence that its encrypted connection succeeded.
    var fallback_state: String? = nil
    var fallback_retry_after_seconds: UInt64? = nil
    // Older engines omit these. A timestamp alone cannot identify the resolver
    // that produced a test, especially across repairs under one controller.
    var controller_pid: UInt32? = nil
    var engine_generation: UInt64? = nil
    var filters_paused_until: UInt64? = nil
    var dnssec_exceptions: [DnssecExceptionInfo]? = nil
}
struct DnssecExceptionInfo: Decodable, Hashable {
    let domain: String
    let expires_at: UInt64
}
struct ForwardZone: Codable, Hashable {
    var domain: String
    var servers: [String]
    var network_id: String? = nil
}
struct UpdateCheckResult: Codable, Equatable {
    let current_version: String
    let latest_version: String
    let available: Bool
    let released_at: String
    let url: String
    let releases_url: String
    let notes_fr: [String]
    let notes_en: [String]
    let checked_at: UInt64
}

enum SignedUpdateChecker {
    static let manifestURL = URL(string: "https://dns.korben.info/downloads/latest.json")!
    static let signatureURL = URL(string: "https://dns.korben.info/downloads/latest.json.sig")!
    // Raw 32-byte Ed25519 public key matching SPKI MCowBQYDK2VwAyEA42qW1XVEsu4jQMzq6IL9DM7MyaiaMaqZLVJWzJWgpB8=
    static let pinnedPublicKeyBase64 = "42qW1XVEsu4jQMzq6IL9DM7MyaiaMaqZLVJWzJWgpB8="
    private static let maxManifestBytes = 32 * 1024
    private static let signatureBytes = 64

    private struct ReleaseManifest: Decodable {
        let version: String
        let macos_build: UInt32?
        let released_at: String?
        let url: String
        let releases_url: String?
        let notes_fr: [String]?
        let notes_en: [String]?
    }

    private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    private static func parseVersion(_ value: String) -> [UInt32]? {
        var trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("v") || trimmed.hasPrefix("V") { trimmed.removeFirst() }
        guard !trimmed.isEmpty, trimmed.count <= 32 else { return nil }
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false).compactMap { UInt32($0) }
        guard !parts.isEmpty, parts.count <= 4, parts.count == trimmed.split(separator: ".", omittingEmptySubsequences: false).count else { return nil }
        return parts
    }

    static func versionIsNewer(current: String, candidate: String) -> Bool {
        guard var a = parseVersion(current), var b = parseVersion(candidate) else { return false }
        let n = max(a.count, b.count)
        while a.count < n { a.append(0) }
        while b.count < n { b.append(0) }
        for i in 0..<n {
            if b[i] != a[i] { return b[i] > a[i] }
        }
        return false
    }

    private static func safeSiteURL(_ value: String) -> Bool {
        value == "https://dns.korben.info/" || (
            value.hasPrefix("https://dns.korben.info/") &&
            value.count <= 200 &&
            !value.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) || CharacterSet.whitespacesAndNewlines.contains($0) })
        )
    }

    private static func fetchBounded(_ url: URL, maxBytes: Int) async throws -> Data {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieAcceptPolicy = .never
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 10
        config.waitsForConnectivity = false
        config.httpAdditionalHeaders = ["User-Agent": "KORBEN-DNS"]
        let delegate = NoRedirectDelegate()
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let (data, response) = try await session.data(from: url)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw NSError(domain: "KORBENDNS", code: 1, userInfo: [NSLocalizedDescriptionKey: "UPDATE_UNAVAILABLE"])
        }
        guard !data.isEmpty, data.count <= maxBytes else {
            throw NSError(domain: "KORBENDNS", code: 2, userInfo: [NSLocalizedDescriptionKey: "UPDATE_INVALID"])
        }
        return data
    }

    static func verify(manifestData: Data, signatureData: Data, currentVersion: String) throws -> UpdateCheckResult {
        guard signatureData.count == signatureBytes,
              let rawKey = Data(base64Encoded: pinnedPublicKeyBase64),
              let pubKey = try? Curve25519.Signing.PublicKey(rawRepresentation: rawKey),
              pubKey.isValidSignature(signatureData, for: manifestData) else {
            throw NSError(domain: "KORBENDNS", code: 3, userInfo: [NSLocalizedDescriptionKey: "UPDATE_SIGNATURE"])
        }
        let manifest = try JSONDecoder().decode(ReleaseManifest.self, from: manifestData)
        guard parseVersion(manifest.version) != nil, safeSiteURL(manifest.url) else {
            throw NSError(domain: "KORBENDNS", code: 4, userInfo: [NSLocalizedDescriptionKey: "UPDATE_INVALID"])
        }
        let releasesURL: String
        if let candidate = manifest.releases_url, !candidate.isEmpty {
            guard safeSiteURL(candidate) else {
                throw NSError(domain: "KORBENDNS", code: 5, userInfo: [NSLocalizedDescriptionKey: "UPDATE_INVALID"])
            }
            releasesURL = candidate
        } else {
            releasesURL = "https://dns.korben.info/versions/"
        }
        return UpdateCheckResult(
            current_version: currentVersion,
            latest_version: manifest.version.trimmingCharacters(in: .whitespacesAndNewlines),
            available: versionIsNewer(current: currentVersion, candidate: manifest.version),
            released_at: manifest.released_at ?? "",
            url: manifest.url,
            releases_url: releasesURL,
            notes_fr: Array((manifest.notes_fr ?? []).prefix(8)),
            notes_en: Array((manifest.notes_en ?? []).prefix(8)),
            checked_at: UInt64(Date().timeIntervalSince1970)
        )
    }

    static func check(currentVersion: String = Bridge.version) async throws -> UpdateCheckResult {
        async let manifestData = fetchBounded(manifestURL, maxBytes: maxManifestBytes)
        async let signatureData = fetchBounded(signatureURL, maxBytes: signatureBytes)
        return try verify(manifestData: await manifestData, signatureData: await signatureData, currentVersion: currentVersion)
    }
}
struct ServiceInfo: Decodable { let installed: Bool; let owner_matches: Bool?; let status: ResolverStatus?; let version: String?; var build: String? = nil }
struct DNSRoute: Decodable {
    let local_default: Bool; let tailscale_override: Bool; let default_servers: [String]; let message: String
    var externalServers: [String] { default_servers.filter { $0 != "127.0.0.1" && $0 != "::1" } }
}
struct PrivateRecord: Codable, Hashable { var host: String; var ip: String }
struct PrivateZone: Codable, Hashable { var suffix: String; var records: [PrivateRecord] }
struct DNSFilterSource: Codable, Hashable {
    var name: String; var url: String; var enabled = true; var include_subdomains = false
    init(name: String, url: String, enabled: Bool = true, include_subdomains: Bool = false) {
        self.name = name; self.url = url; self.enabled = enabled; self.include_subdomains = include_subdomains
    }
    enum CodingKeys: String, CodingKey { case name, url, enabled, include_subdomains }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        url = try c.decode(String.self, forKey: .url)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        include_subdomains = try c.decodeIfPresent(Bool.self, forKey: .include_subdomains) ?? false
    }
    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(name, forKey: .name)
        try c.encode(url, forKey: .url)
        try c.encode(enabled, forKey: .enabled)
        if include_subdomains { try c.encode(true, forKey: .include_subdomains) }
    }
}
struct DNSFilterSettings: Codable, Equatable {
    var enabled = false; var sources: [DNSFilterSource] = []; var allow: [String] = []; var block: [String] = []
    init() {}
    enum CodingKeys: String, CodingKey { case enabled, sources, allow, block }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        sources = try c.decodeIfPresent([DNSFilterSource].self, forKey: .sources) ?? []
        allow = try c.decodeIfPresent([String].self, forKey: .allow) ?? []
        block = try c.decodeIfPresent([String].self, forKey: .block) ?? []
    }
}
struct DNSFilterSourceInfo: Decodable {
    let url: String; let rules: Int; let ignored: Int; let updated_at: Double; let error: String?
    var has_exact_only: Bool? = nil
}
struct DNSFilterInfo: Decodable {
    var updating = false; var sources: [DNSFilterSourceInfo] = []; var rules = 0
    var paused_until: UInt64? = nil
}
struct EncryptedUpstream: Codable, Hashable {
    var label: String; var tls_name: String; var addresses: [String]; var port: Int; var country: String
    /// The resolver passes part of the user's IP address to websites (EDNS Client Subnet).
    var client_subnet: Bool
    enum CodingKeys: String, CodingKey { case label, tls_name, addresses, port, country, client_subnet }
    /// « Quad9 · Suisse » in the language of the interface; the label alone for a personal server.
    var displayName: String {
        guard !country.isEmpty else { return label }
        return "\(label) · \(AppLanguage.locale.localizedString(forRegionCode: country) ?? country)"
    }
}
extension EncryptedUpstream {
    // Same defaults as the engine's serde: a record without these keys stays readable.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        label = try c.decode(String.self, forKey: .label)
        tls_name = try c.decode(String.self, forKey: .tls_name)
        addresses = try c.decode([String].self, forKey: .addresses)
        port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 853
        country = try c.decodeIfPresent(String.self, forKey: .country) ?? ""
        client_subnet = try c.decodeIfPresent(Bool.self, forKey: .client_subnet) ?? false
    }
}
struct DNSFilterDecision: Decodable {
    let domain: String; let blocked: Bool; let reason: String; let source: String?
    var alias: String? = nil
    var paused: Bool? = nil
}
struct RelayPreferences: Codable, Equatable {
    enum Mode: String, Codable, Equatable { case official, custom }
    var mode: Mode
    var url: String? = nil
    var bootstrap_ip: String? = nil
}

private func relayDisplayLabel(_ label: String?) -> String {
    switch label {
    case "Relais officiel": return L("Relais officiel")
    case "Relais personnalisé": return L("Relais personnalisé")
    default: return L("Relais HTTPS")
    }
}

struct Preferences: Codable {
    var enabled = true; var share_lan = false; var manage_system_dns = true
    var activity_until: UInt64 = 0; var zones: [PrivateZone] = []
    var private_domains: [String] = []
    var forward_zones: [ForwardZone] = []
    var filtering = DNSFilterSettings()
    // Off by default; encoded only when set, so older versions keep reading the file.
    var encrypted_fallback: EncryptedUpstream? = nil
    var encrypted_fallback_always = false
    var relay: RelayPreferences? = nil
    init() {}
    enum CodingKeys: String, CodingKey { case enabled, share_lan, manage_system_dns, activity_until, zones, private_domains, forward_zones, filtering, encrypted_fallback, encrypted_fallback_always, relay }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        share_lan = try c.decodeIfPresent(Bool.self, forKey: .share_lan) ?? false
        manage_system_dns = try c.decodeIfPresent(Bool.self, forKey: .manage_system_dns) ?? true
        activity_until = try c.decodeIfPresent(UInt64.self, forKey: .activity_until) ?? 0
        zones = try c.decodeIfPresent([PrivateZone].self, forKey: .zones) ?? []
        private_domains = try c.decodeIfPresent([String].self, forKey: .private_domains) ?? []
        forward_zones = try c.decodeIfPresent([ForwardZone].self, forKey: .forward_zones) ?? []
        filtering = try c.decodeIfPresent(DNSFilterSettings.self, forKey: .filtering) ?? DNSFilterSettings()
        encrypted_fallback = try c.decodeIfPresent(EncryptedUpstream.self, forKey: .encrypted_fallback)
        encrypted_fallback_always = try c.decodeIfPresent(Bool.self, forKey: .encrypted_fallback_always) ?? false
        relay = try c.decodeIfPresent(RelayPreferences.self, forKey: .relay)
    }
    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(enabled, forKey: .enabled)
        try c.encode(share_lan, forKey: .share_lan)
        try c.encode(manage_system_dns, forKey: .manage_system_dns)
        try c.encode(activity_until, forKey: .activity_until)
        try c.encode(zones, forKey: .zones)
        if !private_domains.isEmpty { try c.encode(private_domains, forKey: .private_domains) }
        if !forward_zones.isEmpty { try c.encode(forward_zones, forKey: .forward_zones) }
        try c.encode(filtering, forKey: .filtering)
        try c.encodeIfPresent(encrypted_fallback, forKey: .encrypted_fallback)
        // Older services reject unknown preferences. Merely opening the new
        // interface must not send them this optional setting at its default.
        if encrypted_fallback_always { try c.encode(true, forKey: .encrypted_fallback_always) }
        try c.encodeIfPresent(relay, forKey: .relay)
    }
    mutating func selectFallback(_ upstream: EncryptedUpstream?) {
        encrypted_fallback = upstream
        if upstream == nil { encrypted_fallback_always = false }
    }
}
enum PrivateDomainInput {
    static func suffix(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
    }
    static func host(_ value: String) -> String {
        var result = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while result.hasSuffix(".") { result.removeLast() }
        return result
    }
    private static func ipKey(_ value: String) -> Data? {
        let text = value.trimmingCharacters(in: .whitespacesAndNewlines)
        var ipv4 = in_addr()
        if inet_pton(AF_INET, text, &ipv4) == 1 { return Data(bytes: &ipv4, count: MemoryLayout<in_addr>.size) }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, text, &ipv6) == 1 { return Data(bytes: &ipv6, count: MemoryLayout<in6_addr>.size) }
        return nil
    }
    static func containsZone(_ value: String, in prefs: Preferences) -> Bool {
        let name = suffix(value)
        return prefs.zones.contains { suffix($0.suffix) == name }
    }
    static func containsRecord(host name: String, ip: String, suffix zone: String, in prefs: Preferences) -> Bool {
        guard let address = ipKey(ip) else { return false }
        return prefs.zones.filter { suffix($0.suffix) == suffix(zone) }.contains { zone in
            zone.records.contains { host($0.host) == host(name) && ipKey($0.ip) == address }
        }
    }
}
enum PrivateDomainSaveResult: Equatable { case saved, duplicate, failed(String) }
struct LAN: Decodable { let interface: String; let address: String; let network: String }
struct Resolution: Decodable {
    let at: Double; let client: String; let domain: String; let kind: String; let result: String
    let duration_ms: Double?; let source: String?
    var blocked_by: String? = nil
    var blocked_alias: String? = nil
    var performance: String {
        let origin: String
        switch source {
        case "recursive": origin = L("Récursion")
        case "cache_or_local": origin = L("Cache ou réponse locale")
        default: origin = L("Origine non précisée")
        }
        guard let ms = duration_ms else { return origin }
        return L("%@ · %@ ms côté moteur", origin, ms < 1 ? "< 1" : String(format: "%.1f", locale: AppLanguage.locale, ms))
    }
}
enum DNSProbeOutcome: Equatable {
    case response(String), timedOut, unconfirmed

    /// Read only DiG's header, never a queried name or an arbitrary error line.
    /// Older engines return only its text output; keep that format readable.
    static func read(_ output: String) -> DNSProbeOutcome {
        let bounded = String(output.prefix(16_384))
        for line in bounded.components(separatedBy: .newlines) where line.hasPrefix(";; ->>HEADER<<-") {
            guard let marker = line.range(of: "status: ") else { continue }
            let field = line[marker.upperBound...]
            guard let comma = field.firstIndex(of: ",") else { continue }
            let status = field[..<comma]
            if !status.isEmpty && status.count <= 16 && status.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) }) {
                return .response(String(status))
            }
        }
        let lower = bounded.lowercased()
        if lower.contains("connection timed out") || lower.contains("communications error") && lower.contains("timed out") {
            return .timedOut
        }
        return .unconfirmed
    }
    var rcode: String? { if case .response(let code) = self { return code }; return nil }
    var engineOK: Bool { rcode == "NOERROR" }
    var engineDescription: String {
        switch self {
        case .response(let code): return L("Réponse reçue : %@", code)
        case .timedOut: return L("Aucune réponse dans le délai du test")
        case .unconfirmed: return L("Résultat du test non confirmé")
        }
    }
    func summary(for name: String) -> String {
        switch self {
        case .response("NOERROR"): return L("Le moteur local répond pour %@.", name)
        case .response("NXDOMAIN"): return L("%@ : nom inexistant ou bloqué (NXDOMAIN).", name)
        case .response("SERVFAIL"): return L("%@ : échec de résolution (SERVFAIL). Ce résultat concerne ce domaine.", name)
        case .response("REFUSED"): return L("%@ : requête refusée (REFUSED). Ce résultat concerne ce domaine.", name)
        case .response(let code): return L("%@ : réponse DNS %@. Ce résultat concerne ce domaine.", name, code)
        case .timedOut: return L("%@ : aucune réponse dans le délai du test.", name)
        case .unconfirmed: return L("Le test de %@ n’a pas pu être confirmé.", name)
        }
    }
}
struct ProbeResult: Decodable {
    let output: String; let duration_ms: UInt64?
    var outcome: DNSProbeOutcome { DNSProbeOutcome.read(output) }
}
struct Snapshot: Decodable {
    let preferences: Preferences; let lan: [LAN]; let activity: [Resolution]; let filtering: DNSFilterInfo?
    var current_network_id: String? = nil
    var dnssec_exceptions: [DnssecExceptionInfo]? = nil
    var fallback_presets: [EncryptedUpstream]? = nil
    var relay_official_available: Bool? = nil
}
struct ConnectionCheck {
    let domain: String; let outcome: DNSProbeOutcome; let systemUsesApp: Bool?
    let firstMS: UInt64?; let repeatedMS: UInt64?
    var engineOK: Bool { outcome.engineOK }
    var systemDescription: String {
        guard let systemUsesApp else { return L("Non vérifié") }
        return systemUsesApp ? L("Passage par KORBEN DNS confirmé") : L("Configuration à vérifier")
    }
}
@MainActor final class SystemRouteProbe {
    static let shared = SystemRouteProbe()
    private(set) var running = false
    private var reply: CheckedContinuation<Bool?, Never>?

    private func finish(_ result: Bool?) {
        reply?.resume(returning: result)
        reply = nil
    }

    func run(timeout: Duration = .seconds(8), lookup: @escaping @Sendable () -> Bool) async -> Bool? {
        guard !running else { return nil }
        running = true
        return await withCheckedContinuation { pending in
            reply = pending
            let timer = Task {
                try? await Task.sleep(for: timeout)
                if !Task.isCancelled { finish(nil) }
            }
            DispatchQueue.global(qos: .userInitiated).async {
                let result = lookup()
                Task { @MainActor in
                    timer.cancel()
                    self.running = false
                    self.finish(result)
                }
            }
        }
    }
}
struct ConnectionTestContext: Equatable {
    let controller: UInt32; let engine: UInt64
    let mode: String; let label: String; let yielded: Bool
    let selected: EncryptedUpstream?; let immediate: Bool
    let relay: RelayPreferences?
    let localDefault: Bool; let tailscale: Bool; let servers: [String]
    let manage: Bool; let zones: [PrivateZone]; let filtering: DNSFilterSettings
    var description: String {
        if mode == "network" || yielded { return L("DNS du réseau") }
        if mode == "encrypted" { return L("DNS chiffré : %@", label.isEmpty ? L("un DNS tiers") : label) }
        if mode == "relay" { return relayDisplayLabel(label) }
        return L("Résolution directe")
    }
}
struct ConnectionTestReceipt {
    let domain: String; let outcome: DNSProbeOutcome
    let startedAt: Double; let completedAt: Double
    let context: ConnectionTestContext?
    let contextChangedDuringTest: Bool
    var superseded = false
    static func date(_ time: Double) -> String {
        Date(timeIntervalSince1970: time).formatted(.dateTime.year().month().day().hour().minute().second().locale(AppLanguage.locale))
    }
}
struct ConnectionProbeSamples {
    let first: ProbeResult; let repeated: ProbeResult
    static func collect(query: () throws -> ProbeResult) rethrows -> ConnectionProbeSamples {
        let first = try query()
        let repeated: ProbeResult
        do { repeated = try query() }
        catch {
            // Preserve the first result when the repeated command fails. Its
            // error is the latest evidence, not an earlier successful answer.
            repeated = ProbeResult(output: error.localizedDescription, duration_ms: nil)
        }
        return ConnectionProbeSamples(first: first, repeated: repeated)
    }
    /// The latest answer describes the current result. The first answer stays
    /// visible next to its timing and in the detailed output, even if it failed.
    var latestOutcome: DNSProbeOutcome { repeated.outcome }
    func check(for domain: String, systemUsesApp: Bool?) -> ConnectionCheck {
        ConnectionCheck(domain: domain, outcome: latestOutcome, systemUsesApp: systemUsesApp,
                        firstMS: first.duration_ms, repeatedMS: repeated.duration_ms)
    }
    var timings: String {
        [(L("Premier passage"), first), (L("Passage répété"), repeated)].map { label, sample in
            let timing: String
            if let ms = sample.duration_ms { timing = L("%@ : %@ ms", label, ms == 0 ? "< 1" : String(ms)) }
            else { timing = L("%@ : durée indisponible", label) }
            return timing + " · " + (sample.outcome.rcode ?? sample.outcome.engineDescription)
        }.joined(separator: "\n")
    }
    var details: String {
        [L("Premier passage"), first.output, L("Passage répété"), repeated.output].joined(separator: "\n")
    }
}

enum PowerAction {
    case starting, stopping, installing
    var title: String {
        switch self {
        case .starting: return L("Activation en cours…")
        case .stopping: return L("Désactivation en cours…")
        case .installing: return L("Installation en cours…")
        }
    }
    var detail: String {
        switch self {
        case .starting: return L("Le service démarre. Un instant…")
        case .stopping: return L("Le service DNS s’arrête…")
        case .installing: return L("macOS prépare le service. Autorisez son installation si demandé.")
        }
    }
    func confirmed(by info: ServiceInfo) -> Bool {
        guard info.installed, info.owner_matches != false, Bridge.compatible(info), let status = info.status else { return false }
        if self == .stopping { return !status.running && status.phase == "paused" }
        return status.running && ["recursive_local_root", "recursive_remote_root"].contains(status.phase)
    }
}

enum ProcessHardening {
    /// Clears inherited task and thread exception ports as early as possible
    /// after launch so a same-user parent cannot abuse exception handling.
    static func resetExceptionPorts() {
        let types: [Int32] = [
            EXC_BAD_ACCESS, EXC_BAD_INSTRUCTION, EXC_ARITHMETIC, EXC_EMULATION,
            EXC_SOFTWARE, EXC_BREAKPOINT, EXC_SYSCALL, EXC_MACH_SYSCALL,
            EXC_RPC_ALERT, EXC_RESOURCE, EXC_GUARD, EXC_CORPSE_NOTIFY,
        ]
        let mask = types.reduce(exception_mask_t(0)) { $0 | (1 << exception_mask_t($1)) }
        _ = task_set_exception_ports(mach_task_self_, mask, mach_port_t(MACH_PORT_NULL), EXCEPTION_DEFAULT, THREAD_STATE_NONE)
        let thread = mach_thread_self()
        _ = thread_set_exception_ports(thread, mask, mach_port_t(MACH_PORT_NULL), EXCEPTION_DEFAULT, THREAD_STATE_NONE)
        mach_port_deallocate(mach_task_self_, thread)
    }
}

enum MachControl {
    static let serviceName = "info.korben.dnspersonnel.resolver"
    static let requestID: Int32 = 4242
    static let replyID: Int32 = 4342
    static let maxRequestBytes = 65_536
    static let maxReplyBytes = 262_144
    static let bootstrapUnknownService: kern_return_t = 1102

    private typealias BootstrapLookUpFn = @convention(c) (mach_port_t, UnsafePointer<CChar>, UnsafeMutablePointer<mach_port_t>) -> kern_return_t

    private static let bootstrapLookUp: BootstrapLookUpFn? = {
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "bootstrap_look_up") else { return nil }
        return unsafeBitCast(symbol, to: BootstrapLookUpFn.self)
    }()

    static func lookupService(_ name: String = serviceName) throws -> mach_port_t {
        guard let lookup = bootstrapLookUp else { throw POSIXError(.ENOSYS) }
        var port = mach_port_t(MACH_PORT_NULL)
        let kr = name.withCString { lookup(bootstrap_port, $0, &port) }
        if kr == bootstrapUnknownService {
            // Unloaded job or not bootstrapped yet: keep the same ENOENT
            // semantics that service-start expects for its admin fallback.
            throw POSIXError(.ENOENT)
        }
        guard kr == KERN_SUCCESS, port != mach_port_t(MACH_PORT_NULL) else {
            throw POSIXError(.ECONNREFUSED)
        }
        return port
    }

    static func exchange(service: mach_port_t, payload: Data, timeoutMS: UInt32, requireRootReply: Bool = true) throws -> Data {
        guard payload.count <= maxRequestBytes else { throw POSIXError(.EMSGSIZE) }
        var replyPort = mach_port_t(MACH_PORT_NULL)
        var kr = mach_port_allocate(mach_task_self_, MACH_PORT_RIGHT_RECEIVE, &replyPort)
        guard kr == KERN_SUCCESS else { throw POSIXError(.EIO) }
        defer { mach_port_mod_refs(mach_task_self_, replyPort, MACH_PORT_RIGHT_RECEIVE, -1) }

        let headerSize = MemoryLayout<mach_msg_header_t>.size
        let sendSize = (headerSize + 4 + payload.count + 3) & ~3
        var request = [UInt8](repeating: 0, count: sendSize)
        request.withUnsafeMutableBytes { raw in
            let header = raw.baseAddress!.assumingMemoryBound(to: mach_msg_header_t.self)
            header.pointee.msgh_bits = UInt32(MACH_MSG_TYPE_COPY_SEND) | (UInt32(MACH_MSG_TYPE_MAKE_SEND_ONCE) << 8)
            header.pointee.msgh_size = mach_msg_size_t(sendSize)
            header.pointee.msgh_remote_port = service
            header.pointee.msgh_local_port = replyPort
            header.pointee.msgh_id = requestID
            var length = UInt32(payload.count).littleEndian
            withUnsafeBytes(of: &length) { raw.baseAddress!.advanced(by: headerSize).copyMemory(from: $0.baseAddress!, byteCount: 4) }
            payload.withUnsafeBytes { bytes in
                if let base = bytes.baseAddress, payload.count > 0 {
                    raw.baseAddress!.advanced(by: headerSize + 4).copyMemory(from: base, byteCount: payload.count)
                }
            }
        }
        kr = request.withUnsafeMutableBytes { raw in
            mach_msg(raw.baseAddress!.assumingMemoryBound(to: mach_msg_header_t.self),
                     MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                     mach_msg_size_t(sendSize), 0, mach_port_name_t(MACH_PORT_NULL), 2000, mach_port_name_t(MACH_PORT_NULL))
        }
        if kr == MACH_SEND_TIMED_OUT || kr == MACH_SEND_INTERRUPTED {
            // XNU pseudo-receives the failed send back into `request`, leaving
            // an extra send reference on `remote` and a fresh send-once right in
            // `msgh_local_port` that `mach_msg_destroy` does not release.
            request.withUnsafeMutableBytes { raw in
                let headerPtr = raw.baseAddress!.assumingMemoryBound(to: mach_msg_header_t.self)
                let localPort = headerPtr.pointee.msgh_local_port
                let localType = (headerPtr.pointee.msgh_bits & UInt32(MACH_MSGH_BITS_LOCAL_MASK)) >> 8
                mach_msg_destroy(headerPtr)
                if localPort != mach_port_t(MACH_PORT_NULL),
                   localPort != replyPort,
                   localType == UInt32(MACH_MSG_TYPE_PORT_SEND_ONCE) || localType == UInt32(MACH_MSG_TYPE_PORT_SEND) {
                    mach_port_deallocate(mach_task_self_, localPort)
                }
            }
            if kr == MACH_SEND_TIMED_OUT { throw POSIXError(.ETIMEDOUT) }
            throw POSIXError(.EINTR)
        }
        if kr == MACH_SEND_INVALID_DEST { throw POSIXError(.ECONNREFUSED) }
        guard kr == KERN_SUCCESS else { throw POSIXError(.EIO) }

        let auditSize = MemoryLayout<mach_msg_audit_trailer_t>.size
        let capacity = headerSize + 4 + maxReplyBytes + 4 + auditSize + 64
        var buffer = [UInt8](repeating: 0, count: capacity)
        let auditOption = Int32(bitPattern: UInt32(MACH_MSG_TRAILER_FORMAT_0) << 28) | (Int32(MACH_RCV_TRAILER_AUDIT) << 24)
        kr = buffer.withUnsafeMutableBytes { raw in
            mach_msg(raw.baseAddress!.assumingMemoryBound(to: mach_msg_header_t.self),
                     MACH_RCV_MSG | MACH_RCV_TIMEOUT | auditOption,
                     0, mach_msg_size_t(capacity), replyPort, timeoutMS, mach_port_name_t(MACH_PORT_NULL))
        }
        if kr == MACH_RCV_TIMED_OUT { throw POSIXError(.ETIMEDOUT) }
        guard kr == KERN_SUCCESS else { throw POSIXError(.EIO) }

        return try buffer.withUnsafeMutableBytes { raw in
            let headerPtr = raw.baseAddress!.assumingMemoryBound(to: mach_msg_header_t.self)
            // Always destroy any unexpected remote/voucher/descriptor rights on
            // every exit path; `mach_msg_destroy` leaves `replyPort` untouched.
            defer { mach_msg_destroy(headerPtr) }
            let header = headerPtr.pointee
            let total = Int(header.msgh_size)
            guard header.msgh_bits & UInt32(MACH_MSGH_BITS_COMPLEX) == 0,
                  header.msgh_id == replyID,
                  total >= headerSize + 4,
                  total <= capacity - auditSize
            else {
                throw POSIXError(.EPROTO)
            }
            let trailerOffset = (total + 3) & ~3
            guard trailerOffset + auditSize <= capacity else {
                throw POSIXError(.EPROTO)
            }
            let audit = raw.loadUnaligned(fromByteOffset: trailerOffset, as: mach_msg_audit_trailer_t.self)
            guard audit.msgh_trailer_type == mach_msg_trailer_type_t(MACH_MSG_TRAILER_FORMAT_0),
                  Int(audit.msgh_trailer_size) >= auditSize
            else {
                throw POSIXError(.EPROTO)
            }
            if requireRootReply && audit.msgh_audit.val.1 != 0 {
                throw POSIXError(.EACCES)
            }
            let length = Int(UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: headerSize, as: UInt32.self)))
            guard length <= maxReplyBytes, headerSize + 4 + length <= total else {
                throw POSIXError(.EMSGSIZE)
            }
            return Data(bytes: raw.baseAddress!.advanced(by: headerSize + 4), count: length)
        }
    }

    static func send(payload: Data, timeoutMS: UInt32) throws -> Data {
        let service = try lookupService()
        defer { mach_port_deallocate(mach_task_self_, service) }
        return try exchange(service: service, payload: payload, timeoutMS: timeoutMS, requireRootReply: true)
    }
}

enum SensitiveChangeAuthorization {
    static let rightName = "info.korben.dnspersonnel.configure"

    static func requiresAuthorization(from old: Preferences, to new: Preferences) -> Bool {
        old.relay != new.relay
            || old.encrypted_fallback != new.encrypted_fallback
            || old.encrypted_fallback_always != new.encrypted_fallback_always
            || old.share_lan != new.share_lan
    }

    static func withExternalFormHex<T>(prompt: String, body: (String) throws -> T) throws -> T {
        var authRef: AuthorizationRef?
        let createStatus = AuthorizationCreate(nil, nil, [], &authRef)
        guard createStatus == errAuthorizationSuccess, let auth = authRef else {
            throw NSError(domain: "DNSPersonnel", code: Int(createStatus), userInfo: [NSLocalizedDescriptionKey: AppLanguage.serviceMessage("AUTHORIZATION_REQUIRED")])
        }
        defer { AuthorizationFree(auth, [.destroyRights]) }

        let copyStatus: OSStatus = rightName.withCString { cRight in
            prompt.withCString { cPrompt in
                kAuthorizationEnvironmentPrompt.withCString { cPromptKey in
                    var rightItem = AuthorizationItem(name: cRight, valueLength: 0, value: nil, flags: 0)
                    var envItem = AuthorizationItem(name: cPromptKey, valueLength: strlen(cPrompt), value: UnsafeMutableRawPointer(mutating: cPrompt), flags: 0)
                    return withUnsafeMutablePointer(to: &rightItem) { rightPtr in
                        withUnsafeMutablePointer(to: &envItem) { envPtr in
                            var rights = AuthorizationRights(count: 1, items: rightPtr)
                            var environment = AuthorizationEnvironment(count: 1, items: envPtr)
                            return AuthorizationCopyRights(auth, &rights, &environment, [.interactionAllowed, .extendRights], nil)
                        }
                    }
                }
            }
        }
        if copyStatus == errAuthorizationCanceled {
            throw NSError(domain: "DNSPersonnel", code: Int(copyStatus), userInfo: [NSLocalizedDescriptionKey: L("Modification annulée.")])
        }
        guard copyStatus == errAuthorizationSuccess else {
            throw NSError(domain: "DNSPersonnel", code: Int(copyStatus), userInfo: [NSLocalizedDescriptionKey: AppLanguage.serviceMessage("AUTHORIZATION_REQUIRED")])
        }

        var externalForm = AuthorizationExternalForm()
        let formStatus = AuthorizationMakeExternalForm(auth, &externalForm)
        guard formStatus == errAuthorizationSuccess else {
            throw NSError(domain: "DNSPersonnel", code: Int(formStatus), userInfo: [NSLocalizedDescriptionKey: AppLanguage.serviceMessage("AUTHORIZATION_REQUIRED")])
        }
        defer {
            _ = withUnsafeMutableBytes(of: &externalForm) { raw in
                raw.initializeMemory(as: UInt8.self, repeating: 0)
            }
        }
        let hex = withUnsafeBytes(of: &externalForm.bytes) { raw in
            raw.map { String(format: "%02x", $0) }.joined()
        }
        return try body(hex)
    }
}

enum Bridge {
    static let resources = Bundle.main.resourceURL!
    static let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? L("inconnue")
    static let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
    static let compatibleEngineVersions: Set<String> = [version]
    static func compatible(_ info: ServiceInfo, expectedBuild: String? = build) -> Bool {
        compatibleEngineVersions.contains(info.version ?? "") && (expectedBuild == nil || info.build == expectedBuild)
    }
    static let dohURL = "https://127.0.0.1:8443/dns-query"
    static let state = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("DNSPersonnel", isDirectory: true)
    private static func control(_ operation: String, _ fields: [String: Any] = [:]) throws -> Data {
        var request = fields
        request["op"] = operation
        let payload = try JSONSerialization.data(withJSONObject: request)
        guard payload.count <= MachControl.maxRequestBytes else { throw POSIXError(.EMSGSIZE) }
        let timeoutMS: UInt32 = operation == "configure" ? 20_000 : 5_000
        let reply: Data
        do {
            reply = try MachControl.send(payload: payload, timeoutMS: timeoutMS)
        } catch let error as POSIXError where error.code == .ETIMEDOUT {
            throw NSError(domain: "DNSPersonnel", code: Int(POSIXErrorCode.ETIMEDOUT.rawValue), userInfo: [NSLocalizedDescriptionKey: AppLanguage.serviceMessage("Le service DNS est occupé ou ne répond pas encore. Nouvelle vérification automatique…")])
        }
        guard let object = try JSONSerialization.jsonObject(with: reply) as? [String: Any] else { throw POSIXError(.EPROTO) }
        if let message = object["error"] as? String {
            throw NSError(domain: "DNSPersonnel", code: 1, userInfo: [NSLocalizedDescriptionKey: AppLanguage.serviceMessage(message)])
        }
        return reply
    }
    static func execute(_ args: [String]) throws -> Data {
        switch args.first {
        case "service-attach":
            var fields: [String: Any] = ["pid": ProcessInfo.processInfo.processIdentifier]
            if let index = args.firstIndex(of: "--start-enabled"), args.indices.contains(index + 1) {
                fields["start_enabled"] = Bool(args[index + 1])
            }
            return try control("attach", fields)
        case "service-stop": return try control("stop")
        case "service-start":
            do { return try control("start") }
            catch let error as POSIXError where [.ENOENT, .ECONNREFUSED].contains(error.code) { break }
        case "service-shutdown":
            let info = try JSONDecoder().decode(ServiceInfo.self, from: execute(["service-info"]))
            if let pid = info.status?.controller_pid, let process = pid_t(exactly: pid), process > 1 {
                let alive = { Darwin.kill(process, 0) == 0 || errno == EPERM }
                if alive() {
                    _ = try control("shutdown")
                    let deadline = ContinuousClock.now.advanced(by: .seconds(40))
                    while alive() {
                        guard ContinuousClock.now < deadline else { throw POSIXError(.ETIMEDOUT) }
                        Thread.sleep(forTimeInterval: 0.05)
                    }
                }
            }
            return Data(#"{"stopped":true}"#.utf8)
        default: break
        }
        if args.dropFirst().first == "--system", let name = args.first {
            switch name {
            case "inspect", "reconnect", "start", "refresh-filters", "refresh-root", "clear-activity":
                return try control(name.replacingOccurrences(of: "-", with: "_"))
            case "check-filter" where args.count == 4 && args[2] == "--name":
                return try control("check_filter", ["domain": args[3]])
            case "pause-filters" where args.count == 4 && args[2] == "--seconds",
                 "pause-filters" where args.count == 4 && args[2] == "--duration":
                guard let secs = UInt64(args[3]) else { throw POSIXError(.EINVAL) }
                return try control("pause_filters", ["seconds": secs])
            case "flush-domain" where args.count == 4 && args[2] == "--name":
                return try control("flush_domain", ["domain": args[3]])
            case "add-dnssec-exception" where args.count == 6 && args[2] == "--name" && args[4] == "--seconds":
                guard let secs = UInt64(args[5]) else { throw POSIXError(.EINVAL) }
                return try control("add_dnssec_exception", ["domain": args[3], "seconds": secs])
            case "remove-dnssec-exception" where args.count == 4 && args[2] == "--name":
                return try control("remove_dnssec_exception", ["domain": args[3]])
            default: throw POSIXError(.EINVAL)
            }
        }
        let process = Process(); process.executableURL = resources.appendingPathComponent("dns-personnel")
        process.arguments = args + ["--project", resources.path, "--state", state.path]
        let output = Pipe(); process.standardOutput = output; process.standardError = output
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile(); process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            let error = (try? JSONSerialization.jsonObject(with: data) as? [String: String])?["error"] ?? String(decoding: data, as: UTF8.self)
            throw NSError(domain: "DNSPersonnel", code: Int(process.terminationStatus), userInfo: [NSLocalizedDescriptionKey: AppLanguage.serviceMessage(error)])
        }
        if args.first == "install-service" {
            _ = try execute(["service-attach", "--pid", String(ProcessInfo.processInfo.processIdentifier)])
        }
        return data
    }
    static func configure(_ value: Preferences, requireUserAuthorization: Bool = false) throws {
        let preferences = try JSONSerialization.jsonObject(with: JSONEncoder().encode(value))
        if requireUserAuthorization {
            try SensitiveChangeAuthorization.withExternalFormHex(
                prompt: L("Confirmez la modification de ce réglage réseau sensible de KORBEN DNS.")
            ) { authorizationHex in
                _ = try control("configure", ["preferences": preferences, "authorization": authorizationHex])
            }
        } else {
            _ = try control("configure", ["preferences": preferences])
        }
    }
    // RFC 6761 section 6.2 requires system APIs to pass .test to their resolver.
    // A unique label prevents a cached response from passing this check.
    static func systemTest() -> Bool {
        let name = "\(UUID().uuidString.lowercased()).dns-personnel.test"
        var hints = addrinfo(); hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(name, nil, &hints, &result) == 0, let first = result else { return false }
        defer { freeaddrinfo(first) }
        var p: UnsafeMutablePointer<addrinfo>? = first
        while let current = p {
            if let address = current.pointee.ai_addr {
                if address.withMemoryRebound(to: sockaddr_in.self, capacity: 1, { $0.pointee.sin_addr.s_addr == inet_addr("127.0.0.53") }) { return true }
            }
            p = current.pointee.ai_next
        }
        return false
    }
}

/// Who resolves names for this Mac: the menu always says it.
enum ResolutionKind: Equatable {
    case sovereign            // full recursion by this Mac
    case relayed(String)       // local recursion, iterative packets carried over HTTPS
    case delegated(String)    // encrypted fallback to a third-party resolver
    case carrier              // the network's own DNS

    /// A personal server may carry a 40-character name: keep the one-line detail short.
    static func shortened(_ name: String, limit: Int = 24) -> String {
        name.count > limit ? String(name.prefix(limit)) + "…" : name
    }
}

@MainActor final class Model: ObservableObject {
    @Published var status: ResolverStatus? { didSet { observeTestContext() } }
    @Published var installed = false { didSet { observeTestContext() } }
    @Published var needsUpgrade = false { didSet { observeTestContext() } }
    @Published var busy = false
    @Published private(set) var powerAction: PowerAction?
    @Published private(set) var activationFailed = false
    @Published var error: String?
    @Published var refreshError: String? { didSet { observeTestContext() } }
    @Published var currentNetworkID: String?
    @Published var dnssecExceptions: [DnssecExceptionInfo] = []
    @Published var updateInfo: UpdateCheckResult?
    @Published var updateChecking = false
    @Published var updateError: String?
    @Published var autoCheckUpdates = UserDefaults.standard.bool(forKey: "AutoCheckUpdates")
    private var autoUpdateChecked = false
    @Published private var preferencesLoaded = false
    @Published private var serviceIdentified = false
    @Published private var ownerMismatch = false
    var canEditPreferences: Bool { controlReady && refreshError == nil && (preferencesLoaded || !pollingEnabled) }
    var canChangePower: Bool { !busy && !ownerMismatch && (!pollingEnabled || serviceIdentified && (!controlReady || canEditPreferences || !active)) }
    var displayedError: String? { ownerMismatch ? L("Ce service appartient à un autre utilisateur du Mac.") : error ?? refreshError }
    var recursionDegraded: Bool { active && prefs.enabled && ["degraded", "recovering"].contains(status?.health?.state ?? "") }
    var authorityAccessFailure: String? {
        guard recursionDegraded, prefs.relay == nil, status?.resolution_mode != "relay" else { return nil }
        let reason = status?.health?.network_failure ?? status?.health?.upstream_attempt_reason
        return ["AUTHORITATIVE_DNS_REFUSED", "AUTHORITATIVE_DNS_UNREACHABLE"].contains(reason ?? "") ? reason : nil
    }
    var recursionPartial: Bool { active && prefs.enabled && status?.health?.state == "partial" }
    var checkLimited: Bool { active && prefs.enabled && status?.health?.state == "policy_limited" }
    var checkUnconfirmed: Bool {
        guard active && prefs.enabled, let health = status?.health else { return false }
        switch health.state {
        case "healthy", "partial":
            guard let checked = health.checked_at, checked.isFinite else { return true }
            let age = Date().timeIntervalSince1970 - checked
            return age < 0 || age > 150
        case "offline", "checking", "policy_limited", "degraded", "recovering": return false
        default: return true
        }
    }
    var recursionChecking: Bool { prefs.enabled && active && (status?.health?.state == nil || status?.health?.state == "checking") }
    var networkUnavailable: Bool { active && prefs.enabled && status?.health?.state == "offline" }
    // The engine measured a network that refuses direct DNS and handed the
    // Mac its DNS back; it takes the Mac back once direct resolution validates.
    var networkDNSYielded: Bool { prefs.enabled && active && status?.network_dns_yielded == true }
    // nil unless the engine runs and decides the Mac's resolution: with the system
    // DNS unmanaged the badge would describe a path this engine does not control.
    // An unknown mode is not guessed: a newer engine may have added a path.
    // Sovereign and delegated describe how this Mac resolves names, which is true
    // only while macOS sends its general DNS to the engine: another DNS, Tailscale's
    // DNS or a route still being read claim nothing. The carrier path stays claimed
    // because it is the engine's own statement that the network's DNS is in use.
    var resolutionKind: ResolutionKind? {
        guard canEditPreferences && prefs.enabled && active && prefs.manage_system_dns else { return nil }
        let kind: ResolutionKind
        switch status?.resolution_mode {
        case "relay": kind = .relayed(relayDisplayLabel(status?.fallback_label))
        case "encrypted":
            let name = (status?.fallback_label ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            kind = .delegated(name.isEmpty ? L("un DNS tiers") : name)
        case "network": return .carrier
        case nil, "", "direct":
            if networkDNSYielded { return .carrier }
            kind = .sovereign
        default: return nil
        }
        return systemDNSReachesEngine ? kind : nil
    }
    var activeRelayLabel: String? {
        guard refreshError == nil, active, status?.resolution_mode == "relay" else { return nil }
        return relayDisplayLabel(status?.fallback_label)
    }
    // macOS sends its general DNS to this engine: only a read route whose general
    // DNS is the local one, without Tailscale's DNS. False while the route is unread,
    // while another DNS is announced next to or instead of the engine, while no
    // general DNS is announced, and while Tailscale handles the general DNS.
    private var systemDNSReachesEngine: Bool {
        guard let route else { return false }
        return route.local_default && !route.tailscale_override
    }
    // What the popover badge may claim right now. The sovereign path is claimed
    // only while nothing contradicts it; the delegated and carrier paths stay
    // visible in every health state because they describe where queries go.
    var badgeKind: ResolutionKind? {
        guard powerAction == nil, let kind = resolutionKind else { return nil }
        if kind == .sovereign && (checkUnconfirmed || !["healthy", "partial"].contains(status?.health?.state ?? "")) { return nil }
        return kind
    }
    var fallbackNeedsAttention: Bool {
        prefs.relay == nil && status?.resolution_mode != "relay" &&
        prefs.enabled && active && prefs.manage_system_dns && prefs.encrypted_fallback != nil
            && ["retry_wait", "transition_failed"].contains(status?.fallback_state ?? "")
    }
    var chosenDNSPending: Bool {
        guard prefs.relay == nil, status?.resolution_mode != "relay",
              prefs.enabled && active && prefs.manage_system_dns && prefs.encrypted_fallback_always,
              prefs.encrypted_fallback != nil else { return false }
        return status?.fallback_state == "requested"
            || (status?.fallback_state == "forced_checking" && status?.resolution_mode == "encrypted")
    }
    var fallbackNotice: String? {
        guard prefs.relay == nil, status?.resolution_mode != "relay",
              prefs.enabled && active && prefs.manage_system_dns,
              let chosen = prefs.encrypted_fallback else { return nil }
        let name = ResolutionKind.shortened(chosen.label)
        let retained = prefs.encrypted_fallback_always && resolutionKind == .sovereign
            ? " " + L("Le mode direct reste utilisé.") : ""
        switch status?.fallback_state {
        case "retry_wait":
            if let seconds = status?.fallback_retry_after_seconds {
                return L("La connexion au DNS chiffré %@ n’est pas confirmée. Nouvel essai dans %@ s.", name, String(seconds)) + retained
            }
            return L("La connexion au DNS chiffré %@ n’est pas confirmée. Nouvelle tentative automatique.", name) + retained
        case "transition_failed":
            return L("Le passage au DNS chiffré %@ n’a pas abouti. Nouvelle tentative automatique.", name) + retained
        case "offline":
            return L("Le réseau est indisponible. Le DNS chiffré %@ sera réessayé à son retour.", name)
        case "requested":
            guard prefs.encrypted_fallback_always else { return nil }
            return L("Connexion au DNS chiffré %@ en cours. Le changement n’est pas encore confirmé.", name)
        case "forced_checking":
            guard prefs.encrypted_fallback_always, status?.resolution_mode == "encrypted" else { return nil }
            return L("Vérification de la réponse du DNS chiffré %@ en cours.", name)
        case "active":
            guard prefs.encrypted_fallback_always, status?.resolution_mode == "encrypted",
                  ["healthy", "partial"].contains(status?.health?.state ?? ""),
                  case .delegated(let actual)? = resolutionKind else { return nil }
            return L("DNS chiffré actuellement utilisé : %@.", ResolutionKind.shortened(actual))
        case "waiting_direct_probe":
            return recursionChecking ? L("Secours choisi : %@. Vérification de l’accès direct aux autorités DNS en cours.", name) : nil
        case "standby":
            if prefs.encrypted_fallback_always { return nil }
            return L("Secours choisi : %@. Il sera essayé si l’accès direct aux autorités DNS échoue.", name)
        default:
            // An old service or an unknown state never invents an attempt or
            // success. The effective route remains the resolution badge's job.
            return nil
        }
    }
    var connectionDetail: String {
        if refreshError != nil { return L("Les dernières informations du service n’ont pas pu être vérifiées. Nouvelle tentative automatique.") }
        if active && (!canEditPreferences || !prefs.enabled) { return L("Vérification du service local…") }
        if fallbackNeedsAttention, let notice = fallbackNotice { return notice }
        if chosenDNSPending, let notice = fallbackNotice { return notice }
        // The carrier case comes first: the Mac keeps the network's DNS meanwhile,
        // whatever the health says. It reads the same source as the badge. The
        // carrier is blamed only when the engine measured its refusal.
        if resolutionKind == .carrier {
            if status?.health?.network_failure == "AUTHORITATIVE_DNS_REFUSED" {
                return L("Votre opérateur impose son DNS. Filtrage et DNSSEC local en pause, reprise automatique.")
            }
            return L("Le Mac utilise le DNS du réseau en attendant une résolution directe validée.")
        }
        if networkUnavailable { return L("Le réseau n’est pas disponible. Le DNS local reste actif.") }
        if authorityAccessFailure == "AUTHORITATIVE_DNS_REFUSED" {
            return L("Ce réseau intercepte le DNS : KORBEN DNS ne peut pas résoudre les noms ici.")
        }
        if authorityAccessFailure == "AUTHORITATIVE_DNS_UNREACHABLE" {
            return L("Les autorités DNS ne répondent pas sur ce réseau. Vérifiez votre connexion ou votre VPN.")
        }
        if recursionDegraded { return L("Les recherches DNS échouent. Vérification automatique en cours…") }
        if checkLimited { return L("Vos règles excluent les domaines de contrôle. Elles restent respectées.") }
        if checkUnconfirmed { return L("Le contrôle est momentanément indisponible. Nouvelle vérification automatique.") }
        if case .relayed(let name)? = resolutionKind {
            if recursionChecking { return L("Vérification de la résolution via %@…", name) }
            return L("Résolution et DNSSEC sur ce Mac. Requêtes transportées via %@.", name)
        }
        // A failing path is told before the delegated one; the badge keeps naming it.
        if case .delegated(let name)? = resolutionKind {
            return L("Requêtes chiffrées vers %@, filtrage et vérification DNSSEC sur ce Mac.", ResolutionKind.shortened(name))
        }
        if recursionPartial { return L("Un contrôle n’a pas abouti. Nouvelle tentative automatique.") }
        if recursionChecking {
            if status?.fallback_state == "waiting_direct_probe", let notice = fallbackNotice { return notice }
            return L("Le moteur local est actif. Vérification de l’accès aux autorités DNS…")
        }
        return active ? L("Votre résolveur personnel est prêt.") : (requestedOn ? L("Vérification du service local…") : L("Activez votre résolveur local en un clic."))
    }
    func connectionTestSummary(for name: String, outcome: DNSProbeOutcome, at time: Double = Date().timeIntervalSince1970) -> String {
        let summary = outcome.summary(for: name)
        guard outcome.rcode == "SERVFAIL", let health = status?.health,
              ["healthy", "partial"].contains(health.state), let checked = health.checked_at,
              time >= checked, time - checked <= 60 else { return summary }
        return summary + "\n" + L("D’autres domaines ont été résolus lors du dernier contrôle automatique. Cet échec seul n’indique pas une panne générale.")
    }
    // The icon says what the badge says. With no claim to make (checking, degraded,
    // another DNS, unmanaged system DNS) a running engine shows a half-filled shield.
    var menuBarSymbol: String {
        switch badgeKind {
        case .sovereign?: return "checkmark.shield.fill"
        case .relayed?: return "lock.shield"
        case .delegated?: return "lock.shield"
        case .carrier?: return "exclamationmark.shield"
        case nil: return active ? "shield.lefthalf.filled" : "shield"
        }
    }
    @Published var route: DNSRoute? { didSet { observeTestContext() } }
    @Published private(set) var repairingDNS = false
    var routeNeedsRepair: Bool { refreshError == nil && active && prefs.manage_system_dns && !networkDNSYielded && route?.local_default == false && route?.tailscale_override == false && !(route?.externalServers.isEmpty ?? true) }
    var systemDNSSummary: String {
        guard refreshError == nil, powerAction == nil, let route else { return L("Non vérifié") }
        if resolutionKind == .carrier { return L("DNS du réseau") }
        if route.tailscale_override { return "Tailscale" }
        if route.local_default { return active && !networkDNSYielded ? "KORBEN DNS" : "localhost" }
        if route.default_servers.isEmpty { return L("Aucun DNS annoncé") }
        return L("Autre DNS")
    }
    var filtersPausedMinutes: Int {
        guard active && prefs.filtering.enabled else { return 0 }
        let until = max(status?.filters_paused_until ?? 0, filterInfo.paused_until ?? 0)
        let now = UInt64(Date().timeIntervalSince1970)
        guard until > now else { return 0 }
        return Int((until - now + 59) / 60)
    }
    var filterSummary: String {
        guard canEditPreferences, powerAction == nil else { return L("Non vérifié") }
        guard prefs.filtering.enabled else { return L("Désactivés") }
        guard active && !networkDNSYielded && resolutionKind != .carrier else { return L("En pause") }
        if filtersPausedMinutes > 0 { return L("En pause (%@ min)", String(filtersPausedMinutes)) }
        if filterInfo.updating { return L("Actualisation…") }
        if filterInfo.sources.contains(where: { $0.error != nil }) { return L("Listes à vérifier") }
        return filterInfo.rules == 1 ? L("1 règle") : L("%@ règles", filterInfo.rules.formatted(.number.locale(AppLanguage.locale)))
    }
    var routeNotice: String {
        guard let route else { return L("Vérification du DNS utilisé par macOS…") }
        if route.local_default { return L("Le DNS général de macOS pointe vers KORBEN DNS.") }
        if route.default_servers.isEmpty { return L("macOS n’annonce pas de DNS général pour le moment.") }
        let addresses = route.externalServers.joined(separator: ", ")
        return route.tailscale_override ? L("Tailscale gère le DNS général : %@.", addresses) : L("Autre DNS annoncé par macOS : %@.", addresses)
    }
    @Published var prefs = Preferences() { didSet { observeTestContext() } }
    @Published var lan: [LAN] = []
    @Published var activity: [Resolution] = []
    @Published var filterInfo = DNSFilterInfo()
    @Published var fallbackPresets: [EncryptedUpstream] = []
    @Published var relayOfficialAvailable: Bool?
    @Published var filterDecision: DNSFilterDecision?
    @Published var filterError: String?
    @Published var testResult: String?
    @Published var connectionCheck: ConnectionCheck?
    @Published private(set) var connectionTestReceipt: ConnectionTestReceipt?
    @Published private(set) var connectionTestRunning = false
    private var connectionTestGeneration: UInt64 = 0
    private var testContextRevision: UInt64 = 0
    private var observedTestContext: ConnectionTestContext?
    var connectionTestContext: ConnectionTestContext? {
        guard refreshError == nil, prefs.enabled, active, let status, let controller = status.controller_pid, controller > 0,
              let engine = status.engine_generation, engine > 0, let mode = status.resolution_mode,
              ["direct", "encrypted", "network", "relay"].contains(mode), let route else { return nil }
        return ConnectionTestContext(controller: controller, engine: engine, mode: mode,
            label: (status.fallback_label ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
            yielded: status.network_dns_yielded == true, selected: prefs.encrypted_fallback,
            immediate: prefs.encrypted_fallback_always, relay: prefs.relay, localDefault: route.local_default,
            tailscale: route.tailscale_override, servers: route.default_servers, manage: prefs.manage_system_dns,
            zones: prefs.zones, filtering: prefs.filtering)
    }
    private func observeTestContext() {
        let current = connectionTestContext
        guard current != observedTestContext else { return }
        observedTestContext = current
        testContextRevision &+= 1
        if var receipt = connectionTestReceipt { receipt.superseded = true; connectionTestReceipt = receipt }
    }
    var connectionTestApplies: Bool {
        guard let receipt = connectionTestReceipt, let context = receipt.context else { return false }
        return !receipt.superseded && !receipt.contextChangedDuringTest && context == connectionTestContext
    }
    var connectionTestHeading: String {
        guard let receipt = connectionTestReceipt else { return L("Résultat du test non daté") }
        return L(connectionTestApplies ? "Test du %@" : "Ancien test du %@", ConnectionTestReceipt.date(receipt.completedAt))
    }
    var connectionTestNotice: String? {
        guard let receipt = connectionTestReceipt else { return testResult == nil ? nil : L("Ce résultat n’est pas daté. Relancez le test pour vérifier le chemin actuel.") }
        if receipt.contextChangedDuringTest { return L("Le service ou le chemin DNS a changé pendant ce test. Le résultat est conservé, sans confirmer le chemin actuel.") }
        if receipt.context == nil { return L("Le service ou le chemin de ce test n’a pas été identifié. Relancez le test après la mise à jour du service.") }
        return connectionTestApplies ? nil : L("Le service ou le chemin DNS a changé depuis ce test. Relancez le test pour vérifier le chemin actuel.")
    }
    var connectionTestPreview: String {
        if connectionTestRunning { return L("Vérification en cours…") }
        if let notice = connectionTestNotice { return notice }
        let summary = testResult?.components(separatedBy: .newlines).first ?? ""
        guard let check = connectionCheck else { return summary }
        return summary + "\n" + L("DNS du Mac") + " : " + check.systemDescription
    }
    @Published var testName = "korben.info"
    @Published var confirmingRemoval = false
    @Published var dohTrusted = false
    @Published var dohNotice: String?
    @Published var dohTestResult: String?
    @Published var settingsPage: SettingsPage = .general
    @Published var dohSetupExpanded = false
    @Published private(set) var dohRestartPending = UserDefaults.standard.bool(forKey: "DoHFirefoxRestartPending")
    private var polling = false
    private var powerGeneration = 0
    private let pollingEnabled: Bool
    private var timer: Timer?
    private var settingsWindow: NSWindow?
    weak var menuBarWindow: NSWindow?
    private(set) var quitting = false
    func showSettings() {
        // MenuBarExtra's floating panel can cover a normal settings window.
        // Close only the window hosting our popover, before activating settings.
        menuBarWindow?.close()
        let window: NSWindow
        if let existing = settingsWindow {
            window = existing
        } else {
            let controller = NSHostingController(rootView: SettingsView(model: self).environment(\.locale, AppLanguage.locale))
            window = NSWindow(contentViewController: controller)
            window.title = L("Réglages — KORBEN DNS")
            window.identifier = NSUserInterfaceItemIdentifier("DNSPersonnel.Settings")
            window.styleMask = [.titled, .closable, .miniaturizable, .resizable]
            window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]
            window.isReleasedWhenClosed = false
            window.setContentSize(NSSize(width: 900, height: 650))
            window.contentMinSize = NSSize(width: 840, height: 600)
            window.center()
            settingsWindow = window
        }
        // Accessory menu-bar apps have no normal foreground window. Open and
        // activate our retained window explicitly instead of relying on SettingsLink.
        NSApp.activate()
        window.deminiaturize(nil)
        window.makeKeyAndOrderFront(nil)
        window.orderFrontRegardless()
    }
    var active: Bool { controlReady && status?.running == true }
    var requestedOn: Bool { controlReady && prefs.enabled }
    // The daemon stopped answering, refuses every answer, was unloaded by
    // launchd (SIGTERM keeps the DNS settings) or could not restore them,
    // while the Mac still sends its DNS queries to it: no fallback, an
    // explicit way out. Only a daemon that is starting gets its few seconds.
    var deadLocal: Bool { refreshError == nil && prefs.enabled && controlReady && powerAction == nil && status?.running != true && status?.phase != "starting" && route?.local_default == true }
    var logging: Bool { Double(prefs.activity_until) > Date().timeIntervalSince1970 }
    var controlReady: Bool { installed && !needsUpgrade && !ownerMismatch }
    @Published var loginEnabled = SMAppService.mainApp.status == .enabled || SMAppService.mainApp.status == .requiresApproval
    @Published var loginApprovalNeeded = SMAppService.mainApp.status == .requiresApproval
    @Published var startupDNSActive = UserDefaults.standard.object(forKey: "dnsOnOpen") == nil ? true : UserDefaults.standard.bool(forKey: "dnsOnOpen")
    private var startupApplied = false
    private var wakeTask: Task<Void, Never>?
    var automaticStarting: Bool { controlReady && prefs.enabled && !active && status?.phase == "starting" }
    func resumed(execute: @escaping @Sendable ([String]) throws -> Data = { try Bridge.execute($0) }) {
        wakeTask?.cancel()
        wakeTask = Task { [weak self] in
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
            guard let self else { return }
            // Reconnect never changes the saved enabled/paused intent. The
            // kernel-clock detector remains effective if this UI event is lost.
            let deadline = ContinuousClock.now.advanced(by: .seconds(30))
            while ContinuousClock.now < deadline {
                guard !Task.isCancelled, self.controlReady, self.prefs.enabled, !self.quitting else { return }
                if !self.busy {
                    do { _ = try await Task.detached { try execute(["reconnect", "--system"]) }.value; return }
                    catch { /* The controller may itself be resuming; retry without toggling intent. */ }
                }
                do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
            }
        }
    }
    func refreshLoginState() {
        let status = SMAppService.mainApp.status
        loginEnabled = status == .enabled || status == .requiresApproval
        loginApprovalNeeded = status == .requiresApproval
    }
    func setLoginEnabled(_ enabled: Bool) {
        do {
            let status = SMAppService.mainApp.status
            if enabled && status != .enabled && status != .requiresApproval { try SMAppService.mainApp.register() }
            if !enabled && (status == .enabled || status == .requiresApproval) { try SMAppService.mainApp.unregister() }
        } catch { self.error = error.localizedDescription }
        refreshLoginState()
    }
    func setStartupDNS(_ enabled: Bool, defaults: UserDefaults = .standard) {
        startupDNSActive = enabled
        defaults.set(enabled, forKey: "dnsOnOpen")
    }
    private var shouldStop: Bool { requestedOn && !activationFailed && canEditPreferences }
    var powerTitle: String {
        if let action = powerAction { return action.title }
        if !canChangePower && refreshError != nil { return L("État à confirmer") }
        if needsUpgrade { return L("Mettre à jour le service") }
        if activationFailed && !active { return L("Réessayer") }
        return shouldStop ? L("Désactiver") : L("Activer")
    }
    var powerDetail: String {
        if let action = powerAction { return action.detail }
        if active || refreshError != nil { return connectionDetail }
        if requestedOn { return L("Le service ne répond pas pour le moment.") }
        return route?.local_default == true ? L("DNS arrêté. La résolution du système reste bloquée sur localhost.") : L("Prêt quand vous en avez besoin.")
    }
    init(pollingEnabled: Bool = true) {
        self.pollingEnabled = pollingEnabled
        guard pollingEnabled else { return }
        LaunchDelegate.applicationModel = self
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in Task { @MainActor in await self?.refresh() } }
        Task { await refresh() }
        if autoCheckUpdates && !autoUpdateChecked {
            autoUpdateChecked = true
            checkUpdates(silent: true)
        }
    }
    func refresh() async {
        guard pollingEnabled && !quitting && !polling && powerAction == nil else { return }; polling = true; defer { polling = false }
        refreshLoginState()
        let generation = powerGeneration
        do {
            let info = try await Task.detached { try JSONDecoder().decode(ServiceInfo.self, from: Bridge.execute(["service-info"])) }.value
            guard generation == powerGeneration && powerAction == nil else { return }
            apply(info)
            if !installed {
                let standalone = try await Task.detached { try JSONDecoder().decode(ResolverStatus.self, from: Bridge.execute(["status"])) }.value
                guard generation == powerGeneration && powerAction == nil else { return }
                status = standalone
            }
            let freshRoute = try await Task.detached { try JSONDecoder().decode(DNSRoute.self, from: Bridge.execute(["route"])) }.value
            guard generation == powerGeneration && !repairingDNS else { return }
            route = freshRoute
            guard !quitting else { return }
            if controlReady && !busy {
                let initial = !startupApplied
                let mode = startupDNSActive
                var args = ["service-attach", "--pid", String(ProcessInfo.processInfo.processIdentifier)]
                if initial { args += ["--start-enabled", mode ? "true" : "false"]; busy = true; powerAction = mode ? .starting : .stopping }
                defer { if initial { busy = false; powerAction = nil } }
                _ = try await Task.detached { [args] in try Bridge.execute(args) }.value
                startupApplied = true
                if initial {
                    let action: PowerAction = mode ? .starting : .stopping
                    let deadline = ContinuousClock.now.advanced(by: .seconds(90))
                    var confirmed = false
                    while ContinuousClock.now < deadline {
                        let fresh = try await Task.detached { try JSONDecoder().decode(ServiceInfo.self, from: Bridge.execute(["service-info"])) }.value
                        apply(fresh)
                        if action.confirmed(by: fresh) { prefs.enabled = mode; confirmed = true; break }
                        try await Task.sleep(for: .milliseconds(350))
                    }
                    if !confirmed { throw NSError(domain: "KORBEN DNS", code: 1, userInfo: [NSLocalizedDescriptionKey: L("Le service prend plus de temps que prévu. Vérifiez son état dans À propos et aide.")]) }
                }
            }
            guard generation == powerGeneration && powerAction == nil && !quitting else { return }
            if controlReady { await refreshSnapshot() } else { refreshError = nil }
        } catch { if generation == powerGeneration && !busy && !quitting { refreshError = error.localizedDescription } }
    }
    func refreshSnapshot(inspect: @escaping @Sendable () throws -> Snapshot = {
        try JSONDecoder().decode(Snapshot.self, from: Bridge.execute(["inspect", "--system"]))
    }) async {
        guard controlReady && !busy && !quitting && powerAction == nil else { return }
        let generation = powerGeneration
        let result = await Task.detached(operation: { try inspect() }).result
        guard generation == powerGeneration && controlReady && !busy && !quitting && powerAction == nil else { return }
        let snapshot: Snapshot
        do { snapshot = try result.get() }
        catch { refreshError = error.localizedDescription; return }
        prefs = snapshot.preferences; lan = snapshot.lan; activity = snapshot.activity; filterInfo = snapshot.filtering ?? DNSFilterInfo(); fallbackPresets = snapshot.fallback_presets ?? []
        currentNetworkID = snapshot.current_network_id
        dnssecExceptions = snapshot.dnssec_exceptions ?? status?.dnssec_exceptions ?? []
        relayOfficialAvailable = snapshot.relay_official_available
        preferencesLoaded = true
        refreshError = nil
    }
    func prepareToQuit(execute: @escaping @Sendable ([String]) throws -> Data = { try Bridge.execute($0) }) async -> Bool {
        guard !busy else { error = L("Attendez la fin de l’opération avant de quitter."); return false }
        quitting = true; busy = true; powerGeneration += 1
        powerAction = .stopping; timer?.invalidate(); timer = nil
        do {
            let deadline = ContinuousClock.now.advanced(by: .seconds(40))
            while polling {
                guard ContinuousClock.now < deadline else { throw NSError(domain: "KORBEN DNS", code: 1, userInfo: [NSLocalizedDescriptionKey: L("Le service prend plus de temps que prévu. Vérifiez son état dans À propos et aide.")]) }
                try await Task.sleep(for: .milliseconds(50))
            }
            if installed && needsUpgrade {
                powerAction = .installing
                _ = try await Task.detached { try execute(["install-service"]) }.value
                powerAction = .stopping
            }
            _ = try await Task.detached { try execute(["service-shutdown"]) }.value
            return true
        } catch {
            self.error = error.localizedDescription; quitting = false; busy = false; powerAction = nil
            if pollingEnabled { timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in Task { @MainActor in await self?.refresh() } } }
            return false
        }
    }
    func restoreNetwork() {
        guard !busy else { return }; busy = true; error = nil; powerGeneration += 1
        Task {
            do { _ = try await Task.detached { try Bridge.execute(["restore-network"]) }.value; prefs.enabled = false }
            catch { self.error = error.localizedDescription }
            busy = false; await refresh()
        }
    }
    private func apply(_ info: ServiceInfo) {
        installed = info.installed; needsUpgrade = info.installed && !Bridge.compatible(info)
        serviceIdentified = true
        ownerMismatch = info.installed && info.owner_matches == false
        if !controlReady || status?.controller_pid != info.status?.controller_pid { preferencesLoaded = false }
        status = info.status
        if active { activationFailed = false }
    }
    func repairSystemDNS(execute: @escaping @Sendable ([String]) throws -> Data = { try Bridge.execute($0) }, confirmationTimeout: Duration = .seconds(8)) {
        guard routeNeedsRepair && !busy else { return }
        busy = true; repairingDNS = true; error = nil; powerGeneration += 1
        Task {
            defer { repairingDNS = false; busy = false }
            do {
                // An idempotent owner request reapplies physical-interface DNS.
                // The running resolver, its cache and its certificate stay intact.
                _ = try await Task.detached { try execute(["start", "--system"]) }.value
                let deadline = ContinuousClock.now.advanced(by: confirmationTimeout)
                repeat {
                    route = try await Task.detached { try JSONDecoder().decode(DNSRoute.self, from: execute(["route"])) }.value
                    if route?.local_default == true { return }
                    try await Task.sleep(for: .milliseconds(300))
                } while ContinuousClock.now < deadline
                error = L("Les DNS de macOS ne pointent pas encore vers l’app. Un VPN ou un profil réseau peut imposer ses propres réglages.")
            } catch { route = nil; self.error = error.localizedDescription }
        }
    }
    func power(execute: @escaping @Sendable ([String]) throws -> Data = { try Bridge.execute($0) }, confirmationTimeout: Duration = .seconds(90)) {
        guard canChangePower else { return }; busy = true; error = nil
        startupApplied = true
        powerGeneration += 1
        let command = !controlReady ? "install-service" : (shouldStop ? "service-stop" : "service-start")
        let action: PowerAction = command == "install-service" ? .installing : (command == "service-stop" ? .stopping : .starting)
        powerAction = action; activationFailed = false
        let stopOldPrototype = !installed && status?.running == true
        Task {
            do {
                if command == "install-service" { try? DoHTrust.rememberCurrent() }
                if stopOldPrototype {
                    _ = try await Task.detached { try execute(["stop"]) }.value
                    try await Task.sleep(for: .seconds(2))
                }
                _ = try await Task.detached { try execute([command]) }.value
                // Plain DNS does not require certificate trust. DoH consent is
                // requested only through the optional setup guide.
                // Command acceptance is not readiness. Keep the pending state
                // until a fresh service snapshot confirms the requested result.
                let deadline = ContinuousClock.now.advanced(by: confirmationTimeout)
                var confirmed = false
                while ContinuousClock.now < deadline {
                    if let info = try? await Task.detached(operation: { try JSONDecoder().decode(ServiceInfo.self, from: execute(["service-info"])) }).value {
                        apply(info)
                        if action.confirmed(by: info) { prefs.enabled = action != .stopping; confirmed = true; break }
                    }
                    try await Task.sleep(for: .milliseconds(350))
                }
                if !confirmed {
                    throw NSError(domain: "DNSPersonnel", code: 1, userInfo: [NSLocalizedDescriptionKey: action == .stopping ? L("L’arrêt n’a pas été confirmé. Consultez le diagnostic pour plus de détails.") : L("L’activation n’a pas été confirmée. Consultez le diagnostic pour plus de détails.")])
                }
            }
            catch { self.error = error.localizedDescription; activationFailed = action != .stopping }
            powerAction = nil
            busy = false; await refresh()
        }
    }
    func save(_ value: Preferences, configure: (@Sendable (Preferences) throws -> Void)? = nil, failure: ((String) -> Void)? = nil, completion: ((Bool) -> Void)? = nil) {
        guard canEditPreferences else {
            let message = controlReady ? L("Réglages non vérifiés. Réessayez après la prochaine lecture du service.") : L("Activez d’abord KORBEN DNS avec le bouton principal.")
            if let failure { failure(message) } else { error = message }
            completion?(false); return
        }
        guard !busy else { completion?(false); return }
        var normalized = value
        if normalized.encrypted_fallback == nil { normalized.encrypted_fallback_always = false }
        let target = normalized
        let needsAuth = SensitiveChangeAuthorization.requiresAuthorization(from: prefs, to: target)
        let applyConfig: @Sendable (Preferences) throws -> Void = configure ?? {
            try Bridge.configure($0, requireUserAuthorization: needsAuth)
        }
        // A poll started before this write cannot later replace the accepted
        // preferences, even if configure finishes before that read returns.
        powerGeneration += 1
        busy = true; error = nil
        Task {
            var saved = false
            do { try await Task.detached { try applyConfig(target) }.value; prefs = target; saved = true }
            catch { if let failure { failure(error.localizedDescription) } else { self.error = error.localizedDescription } }
            completion?(saved)
            busy = false; await refresh()
        }
    }
    func addPrivateZone(_ name: String, configure: @escaping @Sendable (Preferences) throws -> Void = { try Bridge.configure($0) }, completion: @escaping (PrivateDomainSaveResult) -> Void) {
        guard !PrivateDomainInput.containsZone(name, in: prefs) else { completion(.duplicate); return }
        guard !busy else { completion(.failed(L("Opération en cours…"))); return }
        var value = prefs; value.zones.append(PrivateZone(suffix: PrivateDomainInput.suffix(name), records: []))
        save(value, configure: configure, failure: { completion(.failed($0)) }, completion: { if $0 { completion(.saved) } })
    }
    func addPrivateRecord(_ name: String, ip: String, suffix: String, configure: @escaping @Sendable (Preferences) throws -> Void = { try Bridge.configure($0) }, completion: @escaping (PrivateDomainSaveResult) -> Void) {
        guard !PrivateDomainInput.containsRecord(host: name, ip: ip, suffix: suffix, in: prefs) else { completion(.duplicate); return }
        guard !busy else { completion(.failed(L("Opération en cours…"))); return }
        var value = prefs
        guard let zone = value.zones.firstIndex(where: { PrivateDomainInput.suffix($0.suffix) == PrivateDomainInput.suffix(suffix) }) else {
            completion(.failed(L("Cette extension n’existe plus."))); return
        }
        value.zones[zone].records.append(PrivateRecord(host: PrivateDomainInput.host(name), ip: ip.trimmingCharacters(in: .whitespacesAndNewlines)))
        save(value, configure: configure, failure: { completion(.failed($0)) }, completion: { if $0 { completion(.saved) } })
    }
    func test(query: @escaping @Sendable (String) throws -> ProbeResult = { name in
        try JSONDecoder().decode(ProbeResult.self, from: Bridge.execute(["probe", "--port", "53", "--name", name]))
    }, systemTest: @escaping @Sendable () -> Bool = { Bridge.systemTest() }, clock: @escaping @Sendable () -> Double = { Date().timeIntervalSince1970 }) {
        guard active && !busy && refreshError == nil else { return }
        busy = true; connectionTestRunning = true; error = nil
        connectionTestGeneration &+= 1
        let generation = connectionTestGeneration
        observeTestContext()
        let revision = testContextRevision
        let context = connectionTestContext
        let started = clock()
        let name = testName
        Task {
            let details: String
            let check: ConnectionCheck?
            let outcome: DNSProbeOutcome
            async let system = SystemRouteProbe.shared.run(lookup: systemTest)
            let samples = await Task.detached {
                try ConnectionProbeSamples.collect { try query(name) }
            }.result
            let systemUsesApp = await system
            let route: String
            switch systemUsesApp {
            case true?: route = L("Confirmé : la résolution système de macOS passe par KORBEN DNS pour le nom de contrôle.")
            case false?: route = L("Le nom de contrôle n’a pas été résolu par KORBEN DNS. Vérifiez le VPN et les réglages DNS.")
            case nil: route = L("Test du DNS système non concluant. Réessayez dans un instant.")
            }
            do {
                let passes = try samples.get()
                check = passes.check(for: name, systemUsesApp: systemUsesApp)
                outcome = passes.latestOutcome
                let addresses = passes.repeated.output.components(separatedBy: .newlines).filter { !$0.hasPrefix(";") && $0.contains("\tA\t") }.joined(separator: "\n")
                let unchanged = revision == testContextRevision && context != nil && context == connectionTestContext
                let summary = unchanged ? connectionTestSummary(for: name, outcome: outcome) : outcome.summary(for: name)
                details = [summary, passes.timings, addresses, "", route, "", L("Le test conserve le cache existant ; le premier passage peut déjà en bénéficier. Les applications ayant leur propre DNS doivent être configurées séparément."), "", passes.details].joined(separator: "\n")
            } catch {
                // A DiG timeout exits nonzero and is wrapped by the engine.
                // Other command failures remain unconfirmed, not DNS outages.
                outcome = DNSProbeOutcome.read(error.localizedDescription)
                check = nil
                details = [outcome.summary(for: name), L("Le test a échoué : %@", error.localizedDescription), route].joined(separator: "\n")
            }
            // A newer explicit test owns the UI. A late reply must neither
            // replace its evidence nor end its pending indicator.
            guard generation == connectionTestGeneration else { return }
            let completed = clock()
            let changed = revision != testContextRevision || context != connectionTestContext
            connectionCheck = check
            connectionTestReceipt = ConnectionTestReceipt(domain: name, outcome: outcome, startedAt: started, completedAt: completed,
                context: context, contextChangedDuringTest: changed)
            let stamp = [L("Début du test : %@", ConnectionTestReceipt.date(started)),
                L("Fin du test : %@", ConnectionTestReceipt.date(completed)),
                L("Chemin testé : %@", context?.description ?? L("Non identifié"))].joined(separator: "\n")
            testResult = details + "\n\n" + stamp
            connectionTestRunning = false
            busy = false; await refresh()
        }
    }
    func diagnosticWithLastTest(_ data: Data) throws -> Data {
        guard var report = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              report["format"] as? String == "korben-dns-summary-v1", report["last_connection_test"] == nil else {
            throw NSError(domain: "KORBEN DNS", code: 1, userInfo: [NSLocalizedDescriptionKey: L("Le diagnostic reçu est invalide.")])
        }
        guard let receipt = connectionTestReceipt else {
            return try JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted, .sortedKeys])
        }
        let result: String
        switch receipt.outcome { case .response: result = "response"; case .timedOut: result = "timeout"; case .unconfirmed: result = "unconfirmed" }
        let mode = receipt.context?.mode
        report["last_connection_test"] = [
            "started_at": receipt.startedAt, "completed_at": receipt.completedAt,
            "outcome": result, "rcode": receipt.outcome.rcode.map { String($0.prefix(32)) } as Any? ?? NSNull(),
            "controller_pid": receipt.context?.controller as Any? ?? NSNull(), "engine_generation": receipt.context?.engine as Any? ?? NSNull(),
            "resolution_mode": mode.flatMap { ["direct", "relay", "network", "encrypted", "unconfirmed"].contains($0) ? $0 : nil } as Any? ?? NSNull(),
            "context_changed_during_test": receipt.contextChangedDuringTest, "superseded": receipt.superseded,
            "applies_to_current_path": connectionTestApplies
        ]
        return try JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted, .sortedKeys])
    }
    func exportDiagnostic() {
        guard !busy else { return }; busy = true; error = nil
        Task {
            do {
                let raw = try await Task.detached { try Bridge.execute(["diagnose", "--summary", "--port", "53"]) }.value
                let data = try diagnosticWithLastTest(raw)
                let panel = NSSavePanel(); panel.nameFieldStringValue = L("Diagnostic KORBEN DNS.json")
                panel.message = L("Aperçu du fichier local. Rien n’est envoyé automatiquement.")
                let preview = NSTextView.scrollableTextView()
                preview.frame.size = NSSize(width: 440, height: 164)
                if let text = preview.documentView as? NSTextView {
                    text.isEditable = false
                    text.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
                    text.string = String(decoding: data, as: UTF8.self)
                }
                panel.accessoryView = preview
                if panel.runModal() == .OK, let url = panel.url { try data.write(to: url, options: .atomic) }
            } catch { self.error = error.localizedDescription }
            busy = false
        }
    }
    func remove() {
        guard !busy else { return }; busy = true
        Task {
            do {
                try? DoHTrust.rememberCurrent()
                NSApp.activate(ignoringOtherApps: true)
                try DoHTrust.removeAll()
                _ = try await Task.detached { try Bridge.execute(["uninstall-service"]) }.value
                dohTrusted = false; dohNotice = nil
                acknowledgeFirefoxRestart()
            }
            catch { self.error = error.localizedDescription }
            busy = false; await refresh()
        }
    }
    func authorizeDoH() {
        guard installed && !busy else { return }; busy = true
        let wasTrusted = DoHTrust.trusted()
        NSApp.activate(ignoringOtherApps: true)
        do {
            try DoHTrust.authorize(); dohTrusted = true; dohNotice = nil
            if !wasTrusted {
                dohRestartPending = true
                UserDefaults.standard.set(true, forKey: "DoHFirefoxRestartPending")
            }
        }
        catch { dohTrusted = false; dohNotice = error.localizedDescription }
        busy = false
    }
    func acknowledgeFirefoxRestart() {
        // An acknowledgement, not a claim that we inspected the browser.
        dohRestartPending = false
        UserDefaults.standard.removeObject(forKey: "DoHFirefoxRestartPending")
    }
    func testDoH() {
        guard active && !busy else { return }
        busy = true; dohTestResult = L("Vérification du DoH local…")
        let name = testName
        Task {
            do {
                let data = try await Task.detached {
                    try Bridge.execute(["doh-test", "--port", "8443", "--name", name,
                                        "--ca-file", DoHTrust.tls.appendingPathComponent("ca.pem").path])
                }.value
                let result = try JSONDecoder().decode([String: String].self, from: data)
                dohTestResult = AppLanguage.serviceMessage(result["output"] ?? L("Réponse reçue.")) + "\n" + L("Ce test vérifie le moteur DoH ; Firefox doit aussi accepter le certificat local.")
            } catch { dohTestResult = L("Le test DoH a échoué : %@", error.localizedDescription) }
            busy = false
        }
    }
    func copy(_ text: String) { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(text, forType: .string) }
    func refreshFilters() {
        guard controlReady && !busy && !filterInfo.updating else { return }; busy = true; filterError = nil
        Task {
            do { _ = try await Task.detached { try Bridge.execute(["refresh-filters", "--system"]) }.value }
            catch { filterError = error.localizedDescription }
            busy = false; await refresh()
        }
    }
    func checkFilter(_ domain: String) {
        guard controlReady && !busy else { return }; busy = true; filterError = nil; filterDecision = nil
        Task {
            do { filterDecision = try await Task.detached { try JSONDecoder().decode(DNSFilterDecision.self, from: Bridge.execute(["check-filter", "--system", "--name", domain])) }.value }
            catch { filterError = error.localizedDescription }
            busy = false
        }
    }
    func allowDomain(_ name: String) {
        let name = PrivateDomainInput.host(name)
        guard !prefs.filtering.allow.contains(name) else { return }
        var p = prefs; p.filtering.allow.append(name)
        save(p, failure: { self.filterError = $0 }, completion: { ok in if ok { Task { self.checkFilter(name) } } })
    }
    func blockDomain(_ name: String) {
        let clean = PrivateDomainInput.host(name)
        let rule = "||\(clean)^"
        guard !clean.isEmpty, !prefs.filtering.block.contains(rule), prefs.filtering.block.count < 512 else { return }
        var p = prefs; p.filtering.block.append(rule); p.filtering.enabled = true
        save(p, failure: { self.filterError = $0 })
    }
    func pauseFilters(seconds: UInt64) {
        guard controlReady && !busy else { return }; busy = true; filterError = nil
        Task {
            do { _ = try await Task.detached { try Bridge.execute(["pause-filters", "--system", "--seconds", String(seconds)]) }.value }
            catch { filterError = error.localizedDescription }
            busy = false; await refresh()
        }
    }
    func flushDomain(_ domain: String, thenTest: Bool = false) {
        let clean = PrivateDomainInput.host(domain)
        guard controlReady && active && !busy && !clean.isEmpty else { return }
        busy = true; error = nil
        Task {
            do { _ = try await Task.detached { try Bridge.execute(["flush-domain", "--system", "--name", clean]) }.value }
            catch { self.error = error.localizedDescription }
            busy = false
            if thenTest {
                testName = clean
                test()
            }
        }
    }
    func addDnssecException(_ domain: String, seconds: UInt64) {
        let clean = PrivateDomainInput.host(domain)
        guard controlReady && active && !busy && !clean.isEmpty else { return }
        busy = true; error = nil
        Task {
            do { _ = try await Task.detached { try Bridge.execute(["add-dnssec-exception", "--system", "--name", clean, "--seconds", String(seconds)]) }.value }
            catch { self.error = error.localizedDescription }
            busy = false; await refresh()
        }
    }
    func removeDnssecException(_ domain: String) {
        let clean = PrivateDomainInput.host(domain)
        guard controlReady && !busy && !clean.isEmpty else { return }
        busy = true; error = nil
        Task {
            do { _ = try await Task.detached { try Bridge.execute(["remove-dnssec-exception", "--system", "--name", clean]) }.value }
            catch { self.error = error.localizedDescription }
            busy = false; await refresh()
        }
    }
    func clearActivity() {
        guard controlReady && !busy else { return }; busy = true
        Task {
            _ = try? await Task.detached { try Bridge.execute(["clear-activity", "--system"]) }.value
            busy = false; await refresh()
        }
    }
    func setAutoCheckUpdates(_ enabled: Bool) {
        autoCheckUpdates = enabled
        UserDefaults.standard.set(enabled, forKey: "AutoCheckUpdates")
    }
    func checkUpdates(silent: Bool = false) {
        guard !updateChecking else { return }
        updateChecking = true
        if !silent { updateError = nil }
        Task {
            do {
                updateInfo = try await SignedUpdateChecker.check()
                updateError = nil
            } catch {
                if !silent { updateError = L("Impossible de vérifier les mises à jour pour le moment.") }
            }
            updateChecking = false
        }
    }
}

private struct MenuBarWindowReader: NSViewRepresentable {
    var onWindowChange: (NSWindow?) -> Void
    final class View: NSView {
        var onWindowChange: (NSWindow?) -> Void = { _ in }
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            onWindowChange(window)
        }
    }
    func makeNSView(context: Context) -> View {
        let view = View()
        view.onWindowChange = onWindowChange
        return view
    }
    func updateNSView(_ view: View, context: Context) {
        view.onWindowChange = onWindowChange
    }
}

struct Popover: View {
    @ObservedObject var model: Model
    @Environment(\.colorScheme) private var scheme
    private var blue: Color { KorbenBrand.readableBlue(scheme) }
    private var stateColor: Color {
        if model.powerAction != nil { return blue }
        if model.refreshError != nil { return scheme == .dark ? .orange : Color(red: 0.65, green: 0.31, blue: 0.01) }
        if model.recursionChecking || model.automaticStarting { return blue }
        if model.deadLocal || model.recursionDegraded || model.activationFailed { return .red }
        if model.checkLimited || model.checkUnconfirmed || model.recursionPartial || model.networkUnavailable || model.fallbackNeedsAttention || model.resolutionKind == .carrier { return scheme == .dark ? .orange : Color(red: 0.65, green: 0.31, blue: 0.01) }
        return model.active ? blue : .secondary
    }
    private var stateTitle: String {
        if let action = model.powerAction { return action.title }
        if model.refreshError != nil { return L("État à confirmer") }
        if model.deadLocal { return L("DNS local indisponible") }
        if model.automaticStarting { return PowerAction.starting.title }
        if model.fallbackNeedsAttention { return L("DNS chiffré en attente") }
        if model.chosenDNSPending { return L("Connexion au DNS chiffré…") }
        if model.resolutionKind == .carrier { return L("DNS de l’opérateur utilisé") }
        if model.networkUnavailable { return L("En attente du réseau") }
        if model.authorityAccessFailure == "AUTHORITATIVE_DNS_REFUSED" { return L("Accès DNS refusé") }
        if model.authorityAccessFailure == "AUTHORITATIVE_DNS_UNREACHABLE" { return L("Autorités DNS inaccessibles") }
        if model.recursionDegraded { return L("Résolution perturbée") }
        if model.checkLimited { return L("Contrôle limité") }
        if model.checkUnconfirmed { return L("État à confirmer") }
        // A failing path is told before the delegated one; the badge keeps naming it.
        if case .delegated(let name)? = model.resolutionKind { return L("Via %@", ResolutionKind.shortened(name)) }
        if model.recursionPartial { return L("Vérification partielle") }
        if model.recursionChecking { return L("Vérification de la résolution…") }
        if case .relayed(let name)? = model.resolutionKind { return name }
        if model.needsUpgrade { return L("Mise à jour requise") }
        if model.activationFailed && !model.active { return L("Activation à réessayer") }
        if model.active { return L("DNS activé") }
        return model.requestedOn ? L("En attente du service") : L("DNS désactivé")
    }
    @ViewBuilder private var resolutionBadge: some View {
        switch model.badgeKind {
        case .sovereign?:
            badge(L("Résolution souveraine"), "checkmark.shield.fill", blue)
        case .relayed(let name)?:
            badge(name, "lock.shield", blue)
        case .delegated(let name)?:
            badge(L("Résolution déléguée à %@", name), "lock.shield", KorbenBrand.orange)
        case .carrier?:
            VStack(spacing: 8) {
                badge(L("Résolution par votre opérateur"), "exclamationmark.shield", KorbenBrand.orange)
                if model.prefs.encrypted_fallback == nil {
                    Button(L("Choisir un DNS tiers chiffré…")) { model.settingsPage = .general; model.showSettings() }
                        .buttonStyle(.borderless).font(.caption)
                }
            }
        case nil:
            EmptyView()
        }
    }
    private func badge(_ text: String, _ icon: String, _ color: Color) -> some View {
        Label(text, systemImage: icon).font(.system(size: 11, weight: .semibold)).foregroundStyle(color)
            .lineLimit(1)
            .padding(.horizontal, 10).padding(.vertical, 5)
            .background(color.opacity(0.12), in: Capsule())
            .accessibilityElement(children: .combine)
    }
    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                if let mascot = KorbenBrand.mascot {
                    Image(nsImage: mascot).resizable().interpolation(.high).scaledToFit().frame(width: 56, height: 56).accessibilityHidden(true)
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text("KORBEN DNS").font(.system(size: 18, weight: .black)).tracking(1)
                    Text(L("Votre DNS. Vos règles.")).font(.system(size: 12)).foregroundStyle(.secondary)
                }
                Spacer()
                Button { model.showSettings() } label: {
                    Image(systemName: "gearshape").font(.system(size: 18, weight: .medium))
                        .foregroundStyle(blue).frame(width: 36, height: 36)
                        .background(KorbenBrand.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 11))
                }.buttonStyle(.plain).help(L("Réglages")).accessibilityLabel(L("Ouvrir les réglages"))
            }.padding(.bottom, 18)

            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 6) {
                            Circle().fill(stateColor).frame(width: 8, height: 8)
                            Text(L("Moteur local")).font(.system(size: 11, weight: .medium)).foregroundStyle(.secondary)
                        }
                        Text(stateTitle).font(.system(size: 19, weight: .bold, design: .rounded)).fixedSize(horizontal: false, vertical: true)
                    }.accessibilityElement(children: .combine)
                    Spacer(minLength: 0)
                    KorbenPowerSwitch(model: model)
                }
                Text(model.powerAction?.detail ?? model.connectionDetail)
                    .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                resolutionBadge
                if !model.dnssecExceptions.isEmpty {
                    Button { model.settingsPage = .activity; model.showSettings() } label: {
                        Label(L("%@ exception(s) DNSSEC active(s)", String(model.dnssecExceptions.count)), systemImage: "exclamationmark.shield.fill")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(.red)
                    }.buttonStyle(.plain)
                }
            }.frame(maxWidth: .infinity, alignment: .leading).padding(15)
                .background(stateColor.opacity(scheme == .dark ? 0.13 : 0.065), in: RoundedRectangle(cornerRadius: 16))
                .padding(.bottom, 12)

            if let upd = model.updateInfo, upd.available {
                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(L("Version %@ disponible", upd.latest_version)).font(.system(size: 12, weight: .semibold))
                        Text(L("Signature vérifiée · dns.korben.info")).font(.system(size: 10)).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(L("Voir")) { model.settingsPage = .advanced; model.showSettings() }.controlSize(.small)
                }.padding(10)
                    .background(KorbenBrand.blue.opacity(0.11), in: RoundedRectangle(cornerRadius: 12))
                    .padding(.bottom, 10)
            }
            if model.filtersPausedMinutes > 0 {
                HStack(spacing: 8) {
                    Text(L("Filtres en pause · %@ min", String(model.filtersPausedMinutes)))
                        .font(.system(size: 12, weight: .semibold)).foregroundStyle(KorbenBrand.orange)
                    Spacer()
                    Button(L("Reprendre")) { model.pauseFilters(seconds: 0) }.controlSize(.small).disabled(model.busy)
                }.padding(10)
                    .background(KorbenBrand.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 12))
                    .padding(.bottom, 10)
            }

            dnsCard
            if model.refreshError == nil && model.active && model.route?.local_default != true && model.resolutionKind != .carrier {
                VStack(spacing: 8) {
                    Label(model.routeNotice, systemImage: model.route?.default_servers.isEmpty == false ? "exclamationmark.triangle.fill" : "info.circle")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    if model.routeNeedsRepair {
                        Button { model.repairSystemDNS() } label: {
                            HStack(spacing: 6) {
                                if model.repairingDNS { ProgressView().controlSize(.mini) }
                                Text(L("Utiliser KORBEN DNS pour ce Mac"))
                            }
                        }.disabled(model.busy)
                    }
                }.padding(.top, 12)
            }
            if model.powerAction == nil, model.status?.phase == "error", let message = model.status?.message {
                Label(AppLanguage.serviceMessage(message), systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(.top, 12)
            }
            if model.deadLocal {
                VStack(alignment: .leading, spacing: 6) {
                    Text(L("KORBEN DNS ne répond plus et le Mac lui envoie encore ses requêtes DNS.")).font(.caption).foregroundStyle(.secondary)
                    Text(L("Réactivez le DNS ou modifiez manuellement les DNS dans les réglages réseau de macOS.")).font(.caption).foregroundStyle(.secondary)
                }.padding(.top, 12)
            }
            if let error = model.displayedError, model.refreshError == nil || model.error != nil {
                Text(error).font(.caption).foregroundStyle(.red).textSelection(.enabled).lineLimit(5).fixedSize(horizontal: false, vertical: true).padding(.top, 12)
            }
            if model.testResult != nil || model.connectionTestRunning {
                VStack(alignment: .leading, spacing: 5) {
                    if model.testResult != nil { Text(model.connectionTestHeading).font(.caption2).foregroundStyle(.secondary) }
                    HStack(spacing: 6) {
                        if model.connectionTestRunning { ProgressView().controlSize(.mini) }
                        Text(model.connectionTestPreview).font(.caption).textSelection(.enabled).lineLimit(3)
                    }
                    if model.testResult != nil {
                        Button(L("Voir le résultat détaillé")) { model.settingsPage = .activity; model.showSettings() }
                            .buttonStyle(.plain).font(.caption).foregroundStyle(blue)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading).padding(.top, 12)
            }
            HStack {
                Button { model.test() } label: {
                    Label(L("Tester la connexion"), systemImage: "checkmark.shield").font(.system(size: 12, weight: .semibold))
                        .padding(.horizontal, 12).padding(.vertical, 10)
                        .background(KorbenBrand.blue.opacity(0.09), in: RoundedRectangle(cornerRadius: 10))
                }.buttonStyle(.plain).foregroundStyle(blue).disabled(!model.active || model.busy || model.refreshError != nil)
                Spacer()
                Button(L("Quitter")) { NSApp.terminate(nil) }.buttonStyle(.borderless).disabled(model.busy)
                    .help(L("Quitter arrête le DNS et rend au Mac les DNS du réseau."))
            }.font(.caption).padding(.top, 16)
            Divider().padding(.top, 12)
            HStack(spacing: 4) {
                Text(L("Fait avec ❤️ par")).foregroundStyle(.secondary)
                Button("Korben") { NSWorkspace.shared.open(KorbenBrand.siteURL) }
                    .buttonStyle(.plain).foregroundStyle(blue).fontWeight(.semibold)
                Text("·").foregroundStyle(.secondary)
                Button(L("Soutenez-moi")) { NSWorkspace.shared.open(KorbenBrand.patreonURL) }
                    .buttonStyle(.plain).foregroundStyle(KorbenBrand.orange).fontWeight(.semibold)
            }.font(.system(size: 11)).padding(.top, 10)
        }.padding(22).frame(width: 360)
            .background(MenuBarWindowReader { model.menuBarWindow = $0 }.frame(width: 0, height: 0).accessibilityHidden(true))
            .background(scheme == .dark ? Color(nsColor: .windowBackgroundColor) : Color(red: 0.99, green: 0.99, blue: 0.985))
            .tint(KorbenBrand.blue)
    }

    private func shortcut(_ page: SettingsPage, title: String, value: String) -> some View {
        Button { model.settingsPage = page; model.showSettings() } label: {
            HStack(spacing: 8) {
                Image(systemName: page == .general ? "network" : page.icon).foregroundStyle(blue).frame(width: 20)
                Text(title)
                Spacer(minLength: 4)
                Text(value).fontWeight(.medium).foregroundStyle(.secondary)
                Image(systemName: "chevron.right").font(.caption2).foregroundStyle(.secondary)
            }.frame(minHeight: 23).contentShape(Rectangle())
        }.buttonStyle(.plain).accessibilityLabel(title).accessibilityValue(value)
    }
    private var dnsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            shortcut(.general, title: L("DNS système"), value: model.systemDNSSummary)
            Divider()
            shortcut(.filters, title: L("Filtres"), value: model.filterSummary)
            if model.active && model.prefs.filtering.enabled && model.filtersPausedMinutes == 0 {
                HStack(spacing: 6) {
                    Image(systemName: "pause.circle").font(.system(size: 12)).foregroundStyle(.secondary)
                    Text(L("Pause filtres")).font(.system(size: 11, weight: .medium)).foregroundStyle(.secondary)
                    Spacer(minLength: 4)
                    Button(L("5 min")) { model.pauseFilters(seconds: 300) }
                        .buttonStyle(.bordered).controlSize(.mini).disabled(model.busy)
                    Button(L("15 min")) { model.pauseFilters(seconds: 900) }
                        .buttonStyle(.bordered).controlSize(.mini).disabled(model.busy)
                    Button(L("1 h")) { model.pauseFilters(seconds: 3600) }
                        .buttonStyle(.bordered).controlSize(.mini).disabled(model.busy)
                }
            }
            Divider()
            HStack(spacing: 10) {
                Image(systemName: "desktopcomputer").font(.system(size: 18)).foregroundStyle(blue)
                VStack(alignment: .leading, spacing: 3) {
                    Text(L("DNS local de l’app")).font(.system(size: 11)).foregroundStyle(.secondary)
                    Text("127.0.0.1 · ::1").font(.system(size: 13, weight: .semibold, design: .monospaced))
                }
                Spacer()
                Button { model.copy("127.0.0.1") } label: { Image(systemName: "doc.on.doc").frame(width: 30, height: 32) }
                    .buttonStyle(.plain).foregroundStyle(blue).help(L("Copier 127.0.0.1")).accessibilityLabel(L("Copier l’adresse DNS 127.0.0.1"))
            }
            Divider()
            Toggle(isOn: Binding(get: { model.prefs.share_lan }, set: { var value = model.prefs; value.share_lan = $0; model.save(value) })) {
                Text(L("Partager sur le réseau local")).frame(maxWidth: .infinity, alignment: .leading)
            }
                .toggleStyle(.switch).controlSize(.small).disabled(!model.canEditPreferences || model.busy)
            if model.prefs.share_lan && model.canEditPreferences && model.active {
                if model.lan.isEmpty { Text(L("Aucune adresse de réseau privé compatible.")).font(.caption).foregroundStyle(.secondary) }
                ForEach(model.lan, id: \.address) { address in
                    HStack {
                        Text(address.interface).foregroundStyle(.secondary); Spacer()
                        Button(address.address) { model.copy(address.address) }.buttonStyle(.borderless)
                    }
                }
                if !model.lan.isEmpty {
                    Text(L("À utiliser comme DNS sur vos autres appareils. Accès limité aux sous-réseaux privés détectés.")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
        }.font(.system(size: 12)).padding(14)
            .background(KorbenBrand.blue.opacity(scheme == .dark ? 0.12 : 0.055), in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).strokeBorder(KorbenBrand.blue.opacity(0.09)))
    }
}


@MainActor final class LaunchDelegate: NSObject, NSApplicationDelegate {
    static weak var applicationModel: Model?
    static var isDiagnostic: Bool {
        CommandLine.arguments.contains(where: { ["--localization-check", "--appearance-check", "--startup-receipt", "--settings-check", "--update-check"].contains($0) })
    }
    private var terminationPending = false
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if Self.isDiagnostic { return .terminateNow }
        guard !terminationPending else { return .terminateLater }
        guard let model = Self.applicationModel else { return .terminateNow }
        terminationPending = true
        Task {
            let stopped = await model.prepareToQuit()
            terminationPending = false
            sender.reply(toApplicationShouldTerminate: stopped)
        }
        return .terminateLater
    }
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(didWake), name: NSWorkspace.didWakeNotification, object: nil)
        // Release smoke test: only an explicitly supplied path receives a
        // startup receipt. No DNS setting or service is changed by this test.
        let args = CommandLine.arguments
        if let index = args.firstIndex(of: "--localization-check"), args.indices.contains(index + 1) {
            let result: [String: Any] = [
                "language": AppLanguage.code, "preferred_languages": Locale.preferredLanguages,
                "pages": SettingsPage.allCases.map(\.title),
                "connecting": PowerAction.starting.title,
                "copy_label": L("Copier %@", "127.0.0.1"),
                "service_error": AppLanguage.serviceMessage("Extension privée en double."),
                "public_extension_error": AppLanguage.serviceMessage(".com est une extension publique et ne peut pas être remplacée ici."),
                "nested_service_error": AppLanguage.serviceMessage("Composant en échec (exit status: 1) : {\"error\":\"Extension privée en double.\"}"),
                "language_cases": ["fr-FR", "fr-CA", "en-US", "de-DE", "ja-JP", "FR_ch"].map { AppLanguage.code(for: [$0]) },
                "empty_languages": AppLanguage.code(for: []),
                "pid": ProcessInfo.processInfo.processIdentifier, "version": Bridge.version,
                "app_path": Bundle.main.bundleURL.path
            ]
            try? JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
                .write(to: URL(fileURLWithPath: args[index + 1]), options: .atomic)
        }
        if let index = args.firstIndex(of: "--appearance-check"), args.indices.contains(index + 1) {
            let folder = URL(fileURLWithPath: args[index + 1], isDirectory: true)
            Task { @MainActor in await checkAppearance(at: folder) }
        }
        if let index = args.firstIndex(of: "--settings-check"), args.indices.contains(index + 1) {
            let url = URL(fileURLWithPath: args[index + 1])
            Task { @MainActor in await checkSettings(at: url) }
        }
        if let index = args.firstIndex(of: "--update-check"), args.indices.contains(index + 1) {
            let url = URL(fileURLWithPath: args[index + 1])
            Task {
                defer { DispatchQueue.main.async { NSApp.terminate(nil) } }
                do {
                    let result = try await SignedUpdateChecker.check()
                    // Also assert fail-closed tampering rejection in CryptoKit.
                    let tamperedRejected: Bool
                    do {
                        _ = try SignedUpdateChecker.verify(manifestData: Data("{\"version\":\"9.9.9\",\"url\":\"https://dns.korben.info/\"}".utf8), signatureData: Data(repeating: 0, count: 64), currentVersion: Bridge.version)
                        tamperedRejected = false
                    } catch {
                        tamperedRejected = true
                    }
                    let payload: [String: Any] = [
                        "ok": true,
                        "current_version": result.current_version,
                        "latest_version": result.latest_version,
                        "available": result.available,
                        "released_at": result.released_at,
                        "tampered_rejected": tamperedRejected
                    ]
                    let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
                    try data.write(to: url, options: .atomic)
                } catch {
                    let payload: [String: Any] = ["ok": false, "error": error.localizedDescription]
                    if let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]) {
                        try? data.write(to: url, options: .atomic)
                    }
                }
            }
        }
        guard let index = args.firstIndex(of: "--launch-check"), args.indices.contains(index + 1) else { return }
        let receipt: [String: Any] = [
            "version": Bridge.version,
            "pid": ProcessInfo.processInfo.processIdentifier,
            "app_path": Bundle.main.bundleURL.path,
            "executable_path": Bundle.main.executableURL?.path ?? "",
            "event": "applicationDidFinishLaunching",
            "macos": ProcessInfo.processInfo.operatingSystemVersionString
        ]
        do {
            let url = URL(fileURLWithPath: args[index + 1])
            let data = try JSONSerialization.data(withJSONObject: receipt, options: [.sortedKeys])
            try data.write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch { fputs("Impossible d’écrire le reçu de démarrage : \(error)\n", stderr) }
    }
    @objc private func didWake(_ notification: Notification) { Self.applicationModel?.resumed() }
    @MainActor private func checkSettings(at url: URL) async {
        // Start with the actual popover view in a floating panel: opening
        // settings alone would miss a panel left obscuring the settings.
        let model = Model(pollingEnabled: false)
        let panel = NSPanel(contentRect: NSRect(x: 60, y: 60, width: 360, height: 700),
                            styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        panel.isReleasedWhenClosed = false
        panel.level = .popUpMenu
        panel.contentViewController = NSHostingController(rootView: Popover(model: model))
        panel.orderFrontRegardless()
        try? await Task.sleep(for: .milliseconds(300))
        let panelVisible = panel.isVisible
        let panelCaptured = model.menuBarWindow === panel
        model.showSettings()
        try? await Task.sleep(for: .milliseconds(300))
        let identifier = NSUserInterfaceItemIdentifier("DNSPersonnel.Settings")
        guard let window = NSApp.windows.first(where: { $0.identifier == identifier }) else { return }
        let initial = window.isVisible
        let key = window.isKeyWindow
        let active = NSApp.isActive
        let panelClosed = !panel.isVisible
        panel.orderFrontRegardless()
        let panelReopened = panel.isVisible
        model.showSettings()
        let single = NSApp.windows.filter { $0.identifier == identifier }.count == 1
        let panelClosedAgain = !panel.isVisible
        window.close()
        let closed = !window.isVisible
        panel.orderFrontRegardless()
        model.settingsPage = .filters
        model.showSettings()
        let panelClosedForFilters = !panel.isVisible
        panel.orderFrontRegardless()
        model.settingsPage = .activity
        model.showSettings()
        let panelClosedForActivity = !panel.isVisible && model.settingsPage == .activity
        model.settingsPage = .filters
        model.showSettings()
        try? await Task.sleep(for: .milliseconds(300))
        let receipt: [String: Any] = [
            "version": Bridge.version, "pid": ProcessInfo.processInfo.processIdentifier,
            "app_path": Bundle.main.bundleURL.path,
            "settings_visible": initial, "settings_key": key, "app_active": active,
            "popover_visible_before_settings": panelVisible, "popover_window_captured": panelCaptured,
            "popover_closed_for_settings": panelClosed, "popover_reopened": panelReopened,
            "popover_closed_on_repeated_open": panelClosedAgain,
            "popover_closed_for_filters": panelClosedForFilters, "popover_closed_for_activity": panelClosedForActivity,
            "settings_can_become_key": window.canBecomeKey,
            "one_window_on_repeated_open": single, "settings_closed": closed,
            "settings_reopened": window.isVisible,
            "filters_selected": model.settingsPage == .filters,
            "doh_hidden": !SettingsPage.allCases.map(\.rawValue).contains("doh"),
            "same_window_reused": NSApp.windows.first(where: { $0.identifier == identifier }) === window,
            "title": window.title,
            "content_width": window.contentLayoutRect.width,
            "content_height": window.contentLayoutRect.height,
            "dock_icon_hidden": NSApp.activationPolicy() == .accessory,
            "macos": ProcessInfo.processInfo.operatingSystemVersionString
        ]
        do {
            let data = try JSONSerialization.data(withJSONObject: receipt, options: [.sortedKeys])
            try data.write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch { fputs("Impossible d’écrire le reçu des réglages : \(error)\n", stderr) }
        window.close()
    }
}

#if !POWER_CHECKS
@main struct DNSPersonnelApp: App {
    @NSApplicationDelegateAdaptor(LaunchDelegate.self) private var delegate
    @StateObject private var model = Model(pollingEnabled: !LaunchDelegate.isDiagnostic)
    init() {
        ProcessHardening.resetExceptionPorts()
    }
    var body: some Scene {
        MenuBarExtra("KORBEN DNS", systemImage: model.menuBarSymbol) { Popover(model: model).environment(\.locale, AppLanguage.locale) }.menuBarExtraStyle(.window)
    }
}
#endif
