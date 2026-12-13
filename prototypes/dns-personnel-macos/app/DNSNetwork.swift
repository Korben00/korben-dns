import Foundation
import SystemConfiguration
import Darwin

let base = URL(fileURLWithPath: "/Library/Application Support/DNSPersonnel/state", isDirectory: true)
let snapshot = base.appendingPathComponent("network-original.plist")
let serversKey = kSCPropNetDNSServerAddresses as String
let localServers = ["127.0.0.1", "::1"]

func normalize(_ servers: [String]?) -> [String]? {
    guard let servers else { return nil }
    let prior = servers.filter { !localServers.contains($0) }
    return prior.isEmpty ? nil : prior
}
func isLocalOnly(_ servers: [String]?) -> Bool {
    guard let servers, !servers.isEmpty else { return false }
    return Set(servers).isSubset(of: Set(localServers))
}
func containsLocalServer(_ servers: [String]?) -> Bool {
    guard let servers else { return false }
    return servers.contains { localServers.contains($0) }
}
func restored(_ current: [String: Any], _ record: [String: Any]) -> [String: Any]? {
    guard isLocalOnly(current[serversKey] as? [String]) else { return nil }
    var result = current
    if record["hadServers"] as? Bool == true { result[serversKey] = record["servers"] as? [String] ?? [] }
    else { result.removeValue(forKey: serversKey) }
    return result
}
func acquireLock(_ prefs: SCPreferences, attempts: Int = 10, delayMs: useconds_t = 150) -> Bool {
    for attempt in 0..<attempts {
        if SCPreferencesLock(prefs, false) {
            if attempt > 0 { SCPreferencesSynchronize(prefs) }
            return true
        }
        SCPreferencesSynchronize(prefs)
        if attempt + 1 < attempts { usleep(delayMs * 1000) }
    }
    return false
}
/// What an activation does with one network service. A value KORBEN DNS applied
/// and someone changed since (the user, an administrator, a VPN client) is
/// kept: launchd restarts, reboots and LAN reconfigurations never override it.
/// Only an explicit claim (user activation or repair) takes it over again.
/// Disable, Quit, uninstall, a paused opening and a network refusing direct DNS
/// restore the recorded values and drop the snapshot once no recorded service
/// still references localhost. A launchd stop in strict relay mode keeps
/// localhost and its snapshot so KeepAlive/PathState re-arms the local guard.
enum Step { case take, intact, keep }
func step(_ record: [String: Any]?, _ current: [String: Any], claim: Bool = false) -> Step {
    guard record != nil else { return .take }
    if Set(current[serversKey] as? [String] ?? []) == Set(localServers) { return .intact }
    return claim ? .take : .keep
}
func eligibleInterface(type: String, name: String) -> Bool {
    let physicalTypes = [kSCNetworkInterfaceTypeIEEE80211 as String, kSCNetworkInterfaceTypeEthernet as String, kSCNetworkInterfaceTypeBluetooth as String]
    return physicalTypes.contains(type) && name.hasPrefix("en") && name.count > 2 && name.dropFirst(2).allSatisfy { $0.isASCII && $0.isNumber }
}
func writeSnapshot(_ records: [String: Any]) throws {
    let data = try PropertyListSerialization.data(fromPropertyList: records, format: .binary, options: 0)
    try data.write(to: snapshot, options: .atomic)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: snapshot.path)
}
func run(_ action: String) throws -> [String: Any] {
    if action == "self-test" {
        precondition(normalize(localServers) == nil)
        precondition(normalize(["9.8.7.6"]) == ["9.8.7.6"])
        let original: [String: Any] = ["hadServers": true, "servers": ["9.8.7.6"]]
        let restoredDNS = restored([serversKey: localServers, "SearchDomains": ["private.example"]], original)!
        precondition(restoredDNS[serversKey] as? [String] == ["9.8.7.6"])
        precondition(restoredDNS["SearchDomains"] as? [String] == ["private.example"])
        precondition(restored([serversKey: ["8.7.6.5"]], original) == nil)
        precondition(!containsLocalServer(["8.7.6.5"]))
        precondition(restored([serversKey: ["127.0.0.1"]], original)?[serversKey] as? [String] == ["9.8.7.6"])
        precondition(restored([serversKey: ["::1"]], original)?[serversKey] as? [String] == ["9.8.7.6"])
        precondition(restored([serversKey: ["127.0.0.1", "8.7.6.5"]], original) == nil)
        precondition(containsLocalServer(["127.0.0.1", "8.7.6.5"]))
        precondition(restored([serversKey: []], original) == nil)
        precondition(step(nil, [serversKey: ["9.8.7.6"]]) == .take)
        precondition(step(original, [serversKey: localServers]) == .intact)
        precondition(step(original, [serversKey: ["8.7.6.5"]]) == .keep)
        precondition(step(original, [serversKey: ["172.20.10.1"]], claim: true) == .take)
        precondition(step(original, [serversKey: localServers], claim: true) == .intact)
        precondition(step(original, [:]) == .keep)
        precondition(step(original, [:], claim: true) == .take)
        precondition(eligibleInterface(type: kSCNetworkInterfaceTypeIEEE80211 as String, name: "en0"))
        precondition(eligibleInterface(type: kSCNetworkInterfaceTypeEthernet as String, name: "en7"))
        precondition(eligibleInterface(type: kSCNetworkInterfaceTypeBluetooth as String, name: "en9"))
        precondition(!eligibleInterface(type: "VPN", name: "en0"))
        precondition(!eligibleInterface(type: kSCNetworkInterfaceTypeEthernet as String, name: "utun4"))
        precondition(!eligibleInterface(type: kSCNetworkInterfaceTypeEthernet as String, name: "en"))
        return ["passed": true, "checks": 24, "system_changed": false]
    }
    guard ["plan", "activate", "claim", "restore"].contains(action) else { throw NSError(domain: "DNSNetwork", code: 1) }
    if action != "plan" {
        guard geteuid() == 0 else { throw NSError(domain: "DNSNetwork", code: 2, userInfo: [NSLocalizedDescriptionKey: "Autorisation système requise."]) }
        let attributes = try FileManager.default.attributesOfItem(atPath: base.path)
        guard (attributes[.ownerAccountID] as? NSNumber)?.uint32Value == 0,
              (((attributes[.posixPermissions] as? NSNumber)?.intValue ?? 0) & 0o022) == 0,
              attributes[.type] as? FileAttributeType == .typeDirectory else {
            throw NSError(domain: "DNSNetwork", code: 3, userInfo: [NSLocalizedDescriptionKey: "Dossier système non protégé."])
        }
    }
    guard let prefs = SCPreferencesCreate(nil, "DNSPersonnel" as CFString, nil) else { throw NSError(domain: "DNSNetwork", code: 4) }
    let needsLock = action != "plan"
    guard !needsLock || acquireLock(prefs) else {
        throw NSError(domain: "DNSNetwork", code: 4, userInfo: [NSLocalizedDescriptionKey: "Les réglages réseau sont en cours de modification. Réessayez dans un instant."])
    }
    defer { if needsLock { SCPreferencesUnlock(prefs) } }
    let services = SCNetworkServiceCopyAll(prefs) as? [SCNetworkService] ?? []
    var records: [String: Any] = [:]
    var remaining: [String: Any] = [:]
    if action != "plan", FileManager.default.fileExists(atPath: snapshot.path), let loaded = try PropertyListSerialization.propertyList(from: Data(contentsOf: snapshot), format: nil) as? [String: Any] { records = loaded }
    var changed = 0; var skipped = 0; var eligible = 0
    var interfaces: [[String: Any]] = []
    for service in services {
        guard let serviceID = SCNetworkServiceGetServiceID(service) else { continue }
        let id = serviceID as String
        guard let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) else { continue }
        let current = SCNetworkProtocolGetConfiguration(proto) as? [String: Any] ?? [:]
        if action == "restore" {
            guard let record = records[id] as? [String: Any] else { continue }
            if let value = restored(current, record) {
                guard SCNetworkProtocolSetConfiguration(proto, value.isEmpty ? nil : value as CFDictionary) else { throw NSError(domain: "DNSNetwork", code: 5) }
                changed += 1
            } else {
                skipped += 1
                if containsLocalServer(current[serversKey] as? [String]) {
                    remaining[id] = record
                }
            }
            continue
        }
        guard SCNetworkServiceGetEnabled(service), let interface = SCNetworkServiceGetInterface(service), let type = SCNetworkInterfaceGetInterfaceType(interface) else { continue }
        guard let bsdName = SCNetworkInterfaceGetBSDName(interface) else { continue }
        let physicalName = bsdName as String
        guard eligibleInterface(type: type as String, name: physicalName) else { continue }
        eligible += 1
        interfaces.append(["name": SCNetworkServiceGetName(service) as String? ?? physicalName, "interface": physicalName, "type": type as String, "configured_servers": current[serversKey] as? [String] ?? []])
        if action == "plan" { continue }
        switch step(records[id] as? [String: Any], current, claim: action == "claim") {
        case .intact: continue
        case .keep: skipped += 1; continue
        case .take: break
        }
        let before = normalize(current[serversKey] as? [String])
        records[id] = ["hadServers": before != nil, "servers": before ?? []]
        // Persist recovery data before changing the network preferences.
        try writeSnapshot(records)
        var value = current; value[serversKey] = localServers
        guard SCNetworkProtocolSetConfiguration(proto, value as CFDictionary) else { throw NSError(domain: "DNSNetwork", code: 6) }
        changed += 1
    }
    if action != "plan" {
        guard SCPreferencesCommitChanges(prefs), SCPreferencesApplyChanges(prefs) else {
            throw NSError(domain: "DNSNetwork", code: 7, userInfo: [NSLocalizedDescriptionKey: "Les modifications DNS n’ont pas été appliquées."])
        }
        if action == "restore", FileManager.default.fileExists(atPath: snapshot.path) {
            if skipped == 0 || remaining.isEmpty {
                try FileManager.default.removeItem(at: snapshot)
            } else {
                try writeSnapshot(remaining)
            }
        }
    }
    return ["action": action, "changed": changed, "skipped_user_changes": skipped, "eligible_interfaces": eligible, "interfaces": interfaces, "system_changed": action != "plan" && changed > 0]
}
do {
    let result = try run(CommandLine.arguments.dropFirst().first ?? "plan")
    let data = try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys])
    print(String(decoding: data, as: UTF8.self))
} catch {
    fputs("DNS réseau : \(error.localizedDescription)\n", stderr)
    exit(1)
}
