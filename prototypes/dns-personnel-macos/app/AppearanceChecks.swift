import AppKit
import SwiftUI

// Render our own views with laboratory state. Never operate another app or
// start a resolver. Invoked only by the explicit --appearance-check argument.
@MainActor func checkAppearance(at folder: URL) async {
    do {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        var receipts: [[String: Any]] = []
        for name in ["inactive-light", "active-light", "pending-light", "active-dark", "lan-light", "error-light", "external-dns-light", "healthy-external-dns-light", "checking-dns-light", "no-dns-light", "recursive-degraded-light", "poll-timeout-light", "authority-refused-light", "authority-unreachable-light", "delegated-dns-light", "carrier-dns-light"] {
            let model = Model(pollingEnabled: false)
            let running = name.hasPrefix("active") || name == "lan-light" || name.contains("dns-light") || name == "recursive-degraded-light" || name == "poll-timeout-light" || name.hasPrefix("authority-")
            model.installed = true; model.prefs.enabled = running
            model.status = ResolverStatus(running: running, phase: running ? "recursive_local_root" : "paused", message: "Aperçu", root: nil, last_refresh_error: nil, queries: 0, cache_hits: 0, doh_queries: 0, certificate_warning: nil)
            model.route = DNSRoute(local_default: running, tailscale_override: false, default_servers: running ? ["127.0.0.1", "::1"] : [], message: "Aperçu")
            // A confirmed healthy path is what lets the sovereign badge show, but only
            // while macOS sends its DNS to the engine: the external route below shows none.
            if name.hasPrefix("active") || name == "lan-light" || name == "healthy-external-dns-light" { model.status?.health = RecursiveHealth(state: "healthy", checked_at: Date().timeIntervalSince1970) }
            if name == "recursive-degraded-light" { model.status?.health = RecursiveHealth(state: "degraded") }
            if name.hasPrefix("authority-") {
                model.status?.health = RecursiveHealth(state: "degraded", upstream_attempt_reason: "CHECKING_AUTHORITY_TRANSPORTS", network_failure: name == "authority-refused-light" ? "AUTHORITATIVE_DNS_REFUSED" : "AUTHORITATIVE_DNS_UNREACHABLE")
            }
            if name == "poll-timeout-light" { model.refreshError = L("Le service DNS est occupé ou ne répond pas encore. Nouvelle vérification automatique…") }
            if name == "external-dns-light" || name == "healthy-external-dns-light" { model.route = DNSRoute(local_default: false, tailscale_override: false, default_servers: ["172.20.10.1"], message: "Aperçu") }
            if name == "delegated-dns-light" {
                model.status?.resolution_mode = "encrypted"; model.status?.fallback_label = "Quad9"
            }
            if name == "carrier-dns-light" {
                model.status?.resolution_mode = "network"; model.status?.network_dns_yielded = true
                model.route = DNSRoute(local_default: false, tailscale_override: false, default_servers: ["172.20.10.1"], message: "Aperçu")
            }
            if name == "checking-dns-light" { model.route = nil }
            if name == "no-dns-light" { model.route = DNSRoute(local_default: false, tailscale_override: false, default_servers: [], message: "Aperçu") }
            if name == "lan-light" {
                model.prefs.share_lan = true
                model.lan = [LAN(interface: "en0", address: "192.168.1.20", network: "192.168.1.0/24")]
            }
            if name == "pending-light" {
                model.power(execute: { _ in
                    Thread.sleep(forTimeInterval: 4)
                    throw NSError(domain: "AppearanceFixture", code: 1)
                })
            }
            if name == "error-light" {
                model.power(execute: { _ in throw NSError(domain: "AppearanceFixture", code: 1, userInfo: [NSLocalizedDescriptionKey: L("Le service ne répond pas pour le moment.")]) })
                try? await Task.sleep(for: .milliseconds(80))
            }
            let dark = name.hasSuffix("dark")
            let controller = NSHostingController(rootView: Popover(model: model).environment(\.colorScheme, dark ? .dark : .light))
            let view = controller.view
            let size = view.fittingSize
            let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.borderless], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
            window.contentViewController = controller
            window.setContentSize(size)
            window.orderFrontRegardless()
            try await Task.sleep(for: .milliseconds(250))
            view.layoutSubtreeIfNeeded()
            guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { throw NSError(domain: "Appearance", code: 1) }
            view.cacheDisplay(in: view.bounds, to: bitmap)
            guard let png = bitmap.representation(using: .png, properties: [:]) else { throw NSError(domain: "Appearance", code: 2) }
            try png.write(to: folder.appendingPathComponent(name + ".png"), options: .atomic)
            receipts.append(["name": name, "width": view.bounds.width, "height": view.bounds.height,
                             "active": model.active, "pending": model.powerAction != nil,
                             "network_failure": model.status?.health?.network_failure ?? "", "connection_detail": model.connectionDetail,
                             "resolution": describeResolution(model.resolutionKind), "badge": describeResolution(model.badgeKind), "menu_bar_symbol": model.menuBarSymbol,
                             "mascot_loaded": KorbenBrand.mascot != nil])
            window.close()
        }
        var settings: [[String: Any]] = []
        for page in SettingsPage.allCases {
            let model = settingsFixture()
            model.settingsPage = page
            settings.append(try await captureSettings(SettingsView(model: model), name: "settings-\(page.rawValue)-light", folder: folder))
        }
        // Google selected: the page shows its EDNS Client Subnet warning.
        let dark = settingsFixture(); dark.settingsPage = .general
        dark.prefs.encrypted_fallback = dark.fallbackPresets.first { $0.client_subnet }
        settings.append(try await captureSettings(SettingsView(model: dark), name: "settings-general-dark", folder: folder, dark: true))
        let empty = settingsFixture(); empty.settingsPage = .domains; empty.prefs.zones = []
        settings.append(try await captureSettings(SettingsView(model: empty), name: "settings-domains-empty", folder: folder))
        settings.append(try await captureSettings(ZoneEditor(model: settingsFixture()), name: "settings-zone-editor", folder: folder, size: nil))
        settings.append(try await captureSettings(RecordEditor(model: settingsFixture(), suffix: "atelier"), name: "settings-record-editor", folder: folder, size: nil))
        settings.append(try await captureSettings(ZoneEditor(model: settingsFixture(), initialName: ".ATELIER"), name: "settings-duplicate-zone-editor", folder: folder, size: nil))
        settings.append(try await captureSettings(RecordEditor(model: settingsFixture(), suffix: "atelier", initialName: "PHOTOS.", initialIP: "192.168.1.30"), name: "settings-duplicate-record-editor", folder: folder, size: nil))
        let result: [String: Any] = ["version": Bridge.version, "app_path": Bundle.main.bundleURL.path,
                                   "pid": ProcessInfo.processInfo.processIdentifier, "previews": receipts, "language": AppLanguage.code,
                                   "settings_previews": settings,
                                   "scope": "Native rendering of owned views with fixture state; no live DNS or certificate operations."]
        try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
            .write(to: folder.appendingPathComponent("appearance.json"), options: .atomic)
    } catch { fputs("Impossible de produire les aperçus : \(error)\n", stderr) }
}

private func describeResolution(_ kind: ResolutionKind?) -> String {
    switch kind {
    case .sovereign?: return "sovereign"
    case .relayed(let name)?: return "relay:" + name
    case .delegated(let name)?: return "delegated:" + name
    case .carrier?: return "carrier"
    case nil: return "none"
    }
}

@MainActor private func settingsFixture() -> Model {
    let model = Model(pollingEnabled: false)
    model.installed = true; model.prefs.enabled = true; model.prefs.share_lan = true
    model.dohTrusted = true
    model.fallbackPresets = [
        EncryptedUpstream(label: "Quad9", tls_name: "dns10.quad9.net", addresses: ["9.9.9.10", "149.112.112.10"], port: 853, country: "CH", client_subnet: false),
        EncryptedUpstream(label: "DNS4EU", tls_name: "unfiltered.joindns4.eu", addresses: ["86.54.11.100", "86.54.11.200"], port: 853, country: "EU", client_subnet: false),
        EncryptedUpstream(label: "Cloudflare", tls_name: "cloudflare-dns.com", addresses: ["1.1.1.1", "1.0.0.1"], port: 853, country: "US", client_subnet: false),
        EncryptedUpstream(label: "Google", tls_name: "dns.google", addresses: ["8.8.8.8", "8.8.4.4"], port: 853, country: "US", client_subnet: true),
    ]
    model.status = ResolverStatus(running: true, phase: "recursive_local_root", message: "Résolveur personnel actif · racine locale vérifiée", root: RootInfo(serial: 2026102500, expires_at: Date().timeIntervalSince1970 + 604800), last_refresh_error: nil, queries: 185, cache_hits: 132, doh_queries: 42, certificate_warning: nil)
    model.route = DNSRoute(local_default: true, tailscale_override: false, default_servers: ["127.0.0.1", "::1"], message: "DNS local configuré")
    model.lan = [LAN(interface: "en0", address: "192.168.1.20", network: "192.168.1.0/24")]
    model.prefs.zones = [PrivateZone(suffix: "atelier", records: [PrivateRecord(host: "photos", ip: "192.168.1.30"), PrivateRecord(host: "stockage", ip: "192.168.1.40")])]
    model.prefs.activity_until = UInt64(Date().timeIntervalSince1970) + 300
    model.activity = ["korben.info", "developer.apple.com", "photos.atelier", "www.mozilla.org", "stockage.atelier"].enumerated().map { index, domain in
        Resolution(at: Date().timeIntervalSince1970 - Double(index * 3), client: "127.0.0.1", domain: domain, kind: index == 1 ? "AAAA" : "A", result: "NOERROR", duration_ms: index == 1 ? 31.5 : 0.3, source: index == 1 ? "recursive" : "cache_or_local")
    }
    model.connectionCheck = ConnectionCheck(domain: "korben.info", outcome: .response("NOERROR"), systemUsesApp: true, firstMS: 42, repeatedMS: 0)
    model.testResult = L("Le moteur local répond pour %@.", "korben.info") + "\n" + L("Confirmé : la résolution système de macOS passe par KORBEN DNS pour le nom de contrôle.")
    return model
}

@MainActor private func captureSettings<Content: View>(_ content: Content, name: String, folder: URL, dark: Bool = false, size requested: NSSize? = NSSize(width: 900, height: 650)) async throws -> [String: Any] {
    let controller = NSHostingController(rootView: content.environment(\.locale, AppLanguage.locale).environment(\.colorScheme, dark ? .dark : .light).frame(width: requested?.width, height: requested?.height))
    let size = requested ?? controller.view.fittingSize
    let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.borderless], backing: .buffered, defer: false)
    window.isReleasedWhenClosed = false
    window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
    window.contentViewController = controller; window.setContentSize(size); window.orderFrontRegardless()
    try await Task.sleep(for: .milliseconds(220))
    let view = controller.view; view.layoutSubtreeIfNeeded()
    guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { throw NSError(domain: "SettingsAppearance", code: 1) }
    view.cacheDisplay(in: view.bounds, to: bitmap)
    guard let png = bitmap.representation(using: .png, properties: [:]) else { throw NSError(domain: "SettingsAppearance", code: 2) }
    try png.write(to: folder.appendingPathComponent(name + ".png"), options: .atomic)
    let receipt: [String: Any] = ["name": name, "width": view.bounds.width, "height": view.bounds.height, "dark": dark]
    window.close()
    return receipt
}
