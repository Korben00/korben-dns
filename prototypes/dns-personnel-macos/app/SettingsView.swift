import AppKit
import Darwin
import SwiftUI
import ServiceManagement

// Use the stable property wrapper rather than the SDK 27 State macro, whose
// compiler plugin is not shipped with the command-line developer tools.
typealias LocalViewState<Value> = SwiftUI.State<Value>

enum SettingsPage: String, CaseIterable, Identifiable {
    case general, domains, filters, activity, advanced, support
    var id: String { rawValue }
    var title: String {
        switch self {
        case .general: return L("Général")
        case .domains: return L("Domaines privés")
        case .filters: return L("Filtres")
        case .activity: return L("Activité")
        case .advanced: return L("À propos et aide")
        case .support: return L("Soutenir")
        }
    }
    var icon: String {
        switch self {
        case .general: return "switch.2"
        case .domains: return "globe"
        case .filters: return "line.3.horizontal.decrease.circle"
        case .activity: return "waveform.path.ecg"
        case .advanced: return "slider.horizontal.3"
        case .support: return "heart.fill"
        }
    }
    var subtitle: String {
        switch self {
        case .general: return L("Le DNS de votre Mac et le partage avec vos appareils.")
        case .domains: return L("Des noms à vous pour les services de votre réseau.")
        case .filters: return L("Choisissez les domaines à bloquer et ceux à toujours autoriser.")
        case .activity: return L("Vérifiez la connexion et observez les réponses du moteur.")
        case .advanced: return L("La version de l’app et de l’aide en cas de problème.")
        case .support: return L("Un projet indépendant, gratuit et sans publicité.")
        }
    }
}

struct SettingsCard<Content: View>: View {
    let title: String
    let subtitle: String?
    let content: Content
    init(_ title: String, subtitle: String? = nil, @ViewBuilder content: () -> Content) {
        self.title = title; self.subtitle = subtitle; self.content = content()
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 15) {
            if !title.isEmpty {
                VStack(alignment: .leading, spacing: 5) {
                    Text(title).font(.system(size: 14, weight: .semibold))
                    if let subtitle { Text(subtitle).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
                }
            }
            content
        }.frame(maxWidth: .infinity, alignment: .leading).padding(20)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 15))
            .overlay(RoundedRectangle(cornerRadius: 15).strokeBorder(Color.secondary.opacity(0.1)))
    }
}

struct SettingsNote: View {
    let text: String
    var icon = "info.circle"
    var color: Color = .secondary
    var body: some View {
        Label { Text(text).fixedSize(horizontal: false, vertical: true) } icon: { Image(systemName: icon) }
            .font(.system(size: 12)).foregroundStyle(color)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct SettingsValueRow: View {
    let title: String
    let value: String
    var copy: (() -> Void)? = nil
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(title).foregroundStyle(.secondary)
            Spacer(minLength: 12)
            Text(verbatim: value).multilineTextAlignment(.trailing).textSelection(.enabled)
            if let copy {
                Button(action: copy) { Image(systemName: "doc.on.doc") }.buttonStyle(.plain)
                    .foregroundStyle(KorbenBrand.readableBlue(scheme)).help(L("Copier %@", value))
                    .accessibilityLabel(L("Copier %@", title))
            }
        }.font(.system(size: 12))
    }
}

struct SettingsToggle: View {
    let title: String
    let detail: String
    @Binding var isOn: Bool
    var body: some View {
        Toggle(isOn: $isOn) {
            VStack(alignment: .leading, spacing: 5) {
                Text(title).font(.system(size: 13, weight: .medium))
                Text(detail).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }.toggleStyle(.switch).controlSize(.small)
    }
}

private struct RecordTarget: Identifiable { let suffix: String; var id: String { suffix } }
private struct ActivityRow: Identifiable { let id: Int; let resolution: Resolution }

enum DNSFilterInput {
    static let adguardURL = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
    static func domain(_ value: String) -> String { PrivateDomainInput.host(value) }
    static func validDomain(_ value: String) -> Bool {
        let name = domain(value)
        var v4 = in_addr(); var v6 = in6_addr()
        return inet_pton(AF_INET, name, &v4) != 1 && inet_pton(AF_INET6, name, &v6) != 1 && name.utf8.count <= 220 && name.contains(".") && !["rpz-ip", "rpz-client-ip", "rpz-nsdname", "rpz-nsip"].contains(String(name.split(separator: ".").last ?? "")) && name.split(separator: ".", omittingEmptySubsequences: false).allSatisfy {
            !$0.isEmpty && $0.utf8.count <= 63 && !$0.hasPrefix("-") && !$0.hasSuffix("-") && $0.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
        }
    }
    static func blockRule(_ value: String) -> String? {
        let value = value.trimmingCharacters(in: .whitespacesAndNewlines)
        let name: String; let prefix: String; let suffix: String
        if value.hasPrefix("||") && value.hasSuffix("^") { name = String(value.dropFirst(2).dropLast()); prefix = "||"; suffix = "^" }
        else if value.hasPrefix("*.") { name = String(value.dropFirst(2)); prefix = "*."; suffix = "" }
        else if value.hasPrefix("|") && value.hasSuffix("|") { name = String(value.dropFirst().dropLast()); prefix = ""; suffix = "" }
        else { name = value; prefix = ""; suffix = "" }
        guard validDomain(name) else { return nil }
        return prefix + domain(name) + suffix
    }
    static func url(_ value: String) -> String? {
        let value = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard value.utf8.count <= 2048, value.utf8.allSatisfy({ $0 > 32 && $0 < 127 }), !value.contains("\\"),
              var c = URLComponents(string: value), c.scheme == "https", c.user == nil, c.password == nil,
              c.fragment == nil, c.port == nil || c.port == 443, let host = c.host, validDomain(host), !c.path.isEmpty else { return nil }
        c.host = host.lowercased(); c.port = nil
        return c.string
    }
}

struct DNSFiltersView: View {
    @ObservedObject var model: Model
    @LocalViewState private var addingList = false
    @LocalViewState private var exception = ""
    @LocalViewState private var blockRule = ""
    @LocalViewState private var testDomain = ""
    private var editable: Bool { model.canEditPreferences && !model.busy }
    private var duplicateRule: Bool { DNSFilterInput.blockRule(blockRule).map { model.prefs.filtering.block.contains($0) } ?? false }
    private var canBlock: Bool { editable && DNSFilterInput.blockRule(blockRule) != nil && !duplicateRule && model.prefs.filtering.block.count < 512 }
    private func addBlock() {
        guard canBlock, let rule = DNSFilterInput.blockRule(blockRule) else { return }
        var p = model.prefs; p.filtering.block.append(rule); p.filtering.enabled = true; model.filterDecision = nil
        let draft = blockRule
        model.save(p, failure: { model.filterError = $0 }, completion: { success in if success && blockRule == draft { blockRule = "" } })
    }
    private func change(_ edit: (inout DNSFilterSettings) -> Void) {
        var p = model.prefs; edit(&p.filtering); model.filterDecision = nil
        model.save(p, failure: { model.filterError = $0 })
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            SettingsCard(L("Blocage DNS")) {
                SettingsToggle(title: L("Activer les filtres"), detail: L("Les listes choisies bloquent des domaines pour ce Mac et les appareils qui utilisent son DNS."), isOn: Binding(get: { model.prefs.filtering.enabled }, set: { on in change { $0.enabled = on } })).disabled(!editable)
                if model.prefs.filtering.enabled && model.active {
                    Divider()
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(L("Pause temporaire")).font(.system(size: 13, weight: .medium))
                            Text(model.filtersPausedMinutes > 0
                                 ? L("Filtrage temporairement suspendu (%@ min restantes).", String(model.filtersPausedMinutes))
                                 : L("Suspend le filtrage sans vider le cache DNS, puis réactive automatiquement."))
                                .font(.system(size: 11)).foregroundStyle(model.filtersPausedMinutes > 0 ? KorbenBrand.orange : .secondary)
                        }
                        Spacer()
                        Button(L("5 min")) { model.pauseFilters(seconds: 300) }.controlSize(.small).disabled(!editable)
                        Button(L("15 min")) { model.pauseFilters(seconds: 900) }.controlSize(.small).disabled(!editable)
                        Button(L("1 heure")) { model.pauseFilters(seconds: 3600) }.controlSize(.small).disabled(!editable)
                        if model.filtersPausedMinutes > 0 {
                            Button(L("Reprendre")) { model.pauseFilters(seconds: 0) }.buttonStyle(.borderedProminent).controlSize(.small).disabled(!editable)
                        }
                    }
                }
                SettingsNote(text: L("Le DNS ne retire pas les éléments d’une page et ne bloque pas toutes les publicités. Les domaines privés restent accessibles."))
            }
            SettingsCard(L("Mes blocages"), subtitle: L("Bloquez un domaine sans ajouter de liste. Vos blocages sont prioritaires sur les listes ; Toujours autoriser reste prioritaire.")) {
                HStack {
                    TextField(L("Domaine ou règle à bloquer"), text: $blockRule).textFieldStyle(.roundedBorder).onSubmit { addBlock() }
                    Button(L("Bloquer")) { addBlock() }.disabled(!canBlock)
                }
                if duplicateRule { Text(L("Cette règle est déjà ajoutée.")).font(.caption).foregroundStyle(.secondary) }
                else if !blockRule.isEmpty && DNSFilterInput.blockRule(blockRule) == nil { SettingsNote(text: L("Utilisez un domaine, *.exemple.org ou ||exemple.org^. Les regex, autres jokers, URL et modificateurs ne sont pas pris en charge."), icon: "info.circle") }
                if model.prefs.filtering.block.count >= 512 { SettingsNote(text: L("512 blocages personnels au maximum.")) }
                Text(L("exemple.org : ce nom uniquement\n*.exemple.org : ses sous-domaines uniquement\n||exemple.org^ : le domaine et ses sous-domaines")).font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                ForEach(model.prefs.filtering.block, id: \.self) { rule in
                    HStack { Text(verbatim: rule).font(.system(size: 12, design: .monospaced)).textSelection(.enabled); Spacer(); Button(L("Retirer")) { change { $0.block.removeAll { $0 == rule } } }.disabled(!editable) }
                }
            }
            SettingsCard(L("Mes listes"), subtitle: L("Formats DNS Adblock, hosts et domaines. Ajoutez l’URL HTTPS directe d’un fichier texte.")) {
                if model.prefs.filtering.sources.isEmpty { Text(L("Aucune liste ajoutée.")).foregroundStyle(.secondary) }
                ForEach(model.prefs.filtering.sources, id: \.url) { source in
                    VStack(alignment: .leading, spacing: 7) {
                        HStack {
                            Toggle(source.name, isOn: Binding(get: { model.prefs.filtering.sources.first(where: { $0.url == source.url })?.enabled ?? false }, set: { on in change { value in if let i = value.sources.firstIndex(where: { $0.url == source.url }) { value.sources[i].enabled = on } } })).toggleStyle(.switch).disabled(!editable)
                            Button(role: .destructive) { change { $0.sources.removeAll { $0.url == source.url } } } label: { Image(systemName: "trash") }.buttonStyle(.borderless).help(L("Retirer la liste")).disabled(!editable)
                        }
                        Text(source.url).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(2).textSelection(.enabled)
                        if let info = model.filterInfo.sources.first(where: { $0.url == source.url }) {
                            Text(info.updated_at > 0 ? L("%@ règles · %@ ignorées · %@", String(info.rules), String(info.ignored), Date(timeIntervalSince1970: info.updated_at).formatted(.dateTime.day().month().hour().minute().locale(AppLanguage.locale))) : L("En attente du premier téléchargement")).font(.system(size: 11)).foregroundStyle(.secondary)
                            if info.has_exact_only == true || source.include_subdomains {
                                SettingsToggle(
                                    title: L("Chaque domaine couvre aussi ses sous-domaines"),
                                    detail: L("Désactivé par défaut pour éviter le surblocage sur les listes de domaines ou hosts."),
                                    isOn: Binding(
                                        get: { model.prefs.filtering.sources.first(where: { $0.url == source.url })?.include_subdomains ?? false },
                                        set: { on in change { value in if let i = value.sources.firstIndex(where: { $0.url == source.url }) { value.sources[i].include_subdomains = on } } }
                                    )
                                ).disabled(!editable)
                            }
                            if let error = info.error { SettingsNote(text: AppLanguage.serviceMessage(error) + (["FILTER_CACHE", "FILTER_TOTAL"].contains(error) ? "" : " " + L("La dernière copie valide est conservée.")), icon: "exclamationmark.triangle", color: .orange) }
                        }
                    }
                    Divider()
                }
                HStack {
                    Button(L("Ajouter une liste…")) { addingList = true }.disabled(!editable || model.prefs.filtering.sources.count >= 8)
                    if !model.prefs.filtering.sources.contains(where: { $0.url == DNSFilterInput.adguardURL }) {
                        Button(L("Ajouter AdGuard DNS")) { change { $0.sources.append(DNSFilterSource(name: "AdGuard DNS", url: DNSFilterInput.adguardURL)); $0.enabled = true } }.disabled(!editable || model.prefs.filtering.sources.count >= 8)
                    }
                    Spacer()
                    if model.filterInfo.updating { ProgressView().controlSize(.small).accessibilityLabel(L("Mise à jour des listes…")) }
                    Button(L("Actualiser")) { model.refreshFilters() }.disabled(!editable || model.filterInfo.updating || !model.prefs.filtering.enabled || model.prefs.filtering.sources.isEmpty)
                }
                SettingsNote(text: L("Actualisation automatique toutes les 24 heures. Les éditeurs des listes reçoivent le téléchargement, jamais votre historique DNS. Les règles de navigateur et modificateurs non pris en charge sont ignorés et comptés."))
            }
            SettingsCard(L("Toujours autoriser"), subtitle: L("Ces exceptions sont prioritaires sur tous les blocages et incluent les sous-domaines.")) {
                HStack {
                    TextField(L("Domaine à autoriser"), text: $exception).textFieldStyle(.roundedBorder)
                    Button(L("Autoriser")) { model.allowDomain(exception); exception = "" }.disabled(!editable || !DNSFilterInput.validDomain(exception) || model.prefs.filtering.allow.contains(DNSFilterInput.domain(exception)))
                }
                if model.prefs.filtering.allow.contains(DNSFilterInput.domain(exception)) { Text(L("Ce domaine est déjà autorisé.")).font(.caption).foregroundStyle(.secondary) }
                ForEach(model.prefs.filtering.allow, id: \.self) { name in
                    HStack { Text(name).font(.system(size: 12, design: .monospaced)); Spacer(); Button(L("Retirer")) { change { $0.allow.removeAll { $0 == name } } }.disabled(!editable) }
                }
                SettingsNote(text: L("Après un déblocage, une application peut conserver sa réponse précédente pendant quelques instants."))
            }
            SettingsCard(L("Vérifier un domaine"), subtitle: L("Consulte les règles locales sans envoyer de requête DNS.")) {
                HStack {
                    TextField(L("Domaine à vérifier"), text: $testDomain).textFieldStyle(.roundedBorder).onChange(of: testDomain) { _, _ in model.filterDecision = nil }
                    Button(L("Vérifier")) { model.checkFilter(testDomain) }.disabled(!editable || !DNSFilterInput.validDomain(testDomain))
                }
                if let result = model.filterDecision {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            let sourceLabel = result.reason == "user_block" ? L("Mes blocages") : (result.source ?? "")
                            let text: String = if result.blocked, let alias = result.alias {
                                L("Bloqué par %@ via l’alias CNAME %@", sourceLabel, alias)
                            } else if result.blocked {
                                L("Bloqué par %@", sourceLabel)
                            } else {
                                L("Autorisé par les règles locales")
                            }
                            Label(text, systemImage: result.blocked ? "hand.raised.fill" : "checkmark.shield").font(.system(size: 12))
                            Spacer()
                            if result.blocked {
                                Button(result.alias != nil ? L("Débloquer l’alias") : L("Débloquer")) {
                                    model.allowDomain(result.alias ?? result.domain)
                                }.disabled(!editable)
                            }
                        }
                        if result.paused == true {
                            SettingsNote(text: L("Filtrage temporairement suspendu (%@ min restantes).", String(max(1, model.filtersPausedMinutes))), icon: "pause.circle", color: .orange)
                        }
                    }
                }
                if !model.active { SettingsNote(text: L("Le moteur DNS est en pause. Ce résultat décrit uniquement les règles chargées.")) }
            }
            if let error = model.filterError { SettingsNote(text: error, icon: "exclamationmark.circle", color: .red) }
        }.sheet(isPresented: $addingList) { DNSFilterEditor(model: model) }
    }
}

private struct DNSFilterEditor: View {
    @ObservedObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @LocalViewState private var name = ""
    @LocalViewState private var address = ""
    @LocalViewState private var failure: String?
    private var duplicate: Bool { model.prefs.filtering.sources.contains { $0.url == DNSFilterInput.url(address) } }
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text(L("Ajouter une liste")).font(.title2.bold())
            TextField(L("Nom de la liste"), text: $name).textFieldStyle(.roundedBorder)
            TextField(L("URL HTTPS du fichier"), text: $address).textFieldStyle(.roundedBorder)
            Text(L("Utilisez une liste conçue pour le DNS, comme AdGuard DNS. Une liste de navigateur peut contenir des règles incompatibles.")).font(.caption).foregroundStyle(.secondary)
            if duplicate { Text(L("Cette liste est déjà ajoutée.")).font(.caption).foregroundStyle(.secondary) }
            if let failure { Text(failure).foregroundStyle(.red).font(.caption) }
            HStack {
                Button(L("Annuler")) { dismiss() }; Spacer()
                Button(L("Ajouter")) {
                    guard let url = DNSFilterInput.url(address) else { return }
                    var p = model.prefs; p.filtering.sources.append(DNSFilterSource(name: name, url: url)); p.filtering.enabled = true
                    model.save(p, failure: { failure = $0 }, completion: { if $0 { dismiss() } })
                }.buttonStyle(.borderedProminent).disabled(model.busy || duplicate || name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || name.utf8.count > 100 || DNSFilterInput.url(address) == nil)
            }
        }.padding(28).frame(width: 480)
    }
}

/// Reads the custom-server form so that a typo gets a sentence of its own instead of
/// a raw decoding error from the engine, which still validates everything else.
enum CustomResolverInput {
    /// Addresses separated by commas and/or spaces; nil unless there is at least one and each is an IP address.
    static func addresses(_ text: String) -> [String]? {
        let items = text.split(whereSeparator: { $0 == "," || $0.isWhitespace }).map(String.init)
        guard !items.isEmpty, items.allSatisfy(isIPAddress) else { return nil }
        return items
    }
    // inet_pton, not Network's IPv4Address: that one also takes inet_aton shorthands such as
    // 127.1 or 0x7f.1, which the engine's parser refuses. Zone ids and leading zeros are refused too.
    private static func isIPAddress(_ token: String) -> Bool {
        guard !token.contains("%") else { return false }
        var ipv4 = in_addr(), ipv6 = in6_addr()
        if inet_pton(AF_INET, token, &ipv4) == 1 {
            return token.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { $0 == "0" || !$0.hasPrefix("0") }
        }
        return inet_pton(AF_INET6, token, &ipv6) == 1
    }
    static func port(_ text: String) -> Int? {
        guard let port = Int(text.trimmingCharacters(in: .whitespacesAndNewlines)), (1...65535).contains(port) else { return nil }
        return port
    }
}

private struct RelaySettingsDraft: Equatable {
    enum Choice: String, Hashable { case direct, official, custom }
    var choice: Choice
    var url: String
    var bootstrap: String

    init(_ stored: RelayPreferences?) {
        choice = stored.map { $0.mode == .official ? .official : .custom } ?? .direct
        url = stored?.url ?? ""
        bootstrap = stored?.bootstrap_ip ?? ""
    }

    private static func numericAddress(_ value: String) -> Bool {
        var ipv4 = in_addr(), ipv6 = in6_addr()
        return inet_pton(AF_INET, value, &ipv4) == 1 || inet_pton(AF_INET6, value, &ipv6) == 1
    }

    private static func allowedAddress(_ value: String) -> Bool {
        var ipv4 = in_addr(), ipv6 = in6_addr()
        func allowedIPv4(_ bytes: [UInt8]) -> Bool {
            ![0, 127].contains(bytes[0]) && !(224...239).contains(bytes[0]) &&
                !bytes.starts(with: [169, 254]) && bytes != [255, 255, 255, 255]
        }
        if inet_pton(AF_INET, value, &ipv4) == 1 {
            return withUnsafeBytes(of: ipv4) { allowedIPv4(Array($0)) }
        }
        guard inet_pton(AF_INET6, value, &ipv6) == 1 else { return false }
        let bytes = withUnsafeBytes(of: ipv6) { Array($0) }
        if bytes.prefix(10).allSatisfy({ $0 == 0 }) && bytes[10] == 255 && bytes[11] == 255 {
            return allowedIPv4(Array(bytes.suffix(4)))
        }
        return bytes[0] != 255 && !(bytes[0] == 254 && bytes[1] & 192 == 128) &&
            !(bytes.prefix(15).allSatisfy { $0 == 0 } && bytes[15] <= 1)
    }

    var custom: RelayPreferences? {
        let value = url.trimmingCharacters(in: .whitespacesAndNewlines)
        let address = bootstrap.trimmingCharacters(in: .whitespacesAndNewlines)
        guard value.hasPrefix("https://"), value.utf8.count <= 350,
              value.utf8.allSatisfy({ $0 > 32 && $0 < 127 }),
              !value.contains(where: { "@#?%\\".contains($0) }),
              let c = URLComponents(string: value), c.scheme == "https",
              c.user == nil, c.password == nil, c.query == nil, c.fragment == nil,
              c.port.map({ (1...65535).contains($0) }) ?? true,
              let host = c.host, !host.isEmpty, c.url != nil,
              c.path.isEmpty || c.path == "/" else { return nil }
        let authority = value.dropFirst(8).prefix(while: { $0 != "/" })
        guard !authority.hasSuffix(":"), !authority.contains("@") else { return nil }
        let literal = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        let numeric = Self.numericAddress(literal)
        guard literal.lowercased() != "localhost", !literal.lowercased().hasSuffix(".localhost"),
              !numeric || Self.allowedAddress(literal) else { return nil }
        if !numeric {
            guard host.utf8.count <= 253, host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({
                !$0.isEmpty && $0.utf8.count <= 63 && !$0.hasPrefix("-") && !$0.hasSuffix("-") &&
                $0.utf8.allSatisfy { (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
            }) else { return nil }
        }
        guard address.isEmpty ? numeric : Self.allowedAddress(address) else { return nil }
        return RelayPreferences(mode: .custom, url: value, bootstrap_ip: address.isEmpty ? nil : address)
    }
}

struct SettingsView: View {
    @ObservedObject var model: Model
    @Environment(\.colorScheme) private var scheme
    @LocalViewState private var customFallback = false
    @LocalViewState private var customLabel = ""
    @LocalViewState private var customName = ""
    @LocalViewState private var customAddresses = ""
    @LocalViewState private var customPort = "853"
    @LocalViewState private var fallbackError: String?
    @LocalViewState private var relayDraft: RelaySettingsDraft?
    @LocalViewState private var relayError: String?
    @LocalViewState private var addingZone = false
    @LocalViewState private var addingRecord: RecordTarget?
    @LocalViewState private var deletingZone: String?
    @LocalViewState private var confirmingRepair = false
    @LocalViewState private var activityFilter = ""
    @LocalViewState private var activityKind = "all"
    @LocalViewState private var rebindingDomain = ""
    @LocalViewState private var forwardDomain = ""
    @LocalViewState private var forwardServers = ""
    @LocalViewState private var forwardError: String?
    @LocalViewState private var pendingDnssec: (domain: String, seconds: UInt64)?
    private var blue: Color { KorbenBrand.readableBlue(scheme) }
    private var editable: Bool { model.canEditPreferences && !model.busy }
    private var serviceState: String {
        if let action = model.powerAction { return action.title }
        if model.refreshError != nil { return L("État à confirmer") }
        if model.active { return L("Service actif") }
        if !model.installed { return L("Service non installé") }
        return model.requestedOn ? L("Service indisponible") : L("Service en pause")
    }
    private var rows: [ActivityRow] {
        model.activity.filter { item in
            let matchesText = activityFilter.isEmpty
                || item.domain.localizedCaseInsensitiveContains(activityFilter)
                || (item.blocked_alias?.localizedCaseInsensitiveContains(activityFilter) ?? false)
            guard matchesText else { return false }
            switch activityKind {
            case "blocked": return item.blocked_by != nil
            case "failed": return item.blocked_by == nil && item.result != "NOERROR"
            default: return true
            }
        }.enumerated().map { ActivityRow(id: $0.offset, resolution: $0.element) }
    }
    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 194)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    heading
                    feedback
                    switch model.settingsPage {
                    case .general: general
                    case .domains: domains
                    case .filters: DNSFiltersView(model: model)
                    case .activity: activity
                    case .advanced: advanced
                    case .support: support
                    }
                }.padding(28).frame(maxWidth: .infinity, alignment: .leading)
            }.id(model.settingsPage).background(Color(nsColor: .windowBackgroundColor))
        }.frame(minWidth: 840, idealWidth: 900, maxWidth: .infinity, minHeight: 600, idealHeight: 650, maxHeight: .infinity)
            .tint(KorbenBrand.blue)
            .sheet(isPresented: $addingZone) { ZoneEditor(model: model) }
            .sheet(item: $addingRecord) { target in RecordEditor(model: model, suffix: target.suffix) }
            .confirmationDialog(L("Supprimer l’extension .%@ ?", deletingZone ?? ""), isPresented: Binding(get: { deletingZone != nil }, set: { if !$0 { deletingZone = nil } }), titleVisibility: .visible) {
                Button(L("Supprimer l’extension"), role: .destructive) {
                    guard let suffix = deletingZone else { return }
                    var p = model.prefs; p.zones.removeAll { $0.suffix == suffix }; model.save(p); deletingZone = nil
                }
            } message: { Text(L("Les services de cette extension ne seront plus résolus par les règles privées.")) }
            .confirmationDialog(L("Réparer l’installation ?"), isPresented: $confirmingRepair, titleVisibility: .visible) {
                Button(L("Réparer l’installation")) { model.needsUpgrade = true; model.power() }
            } message: { Text(L("Le service sera réinstallé avec une autorisation macOS. Vos réglages seront conservés.")) }
            .confirmationDialog(L("Désinstaller le service DNS ?"), isPresented: $model.confirmingRemoval, titleVisibility: .visible) {
                Button(L("Désinstaller"), role: .destructive) { model.remove() }
            } message: { Text(L("Les réglages DNS du réseau seront restaurés avant l’arrêt et la suppression du service.")) }
            .confirmationDialog(
                L("Désactiver temporairement DNSSEC ?"),
                isPresented: Binding(get: { pendingDnssec != nil }, set: { if !$0 { pendingDnssec = nil } }),
                titleVisibility: .visible
            ) {
                Button(L("Autoriser temporairement"), role: .destructive) {
                    if let target = pendingDnssec {
                        model.addDnssecException(target.domain, seconds: target.seconds)
                    }
                    pendingDnssec = nil
                }
            } message: {
                if let target = pendingDnssec {
                    Text(L("DNSSEC protège contre les réponses falsifiées. Cette exception pour %@ expirera automatiquement après %@ minutes et n’est jamais enregistrée au redémarrage.", target.domain, String(target.seconds / 60)))
                }
            }
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                if let mascot = KorbenBrand.mascot { Image(nsImage: mascot).resizable().scaledToFit().frame(width: 34, height: 34).accessibilityHidden(true) }
                VStack(alignment: .leading, spacing: 3) {
                    Text("KORBEN DNS").font(.system(size: 12, weight: .black)).tracking(0.5)
                    Text(L("Réglages")).font(.system(size: 11)).foregroundStyle(.secondary)
                }
            }.padding(.horizontal, 18).padding(.top, 24).padding(.bottom, 22)
            List(SettingsPage.allCases, selection: Binding<SettingsPage?>(get: { model.settingsPage }, set: { if let page = $0 { model.settingsPage = page } })) { page in
                Label(page.title, systemImage: page.icon).font(.system(size: 13)).padding(.vertical, 6).tag(page)
            }.listStyle(.sidebar).scrollContentBackground(.hidden).accessibilityLabel(L("Catégories de réglages"))
            Spacer(minLength: 0)
            Divider().padding(.horizontal, 16)
            HStack(spacing: 7) {
                Circle().fill(model.active && model.refreshError == nil ? blue : Color.secondary).frame(width: 6, height: 6)
                Text(serviceState).font(.system(size: 11)).foregroundStyle(.secondary)
            }.padding(.horizontal, 20).padding(.top, 16)
            Text(L("Version %@", Bridge.version)).font(.system(size: 10)).foregroundStyle(.secondary)
                .padding(.horizontal, 20).padding(.top, 5).padding(.bottom, 20)
        }.background(scheme == .dark ? Color(red: 0.13, green: 0.145, blue: 0.17) : Color(red: 0.945, green: 0.955, blue: 0.97))
    }

    private var heading: some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(model.settingsPage.title).font(.system(size: 26, weight: .bold)).accessibilityAddTraits(.isHeader)
            Text(model.settingsPage.subtitle).font(.system(size: 13)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }.padding(.bottom, 2)
    }

    @ViewBuilder private var feedback: some View {
        if model.busy {
            HStack(spacing: 10) { ProgressView().controlSize(.small); Text(model.powerAction?.title ?? L("Opération en cours…")).font(.system(size: 12)) }
        }
        if let error = model.displayedError { SettingsNote(text: error, icon: "exclamationmark.circle", color: .red) }
        if model.controlReady && !model.canEditPreferences && !model.busy {
            SettingsNote(text: L("Réglages non vérifiés. Réessayez après la prochaine lecture du service."), icon: "exclamationmark.triangle")
        } else if !model.controlReady && !model.busy {
            SettingsNote(text: model.needsUpgrade ? L("Mets le service à jour depuis le bouton principal pour modifier les réglages.") : L("Activez KORBEN DNS depuis la barre de menus pour modifier les réglages."), icon: "info.circle")
        }
    }

    private var fallbackSelection: Binding<String> {
        Binding(get: {
            if customFallback { return "custom" }
            guard let current = model.prefs.encrypted_fallback else { return "network" }
            return model.fallbackPresets.contains(current) ? current.tls_name : "custom"
        }, set: { tag in
            fallbackError = nil
            customFallback = tag == "custom"
            guard tag != "custom" else { return }
            var p = model.prefs
            p.selectFallback(tag == "network" ? nil : model.fallbackPresets.first { $0.tls_name == tag })
            model.save(p, failure: { fallbackError = $0 })
        })
    }
    private var customDraft: [String] { [customLabel, customName, customAddresses, customPort] }
    // A stored personal server fills the form when it opens; a preset leaves it empty.
    private func prefillCustomServer() {
        guard let stored = model.prefs.encrypted_fallback, !model.fallbackPresets.contains(stored) else { return }
        customLabel = stored.label; customName = stored.tls_name
        customAddresses = stored.addresses.joined(separator: ", "); customPort = String(stored.port)
    }
    private func useCustomServer() {
        guard let addresses = CustomResolverInput.addresses(customAddresses) else {
            fallbackError = L("Indiquez de une à quatre adresses IP distinctes, sans localhost."); return
        }
        guard let port = CustomResolverInput.port(customPort) else {
            fallbackError = L("Indiquez un port DoT valide (853 par défaut)."); return
        }
        fallbackError = nil
        let name = customName.trimmingCharacters(in: .whitespacesAndNewlines)
        let label = customLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        var p = model.prefs
        p.selectFallback(EncryptedUpstream(label: label.isEmpty ? name : label, tls_name: name, addresses: addresses, port: port, country: "", client_subnet: false))
        model.save(p, failure: { fallbackError = $0 }, completion: { saved in if saved { customFallback = false } })
    }
    // A short marker keeps the row readable; the card note carries the full sentence.
    private func fallbackTitle(_ preset: EncryptedUpstream) -> String {
        L("DNS tiers chiffré : %@", preset.client_subnet ? L("%@ (IP partielle transmise)", preset.displayName) : preset.displayName)
    }

    private var relayForm: RelaySettingsDraft { relayDraft ?? RelaySettingsDraft(model.prefs.relay) }
    private func relayBinding<Value>(_ keyPath: WritableKeyPath<RelaySettingsDraft, Value>) -> Binding<Value> {
        Binding(get: { relayForm[keyPath: keyPath] }, set: { value in
            var draft = relayForm
            draft[keyPath: keyPath] = value
            relayDraft = draft; relayError = nil
        })
    }
    private var relayCandidate: RelayPreferences? {
        switch relayForm.choice {
        case .direct: return nil
        case .official: return RelayPreferences(mode: .official)
        case .custom: return relayForm.custom
        }
    }
    private var canSaveRelay: Bool {
        guard editable, model.relayOfficialAvailable != nil else { return false }
        if relayForm.choice == .official && model.relayOfficialAvailable != true { return false }
        if relayForm.choice == .custom && relayCandidate == nil { return false }
        return relayCandidate != model.prefs.relay
    }
    private func saveRelay() {
        guard canSaveRelay else { return }
        var preferences = model.prefs
        preferences.relay = relayCandidate
        relayError = nil
        model.save(preferences, failure: { relayError = $0 }, completion: { saved in
            if saved { relayDraft = nil }
        })
    }
    private var relaySettings: some View {
        SettingsCard(L("Transport DNS")) {
            Picker(L("Mode de transport"), selection: relayBinding(\.choice)) {
                Text(L("Résolution directe")).tag(RelaySettingsDraft.Choice.direct)
                Text(L("Relais officiel")).tag(RelaySettingsDraft.Choice.official)
                    .disabled(model.relayOfficialAvailable != true)
                Text(L("Relais personnalisé")).tag(RelaySettingsDraft.Choice.custom)
            }.disabled(!editable || model.relayOfficialAvailable == nil)
            if model.relayOfficialAvailable == nil {
                SettingsNote(text: L("Mettez à jour le service pour configurer un relais HTTPS."), icon: "info.circle")
            } else if model.relayOfficialAvailable != true {
                SettingsNote(text: L("Le relais officiel n’est pas encore disponible."), icon: "info.circle")
            }
            if relayForm.choice == .custom {
                TextField(L("URL de base du relais"), text: relayBinding(\.url), prompt: Text("https://relais.example"))
                    .textFieldStyle(.roundedBorder).disabled(!editable)
                TextField(L("Adresse IP du relais"), text: relayBinding(\.bootstrap))
                    .textFieldStyle(.roundedBorder).disabled(!editable)
                SettingsNote(text: L("Indiquez l’IP du relais si l’URL contient un nom. Elle permet de joindre le serveur même quand le DNS direct ne répond pas. /v1/query est ajouté à l’URL de base."))
                if !relayForm.url.isEmpty && relayCandidate == nil {
                    SettingsNote(text: L("Utilisez une URL HTTPS sans identifiants, paramètres ni fragment, et une adresse IPv4 ou IPv6 valide."), icon: "info.circle")
                }
            }
            if relayForm.choice != .direct || model.prefs.relay != nil {
                SettingsNote(text: L("Votre ordinateur résout et vérifie les réponses DNSSEC. Le relais transporte les requêtes publiques et peut les lire. Le secours DNS n’est pas utilisé dans ce mode."), icon: "lock")
            }
            if let active = model.activeRelayLabel {
                SettingsValueRow(title: L("Utilisé actuellement"), value: active)
            }
            HStack {
                Button(L("Appliquer le transport")) { saveRelay() }.disabled(!canSaveRelay)
                if relayDraft != nil {
                    Button(L("Annuler")) { relayDraft = nil; relayError = nil }.disabled(model.busy)
                }
            }
            if let relayError { SettingsNote(text: relayError, icon: "exclamationmark.circle", color: .red) }
        }
    }

    @ViewBuilder private var fallbackSettings: some View {
        if model.prefs.relay != nil {
            SettingsCard(L("DNS de secours")) {
                SettingsNote(text: L("Le secours DNS est en pause tant que le relais est sélectionné. Vos réglages sont conservés."), icon: "pause.circle")
            }
        } else {
            SettingsCard(L("DNS de secours")) {
                Text(L("Votre Mac résout normalement les noms lui-même. Choisissez un DNS de secours si le réseau empêche la résolution directe, ou utilisez un serveur chiffré dès maintenant avec l’option ci-dessous."))
                    .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
                Picker(L("DNS à utiliser"), selection: fallbackSelection) {
                    Text(L("DNS du réseau (par défaut)")).tag("network")
                    ForEach(model.fallbackPresets, id: \.tls_name) { preset in
                        Text(fallbackTitle(preset)).tag(preset.tls_name)
                    }
                    Text(L("Serveur personnel…")).tag("custom")
                }.disabled(!editable || model.fallbackPresets.isEmpty)
                if model.prefs.encrypted_fallback != nil && !customFallback {
                    SettingsToggle(title: L("Utiliser ce DNS dès maintenant"), detail: L("Envoie les noms des sites publics au fournisseur choisi, même si la résolution directe fonctionne. Le filtrage et la vérification DNSSEC restent sur ce Mac."), isOn: Binding(get: { model.prefs.encrypted_fallback_always }, set: { on in
                        var p = model.prefs
                        p.encrypted_fallback_always = on
                        model.save(p, failure: { fallbackError = $0 })
                    })).disabled(!editable)
                }
                SettingsNote(text: model.prefs.encrypted_fallback.map { L("Si ce secours est utilisé, vos requêtes seront chiffrées vers %@. Ce fournisseur verra les noms demandés ; le filtrage et la vérification DNSSEC resteront sur ce Mac.", $0.label) }
                    ?? L("Si le DNS du réseau est utilisé, son fournisseur voit et résout vos requêtes. Le filtrage et la vérification DNSSEC de KORBEN DNS sont alors en pause."))
                if let kind = model.resolutionKind {
                    switch kind {
                    case .sovereign:
                        SettingsValueRow(title: L("Utilisé actuellement"), value: L("Résolution directe"))
                    case .relayed(let name):
                        SettingsValueRow(title: L("Utilisé actuellement"), value: name)
                    case .delegated(let name):
                        SettingsValueRow(title: L("Utilisé actuellement"), value: L("DNS chiffré : %@", name))
                    case .carrier:
                        SettingsValueRow(title: L("Utilisé actuellement"), value: L("DNS du réseau"))
                    }
                }
                if let notice = model.fallbackNotice {
                    SettingsNote(text: notice, icon: model.fallbackNeedsAttention ? "exclamationmark.triangle" : "info.circle", color: model.fallbackNeedsAttention ? .orange : .secondary)
                }
                if let upstream = model.prefs.encrypted_fallback, upstream.client_subnet {
                    SettingsNote(text: L("%@ transmet une partie de votre adresse IP aux serveurs DNS des sites que vous visitez (EDNS Client Subnet).", upstream.label), icon: "exclamationmark.triangle", color: .orange)
                }
                SettingsNote(text: L("Seul le serveur choisi est essayé. Si la connexion chiffrée échoue, KORBEN DNS le réessaie automatiquement et indique le DNS réellement utilisé."), icon: "info.circle")
                if fallbackSelection.wrappedValue == "custom" {
                    VStack(alignment: .leading, spacing: 15) {
                        TextField(L("Nom affiché"), text: $customLabel).textFieldStyle(.roundedBorder)
                        TextField(L("Nom TLS du serveur (ex. dns.exemple.org)"), text: $customName).textFieldStyle(.roundedBorder)
                        TextField(L("Adresses IP, séparées par des virgules"), text: $customAddresses).textFieldStyle(.roundedBorder)
                        TextField(L("Port DoT"), text: $customPort).textFieldStyle(.roundedBorder)
                        SettingsNote(text: L("Le certificat du serveur doit être celui d’une autorité publique, par exemple Let’s Encrypt. Les certificats ajoutés au trousseau ne sont pas reconnus."))
                        Button(L("Utiliser ce serveur")) { useCustomServer() }
                            .disabled(!editable || customName.isEmpty || customAddresses.isEmpty)
                    }.onAppear { prefillCustomServer() }
                }
                if let fallbackError { SettingsNote(text: fallbackError, icon: "exclamationmark.circle", color: .red) }
            }.onChange(of: customDraft) { _, _ in fallbackError = nil }
        }
    }

    private var general: some View {
        Group {
            SettingsCard(L("Connexion")) {
                HStack {
                    Label(serviceState, systemImage: model.active ? "checkmark.circle.fill" : "pause.circle")
                        .font(.system(size: 12)).foregroundStyle(model.active ? blue : Color.secondary)
                    Spacer()
                    Button(model.powerTitle) { model.power() }.disabled(model.busy)
                }
                Divider()
                SettingsValueRow(title: L("DNS local IPv4"), value: "127.0.0.1", copy: { model.copy("127.0.0.1") })
                SettingsValueRow(title: L("DNS local IPv6"), value: "::1", copy: { model.copy("::1") })
                if model.prefs.manage_system_dns {
                    SettingsNote(text: L("Le DNS du Wi-Fi et d’Ethernet passe sur 127.0.0.1 et ::1 dès que le moteur répond. Désactiver ou quitter rend les DNS du réseau."))
                } else {
                    Button(L("Utiliser pour ce Mac")) { var p = model.prefs; p.manage_system_dns = true; model.save(p) }.disabled(!editable)
                }
                if model.active {
                    SettingsNote(text: model.routeNotice, icon: model.route?.local_default == true ? "checkmark.shield" : "info.circle")
                    if model.routeNeedsRepair {
                        Button(L("Utiliser KORBEN DNS pour ce Mac")) { model.repairSystemDNS() }.disabled(model.busy)
                    }
                }
            }
            if model.relayOfficialAvailable == true || model.prefs.relay != nil || model.activeRelayLabel != nil {
                relaySettings
            }
            fallbackSettings
            SettingsCard(L("Démarrage")) {
                SettingsToggle(title: L("Ouvrir à la connexion"), detail: L("Ouvre KORBEN DNS dans la barre de menus après la connexion à votre session."), isOn: Binding(get: { model.loginEnabled }, set: { model.setLoginEnabled($0) })).disabled(model.busy)
                if model.loginApprovalNeeded {
                    SettingsNote(text: L("Autorisez KORBEN DNS dans les éléments d’ouverture de macOS."))
                    Button(L("Ouvrir les éléments d’ouverture")) { SMAppService.openSystemSettingsLoginItems() }
                }
                Divider()
                SettingsToggle(title: L("Activer le DNS à l’ouverture"), detail: L("S’applique à la prochaine ouverture, automatique ou manuelle. Désactivé : l’app s’ouvre en pause et rend les DNS du réseau."), isOn: Binding(get: { model.startupDNSActive }, set: { model.setStartupDNS($0) })).disabled(model.busy)
            }
            SettingsCard(L("Réseau local")) {
                SettingsToggle(title: L("Partager avec les appareils du réseau"), detail: L("Vos autres appareils peuvent utiliser ce Mac comme serveur DNS."), isOn: Binding(get: { model.prefs.share_lan }, set: { on in var p = model.prefs; p.share_lan = on; model.save(p) })).disabled(!editable)
                if model.prefs.share_lan {
                    ForEach(model.lan, id: \.address) { address in SettingsValueRow(title: address.interface, value: address.address, copy: { model.copy(address.address) }) }
                    if model.lan.isEmpty { SettingsNote(text: L("Aucune adresse de réseau privé compatible n’est détectée.")) }
                    SettingsNote(text: L("Renseignez ces adresses comme DNS sur vos autres appareils. Le partage est limité aux sous-réseaux privés détectés."))
                }
            }
            SettingsNote(text: L("Quitter KORBEN DNS arrête tous ses composants et rend les DNS du réseau. Fermer cette fenêtre laisse l’app ouverte dans la barre de menus."), icon: "power")
        }
    }

    private var domains: some View {
        Group {
            HStack {
                Text(model.prefs.zones.count == 1 ? L("1 extension") : L("%@ extensions", String(model.prefs.zones.count))).font(.system(size: 12)).foregroundStyle(.secondary)
                Spacer()
                Button(L("Nouvelle extension"), systemImage: "plus") { model.error = nil; addingZone = true }.buttonStyle(.borderedProminent).disabled(!editable)
            }
            if model.prefs.zones.isEmpty {
                SettingsCard("") {
                    VStack(spacing: 12) {
                        Image(systemName: "globe.badge.chevron.backward").font(.system(size: 34, weight: .light)).foregroundStyle(blue)
                        Text(L("Vos services, avec vos propres noms")).font(.system(size: 16, weight: .semibold))
                        Text(L("Créez une extension privée, puis associez les noms de vos services à leurs adresses IP."))
                            .font(.system(size: 13)).foregroundStyle(.secondary).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                    }.frame(maxWidth: .infinity).padding(.vertical, 24)
                }
            }
            ForEach(model.prefs.zones, id: \.suffix) { zone in zoneCard(zone) }
            SettingsCard(L("Redirection par domaine (transfert conditionnel)"), subtitle: L("Envoyez un domaine précis (box, NAS, intranet d’entreprise) vers un serveur DNS local ou VPN. Lié au réseau d’origine ; sans repli public.")) {
                HStack(spacing: 8) {
                    TextField(L("Domaine (ex. intra.boite.fr ou lan)"), text: $forwardDomain).textFieldStyle(.roundedBorder)
                    TextField(L("IP du serveur DNS (ex. 192.168.1.1)"), text: $forwardServers).textFieldStyle(.roundedBorder).frame(maxWidth: 190)
                    Button(L("Ajouter")) { addForwardZone() }.buttonStyle(.borderedProminent).disabled(!editable || forwardDomain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || forwardServers.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                if let err = forwardError { Text(err).font(.caption).foregroundStyle(.red) }
                if model.prefs.forward_zones.isEmpty {
                    Text(L("Aucune redirection par domaine configurée.")).font(.system(size: 12)).foregroundStyle(.secondary)
                } else {
                    ForEach(Array(model.prefs.forward_zones.enumerated()), id: \.offset) { index, fwd in
                        Divider()
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text("\(fwd.domain) → \(fwd.servers.joined(separator: ", "))").font(.system(size: 12, design: .monospaced)).textSelection(.enabled)
                                let isActive = fwd.network_id == nil || (model.currentNetworkID != nil && fwd.network_id == model.currentNetworkID)
                                Text(fwd.network_id == nil ? L("Tous les réseaux") : (isActive ? L("Actif sur ce réseau") : L("En veille (autre réseau)")))
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(isActive ? Color.green : Color.secondary)
                            }
                            Spacer()
                            Button(L("Supprimer"), role: .destructive) {
                                var p = model.prefs; p.forward_zones.remove(at: index); model.save(p)
                            }.disabled(!editable)
                        }
                    }
                }
                SettingsNote(text: L("Les domaines redirigés partent vers le serveur indiqué et ne sont plus validés par DNSSEC."), icon: "exclamationmark.triangle", color: .orange)
            }
            SettingsCard(L("Exceptions anti-rebinding"), subtitle: L("Par défaut, KORBEN DNS bloque les domaines publics renvoyant une adresse IP locale (192.168.x.x, 10.x.x.x). Ajoutez ici les domaines de confiance (Plex, NAS, VPN) autorisés à répondre en IP privée. Les extensions entières (.com, .fr) sont refusées.")) {
                HStack(spacing: 8) {
                    TextField(L("ex. plex.direct ou nas.mon-domaine.fr"), text: $rebindingDomain).textFieldStyle(.roundedBorder)
                    Button(L("Autoriser")) { addRebindingDomain() }.buttonStyle(.borderedProminent).disabled(!editable || !DNSFilterInput.validDomain(rebindingDomain))
                }
                if model.prefs.private_domains.isEmpty {
                    Text(L("Aucune exception anti-rebinding configurée.")).font(.system(size: 12)).foregroundStyle(.secondary)
                } else {
                    ForEach(model.prefs.private_domains, id: \.self) { domain in
                        Divider()
                        HStack {
                            Text(domain).font(.system(size: 12, design: .monospaced)).textSelection(.enabled)
                            Spacer()
                            Button(L("Retirer")) {
                                var p = model.prefs; p.private_domains.removeAll { $0 == domain }; model.save(p)
                            }.disabled(!editable)
                        }
                    }
                }
            }
            SettingsNote(text: L("Les noms privés restent locaux et ne sont pas transmis au DNS public. Pour les utiliser sur d’autres appareils, activez le partage dans Général."), icon: "house")
            SettingsNote(text: L("Une règle DNS ne crée pas de certificat HTTPS pour votre service."), icon: "lock")
        }
    }
    private func addRebindingDomain() {
        let d = DNSFilterInput.domain(rebindingDomain)
        guard DNSFilterInput.validDomain(d), !model.prefs.private_domains.contains(d) else { return }
        var p = model.prefs; p.private_domains.append(d)
        let draft = rebindingDomain
        model.save(p, failure: { model.error = $0 }, completion: { ok in if ok && rebindingDomain == draft { rebindingDomain = "" } })
    }
    private func addForwardZone() {
        let dom = forwardDomain.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        let servers = forwardServers.split { $0.isWhitespace || $0 == "," || $0 == ";" }.map(String.init).filter { !$0.isEmpty }
        guard !dom.isEmpty, !servers.isEmpty else { return }
        forwardError = nil
        var p = model.prefs
        p.forward_zones.removeAll { $0.domain == dom }
        p.forward_zones.append(ForwardZone(domain: dom, servers: servers, network_id: model.currentNetworkID))
        let dDraft = forwardDomain, sDraft = forwardServers
        model.save(p, failure: { forwardError = $0 }, completion: { ok in
            if ok && forwardDomain == dDraft && forwardServers == sDraft { forwardDomain = ""; forwardServers = "" }
        })
    }

    private func zoneCard(_ zone: PrivateZone) -> some View {
        SettingsCard("") {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(".\(zone.suffix)").font(.system(size: 17, weight: .semibold))
                    Text(zone.records.count == 1 ? L("1 service") : L("%@ services", String(zone.records.count))).font(.system(size: 11)).foregroundStyle(.secondary)
                }
                Spacer()
                Button(L("Ajouter un service"), systemImage: "plus") { model.error = nil; addingRecord = RecordTarget(suffix: zone.suffix) }.disabled(!editable)
                Menu {
                    Button(L("Supprimer l’extension…"), role: .destructive) { deletingZone = zone.suffix }
                } label: { Image(systemName: "ellipsis.circle") }.menuStyle(.borderlessButton).menuIndicator(.hidden).frame(width: 22).disabled(!editable).accessibilityLabel(L("Actions de l’extension .%@", zone.suffix))
            }
            if zone.records.isEmpty { Text(L("Aucun service pour le moment.")).font(.system(size: 12)).foregroundStyle(.secondary) }
            ForEach(Array(zone.records.enumerated()), id: \.offset) { _, record in
                Divider()
                HStack(spacing: 14) {
                    VStack(alignment: .leading, spacing: 5) {
                        Text(record.host == "@" ? zone.suffix : "\(record.host).\(zone.suffix)").font(.system(size: 13, weight: .medium)).textSelection(.enabled)
                        Text(record.ip).font(.system(size: 12, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                    Spacer()
                    Button { removeRecord(record, from: zone.suffix) } label: { Image(systemName: "trash") }.buttonStyle(.borderless).disabled(!editable)
                        .help(L("Retirer ce service")).accessibilityLabel(L("Retirer %@", record.host == "@" ? zone.suffix : "\(record.host).\(zone.suffix)"))
                }
            }
        }
    }
    private func removeRecord(_ record: PrivateRecord, from suffix: String) {
        var p = model.prefs
        guard let zone = p.zones.firstIndex(where: { $0.suffix == suffix }), let item = p.zones[zone].records.firstIndex(of: record) else { return }
        p.zones[zone].records.remove(at: item); model.save(p)
    }

    private var activity: some View {
        Group {
            SettingsCard(L("Tester la connexion"), subtitle: L("Vérifiez le moteur local et le chemin de résolution système de macOS.")) {
                HStack(spacing: 10) {
                    TextField(L("Domaine à tester"), text: $model.testName).textFieldStyle(.roundedBorder).onSubmit { if model.active && !model.busy { model.test() } }
                    Button(L("Tester")) { model.test() }.buttonStyle(.borderedProminent).disabled(!model.active || model.busy || model.refreshError != nil || model.testName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    Button(L("Vider le cache et réessayer")) { model.flushDomain(model.testName, thenTest: true) }.disabled(!model.active || model.busy || model.refreshError != nil || model.testName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                if model.connectionTestRunning {
                    HStack(spacing: 8) { ProgressView().controlSize(.small); Text(L("Vérification en cours…")).font(.caption) }
                }
                if model.testResult != nil {
                    Text(model.connectionTestHeading).font(.caption).foregroundStyle(.secondary)
                    if let receipt = model.connectionTestReceipt {
                        SettingsValueRow(title: L("Chemin testé"), value: receipt.context?.description ?? L("Non identifié"))
                    }
                    if let notice = model.connectionTestNotice { SettingsNote(text: notice, icon: "clock") }
                }
                if let check = model.connectionCheck {
                    Divider()
                    SettingsValueRow(title: L("Réponse pour %@", check.domain), value: check.outcome.engineDescription)
                    SettingsValueRow(title: L("DNS du Mac lors du test"), value: check.systemDescription)
                    if check.outcome.rcode == "SERVFAIL" && model.active {
                        HStack(spacing: 8) {
                            Button(L("Autoriser sans DNSSEC (15 min)"), role: .destructive) { pendingDnssec = (check.domain, 900) }.controlSize(.small).disabled(model.busy)
                            Button(L("Autoriser sans DNSSEC (1 h)"), role: .destructive) { pendingDnssec = (check.domain, 3600) }.controlSize(.small).disabled(model.busy)
                        }
                    }
                }
                if let result = model.testResult {
                    DisclosureGroup(L("Détails du test")) { Text(result).font(.system(size: 11, design: .monospaced)).textSelection(.enabled).fixedSize(horizontal: false, vertical: true).padding(.top, 8) }
                }
            }
            if !model.dnssecExceptions.isEmpty {
                SettingsCard(L("Exceptions DNSSEC actives")) {
                    ForEach(model.dnssecExceptions, id: \.domain) { item in
                        let mins = max(1, Int((Double(item.expires_at) - Date().timeIntervalSince1970 + 59) / 60))
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.domain).font(.system(size: 12, design: .monospaced))
                                Text(L("%@ min restantes", String(mins))).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button(L("Révoquer"), role: .destructive) { model.removeDnssecException(item.domain) }.controlSize(.small).disabled(model.busy)
                        }
                    }
                }
            }
            SettingsCard(L("Réponses récentes")) {
                SettingsToggle(title: L("Observer pendant 5 minutes"), detail: L("Jusqu’à 200 réponses en mémoire. Aucun historique sur disque."), isOn: Binding(get: { model.logging }, set: { on in var p = model.prefs; p.activity_until = on ? UInt64(Date().timeIntervalSince1970) + 300 : 0; model.save(p) })).disabled(!model.active || model.busy)
                if model.logging { Text(L("Fin de l’observation : %@", Date(timeIntervalSince1970: Double(model.prefs.activity_until)).formatted(.dateTime.hour().minute().locale(AppLanguage.locale)))).font(.system(size: 11)).foregroundStyle(.secondary) }
                if model.activity.isEmpty {
                    VStack(spacing: 9) {
                        Image(systemName: "waveform.path.ecg").font(.system(size: 26, weight: .light)).foregroundStyle(blue)
                        Text(model.logging ? L("En attente de résolutions…") : L("Aucune activité conservée")).font(.system(size: 13, weight: .medium))
                        Text(model.logging ? L("Ouvrez un site pour voir les réponses apparaître.") : L("Activez l’observation pour vérifier les domaines résolus.")).font(.system(size: 12)).foregroundStyle(.secondary)
                    }.frame(maxWidth: .infinity).padding(.vertical, 22)
                } else {
                    HStack(spacing: 8) {
                        TextField(L("Filtrer les domaines"), text: $activityFilter).textFieldStyle(.roundedBorder)
                        Picker("", selection: $activityKind) {
                            Text(L("Tout")).tag("all")
                            Text(L("Bloqués")).tag("blocked")
                            Text(L("Échecs")).tag("failed")
                        }.pickerStyle(.segmented).frame(width: 220)
                        Button(L("Effacer")) { model.clearActivity() }.disabled(model.busy)
                    }
                    activityTable
                }
                SettingsNote(text: L("L’arrêt ou l’expiration de l’observation efface la liste. Les contrôles de l’app peuvent aussi apparaître."))
            }
        }
    }
    private var activityTable: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 8) {
                ForEach(rows) { row in
                    let res = row.resolution
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            Text(Date(timeIntervalSince1970: res.at), style: .time).font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
                            Text(res.domain).font(.system(size: 12, weight: .medium)).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                            Text(res.kind).font(.system(size: 10)).foregroundStyle(.secondary)
                            Spacer()
                            if let source = res.blocked_by {
                                Text(source).font(.system(size: 10, weight: .semibold)).foregroundStyle(KorbenBrand.orange)
                            } else {
                                Text(res.result).font(.system(size: 10, weight: .semibold)).foregroundStyle(res.result == "NOERROR" ? Color.green : Color.red)
                            }
                            Text(res.duration_ms.map { $0 < 1 ? "< 1 ms" : String(format: "%.1f ms", $0) } ?? "—").font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
                        }
                        if let alias = res.blocked_alias {
                            Text(L("↳ bloqué via CNAME %@", alias)).font(.system(size: 11, design: .monospaced)).foregroundStyle(KorbenBrand.orange)
                        }
                        HStack(spacing: 6) {
                            if res.blocked_by != nil {
                                Button(res.blocked_alias != nil ? L("Débloquer l’alias") : L("Débloquer")) {
                                    model.allowDomain(res.blocked_alias ?? res.domain)
                                }.controlSize(.mini).disabled(!editable)
                            } else {
                                Button(L("Bloquer")) { model.blockDomain(res.domain) }.controlSize(.mini).disabled(!editable)
                                Button(L("Toujours autoriser")) { model.allowDomain(res.domain) }.controlSize(.mini).disabled(!editable)
                            }
                            if res.result == "SERVFAIL" && model.active {
                                Button(L("Sans DNSSEC 15 min"), role: .destructive) { pendingDnssec = (res.domain, 900) }.controlSize(.mini).disabled(model.busy)
                            }
                            Button(L("Vider le cache")) { model.flushDomain(res.domain) }.controlSize(.mini).disabled(!model.active || model.busy)
                            Button(L("Tester")) { model.testName = res.domain; model.test() }.controlSize(.mini).disabled(!model.active || model.busy)
                            Button(L("Copier")) { model.copy(res.domain) }.controlSize(.mini)
                        }
                    }
                    Divider()
                }
            }.padding(.vertical, 4)
        }.frame(height: min(320, max(130, CGFloat(rows.count) * 66)))
    }


    private var advanced: some View {
        Group {
            SettingsCard("") {
                HStack(spacing: 16) {
                    if let mascot = KorbenBrand.mascot { Image(nsImage: mascot).resizable().scaledToFit().frame(width: 54, height: 54).accessibilityHidden(true) }
                    VStack(alignment: .leading, spacing: 5) {
                        Text("KORBEN DNS").font(.system(size: 17, weight: .black)).tracking(0.5)
                        Text(L("Version %@", Bridge.version)).font(.system(size: 12)).foregroundStyle(.secondary)
                        Text(L("Code consultable · Usage non commercial")).font(.system(size: 11)).foregroundStyle(.secondary)
                    }
                }
                if let name = model.activeRelayLabel {
                    SettingsNote(text: L("Résolution et DNSSEC sur ce Mac. Requêtes transportées via %@.", name), icon: "lock.shield")
                } else if model.status?.root_in_use ?? (model.status?.phase == "recursive_local_root") {
                    SettingsNote(text: L("En mode direct : Unbound récursif, racine vérifiée et aucun résolveur intermédiaire."), icon: "checkmark.shield")
                } else if model.status?.phase == "recursive_remote_root" {
                    SettingsNote(text: L("Unbound récursif validé par DNSSEC, sans résolveur intermédiaire. Copie locale de la racine indisponible : récursion directe vers les serveurs racine."), icon: "exclamationmark.shield")
                } else {
                    SettingsNote(text: L("Unbound récursif, sans résolveur intermédiaire."), icon: "shield")
                }
                if let warning = model.status?.last_refresh_error { SettingsNote(text: L("Actualisation de la racine : %@", AppLanguage.serviceMessage(warning)), icon: "exclamationmark.circle") }
            }
            SettingsCard(L("Mises à jour")) {
                HStack {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(L("Version installée : %@", Bridge.version)).font(.system(size: 13, weight: .medium))
                        if let upd = model.updateInfo, !upd.available {
                            Text(L("KORBEN DNS est à jour.")).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    if model.updateChecking { ProgressView().controlSize(.small) }
                    Button(L("Vérifier maintenant")) { model.checkUpdates() }.disabled(model.updateChecking)
                }
                if let upd = model.updateInfo, upd.available {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(L("Nouvelle version %@ disponible", upd.latest_version)).font(.system(size: 13, weight: .semibold))
                            Spacer()
                            Label(L("Signature vérifiée"), systemImage: "checkmark.seal.fill").font(.caption).foregroundStyle(.green)
                        }
                        let notes = AppLanguage.code == "fr" ? upd.notes_fr : upd.notes_en
                        ForEach(notes, id: \.self) { note in
                            Text("• \(note)").font(.caption)
                        }
                        Button(L("Ouvrir dns.korben.info ↗")) { NSWorkspace.shared.open(KorbenBrand.dnsSiteURL) }.buttonStyle(.borderedProminent).controlSize(.small)
                    }.padding(10).background(KorbenBrand.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
                }
                if let err = model.updateError { Text(err).font(.caption).foregroundStyle(.red) }
                Divider()
                SettingsToggle(
                    title: L("Vérifier automatiquement au lancement"),
                    detail: L("Désactivé par défaut. Consulte uniquement un fichier signé sur dns.korben.info, sans identifiant ni télémétrie. Le serveur voit votre adresse IP."),
                    isOn: Binding(get: { model.autoCheckUpdates }, set: { model.setAutoCheckUpdates($0) })
                )
            }
            SettingsCard(L("Diagnostic"), subtitle: L("État du service, compteurs et sondes fixes. Le nom saisi pour le dernier test et les journaux sont exclus.")) {
                Button(L("Exporter un diagnostic…"), systemImage: "square.and.arrow.up") { model.exportDiagnostic() }.disabled(model.busy)
            }
            SettingsCard(L("Maintenance")) {
                if model.needsUpgrade || model.activationFailed {
                    HStack {
                        VStack(alignment: .leading, spacing: 5) {
                            Text(L("Réparer l’installation")).font(.system(size: 13, weight: .medium))
                            Text(L("Réinstalle le service en conservant vos réglages.")).font(.system(size: 12)).foregroundStyle(.secondary)
                        }
                        Spacer(); Button(L("Réparer…")) { confirmingRepair = true }.disabled(model.busy)
                    }
                    Divider()
                }
                HStack {
                    VStack(alignment: .leading, spacing: 5) {
                        Text(L("Retirer le service de ce Mac")).font(.system(size: 13, weight: .medium))
                        Text(L("Restaure les DNS du réseau, puis arrête et retire le service.")).font(.system(size: 12)).foregroundStyle(.secondary)
                    }
                    Spacer(); Button(L("Désinstaller…"), role: .destructive) { model.confirmingRemoval = true }.disabled(!model.installed || model.busy)
                }
            }
        }
    }

    private var support: some View {
        Group {
            SettingsCard("") {
                HStack(spacing: 16) {
                    if let mascot = KorbenBrand.mascot { Image(nsImage: mascot).resizable().scaledToFit().frame(width: 54, height: 54).accessibilityHidden(true) }
                    VStack(alignment: .leading, spacing: 4) {
                        Text(L("Fait avec ❤️ par Korben")).font(.system(size: 17, weight: .bold))
                        Text("korben.info · Patreon").font(.system(size: 12)).foregroundStyle(.secondary)
                    }
                }
                Text(L("KORBEN DNS est développé et maintenu de manière indépendante, sans compte, sans pisteurs et sans abonnement obligatoire. Si l’application vous est utile au quotidien, vous pouvez soutenir son développement et les projets Korben sur Patreon."))
                    .font(.system(size: 13)).fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 10) {
                    Button(L("Soutenir sur Patreon"), systemImage: "heart.fill") { NSWorkspace.shared.open(KorbenBrand.patreonURL) }
                        .buttonStyle(.borderedProminent)
                    Button(L("Visiter korben.info"), systemImage: "safari") { NSWorkspace.shared.open(KorbenBrand.siteURL) }
                    Button(L("Copier le lien"), systemImage: "doc.on.doc") { model.copy(KorbenBrand.patreonURL.absoluteString) }
                }
                SettingsNote(text: L("Chaque contribution aide à financer les certificats de signature, les serveurs de test, la maintenance multiplateforme et les prochaines évolutions."))
            }
            SettingsCard(L("Transparence")) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(L("Gratuit et complet")).font(.system(size: 13, weight: .medium))
                    Text(L("Toutes les fonctionnalités sont incluses sans restriction ni compte.")).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Divider()
                SettingsValueRow(title: "Patreon", value: KorbenBrand.patreonURL.absoluteString, copy: { model.copy(KorbenBrand.patreonURL.absoluteString) })
                Divider()
                SettingsValueRow(title: L("Site web"), value: KorbenBrand.siteURL.absoluteString, copy: { model.copy(KorbenBrand.siteURL.absoluteString) })
            }
        }
    }
}

struct ZoneEditor: View {
    @ObservedObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @LocalViewState private var name = ""
    @LocalViewState private var formError: String?
    private var duplicate: Bool { PrivateDomainInput.containsZone(name, in: model.prefs) }
    init(model: Model, initialName: String = "") {
        self.model = model; self._name = LocalViewState(initialValue: initialName)
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 7) {
                Text(L("Nouvelle extension privée")).font(.system(size: 21, weight: .semibold))
                Text(L("Choisissez un nom réservé à vos services, sans extension publique.")).font(.system(size: 13)).foregroundStyle(.secondary)
            }
            VStack(alignment: .leading, spacing: 8) {
                Text(L("Nom de l’extension")).font(.system(size: 12, weight: .medium))
                HStack { Text(".").foregroundStyle(.secondary); TextField(L("Extension"), text: $name).textFieldStyle(.roundedBorder) }
                if duplicate { SettingsNote(text: L("Cette extension existe déjà.")) }
                Text(L("Les extensions publiques et les noms réservés comme .local ne sont pas acceptés.")).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }.disabled(model.busy)
            if let error = formError { Text(error).font(.system(size: 12)).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            HStack {
                if model.busy { ProgressView().controlSize(.small) }
                Spacer()
                Button(L("Annuler")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(model.busy)
                Button(L("Créer l’extension")) {
                    formError = nil
                    model.addPrivateZone(name) { result in
                        switch result {
                        case .saved: dismiss()
                        case .duplicate: break
                        case .failed(let message): formError = message
                        }
                    }
                }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(model.busy || duplicate || PrivateDomainInput.suffix(name).isEmpty)
            }
        }.padding(26).frame(width: 440).background(Color(nsColor: .windowBackgroundColor)).tint(KorbenBrand.blue)
            .onChange(of: name) { _, _ in formError = nil }
    }
}

struct RecordEditor: View {
    @ObservedObject var model: Model
    let suffix: String
    @Environment(\.dismiss) private var dismiss
    @LocalViewState private var name = ""
    @LocalViewState private var ip = ""
    @LocalViewState private var formError: String?
    private var duplicate: Bool { PrivateDomainInput.containsRecord(host: name, ip: ip, suffix: suffix, in: model.prefs) }
    init(model: Model, suffix: String, initialName: String = "", initialIP: String = "") {
        self.model = model; self.suffix = suffix
        self._name = LocalViewState(initialValue: initialName); self._ip = LocalViewState(initialValue: initialIP)
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 7) {
                Text(L("Ajouter un service")).font(.system(size: 21, weight: .semibold))
                Text(L("Extension .%@", suffix)).font(.system(size: 13)).foregroundStyle(.secondary)
            }
            VStack(alignment: .leading, spacing: 8) {
                Text(L("Nom du service")).font(.system(size: 12, weight: .medium))
                HStack { TextField(L("Nom sans extension"), text: $name).textFieldStyle(.roundedBorder); Text(".\(suffix)").foregroundStyle(.secondary) }
            }.disabled(model.busy)
            VStack(alignment: .leading, spacing: 8) {
                Text(L("Adresse IP")).font(.system(size: 12, weight: .medium))
                TextField(L("Adresse IPv4 ou IPv6"), text: $ip).textFieldStyle(.roundedBorder)
                if duplicate { SettingsNote(text: L("Ce nom utilise déjà cette adresse IP.")) }
            }.disabled(model.busy)
            if let error = formError { Text(error).font(.system(size: 12)).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            HStack {
                if model.busy { ProgressView().controlSize(.small) }
                Spacer()
                Button(L("Annuler")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(model.busy)
                Button(L("Ajouter le service")) {
                    formError = nil
                    model.addPrivateRecord(name, ip: ip, suffix: suffix) { result in
                        switch result {
                        case .saved: dismiss()
                        case .duplicate: break
                        case .failed(let message): formError = message
                        }
                    }
                }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(model.busy || duplicate || PrivateDomainInput.host(name).isEmpty || ip.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }.padding(26).frame(width: 440).background(Color(nsColor: .windowBackgroundColor)).tint(KorbenBrand.blue)
            .onChange(of: name) { _, _ in formError = nil }
            .onChange(of: ip) { _, _ in formError = nil }
    }
}
