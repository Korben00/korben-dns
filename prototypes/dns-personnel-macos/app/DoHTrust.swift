import Foundation
import Security
import Darwin

/// Certificate authorization is initiated only by the interactive app, never
/// by the privileged installer, launchd or a background command-line helper.
enum DoHTrust {
    static let base = URL(fileURLWithPath: "/Library/Application Support/DNSPersonnel", isDirectory: true)
    static let tls = base.appendingPathComponent("state/tls", isDirectory: true)
    static var registry: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("DNSPersonnel/doh-certificates.json")
    }
    struct Entry: Codable { let der: Data; var legacyAdmin: Bool; var persistentRef: Data? }
    struct Material { let ca: SecCertificate; let server: SecCertificate }
    static func error(_ message: String, _ status: OSStatus = errSecParam) -> NSError {
        let detail = SecCopyErrorMessageString(status, nil) as String? ?? "Code \(status)"
        return NSError(domain: "DNSPersonnel.DoHTrust", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "\(message) \(detail)"])
    }
    static func certificate(_ data: Data) throws -> SecCertificate {
        guard data.count <= 65536 else { throw error(L("Certificat trop volumineux.")) }
        if let text = String(data: data, encoding: .utf8), text.hasPrefix("-----BEGIN CERTIFICATE-----") {
            let body = text.replacingOccurrences(of: "-----BEGIN CERTIFICATE-----", with: "")
                .replacingOccurrences(of: "-----END CERTIFICATE-----", with: "")
                .components(separatedBy: .whitespacesAndNewlines).joined()
            guard let der = Data(base64Encoded: body), let cert = SecCertificateCreateWithData(nil, der as CFData) else { throw error(L("Certificat PEM invalide.")) }
            return cert
        }
        guard let cert = SecCertificateCreateWithData(nil, data as CFData) else { throw error(L("Certificat DER invalide.")) }
        return cert
    }
    static func protected(_ url: URL, directory: Bool) throws {
        let attr = try FileManager.default.attributesOfItem(atPath: url.path)
        guard (attr[.ownerAccountID] as? NSNumber)?.uint32Value == 0,
              (((attr[.posixPermissions] as? NSNumber)?.intValue ?? 0) & 0o022) == 0,
              attr[.type] as? FileAttributeType == (directory ? .typeDirectory : .typeRegular) else {
            throw error(L("Le certificat ne provient pas de l’installation protégée."))
        }
    }
    static func current(requireCompatible: Bool = true) throws -> Material {
        for folder in [base, base.appendingPathComponent("state"), tls] { try protected(folder, directory: true) }
        if requireCompatible {
            let schema = tls.appendingPathComponent("schema-version")
            try protected(schema, directory: false)
            guard try Data(contentsOf: schema) == Data("2\n".utf8) else { throw error(L("Mets le service à jour pour utiliser le certificat compatible Firefox.")) }
        }
        let ca = tls.appendingPathComponent("ca.pem"), server = tls.appendingPathComponent("server.pem")
        try protected(ca, directory: false); try protected(server, directory: false)
        return try Material(ca: certificate(Data(contentsOf: ca)), server: certificate(Data(contentsOf: server)))
    }
    static func evaluates(_ material: Material, host: String, pinned: Bool) -> Bool {
        var trust: SecTrust?
        let policy = SecPolicyCreateSSL(true, host as CFString)
        guard SecTrustCreateWithCertificates([material.server, material.ca] as CFArray, policy, &trust) == errSecSuccess, let trust else { return false }
        SecTrustSetNetworkFetchAllowed(trust, false)
        if pinned {
            guard SecTrustSetAnchorCertificates(trust, [material.ca] as CFArray) == errSecSuccess,
                  SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess else { return false }
        }
        return SecTrustEvaluateWithError(trust, nil)
    }
    static func trusted() -> Bool {
        guard let material = try? current() else { return false }
        return ["127.0.0.1", "::1", "localhost"].allSatisfy { evaluates(material, host: $0, pinned: false) }
    }
    static func entries() throws -> [Entry] {
        guard FileManager.default.fileExists(atPath: registry.path) else { return [] }
        let data = try Data(contentsOf: registry)
        guard data.count < 1048576 else { throw error(L("Registre de certificats trop volumineux.")) }
        let result = try JSONDecoder().decode([Entry].self, from: data)
        guard result.count <= 16 else { throw error(L("Trop de certificats locaux à nettoyer.")) }
        return result
    }
    static func save(_ entries: [Entry]) throws {
        try FileManager.default.createDirectory(at: registry.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try JSONEncoder().encode(entries).write(to: registry, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: registry.path)
    }
    static func rememberCurrent() throws {
        guard geteuid() != 0 else { throw error(L("L’autorisation du certificat doit être ouverte dans votre session.")) }
        let material = try current(requireCompatible: false), der = SecCertificateCopyData(material.ca) as Data
        var all = try entries()
        let legacy = FileManager.default.fileExists(atPath: base.appendingPathComponent("state/trust-installed").path)
        if let index = all.firstIndex(where: { $0.der == der }) { all[index].legacyAdmin = all[index].legacyAdmin || legacy }
        else { guard all.count < 16 else { throw error(L("Nettoyez les anciens certificats avant de poursuivre.")) }; all.append(Entry(der: der, legacyAdmin: legacy, persistentRef: nil)) }
        try save(all)
    }
    @MainActor static func remove(_ entry: Entry) throws {
        let cert = try certificate(entry.der)
        for domain in entry.legacyAdmin ? [SecTrustSettingsDomain.user, .admin] : [.user] {
            var existing: CFArray?
            let lookup = SecTrustSettingsCopyTrustSettings(cert, domain, &existing)
            if lookup == errSecItemNotFound || lookup == errSecNoTrustSettings { continue }
            guard lookup == errSecSuccess else { throw error(L("Impossible de lire la confiance du certificat local."), lookup) }
            let status = SecTrustSettingsRemoveTrustSettings(cert, domain)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw error(L("Le retrait du certificat doit être autorisé dans la fenêtre macOS."), status) }
        }
        // Delete only the exact certificate item that this app imported.
        // Legacy public copies may remain in System without trust.
        if let reference = entry.persistentRef {
            let identity: [String: Any] = [kSecClass as String: kSecClassCertificate, kSecValuePersistentRef as String: reference]
            var query = identity; query[kSecReturnRef as String] = true
            var item: CFTypeRef?
            let lookup = SecItemCopyMatching(query as CFDictionary, &item)
            if lookup == errSecItemNotFound { return }
            guard lookup == errSecSuccess, let item, CFGetTypeID(item) == SecCertificateGetTypeID(),
                  SecCertificateCopyData(item as! SecCertificate) as Data == entry.der else { throw error(L("Le certificat à retirer ne correspond pas au certificat importé.")) }
            let status = SecItemDelete(identity as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw error(L("Le certificat local n’a pas été retiré du trousseau utilisateur."), status) }
        }
    }
    @MainActor static func removeAll() throws {
        var all = try entries()
        while let entry = all.first { try remove(entry); all.removeFirst(); try save(all) }
    }
    @MainActor static func authorize() throws {
        let material = try current()
        guard ["127.0.0.1", "::1", "localhost"].allSatisfy({ evaluates(material, host: $0, pinned: true) }) else { throw error(L("Le certificat DoH local est invalide ou expiré.")) }
        try rememberCurrent()
        let der = SecCertificateCopyData(material.ca) as Data
        var all = try entries()
        for entry in all where entry.der != der { try remove(entry); all.removeAll { $0.der == entry.der }; try save(all) }
        if trusted() { return }
        let add: [String: Any] = [kSecClass as String: kSecClassCertificate, kSecValueRef as String: material.ca, kSecReturnPersistentRef as String: true]
        var added: CFTypeRef?
        let status = SecItemAdd(add as CFDictionary, &added)
        guard status == errSecSuccess || status == errSecDuplicateItem else { throw error(L("Le certificat local n’a pas pu être importé."), status) }
        if status == errSecSuccess, let reference = added as? Data, let index = all.firstIndex(where: { $0.der == der }) {
            all[index].persistentRef = reference; try save(all)
        }
        let constraints = trustSettings()
        // This call runs in the foreground application and may show macOS's
        // own authentication panel. Cancellation is returned to the UI only.
        let trust = SecTrustSettingsSetTrustSettings(material.ca, .user, constraints as CFArray)
        guard trust == errSecSuccess else { throw error(L("Le DoH reste à autoriser. Le service DNS classique continue de fonctionner."), trust) }
        guard trusted() else { throw error(L("Le certificat a été autorisé, mais sa validation TLS n’est pas encore confirmée.")) }
    }
    static func trustSettings() -> [[String: Any]] {
        // Firefox rejects macOS kSecTrustSettingsPolicyString constraints.
        // The new CA contains critical X.509 nameConstraints instead, and its
        // signing key is destroyed after issuing the single localhost leaf.
        [[kSecTrustSettingsPolicy as String: SecPolicyCreateSSL(true, nil),
          kSecTrustSettingsResult as String: NSNumber(value: SecTrustSettingsResult.trustRoot.rawValue)]]
    }
}
