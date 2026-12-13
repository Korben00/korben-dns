import Foundation
import Security

@main struct TrustChecks {
    static func main() throws {
        let args = CommandLine.arguments
        guard args.count == 4 else { fatalError("CA PEM, serveur PEM et autre CA PEM requis") }
        let ca = try DoHTrust.certificate(Data(contentsOf: URL(fileURLWithPath: args[1])))
        let server = try DoHTrust.certificate(Data(contentsOf: URL(fileURLWithPath: args[2])))
        let other = try DoHTrust.certificate(Data(contentsOf: URL(fileURLWithPath: args[3])))
        let material = DoHTrust.Material(ca: ca, server: server)
        var checks: [String] = []
        for host in ["127.0.0.1", "::1", "localhost"] {
            guard DoHTrust.evaluates(material, host: host, pinned: true) else {
                var trust: SecTrust?
                SecTrustCreateWithCertificates([server, ca] as CFArray, SecPolicyCreateSSL(true, host as CFString), &trust)
                if let trust {
                    SecTrustSetAnchorCertificates(trust, [ca] as CFArray)
                    SecTrustSetAnchorCertificatesOnly(trust, true)
                    var error: CFError?
                    _ = SecTrustEvaluateWithError(trust, &error)
                    fputs("Erreur native : \(String(describing: error))\n", stderr)
                }
                fatalError("Chaîne locale refusée pour \(host)")
            }
            checks.append("valid_local_chain_\(host)")
        }
        guard !DoHTrust.evaluates(material, host: "not-local.example", pinned: true) else { fatalError("Mauvais nom accepté") }
        checks.append("wrong_hostname_rejected")
        guard !DoHTrust.evaluates(DoHTrust.Material(ca: other, server: server), host: "localhost", pinned: true) else { fatalError("Mauvaise autorité acceptée") }
        checks.append("foreign_ca_rejected")
        guard !DoHTrust.evaluates(material, host: "localhost", pinned: false) else { fatalError("Une autorité fraîche est déjà reconnue par le système") }
        checks.append("fresh_unapproved_ca_not_reported_trusted")
        do { _ = try DoHTrust.certificate(Data("not a certificate".utf8)); fatalError("Certificat invalide accepté") }
        catch { checks.append("invalid_certificate_rejected") }
        let settings = DoHTrust.trustSettings()
        guard settings.count == 1,
              settings[0][kSecTrustSettingsPolicyString as String] == nil,
              settings[0][kSecTrustSettingsApplication as String] == nil,
              settings[0][kSecTrustSettingsPolicy as String] != nil else {
            fatalError("La règle de confiance utilise encore des contraintes refusées par Firefox")
        }
        checks.append("ssl_trust_policy_has_no_firefox_unsupported_constraints")
        let result: [String: Any] = ["passed": true, "checks": checks, "keychain_mutations": false, "authorization_dialog_tested": false]
        print(String(decoding: try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys]), as: UTF8.self))
    }
}
