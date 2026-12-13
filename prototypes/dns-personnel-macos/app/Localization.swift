import Foundation

enum AppLanguage {
    // Use the first OS language, rather than Bundle's best match: a German
    // system with French second must still use our English fallback.
    static func code(for preferred: [String]) -> String {
        let first = preferred.first?.replacingOccurrences(of: "_", with: "-")
        return first?.split(separator: "-").first?.lowercased() == "fr" ? "fr" : "en"
    }
    static let code = code(for: Locale.preferredLanguages)
    static let locale = Locale(identifier: code)
    private static let english: [String: String] = {
        guard let url = Bundle.main.url(forResource: "Localizable", withExtension: "strings", subdirectory: "en.lproj"),
              let data = try? Data(contentsOf: url),
              let values = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: String] else { return [:] }
        return values
    }()
    static func text(_ key: String) -> String { code == "fr" ? key : english[key] ?? key }

    // The installed engine may predate the UI. Translate its public messages
    // at the boundary without changing the service protocol or its logs.
    private struct MessagePattern { let expression: NSRegularExpression; let english: String }
    private static let patterns: [MessagePattern] = english.keys.filter { $0.contains("%@") }.sorted().compactMap { key in
        let pieces = key.components(separatedBy: "%@").map(NSRegularExpression.escapedPattern(for:))
        guard let regex = try? NSRegularExpression(pattern: "\\A" + pieces.joined(separator: "(.+?)") + "\\z", options: [.dotMatchesLineSeparators]) else { return nil }
        return MessagePattern(expression: regex, english: english[key]!)
    }
    static func serviceMessage(_ value: String, depth: Int = 0) -> String {
        switch value {
        case "RELAY_INVALID_CONFIGURATION":
            return text("Utilisez une URL HTTPS sans identifiants, paramètres ni fragment, et une adresse IPv4 ou IPv6 valide.")
        case "RELAY_OFFICIAL_UNAVAILABLE":
            return text("Le relais officiel n’est pas encore disponible.")
        case "RELAY_BRIDGE_UNAVAILABLE":
            return text("Impossible de démarrer le transport HTTPS. Vérifiez le service et les réglages du relais.")
        case "AUTHORIZATION_REQUIRED":
            return text("Une confirmation macOS est requise pour modifier ce réglage sensible.")
        default:
            break
        }
        if value == "FILTER_SETTINGS_SIZE" { return code == "fr" ? "Les réglages sont trop volumineux. Retirez quelques listes, exceptions ou domaines privés." : "Settings are too large. Remove some lists, exceptions or private records." }
        let filters = ["FILTER_CACHE": "La copie locale de cette liste est illisible. Elle n’est pas appliquée ; actualisez la liste.", "FILTER_RULE": "Utilisez un domaine, *.exemple.org ou ||exemple.org^. Les regex, autres jokers, URL et modificateurs ne sont pas pris en charge.", "FILTER_DOMAIN": "Indiquez un domaine valide, sans URL ni caractère générique (220 caractères maximum).", "FILTER_URL": "Indiquez l’URL HTTPS directe d’un fichier public, sans identifiant ni port personnalisé.", "FILTER_LIMIT": "8 listes, 512 blocages personnels et 512 exceptions au maximum ; 500 000 règles actives au total.", "FILTER_NAME": "Indiquez un nom de liste de 1 à 100 caractères.", "FILTER_DUPLICATE": "Cette liste est déjà ajoutée.", "FILTER_TOTAL": "Cette source ferait dépasser 500 000 règles. Elle n’est pas appliquée.", "FILTER_EMPTY": "Aucune règle DNS compatible dans ce fichier.", "FILTER_DOWNLOAD": "Le téléchargement a échoué. Vérifiez l’URL et votre connexion.", "FILTER_ADDRESS": "Cette adresse n’est pas un serveur public autorisé pour les listes.", "FILTER_FORMAT": "Le fichier doit être une liste de texte UTF-8.", "FILTER_BUSY": "Une opération de filtrage est en cours."]
        if let message = filters[value] { return text(message) }
        guard code != "fr", depth < 4 else { return value }
        if let exact = english[value] { return exact }
        if let data = value.data(using: .utf8),
           let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let inner = object["error"] as? String { return serviceMessage(inner, depth: depth + 1) }
        let range = NSRange(value.startIndex..., in: value)
        for pattern in patterns {
            guard let match = pattern.expression.firstMatch(in: value, range: range) else { continue }
            let arguments: [CVarArg] = (1..<match.numberOfRanges).map { index in
                guard let slice = Range(match.range(at: index), in: value) else { return "" }
                return serviceMessage(String(value[slice]), depth: depth + 1)
            }
            return String(format: pattern.english, locale: locale, arguments: arguments)
        }
        // Tool output may contain an unrecognized OS or protocol error.
        // Preserve that diagnostic evidence instead of hiding the cause.
        return value
    }
}

func L(_ key: String, _ arguments: CVarArg...) -> String {
    let text = AppLanguage.text(key)
    return arguments.isEmpty ? text : String(format: text, locale: AppLanguage.locale, arguments: arguments)
}
