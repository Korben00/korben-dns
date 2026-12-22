import AppKit
import SwiftUI

enum KorbenBrand {
    // Korben theme: --background-color-hero and the original orange mascot.
    static let blue = Color(red: 85 / 255, green: 109 / 255, blue: 141 / 255)
    static let orange = Color(red: 1, green: 123 / 255, blue: 16 / 255)
    static let patreonURL = URL(string: "https://www.patreon.com/Korben")!
    static let siteURL = URL(string: "https://korben.info")!
    static let dnsSiteURL = URL(string: "https://dns.korben.info/")!
    static let mascot = Bundle.main.url(forResource: "mascot", withExtension: "pdf").flatMap { NSImage(contentsOf: $0) }
    static func readableBlue(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 159 / 255, green: 186 / 255, blue: 220 / 255) : blue
    }
}

struct KorbenPowerSwitch: View {
    @ObservedObject var model: Model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private var waiting: Bool { model.powerAction != nil || model.automaticStarting && model.refreshError == nil }
    private var unknown: Bool { !waiting && model.refreshError != nil }
    private var position: CGFloat { waiting || unknown ? 0 : (model.active ? 21 : -21) }
    var body: some View {
        Button { model.power() } label: {
            ZStack {
                Capsule().fill(waiting ? KorbenBrand.orange.opacity(0.2) : (model.active && !unknown ? KorbenBrand.blue : Color.secondary.opacity(0.13)))
                Capsule().strokeBorder(waiting ? KorbenBrand.orange : (model.active && !unknown ? KorbenBrand.blue : Color.secondary.opacity(0.22)), lineWidth: waiting ? 2 : 1)
                Circle().fill(.white).frame(width: 36, height: 36)
                    .shadow(color: .black.opacity(0.13), radius: 3, y: 2)
                    .overlay {
                        if waiting {
                            ProgressView().controlSize(.regular).tint(KorbenBrand.blue).accessibilityHidden(true)
                        } else if unknown {
                            Image(systemName: "questionmark").font(.system(size: 17, weight: .bold)).foregroundStyle(KorbenBrand.blue)
                        } else {
                            Image(systemName: "power")
                                .font(.system(size: 17, weight: .bold))
                                .foregroundStyle(model.active ? KorbenBrand.blue : KorbenBrand.orange)
                        }
                    }.offset(x: position)
            }.frame(width: 88, height: 46).clipShape(Capsule()).contentShape(Capsule())
                .animation(reduceMotion ? nil : .spring(duration: 0.28, bounce: 0.1), value: position)
        }.buttonStyle(.plain).disabled(!model.canChangePower)
            .accessibilityLabel(model.powerTitle).accessibilityValue(model.powerDetail)
            .help(model.powerTitle)
    }
}
