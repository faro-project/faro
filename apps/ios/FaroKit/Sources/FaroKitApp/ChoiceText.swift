import FaroKit
import Foundation

/// Words the choices screen shares with the change summaries below.
public enum ChoiceText {
    /// An unblock delay: "No wait", "1 hour", "6 hours".
    public static func delay(_ hours: Int) -> String {
        switch hours {
        case 0: return "No wait"
        case 1: return "1 hour"
        default: return "\(hours) hours"
        }
    }
}

extension SettingChange {
    /// What the change does, in the member's own words, for the choices
    /// screen: the phone's own changes (`IosSettingKey`) and the web block
    /// list's (`WebSettingKey`). Other people's screens use the web app's
    /// wording (`ios-settings.ts`, `block-settings.ts`).
    public var summary: String {
        func categoryName(_ n: String) -> String {
            switch n {
            case "adult": return "adult"
            case "gambling": return "gambling"
            case "violence": return "violent"
            case "proxy_vpn": return "proxy and VPN"
            default: return n
            }
        }
        let blocking = new == "blocked" || new == "on"
        switch key {
        case _ where key.hasPrefix(IosSettingKey.categoryPrefix):
            let name = categoryName(String(key.dropFirst(IosSettingKey.categoryPrefix.count)))
            return blocking ? "Block \(name) sites" : "Stop blocking \(name) sites"
        case _ where key.hasPrefix(WebSettingKey.categoryPrefix):
            let name = categoryName(String(key.dropFirst(WebSettingKey.categoryPrefix.count)))
            return blocking ? "Block \(name) sites" : "Stop blocking \(name) sites"
        case IosSettingKey.site, WebSettingKey.site:
            return new.map { "Block \($0)" } ?? "Stop blocking \(old ?? "a site")"
        case WebSettingKey.allowed:
            return new.map { "Allow \($0) whatever its category" } ?? "Stop allowing \(old ?? "a site")"
        case IosSettingKey.apps: return "Blocked apps: \(old ?? "0") to \(new ?? "0")"
        case IosSettingKey.appCategories: return "Blocked app categories: \(old ?? "0") to \(new ?? "0")"
        case IosSettingKey.webDomains: return "Blocked websites from the list: \(old ?? "0") to \(new ?? "0")"
        case IosSettingKey.webDomainCategories:
            return "Blocked website categories: \(old ?? "0") to \(new ?? "0")"
        case IosSettingKey.explicitMedia: return blocking ? "Block explicit media" : "Allow explicit media"
        case IosSettingKey.appRemovalProtection:
            return blocking ? "Protect Faro from deletion" : "Allow deleting Faro"
        case IosSettingKey.automaticTime:
            return blocking ? "Require automatic date and time" : "Stop requiring automatic date and time"
        case IosSettingKey.appRating:
            return new == "off" || new == nil ? "Remove the App Store age limit" : "Limit the App Store to \(new ?? "")+"
        case IosSettingKey.delayHours:
            guard let hours = new.flatMap({ Int($0) }) else { return "Change the wait before loosening" }
            return hours == 0 ? "No wait before loosening" : "Wait \(ChoiceText.delay(hours)) before loosening"
        case WebSettingKey.delayHours:
            // The web list's delay is 24 to 72 hours; a shorter one in an
            // older list is read as 24 (docs/BLOCKING.md §7).
            guard let hours = new.flatMap({ Int($0) }) else { return "Change the web list's wait before unblocking" }
            return "Wait \(ChoiceText.delay(max(hours, 24))) before unblocking from the web list"
        default: return key
        }
    }
}
