import Foundation

/// The keys of an iPhone `settings_change` (docs/IOS.md §9, PROTOCOL.md §3).
/// The rules that compare and delay them are the core's
/// (`faro-mobile`'s `loosening::ios_schema`); these are for the screen's words.
/// The web app renders them in words ("Gambling sites will be unblocked on
/// iPhone-X tomorrow at 21:04"), so a key or a value format changes in both
/// places or in neither (`web/src/lib/feed/ios-settings.ts`).
///
/// | Key | old / new |
/// |---|---|
/// | `ios.category.<name>` (`gambling`, `violence`, `proxy_vpn`) | `blocked` or `allowed` |
/// | `ios.site` | the domain: `old` is set when it was unblocked, `new` when it was blocked |
/// | `ios.apps`, `ios.app_categories`, `ios.web_domains`, `ios.web_domain_categories` | how many are shielded (a count: which ones is never sent) |
/// | `ios.explicit_media`, `ios.app_removal_protection`, `ios.automatic_time` | `on` or `off` |
/// | `ios.app_rating` | `4`, `9`, `12`, `17`, or `off` |
/// | `ios.delay_hours` | the loosening delay in hours, `24` to `72` (`0` from older versions) |
public enum IosSettingKey {
    public static let categoryPrefix = "ios.category."
    public static let site = "ios.site"
    public static let apps = "ios.apps"
    public static let appCategories = "ios.app_categories"
    public static let webDomains = "ios.web_domains"
    public static let webDomainCategories = "ios.web_domain_categories"
    public static let explicitMedia = "ios.explicit_media"
    public static let appRemovalProtection = "ios.app_removal_protection"
    public static let automaticTime = "ios.automatic_time"
    public static let appRating = "ios.app_rating"
    public static let delayHours = "ios.delay_hours"

    public static func category(_ name: String) -> String { categoryPrefix + name }

    /// The categories the DNS filter can block on top of adult.
    public static let optionalCategories = ["gambling", "violence", "proxy_vpn"]
}

/// The keys of the member's web block list's changes
/// (`faro_proto::block::setting`), which the iPhone applies with the same
/// rules as a computer (docs/IOS.md §9, "The web list joins the Choices";
/// docs/BLOCKING.md §7). Values are as `IosSettingKey`'s: a site in `old` or
/// `new`, `blocked` or `allowed` for a category, whole hours for the delay.
public enum WebSettingKey {
    public static let site = "block.site"
    public static let allowed = "block.allowed"
    public static let categoryPrefix = "block.category."
    public static let delayHours = "block.delay_hours"
}

extension FaroSettings {
    /// The App Store rating as the member sees it: a valid rating, or `nil`
    /// for no limit (also what 1000, "all", means).
    var effectiveRating: Int? {
        guard let r = maximumAppRating else { return nil }
        guard let valid = ScreenTimePlan.validRatings.first(where: { $0 >= r }), valid < 1000 else { return nil }
        return valid
    }

    /// The settings as the text the core's loosening functions take.
    public var jsonText: String {
        String(decoding: (try? JSONEncoder().encode(self)) ?? Data("{}".utf8), as: UTF8.self)
    }
}
