import Foundation

/// The member's choices as the DNS filter wants them, and where the tunnel
/// finds them (docs/IOS.md §7, §9).
///
/// The tunnel reads `filter.json` in the app group, which it can't before
/// the first unlock after a reboot. The app also copies the choices into the
/// tunnel's `NETunnelProviderProtocol.providerConfiguration`, which the
/// tunnel can read at once, so an opted-in gambling block holds from the
/// first lookup. The copy is only written when the app runs, though, while a
/// loosening can apply later from the monitor or the tunnel. So each copy
/// carries the settings' `generation`, and the tunnel takes the newer one,
/// the provider configuration when they tie.
///
/// The member's web block list (docs/IOS.md §9, "The web list joins the
/// Choices") is the other half of what the filter enforces. The Rust core
/// keeps it in the app group's database, which the tunnel reads whenever it
/// can open it (`FaroCore.webFilter`). For the time before the first unlock
/// the app copies the list in force into the provider configuration too
/// (`webFilterKey`, with its version), and the tunnel joins the two halves
/// (`unionFilterConfig`). The copy can be older than the database, never
/// newer, so the database wins whenever it can be read.
public enum TunnelConfig {
    /// Keys of the provider configuration dictionary.
    public static let filterKey = "filter"
    public static let generationKey = "generation"
    public static let webFilterKey = "webFilter"
    public static let webListVersionKey = "webListVersion"

    /// The web list's part of the filter as the core gives it: a
    /// `faro_dnsfilter::FilterConfig` as JSON, and the list version it is.
    public struct WebPart: Equatable, Sendable {
        public var json: String
        public var version: UInt64?

        public init(json: String, version: UInt64?) {
            self.json = json
            self.version = version
        }
    }

    /// A `faro_dnsfilter::FilterConfig` as JSON: the optional categories, the
    /// member's sites and the sites never blocked. Names that aren't valid
    /// host names are left out, because the filter refuses a config with one.
    public static func filterJSON(for settings: FaroSettings) -> Data {
        let categories = Set(settings.blockedCategories)
            .intersection(IosSettingKey.optionalCategories).sorted()
        let object: [String: Any] = [
            "categories": categories,
            "block": ScreenTimePlan.cleanDomains(settings.extraBlockedDomains, limit: 10_000),
            "allow": ScreenTimePlan.cleanDomains(settings.allowedDomains, limit: 10_000),
        ]
        return (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data("{}".utf8)
    }

    /// The dictionary for `providerConfiguration`, with the web list in
    /// force if there is one. Property-list values only.
    public static func providerConfiguration(for settings: FaroSettings, web: WebPart? = nil) -> [String: Any] {
        var d: [String: Any] = [
            filterKey: String(decoding: filterJSON(for: settings), as: UTF8.self),
            generationKey: settings.generation,
        ]
        if let web {
            d[webFilterKey] = web.json
            if let v = web.version { d[webListVersionKey] = NSNumber(value: v) }
        }
        return d
    }

    /// Whether two provider configurations carry the same choices, so the
    /// app can skip saving the VPN configuration again.
    public static func sameChoices(_ a: [String: Any]?, _ b: [String: Any]?) -> Bool {
        (a?[filterKey] as? String) == (b?[filterKey] as? String)
            && (a?[generationKey] as? Int) == (b?[generationKey] as? Int)
            && (a?[webFilterKey] as? String) == (b?[webFilterKey] as? String)
            && webListVersion(a) == webListVersion(b)
    }

    /// The web list version a provider configuration's copy is.
    public static func webListVersion(_ provider: [String: Any]?) -> UInt64? {
        (provider?[webListVersionKey] as? NSNumber)?.uint64Value
    }

    /// The web list's part the tunnel should use: the core's when it could
    /// be read (`core`), else the provider configuration's copy; `nil` when
    /// neither is there.
    public static func chooseWeb(provider: [String: Any]?, core: WebPart?) -> String? {
        if let core { return core.json }
        return provider?[webFilterKey] as? String
    }

    /// The filter config the tunnel should use: the provider configuration's
    /// copy, unless `filter.json` (with the settings' generation) is newer;
    /// `nil` when neither can be read.
    public static func choose(
        provider: [String: Any]?, fileJSON: String?, fileGeneration: Int?
    ) -> String? {
        let copy = (provider?[filterKey] as? String).map {
            (json: $0, generation: (provider?[generationKey] as? Int) ?? 0)
        }
        switch (copy, fileJSON) {
        case let (copy?, file?):
            if let g = fileGeneration, g > copy.generation { return file }
            return copy.json
        case let (copy?, nil):
            return copy.json
        case let (nil, file?):
            return file
        case (nil, nil):
            return nil
        }
    }
}
