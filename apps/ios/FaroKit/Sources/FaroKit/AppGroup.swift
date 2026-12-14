import Foundation

/// The app group container, the one place the app, the tunnel and the
/// extensions share files (docs/IOS.md §13). Every path in it is made here,
/// so no target spells a file name on its own.
public struct AppGroup: Sendable {
    /// The app group identifier in every target's entitlements.
    public static let identifier = "group.org.faro-project.ios"

    /// The container's root.
    public let root: URL

    /// The real container, or `nil` when the app group isn't available
    /// (unsigned builds, the Simulator without the entitlement).
    public static func container(fileManager: FileManager = .default) -> AppGroup? {
        fileManager.containerURL(forSecurityApplicationGroupIdentifier: identifier)
            .map(AppGroup.init(root:))
    }

    /// A container rooted anywhere, for tests.
    public init(root: URL) {
        self.root = root
    }

    /// The Rust core's data directory (`FaroCore(dataDir:)`): the outbox
    /// database, state and installed domain bundles.
    public var coreDirectory: URL { root.appendingPathComponent("core", isDirectory: true) }

    /// The settings file the monitor extension re-applies (docs/IOS.md §6.3).
    public var settingsFile: URL { root.appendingPathComponent("settings.json") }

    /// Small counters (`shield_shown`, `shield_closed`, docs/IOS.md §6.4).
    public var countersDirectory: URL { root.appendingPathComponent("counters", isDirectory: true) }

    /// Marker files such as the tunnel's "alive" timestamp (docs/IOS.md §10.2).
    public var markersDirectory: URL { root.appendingPathComponent("markers", isDirectory: true) }

    /// What the member picked for the DNS filter (docs/IOS.md §9): a
    /// `faro_dnsfilter::FilterConfig` as JSON. The tunnel reads it on start
    /// and every 10 minutes. Without it, adult and the always-blocked names
    /// are blocked.
    public var filterConfigFile: URL { root.appendingPathComponent("filter.json") }

    /// The words the member chose for their own block screen, as the shield
    /// shows them (docs/BLOCKING.md §9.1, docs/IOS.md §6.4): plain UTF-8
    /// text, written by the app and the tunnel from the core
    /// (`FaroCore.shieldWords`) after each web list step, and removed when
    /// there are none. The shield reads it into its subtitle. Never a site.
    public var shieldWordsFile: URL { root.appendingPathComponent("shield_words.txt") }

    /// The DNS filter's counters of blocked lookups (docs/IOS.md §7.5), which
    /// the tunnel saves every 10 minutes: a list of 10-minute buckets as
    /// JSON. Blocked names only, never an allowed one.
    public var dnsCountersFile: URL { countersDirectory.appendingPathComponent("dns_blocked.json") }

    /// A development build's burst thresholds (docs/IOS.md §11, docs/DEVELOPMENT.md
    /// "lower only"): `{"min_lookups": 2, "min_domains": 1, "cooldown_secs": 30}`.
    /// Only a Rust core built with `FARO_DEV=1` (`build-rust.sh`) acts on it;
    /// a release build reads it and ignores it. It can only lower thresholds.
    public var devThresholdsFile: URL { root.appendingPathComponent("dev_thresholds.json") }

    /// Creates the directories above, and keeps everything in the
    /// container out of backups (`Backups`): the directories, the files at
    /// the top (which older builds wrote unmarked), and the container
    /// itself where the system lets it be marked. Safe to call more than
    /// once; the app and the tunnel call it each time they open the core.
    public func prepare(fileManager: FileManager = .default) throws {
        for dir in [coreDirectory, countersDirectory, markersDirectory] {
            try Backups.directory(dir, fileManager: fileManager)
        }
        try? Backups.exclude(root)
        let entries = (try? fileManager.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)) ?? []
        for url in entries {
            try? Backups.exclude(url)
        }
    }
}
