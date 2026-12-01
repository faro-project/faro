import Foundation

/// Nothing Faro keeps in the app group goes into an iCloud or computer
/// backup (docs/IOS.md §13). The core's database, the counters of blocked
/// hosts and the tamper book are about what the member did, and goal 3 says
/// nothing about browsing leaves the phone but the encrypted report. And a
/// backup restored onto another phone would bring them back without the
/// Keychain items they belong to (`ThisDeviceOnly`).
///
/// A directory marked excluded takes its contents with it. A file written
/// with `Data.write(to:options: .atomic)` is a new file each time, which
/// loses the mark, so files go through `write(_:to:)`.
public enum Backups {
    /// Marks `url`, a file or a directory, as excluded from backups.
    public static func exclude(_ url: URL) throws {
        var u = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try u.setResourceValues(values)
    }

    /// Whether `url` is marked excluded.
    public static func isExcluded(_ url: URL) -> Bool {
        (try? url.resourceValues(forKeys: [.isExcludedFromBackupKey]))?.isExcludedFromBackup == true
    }

    /// Writes `data` to `url` atomically, then marks the new file excluded.
    public static func write(_ data: Data, to url: URL) throws {
        try data.write(to: url, options: .atomic)
        try exclude(url)
    }

    /// Creates `dir` (with its parents) if missing, and marks it excluded.
    public static func directory(_ dir: URL, fileManager: FileManager = .default) throws {
        try fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
        try exclude(dir)
    }
}
