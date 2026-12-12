import FaroKit
import Foundation

/// The text of the problem report's files that only the app can write
/// (docs/PARITY.md §6.2): what it read from the system, as lines. The core
/// adds its own status and log and redacts every file again
/// (`FaroCore.problemReport`), so this is a second guard, not the only one:
/// it still never names an app, a site, a title or a person, and it keeps
/// the phone's own name, network name and addresses out of the facts.
public enum ProblemReportText {
    /// How a marker's age reads: "never", or the time since it was set.
    public static func age(of markerMs: Int64?, nowMs: Int64) -> String {
        guard let markerMs else { return "never set" }
        let secs = max(0, (nowMs - markerMs) / 1000)
        if secs < 90 { return "\(secs) seconds ago" }
        if secs < 90 * 60 { return "\(secs / 60) minutes ago" }
        if secs < 48 * 3600 { return "\(secs / 3600) hours ago" }
        return "\(secs / 86400) days ago"
    }

    /// A UTC time, `2026-12-12T15:54:16Z`.
    public static func time(_ ms: Int64) -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f.string(from: Date(timeIntervalSince1970: Double(ms) / 1000))
    }

    /// What the status screen shows: setup's step, the events waiting and
    /// the loosenings waiting.
    public static func status(
        setupStep: String, eventsQueued: Bool, choicesWaiting: Int, leaving: Bool
    ) -> String {
        [
            "setup: \(setupStep)",
            "leaving Faro: \(leaving ? "yes" : "no")",
            "events waiting to be sent (the app's last look): \(eventsQueued ? "yes" : "no")",
            "choices waiting to take effect: \(choicesWaiting)",
        ].joined(separator: "\n") + "\n"
    }

    public struct Permissions: Sendable {
        public var screenTime: Bool
        /// The VPN configuration: "connected", "disconnected", "not set up"
        /// and so on, as the status screen words it.
        public var vpn: String
        public var onDemand: Bool
        public var notifications: Bool
        public var tunnelAliveMs: Int64?
        public var tunnelRestingMs: Int64?
        public var monitorAliveMs: Int64?

        public init(
            screenTime: Bool, vpn: String, onDemand: Bool, notifications: Bool,
            tunnelAliveMs: Int64?, tunnelRestingMs: Int64?, monitorAliveMs: Int64?
        ) {
            self.screenTime = screenTime
            self.vpn = vpn
            self.onDemand = onDemand
            self.notifications = notifications
            self.tunnelAliveMs = tunnelAliveMs
            self.tunnelRestingMs = tunnelRestingMs
            self.monitorAliveMs = monitorAliveMs
        }
    }

    /// `permissions.txt`: Screen Time, the VPN configuration and On Demand,
    /// the ages of the tunnel's and the monitor's markers, notifications.
    public static func permissions(_ p: Permissions, nowMs: Int64) -> String {
        func yes(_ on: Bool) -> String { on ? "yes" : "no" }
        return [
            "screen time authorized: \(yes(p.screenTime))",
            "vpn configuration: \(p.vpn)",
            "connect on demand: \(yes(p.onDemand))",
            "notifications allowed: \(yes(p.notifications))",
            "tunnel alive marker: \(age(of: p.tunnelAliveMs, nowMs: nowMs))",
            "tunnel resting marker: \(age(of: p.tunnelRestingMs, nowMs: nowMs))",
            "monitor alive marker: \(age(of: p.monitorAliveMs, nowMs: nowMs))",
        ].joined(separator: "\n") + "\n"
    }

    /// `system.txt`: the OS version, the model identifier (`iPhone17,1`,
    /// never the phone's name), free storage, low power mode, and whether
    /// the network is Wi-Fi, mobile or none.
    public static func system(
        osVersion: String, model: String, freeBytes: Int64?, lowPower: Bool, network: String
    ) -> String {
        let free = freeBytes.map { String(format: "%.1f GB", Double($0) / 1_000_000_000) } ?? "unknown"
        return [
            "ios: \(osVersion)",
            "model: \(model)",
            "free storage: \(free)",
            "low power mode: \(lowPower ? "yes" : "no")",
            "network: \(network)",
        ].joined(separator: "\n") + "\n"
    }

    /// `tamper.txt`: the kind and time of each queued signal, and which
    /// layers were last seen off and since when. Never an app.
    public static func tamper(_ book: TamperBook) -> String {
        var lines: [String] = []
        for p in book.pending.sorted(by: { $0.atMs < $1.atMs }) {
            lines.append("queued: \(p.request.code) at \(time(p.atMs))")
        }
        for (layer, ms) in book.off.sorted(by: { $0.key < $1.key }) {
            lines.append("\(layer) off since \(time(ms))")
        }
        return lines.isEmpty ? "" : lines.joined(separator: "\n") + "\n"
    }

    /// `blocking.txt`: this phone's own delay and the changes waiting, by
    /// count and due time. Never a site, an app or a category.
    public static func blocking(delayHours: Int, waiting: [PendingChange]) -> String {
        var lines = ["this phone's unblock delay: \(delayHours) hours", "unblocks waiting: \(waiting.count)"]
        for c in waiting.sorted(by: { $0.takesEffectAtMs < $1.takesEffectAtMs }) {
            lines.append("  due \(time(c.takesEffectAtMs))")
        }
        return lines.joined(separator: "\n") + "\n"
    }
}
