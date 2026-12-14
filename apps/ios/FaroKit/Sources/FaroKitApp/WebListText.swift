import Foundation

/// The words for the member's web block list on the status and Choices
/// screens (docs/IOS.md §9, "The web list joins the Choices"). The list is
/// the one the member keeps in the web app for every device; the phone only
/// shows it. Plain values in, so the tests can drive these: the app passes
/// the fields of the core's `WebListStatus`. Never a site in a warning.
public enum WebListText {
    public static let sectionTitle = "From your web list"
    public static let footer = """
        The list you keep in the web app, for all your devices. Change it there: blocking more \
        takes effect at once, blocking less waits the list's delay, and your allies are told.
        """
    public static let openWebApp = "Change it in the web app"
    public static let noListYet = "Your web list hasn't reached this phone yet. Sites you add there are blocked here once it has."

    /// The line under "Choose what is blocked" on the status screen, or
    /// `nil` when there is no web list to speak of.
    public static func statusLine(listVersion: UInt64?, waiting: Int, paused: Bool) -> String? {
        guard listVersion != nil || waiting > 0 else { return nil }
        guard waiting > 0 else { return "Your web list is on this phone" }
        let n = waiting == 1 ? "1 unblock" : "\(waiting) unblocks"
        return paused ? "Web list: \(n) waiting, paused until Faro reaches your instance" : "Web list: \(n) waiting"
    }

    /// What the list in force blocks, by count and category:
    /// "Version 4: 12 sites, gambling sites, 1 allowed site".
    public static func summary(version: UInt64?, sites: Int, categories: [String], allowed: Int) -> String {
        guard let version else { return noListYet }
        var parts = ["\(sites) site\(sites == 1 ? "" : "s")"]
        parts += categories.sorted().map(categoryWords)
        if allowed > 0 { parts.append("\(allowed) allowed site\(allowed == 1 ? "" : "s")") }
        return "Version \(version): " + parts.joined(separator: ", ")
    }

    /// The list's delay: "Unblocking waits 48 hours".
    public static func delay(hours: Int) -> String {
        "Unblocking waits \(ChoiceText.delay(max(hours, 24)))"
    }

    /// When a waiting unblock takes effect. The wait runs on the phone's
    /// boot clock, so the time is an estimate from what is left; after a
    /// restart it is paused until Faro reaches the instance.
    public static func waiting(remainingMs: UInt64, paused: Bool, now: Date) -> String {
        if paused {
            return "Paused since the phone restarted: it goes on once Faro reaches your instance, with \(left(remainingMs)) left."
        }
        let due = now.addingTimeInterval(Double(remainingMs) / 1000)
        return "Unblocks around \(due.formatted(date: .abbreviated, time: .shortened))"
    }

    /// How long is left, roughly: "about 5 hours", "about 2 days".
    public static func left(_ ms: UInt64) -> String {
        let minutes = (ms + 59_999) / 60_000
        if minutes < 90 { return "about \(minutes) minute\(minutes == 1 ? "" : "s")" }
        let hours = (minutes + 30) / 60
        if hours < 48 { return "about \(hours) hours" }
        return "about \((hours + 12) / 24) days"
    }

    /// Why the web list on this phone may be out of date. `raw` is the
    /// core's reason, which names versions, never a site.
    public static func warning(_ raw: String) -> String {
        if raw.contains("inbox key") {
            return "The instance holds another key for this phone, so new web lists may not reach it. Faro keeps the list it has. (\(raw))"
        }
        return "Faro refused the last web list the instance sent and keeps the one it has. Check your list in the web app. (\(raw))"
    }

    /// A category of the domain list, as the Choices screen words it.
    public static func categoryWords(_ name: String) -> String {
        switch name {
        case "adult": return "adult sites"
        case "gambling": return "gambling sites"
        case "violence": return "violent sites"
        case "proxy_vpn": return "proxy and VPN sites"
        case "workarounds": return "archive and proxy sites"
        default: return "\(name) sites"
        }
    }
}
