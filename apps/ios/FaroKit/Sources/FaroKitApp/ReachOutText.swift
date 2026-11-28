import Foundation

/// How a one-tap Reach out ended, as the status screen tells it. The core's
/// `ReachOutResult` (UniFFI, compiled into the app only) maps one to one.
public enum ReachOutOutcome: Equatable, Sendable {
    case sent(recipients: Int)
    case noAllies
    case tooMany
    case notApproved
    case notAllowed
    case unreachable
}

/// The words for each outcome and the confirmation (docs/IOS.md, "Reach out").
public enum ReachOutText {
    public static let sectionTitle = "Struggling?"
    public static let explanation =
        "Tell your allies you're reaching out. They're told right away, without any details."
    public static let buttonTitle = "Reach out"
    public static let sendingTitle = "Telling your allies"

    public static let confirmTitle = "Reach out to your allies?"
    public static let confirmMessage =
        "They'll get an urgent alert right away that you're reaching out. It carries no message. They can answer in the Faro web app."
    public static let confirmSend = "Reach out"
    public static let confirmChoose = "Choose who, or write a message"
    public static let confirmCancel = "Cancel"

    public static let openWebApp = "Open the web app"
    public static let answersHint = "You'll see who answers in the web app."

    /// The line under the button.
    public static func message(for outcome: ReachOutOutcome) -> String {
        switch outcome {
        case .sent(let n):
            return n == 1
                ? "Sent. Your ally was told you're reaching out."
                : "Sent. Your \(n) allies were told you're reaching out."
        case .noAllies:
            return "You don't have any allies yet, so there's nobody to tell. You can reach out to a group in the web app."
        case .tooMany:
            return "You've reached out 3 times in the last hour, the most Faro sends at once. Try again later, or open the web app to see who answered."
        case .notApproved:
            return "This phone isn't approved yet, so it can't reach out for you. Reach out from the web app instead."
        case .notAllowed:
            return "Faro can't reach out for your account from this phone. Open the web app to see why."
        case .unreachable:
            return "Couldn't reach your Faro instance. Nothing was sent. Try again, or reach out from the web app."
        }
    }

    /// A second line, where the answers are in the web app.
    public static func detail(for outcome: ReachOutOutcome) -> String? {
        if case .sent = outcome { return answersHint }
        return nil
    }

    /// Success is a calm note; "nothing was sent" is something to act on.
    public static func isSuccess(_ outcome: ReachOutOutcome) -> Bool {
        if case .sent = outcome { return true }
        return false
    }

    /// What VoiceOver announces.
    public static func announcement(for outcome: ReachOutOutcome) -> String {
        [message(for: outcome), detail(for: outcome)].compactMap { $0 }.joined(separator: " ")
    }

    /// The section shows once the phone is enrolled and approved, and not
    /// while Leave Faro is under way (a leaving phone sends nothing more).
    public static func isAvailable(enrolled: Bool, approved: Bool, leaving: Bool) -> Bool {
        enrolled && approved && !leaving
    }
}
