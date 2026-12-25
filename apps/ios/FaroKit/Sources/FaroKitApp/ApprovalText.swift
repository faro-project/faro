import Foundation

/// The words of the screen that waits for the member to approve this phone.
/// After a link that carried a secret (PROTOCOL.md §5.3) the web app approves
/// the phone without a comparison, by itself if the page that made the link
/// is still open. The phone can't tell whether it is, so both ways are named
/// and the fingerprint stays on the screen, below.
public struct ApprovalText: Equatable, Sendable {
    public let title: String
    public let body: String
    /// What the codes are for, shown under them.
    public let compare: String
    /// Whether the member key fingerprint is shown too.
    public let showsMemberKey: Bool

    /// `linkProofSent` is the core's `EnrolledDevice.linkProofSent`;
    /// `memberKeyChecked` is whether the link named the member key, which the
    /// core then checked.
    public init(linkProofSent: Bool, memberKeyChecked: Bool) {
        guard linkProofSent else {
            title = "Waiting for you to approve"
            body = "This phone is added but doesn't count yet. Open the Faro web app on a computer and approve it there."
            compare = "Before you approve, check that the web app shows the same device key fingerprint, and that the member key fingerprint matches the one under Your keys in Settings."
            showsMemberKey = true
            return
        }
        title = "Waiting for approval"
        body = "This phone is added. If the Faro page you made the link on is still open, it approves this phone by itself within a few seconds. Otherwise, open Computers in the Faro web app and choose Approve."
        showsMemberKey = !memberKeyChecked
        compare = memberKeyChecked
            ? "You only need this if the web app asks for a fingerprint."
            : "You only need the device key fingerprint if the web app asks for it. Do check that the member key fingerprint matches the one under Your keys in Settings."
    }
}
