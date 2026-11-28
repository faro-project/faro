import XCTest
@testable import FaroKitApp

final class ReachOutTextTests: XCTestCase {
    func testSentCountsTheAllies() {
        XCTAssertEqual(ReachOutText.message(for: .sent(recipients: 1)),
                       "Sent. Your ally was told you're reaching out.")
        XCTAssertEqual(ReachOutText.message(for: .sent(recipients: 3)),
                       "Sent. Your 3 allies were told you're reaching out.")
        XCTAssertEqual(ReachOutText.detail(for: .sent(recipients: 2)),
                       "You'll see who answers in the web app.")
        XCTAssertTrue(ReachOutText.isSuccess(.sent(recipients: 2)))
    }

    func testEveryOtherOutcomeSaysSomethingAndIsNotASuccess() {
        let others: [ReachOutOutcome] = [.noAllies, .tooMany, .notApproved, .notAllowed, .unreachable]
        for o in others {
            XCTAssertFalse(ReachOutText.message(for: o).isEmpty)
            XCTAssertFalse(ReachOutText.isSuccess(o))
            XCTAssertNil(ReachOutText.detail(for: o))
            XCTAssertEqual(ReachOutText.announcement(for: o), ReachOutText.message(for: o))
        }
        XCTAssertTrue(ReachOutText.message(for: .unreachable).contains("Nothing was sent"))
        XCTAssertTrue(ReachOutText.message(for: .tooMany).contains("3 times in the last hour"))
        XCTAssertEqual(ReachOutText.announcement(for: .sent(recipients: 1)),
                       "Sent. Your ally was told you're reaching out. You'll see who answers in the web app.")
    }

    func testOnlyAnApprovedPhoneThatIsStayingCanReachOut() {
        XCTAssertTrue(ReachOutText.isAvailable(enrolled: true, approved: true, leaving: false))
        XCTAssertFalse(ReachOutText.isAvailable(enrolled: true, approved: false, leaving: false))
        XCTAssertFalse(ReachOutText.isAvailable(enrolled: false, approved: false, leaving: false))
        XCTAssertFalse(ReachOutText.isAvailable(enrolled: true, approved: true, leaving: true))
    }
}
