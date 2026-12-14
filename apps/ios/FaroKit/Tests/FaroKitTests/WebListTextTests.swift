import XCTest
@testable import FaroKitApp

final class WebListTextTests: XCTestCase {
    func testTheStatusLineSaysNothingWithoutAList() {
        XCTAssertNil(WebListText.statusLine(listVersion: nil, waiting: 0, paused: false))
        XCTAssertEqual(WebListText.statusLine(listVersion: 3, waiting: 0, paused: false), "Your web list is on this phone")
        XCTAssertEqual(WebListText.statusLine(listVersion: 3, waiting: 1, paused: false), "Web list: 1 unblock waiting")
        XCTAssertEqual(
            WebListText.statusLine(listVersion: 3, waiting: 2, paused: true),
            "Web list: 2 unblocks waiting, paused until Faro reaches your instance")
    }

    func testTheSummaryCountsSitesAndNamesCategories() {
        XCTAssertEqual(
            WebListText.summary(version: 4, sites: 12, categories: ["proxy_vpn", "gambling"], allowed: 1),
            "Version 4: 12 sites, gambling sites, proxy and VPN sites, 1 allowed site")
        XCTAssertEqual(WebListText.summary(version: 1, sites: 1, categories: [], allowed: 0), "Version 1: 1 site")
        XCTAssertEqual(WebListText.categoryWords("workarounds"), "archive and proxy sites")
        XCTAssertEqual(WebListText.summary(version: nil, sites: 0, categories: [], allowed: 0), WebListText.noListYet)
    }

    func testTheDelayIsNeverUnderADay() {
        XCTAssertEqual(WebListText.delay(hours: 48), "Unblocking waits 48 hours")
        XCTAssertEqual(WebListText.delay(hours: 0), "Unblocking waits 24 hours")
    }

    func testAWaitingUnblockReadsAsATimeOrAsPaused() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertTrue(WebListText.waiting(remainingMs: 3_600_000, paused: false, now: now).hasPrefix("Unblocks around "))
        XCTAssertEqual(
            WebListText.waiting(remainingMs: 5 * 3_600_000, paused: true, now: now),
            "Paused since the phone restarted: it goes on once Faro reaches your instance, with about 5 hours left.")
    }

    func testWhatIsLeftIsRounded() {
        XCTAssertEqual(WebListText.left(1), "about 1 minute")
        XCTAssertEqual(WebListText.left(45 * 60_000), "about 45 minutes")
        XCTAssertEqual(WebListText.left(23 * 3_600_000 + 50 * 60_000), "about 24 hours")
        XCTAssertEqual(WebListText.left(60 * 3_600_000), "about 3 days")
    }

    func testWarningsKeepTheCoresReason() {
        XCTAssertTrue(WebListText.warning("block list rollback: have version 3, got version 2")
            .hasSuffix("(block list rollback: have version 3, got version 2)"))
        XCTAssertTrue(WebListText.warning("the instance holds a newer inbox key for this device")
            .hasPrefix("The instance holds another key"))
    }
}
