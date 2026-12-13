import XCTest
@testable import FaroKit
@testable import FaroKitApp

final class ProblemReportTextTests: XCTestCase {
    func testMarkerAges() {
        XCTAssertEqual(ProblemReportText.age(of: nil, nowMs: 0), "never set")
        XCTAssertEqual(ProblemReportText.age(of: 1_000, nowMs: 31_000), "30 seconds ago")
        XCTAssertEqual(ProblemReportText.age(of: 0, nowMs: 10 * 60_000), "10 minutes ago")
        XCTAssertEqual(ProblemReportText.age(of: 0, nowMs: 5 * 3_600_000), "5 hours ago")
        XCTAssertEqual(ProblemReportText.age(of: 0, nowMs: 3 * 86_400_000), "3 days ago")
    }

    func testTimesAreUTC() {
        XCTAssertEqual(ProblemReportText.time(1_797_090_856_000), "2026-12-12T15:54:16Z")
    }

    func testPermissionsListEveryFact() {
        let p = ProblemReportText.Permissions(
            screenTime: true, vpn: "connected", onDemand: false, notifications: true,
            tunnelAliveMs: 0, tunnelRestingMs: nil, monitorAliveMs: 0)
        let text = ProblemReportText.permissions(p, nowMs: 120_000)
        XCTAssertTrue(text.contains("screen time authorized: yes"))
        XCTAssertTrue(text.contains("connect on demand: no"))
        XCTAssertTrue(text.contains("tunnel alive marker: 2 minutes ago"))
        XCTAssertTrue(text.contains("tunnel resting marker: never set"))
    }

    func testTamperNamesKindsAndTimesOnly() {
        var book = TamperBook()
        book.sawOff(.filterOff(.otherVpn), nowMs: 1_797_090_856_000)
        let text = ProblemReportText.tamper(book)
        XCTAssertTrue(text.contains("queued: filter_off.other_vpn at 2026-12-12T15:54:16Z"))
        XCTAssertTrue(text.contains("filter off since 2026-12-12T15:54:16Z"))
        XCTAssertEqual(ProblemReportText.tamper(TamperBook()), "")
    }

    func testBlockingCountsAndTimesButNamesNothing() {
        let change = WaitingChange(
            id: "a", requestedAtMs: 0, takesEffectAtMs: 1_797_090_856_000, delaySecs: 86_400, changes: [])
        let text = ProblemReportText.blocking(delayHours: 24, waiting: [change])
        XCTAssertEqual(
            text,
            "this phone's unblock delay: 24 hours\nunblocks waiting: 1\n  due 2026-12-12T15:54:16Z\n")
    }

    func testBlockingCountsTheWebListWithoutNamingASite() {
        let web = ProblemReportText.WebListFacts(
            listVersion: 3, latestVersion: 4, sites: 12, categories: 1, allowed: 2, delayHours: 48,
            waitingRemainingMs: [7_200_000, 60_000], clockPaused: true, inboxKeyPublished: true,
            warning: "block list rollback: have version 3, got version 2")
        let text = ProblemReportText.blocking(delayHours: 24, waiting: [], web: web)
        XCTAssertEqual(
            text,
            """
            this phone's unblock delay: 24 hours
            unblocks waiting: 0
            web block list in force: version 3
            web block list the instance names: version 4
            web block list: 12 sites, 1 categories, 2 allowed sites
            web block list's unblock delay: 48 hours
            web block list unblocks waiting: 2 (paused until the instance is reached)
              1 minutes left
              120 minutes left
            inbox key published: yes
            web block list warning: block list rollback: have version 3, got version 2

            """)
        let none = ProblemReportText.WebListFacts(
            listVersion: nil, latestVersion: nil, sites: 0, categories: 0, allowed: 0, delayHours: 0,
            waitingRemainingMs: [], clockPaused: false, inboxKeyPublished: false, warning: nil)
        XCTAssertTrue(ProblemReportText.blocking(delayHours: 24, waiting: [], web: none)
            .contains("web block list in force: none\n"))
    }

    func testSystemNeverHoldsAName() {
        let text = ProblemReportText.system(
            osVersion: "26.1", model: "iPhone17,1", freeBytes: 12_300_000_000, lowPower: true, network: "Wi-Fi")
        XCTAssertEqual(
            text,
            "ios: 26.1\nmodel: iPhone17,1\nfree storage: 12.3 GB\nlow power mode: yes\nnetwork: Wi-Fi\n")
    }
}
