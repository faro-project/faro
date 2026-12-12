import XCTest
@testable import FaroKit
@testable import FaroKitApp

final class ChoiceTextTests: XCTestCase {
    private func change(_ key: String, _ old: String?, _ new: String?) -> String {
        SettingChange(key: key, old: old, new: new).summary
    }

    func testSummariesReadInPlainWords() {
        XCTAssertEqual(change("ios.site", nil, "b.example"), "Block b.example")
        XCTAssertEqual(change("ios.site", "a.example", nil), "Stop blocking a.example")
        XCTAssertEqual(change("ios.category.gambling", "blocked", "allowed"), "Stop blocking gambling sites")
        XCTAssertEqual(change("ios.category.violence", "allowed", "blocked"), "Block violent sites")
        XCTAssertEqual(change("ios.app_rating", "12", "off"), "Remove the App Store age limit")
        XCTAssertEqual(change("ios.app_rating", "off", "9"), "Limit the App Store to 9+")
        XCTAssertEqual(change("ios.apps", "3", "2"), "Blocked apps: 3 to 2")
        XCTAssertEqual(change("ios.explicit_media", "on", "off"), "Allow explicit media")
        XCTAssertEqual(change("ios.delay_hours", "48", "30"), "Wait 30 hours before loosening")
    }

    func testTheWebListsChangesReadInPlainWords() {
        XCTAssertEqual(change("block.site", nil, "b.example"), "Block b.example")
        XCTAssertEqual(change("block.site", "a.example", nil), "Stop blocking a.example")
        XCTAssertEqual(change("block.category.gambling", "blocked", "allowed"), "Stop blocking gambling sites")
        XCTAssertEqual(change("block.category.adult", "allowed", "blocked"), "Block adult sites")
        XCTAssertEqual(change("block.allowed", nil, "ok.example"), "Allow ok.example whatever its category")
        XCTAssertEqual(change("block.allowed", "ok.example", nil), "Stop allowing ok.example")
        XCTAssertEqual(change("block.delay_hours", "48", "30"), "Wait 30 hours before unblocking from the web list")
        // A shorter delay in an older list is read as a day.
        XCTAssertEqual(change("block.delay_hours", "24", "0"), "Wait 24 hours before unblocking from the web list")
        XCTAssertEqual(change("block.delay_hours", "24", "1.5"), "Change the web list's wait before unblocking")
    }

    func testTheDelayReadsInTheSingularAndWithoutAWait() {
        XCTAssertEqual(ChoiceText.delay(0), "No wait")
        XCTAssertEqual(ChoiceText.delay(1), "1 hour")
        XCTAssertEqual(ChoiceText.delay(72), "72 hours")
        XCTAssertEqual(change("ios.delay_hours", "24", "0"), "No wait before loosening")
    }
}
