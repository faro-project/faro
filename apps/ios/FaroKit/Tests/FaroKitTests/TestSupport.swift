import XCTest

/// A test case with an empty folder of its own, removed afterwards: the app
/// group's root for the stores under test.
class TemporaryRootTestCase: XCTestCase {
    var root: URL!

    /// The start of the folder's name, so a leftover one says whose it was.
    var rootPrefix: String { "faro-test" }

    override func setUpWithError() throws {
        try super.setUpWithError()
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(rootPrefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: root)
        super.tearDown()
    }
}
