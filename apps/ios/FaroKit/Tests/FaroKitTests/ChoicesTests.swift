import XCTest
@testable import FaroKit
@testable import FaroKitApp

// The state machine itself (the choice diff, pending changes, the clock's
// edges, the old file's migration) is tested where it lives, in Rust:
// `crates/faro-mobile/tests/loosening.rs` and `faro-core`'s `loosening`
// tests, which carry these cases over one for one. What is tested here is
// what Swift keeps: the files, the lock and the hand-off to the engine.

/// An engine that returns what it is told and remembers what it was given.
private final class FakeEngine: LooseningEngine, @unchecked Sendable {
    var step = EngineStep(settingsJSON: "{}", pendingJSON: "{\"v\":2}", settingsChanged: false)
    var old = false
    var fail: Error?
    private(set) var seen: [(settings: String, pending: String)] = []

    func submit(settingsJSON: String, pendingJSON: String, draftJSON: String, nowMs: Int64) throws
        -> (step: EngineStep, result: SubmitResult)
    {
        try record(settingsJSON, pendingJSON)
        return (step, SubmitResult(appliedNow: 1))
    }
    func applyDue(settingsJSON: String, pendingJSON: String, nowMs: Int64) throws -> EngineStep {
        try record(settingsJSON, pendingJSON)
        return step
    }
    func cancel(settingsJSON: String, pendingJSON: String, id: String, nowMs: Int64) throws
        -> (step: EngineStep, result: CancelResult)
    {
        try record(settingsJSON, pendingJSON)
        return (step, .cancelled)
    }
    func waiting(pendingJSON: String, nowMs: Int64) throws -> [WaitingChange] {
        [WaitingChange(id: "b", requestedAtMs: 0, takesEffectAtMs: 2, delaySecs: 1, changes: []),
         WaitingChange(id: "a", requestedAtMs: 0, takesEffectAtMs: 1, delaySecs: 1, changes: [])]
    }
    func isOldFormat(pendingJSON: String) -> Bool { old }
    func claimEvents(pendingJSON: String, nowMs: Int64) throws
        -> (pendingJSON: String, migration: LooseningMigration?, events: [SettingsEvent])
    {
        (step.pendingJSON, nil, [])
    }
    func completeEvents(pendingJSON: String, ids: [String], nowMs: Int64) throws -> String { "{\"done\":true}" }
    func releaseEvents(pendingJSON: String, ids: [String], nowMs: Int64) throws -> String { pendingJSON }

    private func record(_ s: String, _ p: String) throws {
        if let fail { throw fail }
        seen.append((s, p))
    }
}

/// The store: the lock, the files, and the hand-off between processes.
final class ChoicesStoreTests: TemporaryRootTestCase {
    override var rootPrefix: String { "faro-choices" }
    private let t0: Int64 = 1_800_000_000_000

    private func store(
        _ engine: LooseningEngine?, settings: FaroSettings? = FaroSettings(loosenDelayHours: 24)
    ) throws -> ChoicesStore {
        let group = AppGroup(root: root)
        if let settings { try SettingsStore(group: group).save(settings) }
        return ChoicesStore(group: group, engine: engine)
    }

    func testNothingToDoBeforeSetup() throws {
        let s = try store(FakeEngine(), settings: nil)
        XCTAssertThrowsError(try s.read(nowMs: t0)) { XCTAssertEqual($0 as? ChoicesStore.StoreError, .notSetUp) }
        XCTAssertThrowsError(try s.applyDue(nowMs: t0)) { XCTAssertEqual($0 as? ChoicesStore.StoreError, .notSetUp) }
    }

    func testTheMonitorHasNoEngineAndOnlyReads() throws {
        let s = try store(nil)
        let r = try s.read(nowMs: t0)
        XCTAssertEqual(r.settings.loosenDelayHours, 24)
        XCTAssertTrue(r.waiting.isEmpty)
        XCTAssertThrowsError(try s.applyDue(nowMs: t0)) { XCTAssertEqual($0 as? ChoicesStore.StoreError, .noEngine) }
    }

    func testWaitingIsSoonestFirst() throws {
        XCTAssertEqual(try store(FakeEngine()).read(nowMs: t0).waiting.map(\.id), ["a", "b"])
    }

    func testAStepThatChangesTheSettingsWritesThemAndTheFilterFile() throws {
        let e = FakeEngine()
        var changed = FaroSettings(loosenDelayHours: 24)
        changed.blockedCategories = ["gambling"]
        changed.extraBlockedDomains = ["bad.example"]
        e.step = EngineStep(settingsJSON: changed.jsonText, pendingJSON: "{\"v\":2}", settingsChanged: true)
        let s = try store(e)
        let applied = try s.applyDue(nowMs: t0)
        XCTAssertEqual(applied?.blockedCategories, ["gambling"])
        XCTAssertEqual(try SettingsStore(group: s.group).load()?.blockedCategories, ["gambling"])
        let filter = try JSONSerialization.jsonObject(with: Data(contentsOf: s.group.filterConfigFile)) as? [String: Any]
        XCTAssertEqual(filter?["categories"] as? [String], ["gambling"])
        XCTAssertEqual(filter?["block"] as? [String], ["bad.example"])
        XCTAssertEqual(try String(contentsOf: s.pendingFile), "{\"v\":2}")
    }

    func testAStepThatChangesNothingLeavesTheFilesAlone() throws {
        let e = FakeEngine()
        e.step = EngineStep(settingsJSON: "{}", pendingJSON: "", settingsChanged: false)
        let s = try store(e)
        let before = try Data(contentsOf: s.group.settingsFile)
        XCTAssertNil(try s.applyDue(nowMs: t0))
        XCTAssertEqual(try Data(contentsOf: s.group.settingsFile), before)
        XCTAssertFalse(FileManager.default.fileExists(atPath: s.pendingFile.path), "same text: nothing written")
        XCTAssertFalse(FileManager.default.fileExists(atPath: s.group.filterConfigFile.path))
    }

    func testTheEngineSeesTheFilesAsTheyAre() throws {
        let e = FakeEngine()
        let s = try store(e)
        try Data("PENDING".utf8).write(to: s.pendingFile)
        _ = try s.applyDue(nowMs: t0)
        XCTAssertEqual(e.seen.first?.pending, "PENDING")
        XCTAssertTrue(e.seen.first?.settings.contains("loosenDelayHours") == true)
    }

    func testAnOldPendingFileIsKeptAsV1Once() throws {
        let e = FakeEngine()
        e.old = true
        let s = try store(e)
        try Data("OLD".utf8).write(to: s.pendingFile)
        _ = try s.applyDue(nowMs: t0)
        XCTAssertEqual(try String(contentsOf: s.oldPendingFile), "OLD")
        XCTAssertEqual(try String(contentsOf: s.pendingFile), "{\"v\":2}")
        // Not overwritten by a later step.
        try Data("OLD2".utf8).write(to: s.pendingFile)
        e.step = EngineStep(settingsJSON: "{}", pendingJSON: "{\"v\":3}", settingsChanged: false)
        _ = try s.applyDue(nowMs: t0)
        XCTAssertEqual(try String(contentsOf: s.oldPendingFile), "OLD")
    }

    func testWhenTheEngineRefusesNothingIsWritten() throws {
        struct Refused: Error {}
        let e = FakeEngine()
        e.fail = Refused()
        let s = try store(e)
        try Data(#"{"version":99}"#.utf8).write(to: s.pendingFile)
        XCTAssertThrowsError(try s.submit(FaroSettings(blockedCategories: ["gambling"]), nowMs: t0))
        XCTAssertEqual(try String(contentsOf: s.pendingFile), #"{"version":99}"#)
    }

    func testWhatTheMigrationCouldNotKeepIsShownUntilDismissed() throws {
        let e = FakeEngine()
        e.step = EngineStep(
            settingsJSON: "{}", pendingJSON: "{}", settingsChanged: false,
            migration: LooseningMigration(kept: 1, cancelled: 1, lost: 0))
        let s = try store(e)
        XCTAssertNil(s.migrationNotice())
        _ = try s.applyDue(nowMs: t0)
        XCTAssertEqual(s.migrationNotice()?.cancelled, 1)
        s.clearMigrationNotice()
        XCTAssertNil(s.migrationNotice())
    }

    func testCompleteWritesWhatTheEngineReturns() throws {
        let s = try store(FakeEngine())
        try s.completeEvents(["x"], nowMs: t0)
        XCTAssertEqual(try String(contentsOf: s.pendingFile), "{\"done\":true}")
    }

    func testAnOldSettingsFileStillReads() throws {
        let old = #"{"version":1,"extraBlockedDomains":[],"allowedDomains":[],"denyAppRemoval":true,"denyExplicitContent":true,"requireAutomaticDateAndTime":true}"#
        try Data(old.utf8).write(to: AppGroup(root: root).settingsFile)
        let loaded = try SettingsStore(group: AppGroup(root: root)).load()
        XCTAssertEqual(loaded?.loosenDelayHours, 24)
        XCTAssertEqual(loaded?.blockedCategories, [])
        XCTAssertEqual(loaded?.generation, 0)
    }
}

final class TunnelConfigTests: XCTestCase {
    func testFilterJSONHasTheChoicesAndOnlyValidNames() throws {
        var s = FaroSettings.default
        s.blockedCategories = ["gambling", "bogus"]
        s.extraBlockedDomains = ["Bad.Example", "not a host", "https://other.example/path"]
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: TunnelConfig.filterJSON(for: s)) as? [String: Any])
        XCTAssertEqual(obj["categories"] as? [String], ["gambling"])
        XCTAssertEqual(obj["block"] as? [String], ["bad.example", "other.example"])
        XCTAssertEqual(obj["allow"] as? [String], [])
        XCTAssertNil(obj["instance_host"])
    }

    func testProviderConfigurationIsAPropertyList() throws {
        var s = FaroSettings.default
        s.blockedCategories = ["gambling"]
        s.generation = 4
        let cfg = TunnelConfig.providerConfiguration(for: s)
        XCTAssertTrue(PropertyListSerialization.propertyList(cfg, isValidFor: .binary))
        XCTAssertEqual(cfg[TunnelConfig.generationKey] as? Int, 4)
    }

    func testTheTunnelPrefersTheProviderConfiguration() {
        let provider: [String: Any] = ["filter": "{\"categories\":[\"gambling\"]}", "generation": 3]
        // Before the first unlock: only the copy can be read.
        XCTAssertEqual(TunnelConfig.choose(provider: provider, fileJSON: nil, fileGeneration: nil),
                       "{\"categories\":[\"gambling\"]}")
        // After it, with the same generation: still the copy.
        XCTAssertEqual(TunnelConfig.choose(provider: provider, fileJSON: "{}", fileGeneration: 3),
                       "{\"categories\":[\"gambling\"]}")
        // A loosening applied by the monitor or the tunnel since: the file is newer.
        XCTAssertEqual(TunnelConfig.choose(provider: provider, fileJSON: "{}", fileGeneration: 4), "{}")
    }

    func testFallbacks() {
        XCTAssertEqual(TunnelConfig.choose(provider: nil, fileJSON: "{}", fileGeneration: 1), "{}")
        XCTAssertNil(TunnelConfig.choose(provider: nil, fileJSON: nil, fileGeneration: nil))
        XCTAssertNil(TunnelConfig.choose(provider: ["filter": 5], fileJSON: nil, fileGeneration: nil))
        XCTAssertEqual(TunnelConfig.choose(provider: ["filter": "{}"], fileJSON: nil, fileGeneration: nil), "{}")
    }

    func testTheWebListCopyIsAPropertyListWithItsVersion() throws {
        let web = TunnelConfig.WebPart(json: "{\"block\":[\"web.example\"]}", version: 7)
        let cfg = TunnelConfig.providerConfiguration(for: .default, web: web)
        XCTAssertTrue(PropertyListSerialization.propertyList(cfg, isValidFor: .binary))
        XCTAssertEqual(cfg[TunnelConfig.webFilterKey] as? String, web.json)
        XCTAssertEqual(TunnelConfig.webListVersion(cfg), 7)
        // Without a list: no copy, as before.
        let none = TunnelConfig.providerConfiguration(for: .default)
        XCTAssertNil(none[TunnelConfig.webFilterKey])
        XCTAssertNil(TunnelConfig.webListVersion(none))
    }

    func testTheTunnelTakesTheWebListFromTheCoreWhenItCanReadIt() {
        let provider: [String: Any] = ["webFilter": "{\"block\":[\"old.example\"]}", "webListVersion": 3]
        let core = TunnelConfig.WebPart(json: "{\"block\":[\"new.example\"]}", version: 4)
        XCTAssertEqual(TunnelConfig.chooseWeb(provider: provider, core: core), core.json)
        // Before the first unlock: the copy.
        XCTAssertEqual(TunnelConfig.chooseWeb(provider: provider, core: nil), "{\"block\":[\"old.example\"]}")
        XCTAssertNil(TunnelConfig.chooseWeb(provider: nil, core: nil))
        // A core with no list says so, whatever the copy holds.
        let empty = TunnelConfig.WebPart(json: "{}", version: nil)
        XCTAssertEqual(TunnelConfig.chooseWeb(provider: provider, core: empty), "{}")
    }

    func testTheCopyIsSavedAgainOnlyWhenTheChoicesChanged() {
        var s = FaroSettings.default
        s.generation = 2
        let web = TunnelConfig.WebPart(json: "{}", version: 1)
        let a = TunnelConfig.providerConfiguration(for: s, web: web)
        XCTAssertTrue(TunnelConfig.sameChoices(a, TunnelConfig.providerConfiguration(for: s, web: web)))
        XCTAssertFalse(TunnelConfig.sameChoices(a, TunnelConfig.providerConfiguration(for: s)))
        XCTAssertFalse(TunnelConfig.sameChoices(
            a, TunnelConfig.providerConfiguration(for: s, web: .init(json: "{}", version: 2))))
        s.generation = 3
        XCTAssertFalse(TunnelConfig.sameChoices(a, TunnelConfig.providerConfiguration(for: s, web: web)))
        XCTAssertFalse(TunnelConfig.sameChoices(nil, a))
    }

    func testPlanCarriesTheShieldTokensSorted() {
        var s = FaroSettings.default
        s.shieldApps = ["b", "a", "a"]
        s.shieldWebDomainCategories = ["z"]
        let plan = ScreenTimePlan(s)
        XCTAssertEqual(plan.shieldApps, ["a", "b"])
        XCTAssertEqual(plan.shieldWebDomainCategories, ["z"])
        XCTAssertEqual(plan.shieldAppCategories, [])
    }
}
