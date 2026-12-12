import Darwin
import Foundation

/// The settings, the pending changes and the events waiting to be sent,
/// kept in the app group and changed under one `flock`, so the app, the
/// tunnel and the monitor never act on a half-written state. The lock is
/// held only for file reads and writes, never across a call into the core:
/// iOS ends a process that is suspended while holding a lock on a file in a
/// shared container.
///
/// The rules of the unblock delay are not here: every step goes through a
/// `LooseningEngine` (the Rust core, `faro_core::loosening`), which takes the
/// saved texts and returns the new ones. This type keeps the files and the
/// lock. The monitor extension has no engine: it only reads the settings.
public struct ChoicesStore: Sendable {
    public let group: AppGroup
    let engine: LooseningEngine?

    public init(group: AppGroup, engine: LooseningEngine? = nil) {
        self.group = group
        self.engine = engine
    }

    /// How long a claim on an event holds before another process may take
    /// it (`faro_core::loosening::CLAIM_LEASE_MS`).
    public static let claimLeaseMs: Int64 = 2 * 60 * 1000

    public var pendingFile: URL { group.root.appendingPathComponent("pending.json") }
    /// The pending file the old Swift code wrote, kept for one release
    /// after the first start of a build with the core's state machine.
    public var oldPendingFile: URL { group.root.appendingPathComponent("pending.json.v1") }
    /// What the first start's migration couldn't keep, until the member has seen it.
    var noticeFile: URL { group.root.appendingPathComponent("migration-notice.json") }
    var lockFile: URL { group.root.appendingPathComponent("choices.lock") }

    public enum StoreError: Error, Equatable {
        /// No settings file yet: setup hasn't reached Screen Time.
        case notSetUp
        case lockFailed
        /// This process has no engine (the monitor extension).
        case noEngine
    }

    /// The settings in force and the loosenings waiting, for showing.
    /// Never changes anything. Without an engine nothing is waiting to
    /// show, and the settings are still read.
    public func read(nowMs: Int64) throws -> (settings: FaroSettings, waiting: [WaitingChange]) {
        try locked {
            guard let settings = try SettingsStore(group: group).load() else { throw StoreError.notSetUp }
            guard let engine else { return (settings, []) }
            let waiting = try engine.waiting(pendingJSON: pendingText(), nowMs: nowMs)
            return (settings, waiting.sorted { ($0.takesEffectAtMs, $0.id) < ($1.takesEffectAtMs, $1.id) })
        }
    }

    /// Setup: makes sure there are settings, writing the defaults only when
    /// there are none. Redoing a setup step never resets the member's choices.
    public func ensureSettings() throws -> FaroSettings {
        try locked {
            let store = SettingsStore(group: group)
            if let existing = try store.load() { return existing }
            try store.save(.default)
            try Backups.write(TunnelConfig.filterJSON(for: .default), to: group.filterConfigFile)
            return .default
        }
    }

    private func locked<T>(_ body: () throws -> T) throws -> T {
        try FileManager.default.createDirectory(at: group.root, withIntermediateDirectories: true)
        return try withFileLock(lockFile, failure: StoreError.lockFailed) { _ in try body() }
    }

    private func settingsText() throws -> String {
        guard FileManager.default.fileExists(atPath: group.settingsFile.path) else { throw StoreError.notSetUp }
        return String(decoding: try Data(contentsOf: group.settingsFile), as: UTF8.self)
    }

    private func pendingText() -> String {
        (try? Data(contentsOf: pendingFile)).map { String(decoding: $0, as: UTF8.self) } ?? ""
    }

    private func requireEngine() throws -> LooseningEngine {
        guard let engine else { throw StoreError.noEngine }
        return engine
    }

    /// Writes what a step produced, in the order that fails safe: the
    /// pending file (keeping an old Swift one aside, once), then the
    /// settings file and the DNS filter's file next to it. Nothing is
    /// written when the engine threw, so a file from a newer Faro is
    /// never overwritten.
    private func save(_ step: EngineStep, engine: LooseningEngine, oldPending: String) throws {
        if step.pendingJSON != oldPending {
            if engine.isOldFormat(pendingJSON: oldPending), !FileManager.default.fileExists(atPath: oldPendingFile.path) {
                try Backups.write(Data(oldPending.utf8), to: oldPendingFile)
            }
            try Backups.write(Data(step.pendingJSON.utf8), to: pendingFile)
        }
        if step.settingsChanged {
            try Backups.write(Data(step.settingsJSON.utf8), to: group.settingsFile)
            let settings = try JSONDecoder().decode(FaroSettings.self, from: Data(step.settingsJSON.utf8))
            try Backups.write(TunnelConfig.filterJSON(for: settings), to: group.filterConfigFile)
        }
        if let m = step.migration, m.cancelled > 0 || m.lost > 0 {
            try Backups.write(try JSONEncoder().encode(m), to: noticeFile)
        }
    }

    // MARK: What each process does

    /// The app: the member saved their choices.
    public func submit(_ draft: FaroSettings, nowMs: Int64) throws -> SubmitResult {
        let engine = try requireEngine()
        let draftJSON = String(decoding: try JSONEncoder().encode(draft), as: UTF8.self)
        return try locked {
            let settings = try settingsText(), pending = pendingText()
            let out = try engine.submit(settingsJSON: settings, pendingJSON: pending, draftJSON: draftJSON, nowMs: nowMs)
            try save(out.step, engine: engine, oldPending: pending)
            return out.result
        }
    }

    /// The app and the tunnel: apply what is due, and carry an old pending
    /// file over on the first start. Returns the settings if they changed,
    /// so the caller can re-apply them. (The monitor extension doesn't: it
    /// can't link the core, and re-applies the settings file as it is.)
    public func applyDue(nowMs: Int64) throws -> FaroSettings? {
        let engine = try requireEngine()
        return try locked {
            let settings = try settingsText(), pending = pendingText()
            let step = try engine.applyDue(settingsJSON: settings, pendingJSON: pending, nowMs: nowMs)
            try save(step, engine: engine, oldPending: pending)
            guard step.settingsChanged else { return nil }
            return try JSONDecoder().decode(FaroSettings.self, from: Data(step.settingsJSON.utf8))
        }
    }

    /// The app: the member cancelled a waiting loosening.
    public func cancel(_ id: String, nowMs: Int64) throws -> CancelResult {
        let engine = try requireEngine()
        return try locked {
            let settings = try settingsText(), pending = pendingText()
            let out = try engine.cancel(settingsJSON: settings, pendingJSON: pending, id: id, nowMs: nowMs)
            try save(out.step, engine: engine, oldPending: pending)
            return out.result
        }
    }

    /// The app or the tunnel: take the events to send.
    public func claimEvents(nowMs: Int64) throws -> [SettingsEvent] {
        let engine = try requireEngine()
        return try locked {
            let pending = pendingText()
            let out = try engine.claimEvents(pendingJSON: pending, nowMs: nowMs)
            if out.pendingJSON != pending {
                if engine.isOldFormat(pendingJSON: pending), !FileManager.default.fileExists(atPath: oldPendingFile.path) {
                    try Backups.write(Data(pending.utf8), to: oldPendingFile)
                }
                try Backups.write(Data(out.pendingJSON.utf8), to: pendingFile)
            }
            return out.events
        }
    }

    public func completeEvents(_ ids: Set<String>, nowMs: Int64 = ChoicesStore.now()) throws {
        let engine = try requireEngine()
        try locked {
            let text = try engine.completeEvents(pendingJSON: pendingText(), ids: Array(ids), nowMs: nowMs)
            try Backups.write(Data(text.utf8), to: pendingFile)
        }
    }

    public func releaseEvents(_ ids: Set<String>, nowMs: Int64 = ChoicesStore.now()) throws {
        let engine = try requireEngine()
        try locked {
            let text = try engine.releaseEvents(pendingJSON: pendingText(), ids: Array(ids), nowMs: nowMs)
            try Backups.write(Data(text.utf8), to: pendingFile)
        }
    }

    public static func now() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    // MARK: The first start's migration

    /// What the migration of an old pending file couldn't keep, if the
    /// member hasn't been told: those changes were cancelled (their allies
    /// were told) and have to be asked for again.
    public func migrationNotice() -> LooseningMigration? {
        (try? Data(contentsOf: noticeFile)).flatMap { try? JSONDecoder().decode(LooseningMigration.self, from: $0) }
    }

    public func clearMigrationNotice() {
        try? FileManager.default.removeItem(at: noticeFile)
    }
}
