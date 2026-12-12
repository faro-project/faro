import Foundation

/// The unblock-delay rules (docs/IOS.md §9), which live in the Rust core
/// (`faro_core::loosening`, through `faro-mobile`'s `loosening` module).
/// FaroKit never links the core (the monitor extension has 6 MB), so the
/// app and the tunnel hand `ChoicesStore` an engine that calls it
/// (`Shared/LooseningLink.swift`). Every call is pure over text: the settings
/// file's text and the pending file's text go in with the time, the new
/// texts and what happened come out, and the store keeps the files and the
/// lock.

/// One setting change as allies and the member see it: its key and the
/// values before and after (`IosSettingKey`). Never an app, which is only
/// ever a count.
public struct SettingChange: Equatable, Sendable {
    public var key: String
    public var old: String?
    public var new: String?

    public init(key: String, old: String?, new: String?) {
        self.key = key
        self.old = old
        self.new = new
    }
}

/// A loosening that waits (docs/IOS.md §9): what the member asked for, and
/// when it takes effect. Times are Unix ms on the wall clock.
public struct WaitingChange: Equatable, Identifiable, Sendable {
    public var id: String
    public var requestedAtMs: Int64
    public var takesEffectAtMs: Int64
    /// The delay in force when it was asked for, in seconds.
    public var delaySecs: Int64
    public var changes: [SettingChange]

    public init(
        id: String, requestedAtMs: Int64, takesEffectAtMs: Int64, delaySecs: Int64, changes: [SettingChange]
    ) {
        self.id = id
        self.requestedAtMs = requestedAtMs
        self.takesEffectAtMs = takesEffectAtMs
        self.delaySecs = delaySecs
        self.changes = changes
    }
}

public enum CancelResult: Equatable, Sendable {
    case cancelled
    /// Its time had come, so it applied before the cancel could.
    case alreadyApplied
    case notFound
}

/// What `submit` did, for the screen to say.
public struct SubmitResult: Equatable, Sendable {
    /// How many changes block more and applied now.
    public var appliedNow = 0
    /// Loosenings that wait, as one or more waiting changes.
    public var waiting: [WaitingChange] = []
    /// Loosenings applied now because the delay is 0.
    public var loosenedNow = 0
    /// Waiting loosenings dropped because the member changed the same thing again.
    public var superseded = 0

    public var isEmpty: Bool { appliedNow == 0 && waiting.isEmpty && loosenedNow == 0 && superseded == 0 }

    public init(appliedNow: Int = 0, waiting: [WaitingChange] = [], loosenedNow: Int = 0, superseded: Int = 0) {
        self.appliedNow = appliedNow
        self.waiting = waiting
        self.loosenedNow = loosenedNow
        self.superseded = superseded
    }
}

/// What reading an old `pending.json` (written by the Swift state machine
/// before the core's) did.
public struct LooseningMigration: Codable, Equatable, Sendable {
    /// Waiting changes carried over, with their times.
    public var kept: Int
    /// Waiting changes that couldn't be converted: cancelled, and allies
    /// were told. The member has to ask for them again.
    public var cancelled: Int
    /// Entries that couldn't be read at all.
    public var lost: Int

    public init(kept: Int, cancelled: Int, lost: Int) {
        self.kept = kept
        self.cancelled = cancelled
        self.lost = lost
    }
}

/// The saved texts after a step.
public struct EngineStep: Equatable, Sendable {
    public var settingsJSON: String
    public var pendingJSON: String
    /// The settings in force changed.
    public var settingsChanged: Bool
    public var migration: LooseningMigration?

    public init(settingsJSON: String, pendingJSON: String, settingsChanged: Bool, migration: LooseningMigration? = nil) {
        self.settingsJSON = settingsJSON
        self.pendingJSON = pendingJSON
        self.settingsChanged = settingsChanged
        self.migration = migration
    }
}

/// A `settings_change` event to record: the changes, and what a loosening
/// adds to it. The core decides the urgency from `announcesRequest`.
public struct SettingsEvent: Equatable, Identifiable, Sendable {
    public var id: String
    public var changes: [SettingChange]
    /// `nil` for a tightening.
    public var pending: PendingFields?

    public struct PendingFields: Equatable, Sendable {
        public var requestedAtMs: Int64?
        public var takesEffectAtMs: Int64?
        public var cancelledAtMs: Int64?
        public var delaySecs: UInt64?
        /// This event tells allies an unblock was asked for.
        public var announcesRequest: Bool

        public init(
            requestedAtMs: Int64?, takesEffectAtMs: Int64?, cancelledAtMs: Int64?, delaySecs: UInt64?,
            announcesRequest: Bool
        ) {
            self.requestedAtMs = requestedAtMs
            self.takesEffectAtMs = takesEffectAtMs
            self.cancelledAtMs = cancelledAtMs
            self.delaySecs = delaySecs
            self.announcesRequest = announcesRequest
        }
    }

    public init(id: String, changes: [SettingChange], pending: PendingFields?) {
        self.id = id
        self.changes = changes
        self.pending = pending
    }
}

public protocol LooseningEngine: Sendable {
    /// The member saved their choices.
    func submit(settingsJSON: String, pendingJSON: String, draftJSON: String, nowMs: Int64) throws
        -> (step: EngineStep, result: SubmitResult)
    /// Applies what is due.
    func applyDue(settingsJSON: String, pendingJSON: String, nowMs: Int64) throws -> EngineStep
    func cancel(settingsJSON: String, pendingJSON: String, id: String, nowMs: Int64) throws
        -> (step: EngineStep, result: CancelResult)
    func waiting(pendingJSON: String, nowMs: Int64) throws -> [WaitingChange]
    /// Whether the pending text is an old Swift file.
    func isOldFormat(pendingJSON: String) -> Bool
    /// Takes the events nobody else is sending, marking them claimed.
    func claimEvents(pendingJSON: String, nowMs: Int64) throws
        -> (pendingJSON: String, migration: LooseningMigration?, events: [SettingsEvent])
    func completeEvents(pendingJSON: String, ids: [String], nowMs: Int64) throws -> String
    func releaseEvents(pendingJSON: String, ids: [String], nowMs: Int64) throws -> String
}
