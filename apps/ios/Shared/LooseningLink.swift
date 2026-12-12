import FaroKit
import Foundation

// Compiled into Faro and FaroTunnel only, the two targets that link the
// Rust core (docs/IOS.md §13). The monitor extension never sees this file:
// it has no engine and applies nothing (`ChoicesStore`).

/// `LooseningEngine` on the Rust core's functions (`faro-mobile`'s
/// `loosening` module, which run `faro_core::loosening` with the `ios.*`
/// rules). Pure over the saved text: no file, clock or database is touched.
struct RustLoosening: LooseningEngine {
    func submit(settingsJSON: String, pendingJSON: String, draftJSON: String, nowMs: Int64) throws
        -> (step: EngineStep, result: SubmitResult)
    {
        let o = try iosSubmit(settingsJson: settingsJSON, pendingJson: pendingJSON, draftJson: draftJSON, nowMs: nowMs)
        return (
            Self.step(o.state),
            SubmitResult(
                appliedNow: Int(o.appliedNow), waiting: o.waiting.map(Self.waiting),
                loosenedNow: Int(o.loosenedNow), superseded: Int(o.superseded)))
    }

    func applyDue(settingsJSON: String, pendingJSON: String, nowMs: Int64) throws -> EngineStep {
        Self.step(try iosApplyDue(settingsJson: settingsJSON, pendingJson: pendingJSON, nowMs: nowMs))
    }

    func cancel(settingsJSON: String, pendingJSON: String, id: String, nowMs: Int64) throws
        -> (step: EngineStep, result: CancelResult)
    {
        let o = try iosCancel(settingsJson: settingsJSON, pendingJson: pendingJSON, id: id, nowMs: nowMs)
        let result: CancelResult
        switch o.result {
        case .cancelled: result = .cancelled
        case .alreadyApplied: result = .alreadyApplied
        case .notFound: result = .notFound
        }
        return (Self.step(o.state), result)
    }

    func waiting(pendingJSON: String, nowMs: Int64) throws -> [WaitingChange] {
        try iosWaiting(pendingJson: pendingJSON, nowMs: nowMs).map(Self.waiting)
    }

    func isOldFormat(pendingJSON: String) -> Bool {
        iosPendingIsOldFormat(pendingJson: pendingJSON)
    }

    func claimEvents(pendingJSON: String, nowMs: Int64) throws
        -> (pendingJSON: String, migration: LooseningMigration?, events: [SettingsEvent])
    {
        let o = try iosClaimEvents(pendingJson: pendingJSON, nowMs: nowMs)
        let events = o.events.map { e in
            SettingsEvent(
                id: e.id, changes: e.changes.map(Self.change),
                pending: e.pending.map {
                    SettingsEvent.PendingFields(
                        requestedAtMs: $0.requestedAtMs, takesEffectAtMs: $0.takesEffectAtMs,
                        cancelledAtMs: $0.cancelledAtMs, delaySecs: $0.delaySecs,
                        announcesRequest: $0.announcesRequest ?? false)
                })
        }
        return (o.pendingJson, o.migration.map(Self.migration), events)
    }

    func completeEvents(pendingJSON: String, ids: [String], nowMs: Int64) throws -> String {
        try iosCompleteEvents(pendingJson: pendingJSON, ids: ids, nowMs: nowMs)
    }

    func releaseEvents(pendingJSON: String, ids: [String], nowMs: Int64) throws -> String {
        try iosReleaseEvents(pendingJson: pendingJSON, ids: ids, nowMs: nowMs)
    }

    // MARK: From the core's records

    static func step(_ s: LooseningState) -> EngineStep {
        EngineStep(
            settingsJSON: s.settingsJson, pendingJSON: s.pendingJson, settingsChanged: s.settingsChanged,
            migration: s.migration.map(migration))
    }

    static func migration(_ m: Migration) -> LooseningMigration {
        LooseningMigration(kept: Int(m.kept), cancelled: Int(m.cancelled), lost: Int(m.lost))
    }

    static func change(_ c: SettingChangeRecord) -> SettingChange {
        SettingChange(key: c.key, old: c.oldValue, new: c.newValue)
    }

    static func waiting(_ w: WaitingLoosening) -> WaitingChange {
        WaitingChange(
            id: w.id, requestedAtMs: w.requestedAtMs, takesEffectAtMs: w.takesEffectAtMs,
            delaySecs: Int64(w.delaySecs), changes: w.changes.map(change))
    }
}
