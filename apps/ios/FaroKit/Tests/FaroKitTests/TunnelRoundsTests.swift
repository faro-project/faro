import XCTest

@testable import FaroKitApp

private final class FakeWork: TunnelWork {
    var calls: [String] = []
    var pending = false
    /// Whether an upload succeeds.
    var online = true
    var recordsBurst = false
    var queuedTamper = false

    /// Whether the next web list step records an event (a list arrived, an
    /// unblock took effect).
    var webListEvent = false

    func refreshFromCore() { calls.append("refresh") }
    func heartbeat(_ state: TunnelHeartbeatState) { calls.append("heartbeat \(state)") }
    func syncWebList() {
        calls.append("web list sync")
        if webListEvent { pending = true; webListEvent = false }
    }
    func webListTick() {
        calls.append("web list tick")
        if webListEvent { pending = true; webListEvent = false }
    }
    func recordQueuedTamper() {
        calls.append("tamper")
        if queuedTamper { pending = true; queuedTamper = false }
    }
    func flushBursts() {
        calls.append("bursts")
        if recordsBurst { pending = true; recordsBurst = false }
    }
    var integrityFailure = false
    func checkIntegrity() {
        calls.append("integrity")
        if integrityFailure { pending = true; integrityFailure = false }
    }
    func flushReports(filterOn: Bool) { calls.append("reports \(filterOn)") }
    func noteDohDropped(_ count: UInt64) { calls.append("doh \(count)") }
    func hasPending() -> Bool { pending }
    func uploadPending() {
        calls.append("upload")
        if online { pending = false }
    }
}

final class TunnelRoundsTests: XCTestCase {
    func testMinuteUploadsABurstItRecorded() {
        let w = FakeWork()
        w.recordsBurst = true
        TunnelRounds.run(.minute, on: w)
        XCTAssertEqual(w.calls, ["web list tick", "tamper", "bursts", "integrity", "upload"])
        XCTAssertFalse(w.pending)
    }

    func testAMissingDomainListIsReportedAndSentAtStart() {
        let w = FakeWork()
        w.integrityFailure = true
        TunnelRounds.run(.start, on: w)
        XCTAssertEqual(w.calls, ["refresh", "heartbeat active", "web list sync", "tamper", "integrity", "upload"])
        XCTAssertFalse(w.pending)
    }

    func testNothingPendingMeansNoUpload() {
        let w = FakeWork()
        let ticks: [TunnelTick] = [.start, .wake, .sleep, .stop(switchedOff: true), .minute, .heartbeat, .flush(dohDropped: 0)]
        for tick in ticks { TunnelRounds.run(tick, on: w) }
        XCTAssertFalse(w.calls.contains("upload"))
    }

    /// The tamper path used to retry only when it had just drained a request.
    func testFailedUploadIsRetriedWhenTheLedgerIsEmpty() {
        let w = FakeWork()
        w.queuedTamper = true
        w.online = false
        TunnelRounds.run(.minute, on: w)
        XCTAssertTrue(w.pending)
        // The next minute: nothing new is queued, the outbox still holds it.
        w.online = true
        w.calls = []
        TunnelRounds.run(.minute, on: w)
        XCTAssertEqual(w.calls, ["web list tick", "tamper", "bursts", "integrity", "upload"])
        XCTAssertFalse(w.pending)
    }

    func testHeartbeatTickUploadsAWaitingOutbox() {
        let w = FakeWork()
        w.pending = true
        TunnelRounds.run(.heartbeat, on: w)
        XCTAssertEqual(w.calls, ["heartbeat active", "web list sync", "upload"])
    }

    /// A list the heartbeat named is fetched, checked and applied in the
    /// same round, and its events go out before the round ends.
    func testAWebListTheHeartbeatNamedIsSyncedAndItsEventsSent() {
        let w = FakeWork()
        w.webListEvent = true
        TunnelRounds.run(.heartbeat, on: w)
        XCTAssertEqual(w.calls, ["heartbeat active", "web list sync", "upload"])
        XCTAssertFalse(w.pending)
        w.calls = []
        TunnelRounds.run(.wake, on: w)
        XCTAssertEqual(w.calls, ["heartbeat active", "web list sync", "tamper"])
    }

    /// An unblock whose wait ended takes effect within the minute, and
    /// allies hear of it in the same round.
    func testAWebListUnblockAppliesAndIsSentWithinTheMinute() {
        let w = FakeWork()
        w.webListEvent = true
        TunnelRounds.run(.minute, on: w)
        XCTAssertEqual(w.calls, ["web list tick", "tamper", "bursts", "integrity", "upload"])
        XCTAssertFalse(w.pending)
    }

    func testFlushRoundSendsReportsAfterRecordingThem() {
        let w = FakeWork()
        w.pending = true
        TunnelRounds.run(.flush(dohDropped: 3), on: w)
        XCTAssertEqual(w.calls, ["refresh", "reports true", "doh 3", "upload"])
    }

    func testSleepAndStopSendBeforeTheyFinish() {
        let w = FakeWork()
        w.pending = true
        TunnelRounds.run(.sleep, on: w)
        XCTAssertEqual(w.calls, ["heartbeat sleeping", "reports true", "upload"])
        w.calls = []
        w.pending = true
        TunnelRounds.run(.stop(switchedOff: true), on: w)
        XCTAssertEqual(w.calls, ["tamper", "reports false", "upload"])
    }

    func testPeriodsMatchTheDocumentedCadence() {
        XCTAssertEqual(TunnelRounds.minute, 60)
        XCTAssertEqual(TunnelRounds.heartbeat, 300)
        XCTAssertEqual(TunnelRounds.flush, 600)
    }
}
