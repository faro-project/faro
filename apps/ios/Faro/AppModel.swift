import FaroKit
import FaroKitApp
import Foundation
import NetworkExtension
import SwiftUI

/// Everything the screens show and do. Calls into the Rust core block, so
/// each runs on a background queue and the results come back here.
@MainActor
final class AppModel: ObservableObject {
    @Published private(set) var flow = SetupFlow()
    @Published private(set) var preview: InstancePreview?
    @Published private(set) var enrolledDevice: EnrolledDevice?
    @Published private(set) var status: CoreStatus?
    @Published private(set) var busy = false
    /// Set when the member taps the monthly notification.
    @Published var showingNotice = false
    @Published private(set) var screenTimeOn = false
    @Published private(set) var vpnStatus: NEVPNStatus?
    @Published private(set) var onDemandOn = false
    @Published private(set) var notificationsOn = true
    @Published private(set) var loaded = false
    /// Who this phone reports to, from the recipient list the member signed.
    @Published private(set) var recipients: RecipientsInfo?
    /// Leave Faro, once the member has started it.
    @Published private(set) var leave: LeaveFlow?
    /// The settings in force, and the loosenings waiting to take effect.
    @Published private(set) var settings: FaroSettings?
    @Published private(set) var pending: [WaitingChange] = []
    /// What the first start's migration of an old pending file couldn't keep
    /// (docs/IOS.md §9): cancelled, so the member has to ask again.
    @Published private(set) var migrationNotice: LooseningMigration?
    @Published var choicesError: String?
    /// Whether events (a loosening asked for or cancelled, say) still wait
    /// in the outbox, so the allies have not been told yet.
    @Published private(set) var eventsQueued = false
    /// A Reach out is on its way; the button waits.
    @Published private(set) var reachingOut = false
    /// How the last Reach out ended, shown under the button.
    @Published private(set) var reachOutOutcome: ReachOutOutcome?
    /// The member's web block list on this phone (docs/IOS.md §9, "The web
    /// list joins the Choices"), as the core last stepped it.
    @Published private(set) var webList: WebListStatus?

    let notices = NoticeTapHandler()
    private var group: AppGroup?
    private var core: FaroCore?
    private var progressStore: SetupProgressStore?
    private var choicesStore: ChoicesStore?
    /// Whether the web list was synced with `force` since launch (the inbox
    /// key published again and the list fetched, as a computer does at start).
    private var webListSynced = false

    init() {
        let group = AppGroup.container() ?? AppModel.fallbackGroup()
        self.group = group
        if let group {
            progressStore = SetupProgressStore(group: group)
            choicesStore = ChoicesStore(group: group, engine: RustLoosening())
        }
        notices.onNotice = { [weak self] in self?.showingNotice = true }
    }

    /// Unsigned builds (and the Simulator without the entitlement) have no
    /// app group container; use a folder in Application Support so the app
    /// still runs. A signed build never takes this path.
    static func fallbackGroup() -> AppGroup? {
        guard let base = try? FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        else { return nil }
        return AppGroup(root: base.appendingPathComponent("faro-dev-group", isDirectory: true))
    }

    // MARK: Loading

    /// Reads where this phone stands and picks the first screen.
    func load() async {
        guard let group else {
            loaded = true
            flow.apply(.failed("Faro can't find a place to keep its files on this phone."))
            return
        }
        let result: Result<CoreStatus, Error> = await Task.detached {
            Result { try CoreLink.open(group: group).status() }
        }.value
        switch result {
        case .success(let s):
            status = s
            flow = SetupFlow.resume(
                enrolled: s.enrolled, approved: s.approved,
                progress: progressStore?.load() ?? SetupProgress())
            leave = LeaveFlow.resume(leaving: s.leaving, goodbyeDelivered: s.goodbyeDelivered)
        case .failure(let e):
            flow = SetupFlow()
            flow.apply(.failed(describe(e)))
        }
        loaded = true
        if leave?.mayLift == true {
            await lift()
            return
        }
        await refreshPlatformState()
        await watch()
    }

    func refreshPlatformState() async {
        screenTimeOn = ScreenTime.isAuthorized
        vpnStatus = await TunnelInstaller.status()
        onDemandOn = await TunnelInstaller.onDemandIsOn()
        notificationsOn = await NoticeScheduler.notificationsAllowed()
    }

    func refreshStatus() async {
        guard let core = try? openCore() else { return }
        if let s = try? await Task.detached(operation: { try core.status() }).value { status = s }
        await refreshPlatformState()
        await refreshChoices()
    }

    // MARK: Watching (docs/IOS.md §10.2)

    /// Each time the app comes forward (after the first load).
    func foreground() async {
        guard loaded else { return }
        if leave != nil { return }
        if flow.step == .done {
            await refreshStatus()
            await watch()
        } else if progressStore?.load().screenTimeDone == true, ScreenTime.isAuthorized {
            // Mid-setup: keep the settings applied (docs/IOS.md §6.3).
            ScreenTimeEnforcer.reapplySavedSettings(group: group)
        }
    }

    /// What the app checks each time it comes forward, once setup is done:
    /// Screen Time authorization, the "faro" store (re-applied), Faro's VPN
    /// configuration (`NEVPNManager` status, with the best cause if the
    /// filter is off), and the context signals. What it finds goes into the
    /// tamper ledger with what the monitor and the tunnel found, and is
    /// recorded and uploaded from here, with a heartbeat (§10.1: the app
    /// checks in whenever it runs, so a phone whose tunnel is off still
    /// does).
    func watch() async {
        guard leave == nil, flow.step == .done, let group, let s = status, s.approved, !s.leaving,
              let core = try? openCore()
        else { return }
        let ledger = TamperLedger(group: group)
        let progress = progressStore?.load() ?? SetupProgress()

        if progress.screenTimeDone {
            var verdict = try? ledger.update {
                $0.sawScreenTime(approved: ScreenTime.isAuthorized, source: .app, nowMs: Self.nowMs())
            }
            if verdict == .recheck {
                try? await Task.sleep(nanoseconds: 3_000_000_000)
                verdict = try? ledger.update {
                    $0.sawScreenTime(approved: ScreenTime.isAuthorized, source: .app, nowMs: Self.nowMs())
                }
            }
            if ScreenTimeEnforcer.reapplyAndCheck(group: group, ledger: ledger, nowMs: Self.nowMs()) {
                ScreenTimeEnforcer.startMonitoring()
            }
        }

        var otherVPN = false
        var filterOn: Bool?
        if progress.tunnelDone, let vpn = await TunnelInstaller.snapshot() {
            otherVPN = vpn.otherVPN
            let now = Self.nowMs()
            // The app is in front of the member: a tunnel that has been
            // quiet for a while with a network to start on isn't waiting.
            let verdict = FilterVerdict.of(
                vpn, tunnelAliveMs: Markers(group: group).read(MarkerName.tunnelAlive), nowMs: now)
            filterOn = verdict == .on
            switch verdict {
            case .on: _ = try? ledger.update { $0.sawOn(.filter) }
            case .off(let cause): _ = try? ledger.update { $0.sawOff(.filterOff(cause), nowMs: now) }
            case .waiting: break
            }
        }

        let jailbroken = DeviceContext.jailbreakSuspected()
        let screenTimeOn = progress.screenTimeDone ? ScreenTime.isAuthorized : nil
        let forceWebList = !webListSynced
        let (info, webSynced) = await Task.detached { () -> (RecipientsInfo?, Bool) in
            TamperLink.drain(ledger, into: core)
            // The report's protection timeline, as the app sees it now.
            if let filterOn { try? core.recordProtectionSample(screenTimeOn: screenTimeOn, filterOn: filterOn) }
            let now = TamperLink.nowMs()
            if otherVPN {
                TamperLink.context(.otherVpn, named: ContextName.otherVPN, ledger: ledger, core: core, nowMs: now)
            }
            if jailbroken {
                TamperLink.context(
                    .jailbreakSuspected, named: ContextName.jailbreakSuspected, ledger: ledger, core: core,
                    nowMs: now)
            }
            _ = try? core.heartbeat(state: .active)
            // The web block list after the heartbeat, which named its latest
            // version. The first time since launch with `force`: the inbox
            // key is published again and the list fetched whatever the
            // heartbeat said. Its events go out with the upload below.
            let webSynced = (try? core.syncWebList(force: forceWebList)) != nil
            _ = try? core.uploadPending()
            return (try? core.allies(), webSynced)
        }.value
        if webSynced { webListSynced = true }
        if let info { await useRecipients(info) }
        await refreshStatus()
    }

    /// Who Faro reports to, fresh from the instance if it can be reached
    /// (a newer list the member signed is adopted), else as stored.
    func refreshRecipients() async {
        guard let core = try? openCore(), status?.approved == true, status?.leaving != true else { return }
        let info = await Task.detached { () -> RecipientsInfo? in
            _ = try? core.uploadPending()
            return try? core.allies()
        }.value
        if let info { await useRecipients(info) }
    }

    private func useRecipients(_ info: RecipientsInfo) async {
        let changed = recipients != info
        recipients = info
        // The monthly notice names them too, so it is rescheduled with the
        // current list.
        if changed, leave == nil, flow.step == .done { await scheduleNotice() }
    }

    // MARK: Leave Faro (docs/IOS.md §12)

    func beginLeave() {
        guard leave == nil, status?.enrolled == true else { return }
        leave = LeaveFlow()
    }

    /// Back out, while nothing has been sent.
    func cancelLeave() {
        if leave?.canCancel == true { leave = nil }
    }

    func confirmLeave() async {
        guard leave?.step == .confirm else { return }
        leave?.apply(.confirmed)
        await sayGoodbye()
    }

    func retryLeave() async {
        guard case .notDelivered = leave?.step else { return }
        leave?.apply(.retry)
        await sayGoodbye()
    }

    /// Sends the goodbye and waits for the instance to have it. Nothing is
    /// lifted unless it does: offline, the member is told and can try again.
    private func sayGoodbye() async {
        guard let group, let core = try? openCore() else {
            leave?.apply(.unreachable("Faro can't open its files on this phone."))
            return
        }
        let ledger = TamperLedger(group: group)
        let result = await Task.detached { () -> Result<GoodbyeOutcome, Error> in
            // What the watchers found goes before the goodbye.
            TamperLink.drain(ledger, into: core)
            return Result { try core.goodbye(deliverWithinSecs: 30) }
        }.value
        switch result {
        case .success(.delivered), .success(.alreadyRetired), .success(.notActivated), .success(.notEnrolled):
            leave?.apply(.delivered)
            await lift()
        case .success(.queued(_, let error)):
            leave?.apply(.queued(
                "Faro couldn't confirm that your allies were told. Check your connection and try again. (\(error))"))
        case .failure(let e):
            leave?.apply(.unreachable(describe(e)))
        }
        await refreshStatus()
    }

    /// Lifts the protection, only once the goodbye is delivered: the
    /// watchers stand down, the monitor stops, the store is emptied (which
    /// lifts `denyAppRemoval`), the VPN configuration is removed. Safe to
    /// run again after a relaunch.
    private func lift() async {
        guard leave?.mayLift == true, let group else { return }
        try? TamperLedger(group: group).update { $0.standDown() }
        ScreenTimeEnforcer.liftEverything()
        try? FileManager.default.removeItem(at: group.settingsFile)
        NoticeScheduler.cancel()
        var leftovers: [String] = []
        do {
            try await TunnelInstaller.remove()
        } catch {
            leftovers.append("Faro's VPN is still listed. Remove it in Settings, General, VPN & Device Management.")
        }
        leave?.apply(.lifted(leftovers: leftovers))
        await refreshPlatformState()
    }

    private func openCore() throws -> FaroCore {
        if let core { return core }
        guard let group else { throw SetupError("Faro can't find a place to keep its files.") }
        let c = try CoreLink.open(group: group)
        core = c
        return c
    }

    // MARK: Setup steps

    func acceptCosts() { flow.apply(.acceptedCosts) }
    func back() { flow.apply(.back) }

    /// A link from the camera, the URL scheme or the pasteboard. Asks the
    /// instance who it is, then shows it for the member to confirm.
    func receive(link text: String) async {
        guard flow.step == .costs || flow.step == .link || flow.step == .confirmInstance else { return }
        guard let link = EnrollLinkFinder.find(in: text) else {
            if flow.step == .costs { flow.apply(.acceptedCosts) }
            flow.apply(.failed("That isn't a Faro enrollment link. It starts with faro://enroll."))
            return
        }
        if flow.step == .costs { flow.apply(.acceptedCosts) }
        if flow.step == .confirmInstance { flow.apply(.back) }
        guard flow.apply(.linkGiven(link)) else { return }
        await run {
            let core = try self.openCore()
            let p = try await Task.detached { try core.previewEnrollment(link: link.text) }.value
            self.preview = p
        } onError: { message in
            self.flow.apply(.back)
            self.flow.apply(.failed(message))
        }
    }

    func confirmInstance() { flow.apply(.instanceConfirmed) }

    func enroll(deviceName: String) async {
        guard flow.apply(.deviceNamed(deviceName)), flow.step == .enrolling,
              let link = flow.link, let name = flow.deviceName, let fingerprint = preview?.identityFingerprint
        else { return }
        await run {
            let core = try self.openCore()
            let device = try await Task.detached {
                try core.enroll(link: link.text, deviceName: name, identityFingerprint: fingerprint)
            }.value
            self.enrolledDevice = device
            // A new enrollment walks through every step again, even if the
            // progress came from an earlier one (a backup restored onto
            // this phone, whose Screen Time and VPN permission it lacks).
            try? self.progressStore?.save(SetupProgress(enrolledAtMs: Int64(Date().timeIntervalSince1970 * 1000)))
            // A new enrollment starts a new book of what was reported.
            if let group = self.group { try? TamperLedger(group: group).reset() }
            self.flow.apply(.enrolled)
        } onError: { message in
            self.flow.apply(.failed(message))
        }
        await refreshStatus()
    }

    /// Checks once whether the member approved this phone.
    func pollApproval() async {
        guard flow.step == .waitingForApproval, let core = try? openCore() else { return }
        let result = await Task.detached { Result { try core.pollApproval() } }.value
        switch result {
        case .success(.approved):
            flow.apply(.approved)
            await refreshStatus()
        case .success(.pending):
            break
        case .failure(let e):
            // Transient network trouble shouldn't alarm anyone: keep waiting.
            if case FaroError.Network = e { break }
            flow.apply(.failed(describe(e)))
        }
    }

    func authorizeScreenTime() async {
        guard flow.step == .screenTime else { return }
        await run {
            guard let choices = self.choicesStore else { throw SetupError("Faro can't find a place to keep its files.") }
            try await ScreenTime.authorize(choices: choices)
            try self.progressStore?.update { $0.screenTimeDone = true }
            // The app has now read it approved, so it can tell a revocation.
            if let group = self.group {
                _ = try? TamperLedger(group: group).update {
                    $0.sawScreenTime(approved: true, source: .app, nowMs: Self.nowMs())
                }
            }
            self.flow.apply(.screenTimeAuthorized)
        } onError: { message in
            self.flow.apply(.failed(message))
        }
        await refreshPlatformState()
    }

    func installTunnel() async {
        guard flow.step == .tunnel else { return }
        await run {
            try await TunnelInstaller.install(
                instanceName: self.status?.instanceName ?? "",
                settings: try? self.choicesStore?.read(nowMs: Self.nowMs()).settings,
                web: await self.refreshWebList())
            try self.progressStore?.update { $0.tunnelDone = true }
            self.flow.apply(.tunnelInstalled)
            await self.scheduleNotice()
        } onError: { message in
            self.flow.apply(.failed(message))
        }
        await refreshPlatformState()
    }

    /// Schedules the monthly notice from the enrollment date.
    func scheduleNotice() async {
        let ms = progressStore?.load().enrolledAtMs
        let enrolled = ms.map { Date(timeIntervalSince1970: Double($0) / 1000) } ?? Date()
        notificationsOn = await NoticeScheduler.schedule(enrolledAt: enrolled, recipients: recipients)
    }

    /// When the next monthly notice is due, for the status screen.
    var nextNotice: Date? {
        guard let ms = progressStore?.load().enrolledAtMs else { return nil }
        return MonthlyNotice.nextFire(
            enrolledAt: Date(timeIntervalSince1970: Double(ms) / 1000), after: Date())
    }

    /// Setup for a part that came undone later (Screen Time revoked, the
    /// VPN removed): walk back to that step from the status screen.
    func redo(_ step: SetupStep) {
        guard step == .screenTime || step == .tunnel else { return }
        flow = SetupFlow(step: step)
    }

    func finishRedo() { flow = SetupFlow(step: .done) }

    // MARK: What is blocked (docs/IOS.md §9)

    private static func nowMs() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    /// Brings the choices up to date: applies a loosening whose time has
    /// come, writes the settings to Screen Time and the tunnel's
    /// configuration, and sends the events that are waiting.
    func refreshChoices() async {
        guard let store = choicesStore else { return }
        if let changed = try? store.applyDue(nowMs: Self.nowMs()), screenTimeOn {
            ScreenTimeEnforcer.apply(changed)
        }
        guard let snapshot = try? store.read(nowMs: Self.nowMs()) else { return }
        settings = snapshot.settings
        pending = snapshot.waiting
        migrationNotice = store.migrationNotice()
        let web = await refreshWebList()
        await TunnelInstaller.updateProviderConfiguration(snapshot.settings, web: web)
        await sendSettingsEvents()
    }

    /// Steps the web block list (an unblock whose wait is over takes effect
    /// here too, and its events are recorded), reads it for the screens,
    /// and returns the list in force for the VPN configuration's copy;
    /// `nil` when it can't be read, and the copy there stands.
    @discardableResult
    func refreshWebList() async -> TunnelConfig.WebPart? {
        guard let s = status, s.enrolled, !s.leaving, let core = try? openCore() else {
            webList = nil
            return nil
        }
        let group = self.group
        let (list, filter) = await Task.detached { () -> (WebListStatus?, WebFilter?) in
            let list = (try? core.webListTick()) ?? (try? core.webListStatus())
            // The member's words for the shield, for the list in force; none
            // when the saved list can't be read (docs/BLOCKING.md §9.1).
            if let group { ShieldWordsFile.save((try? core.shieldWords())?.text, group: group) }
            return (list, try? core.webFilter())
        }.value
        webList = list
        return filter.map { TunnelConfig.WebPart(json: $0.configJson, version: $0.listVersion) }
    }

    /// Turns the settings events in the app group into `settings_change`
    /// events, if the core can sign them now.
    func sendSettingsEvents() async {
        guard let group, let core = try? openCore() else { return }
        await Task.detached { SettingsEventSender.send(group: group, core: core) }.value
    }

    /// Sends what the outbox holds and notes whether anything is left.
    /// Returns true if nothing waits afterwards (also when there was
    /// nothing to send). Blocks on the network off the main thread.
    @discardableResult
    func uploadNow() async -> Bool {
        guard let core = try? openCore() else { return false }
        let left = await Task.detached { () -> Bool in
            do { _ = try core.uploadPending() } catch {}
            return (try? core.hasPending()) ?? true
        }.value
        eventsQueued = left
        return !left
    }

    /// One tap on Reach out: tells the allies once, without a message
    /// (PROTOCOL.md §11.5). Never retried here or in the core: a lost answer
    /// must not alert everyone twice, so the member taps again themselves.
    /// The core blocks on the network, so it runs off the main thread.
    func reachOut() async {
        guard !reachingOut else { return }
        reachingOut = true
        reachOutOutcome = nil
        defer { reachingOut = false }
        guard let core = try? openCore() else {
            reachOutOutcome = .unreachable
            return
        }
        let outcome = await Task.detached { () -> ReachOutOutcome in
            do {
                switch try core.reachOut() {
                case .sent(let n): return .sent(recipients: Int(n))
                case .noAllies: return .noAllies
                case .tooMany: return .tooMany
                case .notApproved: return .notApproved
                case .notAllowed: return .notAllowed
                case .unreachable: return .unreachable
                }
            } catch FaroError.NotApproved {
                return .notApproved
            } catch {
                // Nothing was sent (the core refused before the request).
                return .unreachable
            }
        }.value
        reachOutOutcome = outcome
        UIAccessibility.post(notification: .announcement, argument: ReachOutText.announcement(for: outcome))
    }

    /// The member saved their choices. Tightening applies at once; loosening
    /// waits for the delay (the core's `faro_core::loosening`).
    @discardableResult
    func saveChoices(_ draft: FaroSettings) async -> SubmitResult? {
        guard let store = choicesStore else { return nil }
        do {
            let result = try store.submit(draft, nowMs: Self.nowMs())
            if screenTimeOn, let s = try? store.read(nowMs: Self.nowMs()).settings { ScreenTimeEnforcer.apply(s) }
            choicesError = nil
            await refreshChoices()
            // The loosening's request goes out now, not with the next
            // tamper or the next time the app is opened.
            await uploadNow()
            return result
        } catch {
            choicesError = "Couldn't save your choices: \(error.localizedDescription)"
            return nil
        }
    }

    func dismissMigrationNotice() {
        choicesStore?.clearMigrationNotice()
        migrationNotice = nil
    }

    func cancelPending(_ id: String) async {
        guard let store = choicesStore else { return }
        switch try? store.cancel(id, nowMs: Self.nowMs()) {
        case .alreadyApplied?:
            choicesError = "That change had already taken effect."
        case nil:
            choicesError = "Couldn't cancel that change."
        default:
            choicesError = nil
        }
        if screenTimeOn, let s = try? store.read(nowMs: Self.nowMs()).settings { ScreenTimeEnforcer.apply(s) }
        await refreshChoices()
        await uploadNow()
    }

    // MARK: Report a problem (docs/PARITY.md §6)

    /// Gathers what only the app can read, hands it to the core, and gets
    /// back the report built and redacted. Nothing is written or sent.
    func problemReport() async throws -> ProblemReport {
        guard let group else { throw SetupError("Faro can't find a place to keep its files.") }
        let core = try openCore()
        let nowMs = Self.nowMs()
        let markers = Markers(group: group)
        let permissions = ProblemReportText.permissions(
            ProblemReportText.Permissions(
                screenTime: ScreenTime.isAuthorized,
                vpn: vpnWords,
                onDemand: onDemandOn,
                notifications: notificationsOn,
                tunnelAliveMs: markers.read(MarkerName.tunnelAlive),
                tunnelRestingMs: markers.read(MarkerName.tunnelResting),
                monitorAliveMs: markers.read(MarkerName.monitorAlive)),
            nowMs: nowMs)
        let system = ProblemReportText.system(
            osVersion: DeviceFacts.osVersion, model: DeviceFacts.modelIdentifier,
            freeBytes: DeviceFacts.freeBytes, lowPower: DeviceFacts.lowPowerMode,
            network: await DeviceFacts.networkKind())
        let facts = ReportFacts(
            appVersion: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "unknown",
            status: ProblemReportText.status(
                setupStep: flow.step.rawValue, eventsQueued: eventsQueued,
                choicesWaiting: pending.count, leaving: leave != nil),
            permissions: permissions,
            system: system,
            tamper: ProblemReportText.tamper(TamperLedger(group: group).read()),
            blocking: ProblemReportText.blocking(
                delayHours: settings?.loosenDelayHours ?? FaroSettings.defaultLoosenDelayHours,
                waiting: pending,
                web: webList.map(Self.facts)),
            privatePeople: [])
        return try await Task.detached { try core.problemReport(facts: facts) }.value
    }

    /// The web block list as the report counts it: never a site.
    private static func facts(_ w: WebListStatus) -> ProblemReportText.WebListFacts {
        ProblemReportText.WebListFacts(
            listVersion: w.listVersion, latestVersion: w.latestVersion, sites: Int(w.sites),
            categories: w.categories.count, allowed: Int(w.allowed), delayHours: Int(w.delayHours),
            waitingRemainingMs: w.waiting.map(\.remainingMs), clockPaused: w.clockPaused,
            inboxKeyPublished: w.inboxKeyPublished, warning: w.warning)
    }

    /// The VPN configuration in the words the report uses.
    private var vpnWords: String {
        switch vpnStatus {
        case .connected: return "connected"
        case .connecting, .reasserting: return "starting"
        case .disconnecting: return "stopping"
        case .invalid, nil: return "not set up"
        default: return "off"
        }
    }

    // MARK: Helpers


    private func run(_ work: () async throws -> Void, onError: (String) -> Void) async {
        busy = true
        defer { busy = false }
        do { try await work() } catch { onError(describe(error)) }
    }

    private func describe(_ error: Error) -> String {
        switch error {
        case FaroError.NotEnrolled: return "This phone isn't enrolled yet."
        case FaroError.NotApproved: return "This phone hasn't been approved yet."
        case FaroError.AlreadyEnrolled(let instance):
            return "This phone is already enrolled with \(instance)."
        case FaroError.Network(let m): return "Couldn't reach the instance. Check your connection and try again. (\(m))"
        // The same words as the Android app's.
        case FaroError.Certificate(let m):
            return "Couldn't verify this instance's certificate. The address answered, but with a certificate this phone doesn't trust, so Faro sent nothing to it. If the address is right, tell your instance's operator: the certificate may have expired, or be for another name. (\(m))"
        case FaroError.KeysLocked: return "Unlock the phone once and try again."
        case FaroError.Left: return "Faro is leaving this phone."
        case FaroError.InvalidLink(let m), FaroError.Instance(let m), FaroError.Integrity(let m),
             FaroError.Retired(let m), FaroError.KeyStore(let m), FaroError.Storage(let m),
             FaroError.Update(let m), FaroError.InvalidArgument(let m):
            return m
        default:
            return error.localizedDescription
        }
    }
}
