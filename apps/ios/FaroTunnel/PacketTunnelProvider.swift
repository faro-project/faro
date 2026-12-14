import Darwin
import FamilyControls
import FaroKit
import FaroKitApp
import Network
import NetworkExtension
import os

private let log = Logger(subsystem: "org.faro-project.ios.tunnel", category: "tunnel")

/// The DNS filter's packet tunnel (docs/IOS.md §7, §10.1): a VPN in name
/// only. Only the DNS address and the known encrypted-DNS resolvers are
/// routed into it. Every DNS packet goes to the Rust `DnsFilter`, which
/// decides; this class only moves bytes between the packet flow and the
/// network's own resolvers, and keeps the timers:
///
/// * a heartbeat every 5 minutes while awake, `sleeping` from `sleep`, and
///   a fresh one on `wake`, all through the Rust core, which signs them
///   (skipped while the keys are locked: the filter never waits for them);
/// * the "tunnel alive" marker every minute while awake and filtering,
///   which the monitor extension and the app watch, and the "tunnel
///   resting" marker on sleep and when it stops for a reason that isn't the
///   member's;
/// * every minute: bursts of blocked lookups recorded as `flag` events, and
///   running without a domain list reported (`integrity_failure`, once);
/// * after every heartbeat: the member's web block list brought up to date
///   (`syncWebList`: the version the heartbeat named fetched, checked and
///   applied), and every minute its waiting unblocks stepped on the boot
///   clock (`webListTick`); the filter enforces the phone's own choices
///   joined to the web list in force (docs/IOS.md §9, "The web list joins
///   the Choices");
/// * every minute and on wake: Screen Time authorization read (the tunnel
///   watches layer 1, docs/IOS.md §10.2), and the tamper ledger's queued
///   requests recorded;
/// * at the end of every round (these, start, wake, sleep and stop):
///   whatever the outbox holds is uploaded (`TunnelRounds`), so a failed
///   upload is tried again the next minute;
/// * on stop: the reason, which says whether the member switched the
///   filter off and why (`FilterOff` at once);
/// * every 10 minutes: the ended counter buckets recorded as
///   `blocked_summary` events and the shield counters as `shield_summary`
///   (docs/IOS.md §7.5, once each however many processes or restarts), the
///   counters saved to the app group, the member's choices and a newer
///   installed domain list picked up, the encrypted-DNS drops noted as
///   context, and the memory left logged.
///
/// "Screen on" for a burst is `awake`: true from `wake`, false from `sleep`.
/// The tunnel sees the device only through those two callbacks, so a lookup
/// made while the phone is awake counts as made with the screen on.
///
/// Nothing here writes, logs or keeps a looked-up name.
final class PacketTunnelProvider: NEPacketTunnelProvider, TunnelWork {
    /// Packets, upstream sockets and the filter.
    private let queue = DispatchQueue(label: "org.faro-project.ios.tunnel.dns", qos: .userInitiated)
    /// Calls into the Rust core that block (database, network).
    private let coreQueue = DispatchQueue(label: "org.faro-project.ios.tunnel.core", qos: .utility)

    private let group = AppGroup.container()
    private let ledger = AppGroup.container().map(TamperLedger.init(group:))
    private let network = tunnelNetwork()
    private var filter: DnsFilter?
    private var upstream: Upstream?
    private var timers: [DispatchSourceTimer] = []
    private var pathMonitor: NWPathMonitor?
    private var pathKey: String?
    private var rereading = false
    /// The tunnel's DNS settings are lifted (`rereadResolvers`): lookups
    /// go around the filter until they are back.
    private var dnsLifted = false
    private var lastReread: Date = .distantPast
    private var awake = true
    /// Only touched on `coreQueue`.
    private var core: FaroCore?
    /// The filter config last handed to the filter (the union of the
    /// phone's choices and the web list's). Only touched on `coreQueue`.
    private var appliedConfig: String?

    static let heartbeatInterval = TunnelRounds.heartbeat
    static let markerInterval = TunnelRounds.minute
    static let flushInterval = TunnelRounds.flush
    /// How long `sleep` waits for its heartbeat before letting the phone sleep.
    static let sleepHeartbeatWait: TimeInterval = 5
    /// How long `stopTunnel` waits to record and send a `FilterOff`.
    static let stopReportWait: TimeInterval = 5
    /// How long after a first "not approved" reading the second one is made.
    static let screenTimeRecheck: TimeInterval = 5
    /// How often, and after how long, putting the DNS settings back is
    /// tried again before the tunnel gives up and stops (`readWhileLifted`).
    static let dnsRestoreRetries: [TimeInterval] = [0.5, 1, 2, 4]

    // MARK: Lifecycle

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        // The core's log file is one per process (`CoreLink.process`).
        CoreLink.process = "tunnel"
        queue.async { [self] in
            let filter: DnsFilter
            do {
                filter = try DnsFilter(
                    packagedManifest: Bundle.main.url(forResource: "domains.manifest", withExtension: "json")?.path,
                    configJson: startingChoices(),
                    savedCountersJson: readText(group?.dnsCountersFile))
            } catch {
                log.error("the DNS filter did not start: \(String(describing: error), privacy: .public)")
                completionHandler(error)
                return
            }
            self.filter = filter
            applyDevThresholds(filter)
            logStatus("started")
            upstream = Upstream(
                queue: queue,
                onAnswer: { [weak self] server, answer, tcp in
                    guard let self, let filter = self.filter else { return }
                    self.perform(filter.handleAnswer(
                        server: server, answer: answer, tcp: tcp, nowMs: Self.nowMs(), screenOn: self.awake))
                },
                onFailure: { [weak self] id in
                    guard let self, let filter = self.filter else { return }
                    self.perform(filter.upstreamFailed(id: id, nowMs: Self.nowMs()))
                })
            // The network's resolvers, read before the tunnel's own DNS
            // settings hide them.
            useResolvers(SystemResolvers.read(), reason: "start")
            setTunnelNetworkSettings(settings(withDNS: true)) { error in
                self.queue.async {
                    if let error {
                        log.error("network settings refused: \(String(describing: error), privacy: .public)")
                        completionHandler(error)
                        return
                    }
                    self.readPackets()
                    self.startPathMonitor()
                    self.startTimers()
                    self.touchMarker()
                    self.checkScreenTime()
                    completionHandler(nil)
                    self.coreQueue.async { TunnelRounds.run(.start, on: self) }
                }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async { [self] in
            log.notice("stopping (reason \(reason.rawValue, privacy: .public))")
            flushCounters()
            let meaning = TunnelStopMeaning.of(Self.stopReason(reason))
            for t in timers {
                t.cancel()
            }
            timers = []
            pathMonitor?.cancel()
            pathMonitor = nil
            upstream?.stop()
            // No `shutting_down` heartbeat: the tunnel stopping while the
            // phone runs is what the monitor reports as the filter being off,
            // and the instance should not read it as an expected silence.
            // The last counts and a "filter off" sample go out first, then
            // a switch-off is said at once, with the cause the reason
            // gives, all within the same few seconds `sleep` allows itself.
            let now = Self.nowMs()
            switch meaning {
            case .off(let cause):
                _ = try? ledger?.update { $0.sawOff(.filterOff(cause), nowMs: now) }
            case .resting:
                touchResting()
            case .unexplained:
                // If it doesn't come back, the monitor's staleness check
                // and the app report it.
                break
            }
            let once = Once()
            let finish = { once.run(completionHandler) }
            queue.asyncAfter(deadline: .now() + Self.stopReportWait, execute: finish)
            let switchedOff: Bool
            if case .off = meaning { switchedOff = true } else { switchedOff = false }
            coreQueue.async {
                TunnelRounds.run(.stop(switchedOff: switchedOff), on: self)
                finish()
            }
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        queue.async { [self] in
            awake = false
            touchResting()
            flushCounters()
            let once = Once()
            let finish = { once.run(completionHandler) }
            queue.asyncAfter(deadline: .now() + Self.sleepHeartbeatWait, execute: finish)
            coreQueue.async {
                TunnelRounds.run(.sleep, on: self)
                finish()
            }
        }
    }

    override func wake() {
        queue.async { [self] in
            awake = true
            touchMarker()
            checkScreenTime()
            coreQueue.async { TunnelRounds.run(.wake, on: self) }
        }
    }

    // MARK: Network settings

    /// The settings of docs/IOS.md §7.1: a private address on each family,
    /// host routes for the DNS address and the resolver list only, and,
    /// with `withDNS`, the DNS address for every name (`matchDomains = [""]`).
    private func settings(withDNS: Bool) -> NEPacketTunnelNetworkSettings {
        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: network.ipv4Address)
        s.mtu = NSNumber(value: network.mtu)
        let v4 = NEIPv4Settings(addresses: [network.ipv4Address], subnetMasks: ["255.255.255.255"])
        v4.includedRoutes = network.ipv4Routes.map {
            NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255")
        }
        v4.excludedRoutes = []
        s.ipv4Settings = v4
        let v6 = NEIPv6Settings(addresses: [network.ipv6Address], networkPrefixLengths: [128])
        v6.includedRoutes = network.ipv6Routes.map {
            NEIPv6Route(destinationAddress: $0, networkPrefixLength: 128)
        }
        v6.excludedRoutes = []
        s.ipv6Settings = v6
        if withDNS {
            let dns = NEDNSSettings(servers: [network.ipv4Dns, network.ipv6Dns])
            dns.matchDomains = [""]
            s.dnsSettings = dns
        }
        return s
    }

    // MARK: Packets

    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            self.queue.async {
                guard let filter = self.filter else { return }
                let now = Self.nowMs()
                for p in packets {
                    self.perform(filter.handlePacket(packet: p, nowMs: now, screenOn: self.awake))
                }
                self.readPackets()
            }
        }
    }

    private func perform(_ step: DnsStep) {
        switch step {
        case .reply(let packets):
            let protocols = packets.map { p -> NSNumber in
                NSNumber(value: (p.first ?? 0) >> 4 == 6 ? AF_INET6 : AF_INET)
            }
            packetFlow.writePackets(packets, withProtocols: protocols)
        case .send(let server, let payload):
            upstream?.send(payload, to: server)
        case .sendTcp(let server, let id, let payload):
            upstream?.fetchOverTcp(payload, from: server, id: id)
        case .nothing:
            break
        }
    }

    // MARK: Upstream resolvers

    /// Use `servers` (as the system reported them) if any is usable. The
    /// tunnel's own addresses never are: once its DNS settings apply, the
    /// system reports them in place of the network's.
    @discardableResult
    private func useResolvers(_ servers: [String], reason: String) -> Bool {
        guard let filter else { return false }
        let kept = filter.setUpstreams(servers: servers)
        upstream?.use(kept)
        if kept.isEmpty {
            // Fail closed: allowed names get SERVFAIL until a resolver is
            // found. Never a public resolver in its place.
            log.error("no usable resolver (\(reason, privacy: .public)): lookups fail until one is found")
        } else {
            log.notice("using \(kept.count, privacy: .public) resolver(s) (\(reason, privacy: .public))")
        }
        return !kept.isEmpty
    }

    private func isOwn(_ s: String) -> Bool {
        [network.ipv4Dns, network.ipv6Dns, network.ipv4Address, network.ipv6Address].contains(s)
    }

    /// Read the network's resolvers again. While the tunnel's DNS settings
    /// apply, the system reports the tunnel's own address, so they are
    /// lifted for a moment (routes stay), read, and put back. During that
    /// moment, well under a second, lookups go to the network's resolvers
    /// without the filter: a known gap, docs/IOS.md §7.4.
    private func rereadResolvers(reason: String) {
        let direct = SystemResolvers.read().filter { !isOwn($0) }
        if !direct.isEmpty {
            useResolvers(direct, reason: reason)
            return
        }
        guard !rereading else { return }
        rereading = true
        lastReread = Date()
        setTunnelNetworkSettings(settings(withDNS: false)) { error in
            self.queue.async {
                // Not lifted: nothing to read, and nothing to put back.
                if let error {
                    log.error("DNS settings not lifted: \(String(describing: error), privacy: .public)")
                    self.rereading = false
                    return
                }
                self.dnsLifted = true
                self.readWhileLifted(attempt: 0, reason: reason)
            }
        }
    }

    private func readWhileLifted(attempt: Int, reason: String) {
        let found = SystemResolvers.read().filter { !isOwn($0) }
        if found.isEmpty && attempt < 3 {
            queue.asyncAfter(deadline: .now() + 0.15) {
                self.readWhileLifted(attempt: attempt + 1, reason: reason)
            }
            return
        }
        useResolvers(found, reason: reason)
        restoreDNS(attempt: 0)
    }

    /// Put the tunnel's DNS settings back after `rereadResolvers` lifted
    /// them. Until they are back every lookup goes to the network's
    /// resolvers unfiltered, so a failure is tried again a few times, and
    /// then the tunnel stops itself: Connect On Demand starts it again with
    /// its settings, and if it doesn't come back, the monitor and the app
    /// see `tunnel_alive` go quiet (it isn't touched while they are off).
    private func restoreDNS(attempt: Int) {
        setTunnelNetworkSettings(settings(withDNS: true)) { error in
            self.queue.async {
                guard let error else {
                    self.dnsLifted = false
                    self.rereading = false
                    if self.awake { self.touchMarker() }
                    return
                }
                log.error("""
                    DNS settings not restored (try \(attempt + 1, privacy: .public)): \
                    \(String(describing: error), privacy: .public)
                    """)
                if attempt < Self.dnsRestoreRetries.count {
                    self.queue.asyncAfter(deadline: .now() + Self.dnsRestoreRetries[attempt]) {
                        self.restoreDNS(attempt: attempt + 1)
                    }
                    return
                }
                log.fault("DNS settings could not be restored: stopping, for Connect On Demand to start the filter again")
                self.cancelTunnelWithError(error)
            }
        }
    }

    private func startPathMonitor() {
        let m = NWPathMonitor()
        m.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            // What identifies the network: its interfaces and gateways.
            // Tunnels (this one too) are `other` and left out, so applying
            // the tunnel's own settings doesn't count as a change.
            let interfaces = path.availableInterfaces
                .filter { $0.type != .other }
                .map { "\($0.type):\($0.name)" }
            let key = "\(path.status) \(interfaces.joined(separator: ",")) \(path.gateways.map { "\($0)" }.joined(separator: ","))"
            guard key != self.pathKey else { return }
            let first = self.pathKey == nil
            self.pathKey = key
            guard !first, path.status == .satisfied else { return }
            // The sockets belong to the old network, even to a resolver
            // with the same address on the new one: open them again.
            self.upstream?.reset()
            // Let the system finish configuring the new network first.
            self.queue.asyncAfter(deadline: .now() + 1) {
                guard self.pathKey == key else { return }
                self.rereadResolvers(reason: "network change")
            }
        }
        m.start(queue: queue)
        pathMonitor = m
    }

    // MARK: Timers

    private func startTimers() {
        timers = [
            timer(every: Self.markerInterval) { [weak self] in
                guard let self else { return }
                // Asleep, `tunnel_resting` stands: a tick between `sleep`
                // and the process being suspended must not make it look
                // older than `tunnel_alive` (docs/IOS.md §10.2).
                if self.awake { self.touchMarker() }
                self.checkScreenTime()
                // No resolver yet: try again, at most every 5 minutes.
                if self.filter?.status().upstreams == 0, Date().timeIntervalSince(self.lastReread) > 300 {
                    self.rereadResolvers(reason: "retry")
                }
                // A burst is an alert: it waits a minute at most, not ten,
                // and goes out with the tamper events in the same round.
                self.coreQueue.async { TunnelRounds.run(.minute, on: self) }
            },
            timer(every: Self.heartbeatInterval) { [weak self] in
                guard let self, self.awake else { return }
                self.coreQueue.async { TunnelRounds.run(.heartbeat, on: self) }
            },
            timer(every: Self.flushInterval) { [weak self] in
                guard let self else { return }
                self.flushCounters()
                self.logStatus("periodic")
                let dohDropped = self.filter?.takeDohDropped() ?? 0
                self.coreQueue.async { TunnelRounds.run(.flush(dohDropped: dohDropped), on: self) }
            },
        ]
    }

    private func timer(every interval: TimeInterval, _ fire: @escaping () -> Void) -> DispatchSourceTimer {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + interval, repeating: interval, leeway: .seconds(5))
        t.setEventHandler(handler: fire)
        t.resume()
        return t
    }

    // MARK: The app group

    /// The "tunnel alive" marker, and the filter layer seen on. Not while
    /// the DNS settings are lifted: the filter isn't in the way then.
    private func touchMarker() {
        guard let group, !dnsLifted else { return }
        // Fails before the first unlock (the container is protected); the
        // next minute tries again.
        try? Markers(group: group).touch(MarkerName.tunnelAlive, nowMs: Self.nowMs())
        _ = try? ledger?.update { $0.sawOn(.filter) }
    }

    /// Asleep, or stopped for a reason that isn't the member's: a quiet
    /// "alive" marker from now on isn't the filter being switched off.
    private func touchResting() {
        guard let group else { return }
        try? Markers(group: group).touch(MarkerName.tunnelResting, nowMs: Self.nowMs())
    }

    // MARK: Watching Screen Time (docs/IOS.md §10.2)

    /// Reads Screen Time authorization into the ledger. A revocation is
    /// believed after a second reading a few seconds later, and only from a
    /// tunnel that has read it approved before: spike S6 hasn't said whether
    /// a packet tunnel can read the status at all, and if it can't, it
    /// reads "not determined" from the start and this never reports. Then
    /// the app (on launch) and the monitor extension (each callback) are
    /// the ones that see it, through the same ledger.
    private func checkScreenTime(recheck: Bool = false) {
        guard let ledger else { return }
        let approved = AuthorizationCenter.shared.authorizationStatus == .approved
        let verdict = try? ledger.update {
            $0.sawScreenTime(approved: approved, source: .tunnel, nowMs: Self.nowMs())
        }
        switch verdict {
        case .recheck where !recheck:
            queue.asyncAfter(deadline: .now() + Self.screenTimeRecheck) {
                self.checkScreenTime(recheck: true)
            }
        case .reported:
            log.notice("Screen Time access is off")
            coreQueue.async { TunnelRounds.run(.minute, on: self) }
        default:
            break
        }
    }

    /// Save the counters (blocked lookups only) for the next run and for
    /// the reports. Kept in memory if the container can't be written yet.
    private func flushCounters() {
        guard let group, let filter else { return }
        do {
            try Backups.directory(group.dnsCountersFile.deletingLastPathComponent())
            try Backups.write(Data(filter.countersJson().utf8), to: group.dnsCountersFile)
        } catch {
            log.info("counters not saved yet: \(String(describing: error), privacy: .public)")
        }
    }

    /// The member's choices for the filter: the copy in the VPN
    /// configuration, which is readable before the first unlock, or
    /// `filter.json` when that is newer (`TunnelConfig`).
    private func memberChoices() -> String? {
        let provider = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let generation = group.flatMap { try? SettingsStore(group: $0).load() }?.generation
        return TunnelConfig.choose(
            provider: provider, fileJSON: readText(group?.filterConfigFile), fileGeneration: generation)
    }

    /// The VPN configuration's `providerConfiguration`, which the app writes.
    private var providerCopy: [String: Any]? {
        (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
    }

    /// The web block list's part of the filter: the list in force as the
    /// core saved it (read without a key, so whenever the database can be
    /// opened), else the copy the app left in the VPN configuration
    /// (`TunnelConfig`). A saved list that can't be read or doesn't verify
    /// is an integrity failure: the copy stands in until the core's next
    /// step starts over and reports it.
    private func webChoices() -> String? {
        var fromCore: TunnelConfig.WebPart?
        if let core {
            do {
                let f = try core.webFilter()
                fromCore = TunnelConfig.WebPart(json: f.configJson, version: f.listVersion)
            } catch {
                log.error("the web block list can't be read: \(String(describing: error), privacy: .public)")
            }
        }
        return TunnelConfig.chooseWeb(provider: providerCopy, core: fromCore)
    }

    /// The filter config: the phone's own choices joined to the web list's
    /// (`unionFilterConfig`: both lists' sites and categories, the web
    /// list's allowed sites). `nil` when there is nothing to read, or when
    /// the two can't be joined, and the filter keeps what it has.
    private func joined(phone: String?, web: String?) -> String? {
        guard phone != nil || web != nil else { return nil }
        do {
            return try unionFilterConfig(phoneConfigJson: phone, webConfigJson: web)
        } catch {
            // The error can quote the config, so it isn't logged.
            log.error("the member's choices and the web block list couldn't be joined; the filter keeps its own")
            return nil
        }
    }

    /// The config the filter starts with: before the core is opened, the
    /// web list comes from the VPN configuration's copy.
    private func startingChoices() -> String? {
        let phone = memberChoices()
        return joined(phone: phone, web: providerCopy?[TunnelConfig.webFilterKey] as? String) ?? phone
    }

    /// Hands the filter the joined config when it changed since the last
    /// time (or always, with `force`). On `coreQueue`.
    private func applyChoices(force: Bool) {
        guard let config = joined(phone: memberChoices(), web: webChoices()) else { return }
        guard force || config != appliedConfig else { return }
        appliedConfig = config
        queue.async { [self] in
            guard let filter else { return }
            do {
                try filter.setConfig(configJson: config)
            } catch {
                log.error("the member's filter choices were refused: \(String(describing: error), privacy: .public)")
            }
        }
    }

    private func readText(_ url: URL?) -> String? {
        guard let url, let data = try? Data(contentsOf: url) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    // MARK: The Rust core (on coreQueue)

    /// Open the core if it isn't yet (it can't be before the first unlock),
    /// then pick up the instance host, the member's choices and a newer
    /// installed domain list.
    func refreshFromCore() {
        if core == nil, let group {
            core = try? CoreLink.open(group: group)
        }
        // A loosening whose time has come is applied here too (docs/IOS.md
        // §9), whichever of the app, the monitor and the tunnel runs first.
        if let group {
            _ = try? ChoicesStore(group: group, engine: RustLoosening()).applyDue(nowMs: Self.nowMs())
        }
        // Unread (no core yet, or the database can't be opened yet): keep
        // what the filter has.
        let status = try? core?.status()
        if let status {
            queue.async { [self] in
                filter?.setInstanceHost(host: status.instanceUrl.flatMap { URL(string: $0)?.host?.lowercased() })
            }
        }
        applyChoices(force: true)
        guard let core, let filter = queue.sync(execute: { self.filter }) else { return }
        // Settings events the monitor or the app left for whoever can sign them.
        if let group { SettingsEventSender.send(group: group, core: core) }
        do {
            if let version = try filter.refreshDomains(core: core) {
                log.notice("switched to the installed domain list \(version, privacy: .public)")
            }
        } catch {
            log.error("installed domain list not loaded: \(String(describing: error), privacy: .public)")
        }
    }

    /// Records what the watchers queued in the ledger (this tunnel, the
    /// monitor extension, the app) as urgent `tamper` events. The round
    /// that called this uploads them (`TunnelRounds`). Before the first
    /// unlock, or before approval, they wait.
    func recordQueuedTamper() {
        guard let ledger, !ledger.read().pending.isEmpty else { return }
        if core == nil {
            refreshFromCore()
        }
        guard let core else { return }
        let n = TamperLink.drain(ledger, into: core)
        guard n > 0 else { return }
        log.notice("recorded \(n, privacy: .public) tamper event(s)")
    }

    /// Whether the outbox holds an event or a report: a local read.
    func hasPending() -> Bool {
        guard let core else { return false }
        return (try? core.hasPending()) ?? false
    }

    /// Sends what the outbox holds. Only called from `TunnelRounds` on
    /// `coreQueue`, and the core takes its own lock for an upload, so two
    /// never run at once. A failure leaves the events where they are: the
    /// next round finds them still pending and tries again.
    func uploadPending() {
        guard let core else { return }
        do {
            _ = try core.uploadPending()
        } catch FaroError.KeysLocked {
            log.info("keys locked: upload waits")
        } catch FaroError.NotEnrolled, FaroError.NotApproved, FaroError.Left {
            // Nothing to send to yet, or ever.
        } catch {
            log.error("upload failed: \(String(describing: error), privacy: .public)")
        }
    }

    /// Notes that encrypted-DNS connections were dropped, as context for
    /// the daily report (never an alert), at most once an hour.
    func noteDohDropped(_ count: UInt64) {
        guard count > 0, let ledger, let core else { return }
        log.notice("dropped \(count, privacy: .public) packet(s) to encrypted-DNS resolvers")
        TamperLink.context(
            .dohDropped, named: ContextName.dohDropped, ledger: ledger, core: core, nowMs: Self.nowMs())
    }

    /// One heartbeat. Before the first unlock the keys are locked, and the
    /// heartbeat waits for the next round; the filter runs regardless.
    func heartbeat(_ state: TunnelHeartbeatState) {
        heartbeat(state == .active ? HeartbeatState.active : .sleeping)
    }

    private func heartbeat(_ state: HeartbeatState) {
        if core == nil {
            refreshFromCore()
        }
        guard let core else { return }
        do {
            _ = try core.heartbeat(state: state)
        } catch FaroError.KeysLocked {
            log.info("keys locked: heartbeat skipped, filtering continues")
        } catch FaroError.NotEnrolled {
            // Nothing to report to yet.
        } catch FaroError.Left {
            // Leave Faro: the goodbye was the last word.
        } catch {
            log.error("heartbeat failed: \(String(describing: error), privacy: .public)")
        }
    }

    /// The member's web block list after a heartbeat (docs/IOS.md §9): the
    /// core publishes the inbox key if the instance lacks it, fetches the
    /// version the heartbeat named, checks it (signature under the pinned
    /// member key, version against the one in force) and applies it, and
    /// records the events, which this round uploads. A list it refuses
    /// leaves the one in force; the app shows why.
    func syncWebList() {
        if core == nil {
            refreshFromCore()
        }
        guard let core else { return }
        do {
            _ = try core.syncWebList(force: false)
        } catch FaroError.KeysLocked {
            log.info("keys locked: the web block list waits")
        } catch FaroError.NotEnrolled, FaroError.Left {
            // No list to keep.
        } catch FaroError.Network, FaroError.Certificate {
            log.info("the web block list wasn't fetched: the instance can't be reached")
        } catch {
            log.error("web block list not synced: \(String(describing: error), privacy: .public)")
        }
        saveShieldWords()
        applyChoices(force: false)
    }

    /// Leaves the member's words for the shield (docs/BLOCKING.md §9.1) in
    /// the app group: the core's, for the web list in force, or none. Never
    /// logged.
    private func saveShieldWords() {
        guard let core, let group else { return }
        ShieldWordsFile.save((try? core.shieldWords())?.text, group: group)
    }

    /// The web list's minute step: the time waited is credited on the boot
    /// clock and an unblock whose wait is over takes effect, here, whether
    /// or not the instance can be reached.
    func webListTick() {
        if core == nil {
            refreshFromCore()
        }
        guard let core else { return }
        do {
            _ = try core.webListTick()
        } catch FaroError.NotEnrolled, FaroError.Left {
            // No list to keep.
        } catch {
            log.error("web block list step failed: \(String(describing: error), privacy: .public)")
        }
        saveShieldWords()
        applyChoices(force: false)
    }

    // MARK: Reports (on coreQueue)

    /// Record the bursts seen so far as `flag` events. A locked key store
    /// (before the first unlock) or a device not yet approved leaves them in
    /// the filter for the next minute.
    func flushBursts() {
        if core == nil {
            refreshFromCore()
        }
        guard let core, let filter = queue.sync(execute: { self.filter }) else { return }
        do {
            let n = try filter.flushBursts(core: core)
            if n > 0 {
                log.notice("recorded \(n, privacy: .public) burst(s)")
            }
        } catch FaroError.KeysLocked {
            log.info("keys locked: bursts wait")
        } catch FaroError.NotEnrolled, FaroError.NotApproved {
            // Nothing to report to yet.
        } catch {
            log.error("bursts not recorded: \(String(describing: error), privacy: .public)")
        }
    }

    /// Report running without a domain list as an urgent
    /// `integrity_failure` (docs/IOS.md §7.2): the core records it once,
    /// and again only after a list was in use in between.
    func checkIntegrity() {
        if core == nil {
            refreshFromCore()
        }
        guard let core, let filter = queue.sync(execute: { self.filter }) else { return }
        do {
            if try filter.flushIntegrity(core: core) {
                log.notice("reported running without a domain list")
            }
        } catch FaroError.KeysLocked {
            log.info("keys locked: the integrity report waits")
        } catch FaroError.NotEnrolled, FaroError.NotApproved {
            // Nothing to report to yet.
        } catch {
            log.error("integrity failure not recorded: \(String(describing: error), privacy: .public)")
        }
    }

    /// Everything that turns counts into events and the report: ended
    /// buckets, the shield counters, a protection sample and, once a day,
    /// the report. Each step is safe to repeat and to run from another
    /// process (the core records each bucket, and each shield count, once).
    func flushReports(filterOn: Bool) {
        if core == nil {
            refreshFromCore()
        }
        guard let core, let filter = queue.sync(execute: { self.filter }), let group else { return }
        let now = Self.nowMs()
        do {
            // Screen Time as this tunnel reads it if it can (spike S6), else
            // as the app and the monitor last read it, else unknown.
            let reading = AuthorizationCenter.shared.authorizationStatus == .approved
            let screenTime = ledger?.read().screenTimeState(reading: reading, source: .tunnel)
            // Without a domain list the filter blocks next to nothing: the
            // report doesn't call that on.
            let filtering = filterOn && filter.status().integrityFailure == nil
            try core.recordProtectionSample(screenTimeOn: screenTime, filterOn: filtering)
            _ = try filter.flushSummaries(core: core, nowMs: now)
            let shown = (try? Counter(group: group, name: CounterName.shieldShown))?.value() ?? 0
            let closed = (try? Counter(group: group, name: CounterName.shieldClosed))?.value() ?? 0
            _ = try core.recordShieldTotals(shownTotal: shown, closedTotal: closed)
            _ = try core.queueDailyReport(
                nowMs: now, utcOffsetSecs: Int32(TimeZone.current.secondsFromGMT()))
        } catch FaroError.KeysLocked {
            log.info("keys locked: reports wait")
        } catch FaroError.NotEnrolled, FaroError.NotApproved {
            // Nothing to report to yet.
        } catch {
            log.error("reports not recorded: \(String(describing: error), privacy: .public)")
        }
        // The recorded buckets are gone from the counters: save that.
        queue.async { self.flushCounters() }
    }

    /// Read `dev_thresholds.json` (development builds only; a release core
    /// ignores it, and a file that would raise a threshold is refused).
    private func applyDevThresholds(_ filter: DnsFilter) {
        let json = readText(group?.devThresholdsFile)
        do {
            let using = try filter.setDevThresholds(json: json)
            if using.hasPrefix("LOWERED") {
                log.warning("""
                    DEVELOPMENT THRESHOLDS: \(using, privacy: .public). Flags from this phone are made \
                    with them, not with the defaults. Never use this build to monitor anyone.
                    """)
            } else if json != nil {
                log.notice("dev_thresholds.json: \(using, privacy: .public)")
            }
        } catch {
            log.error("dev_thresholds.json refused: \(String(describing: error), privacy: .public)")
        }
    }

    // MARK: Logging

    private func logStatus(_ when: String) {
        guard let s = filter?.status() else { return }
        log.notice("""
            \(when, privacy: .public): domains \(s.domainsVersion ?? "none", privacy: .public) \
            (\(s.domainsSource, privacy: .public)), blocking \(s.blockedCategories.joined(separator: ","), privacy: .public), \
            \(s.upstreams, privacy: .public) resolver(s), \(s.pending, privacy: .public) in flight, \
            \(s.counterBuckets, privacy: .public) bucket(s), thresholds \(s.thresholds, privacy: .public), \
            memory available \(os_proc_available_memory(), privacy: .public) bytes
            """)
        if let e = s.domainsError {
            log.error("domain list: \(e, privacy: .public)")
        }
        if let e = s.configError {
            log.error("filter choices: \(e, privacy: .public)")
        }
    }

    static func nowMs() -> Int64 {
        Int64((Date().timeIntervalSince1970 * 1000).rounded())
    }

    /// `NEProviderStopReason`, as FaroKit names it.
    static func stopReason(_ r: NEProviderStopReason) -> TunnelStopReason {
        switch r {
        case .none: return .none
        case .userInitiated: return .userInitiated
        case .providerFailed: return .providerFailed
        case .noNetworkAvailable: return .noNetworkAvailable
        case .unrecoverableNetworkChange: return .unrecoverableNetworkChange
        case .providerDisabled: return .providerDisabled
        case .authenticationCanceled: return .authenticationCanceled
        case .configurationFailed: return .configurationFailed
        case .idleTimeout: return .idleTimeout
        case .configurationDisabled: return .configurationDisabled
        case .configurationRemoved: return .configurationRemoved
        case .superceded: return .superceded
        case .userLogout: return .userLogout
        case .userSwitch: return .userSwitch
        case .connectionFailed: return .connectionFailed
        case .sleep: return .sleep
        case .appUpdate: return .appUpdate
        case .internalError: return .internalError
        @unknown default: return .none
        }
    }
}

/// Runs a closure once, however many times it is asked to.
private final class Once {
    private var done = false
    private let lock = NSLock()

    func run(_ f: () -> Void) {
        lock.lock()
        let first = !done
        done = true
        lock.unlock()
        if first { f() }
    }
}
