import FamilyControls
import FaroKit
import FaroKitApp
import ManagedSettings
import SwiftUI

/// What Faro blocks (docs/IOS.md §9). The member edits a draft and saves it.
/// Blocking more takes effect at once. Blocking less waits for the delay the
/// member set, allies are told when it is asked for and again when it takes
/// effect, and it can be cancelled until then.
///
/// Above the phone's own choices, read only, is the member's web list
/// ("From your web list"): the list they keep in the web app for every
/// device, which the filter enforces with these. It is changed there,
/// never here, and its unblocks wait its own delay.
struct ChoicesView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openURL) private var openURL
    @State private var draft = FaroSettings.default
    @State private var selection = FamilyActivitySelection()
    @State private var loadedFrom: FaroSettings?
    @State private var picking = false
    @State private var newSite = ""
    @State private var siteError: String?
    @State private var saved: SubmitResult?

    var body: some View {
        List {
            if let error = model.choicesError {
                Section { Notice(kind: .error, text: error) }
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
            }
            if let m = model.migrationNotice { migrationSection(m) }
            if let web = model.webList { webListSection(web) }
            if !model.pending.isEmpty { waitingSection }

            Section {
                Toggle(isOn: binding(for: "gambling")) { Text("Gambling sites").font(.mono(15, .medium)) }
            } header: {
                Eyebrow("Websites on this iPhone")
            } footer: {
                Text("Adult sites are always blocked. This adds gambling sites, in Safari and in every app.")
            }
            .faroRows()

            Section {
                ForEach(draft.extraBlockedDomains, id: \.self) { Text($0).font(.mono(14)) }
                    .onDelete { offsets in
                        let names = offsets.map { draft.extraBlockedDomains[$0] }
                        draft.extraBlockedDomains.removeAll { names.contains($0) }
                    }
                HStack {
                    TextField("example.com", text: $newSite)
                        .font(.mono(14))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .onSubmit(addSite)
                    Button("Add", action: addSite)
                        .font(.mono(14, .medium))
                        .disabled(newSite.isEmpty)
                }
                if let siteError { Text(siteError).font(.footnote).foregroundStyle(Theme.danger) }
            } header: {
                Eyebrow("Sites you choose")
            } footer: {
                Text("A site and everything under it.")
            }
            .faroRows()

            Section {
                Button("Choose apps and categories") { picking = true }
                    .font(.mono(15, .medium))
                Text(pickedSummary).font(.mono(12, relativeTo: .footnote)).foregroundStyle(Theme.muted)
            } header: {
                Eyebrow("Apps")
            } footer: {
                Text("Blocked apps show Faro's block screen. Faro never learns which apps you picked, only how many.")
            }
            .faroRows()

            Section {
                Toggle(isOn: $draft.denyExplicitContent) {
                    Text("Block explicit music, podcasts and books").font(.mono(15, .medium))
                }
                Picker(selection: ratingBinding) {
                    Text("None").tag(0)
                    Text("4+").tag(4)
                    Text("9+").tag(9)
                    Text("12+").tag(12)
                    Text("17+").tag(17)
                } label: {
                    Text("App Store age limit").font(.mono(15, .medium))
                }
            } header: {
                Eyebrow("Other limits")
            }
            .faroRows()

            Section {
                Stepper(value: $draft.loosenDelayHours, in: FaroSettings.minLoosenDelayHours...FaroSettings.maxLoosenDelayHours) {
                    Text(delayText(draft.loosenDelayHours)).font(.mono(15, .medium))
                }
            } header: {
                Eyebrow("Wait before loosening")
            } footer: {
                Text("Blocking more takes effect at once. Blocking less waits this long, your allies are told when you ask and again when it happens, and you can cancel before then. Making the wait shorter also waits the current time.")
            }
            .faroRows()

            Section {
                if changes.isEmpty {
                    Text("Nothing to save.").font(.mono(13, relativeTo: .footnote)).foregroundStyle(Theme.muted)
                } else {
                    ForEach(Array(diff.tightening.enumerated()), id: \.offset) {
                        Label(summary($0.element), systemImage: "lock.fill").labelStyle(ChangeLabelStyle(tone: Theme.ok))
                    }
                    ForEach(Array(diff.loosening.enumerated()), id: \.offset) {
                        Label(summary($0.element), systemImage: "clock").labelStyle(ChangeLabelStyle(tone: Theme.warn))
                    }
                    if !diff.loosening.isEmpty {
                        Text("The ones with a clock wait \(delayText(effectiveDelay)) before they take effect.")
                            .font(.footnote).foregroundStyle(Theme.muted)
                    }
                }
                Button("Save") { Task { saved = await model.saveChoices(draft); reload(force: true) } }
                    .buttonStyle(.faroPrimary)
                    .disabled(changes.isEmpty)
            } header: {
                Eyebrow("Your changes")
            }
            .faroRows()

            if let saved, !saved.isEmpty {
                Section { Notice(kind: .ok, text: savedText(saved)) }
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
            }
        }
        .faroList()
        .navigationTitle("What Faro blocks")
        .familyActivityPicker(isPresented: $picking, selection: $selection)
        .onChange(of: selection) { _, new in applyPicker(new) }
        .task { await model.refreshChoices(); reload(force: false) }
        .onChange(of: model.settings) { _, _ in reload(force: false) }
    }

    // MARK: The web list (docs/IOS.md §9, "The web list joins the Choices")

    /// The web list in force and its waiting unblocks. Nothing to change
    /// here: the link opens the web app's Blocking page.
    private func webListSection(_ web: WebListStatus) -> some View {
        Section {
            Text(WebListText.summary(
                version: web.listVersion, sites: Int(web.sites), categories: web.categories,
                allowed: Int(web.allowed)))
                .font(.mono(14))
            if web.listVersion != nil {
                Text(WebListText.delay(hours: Int(web.delayHours)))
                    .font(.mono(12, relativeTo: .footnote)).foregroundStyle(Theme.muted)
            }
            ForEach(web.waiting, id: \.id) { item in
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(Array(item.changes.enumerated()), id: \.offset) { Text(summary($0.element)) }
                    Text(WebListText.waiting(remainingMs: item.remainingMs, paused: web.clockPaused, now: Date()))
                        .font(.mono(12, relativeTo: .footnote)).foregroundStyle(Theme.warn)
                }
            }
            if let warning = web.warning {
                Notice(kind: .warn, text: WebListText.warning(warning))
            }
            if let url = web.webPageUrl.flatMap({ URL(string: $0) }) {
                Button {
                    openURL(url)
                } label: {
                    Label(WebListText.openWebApp, systemImage: "arrow.up.right")
                        .labelStyle(TrailingIconLabelStyle())
                }
                .font(.mono(14, .medium))
                .foregroundStyle(Theme.accent)
            }
        } header: {
            Eyebrow(WebListText.sectionTitle)
        } footer: {
            Text(WebListText.footer)
        }
        .faroRows()
    }

    // MARK: Waiting

    /// Waiting changes the new build couldn't carry over were cancelled
    /// (allies were told); they have to be asked for again (docs/IOS.md §9).
    private func migrationSection(_ m: LooseningMigration) -> some View {
        Section {
            Notice(kind: .warn, text: "After an update, \(m.cancelled + m.lost) change\(m.cancelled + m.lost == 1 ? "" : "s") that were waiting to take effect couldn't be kept. They were cancelled, so those things are still blocked. Ask for them again if you still want them.")
            Button("Dismiss") { model.dismissMigrationNotice() }
                .buttonStyle(.faroLink)
        }
        .faroRows()
    }

    private var waitingSection: some View {
        Section {
            ForEach(model.pending) { item in
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(Array(item.changes.enumerated()), id: \.offset) { Text($0.element.summary) }
                    Text("Takes effect \(Date(timeIntervalSince1970: Double(item.takesEffectAtMs) / 1000).formatted(date: .abbreviated, time: .shortened))")
                        .font(.mono(12, relativeTo: .footnote)).foregroundStyle(Theme.warn)
                    Button("Cancel this change", role: .destructive) {
                        Task { await model.cancelPending(item.id) }
                    }
                    .font(.mono(13, .medium, relativeTo: .footnote))
                    .foregroundStyle(Theme.danger)
                }
            }
        } header: {
            Eyebrow("Waiting to take effect")
        } footer: {
            Text(model.eventsQueued
                 ? "Your allies will be told as soon as Faro can reach the instance. Until then, these are still blocked."
                 : "Your allies were told. Until then, these are still blocked.")
        }
        .faroRows()
    }

    // MARK: Draft

    private var effective: FaroSettings { model.settings ?? .default }
    /// What saving would do, by the core's rules (nothing is saved).
    private var diff: DiffPreview {
        (try? iosDiff(settingsJson: effective.jsonText, draftJson: draft.jsonText))
            ?? DiffPreview(tightening: [], loosening: [])
    }
    private var changes: [SettingChangeRecord] { diff.tightening + diff.loosening }
    private var effectiveDelay: Int { effective.loosenDelayHours }

    private func binding(for category: String) -> Binding<Bool> {
        Binding(
            get: { draft.blockedCategories.contains(category) },
            set: { on in
                draft.blockedCategories.removeAll { $0 == category }
                if on { draft.blockedCategories.append(category) }
            })
    }

    private var ratingBinding: Binding<Int> {
        Binding(
            get: { draft.maximumAppRating.flatMap { r in ScreenTimePlan.validRatings.first { $0 >= r } } ?? 0 },
            set: { draft.maximumAppRating = $0 == 0 ? nil : $0 })
    }

    private func addSite() {
        let cleaned = ScreenTimePlan.cleanDomains([newSite], limit: 1)
        guard let site = cleaned.first else {
            siteError = "That doesn't look like a site name. Try something like example.com."
            return
        }
        siteError = nil
        if !draft.extraBlockedDomains.contains(site) {
            draft.extraBlockedDomains = (draft.extraBlockedDomains + [site]).sorted()
        }
        newSite = ""
    }

    /// Copies the settings in force into the draft, unless the member has
    /// edits that haven't been saved (a refresh never throws them away).
    private func reload(force: Bool) {
        guard let s = model.settings else { return }
        if !force, let loadedFrom, draft != loadedFrom { return }
        draft = s
        loadedFrom = s
        selection = Self.selection(from: s)
    }

    private func applyPicker(_ s: FamilyActivitySelection) {
        draft.shieldApps = s.applicationTokens.compactMap(ScreenTimeEnforcer.encode).sorted()
        draft.shieldAppCategories = s.categoryTokens.compactMap(ScreenTimeEnforcer.encode).sorted()
        draft.shieldWebDomains = s.webDomainTokens.compactMap(ScreenTimeEnforcer.encode).sorted()
    }

    private static func selection(from s: FaroSettings) -> FamilyActivitySelection {
        func decode<T: Decodable & Hashable>(_ list: [String], _: T.Type) -> Set<T> {
            Set(list.compactMap { Data(base64Encoded: $0).flatMap { try? JSONDecoder().decode(T.self, from: $0) } })
        }
        var sel = FamilyActivitySelection()
        sel.applicationTokens = decode(s.shieldApps, ApplicationToken.self)
        sel.categoryTokens = decode(s.shieldAppCategories, ActivityCategoryToken.self)
        sel.webDomainTokens = decode(s.shieldWebDomains, WebDomainToken.self)
        return sel
    }

    // MARK: Words

    private var pickedSummary: String {
        let a = draft.shieldApps.count, c = draft.shieldAppCategories.count, w = draft.shieldWebDomains.count
        if a + c + w == 0 { return "Nothing chosen." }
        return [a > 0 ? "\(a) app\(a == 1 ? "" : "s")" : nil,
                c > 0 ? "\(c) categor\(c == 1 ? "y" : "ies")" : nil,
                w > 0 ? "\(w) website\(w == 1 ? "" : "s")" : nil]
            .compactMap { $0 }.joined(separator: ", ") + " chosen."
    }

    private func delayText(_ hours: Int) -> String { ChoiceText.delay(hours) }

    private func summary(_ c: SettingChangeRecord) -> String {
        SettingChange(key: c.key, old: c.oldValue, new: c.newValue).summary
    }

    private func savedText(_ r: SubmitResult) -> String {
        var parts: [String] = []
        let told = model.eventsQueued ? "your allies will be told as soon as Faro can reach the instance" : "your allies were told"
        if r.appliedNow > 0 { parts.append("Blocking more is on now.") }
        if r.loosenedNow > 0 { parts.append("Blocking less took effect now, and \(told).") }
        if !r.waiting.isEmpty { parts.append("Blocking less is waiting, and \(told).") }
        if r.superseded > 0 { parts.append("An earlier change that was waiting was cancelled.") }
        return parts.joined(separator: " ")
    }
}

/// A change in the list of changes to save: a tinted icon, then the words.
private struct ChangeLabelStyle: LabelStyle {
    let tone: Color

    func makeBody(configuration: Configuration) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            configuration.icon.foregroundStyle(tone).imageScale(.small)
            configuration.title
        }
    }
}
