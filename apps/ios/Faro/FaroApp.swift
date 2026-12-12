import FaroKit
import SwiftUI
import UserNotifications

@main
struct FaroApp: App {
    @StateObject private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase
    /// Where domain list updates are installed (the same group the model uses).
    private let updateGroup = AppGroup.container() ?? AppModel.fallbackGroup()

    init() {
        // Must happen before the app finishes launching.
        DomainUpdates.register(group: updateGroup)
        BackgroundUpload.register(group: updateGroup)
        Theme.applyAppearance()
        // A problem report left in the temporary directory (docs/PARITY.md
        // §6.5) goes after an hour.
        ReportFiles.purge(olderThan: 3600)
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .task {
                    UNUserNotificationCenter.current().delegate = model.notices
                    await model.load()
                }
                // faro://enroll?... (docs/IOS.md §14)
                .onOpenURL { url in
                    Task { await model.receive(link: url.absoluteString) }
                }
        }
        .onChange(of: scenePhase) { phase in
            // docs/IOS.md §6.3, §10.2: re-apply the Screen Time settings and
            // check every layer each time the app comes forward.
            if phase == .active {
                Task { await model.foreground() }
                // docs/IOS.md §7.2: look for a newer domain list (skipped if
                // one was checked in the last 6 hours).
                let group = updateGroup
                if let group { Task.detached { DomainUpdates.check(group: group) } }
            }
            if phase == .background {
                DomainUpdates.schedule(group: updateGroup)
                BackgroundUpload.schedule()
            }
        }
    }
}

struct RootView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        NavigationStack {
            Group {
                if !model.loaded {
                    ProgressView()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .background(Theme.bg)
                } else if let leave = model.leave {
                    LeaveView(flow: leave)
                } else if model.flow.step == .done {
                    StatusView()
                } else {
                    SetupView()
                }
            }
            .navigationDestination(isPresented: $model.showingNotice) { NoticeView() }
        }
        .tint(Theme.accent)
    }
}
