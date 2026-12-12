import CoreTransferable
import FaroKit
import FaroKitApp
import SwiftUI
import UniformTypeIdentifiers

/// Settings, Report a problem (docs/PARITY.md §6). It lists every file the
/// report will hold and what was taken out of it, and writes nothing. Show
/// everything prints each file in full. Save and share writes the zip to
/// the temporary directory and opens the share sheet; Faro never sends it.
struct ReportView: View {
    @EnvironmentObject var model: AppModel
    @State private var phase: Phase = .making
    @State private var showingEverything = false

    private enum Phase {
        case making
        case ready(ProblemReport)
        case failed(String)
    }

    var body: some View {
        List {
            switch phase {
            case .making:
                Section {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("Gathering what the report would hold")
                    }
                }
                .faroRows()
            case .failed(let message):
                Section {
                    Notice(kind: .error, text: message)
                    Button("Try again") { Task { await make() } }
                        .buttonStyle(.faroPrimary)
                }
                .faroRows()
            case .ready(let report):
                ready(report)
            }
        }
        .faroList()
        .navigationTitle("Report a problem")
        .task { await make() }
        .onDisappear { ReportFiles.purge(olderThan: 0) }
    }

    @ViewBuilder
    private func ready(_ report: ProblemReport) -> some View {
        Section {
            Text("This is everything a report would hold. Nothing has been written or sent. Names, addresses and anything else private are taken out before it is shown here, and the list says what was taken out.")
                .font(.footnote).foregroundStyle(Theme.muted)
            Text(verbatim: report.summary)
                .font(.mono(12, relativeTo: .footnote))
                .foregroundStyle(Theme.text)
                .textSelection(.enabled)
        } header: {
            Eyebrow("The report")
        }
        .faroRows()

        Section {
            Button(showingEverything ? "Hide everything" : "Show everything") {
                showingEverything.toggle()
            }
            .font(.mono(15, .medium))
            if showingEverything {
                Text(verbatim: report.fullText)
                    .font(.mono(11, relativeTo: .caption))
                    .foregroundStyle(Theme.text)
                    .textSelection(.enabled)
            }
        } footer: {
            Text("Read it first. This is exactly what goes in the file.")
        }
        .faroRows()

        Section {
            ShareLink(
                item: ReportZip(name: report.fileName, data: report.zip),
                preview: SharePreview(report.fileName)
            ) {
                Text("Save and share")
            }
            .buttonStyle(.faroPrimary)
        } footer: {
            Text("Faro never sends the report. You choose where it goes, such as a mail app or Files. The file is deleted when you leave this screen, and at the next start if it is more than an hour old.")
        }
        .faroRows()
    }

    private func make() async {
        phase = .making
        do { phase = .ready(try await model.problemReport()) } catch {
            phase = .failed("Couldn't put the report together. \(error.localizedDescription)")
        }
    }
}

/// The zip, written to the temporary directory only when the share sheet
/// asks for it (the member chose Save and share).
struct ReportZip: Transferable {
    let name: String
    let data: Data

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(exportedContentType: .zip) { zip in
            SentTransferredFile(try ReportFiles.write(zip.data, named: zip.name))
        }
    }
}

/// Where a report's zip lives while it is being shared: private temporary
/// storage, never the app group beside the database.
enum ReportFiles {
    private static var directory: URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("faro-report", isDirectory: true)
    }

    static func write(_ data: Data, named name: String) throws -> URL {
        // Only a plain file name, whatever the core returned.
        let plain = URL(fileURLWithPath: name).lastPathComponent
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let url = directory.appendingPathComponent(plain)
        try data.write(to: url, options: [.atomic, .completeFileProtection])
        return url
    }

    /// Deletes the files older than `seconds` (0: all of them). Called when
    /// the screen closes and at every start, with an hour.
    static func purge(olderThan seconds: TimeInterval) {
        let fm = FileManager.default
        let urls = (try? fm.contentsOfDirectory(
            at: directory, includingPropertiesForKeys: [.contentModificationDateKey])) ?? []
        for url in urls {
            let modified = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?
                .contentModificationDate ?? .distantPast
            if Date().timeIntervalSince(modified) >= seconds { try? fm.removeItem(at: url) }
        }
    }
}
