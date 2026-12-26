import Foundation
import Combine
import SwiftUI

@MainActor
final class ExplorerTrashManager: ObservableObject {
    static let shared = ExplorerTrashManager()
    weak var locations: SecurityScopedFolderStore?
    let failures = PassthroughSubject<String, Never>()
    private var busy = false
    private var unreadable = false

    struct Entry: Identifiable, Codable, Hashable, Sendable {
        let id: UUID
        let rootPath: String
        let originalRelativePath: String
        let trashRelativePath: String
        let deletedAt: Date
        let displayName: String
    }

    @Published private(set) var entries: [Entry] = []

    private let metadataURL: URL

    #if DEBUG
    private var testRoot: URL?

    init(testRoot: URL, index: URL) {
        self.testRoot = testRoot
        metadataURL = index
        load()
    }
    #endif

    init() {
        let base = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first ?? FileManager.default.temporaryDirectory
        let directory = base.appendingPathComponent("NikaidoExplorer", isDirectory: true)
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        metadataURL = directory.appendingPathComponent("trash-index.json")
        load()
    }

    var canUndo: Bool { !entries.isEmpty }

    private func root(for path: String) throws -> URL {
        #if DEBUG
        if let testRoot, testRoot.standardizedFileURL.path == path { return testRoot }
        #endif
        guard let root = locations?.locations.first(where: {
            $0.rootURL.standardizedFileURL.path == path
        })?.rootURL else {
            throw ExplorerOperationError.operationFailed(
                "Vuelve a seleccionar la carpeta autorizada que contiene la papelera en Archivos."
            )
        }
        return root
    }

    private func begin() throws {
        guard !unreadable else {
            throw ExplorerOperationError.operationFailed("No se pudo leer el índice de la papelera. Se conserva sin cambios.")
        }
        guard !busy else {
            throw ExplorerOperationError.operationFailed("La papelera está ocupada. Inténtalo de nuevo.")
        }
        busy = true
    }

    private func persist(_ next: [Entry], publish: Bool = true) async throws {
        let url = metadataURL
        try await Task.detached(priority: .utility) {
            try JSONEncoder().encode(next).write(to: url, options: .atomic)
        }.value
        if publish { entries = next }
    }

    func moveToTrash(_ items: [ExplorerFileItem], root: URL, meter: ExplorerMeter) async throws {
        try begin()
        defer { busy = false }
        let base = try self.root(for: root.standardizedFileURL.path)
        let prefix = base.standardizedFileURL.pathComponents
        var committed = entries
        defer { entries = committed }
        for item in items {
            try meter.check()
            let parts = item.url.standardizedFileURL.pathComponents
            guard parts.starts(with: prefix), parts.count > prefix.count,
                  parts[prefix.count].lowercased() != ".nikaidotrash",
                  parts.last == item.name else { throw ExplorerOperationError.outsideAuthorizedRoot }
            let id = UUID()
            let entry = Entry(
                id: id, rootPath: base.standardizedFileURL.path,
                originalRelativePath: parts.dropFirst(prefix.count).joined(separator: "/"),
                trashRelativePath: ".NikaidoTrash/\(id.uuidString)/\(item.name)",
                deletedAt: Date(), displayName: item.name
            )
            // Write ahead so a crash or a full disk after a successful move
            // can never strand an unindexed file. Keep earlier successes.
            let next = [entry] + committed
            try await persist(next, publish: false)
            do {
                let saved = try await Self.relocate(entry, root: base, restoring: false)
                committed = next
                meter.processed(item.url.path + " → " + saved.path)
            } catch {
                try await persist(committed, publish: false)
                throw error
            }
        }
    }

    func undoLast(meter: ExplorerMeter) async throws {
        guard let entry = entries.first else { return }
        try await restore(entry, meter: meter)
    }

    func restore(_ entry: Entry, meter: ExplorerMeter) async throws {
        try begin()
        defer { busy = false }
        guard entries.contains(entry) else { throw CocoaError(.fileNoSuchFile) }
        let root = try root(for: entry.rootPath)
        let saved = try await Self.relocate(entry, root: root, restoring: true)
        meter.published(at: saved)
        meter.processed(saved.path)
        try await persist(entries.filter { $0.id != entry.id })
    }

    private nonisolated static func paths(_ entry: Entry, _ root: URL) throws -> (URL, URL) {
        let parts = entry.originalRelativePath.components(separatedBy: "/")
        guard parts.last == entry.displayName,
              parts.first?.lowercased() != ".nikaidotrash",
              parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }),
              entry.trashRelativePath == ".NikaidoTrash/\(entry.id.uuidString)/\(entry.displayName)" else {
            throw ExplorerOperationError.outsideAuthorizedRoot
        }
        let original = root.appendingPathComponent(entry.originalRelativePath)
        let trash = root.appendingPathComponent(entry.trashRelativePath)
        try ExplorerFileEngine.checkedPath(trash, root: root)
        return (original, trash)
    }

    private nonisolated static func relocate(_ entry: Entry, root: URL, restoring: Bool) async throws -> URL {
        try await Task.detached(priority: .userInitiated) {
            let (original, trash) = try Self.paths(entry, root)
            try ExplorerFileEngine.checkedPath(original, root: root)
            let source = restoring ? trash : original
            let target = restoring ? original : trash
            let parent = target.deletingLastPathComponent()
            let fm = FileManager.default

            // Only coordinate existing folders. Providers can reject a write
            // claim on the as-yet nonexistent destination file.
            if !fm.fileExists(atPath: parent.path) {
                try ExplorerFileEngine.coordinatedWrite(at: root) { granted in
                    guard granted.standardizedFileURL.path == root.standardizedFileURL.path else {
                        throw ExplorerOperationError.outsideAuthorizedRoot
                    }
                    try ExplorerFileEngine.checkedPath(parent, root: root)
                    try fm.createDirectory(at: parent, withIntermediateDirectories: true)
                }
            }
            let coordinator = NSFileCoordinator(filePresenter: nil)
            var failure: NSError?
            var result: Result<URL, Error>?
            coordinator.coordinate(
                writingItemAt: source, options: .forMoving,
                writingItemAt: parent, options: [], error: &failure
            ) { from, folder in
                result = Result {
                    guard from.standardizedFileURL.path == source.standardizedFileURL.path,
                          folder.standardizedFileURL.path == parent.standardizedFileURL.path else {
                        throw ExplorerOperationError.outsideAuthorizedRoot
                    }
                    try ExplorerFileEngine.checkedPath(from, root: root)
                    let to = restoring
                        ? ExplorerFileEngine.uniqueDestination(for: target, in: folder)
                        : folder.appendingPathComponent(target.lastPathComponent)
                    try ExplorerFileEngine.checkedPath(to, root: root)
                    try fm.moveItem(at: from, to: to)
                    coordinator.item(at: from, didMoveTo: to)
                    return to
                }
            }
            if let result { return try result.get() }
            if let failure { throw failure }
            throw CocoaError(.fileWriteNoPermission)
        }.value
    }

    func totalBytes() async -> Int64 {
        let current = entries.compactMap { entry in
            (try? root(for: entry.rootPath)).map { (entry, $0) }
        }
        return await Task.detached(priority: .utility) {
            var total: Int64 = 0
            for (entry, root) in current {
                guard let (_, file) = try? Self.paths(entry, root) else { continue }
                total += ExplorerStorageUsage.size(of: file)
            }
            return total
        }.value
    }

    func empty() async {
        do {
            try begin()
            defer { busy = false }
            for entry in entries {
                let base = try root(for: entry.rootPath)
                try await Task.detached(priority: .utility) {
                    let (_, source) = try Self.paths(entry, base)
                    try ExplorerFileEngine.coordinatedWrite(at: source, options: .forDeleting) { url in
                        guard url.standardizedFileURL.path == source.standardizedFileURL.path else {
                            throw ExplorerOperationError.outsideAuthorizedRoot
                        }
                        try ExplorerFileEngine.checkedPath(url, root: base)
                        try FileManager.default.removeItem(at: url)
                    }
                }.value
                try await persist(entries.filter { $0.id != entry.id })
            }
        } catch {
            failures.send(ExplorerErrorText.message(for: error))
        }
    }

    private func load() {
        do {
            entries = try JSONDecoder().decode([Entry].self, from: Data(contentsOf: metadataURL))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return
        } catch {
            unreadable = true
        }
    }
}

struct ExplorerTrashView: View {
    @ObservedObject var trash: ExplorerTrashManager
    let onRestore: (ExplorerTrashManager.Entry) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var confirmEmpty = false

    var body: some View {
        NavigationStack {
            List {
                if trash.entries.isEmpty {
                    VStack(spacing: 8) {
                        Image(systemName: "trash")
                            .font(.largeTitle)
                            .foregroundStyle(.secondary)
                        Text("Papelera vacía").font(.headline)
                        Text("Los archivos eliminados por Takopi Explorer aparecerán aquí.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 30)
                }
                ForEach(trash.entries) { entry in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(entry.displayName)
                            Text(entry.deletedAt.formatted(date: .abbreviated, time: .shortened))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Restaurar") {
                            onRestore(entry)
                            dismiss()
                        }
                    }
                }
            }
            .navigationTitle("Papelera")
            .confirmationDialog("¿Eliminar definitivamente lo que hay en la papelera?", isPresented: $confirmEmpty) {
                Button("Vaciar papelera", role: .destructive) { Task { await trash.empty() } }
            }
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Vaciar", role: .destructive) {
                        confirmEmpty = true
                    }
                    .disabled(trash.entries.isEmpty)
                }
            }
        }
    }
}
