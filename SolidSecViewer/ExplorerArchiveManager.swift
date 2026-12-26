import Foundation
import ZIPFoundation
import SWCompression
import Unrar
#if canImport(Cunrar)
import Cunrar
#endif

enum ExplorerArchiveManager {
    static let supportedExtensions = Set(["zip", "7z", "rar", "ipa", "apk"])
    private static let maximumEntries = 100_000

    // SWCompression 4.8.x expands 7z entries to Data, so this path is
    // intentionally bounded until a streaming 7z backend is introduced.
    private static let maximum7zCompressedBytes: Int64 = 512 * 1024 * 1024
    private static let maximum7zExpandedBytes: Int64 = 384 * 1024 * 1024

    static func canExtract(_ url: URL) -> Bool {
        supportedExtensions.contains(url.pathExtension.lowercased())
    }

    private static func work<T: Sendable>(
        _ meter: ExplorerMeter, operation: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try await withTaskCancellationHandler {
            try await Task.detached(priority: .userInitiated, operation: operation).value
        } onCancel: {
            meter.cancel()
        }
    }

    /// Validate and publish inside one provider access. A single member
    /// shares the same stage and checks as extraction of the entire archive.
    static func extract(
        archiveURL: URL, into directory: URL, sourceRoot: URL, root: URL,
        member: String? = nil, password: String? = nil, meter: ExplorerMeter
    ) async throws {
        try await work(meter) {
            try meter.check()
            try ExplorerFileEngine.checkedPath(archiveURL, root: sourceRoot)
            try ExplorerFileEngine.checkedPath(directory, root: root, allowRoot: true)
            let ext = archiveURL.pathExtension.lowercased()
            try coordinatedReadWrite(archive: archiveURL, destination: directory) { archive, parent in
                try ExplorerFileEngine.checkedPath(archive, root: sourceRoot)
                try ExplorerFileEngine.checkedPath(parent, root: root, allowRoot: true)
                let fm = FileManager.default
                let folder = archiveURL.deletingPathExtension().lastPathComponent
                let name = try member.map { try safeArchiveComponents($0).last ?? "" } ?? folder
                guard !name.isEmpty, name != ".", name != "..", name.lowercased() != ".nikaidotrash" else {
                    throw ExplorerOperationError.invalidName
                }
                let final = ExplorerFileEngine.uniqueDestination(
                    for: parent.appendingPathComponent(name), in: parent
                )
                try ExplorerFileEngine.checkedPath(final, root: root)
                let stage = parent.appendingPathComponent(".nikaido-extract-\(UUID().uuidString)", isDirectory: true)
                try fm.createDirectory(at: stage, withIntermediateDirectories: false)
                defer { try? fm.removeItem(at: stage) }
                try ExplorerFileEngine.checkedPath(stage, root: root)
                try meter.check()
                switch ext {
                case "zip", "ipa", "apk":
                    try extractZIP(archive, to: stage, member: member, meter: meter)
                case "7z" where member == nil:
                    try extractSevenZip(archive, to: stage, meter: meter)
                case "rar":
                    try extractRAR(archive, to: stage, password: password, member: member, meter: meter)
                default:
                    throw ExplorerOperationError.unsupportedArchive
                }
                let ready = try member.map { try safeDestination(root: stage, archivePath: $0) } ?? stage
                try ExplorerFileEngine.checkedPath(ready, root: root)
                try meter.check(commit: true)
                try fm.moveItem(at: ready, to: final)
                meter.published(at: final)
            }
        }
    }

    /// Creates ZIP directly from the selected hierarchy. No plaintext staging
    /// copy of all selected files is produced first.
    static func createZIP(
        from items: [ExplorerFileItem],
        in destinationDirectory: URL,
        root: URL, meter: ExplorerMeter
    ) async throws -> URL {
        guard !items.isEmpty else { throw ExplorerOperationError.invalidName }
        return try await work(meter) {
            let fm = FileManager.default
            try ExplorerFileEngine.checkedPath(destinationDirectory, root: root, allowRoot: true)
            let name = items.count == 1
                ? items[0].url.deletingPathExtension().lastPathComponent + ".zip"
                : "Archivo \(timestampForFilename()).zip"
            let final = ExplorerFileEngine.uniqueDestination(
                for: destinationDirectory.appendingPathComponent(name), in: destinationDirectory
            )
            try ExplorerFileEngine.checkedPath(final, root: root)
            var plan: [Input] = []
            var paths = Set<String>()
            var total: Int64 = 0
            for item in items {
                try ExplorerFileEngine.checkedPath(item.url, root: root)
                try collect(item.url, path: item.name, plan: &plan, paths: &paths, total: &total, meter: meter)
            }
            try requireFreeSpace(destination: destinationDirectory, required: total)
            try meter.check()
            meter.plan(total, items: plan.count)
            let stage = destinationDirectory.appendingPathComponent(".nikaido-zip-\(UUID().uuidString).zip")
            defer { try? fm.removeItem(at: stage) }
            do {
                let archive = try ZIPFoundation.Archive(url: stage, accessMode: .create)
                for input in plan {
                    try meter.check()
                    try ExplorerFileEngine.coordinatedRead(at: input.url) { url in
                        try ExplorerFileEngine.checkedPath(url, root: root)
                        let info = try url.resourceValues(forKeys: [.fileSizeKey, .isDirectoryKey])
                        guard info.isDirectory == input.directory,
                              input.directory || info.fileSize == input.size else {
                            throw ExplorerOperationError.operationFailed("Cambió un elemento de la selección.")
                        }
                        let progress = Progress(totalUnitCount: Int64(input.size))
                        if !input.directory { try meter.track(progress) }
                        do {
                            try archive.addEntry(with: input.path, fileURL: url,
                                                 compressionMethod: .deflate, progress: progress)
                        } catch {
                            if progress.isCancelled { throw CancellationError() }
                            throw error
                        }
                        meter.processed(input.path, compressedBytes: Int64(input.size))
                    }
                }
            }
            try meter.check(commit: true)
            try coordinatedMove(source: stage, destination: final, root: root)
            meter.published(at: final)
            return final
        }
    }

    // MARK: - ZIP

    private static func extractZIP(
        _ archiveURL: URL,
        to destinationDirectory: URL, member: String?, meter: ExplorerMeter
    ) throws {
        try ExplorerPackageArchive.verifyZipTail(archiveURL)
        let archive = try ZIPFoundation.Archive(
            url: archiveURL,
            accessMode: .read
        )

        var count = 0
        var totalBytes: Int64 = 0
        var paths = Set<String>()

        var files = 0
        for entry in archive {
            try meter.check()
            count += 1
            guard count <= maximumEntries else {
                throw ExplorerOperationError.tooManyArchiveEntries
            }

            if entry.type == .symlink {
                throw ExplorerOperationError.unsafeArchivePath(entry.path)
            }

            let key = try normalizedArchiveKey(entry.path)
            guard paths.insert(key).inserted else {
                throw ExplorerOperationError.operationFailed(
                    "El ZIP contiene rutas duplicadas: \(entry.path)"
                )
            }

            _ = try safeDestination(
                root: destinationDirectory,
                archivePath: entry.path
            )

            if entry.type == .file && (member == nil || member == entry.path) {
                files += 1
                if member != nil && entry.uncompressedSize > ExplorerPackageArchive.maxExportFile {
                    throw ExplorerOperationError.operationFailed("El archivo seleccionado supera 1 GB.")
                }
                guard entry.uncompressedSize <= UInt64(Int64.max) else {
                    throw ExplorerOperationError.operationFailed(
                        "El ZIP contiene un archivo demasiado grande."
                    )
                }

                let added = totalBytes.addingReportingOverflow(
                    Int64(entry.uncompressedSize)
                )

                guard !added.overflow else {
                    throw ExplorerOperationError.operationFailed(
                        "El tamaño descomprimido excede el límite representable."
                    )
                }

                totalBytes = added.partialValue
            }
        }

        try requireFreeSpace(
            destination: destinationDirectory,
            required: totalBytes
        )

        guard member == nil || files == 1 else { throw CocoaError(.fileReadCorruptFile) }
        meter.plan(totalBytes, items: files)
        for entry in archive {
            try meter.check()
            if let member, entry.path != member { continue }

            let destination = try safeDestination(
                root: destinationDirectory,
                archivePath: entry.path
            )

            switch entry.type {
            case .directory:
                try FileManager.default.createDirectory(
                    at: destination,
                    withIntermediateDirectories: true
                )

            case .file:
                try FileManager.default.createDirectory(
                    at: destination.deletingLastPathComponent(),
                    withIntermediateDirectories: true
                )
                try stream(to: destination, expected: entry.uncompressedSize, meter: meter) { write in
                    let crc = try archive.extract(entry, bufferSize: 256 * 1024) { data in
                        try write(data)
                    }
                    guard crc == entry.checksum else { throw CocoaError(.fileReadCorruptFile) }
                }
                meter.processed(entry.path)

            case .symlink:
                throw ExplorerOperationError.unsafeArchivePath(entry.path)
            }
        }
    }

    // MARK: - 7z

    private static func extractSevenZip(
        _ archiveURL: URL,
        to destinationDirectory: URL, meter: ExplorerMeter
    ) throws {
        let values = try archiveURL.resourceValues(forKeys: [.fileSizeKey])
        let compressedSize = Int64(values.fileSize ?? 0)

        guard compressedSize <= maximum7zCompressedBytes else {
            throw ExplorerOperationError.archiveTooLargeForInMemory7z
        }

        let container = try Data(
            contentsOf: archiveURL,
            options: [.mappedIfSafe]
        )

        // Validate the metadata before SWCompression allocates decompressed
        // Data objects. This blocks path traversal and obvious archive bombs
        // before extraction work begins.
        let infos = try SevenZipContainer.info(container: container)

        guard infos.count <= maximumEntries else {
            throw ExplorerOperationError.tooManyArchiveEntries
        }

        var expectedExpandedBytes: Int64 = 0
        var paths = Set<String>()

        var files = 0
        for info in infos {
            try meter.check()
            let path = info.name
            let key = try normalizedArchiveKey(path)

            guard paths.insert(key).inserted else {
                throw ExplorerOperationError.operationFailed(
                    "El 7z contiene rutas duplicadas: \(path)"
                )
            }

            _ = try safeDestination(
                root: destinationDirectory,
                archivePath: path
            )

            guard !info.isAnti else {
                throw ExplorerOperationError.unsafeArchivePath(path)
            }

            switch info.type {
            case .regular:
                files += 1
                guard let size = info.size, size >= 0 else {
                    throw ExplorerOperationError.operationFailed(
                        "El 7z no informa el tamaño de uno de sus archivos."
                    )
                }

                let added = expectedExpandedBytes.addingReportingOverflow(
                    Int64(size)
                )

                guard !added.overflow else {
                    throw ExplorerOperationError.operationFailed(
                        "El tamaño descomprimido del 7z es inválido."
                    )
                }

                expectedExpandedBytes = added.partialValue

                guard expectedExpandedBytes <= maximum7zExpandedBytes else {
                    throw ExplorerOperationError.archiveTooLargeForInMemory7z
                }

            case .directory:
                break

            default:
                // Links, devices, sockets, FIFOs, unknown values and any
                // future special type are rejected rather than materialized.
                throw ExplorerOperationError.unsafeArchivePath(path)
            }
        }

        try requireFreeSpace(
            destination: destinationDirectory,
            required: expectedExpandedBytes
        )

        try meter.check()
        let entries = try SevenZipContainer.open(container: container)
        try meter.check()
        meter.plan(expectedExpandedBytes, items: files)

        guard entries.count == infos.count else {
            throw ExplorerOperationError.operationFailed(
                "El índice del 7z cambió durante la extracción."
            )
        }

        var actualBytes: Int64 = 0

        for entry in entries {
            try meter.check()

            let destination = try safeDestination(
                root: destinationDirectory,
                archivePath: entry.info.name
            )

            guard !entry.info.isAnti else {
                throw ExplorerOperationError.unsafeArchivePath(entry.info.name)
            }

            switch entry.info.type {
            case .directory:
                try FileManager.default.createDirectory(
                    at: destination,
                    withIntermediateDirectories: true
                )

            case .regular:
                guard let data = entry.data else {
                    throw ExplorerOperationError.operationFailed(
                        "El 7z contiene un archivo sin datos disponibles."
                    )
                }

                let added = actualBytes.addingReportingOverflow(Int64(data.count))

                guard
                    !added.overflow,
                    added.partialValue <= maximum7zExpandedBytes
                else {
                    throw ExplorerOperationError.archiveTooLargeForInMemory7z
                }

                actualBytes = added.partialValue

                try FileManager.default.createDirectory(
                    at: destination.deletingLastPathComponent(),
                    withIntermediateDirectories: true
                )

                guard let size = entry.info.size, Int64(size) == Int64(data.count) else {
                    throw CocoaError(.fileReadCorruptFile)
                }
                try stream(to: destination, expected: UInt64(data.count), meter: meter) { write in
                    for offset in stride(from: 0, to: data.count, by: 256 * 1024) {
                        let start = data.startIndex + offset
                        try write(data[start..<min(start + 256 * 1024, data.endIndex)])
                    }
                }
                meter.processed(entry.info.name)

            default:
                throw ExplorerOperationError.unsafeArchivePath(entry.info.name)
            }
        }

        guard actualBytes == expectedExpandedBytes else {
            throw ExplorerOperationError.operationFailed(
                "El tamaño extraído del 7z no coincide con su índice."
            )
        }
    }

    // MARK: - RAR

    static func rarIndex(_ archive: Unrar.Archive, meter: ExplorerMeter? = nil) throws -> [Unrar.Entry] {
        guard !archive.isVolume else {
            throw ExplorerOperationError.operationFailed("No se admiten RAR divididos en volúmenes.")
        }
        if !archive.isHeaderEncrypted { try checkRAREnd(archive.fileURL) }
        let count = try checkHeaders(archive, meter: meter)
        try meter?.check()
        let entries = try archive.entries()
        guard entries.count == count, count > 0 else { throw CocoaError(.fileReadCorruptFile) }
        var paths = Set<String>()
        var parents = Set<String>()
        var files = Set<String>()
        var total: UInt64 = 0
        for entry in entries {
            try meter?.check()
            let key = try normalizedArchiveKey(entry.fileName)
            guard paths.insert(key).inserted, entry.uncompressedSize <= UInt64(Int64.max) - total,
                  !entry.fileName.contains("\u{FFFD}"), entry.directory || !entry.fileName.hasSuffix("/") else {
                throw ExplorerOperationError.unsafeArchivePath(entry.fileName)
            }
            total += entry.uncompressedSize
            if !entry.directory { files.insert(key) }
            var parent = ""
            for part in key.split(separator: "/").dropLast() {
                parent += (parent.isEmpty ? "" : "/") + String(part)
                if !parents.insert(parent).inserted { continue }
                guard parents.count <= maximumEntries else { throw ExplorerOperationError.tooManyArchiveEntries }
            }
        }
        guard parents.isDisjoint(with: files) else { throw CocoaError(.fileReadCorruptFile) }
        return entries
    }

    // RAR_SKIP can jump over a truncated final payload and report EOF.
    // Only accept single-volume RAR4/5 with a recognizable end header.
    private static func checkRAREnd(_ url: URL) throws {
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        let signature = try file.read(upToCount: 8) ?? Data()
        let size = try file.seekToEnd()
        let window = min(size, 64)
        guard signature.count == 8, window >= 8,
              signature.starts(with: [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07]) else {
            throw CocoaError(.fileReadCorruptFile)
        }
        try file.seek(toOffset: size - window)
        let tail = [UInt8](try file.read(upToCount: Int(window)) ?? Data())
        if signature[6] == 0 {
            // RAR4 ENDARC, including optional CRC, volume number and reserved fields.
            for length in [7, 9, 11, 13, 14, 16, 18, 20] where tail.count >= length {
                let i = tail.count - length
                if tail[i + 2] == 0x7B, tail[i + 5] == UInt8(length), tail[i + 6] == 0 { return }
            }
        } else if signature[6] == 1, signature[7] == 0 {
            // RAR5 end header, size and fields all fit in single-byte vints.
            if tail.suffix(4).elementsEqual([3, 5, 4, 0]) ||
                tail.suffix(4).elementsEqual([3, 5, 0, 0]) { return }
        }
        throw ExplorerOperationError.operationFailed(
            "RAR incompleto o formato de cierre no compatible. Comprueba la descarga."
        )
    }

    // Unrar.Entry omits redirection attributes and entries() can return a
    // partial array on RAR_SKIP failure. Inspect headers only, never payloads.
    private static func checkHeaders(_ archive: Unrar.Archive, meter: ExplorerMeter?) throws -> Int {
        #if canImport(Cunrar)
        var flags = RAROpenArchiveDataEx()
        flags.OpenMode = UInt32(RAR_OM_LIST_INCSPLIT)
        let handle = archive.fileURL.path.withCString { name in
            flags.ArcName = UnsafeMutablePointer(mutating: name)
            return RAROpenArchiveEx(&flags)
        }
        guard let handle else { throw CocoaError(.fileReadCorruptFile) }
        defer { RARCloseArchive(handle) }
        guard flags.OpenResult == ERAR_SUCCESS else { throw CocoaError(.fileReadCorruptFile) }
        if let password = archive.password {
            password.withCString { RARSetPassword(handle, UnsafeMutablePointer(mutating: $0)) }
        }
        let length = try archive.fileURL.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard length > 0 else { throw CocoaError(.fileReadCorruptFile) }
        var remaining = UInt64(length)
        // RAR_SKIP may seek past EOF. Count at least the signature and the
        // minimum headers even when the data CRC cannot yet be checked.
        guard remaining >= 14 else { throw CocoaError(.fileReadCorruptFile) }
        remaining -= 14
        var count = 0
        while true {
            try meter?.check()
            var header = RARHeaderDataEx()
            let code = RARReadHeaderEx(handle, &header)
            if code == ERAR_END_ARCHIVE { return count }
            guard code == ERAR_SUCCESS else {
                throw ExplorerOperationError.operationFailed("Índice RAR dañado o contraseña incorrecta.")
            }
            count += 1
            guard count <= maximumEntries else { throw ExplorerOperationError.tooManyArchiveEntries }
            let nameLength = withUnsafeBytes(of: header.FileName) { $0.firstIndex(of: 0) ?? $0.count }
            guard nameLength > 0, nameLength < 1023 else { throw CocoaError(.fileReadCorruptFile) }
            guard header.DictSize <= 256 * 1024 else {
                throw ExplorerOperationError.operationFailed("El diccionario RAR supera el límite de memoria de 256 MB.")
            }
            let mode = header.FileAttr & 0o170000
            guard header.RedirType == 0,
                  header.Flags & UInt32(RHDF_SPLITBEFORE | RHDF_SPLITAFTER) == 0,
                  header.HostOS != 3 || mode == 0 || mode == 0o100000 || mode == 0o040000 else {
                throw ExplorerOperationError.operationFailed("RAR con enlaces, archivos especiales o volúmenes no compatibles.")
            }
            let packed = UInt64(header.PackSizeHigh) << 32 | UInt64(header.PackSize)
            guard remaining >= 7, packed <= remaining - 7,
                  RARProcessFile(handle, RAR_SKIP, nil, nil) == ERAR_SUCCESS else {
                throw CocoaError(.fileReadCorruptFile)
            }
            remaining -= packed + 7
        }
        #else
        throw ExplorerOperationError.operationFailed("No está disponible la validación segura de cabeceras RAR.")
        #endif
    }

    private static func extractRAR(
        _ archiveURL: URL, to directory: URL, password: String?, member: String?, meter: ExplorerMeter
    ) throws {
        let archive: Unrar.Archive
        let entries: [Unrar.Entry]
        do {
            archive = try Unrar.Archive(fileURL: archiveURL, password: password)
            entries = try rarIndex(archive, meter: meter).filter { member == nil || $0.fileName == member }
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as ExplorerOperationError {
            throw error
        } catch {
            throw ExplorerOperationError.operationFailed("No se pudo leer el RAR. Comprueba el formato, la descarga y la contraseña.")
        }
        let files = entries.filter { !$0.directory }
        if member != nil {
            guard files.count == 1 else { throw CocoaError(.fileReadCorruptFile) }
            guard files[0].uncompressedSize <= ExplorerPackageArchive.maxExportFile else {
                throw ExplorerOperationError.operationFailed("El archivo seleccionado supera 1 GB.")
            }
        }
        if files.contains(where: { $0.encrypted }), password?.isEmpty != false {
            throw ExplorerOperationError.operationFailed("Introduce la contraseña en el navegador RAR.")
        }
        let total = files.reduce(Int64(0)) { $0 + Int64($1.uncompressedSize) }
        try requireFreeSpace(destination: directory, required: total)
        meter.plan(total, items: files.count)
        for entry in entries {
            try meter.check()
            let url = try safeDestination(root: directory, archivePath: entry.fileName)
            try FileManager.default.createDirectory(
                at: entry.directory ? url : url.deletingLastPathComponent(), withIntermediateDirectories: true
            )
            if entry.directory { continue }
            try stream(to: url, expected: entry.uncompressedSize, meter: meter) { write in
                var failure: Error?
                do {
                    try archive.extract(entry) { data, progress in
                        do { try write(data) }
                        catch {
                            failure = error
                            progress.cancel()
                        }
                    }
                } catch {
                    if let failure { throw failure }
                    throw ExplorerOperationError.operationFailed("RAR dañado, contraseña incorrecta o método no compatible.")
                }
                if let failure { throw failure }
            }
            meter.processed(entry.fileName)
        }
    }

    private static func stream(
        to url: URL, expected: UInt64, meter: ExplorerMeter,
        consume: (@escaping (Data) throws -> Void) throws -> Void
    ) throws {
        try Data().write(to: url, options: .withoutOverwriting)
        let handle = try FileHandle(forWritingTo: url)
        var written: UInt64 = 0
        do {
            try consume { data in
                try meter.check()
                guard UInt64(data.count) <= expected - written else { throw CocoaError(.fileReadCorruptFile) }
                try handle.write(contentsOf: data)
                written += UInt64(data.count)
                meter.add(data.count)
            }
            guard written == expected else { throw CocoaError(.fileReadCorruptFile) }
            try handle.close()
        } catch {
            try? handle.close()
            throw error
        }
    }

    // MARK: - ZIP creation

    private struct Input {
        let url: URL
        let path: String
        let directory: Bool
        let size: Int
    }

    private static func collect(
        _ url: URL, path: String, plan: inout [Input], paths: inout Set<String>,
        total: inout Int64, meter: ExplorerMeter
    ) throws {
        try meter.check()
        guard plan.count < maximumEntries else { throw ExplorerOperationError.tooManyArchiveEntries }
        let info = try url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey, .isRegularFileKey, .fileSizeKey])
        guard info.isSymbolicLink != true, info.isDirectory == true || info.isRegularFile == true,
              paths.insert(try normalizedArchiveKey(path)).inserted else {
            throw ExplorerOperationError.unsafeArchivePath(path)
        }
        let directory = info.isDirectory == true
        let size = directory ? 0 : (info.fileSize ?? -1)
        guard size >= 0, Int64(size) <= Int64.max - total else { throw ExplorerOperationError.invalidName }
        total += Int64(size)
        plan.append(Input(url: url, path: path, directory: directory, size: size))
        guard directory else { return }
        let children = try FileManager.default.contentsOfDirectory(at: url, includingPropertiesForKeys: nil)
        for child in children {
            try collect(child, path: path + "/" + child.lastPathComponent, plan: &plan,
                        paths: &paths, total: &total, meter: meter)
        }
    }

    // MARK: - Safety

    private static func safeDestination(
        root: URL,
        archivePath rawPath: String
    ) throws -> URL {
        let components = try safeArchiveComponents(rawPath)
        var destination = root

        for component in components {
            destination.appendPathComponent(component)
        }

        let canonicalRoot = root.standardizedFileURL
        let canonicalDestination = destination.standardizedFileURL
        let prefix = canonicalRoot.path.hasSuffix("/")
            ? canonicalRoot.path
            : canonicalRoot.path + "/"

        guard canonicalDestination.path.hasPrefix(prefix) else {
            throw ExplorerOperationError.unsafeArchivePath(rawPath)
        }

        return canonicalDestination
    }

    private static func normalizedArchiveKey(_ rawPath: String) throws -> String {
        try safeArchiveComponents(rawPath)
            .map { $0.lowercased() }
            .joined(separator: "/")
    }

    private static func safeArchiveComponents(
        _ rawPath: String
    ) throws -> [String] {
        let components = try ExplorerPackageArchive.validatedComponents(rawPath)
        guard !rawPath.hasPrefix("~"), !rawPath.contains("//"), rawPath.utf8.count <= 4096,
              components.count <= 128, components.allSatisfy({ $0.utf8.count <= 255 }) else {
            throw ExplorerOperationError.unsafeArchivePath(rawPath)
        }
        return components
    }

    private static func requireFreeSpace(
        destination: URL,
        required: Int64
    ) throws {
        guard required > 0 else { return }

        let values = try destination.resourceValues(
            forKeys: [.volumeAvailableCapacityForImportantUsageKey]
        )

        guard let available = values.volumeAvailableCapacityForImportantUsage else {
            return
        }

        let margin = max(
            Int64(256 * 1024 * 1024),
            required / 20
        )

        let needed = required.addingReportingOverflow(margin)

        guard
            !needed.overflow,
            available >= needed.partialValue
        else {
            throw ExplorerOperationError.insufficientStorage(
                required: needed.overflow ? required : needed.partialValue,
                available: available
            )
        }
    }

    private static func coordinatedReadWrite(
        archive: URL,
        destination: URL,
        operation: (URL, URL) throws -> Void
    ) throws {
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordinationError: NSError?
        var operationError: Error?

        coordinator.coordinate(
            readingItemAt: archive,
            options: [],
            writingItemAt: destination,
            options: [],
            error: &coordinationError
        ) { coordinatedArchive, coordinatedDestination in
            do {
                try operation(coordinatedArchive, coordinatedDestination)
            } catch {
                operationError = error
            }
        }

        if let coordinationError {
            throw coordinationError
        }

        if let operationError {
            throw operationError
        }
    }

    private static func coordinatedMove(
        source: URL,
        destination: URL,
        root: URL
    ) throws {
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordinationError: NSError?
        var operationError: Error?
        let destinationParent = destination.deletingLastPathComponent()
        let destinationName = destination.lastPathComponent

        coordinator.coordinate(
            writingItemAt: source,
            options: .forMoving,
            writingItemAt: destinationParent,
            options: [],
            error: &coordinationError
        ) { coordinatedSource, coordinatedParent in
            do {
                let coordinatedDestination = coordinatedParent
                    .appendingPathComponent(destinationName)
                try ExplorerFileEngine.checkedPath(coordinatedSource, root: root)
                try ExplorerFileEngine.checkedPath(coordinatedDestination, root: root)
                try FileManager.default.moveItem(
                    at: coordinatedSource,
                    to: coordinatedDestination
                )
            } catch {
                operationError = error
            }
        }

        if let coordinationError {
            throw coordinationError
        }

        if let operationError {
            throw operationError
        }
    }

    private static func timestampForFilename() -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd_HH-mm-ss"
        return formatter.string(from: Date())
    }
}
