import SwiftUI
import UIKit
import Combine
import AVKit
import AVFoundation
import VisionKit
import CryptoKit
import ImageIO
import Network
import Security

private enum RemoteError: LocalizedError {
    case qr, connection, password, damaged, unsupported, legacy, size, secPassword, secFormat

    var errorDescription: String? {
        switch self {
        case .qr: return "Escanea el QR de Remote Vault de una PC en tu red privada."
        case .connection: return "Conexión cerrada o identidad no válida. Revisa la Wi-Fi, el permiso de red local y genera otro QR."
        case .password: return "Contraseña incorrecta o configuración dañada."
        case .damaged: return "El respaldo está incompleto o no se pudo autenticar."
        case .unsupported: return "Vista previa disponible para fotos, texto UTF-8 y videos compatibles con iOS."
        case .legacy: return "El índice antiguo no permite verificar este archivo por rangos. Se ha bloqueado su lectura."
        case .size: return "El archivo supera el límite de vista previa en memoria."
        case .secPassword: return "Contraseña .sec incorrecta o colección .sec incompatible."
        case .secFormat: return "La colección .sec contiene archivos o cabeceras incompatibles. No se modificó el respaldo."
        }
    }
}

private struct RemotePair {
    let host: IPv4Address
    let port: NWEndpoint.Port
    let pin: Data
    let token: Data

    init(_ payload: String) throws {
        let fields = payload.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard fields.count == 5, fields[0] == "TKRV1",
              let ip = IPv4Address(fields[1]),
              let number = UInt16(fields[2]), number > 0,
              let port = NWEndpoint.Port(rawValue: number) else { throw RemoteError.qr }
        let octets = Array(ip.rawValue)
        guard octets.map({ String($0) }).joined(separator: ".") == fields[1] else {
            throw RemoteError.qr
        }
        guard octets[0] == 10 || (octets[0] == 172 && (16...31).contains(octets[1]))
                || (octets[0] == 192 && octets[1] == 168) else { throw RemoteError.qr }
        func decode(_ s: String) throws -> Data {
            let bytes = Array(s.utf8)
            guard bytes.count == 64,
                  bytes.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
            else { throw RemoteError.qr }
            var value = Data()
            for i in stride(from: 0, to: 64, by: 2) {
                guard let byte = UInt8(String(decoding: bytes[i...i+1], as: UTF8.self), radix: 16)
                else { throw RemoteError.qr }
                value.append(byte)
            }
            return value
        }
        self.host = ip
        self.port = port
        pin = try decode(fields[3])
        token = try decode(fields[4])
    }
}

// The reader and AVAssetResourceLoader run on worker queues. NWConnection
// callbacks use a separate queue, never the caller's serial request queue.
private final class RemoteWire: @unchecked Sendable {
    private final class Reply: @unchecked Sendable {
        let ready = DispatchSemaphore(value: 0)
        var data: Data?
        func finish(_ bytes: Data?) {
            data = bytes
            ready.signal()
        }
    }

    private let connection: NWConnection
    private let queue = DispatchQueue(label: "takopi.remote.tls")
    private let transaction = NSLock()
    private let state = NSLock()
    private var closed = false
    private var lastIO = ProcessInfo.processInfo.systemUptime

    init(pair: RemotePair) {
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv13)
        let pin = pair.pin
        sec_protocol_options_set_verify_block(options, { _, trust, complete in
            let server = sec_trust_copy_ref(trust).takeRetainedValue()
            guard let chain = SecTrustCopyCertificateChain(server) as? [SecCertificate],
                  let leaf = chain.first else { complete(false); return }
            complete(Data(SHA256.hash(data: SecCertificateCopyData(leaf) as Data)) == pin)
        }, queue)
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        parameters.requiredInterfaceType = .wifi
        parameters.preferNoProxies = true
        connection = NWConnection(host: .ipv4(pair.host), port: pair.port, using: parameters)
    }

    func close() {
        state.lock()
        closed = true
        state.unlock()
        connection.cancel()
    }

    var expired: Bool {
        state.lock()
        defer { state.unlock() }
        return closed || ProcessInfo.processInfo.systemUptime - lastIO >= 290
    }

    private func wait(_ reply: Reply, until deadline: DispatchTime) throws -> Data {
        guard reply.ready.wait(timeout: deadline) == .success, let data = reply.data else {
            close()
            throw RemoteError.connection
        }
        state.lock()
        defer { state.unlock() }
        guard !closed else { throw RemoteError.connection }
        lastIO = ProcessInfo.processInfo.systemUptime
        return data
    }

    private func send(_ bytes: Data) throws {
        guard !expired else { throw RemoteError.connection }
        let reply = Reply()
        connection.send(content: bytes, completion: .contentProcessed { error in
            reply.finish(error == nil ? Data() : nil)
        })
        _ = try wait(reply, until: .now() + 15)
    }

    private func receive(_ count: Int) throws -> Data {
        var result = Data()
        let deadline = DispatchTime.now() + 20
        while result.count < count {
            let reply = Reply()
            connection.receive(minimumIncompleteLength: 1, maximumLength: count - result.count) {
                data, _, _, error in
                reply.finish(error == nil && data?.isEmpty == false ? data : nil)
            }
            result.append(try wait(reply, until: deadline))
        }
        return result
    }

    func connect(_ token: Data) throws -> TakopiVaultBackup.Manifest {
        connection.stateUpdateHandler = { [weak self] state in
            if case .failed = state { self?.close() }
        }
        connection.start(queue: queue)
        try send(token) // Network.framework releases application data only after TLS verification.
        let size = try receive(4).reduce(0) { ($0 << 8) | Int($1) }
        guard (1...16_777_216).contains(size) else { throw RemoteError.damaged }
        let manifest = try JSONDecoder().decode(TakopiVaultBackup.Manifest.self, from: receive(size))
        _ = try TakopiPCBridge.validate(manifest)
        return manifest
    }

    func read(_ id: Int, _ offset: UInt64, _ count: Int) throws -> Data {
        guard (1...1_048_608).contains(count) else { throw RemoteError.damaged }
        transaction.lock()
        defer { transaction.unlock() }
        var request = Data()
        func append<T: FixedWidthInteger>(_ value: T) {
            withUnsafeBytes(of: value.bigEndian) { request.append(contentsOf: $0) }
        }
        append(UInt32(id))
        append(offset)
        append(UInt32(count))
        try send(request)
        return try receive(count)
    }
}

private struct RemoteCatalog {
    let wire: RemoteWire
    let files: [String: (id: Int, record: TakopiVaultBackup.FileRecord)]

    init(wire: RemoteWire, token: Data) throws {
        self.wire = wire
        let manifest = try wire.connect(token)
        files = Dictionary(uniqueKeysWithValues: manifest.files.enumerated().map {
            ($0.element.path, ($0.offset, $0.element))
        })
    }

    private func metadata(_ path: String, limit: Int64) throws -> Data {
        guard let file = files[path], file.record.size <= limit else { throw RemoteError.size }
        var result = Data()
        while result.count < Int(file.record.size) {
            let n = min(1_048_576, Int(file.record.size) - result.count)
            result.append(try wire.read(file.id, UInt64(result.count), n))
        }
        let hex = SHA256.hash(data: result).map { String(format: "%02x", $0) }.joined()
        guard hex == file.record.sha256 else { throw RemoteError.damaged }
        return result
    }

    func unlock(_ password: String) throws -> RemoteContents {
        let config = try metadata("vault.json", limit: 1_048_576)
        let key: Data
        do {
            key = try PrivateVaultSession.authenticatedBackupKey(configData: config, password: password)
        } catch { throw RemoteError.password }
        let encrypted = try metadata("index.ssv", limit: 32 * 1024 * 1024)
        let entries = try JSONDecoder().decode([PrivateVaultEntry].self,
            from: PrivateVaultCrypto.openSmall(encrypted, key: key))
        guard entries.count <= 100_000 else { throw RemoteError.size }
        try PrivateVaultSession.validateLoadedIndex(entries)
        for entry in entries where entry.kind == .file {
            guard let name = entry.blobName, files["blobs/" + name] != nil else {
                throw RemoteError.damaged
            }
        }
        return RemoteContents(catalog: self, key: key, entries: entries)
    }
}

private enum RemotePreview {
    case video(any PrivateVaultVideoRangeReader)
    case image(CGImage)
    case text(String)
}

private struct RemoteContents {
    let catalog: RemoteCatalog
    var key: Data
    let entries: [PrivateVaultEntry]

    private func source(_ entry: PrivateVaultEntry) throws -> (PrivateVaultCrypto.RandomAccessReader.RangeSource, Int64) {
        guard entry.kind == .file, let name = entry.blobName,
              let file = catalog.files["blobs/" + name] else { throw RemoteError.damaged }
        let read: PrivateVaultCrypto.RandomAccessReader.RangeSource = { [wire = catalog.wire] in
            try wire.read(file.id, $0, $1)
        }
        return (read, file.record.size)
    }

    func reader(_ entry: PrivateVaultEntry, verifyLegacy: Bool = false) throws -> PrivateVaultCrypto.RandomAccessReader {
        let (read, encryptedSize) = try source(entry)
        let hashes: [Data]
        if let existing = entry.blobChunkSHA256 { hashes = existing }
        else if verifyLegacy, let digest = entry.contentSHA256 {
            // Authenticate the selected legacy file in bounded memory before any
            // preview. Keep only its frame hashes; never modify the backup/index.
            hashes = try PrivateVaultCrypto.RandomAccessReader.verifiedRemoteFrameHashes(
                remote: read, encryptedSize: encryptedSize, key: key,
                size: entry.originalSize, digest: digest)
        } else { throw RemoteError.legacy }
        return try PrivateVaultCrypto.RandomAccessReader(remote: read,
            encryptedSize: encryptedSize, key: key,
            expectedPlaintextSize: entry.originalSize, frameSHA256: hashes)
    }

    func boundedOuter(_ entry: PrivateVaultEntry, limit: Int64) throws -> Data {
        guard entry.originalSize >= 0, entry.originalSize <= limit else { throw RemoteError.size }
        if entry.blobChunkSHA256 != nil {
            let r = try reader(entry)
            defer { r.invalidate() }
            return try r.read(offset: 0, length: Int(entry.originalSize))
        }
        guard let digest = entry.contentSHA256 else { throw RemoteError.legacy }
        let (read, encryptedSize) = try source(entry)
        return try PrivateVaultCrypto.RandomAccessReader.legacyPreview(remote: read,
            encryptedSize: encryptedSize, key: key, size: entry.originalSize, digest: digest)
    }

    func preview(_ entry: PrivateVaultEntry) throws -> RemotePreview {
        let format = RemoteFileFormat(name: entry.name)
        guard format.video || format.image || format.text else { throw RemoteError.unsupported }
        if format.video { return .video(try reader(entry)) }
        return try format.render(boundedOuter(entry, limit: format.previewLimit))
    }

    func unlockSec(_ folder: PrivateVaultEntry, password: String) throws -> RemoteSecCollection {
        guard folder.isSecCollectionFolder else { throw RemoteError.secFormat }
        let children = entries.filter { $0.parentID == folder.id }
        let candidates = children.filter { $0.kind == .file && $0.originalSize == Int64(SecCollectionCrypto.headerSize) }
        // Prevent a damaged or hostile index from starting unbounded PBKDF2 work.
        guard !candidates.isEmpty, candidates.count <= 128 else { throw RemoteError.secFormat }
        var keys: [Data: Data] = [:]
        defer { keys.removeAll() }
        var found: (Data, Data, Data)?
        for entry in candidates {
            let raw = try boundedOuter(entry, limit: Int64(SecCollectionCrypto.headerSize))
            guard raw.count == SecCollectionCrypto.headerSize else { throw RemoteError.secFormat }
            let salt = Data(raw.prefix(16)), iv = Data(raw.dropFirst(16).prefix(16))
            let header = salt + iv
            let derived: Data
            if let previous = keys[header] { derived = previous }
            else { derived = try SecCollectionCrypto.deriveKey(password: password, salt: salt); keys[header] = derived }
            guard let encoded = SecCollectionCrypto.decodeBase64URL(entry.name),
                  let decoded = try? SecCollectionCrypto.aesCTR(encoded, key: derived, iv: iv),
                  String(data: decoded, encoding: .utf8) == ".key" else { continue }
            guard case nil = found else { throw RemoteError.secFormat }
            found = (derived, salt, iv)
        }
        guard let (secKey, salt, iv) = found else { throw RemoteError.secPassword }
        var byParent: [UUID: [PrivateVaultEntry]] = [:]
        for entry in entries { if let parent = entry.parentID { byParent[parent, default: []].append(entry) } }
        var pending = [folder.id]
        var seen = Set<UUID>()
        var decoded: [UUID: [RemoteSecEntry]] = [:]
        while let parent = pending.popLast() {
            guard seen.insert(parent).inserted else { throw RemoteError.secFormat }
            var members: [RemoteSecEntry] = []
            for entry in byParent[parent] ?? [] {
                guard let encoded = SecCollectionCrypto.decodeBase64URL(entry.name),
                      let bytes = try? SecCollectionCrypto.aesCTR(encoded, key: secKey, iv: iv),
                      let name = String(data: bytes, encoding: .utf8), !name.isEmpty,
                      !name.contains("/"), !name.contains("\\"),
                      name != ".", name != ".." else { throw RemoteError.secFormat }
                if name == ".key", entry.kind == .file { continue }
                members.append(RemoteSecEntry(source: entry, name: name))
                if entry.kind == .folder { pending.append(entry.id) }
            }
            decoded[parent] = members.sorted {
                if $0.source.kind != $1.source.kind { return $0.source.kind == .folder }
                return $0.name.localizedStandardCompare($1.name) == .orderedAscending
            }
        }
        return RemoteSecCollection(folder: folder, key: secKey, salt: salt, iv: iv, children: decoded)
    }
}

private struct RemoteFileFormat {
    let name: String
    var ext: String { URL(fileURLWithPath: name).pathExtension.lowercased() }
    var video: Bool { ["mp4", "mov", "m4v", "mkv", "webm", "avi", "3gp", "ts", "m2ts", "mpg", "mpeg"].contains(ext) }
    var image: Bool { ["jpg", "jpeg", "png", "webp", "bmp", "gif", "heic", "heif", "tif", "tiff"].contains(ext) }
    var text: Bool { ["txt", "md", "json", "csv", "log"].contains(ext) }
    var previewLimit: Int64 { text ? 1_048_576 : 16_777_216 }

    func render(_ bytes: Data) throws -> RemotePreview {
        if text, let value = String(data: bytes, encoding: .utf8) { return .text(value) }
        if image, let source = CGImageSourceCreateWithData(bytes as CFData, nil) {
            let options: [CFString: Any] = [kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceCreateThumbnailWithTransform: true, kCGImageSourceThumbnailMaxPixelSize: 2560]
            if let thumb = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) { return .image(thumb) }
        }
        throw RemoteError.unsupported
    }
}

private struct RemoteSecEntry: Identifiable {
    let source: PrivateVaultEntry
    let name: String
    var id: UUID { source.id }
    var format: RemoteFileFormat { RemoteFileFormat(name: name) }
}

private struct RemoteSecCollection {
    let folder: PrivateVaultEntry
    var key: Data
    let salt: Data
    let iv: Data
    let children: [UUID: [RemoteSecEntry]]

    func preview(_ item: RemoteSecEntry, contents: RemoteContents) throws -> RemotePreview {
        let entry = item.source, format = item.format
        let headerSize = Int64(SecCollectionCrypto.headerSize)
        guard entry.kind == .file, entry.originalSize >= headerSize else { throw RemoteError.secFormat }
        guard format.video || format.image || format.text else { throw RemoteError.unsupported }
        if format.video {
            let outer = try contents.reader(entry, verifyLegacy: true)
            do { return .video(try RemoteSecVideoReader(outer: outer, key: key, salt: salt, iv: iv)) }
            catch { outer.invalidate(); throw error }
        }
        guard entry.originalSize - headerSize <= format.previewLimit else { throw RemoteError.size }
        // Legacy fallback has a hard cap including the .sec header.
        let raw = try contents.boundedOuter(entry, limit: min(format.previewLimit + headerSize, 16_777_216))
        guard raw.count >= SecCollectionCrypto.headerSize, raw.prefix(32) == salt + iv else { throw RemoteError.secFormat }
        let bytes = try SecCollectionCrypto.aesCTR(Data(raw.dropFirst(SecCollectionCrypto.headerSize)), key: key, iv: iv)
        return try format.render(bytes)
    }
}

/// Decrypt inner CTR ranges only after the outer Vault GCM frame has been
/// authenticated against its ordinal hash. Used by the existing AV loader.
private final class RemoteSecVideoReader: PrivateVaultVideoRangeReader, @unchecked Sendable {
    private let outer: PrivateVaultCrypto.RandomAccessReader
    private var key: Data
    private var iv: Data
    private let lock = NSLock()
    private var closed = false
    let plaintextSize: Int64

    init(outer: PrivateVaultCrypto.RandomAccessReader, key: Data, salt: Data, iv: Data) throws {
        let size = Int64(SecCollectionCrypto.headerSize)
        guard outer.plaintextSize >= size,
              try outer.read(offset: 0, length: Int(size)).prefix(32) == salt + iv else { throw RemoteError.secFormat }
        self.outer = outer; self.key = key; self.iv = iv
        self.plaintextSize = outer.plaintextSize - size
    }

    func read(offset: Int64, length: Int) throws -> Data {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { throw RemoteError.connection }
        guard offset >= 0, length >= 0, offset <= plaintextSize,
              Int64(length) <= plaintextSize - offset else { throw RemoteError.secFormat }
        let bytes = try outer.read(offset: offset + Int64(SecCollectionCrypto.headerSize), length: length)
        return try SecCollectionCrypto.aesCTR(bytes, key: key, iv: iv, streamOffset: offset)
    }

    func invalidate() {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { return }; closed = true
        key.resetBytes(in: 0..<key.count); key.removeAll()
        iv.resetBytes(in: 0..<iv.count); iv.removeAll()
        outer.invalidate()
    }
    deinit { invalidate() }
}

@MainActor
private final class RemoteBrowser: ObservableObject {
    @Published var busy: String?
    @Published var notice: String?
    @Published var catalog: RemoteCatalog?
    @Published var contents: RemoteContents?
    @Published var preview: RemotePreview?
    @Published var playback: PrivateVaultVideoPlayback?
    @Published var path: [PrivateVaultEntry] = []
    @Published var title: String?
    @Published var secPending: PrivateVaultEntry?
    @Published var secCollection: RemoteSecCollection?
    @Published var secPath: [RemoteSecEntry] = []
    private var wire: RemoteWire?
    private var selection = UUID()

    deinit { wire?.close() }

    func closePreview() {
        selection = UUID()
        playback?.invalidate()
        playback = nil
        preview = nil
        title = nil
    }

    func closeSec() {
        if let count = secCollection?.key.count { secCollection?.key.resetBytes(in: 0..<count) }
        secCollection = nil
        secPending = nil
        secPath.removeAll()
    }

    func back() {
        if preview != nil { closePreview() }
        else if !secPath.isEmpty { _ = secPath.popLast() }
        else if secPending != nil || secCollection != nil { closeSec() }
        else { _ = path.popLast() }
        notice = nil
    }

    func lock(_ reason: String? = nil) {
        wire?.close()
        wire = nil
        closePreview()
        closeSec()
        path.removeAll()
        if contents != nil { contents?.key.resetBytes(in: 0..<PrivateVaultCrypto.keySize) }
        contents = nil
        catalog = nil
        busy = nil
        notice = reason
    }

    func poll() {
        if wire?.expired == true { lock(RemoteError.connection.localizedDescription) }
        if playback?.player.currentItem?.status == .failed {
            closePreview()
            notice = "No se pudo reproducir el video. Comprueba el formato y la conexión."
        }
    }

    private func perform<T>(_ label: String, wire current: RemoteWire,
                            work: @escaping () throws -> T,
                            done: @escaping (T) -> Void) {
        busy = label
        notice = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try work() }
            DispatchQueue.main.async { [weak self] in
                guard let self, self.wire === current else { return }
                self.busy = nil
                switch result {
                case .success(let value): done(value)
                case .failure(let error):
                    let problem = error as? RemoteError ?? .damaged
                    if current.expired || self.catalog == nil || problem == .connection {
                        self.lock(problem.localizedDescription)
                    } else {
                        self.notice = problem.localizedDescription
                    }
                }
            }
        }
    }

    func connect(_ payload: String) {
        guard wire == nil else { return }
        do {
            let pair = try RemotePair(payload)
            let current = RemoteWire(pair: pair)
            wire = current
            perform("Comprobando identidad de Windows…", wire: current) {
                try RemoteCatalog(wire: current, token: pair.token)
            } done: { [weak self] in self?.catalog = $0 }
        } catch { notice = RemoteError.qr.localizedDescription }
    }

    func unlock(_ password: String) {
        guard let catalog else { return }
        perform("Autenticando índice en el iPhone…", wire: catalog.wire) {
            try catalog.unlock(password)
        } done: { [weak self] in self?.contents = $0 }
    }

    func unlockSec(_ password: String) {
        guard let contents, let folder = secPending, busy == nil else { return }
        perform("Desbloqueando colección .sec…", wire: contents.catalog.wire) {
            try contents.unlockSec(folder, password: password)
        } done: { [weak self] collection in
            guard let self, self.secPending?.id == folder.id else { return }
            self.secCollection = collection
            self.secPath = []
        }
    }

    func select(_ entry: PrivateVaultEntry) {
        guard let contents, busy == nil else { return }
        notice = nil
        if entry.isSecCollectionFolder { closeSec(); secPending = entry; return }
        if entry.kind == .folder { path.append(entry); return }
        openPreview(name: entry.name, wire: contents.catalog.wire) { try contents.preview(entry) }
    }

    func selectSec(_ item: RemoteSecEntry) {
        guard let contents, let collection = secCollection, busy == nil else { return }
        if item.source.kind == .folder { secPath.append(item); return }
        openPreview(name: item.name, wire: contents.catalog.wire) {
            try collection.preview(item, contents: contents)
        }
    }

    private func openPreview(name: String, wire current: RemoteWire, work: @escaping () throws -> RemotePreview) {
        let ticket = UUID(); selection = ticket
        perform("Verificando archivo…", wire: current, work: work) { [weak self] preview in
            guard let self, self.selection == ticket else { return }
            if case .video(let reader) = preview {
                let loader = PrivateVaultVideoResourceLoader(reader: reader, filename: name) { [weak self] in
                    DispatchQueue.main.async { [weak self] in
                        guard let self, self.selection == ticket else { return }
                        self.lock("No se pudo verificar el video o se perdió la conexión.")
                    }
                }
                do {
                    let playback = try PrivateVaultVideoPlayback(loader: loader)
                    playback.player.allowsExternalPlayback = false
                    playback.player.currentItem?.preferredForwardBufferDuration = 4
                    self.playback = playback
                    playback.play()
                } catch {
                    loader.invalidate()
                    self.notice = RemoteError.unsupported.localizedDescription
                    return
                }
            }
            self.title = name; self.preview = preview
        }
    }

}

struct TakopiRemoteVaultView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @Environment(\.nikaidoAccent) private var accent
    @StateObject private var browser = RemoteBrowser()
    @State private var scanner = false
    @State private var password = ""
    @State private var secPassword = ""
    private let clock = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        NavigationStack {
            Group {
                if let status = browser.busy {
                    VStack(spacing: 22) {
                        ProgressView(status)
                        Button("Cancelar y bloquear") { exit() }
                    }
                } else if let preview = browser.preview {
                    switch preview {
                    case .video: VideoPlayer(player: browser.playback?.player)
                    case .image(let image):
                        Image(decorative: image, scale: 1).resizable().scaledToFit()
                    case .text(let text):
                        ScrollView { Text(verbatim: text).font(.body.monospaced()).padding() }
                    }
                } else {
                    Form {
                        if let notice = browser.notice {
                            Section { Text(notice).foregroundStyle(.red).font(.footnote) }
                        }
                        if let collection = browser.secCollection {
                            secListing(collection)
                        } else if let pending = browser.secPending {
                            secAccess(pending)
                        } else if let vault = browser.contents {
                            listing(vault.entries)
                        } else {
                            access
                        }
                    }
                }
            }
            .navigationTitle(browser.title ?? browser.secPath.last?.name ?? browser.secPending?.name ?? browser.path.last?.name ?? "Remote Vault")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    if browser.busy == nil && (browser.preview != nil || browser.secPending != nil || !browser.path.isEmpty) {
                        Button("Atrás") {
                            secPassword = ""
                            browser.back()
                        }
                    }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Cerrar", action: exit)
                }
            }
        }
        .privacySensitive()
        .overlay { if phase != .active { Color.black.ignoresSafeArea() } }
        .sheet(isPresented: $scanner) {
            NavigationStack {
                TakopiPCPairingScanner { code in
                    guard scanner, phase == .active else { return }
                    scanner = false
                    browser.connect(code)
                }
                .toolbar { Button("Cancelar") { scanner = false } }
            }
        }
        .onReceive(clock) { _ in browser.poll() }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification)) { _ in
            exit()
        }
        .onDisappear { password = ""; secPassword = ""; browser.lock() }
    }

    private func listing(_ entries: [PrivateVaultEntry]) -> some View {
        let children = entries.filter { $0.parentID == browser.path.last?.id }.sorted {
            if $0.kind != $1.kind { return $0.kind == .folder }
            return $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }
        return Section("Windows · solo lectura") {
            if children.isEmpty { Text("Carpeta vacía").foregroundStyle(.secondary) }
            ForEach(children) { entry in
                Button { browser.select(entry) } label: {
                    HStack {
                        Image(systemName: entry.isSecCollectionFolder ? "lock.fill" : entry.kind == .folder ? "folder.fill" :
                            entry.isVideo ? "play.rectangle" : entry.isImage ? "photo" : "doc")
                            .foregroundStyle(entry.kind == .folder ? Color.orange : accent)
                        Text(verbatim: entry.name).lineLimit(2).foregroundStyle(.primary)
                        Spacer()
                        if entry.kind == .folder { Image(systemName: "chevron.right") }
                        else {
                            Text(ByteCountFormatter.string(fromByteCount: entry.originalSize, countStyle: .file))
                                .foregroundStyle(.secondary).font(.caption)
                        }
                    }
                }
            }
        }
    }

    private func secAccess(_ folder: PrivateVaultEntry) -> some View {
        Section {
            Label("Colección .sec cifrada", systemImage: "lock.shield")
                .font(.headline)
            Text("Introduce la contraseña propia de esta carpeta .sec, no la de Takopi Vault.")
                .foregroundStyle(.secondary)
            SecureField("Contraseña original .sec", text: $secPassword)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
            Button("Desbloquear carpeta") {
                browser.unlockSec(secPassword); secPassword = ""
            }.disabled(secPassword.isEmpty)
        } footer: {
            Text("Se descifra únicamente en el iPhone. Tu respaldo de Windows permanece intacto.")
        }
    }

    private func secListing(_ collection: RemoteSecCollection) -> some View {
        let entries = collection.children[browser.secPath.last?.id ?? collection.folder.id] ?? []
        return Section("Colección .sec · solo lectura") {
            if entries.isEmpty { Text("Carpeta vacía").foregroundStyle(.secondary) }
            ForEach(entries) { item in
                Button { browser.selectSec(item) } label: {
                    HStack {
                        Image(systemName: item.source.kind == .folder ? "folder.fill" :
                            item.format.video ? "play.rectangle" : item.format.image ? "photo" : "doc")
                            .foregroundStyle(item.source.kind == .folder ? Color.orange : accent)
                        Text(verbatim: item.name).lineLimit(2).foregroundStyle(.primary)
                        Spacer()
                        if item.source.kind == .folder { Image(systemName: "chevron.right") }
                        else { Text(ByteCountFormatter.string(fromByteCount: max(0, item.source.originalSize - Int64(SecCollectionCrypto.headerSize)), countStyle: .file)).font(.caption).foregroundStyle(.secondary) }
                    }
                }
            }
        } footer: {
            Text("Los videos antiguos se verifican completos antes de permitir la reproducción por rangos; puede tardar en archivos grandes.")
        }
    }

    private var access: some View {
        Section {
            HStack {
                NikaidoVaultMark(tint: accent, size: 46)
                Text("Takopi Vault · solo lectura").font(.headline)
            }
            if browser.catalog == nil {
                Text("En PC Bridge selecciona Remote Vault y elige tu respaldo. Escanea el QR solo desde tu propia PC en la misma Wi-Fi.")
                Button { scan() } label: {
                    Label("Escanear QR de Windows", systemImage: "qrcode.viewfinder")
                }
            } else {
                Label("Identidad del QR verificada", systemImage: "lock.shield")
                SecureField("Contraseña original de la bóveda", text: $password)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                Button("Abrir en el iPhone") {
                    browser.unlock(password)
                    password = ""
                }.disabled(password.isEmpty)
            }
        } footer: {
            Text("Tu contraseña se usa solo aquí. Al cerrar o pasar a segundo plano se bloquea la sesión.")
        }
    }

    private func scan() {
        guard Bundle.main.object(forInfoDictionaryKey: "NSCameraUsageDescription") != nil,
              DataScannerViewController.isSupported else {
            browser.notice = "Este dispositivo o contenedor no admite el lector QR."
            return
        }
        Task {
            if await AVCaptureDevice.requestAccess(for: .video), DataScannerViewController.isAvailable {
                scanner = true
            } else {
                browser.notice = "Permite el acceso a la cámara en Ajustes y vuelve a intentarlo."
            }
        }
    }

    private func exit() {
        password = ""
        secPassword = ""
        scanner = false
        browser.lock()
        dismiss()
    }
}
