import Foundation

enum RemoteError: LocalizedError {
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

struct RemoteSecEntry: Identifiable {
    let source: PrivateVaultEntry
    let name: String
    var id: UUID { source.id }

    var nestedFolder: PrivateVaultEntry? {
        guard source.kind == .folder else { return nil }
        var folder = source
        folder.name = name
        return folder.isSecCollectionFolder ? folder : nil
    }
}

/// Input comes from the validated Vault index and verified outer blobs only.
/// No transport, file paths or logging here. Shared by iOS and the native self-test.
struct RemoteSecCollection {
    let folder: PrivateVaultEntry
    private(set) var key: Data
    let salt: Data
    let iv: Data
    let children: [UUID: [RemoteSecEntry]]

    mutating func clearKey() {
        key.resetBytes(in: key.startIndex..<key.endIndex)
        key.removeAll()
    }

    private static func encodedName(_ name: String) throws -> Data {
        guard let bytes = SecCollectionCrypto.decodeBase64URL(name), !bytes.isEmpty else {
            throw RemoteError.secFormat
        }
        let canonical = SecCollectionCrypto.encodeBase64URL(bytes)
        let padding = String(repeating: "=", count: (4 - canonical.utf8.count % 4) % 4)
        guard name == canonical || name == canonical + padding else { throw RemoteError.secFormat }
        return bytes
    }

    private static func decodedName(_ entry: PrivateVaultEntry, key: Data, iv: Data) throws -> String {
        let data = try SecCollectionCrypto.aesCTR(encodedName(entry.name), key: key, iv: iv)
        guard let name = String(data: data, encoding: .utf8), !name.isEmpty,
              name != ".", name != "..", name != ".key",
              !name.contains("/"), !name.contains("\\"),
              !name.unicodeScalars.contains(where: { scalar in
                  scalar.properties.generalCategory == .control ||
                  (0x202A...0x202E).contains(scalar.value) ||
                  (0x2066...0x2069).contains(scalar.value)
              }) else { throw RemoteError.secFormat }
        return name
    }

    static func open(folder: PrivateVaultEntry, entries: [PrivateVaultEntry], password: String,
                     cancelled: () -> Bool, marker: (PrivateVaultEntry) throws -> Data) throws -> Self {
        guard folder.isSecCollectionFolder, !password.isEmpty else { throw RemoteError.secFormat }
        var byParent: [UUID: [PrivateVaultEntry]] = [:]
        var candidates: [PrivateVaultEntry] = []
        for entry in entries {
            guard !cancelled() else { throw RemoteError.connection }
            guard let parent = entry.parentID else { continue }
            byParent[parent, default: []].append(entry)
            if parent == folder.id, entry.kind == .file,
               entry.originalSize == Int64(SecCollectionCrypto.headerSize),
               try encodedName(entry.name).count == 4 {
                guard candidates.count < 128 else { throw RemoteError.secFormat }
                candidates.append(entry)
            }
        }
        guard !candidates.isEmpty else { throw RemoteError.secFormat }
        // Cache at most one derived candidate, and never accept multiple markers.
        var candidate = Data()
        var lastSalt = Data()
        var verified = Data()
        defer {
            candidate.resetBytes(in: candidate.startIndex..<candidate.endIndex)
            verified.resetBytes(in: verified.startIndex..<verified.endIndex)
        }
        var found: (id: UUID, salt: Data, iv: Data)?
        for entry in candidates {
            guard !cancelled() else { throw RemoteError.connection }
            let raw = try marker(entry)
            guard raw.count == SecCollectionCrypto.headerSize else { throw RemoteError.secFormat }
            let salt = Data(raw.prefix(16))
            let iv = Data(raw.dropFirst(16).prefix(16))
            guard !cancelled() else { throw RemoteError.connection }
            if salt != lastSalt {
                candidate.resetBytes(in: candidate.startIndex..<candidate.endIndex)
                candidate = try SecCollectionCrypto.deriveKey(password: password, salt: salt)
                lastSalt = salt
            }
            let decoded = try SecCollectionCrypto.aesCTR(encodedName(entry.name), key: candidate, iv: iv)
            guard decoded == Data(".key".utf8) else { continue }
            guard case nil = found else { throw RemoteError.secFormat }
            found = (entry.id, salt, iv)
            verified = candidate
        }
        guard let found else { throw RemoteError.secPassword }
        var pending = [folder.id]
        var seen = Set<UUID>()
        var decoded: [UUID: [RemoteSecEntry]] = [:]
        while let parent = pending.popLast() {
            guard seen.insert(parent).inserted else { throw RemoteError.secFormat }
            var members: [RemoteSecEntry] = []
            var names = Set<String>()
            for entry in byParent[parent] ?? [] {
                guard !cancelled() else { throw RemoteError.connection }
                if entry.id == found.id { continue }
                // Independently imported roots may already have a visible
                // Vault name. All ordinary member names are encrypted.
                let name: String
                if entry.isSecCollectionFolder {
                    name = entry.name
                } else {
                    name = try decodedName(entry, key: verified, iv: found.iv)
                }
                guard names.insert(name).inserted else { throw RemoteError.secFormat }
                let member = RemoteSecEntry(source: entry, name: name)
                if entry.kind == .folder, member.nestedFolder == nil {
                    pending.append(entry.id)
                }
                members.append(member)
            }
            decoded[parent] = members.sorted {
                if $0.source.kind != $1.source.kind { return $0.source.kind == .folder }
                return $0.name.localizedStandardCompare($1.name) == .orderedAscending
            }
        }
        guard !cancelled() else { throw RemoteError.connection }
        return Self(folder: folder, key: verified, salt: found.salt, iv: found.iv, children: decoded)
    }

    func plaintext(_ raw: Data, limit: Int64) throws -> Data {
        guard raw.count >= SecCollectionCrypto.headerSize, raw.prefix(32) == salt + iv else {
            throw RemoteError.secFormat
        }
        guard Int64(raw.count - SecCollectionCrypto.headerSize) <= limit else { throw RemoteError.size }
        return try SecCollectionCrypto.aesCTR(Data(raw.dropFirst(SecCollectionCrypto.headerSize)), key: key, iv: iv)
    }
}

/// Decrypt inner CTR ranges only after the outer Vault GCM frame has been
/// authenticated against its ordinal hash. Used by the existing AV loader.
final class RemoteSecVideoReader: @unchecked Sendable {
    private let outer: PrivateVaultCrypto.RandomAccessReader
    private var key: Data
    private var iv: Data
    private let lock = NSLock()
    private var closed = false
    let plaintextSize: Int64

    init(outer: PrivateVaultCrypto.RandomAccessReader, key: Data, salt: Data, iv: Data) throws {
        let size = Int64(SecCollectionCrypto.headerSize)
        guard outer.plaintextSize > size,
              try outer.read(offset: 0, length: Int(size)).prefix(32) == salt + iv else { throw RemoteError.secFormat }
        self.outer = outer
        self.key = key
        self.iv = iv
        self.plaintextSize = outer.plaintextSize - size
    }

    func read(offset: Int64, length: Int) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { throw RemoteError.connection }
        guard offset >= 0, length >= 0, length <= 512 * 1024, offset <= plaintextSize,
              Int64(length) <= plaintextSize - offset else { throw RemoteError.secFormat }
        let bytes = try outer.read(offset: offset + Int64(SecCollectionCrypto.headerSize), length: length)
        return try SecCollectionCrypto.aesCTR(bytes, key: key, iv: iv, streamOffset: offset)
    }

    func invalidate() {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }
        closed = true
        key.resetBytes(in: 0..<key.count); key.removeAll()
        iv.resetBytes(in: 0..<iv.count); iv.removeAll()
        outer.invalidate()
    }
    deinit { invalidate() }
}
