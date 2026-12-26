import Foundation
import AVFoundation
import UIKit
import UniformTypeIdentifiers

enum PrivateVaultVideoError: Error, LocalizedError {
    case invalidRange
    case thumbnailGenerationFailed
    case sourceInvalidated

    var errorDescription: String? {
        switch self {
        case .invalidRange:
            return "El reproductor solicitó un rango de video inválido."
        case .thumbnailGenerationFailed:
            return "No se pudo generar una miniatura para este video."
        case .sourceInvalidated:
            return "La sesión de video de Takopi Vault ya fue cerrada."
        }
    }
}

// Both local Vault videos and remote nested .sec videos expose verified ranges.
protocol PrivateVaultVideoRangeReader: AnyObject, Sendable {
    var plaintextSize: Int64 { get }
    func read(offset: Int64, length: Int) throws -> Data
    func invalidate()
}
extension PrivateVaultCrypto.RandomAccessReader: PrivateVaultVideoRangeReader {}

final class PrivateVaultVideoResourceLoader: NSObject, AVAssetResourceLoaderDelegate {
    let delegateQueue = DispatchQueue(
        label: "com.teamnikaido.nikaidoexplorer.vaultVideo",
        qos: .userInitiated
    )

    private let reader: any PrivateVaultVideoRangeReader
    private let plaintextLength: Int64
    private var remoteFailure: (() -> Void)?

    init(reader: any PrivateVaultVideoRangeReader, filename: String,
         failure: @escaping () -> Void) {
        self.reader = reader
        self.plaintextLength = reader.plaintextSize
        self.contentType = UTType(filenameExtension: (filename as NSString).pathExtension)?.identifier
            ?? UTType.movie.identifier
        self.remoteFailure = failure
        super.init()
    }
    private let contentType: String

    private let lock = NSLock()
    private var invalidated = false

    init(
        descriptor: PrivateVaultRandomAccessDescriptor,
        filename: String
    ) throws {
        self.reader = try PrivateVaultCrypto.RandomAccessReader(
            source: descriptor.sourceURL,
            key: descriptor.key,
            expectedPlaintextSize: descriptor.expectedPlaintextSize,
            frameSHA256: descriptor.frameSHA256
        )
        self.plaintextLength = descriptor.expectedPlaintextSize

        let ext = URL(fileURLWithPath: filename)
            .pathExtension
            .lowercased()
        self.contentType =
            UTType(filenameExtension: ext)?.identifier
            ?? UTType.movie.identifier

        super.init()
    }

    deinit {
        invalidate()
    }

    func invalidate() {
        lock.lock()

        guard !invalidated else {
            lock.unlock()
            return
        }

        invalidated = true
        lock.unlock()
        if remoteFailure != nil {
            // A TLS read can be in flight. Never block the main actor on it.
            delegateQueue.async { [reader] in reader.invalidate() }
        } else {
            reader.invalidate()
        }
    }

    func resourceLoader(
        _ resourceLoader: AVAssetResourceLoader,
        shouldWaitForLoadingOfRequestedResource loadingRequest: AVAssetResourceLoadingRequest
    ) -> Bool {
        process(loadingRequest)
        return true
    }

    private func process(_ loadingRequest: AVAssetResourceLoadingRequest) {
        guard !loadingRequest.isCancelled else { return }
        do {
            try fulfill(loadingRequest)
        } catch {
            lock.lock()
            let stopped = invalidated
            lock.unlock()
            if !loadingRequest.isCancelled {
                loadingRequest.finishLoading(with: error)
                if !stopped { remoteFailure?() }
            }
        }
    }

    func resourceLoader(
        _ resourceLoader: AVAssetResourceLoader,
        didCancel loadingRequest: AVAssetResourceLoadingRequest
    ) {
        // The delegate queue is serial. fulfill() checks cancellation between
        // bounded responses, so a mutable request registry is unnecessary.
    }

    private func fulfill(
        _ loadingRequest: AVAssetResourceLoadingRequest
    ) throws {
        lock.lock()
        let unavailable = invalidated
        lock.unlock()

        guard !unavailable else {
            throw PrivateVaultVideoError.sourceInvalidated
        }

        if let info = loadingRequest.contentInformationRequest {
            info.contentType = contentType
            info.contentLength = plaintextLength
            info.isByteRangeAccessSupported = true
        }

        guard let request = loadingRequest.dataRequest else {
            loadingRequest.finishLoading()
            return
        }

        var cursor = max(request.requestedOffset, request.currentOffset)

        guard request.requestedOffset >= 0, cursor >= 0 else {
            throw PrivateVaultVideoError.invalidRange
        }

        if cursor >= plaintextLength {
            loadingRequest.finishLoading()
            return
        }

        let requestedEnd: Int64

        if request.requestsAllDataToEndOfResource {
            requestedEnd = plaintextLength
        } else {
            let requestedLength = Int64(request.requestedLength)

            guard requestedLength >= 0 else {
                throw PrivateVaultVideoError.invalidRange
            }

            let endResult = request.requestedOffset.addingReportingOverflow(
                requestedLength
            )

            guard !endResult.overflow else {
                throw PrivateVaultVideoError.invalidRange
            }

            requestedEnd = min(
                endResult.partialValue,
                plaintextLength
            )
        }

        guard requestedEnd >= cursor else {
            throw PrivateVaultVideoError.invalidRange
        }

        let responseQuantum = 512 * 1024

        while cursor < requestedEnd {
            guard !loadingRequest.isCancelled else { return }

            lock.lock()
            let cancelledByVault = invalidated
            lock.unlock()

            guard !cancelledByVault else {
                throw PrivateVaultVideoError.sourceInvalidated
            }

            let remaining = requestedEnd - cursor
            let take64 = min(Int64(responseQuantum), remaining)

            guard take64 > 0, take64 <= Int64(Int.max) else {
                throw PrivateVaultVideoError.invalidRange
            }

            let plaintext = try reader.read(
                offset: cursor,
                length: Int(take64)
            )

            guard plaintext.count == Int(take64) else {
                throw PrivateVaultVideoError.invalidRange
            }

            lock.lock()
            let stopped = invalidated
            lock.unlock()
            guard !loadingRequest.isCancelled, !stopped else { return }
            request.respond(with: plaintext)
            cursor += Int64(plaintext.count)
            if remoteFailure != nil, cursor < requestedEnd {
                // Yield to AVFoundation cancellation and seeks on this queue.
                // respond(with:) has advanced currentOffset for the next turn.
                delegateQueue.async { [weak self] in self?.process(loadingRequest) }
                return
            }
        }

        if !loadingRequest.isCancelled {
            loadingRequest.finishLoading()
        }
    }
}


final class PrivateVaultVideoThumbnailOperation: @unchecked Sendable {
    private let loader: PrivateVaultVideoResourceLoader
    private let asset: AVURLAsset
    private let generator: AVAssetImageGenerator
    private let lock = NSLock()
    private var invalidated = false

    init(
        descriptor: PrivateVaultRandomAccessDescriptor,
        filename: String
    ) throws {
        let loader = try PrivateVaultVideoResourceLoader(
            descriptor: descriptor,
            filename: filename
        )

        guard let url = URL(
            string: "nikaido-vault-thumb://local/\(UUID().uuidString)"
        ) else {
            loader.invalidate()
            throw PrivateVaultVideoError.invalidRange
        }

        let asset = AVURLAsset(url: url)
        asset.resourceLoader.setDelegate(
            loader,
            queue: loader.delegateQueue
        )

        let generator = AVAssetImageGenerator(asset: asset)
        generator.appliesPreferredTrackTransform = true
        generator.maximumSize = CGSize(width: 512, height: 512)
        generator.requestedTimeToleranceBefore = .positiveInfinity
        generator.requestedTimeToleranceAfter = .positiveInfinity

        self.loader = loader
        self.asset = asset
        self.generator = generator
    }

    deinit {
        invalidate()
    }

    func generateJPEG() async throws -> Data {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                generator.generateCGImageAsynchronously(
                    for: CMTime(seconds: 1.0, preferredTimescale: 600)
                ) { [weak self] image, _, error in
                    guard let self else {
                        continuation.resume(
                            throwing:
                                PrivateVaultVideoError.thumbnailGenerationFailed
                        )
                        return
                    }

                    self.lock.lock()
                    let isInvalidated = self.invalidated
                    self.lock.unlock()

                    if isInvalidated {
                        continuation.resume(
                            throwing: PrivateVaultVideoError.sourceInvalidated
                        )
                        return
                    }

                    if let error {
                        continuation.resume(throwing: error)
                        return
                    }

                    guard
                        let image,
                        let jpeg = UIImage(cgImage: image).jpegData(
                            compressionQuality: 0.78
                        ),
                        !jpeg.isEmpty
                    else {
                        continuation.resume(
                            throwing:
                                PrivateVaultVideoError.thumbnailGenerationFailed
                        )
                        return
                    }

                    continuation.resume(returning: jpeg)
                }
            }
        } onCancel: {
            invalidate()
        }
    }

    func invalidate() {
        lock.lock()

        guard !invalidated else {
            lock.unlock()
            return
        }

        invalidated = true
        lock.unlock()

        generator.cancelAllCGImageGeneration()
        loader.invalidate()
    }
}

enum PrivateVaultVideoThumbnailGenerator {
    static func generateJPEG(
        descriptor: PrivateVaultRandomAccessDescriptor,
        filename: String
    ) async throws -> Data {
        let operation = try PrivateVaultVideoThumbnailOperation(
            descriptor: descriptor,
            filename: filename
        )

        defer {
            operation.invalidate()
        }

        return try await operation.generateJPEG()
    }
}

@MainActor
final class PrivateVaultVideoPlayback: Identifiable {
    let id = UUID()
    let player: AVPlayer

    private let asset: AVURLAsset
    private let loader: PrivateVaultVideoResourceLoader
    private var invalidated = false

    convenience init(
        descriptor: PrivateVaultRandomAccessDescriptor,
        filename: String
    ) throws {
        let loader = try PrivateVaultVideoResourceLoader(
            descriptor: descriptor,
            filename: filename
        )

        try self.init(loader: loader)
    }

    init(loader: PrivateVaultVideoResourceLoader) throws {
        guard let url = URL(
            string: "nikaido-vault-stream://local/\(UUID().uuidString)"
        ) else {
            loader.invalidate()
            throw PrivateVaultVideoError.invalidRange
        }

        let asset = AVURLAsset(url: url)
        asset.resourceLoader.setDelegate(
            loader,
            queue: loader.delegateQueue
        )

        self.loader = loader
        self.asset = asset
        self.player = AVPlayer(
            playerItem: AVPlayerItem(asset: asset)
        )
    }

    func play() {
        guard !invalidated else { return }
        player.play()
    }

    func invalidate() {
        guard !invalidated else { return }
        invalidated = true
        player.pause()
        player.replaceCurrentItem(with: nil)
        loader.invalidate()
    }

    deinit {
        loader.invalidate()
    }
}
