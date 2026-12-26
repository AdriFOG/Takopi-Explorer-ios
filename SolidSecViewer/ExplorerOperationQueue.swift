import Foundation
import Combine
import SwiftUI

/// The worker records deltas under a short lock. Only the dock and the open
/// task sheet sample them. No per-block dispatch or directory enumeration.
final class ExplorerMeter: @unchecked Sendable {
    struct Sample {
        var source = ""
        var destination = ""
        var names: [String] = []
        var count = 0
        var items: Int?
        var bytes: Int64 = 0
        var total: Int64?
        var elapsed: TimeInterval = 0
        var cancelling = false
        var committing = false

        var fraction: Double? {
            if let total, total > 0 { return Double(bytes) / Double(total) }
            if let items, items > 0, count > 0 { return Double(count) / Double(items) }
            return nil
        }
        var speed: Int64? {
            guard elapsed >= 2, bytes > 0, total != nil else { return nil }
            return max(1, Int64(Double(bytes) / elapsed))
        }
    }

    private let lock = NSLock()
    private var data = Sample()
    private var started: TimeInterval?
    private var current: Progress?

    init(source: String = "", destination: String = "", items: Int? = nil) {
        data.source = source
        data.destination = destination
        data.items = items
    }

    func start() {
        lock.lock(); defer { lock.unlock() }
        started = ProcessInfo.processInfo.systemUptime
    }

    func plan(_ total: Int64, items: Int) {
        lock.lock(); defer { lock.unlock() }
        data.total = total
        data.items = items
        started = ProcessInfo.processInfo.systemUptime
    }

    func published(at url: URL) {
        lock.lock(); defer { lock.unlock() }
        data.destination = url.path
    }

    func add(_ bytes: Int) {
        lock.lock(); defer { lock.unlock() }
        data.bytes += Int64(bytes)
    }

    func processed(_ name: String, compressedBytes: Int64 = 0) {
        lock.lock(); defer { lock.unlock() }
        current = nil
        data.bytes += compressedBytes
        data.count += 1
        if data.names.count < 100 { data.names.append(name) }
    }

    func track(_ progress: Progress) throws {
        lock.lock(); defer { lock.unlock() }
        if data.cancelling { throw CancellationError() }
        current = progress
    }

    func cancel() {
        lock.lock()
        if !data.committing { data.cancelling = true }
        let progress = current
        lock.unlock()
        progress?.cancel()
    }

    func check(commit: Bool = false) throws {
        try Task.checkCancellation()
        lock.lock(); defer { lock.unlock() }
        if data.cancelling { throw CancellationError() }
        if commit { data.committing = true }
    }

    func sample(finish: Bool = false) -> Sample {
        lock.lock(); defer { lock.unlock() }
        if let started {
            data.elapsed = ProcessInfo.processInfo.systemUptime - started
        }
        var value = data
        value.bytes += current?.completedUnitCount ?? 0
        if finish {
            data = value
            started = nil
            current = nil
        }
        return value
    }
}

@MainActor
final class ExplorerOperationQueue: ObservableObject {
    static let shared = ExplorerOperationQueue()

    enum Kind: String, Sendable {
        case copy = "Copiar"
        case move = "Mover"
        case trash = "Papelera"
        case restore = "Restaurar"
        case extract = "Extraer"
        case compress = "Comprimir"
    }

    enum State: Equatable {
        case queued, running, completed, failed(String), cancelled

        var label: String {
            switch self {
            case .queued: return "En cola"
            case .running: return "En curso"
            case .completed: return "Completada"
            case .failed(let reason): return "Error · " + reason
            case .cancelled: return "Cancelada"
            }
        }
    }

    struct Job: Identifiable {
        let id = UUID()
        let title: String
        let kind: Kind
        let meter: ExplorerMeter
        var state = State.queued

        var active: Bool { state == .queued || state == .running }
        var canCancel: Bool { state == .running && (kind == .extract || kind == .compress) }
        func percent(_ sample: ExplorerMeter.Sample) -> Int? {
            if state == .completed { return 100 }
            return sample.fraction.map { min(99, Int($0 * 100)) }
        }
    }

    @Published private(set) var jobs: [Job] = []
    let failures = PassthroughSubject<String, Never>()
    private var pending: [(Job, @MainActor (ExplorerMeter) async throws -> Void)] = []
    private var worker: Task<Void, Never>?

    var primary: Job? { jobs.last(where: { $0.active }) }

    func enqueue(
        title: String, kind: Kind, totalUnits: Int? = nil,
        source: String = "", destination: String = "",
        operation: @escaping @MainActor (ExplorerMeter) async throws -> Void
    ) {
        let meter = ExplorerMeter(source: source, destination: destination, items: totalUnits)
        let job = Job(title: title, kind: kind, meter: meter)
        jobs.insert(job, at: 0)
        pending.append((job, operation))
        guard worker == nil else { return }
        worker = Task { await self.runLoop() }
    }

    func cancelQueued(_ id: UUID) {
        guard let index = pending.firstIndex(where: { $0.0.id == id }) else { return }
        pending.remove(at: index)
        update(id, .cancelled)
    }

    func clearFinished() { jobs.removeAll { !$0.active } }

    private func runLoop() async {
        defer { worker = nil }
        while !pending.isEmpty {
            let (job, operation) = pending.removeFirst()
            update(job.id, .running)
            job.meter.start()
            do {
                try await operation(job.meter)
                update(job.id, .completed)
            } catch is CancellationError {
                update(job.id, .cancelled)
            } catch {
                let message = ExplorerErrorText.message(for: error)
                update(job.id, .failed(message))
                failures.send(message)
            }
        }
    }

    private func update(_ id: UUID, _ state: State) {
        guard let i = jobs.firstIndex(where: { $0.id == id }) else { return }
        jobs[i].state = state
        if !jobs[i].active {
            _ = jobs[i].meter.sample(finish: true)
            var finished = 0
            jobs.removeAll { job in
                if job.active { return false }
                finished += 1
                return finished > 40
            }
        }
    }
}

struct ExplorerTaskCircle: View {
    let job: ExplorerOperationQueue.Job
    let open: () -> Void

    var body: some View {
        TimelineView(.periodic(from: .now, by: 0.2)) { _ in
            let percent = job.percent(job.meter.sample())
            Button(action: open) {
                ZStack {
                    if let percent {
                        Circle().stroke(.black.opacity(0.15), lineWidth: 3)
                        Circle().trim(from: 0, to: CGFloat(percent) / 100)
                            .stroke(.black, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                            .rotationEffect(.degrees(-90))
                        Text("\(percent)%").font(.caption2.bold()).monospacedDigit()
                    } else {
                        ProgressView().tint(.black)
                    }
                }
                .foregroundStyle(.black)
                .frame(width: 40, height: 40)
                .frame(width: 54, height: 54)
                .modifier(NikaidoGlassFloatingCircle(tint: .yellow))
            }
            .accessibilityLabel("Tareas, " + job.title)
            .accessibilityValue(percent.map { "\($0) %" } ?? job.state.label)
        }
        .frame(width: 60, height: 54)
    }
}

struct ExplorerOperationQueueView: View {
    @ObservedObject var queue: ExplorerOperationQueue
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                if queue.jobs.isEmpty { Text("Sin operaciones recientes") }
                Section("Activas") {
                    ForEach(queue.jobs.filter(\.active).reversed()) { job in
                        if job.state == .running {
                            TimelineView(.periodic(from: .now, by: 0.2)) { _ in
                                row(job, job.meter.sample())
                            }
                        } else {
                            row(job, job.meter.sample())
                        }
                    }
                }
                Section("Recientes") {
                    ForEach(queue.jobs.filter { !$0.active }) { job in
                        row(job, job.meter.sample())
                    }
                }
            }
            .navigationTitle("Tareas")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cerrar") { dismiss() } }
                ToolbarItem(placement: .primaryAction) { Button("Limpiar") { queue.clearFinished() } }
            }
        }
    }

    private func size(_ value: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: value, countStyle: .file)
    }

    private func row(_ job: ExplorerOperationQueue.Job, _ sample: ExplorerMeter.Sample) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(job.title).font(.headline)
            if case .failed = job.state {
                Text(job.state.label).foregroundStyle(.red)
            } else {
                Text(sample.cancelling && job.active ? "Cancelando…" : job.state.label)
            }
            if let p = job.percent(sample) {
                ProgressView(value: Double(p), total: 100) { Text("\(p)%") }
            } else if job.state == .running {
                ProgressView()
            }
            if let total = sample.total {
                Text("\(sample.bytes) / \(total) bytes")
                if let speed = sample.speed {
                    Text(size(speed) + "/s")
                    if job.active && total > sample.bytes {
                        Text("Tiempo restante estimado · \(max(1, (total - sample.bytes) / speed)) s")
                    }
                }
            }
            if !sample.source.isEmpty { Text("Origen · " + sample.source) }
            if !sample.destination.isEmpty { Text("Destino · " + sample.destination) }
            Text("Procesados · \(sample.count)" + (sample.items.map { " de \($0)" } ?? ""))
            if !sample.names.isEmpty {
                DisclosureGroup("Ver elementos procesados") {
                    ForEach(sample.names.indices, id: \.self) { i in Text(sample.names[i]) }
                    if sample.count > sample.names.count { Text("Se muestran los primeros 100.") }
                }
            }
            if job.state == .queued || (job.canCancel && !sample.committing && !sample.cancelling) {
                Button("Cancelar", role: .destructive) {
                    if job.state == .queued { queue.cancelQueued(job.id) }
                    else { job.meter.cancel() }
                }.buttonStyle(.borderless)
            }
        }
        .font(.caption)
        .padding(.vertical, 4)
    }
}
