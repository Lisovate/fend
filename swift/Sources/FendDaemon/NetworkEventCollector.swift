import Foundation
@preconcurrency import Virtualization
import FendCommon

/// Per-run collector for outbound TCP connection events observed inside the VM.
/// The guest publishes events on a separate vsock stream so command stdout and
/// stderr stay untouched.
public final class NetworkEventCollector: @unchecked Sendable {
    private static let connectTimeout: TimeInterval = 2
    private static let maxEvents = 100

    private let vm: VMInstance

    /// Guards the mutable properties below.
    private let lock = NSLock()
    private var isStopped = false
    private var stream: VZVirtioSocketConnection?
    private var events: [NetworkEvent] = []

    public init(vm: VMInstance) {
        self.vm = vm
    }

    /// Start collecting in the background. Call at most once.
    public func start() {
        DispatchQueue.global(qos: .utility).async {
            self.collect()
        }
    }

    public func stop() {
        lock.withLock {
            isStopped = true
            // Unblocks the read in `collect`, which then closes the stream.
            if let stream {
                Darwin.shutdown(stream.fileDescriptor, SHUT_RDWR)
            }
        }
    }

    public var snapshot: [NetworkEvent] {
        lock.withLock { events }
    }

    private func collect() {
        let vm = self.vm
        // The events are only informational, so a failure doesn't affect the run.
        guard let stream = try? runBlocking("network monitor", timeout: Self.connectTimeout, operation: {
            try await vm.openStream(port: vsockPortNetworkEvents)
        }) else {
            return
        }
        lock.withLock { self.stream = stream }
        defer {
            // Forget the stream first, so `stop` can't touch a closed descriptor.
            lock.withLock { self.stream = nil }
            stream.close()
        }

        while !lock.withLock({ isStopped }) {
            guard let frame = try? FramedMessage.read(from: stream.fileDescriptor) else { return }
            guard frame.type == .networkEvent else { continue }
            guard let event = try? JSONDecoder().decode(NetworkEvent.self, from: frame.payload) else { return }
            append(event)
        }
    }

    private func append(_ event: NetworkEvent) {
        lock.withLock {
            guard events.count < Self.maxEvents, !events.contains(event) else { return }
            events.append(event)
        }
    }
}
