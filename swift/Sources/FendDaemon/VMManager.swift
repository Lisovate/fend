import Foundation
import FendCommon

/// What must match for two runs to share a VM.
public struct VMKey: Hashable {
    /// Symlink-free project path, so two spellings can't get two VMs.
    public let canonicalPath: String
    public let networkMode: NetworkMode
    public let isolated: Bool

    public init(projectDir: URL, networkMode: NetworkMode, isolated: Bool) {
        self.canonicalPath = FendPaths.canonicalPath(for: projectDir)
        self.networkMode = networkMode
        self.isolated = isolated
    }
}

/// Keeps a VM running for one command. The VM can't be paused or stopped for
/// being idle until the lease is released.
public final class VMLease {
    public let vm: VMInstance
    private let lock = NSLock()
    private var onRelease: (() -> Void)?

    init(vm: VMInstance, onRelease: @escaping () -> Void) {
        self.vm = vm
        self.onRelease = onRelease
    }

    deinit {
        release()
    }

    /// Give up the VM. Safe to call more than once.
    public func release() {
        let action = lock.withLock { () -> (() -> Void)? in
            defer { onRelease = nil }
            return onRelease
        }
        action?()
    }
}

/// Owns the running VMs: boots them on demand, keeps shared ones warm between
/// commands, and pauses then stops them once idle.
public final class VMManager: @unchecked Sendable {
    /// One VM and its usage. Every mutable property is guarded by `lock`.
    private final class Entry: @unchecked Sendable {
        let key: VMKey
        let vm: VMInstance
        var activeCommands = 1
        var idleSince = Date()
        var isPaused = false
        /// The latest boot, pause or resume. Commands wait for it before using
        /// the VM, so concurrent commands share a single boot.
        var transition: Task<Void, Error>

        init(key: VMKey, vm: VMInstance) {
            self.key = key
            self.vm = vm
            self.transition = Task<Void, Error> {
                try await vm.start()
                try await vm.waitForReady()
            }
        }
    }

    private let paths: FendPaths
    private var entries: [Entry] = []
    private let lock = NSLock()

    public init(paths: FendPaths) {
        self.paths = paths
    }

    /// Get a ready VM for `key`, booting or resuming one if needed.
    ///
    /// Isolated keys always get a new VM, which is stopped on release: it held
    /// secrets, so no other run may use it.
    public func acquire(_ key: VMKey, config: FendConfig) async throws -> VMLease {
        let (entry, transition) = try lock.withLock { try claim(key, config: config) }
        do {
            try await transition.value
        } catch {
            discard(entry)
            throw error
        }
        return VMLease(vm: entry.vm) { self.release(entry) }
    }

    /// Stop all managed VMs.
    public func stopAll() {
        stop { _ in true }
    }

    /// Stop every VM of a project. Returns false if it had none.
    @discardableResult
    public func stopVM(forProjectDir dir: String) -> Bool {
        let path = FendPaths.canonicalPath(for: URL(fileURLWithPath: dir))
        return stop { $0.key.canonicalPath == path } > 0
    }

    /// Reap VMs no command is using: pause after `pauseAfter` seconds, stop
    /// after `stopAfter`. A paused VM resumes much faster than a cold boot, so
    /// recent projects stay responsive without holding memory indefinitely.
    public func reapIdle(pauseAfter: TimeInterval, stopAfter: TimeInterval) {
        let stopping = lock.withLock { () -> [Entry] in
            let now = Date()
            var stopping: [Entry] = []
            for entry in entries where entry.activeCommands == 0 {
                let idle = now.timeIntervalSince(entry.idleSince)
                if !entry.vm.isUsable || idle > stopAfter {
                    stopping.append(entry)
                } else if !entry.isPaused, idle > pauseAfter {
                    schedulePause(of: entry)
                }
            }
            entries.removeAll { entry in stopping.contains { $0 === entry } }
            return stopping
        }

        for entry in stopping {
            fputs("fend: stopping idle VM for \(entry.vm.projectDir.lastPathComponent)\n", stderr)
            entry.vm.forceStop()
        }
    }

    /// Get status of all running VMs.
    public func status() -> [VMInfo] {
        let vms = lock.withLock { entries.map(\.vm) }
        let now = Date()
        return vms.map { vm in
            VMInfo(
                projectDir: vm.projectDir.path,
                state: vm.state.rawValue,
                uptimeSeconds: Int(now.timeIntervalSince(vm.startTime)),
                forwardedPorts: vm.forwardedPorts,
                networkMode: vm.key.networkMode,
                isolated: vm.key.isolated
            )
        }
    }

    /// Reclaim per-project state: disks left behind by processes that died, and
    /// everything belonging to projects that are gone or haven't booted a VM in
    /// `maxAgeDays`.
    public func gcProjectState(maxAgeDays: Int = 30) {
        let fm = FileManager.default
        guard let projects = try? fm.contentsOfDirectory(at: paths.stateDir, includingPropertiesForKeys: nil) else {
            return
        }

        let cutoff = Date().addingTimeInterval(-Double(maxAgeDays) * 86400)
        for project in projects {
            let hash = project.lastPathComponent
            guard !BootDirectory.removeAbandoned(in: project) else { continue }

            let pathFile = paths.projectPathFile(hash: hash)
            guard let original = try? String(contentsOf: pathFile, encoding: .utf8),
                  let attributes = try? fm.attributesOfItem(atPath: pathFile.path),
                  let lastBoot = attributes[.modificationDate] as? Date else {
                continue
            }
            guard !fm.fileExists(atPath: original) || lastBoot < cutoff else { continue }

            try? fm.removeItem(at: project)
            try? fm.removeItem(at: paths.npmCacheDir(hash: hash))
            fputs("fend: gc reclaimed state for \(original)\n", stderr)
        }
    }

    // MARK: - Private

    /// Reserve a VM for one more command. Call with `lock` held.
    private func claim(_ key: VMKey, config: FendConfig) throws -> (Entry, Task<Void, Error>) {
        if !key.isolated, let entry = entries.first(where: { $0.key == key && $0.vm.isUsable }) {
            entry.activeCommands += 1
            if entry.isPaused {
                scheduleResume(of: entry)
            }
            return (entry, entry.transition)
        }

        let entry = Entry(key: key, vm: try VMInstance(key: key, config: config, paths: paths))
        entries.append(entry)
        return (entry, entry.transition)
    }

    /// Call with `lock` held.
    private func schedulePause(of entry: Entry) {
        let vm = entry.vm
        entry.isPaused = true
        entry.transition = Task<Void, Error> {
            do {
                try await vm.pause()
            } catch {
                fputs("fend: pause failed for \(vm.projectDir.lastPathComponent): \(error)\n", stderr)
            }
        }
    }

    /// Call with `lock` held.
    private func scheduleResume(of entry: Entry) {
        let vm = entry.vm
        let pause = entry.transition
        entry.isPaused = false
        entry.transition = Task<Void, Error> {
            // The pause may still be in progress. If it failed, resume() has
            // nothing to do.
            _ = await pause.result
            try await vm.resume()
        }
    }

    private func release(_ entry: Entry) {
        let shouldStop = lock.withLock { () -> Bool in
            entry.activeCommands -= 1
            entry.idleSince = Date()
            guard entry.key.isolated else { return false }
            entries.removeAll { $0 === entry }
            return true
        }
        if shouldStop {
            entry.vm.forceStop()
        }
    }

    /// Drop a VM that failed to boot or resume.
    private func discard(_ entry: Entry) {
        lock.withLock { entries.removeAll { $0 === entry } }
        entry.vm.forceStop()
    }

    @discardableResult
    private func stop(where shouldStop: (Entry) -> Bool) -> Int {
        let stopping = lock.withLock { () -> [Entry] in
            let stopping = entries.filter(shouldStop)
            entries.removeAll { entry in stopping.contains { $0 === entry } }
            return stopping
        }
        for entry in stopping {
            entry.vm.forceStop()
        }
        return stopping.count
    }
}
