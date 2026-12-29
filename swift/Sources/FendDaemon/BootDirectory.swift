import Foundation
import FendCommon

/// Owner-only directory holding the disks of a single VM boot, and the npm cache
/// if the VM is isolated. Deleting it after the VM stops is what keeps a guest
/// from persisting across boots.
struct BootDirectory {
    private static let namePrefix = "vm-"

    let url: URL

    var rootfs: URL { url.appendingPathComponent("rootfs.img") }
    var authDisk: URL { url.appendingPathComponent("auth.img") }
    /// The only part of the directory that is ever shared with the guest.
    var npmCache: URL { url.appendingPathComponent("npm-cache") }

    /// Create an empty directory. Its name records the owning process, so
    /// `removeAbandoned` can tell whether the VM may still be running.
    static func create(in projectStateDir: URL) throws -> BootDirectory {
        let name = "\(namePrefix)\(getpid())-\(UUID().uuidString)"
        let url = projectStateDir.appendingPathComponent(name)
        try FileManager.default.createDirectory(
            at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
        )
        return BootDirectory(url: url)
    }

    /// Add a private copy of the base rootfs and the disk carrying `token`.
    func populate(baseRootfs: URL, token: AuthToken) throws {
        let fm = FileManager.default
        // Copy-on-write on APFS; other filesystems need a full copy.
        if Darwin.clonefile(baseRootfs.path, rootfs.path, 0) != 0 {
            try fm.copyItem(at: baseRootfs, to: rootfs)
        }
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: rootfs.path)
        try token.writeDiskImage(to: authDisk)
    }

    func remove() {
        // The disks first: the guest can make files in its cache undeletable,
        // which would abort removing the whole directory.
        for item in [rootfs, authDisk, url] {
            try? FileManager.default.removeItem(at: item)
        }
    }

    /// Delete boot directories whose process died without cleaning up. Returns
    /// true if any others remain, meaning the project may have a running VM.
    static func removeAbandoned(in projectStateDir: URL) -> Bool {
        let entries = (try? FileManager.default.contentsOfDirectory(
            at: projectStateDir, includingPropertiesForKeys: nil
        )) ?? []

        var hasLiveBoot = false
        for entry in entries {
            guard let owner = ownerPID(of: entry) else { continue }
            if kill(owner, 0) == 0 || errno == EPERM {
                hasLiveBoot = true
            } else {
                BootDirectory(url: entry).remove()
            }
        }
        return hasLiveBoot
    }

    private static func ownerPID(of url: URL) -> pid_t? {
        let name = url.lastPathComponent
        guard name.hasPrefix(namePrefix) else { return nil }
        return pid_t(name.dropFirst(namePrefix.count).prefix { $0 != "-" })
    }
}
