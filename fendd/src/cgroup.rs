//! Resource limits for everything the host runs in the VM.
//!
//! Commands are placed in one cgroup, so that a fork bomb or a memory hog hits
//! that group's limits instead of taking down fendd itself.

use std::ffi::{CStr, CString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::OnceLock;

pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const WORKLOAD: &str = "workload";

const MAX_PIDS: u32 = 512;

const MIB: u64 = 1024 * 1024;
/// Memory kept out of reach of commands, for fendd and the kernel.
const RESERVED_MEMORY: u64 = 128 * MIB;
/// VMs up to this size are too small to reserve anything.
const MIN_LIMITED_MEMORY: u64 = 256 * MIB;

/// `cgroup.procs` of the workload cgroup, once it exists.
static WORKLOAD_PROCS: OnceLock<CString> = OnceLock::new();

/// Create the workload cgroup below a mounted cgroup2 hierarchy. Kernels
/// without cgroup support still boot, only without these limits.
pub fn initialize(mem_total: Option<u64>) {
    match create_workload(Path::new(CGROUP_ROOT), mem_total) {
        Ok(procs) => {
            WORKLOAD_PROCS.set(procs).ok();
        }
        Err(error) => eprintln!("fendd: no workload cgroup: {error}"),
    }
}

fn create_workload(root: &Path, mem_total: Option<u64>) -> io::Result<CString> {
    let controllers = std::fs::read_to_string(root.join("cgroup.controllers"))?;
    let workload = root.join(WORKLOAD);
    std::fs::create_dir_all(&workload)?;

    let limits = [
        ("pids", Some(MAX_PIDS.into())),
        ("memory", mem_total.and_then(memory_limit)),
    ];
    for (controller, limit) in limits {
        if !controllers
            .split_whitespace()
            .any(|name| name == controller)
        {
            eprintln!("fendd: cgroup controller {controller} is not available");
            continue;
        }
        // One at a time, as the kernel applies a combined write all or nothing.
        let applied = write(
            &root.join("cgroup.subtree_control"),
            &format!("+{controller}"),
        )
        .and_then(|()| match limit {
            Some(limit) => write(
                &workload.join(format!("{controller}.max")),
                &limit.to_string(),
            ),
            None => Ok(()),
        });
        if let Err(error) = applied {
            eprintln!("fendd: no {controller} limit for commands: {error}");
        }
    }

    let procs = workload.join("cgroup.procs");
    Ok(CString::new(procs.as_os_str().as_bytes())?)
}

fn write(path: &Path, value: &str) -> io::Result<()> {
    std::fs::write(path, value)
        .map_err(|error| io::Error::new(error.kind(), format!("write {}: {error}", path.display())))
}

fn memory_limit(mem_total: u64) -> Option<u64> {
    (mem_total > MIN_LIMITED_MEMORY).then(|| mem_total - RESERVED_MEMORY)
}

/// `MemTotal` of /proc/meminfo in bytes.
pub fn parse_mem_total(meminfo: &str) -> Option<u64> {
    let value = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let kib: u64 = value.trim().strip_suffix("kB")?.trim_end().parse().ok()?;
    kib.checked_mul(1024)
}

/// The file to pass to [`join`], or `None` without a workload cgroup.
pub fn workload_procs() -> Option<&'static CStr> {
    WORKLOAD_PROCS.get().map(CString::as_c_str)
}

/// Move the calling process into a cgroup. Runs between fork and exec, so it
/// must not allocate or take locks.
pub fn join(procs: &CStr) -> io::Result<()> {
    unsafe {
        let fd = libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // "0" stands for the writing process.
        let result = if libc::write(fd, b"0".as_ptr().cast(), 1) == 1 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        };
        libc::close(fd);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    fn root_with(name: &str, controllers: &str) -> TempDir {
        let root = TempDir::new(name);
        std::fs::write(root.path().join("cgroup.controllers"), controllers).unwrap();
        root
    }

    fn read(root: &TempDir, file: &str) -> Option<String> {
        std::fs::read_to_string(root.path().join(file)).ok()
    }

    #[test]
    fn creates_workload_cgroup_with_limits() {
        let root = root_with("cgroup-limits", "cpuset cpu io memory pids\n");
        let procs = create_workload(root.path(), Some(2048 * MIB)).unwrap();

        let expected = root.path().join("workload/cgroup.procs");
        assert_eq!(procs.to_bytes(), expected.as_os_str().as_bytes());
        assert_eq!(read(&root, "workload/pids.max").as_deref(), Some("512"));
        assert_eq!(
            read(&root, "workload/memory.max"),
            Some((1920 * MIB).to_string())
        );
    }

    #[test]
    fn skips_unavailable_controllers_and_unknown_memory() {
        let root = root_with("cgroup-pids-only", "cpu pids\n");
        create_workload(root.path(), Some(2048 * MIB)).unwrap();
        assert_eq!(
            read(&root, "cgroup.subtree_control").as_deref(),
            Some("+pids")
        );
        assert_eq!(read(&root, "workload/memory.max"), None);

        let root = root_with("cgroup-no-meminfo", "memory pids\n");
        create_workload(root.path(), None).unwrap();
        assert_eq!(read(&root, "workload/memory.max"), None);
        assert_eq!(read(&root, "workload/pids.max").as_deref(), Some("512"));
    }

    #[test]
    fn missing_hierarchy_is_an_error() {
        let root = TempDir::new("cgroup-missing");
        assert!(create_workload(root.path(), None).is_err());
        assert!(!root.path().join(WORKLOAD).exists());
    }

    #[test]
    fn reserves_memory_only_in_larger_vms() {
        assert_eq!(memory_limit(0), None);
        assert_eq!(memory_limit(256 * MIB), None);
        assert_eq!(memory_limit(256 * MIB + 1), Some(128 * MIB + 1));
        assert_eq!(memory_limit(1024 * MIB), Some(896 * MIB));
    }

    #[test]
    fn parses_mem_total() {
        let meminfo = "MemTotal:        2030436 kB\nMemFree:          123456 kB\n";
        assert_eq!(parse_mem_total(meminfo), Some(2030436 * 1024));
        for bad in ["", "MemFree: 1 kB\n", "MemTotal: x kB\n", "MemTotal: 5\n"] {
            assert_eq!(parse_mem_total(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn join_writes_the_calling_process() {
        let dir = TempDir::new("cgroup-join");
        let procs = dir.path().join("cgroup.procs");
        let path = CString::new(procs.as_os_str().as_bytes()).unwrap();
        assert_eq!(join(&path).unwrap_err().kind(), io::ErrorKind::NotFound);

        std::fs::write(&procs, "").unwrap();
        join(&path).unwrap();
        assert_eq!(std::fs::read(&procs).unwrap(), b"0");
    }
}
