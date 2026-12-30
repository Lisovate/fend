//! Disks attached by the host, told apart by their virtio-blk serial.
//!
//! Device names depend on probing order and on which optional disks are
//! attached, so they don't say what a disk is for.

use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub const AUTH_SERIAL: &str = "fend-auth";
pub const DATA_SERIAL: &str = "fend-data";

/// virtio-blk probing is asynchronous, so a disk may appear slightly late.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Offset and value of `s_magic` in an ext4 superblock, which starts at 1024.
const EXT4_MAGIC_OFFSET: u64 = 1080;
const EXT4_MAGIC: u16 = 0xEF53;

/// Wait for the disk with this serial and return its device node.
///
/// `fallback` is used only if the kernel exposes no serials at all.
pub fn wait_for(serial: &str, fallback: Option<&Path>) -> io::Result<PathBuf> {
    let deadline = Instant::now() + PROBE_TIMEOUT;
    loop {
        let device = locate(Path::new("/sys/block"), Path::new("/dev"), serial, fallback)?;
        if let Some(device) = device {
            return Ok(device);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no disk with serial {serial:?}"),
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn locate(
    sys_block: &Path,
    dev: &Path,
    serial: &str,
    fallback: Option<&Path>,
) -> io::Result<Option<PathBuf>> {
    let serials = read_serials(sys_block);
    if serials.is_empty() {
        return Ok(fallback.filter(|path| path.exists()).map(Path::to_path_buf));
    }

    let mut matches = serials.iter().filter(|(_, found)| found == serial);
    let Some((name, _)) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("more than one disk with serial {serial:?}"),
        ));
    }
    // sysfs may list the disk before devtmpfs has created its node.
    let device = dev.join(name);
    Ok(device.exists().then_some(device))
}

/// Name and serial of every virtio disk that has a serial file. A disk without
/// an identifier reports an empty serial.
fn read_serials(sys_block: &Path) -> Vec<(String, String)> {
    let Ok(entries) = std::fs::read_dir(sys_block) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let file = entry.path().join("serial");
            if !name.starts_with("vd") || !file.exists() {
                return None;
            }
            let serial = std::fs::read(file).unwrap_or_default();
            let serial = String::from_utf8_lossy(&serial);
            let serial = serial.trim_matches(|c: char| c.is_whitespace() || c == '\0');
            Some((name, serial.to_string()))
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiskState {
    Ext4,
    Blank,
    Other,
}

/// Create an ext4 filesystem if the disk is blank, or succeed if it already has
/// an ext4 superblock. Refuses to format a disk with unrecognized non-zero data
/// so a damaged persistent disk is never silently wiped.
pub fn ensure_ext4(device: &Path) -> io::Result<()> {
    // A disk that can't be read must not be mistaken for an empty one.
    match inspect_disk(device).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("read superblock of {}: {error}", device.display()),
        )
    })? {
        DiskState::Ext4 => return Ok(()),
        DiskState::Other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} is not blank and has no ext4 superblock; refusing to format",
                    device.display()
                ),
            ));
        }
        DiskState::Blank => {}
    }

    eprintln!("fendd: formatting {}", device.display());
    let mkfs = ["/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4"]
        .into_iter()
        .find(|path| Path::new(path).exists())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "mkfs.ext4 is not installed"))?;
    let output = Command::new(mkfs)
        .args(["-q", "-F"])
        .arg(device)
        .output()
        .map_err(|error| io::Error::new(error.kind(), format!("{mkfs}: {error}")))?;
    if output.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{mkfs} {} failed ({}): {}",
        device.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

fn inspect_disk(device: &Path) -> io::Result<DiskState> {
    let mut header = [0u8; 4096];
    std::fs::File::open(device)?.read_exact_at(&mut header, 0)?;
    let offset = EXT4_MAGIC_OFFSET as usize;
    if u16::from_le_bytes([header[offset], header[offset + 1]]) == EXT4_MAGIC {
        return Ok(DiskState::Ext4);
    }
    if header.iter().all(|&byte| byte == 0) {
        return Ok(DiskState::Blank);
    }
    Ok(DiskState::Other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    /// A fake /sys/block and /dev with the given disks. `None` stands for a
    /// disk without a serial file.
    struct Disks(TempDir);

    impl Disks {
        fn new(name: &str, disks: &[(&str, Option<&str>)]) -> Self {
            let dir = TempDir::new(name);
            std::fs::create_dir_all(dir.path().join("dev")).unwrap();
            std::fs::create_dir_all(dir.path().join("block")).unwrap();
            for (name, serial) in disks {
                let block = dir.path().join("block").join(name);
                std::fs::create_dir_all(&block).unwrap();
                if let Some(serial) = serial {
                    std::fs::write(block.join("serial"), serial).unwrap();
                }
                std::fs::write(dir.path().join("dev").join(name), "").unwrap();
            }
            Disks(dir)
        }

        fn device(&self, name: &str) -> PathBuf {
            self.0.path().join("dev").join(name)
        }

        fn locate(&self, serial: &str, fallback: Option<&str>) -> io::Result<Option<PathBuf>> {
            let fallback = fallback.map(|name| self.device(name));
            locate(
                &self.0.path().join("block"),
                &self.0.path().join("dev"),
                serial,
                fallback.as_deref(),
            )
        }
    }

    #[test]
    fn finds_disks_by_serial_in_any_order() {
        let disks = Disks::new(
            "disks-order",
            &[
                ("vda", Some("fend-data\n")),
                ("vdb", Some("fend-root")),
                ("vdc", Some("  fend-auth\0\0\n")),
                ("sda", Some("fend-other")),
            ],
        );
        let find = |serial| disks.locate(serial, Some("vdb")).unwrap();
        assert_eq!(find(AUTH_SERIAL), Some(disks.device("vdc")));
        assert_eq!(find(DATA_SERIAL), Some(disks.device("vda")));
        // Only virtio disks count, and only exact matches.
        assert_eq!(find("fend-other"), None);
        assert_eq!(find("fend"), None);
    }

    #[test]
    fn falls_back_only_without_any_serial_files() {
        let without = Disks::new("disks-no-serial", &[("vda", None), ("vdb", None)]);
        assert_eq!(
            without.locate(AUTH_SERIAL, Some("vdb")).unwrap(),
            Some(without.device("vdb"))
        );
        assert_eq!(without.locate(AUTH_SERIAL, Some("vdz")).unwrap(), None);
        assert_eq!(without.locate(DATA_SERIAL, None).unwrap(), None);

        // An empty serial file still means that serials are available.
        for serial in ["fend-root\n", ""] {
            let with = Disks::new("disks-serial", &[("vda", Some(serial)), ("vdb", None)]);
            assert_eq!(with.locate(AUTH_SERIAL, Some("vdb")).unwrap(), None);
        }
    }

    #[test]
    fn rejects_ambiguous_serials_and_waits_for_device_nodes() {
        let disks = Disks::new(
            "disks-ambiguous",
            &[
                ("vdb", Some("fend-auth")),
                ("vdc", Some("fend-auth")),
                ("vdd", Some("fend-data")),
            ],
        );
        assert!(disks.locate(AUTH_SERIAL, None).is_err());

        std::fs::remove_file(disks.device("vdd")).unwrap();
        assert_eq!(disks.locate(DATA_SERIAL, None).unwrap(), None);
    }

    #[test]
    fn detects_ext4_magic_and_refuses_non_blank_unrecognized_disks() {
        let dir = TempDir::new("ext4-magic");
        let device = dir.path().join("disk");
        let mut contents = vec![0u8; 4096];

        std::fs::write(&device, &contents).unwrap();
        assert_eq!(inspect_disk(&device).unwrap(), DiskState::Blank);

        // Wrong-endian / damaged superblock must be refused, never formatted.
        contents[1080..1082].copy_from_slice(&[0xEF, 0x53]);
        std::fs::write(&device, &contents).unwrap();
        assert_eq!(inspect_disk(&device).unwrap(), DiskState::Other);
        let err = ensure_ext4(&device).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&device).unwrap(), contents);

        // Valid little-endian ext4 magic returns Ok without formatting.
        contents[1080..1082].copy_from_slice(&[0x53, 0xEF]);
        std::fs::write(&device, &contents).unwrap();
        assert_eq!(inspect_disk(&device).unwrap(), DiskState::Ext4);
        ensure_ext4(&device).unwrap();
        assert_eq!(std::fs::read(&device).unwrap(), contents);
    }

    #[test]
    fn unreadable_disks_are_not_formatted() {
        let dir = TempDir::new("ext4-unreadable");
        let device = dir.path().join("disk");
        assert!(ensure_ext4(&device).is_err());

        std::fs::write(&device, [1u8; 1081]).unwrap();
        assert!(ensure_ext4(&device).is_err());
        assert_eq!(std::fs::read(&device).unwrap(), [1u8; 1081]);
    }
}
