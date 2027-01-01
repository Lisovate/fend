//! Extra CA certificate supplied by the host, e.g. for a TLS-inspecting proxy.
//!
//! The system trust store is left alone. Commands are pointed at the files
//! written here through environment variables instead.

use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const CA_DIR: &str = "/etc/fend";
const SYSTEM_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

const EXTRA_CA_FILE: &str = "extra-ca.pem";
const BUNDLE_FILE: &str = "ca-bundle.pem";

const MAX_PEM_LEN: usize = 256 * 1024;
const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// Commands run concurrently, and so may installs.
static INSTALL_LOCK: Mutex<()> = Mutex::new(());

/// Installed certificate files.
#[derive(Debug, PartialEq)]
pub struct CaFiles {
    /// Only the extra CA.
    pub extra: PathBuf,
    /// System CAs plus the extra one.
    pub bundle: PathBuf,
}

/// Make an extra CA certificate available to commands, replacing any earlier one.
pub fn install(pem: &str) -> io::Result<()> {
    install_into(Path::new(CA_DIR), Path::new(SYSTEM_BUNDLE), pem)
}

/// The certificate files, if a certificate has been installed.
pub fn installed() -> Option<CaFiles> {
    installed_in(Path::new(CA_DIR))
}

fn installed_in(dir: &Path) -> Option<CaFiles> {
    let files = CaFiles {
        extra: dir.join(EXTRA_CA_FILE),
        bundle: dir.join(BUNDLE_FILE),
    };
    (files.extra.is_file() && files.bundle.is_file()).then_some(files)
}

fn install_into(dir: &Path, system_bundle: &Path, pem: &str) -> io::Result<()> {
    validate_pem(pem).map_err(|reason| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("CA certificate {reason}"),
        )
    })?;

    let mut bundle = match fs::read(system_bundle) {
        Ok(mut system) => {
            system.push(b'\n');
            system
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error),
    };
    bundle.extend_from_slice(pem.as_bytes());

    // The lock guards no data, so a panicked holder doesn't matter.
    let _lock = INSTALL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, Permissions::from_mode(0o755))?;
    write_read_only(dir, EXTRA_CA_FILE, pem.as_bytes())?;
    write_read_only(dir, BUNDLE_FILE, &bundle)
}

fn validate_pem(pem: &str) -> Result<(), &'static str> {
    if pem.is_empty() {
        return Err("is empty");
    }
    if pem.len() > MAX_PEM_LEN {
        return Err("is too large");
    }
    if pem.contains('\0') {
        return Err("contains a NUL byte");
    }
    match pem.split_once(PEM_BEGIN) {
        Some((_, rest)) if rest.contains(PEM_END) => Ok(()),
        _ => Err("is not a PEM certificate"),
    }
}

/// Write a file through a rename, so running commands never see it incomplete.
fn write_read_only(dir: &Path, name: &str, contents: &[u8]) -> io::Result<()> {
    let temporary = dir.join(format!(".{name}.tmp"));
    // Left behind only if an earlier attempt failed.
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o444)
        .open(&temporary)?;
    file.write_all(contents)?;
    // The mode given to open() is subject to the umask.
    file.set_permissions(Permissions::from_mode(0o444))?;
    fs::rename(&temporary, dir.join(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nZXh0cmE=\n-----END CERTIFICATE-----\n";

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn accepts_certificates_up_to_the_size_limit() {
        assert_eq!(validate_pem(PEM), Ok(()));
        assert_eq!(validate_pem(&PEM.repeat(2)), Ok(()));

        let padding = "\n".repeat(MAX_PEM_LEN - PEM.len());
        assert_eq!(validate_pem(&format!("{PEM}{padding}")), Ok(()));
        assert!(validate_pem(&format!("{PEM}{padding}\n")).is_err());
    }

    #[test]
    fn rejects_malformed_certificates() {
        for pem in [
            String::new(),
            "\n".to_string(),
            "not a certificate".to_string(),
            PEM.replace(PEM_BEGIN, ""),
            PEM.replace(PEM_END, ""),
            format!("{PEM_END}\n{PEM_BEGIN}\n"),
            PEM.replace("CERTIFICATE", "PRIVATE KEY"),
            format!("{PEM}\0"),
        ] {
            assert!(validate_pem(&pem).is_err(), "{pem:?}");
        }
    }

    #[test]
    fn installs_extra_ca_and_combined_bundle() {
        let root = TempDir::new("ca-install");
        let dir = root.path().join("etc/fend");
        let system = root.path().join("system.crt");
        // Not valid UTF-8 and without a trailing newline.
        fs::write(&system, b"# \xe9\nsystem").unwrap();

        install_into(&dir, &system, PEM).unwrap();

        let files = installed_in(&dir).unwrap();
        assert_eq!(files.extra, dir.join("extra-ca.pem"));
        assert_eq!(files.bundle, dir.join("ca-bundle.pem"));
        assert_eq!(fs::read(&files.extra).unwrap(), PEM.as_bytes());
        assert_eq!(
            fs::read(&files.bundle).unwrap(),
            [b"# \xe9\nsystem\n", PEM.as_bytes()].concat()
        );
        assert_eq!(mode(&dir), 0o755);
        assert_eq!(mode(&files.extra), 0o444);
        assert_eq!(mode(&files.bundle), 0o444);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    }

    #[test]
    fn bundle_is_just_the_extra_ca_without_a_system_bundle() {
        let root = TempDir::new("ca-no-system");
        install_into(root.path(), &root.path().join("missing"), PEM).unwrap();
        let files = installed_in(root.path()).unwrap();
        assert_eq!(fs::read(files.bundle).unwrap(), PEM.as_bytes());
    }

    #[test]
    fn reinstalling_replaces_the_previous_certificate() {
        let root = TempDir::new("ca-reinstall");
        let system = root.path().join("system.crt");
        fs::write(&system, "system\n").unwrap();
        let dir = root.path().join("fend");
        let renewed = PEM.replace("ZXh0cmE=", "cmVuZXdlZA==");

        install_into(&dir, &system, PEM).unwrap();
        fs::write(dir.join(".extra-ca.pem.tmp"), "stale").unwrap();
        install_into(&dir, &system, &renewed).unwrap();

        let files = installed_in(&dir).unwrap();
        assert_eq!(fs::read_to_string(files.extra).unwrap(), renewed);
        assert_eq!(
            fs::read_to_string(files.bundle).unwrap(),
            format!("system\n\n{renewed}")
        );
    }

    #[test]
    fn invalid_certificate_writes_nothing() {
        let root = TempDir::new("ca-invalid");
        let dir = root.path().join("fend");
        let error = install_into(&dir, &root.path().join("missing"), "junk").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(!dir.exists());
    }

    #[test]
    fn not_installed_unless_both_files_exist() {
        let root = TempDir::new("ca-partial");
        assert_eq!(installed_in(root.path()), None);
        fs::write(root.path().join(EXTRA_CA_FILE), PEM).unwrap();
        assert_eq!(installed_in(root.path()), None);
        fs::write(root.path().join(BUNDLE_FILE), PEM).unwrap();
        assert!(installed_in(root.path()).is_some());
    }
}
