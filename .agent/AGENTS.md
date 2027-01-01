# Fend

`fend <command>` runs a command in a Linux VM that sees the project directory and
nothing else of the machine. Everything in the VM counts as hostile.

Read these before larger changes:

- `ARCHITECTURE.md`: how the parts work together, and why
- `SECURITY.md`: threat model, and what fend does not protect against
- `CONTRIBUTING.md`: setup, tests and PR conventions
- `docs/RELEASING.md`: releases, signing, runtime bundles

## Layout

| Path | Content |
| --- | --- |
| `crates/fend-core` | Host code: backends, daemon, pool, egress proxy, policies, storage, runtime bundles |
| `crates/fend-audit` | Lockfiles, detection of installs, OSV.dev |
| `crates/fend-daemon` | `fend-daemon` binary |
| `crates/fend-cli` | `fend` binary |
| `fendd` | Guest agent, PID 1 in the VM. A crate of its own, outside of the workspace |
| `macos/fend-vz-helper` | Swift helper that runs a VM with Virtualization.framework |
| `scripts` | Initrd, root filesystems, runtime bundles, packages |

Linux uses QEMU/KVM with `virtiofsd` (`backend/linux_qemu.rs`), macOS uses the
helper (`backend/macos_vz.rs`). Both backends are compiled on every host. All
decisions belong in Rust, and the helper stays thin.

## Build

```bash
cargo build -p fend-cli -p fend-daemon          # Linux
FEND_AD_HOC=1 ./scripts/build-binary.sh         # macOS, signed ad hoc

# Guest agent. Use aarch64-unknown-linux-musl for macOS hosts.
# Run it in fendd/, or Cargo does not find fendd/.cargo/config.toml.
(cd fendd && cargo build --release --locked --target x86_64-unknown-linux-musl)

# Runtime for development. Needs fendd from above, and Docker.
export FEND_RUNTIME_DIR="$HOME/.fend/runtime/dev"
./scripts/prepare-linux-runtime.sh              # or prepare-macos-runtime.sh
```

Build the runtime again after changes to `fendd` or the initrd. `fendd` and the
host code must come from the same source tree.

## Test

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

(cd fendd && cargo fmt --check)
(cd fendd && cargo clippy --locked --all-targets --all-features -- -D warnings)
(cd fendd && cargo test --locked --all-features)

swift test --package-path macos/fend-vz-helper  # macOS

shellcheck scripts/*.sh
./scripts/check-versions.sh
bash scripts/test-write-runtime-manifest.sh

# Real VMs. Needs FEND_RUNTIME_DIR, and on macOS a signed FEND_VZ_HELPER.
FEND_REAL_VM_TESTS=1 cargo test --locked -p fend-core --test real_vm -- \
  --test-threads=1 --nocapture
```

Without `FEND_REAL_VM_TESTS=1`, the real VM tests do nothing and **pass**. Do not
report them as run. They are needed for changes to backends, boot, mounts, storage,
the network or privileges in the guest. CI only runs them on Linux.

## Rules

### Dependencies

- Rust: `serde`, `serde_json` and `libc`, in the workspace and in `fendd`. Nothing
  else, and no dev-dependencies either.
- Swift: no packages.

Write the small part that is needed, as was done for TOML, SHA-256, base64, HTTP
and the command line. Do not add a dependency without asking.

### Security

- Do not trust what comes from the guest. Check it on the host and limit its size.
- Fail closed. An unknown or malformed setting is an error and has no fallback.
- No secrets on the kernel command line, in process arguments or in logs. The guest
  token travels on its own disk.
- The host never mounts a disk that a guest could write to.
- Paths from the guest are opened one component at a time with `O_NOFOLLOW`
  (`storage/dirfd.rs`).
- The daemon checks org and user limits itself. A new setting that needs a limit
  has to be checked in `policy/ceilings.rs`, not just in the CLI.
- A new field of `VmConfig` has to be compared in `pool.rs` (`VmKey` or
  `mismatch`). Otherwise a session could get a VM that does not fit.

### Contracts between host and guest

Change both sides together:

| Contract | Host | Guest |
| --- | --- | --- |
| Vsock ports 1024 to 1027, frame types | `wire.rs` | `fendd/src/protocol.rs` |
| Disk serials `fend-root`, `fend-auth`, `fend-data` | both backends | `fendd/src/disks.rs`, `scripts/build-initrd.sh` |
| Token disk | `auth.rs` | `fendd/src/auth.rs` |
| Kernel command line | `backend/mod.rs` | `fendd/src/init.rs`, `storage.rs`, `auth.rs` |
| Staged changes | `storage/staged.rs` | `fendd/src/staged.rs` |
| `HelperConfig` (host only) | `backend/macos_vz.rs` | `HelperConfig.swift` in the helper |

- Find disks by serial, never by a name such as `/dev/vdb`. That is only the
  fallback for kernels without serials.
- `fend.storage` is `direct-rw`, `persistent-disk` or `staged`. `fend.ro_shares` is
  base64 of a JSON array of tags. `fendd` does not boot with values it does not
  know.
- The initrd mounts the root filesystem, copies `fendd` to `/run/fend` and starts
  it with `switch_root`. The root filesystem must not need anything from fend, so
  put drivers into the initrd (`scripts/build-initrd.sh`).
- **Mount the overlay of `staged` within `with_fs_identity`**
  (`fendd/src/storage.rs`). Overlayfs keeps the mounter's credentials for the lower
  layer, and Apple's virtiofs reports the asking user as the owner of every file.
  Mounted as root, commands could not change project files on macOS. Tests on Linux
  do not show this.
- If older runtimes stop working, increase `SCHEMA_VERSION` in `runtime_bundle.rs`
  and `schema_version` in `scripts/build-runtime-bundle.sh`.
- If the daemon protocol changes, increase `PROTOCOL_VERSION` in `ipc.rs`.

### Repository

- `crates/fend-core/src/runtime_bundle/*.rs` stay `dev` placeholders. Never commit
  generated ones.
- Versions are in many files. `docs/RELEASING.md` lists them, and
  `scripts/check-versions.sh` compares them.
- Conventional commits, signed, on a branch from `main`. PRs are squash-merged.
- Update `ARCHITECTURE.md` and `SECURITY.md` when what they say changes.
