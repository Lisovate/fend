# Architecture

This document explains how fend is built: which programs there are, how they talk
to each other, and which rules the code relies on. [README.md](./README.md) says
how to use fend. [SECURITY.md](./SECURITY.md) has the threat model and what fend
does not protect against.

- [Overview](#overview)
- [Repository](#repository)
- [Life of a command](#life-of-a-command)
- [Daemon](#daemon)
- [Backends](#backends)
- [Boot](#boot)
- [Host and guest protocol](#host-and-guest-protocol)
- [Network](#network)
- [Policies](#policies)
- [Storage](#storage)
- [Runtime bundles and root filesystems](#runtime-bundles-and-root-filesystems)
- [Install audit](#install-audit)
- [Files on the host](#files-on-the-host)
- [Dependencies](#dependencies)
- [Tests](#tests)

## Overview

```text
 HOST                                              VM
┌───────────────────────────────────┐             ┌──────────────────────────────┐
│ fend ─────────────────────────────┼── vsock ───►│ fendd (PID 1, root)          │
│  │ Unix socket, protocol v3       │             │  │                           │
│  ▼                                │             │  ├─► commands (unprivileged) │
│ fend-daemon ◄── other clients     │             │  │      │                    │
│  │      │                         │             │  │      ▼                    │
│  │      └─ egress proxy ◄─────────┼── vsock ────┼──┴── 127.0.0.1:18080         │
│  ▼                                │             │                              │
│ Linux: QEMU/KVM and virtiofsd     │  virtiofs   │ project, tools, cache        │
│ macOS: fend-vz-helper             ├────────────►│ no network card by default   │
└───────────────────────────────────┘             └──────────────────────────────┘
```

| Program | Language | Role |
| --- | --- | --- |
| `fend` | Rust | Command line. Reads policies, audits installs, connects your terminal |
| `fend-daemon` | Rust | Owns all VMs, the egress proxy and the storage. `fend` starts it when needed |
| `fend-vz-helper` | Swift | macOS only. Runs one VM with Virtualization.framework |
| `fendd` | Rust | First process in the VM. Mounts, authenticates, runs commands |

Three ideas shape the rest:

1. **The guest is hostile.** All decisions are made on the host. Whatever comes
   from the guest is checked, limited in size and never followed as a path.
2. **No network card by default.** What does not exist needs no firewall.
3. **Fail closed.** Unknown settings, malformed policies and failed mounts are
   errors. They never fall back to something weaker.

## Repository

| Path | Content |
| --- | --- |
| `crates/fend-core` | Everything on the host but the command line: backends, daemon, pool, egress proxy, policies, storage, runtime bundles |
| `crates/fend-audit` | Lockfile parsers, detection of install commands, client for OSV.dev |
| `crates/fend-daemon` | The `fend-daemon` binary, a thin layer over `fend-core` |
| `crates/fend-cli` | The `fend` binary |
| `fendd` | The guest agent. Not a member of the workspace, since it is built for another target (musl) |
| `macos/fend-vz-helper` | Swift package without dependencies |
| `scripts` | Build the initrd, root filesystems, runtime bundles and packages |
| `packages`, `bin` | npm packages |

The host code is the same on Linux and macOS. Only `backend/linux_qemu.rs` and
`backend/macos_vz.rs` differ, and both are compiled on every host, so that their
plans can be tested anywhere.

## Life of a command

`fend --preset npm npm test`:

1. `fend` reads the policy files, combines them with the options and reduces the
   result to the limits. If the project asks for network access that is not
   approved, it stops here.
2. It makes sure that there is a runtime, and starts `fend-daemon` if none is
   running.
3. It sends `EnsureVm`. The daemon checks the request against the org and user
   policies again, then returns the project's VM or boots one. The connection
   stays open and counts as a session.
4. `VmReady` says how to reach the guest, and has its token. With these, `fend`
   connects to `fendd` itself, sends the command, and relays input, output and
   signals. Other clients can leave that to the daemon, with `Exec` and `Pty`.
5. `fendd` starts the command as an unprivileged user in the project directory.
   Leftover processes are killed when it ends.
6. `fend` asks the daemon for files that the VM has planted in the project, and
   shows the warnings. Then it disconnects, which ends the session. The VM stays up
   for the next command.

## Daemon

### Protocol

`fend-daemon` listens on a Unix socket (`crates/fend-core/src/ipc.rs`). A message
is a big-endian `u32` length and that much JSON, at most 1 MiB. Each connection
carries one request, which names its `kind` and the protocol `version`, currently
3. Another version is refused. The framing and message types are fend's own, and
not those of the JSON-RPC 2.0 standard.

| Request | Answer |
| --- | --- |
| `EnsureVm` | `VmReady`. The session lasts until the client disconnects |
| `ForwardPort` | `PortForwarded`. Lasts until the client disconnects |
| `Exec`, `Pty` | Events: `Output`, then `Exit` or `Error`. The client can send input, signals and window sizes meanwhile |
| `SyncPolicy` | Replaces the egress policy of a running VM |
| `Stats`, `Status` | Usage and state of VMs, with recent egress decisions in `Stats` |
| `StagedDiff`, `StagedApply` | Changes of a `staged` VM |
| `CheckWorkspace` | Warnings about planted files |
| `Stop`, `Destroy`, `Shutdown` | Stop VMs, also empty their caches, or stop everything |

The socket has mode 0600. Both ends also check that the other process has the same
user ID, since the daemon hands out tokens for the guests.

It listens at `$FEND_DAEMON_SOCKET`, or else at `daemon.sock` in the first of
`$XDG_RUNTIME_DIR/fend`, `$FEND_HOME/run`, `~/.fend/run` and `/tmp/fend-<uid>`
whose variable is set to an absolute path.

`fend` is just one client. Others can use the same protocol, and are bound by the
same limits. `client.rs` is the implementation in Rust.

### Pool

`pool.rs` decides which VM a request gets:

- VMs are told apart by project, network mode, external proxy, CA certificate and
  whether they are isolated.
- A request shares a running VM only if everything else is equal, too: egress
  policy, directories, CPUs, memory, storage mode, disk size, root filesystem,
  extra shares and bridges. Otherwise the VM is replaced if nobody uses it, and
  the request is refused if somebody does. One session never silently changes what
  another may do.
- Simultaneous requests for the same VM wait for a single boot.
- An isolated VM is never shared. It gets an empty cache in its run directory and
  is destroyed with its last session.
- VMs without a session are stopped after 30 minutes.

The daemon handles up to 64 connections. When it stops, it stops all VMs. If it is
killed, the helper stops its VM on macOS, and on Linux the next daemon cleans up.

## Backends

Both get the same `LaunchRequest` and return a handle. Dropping it stops the VM.

| | Linux | macOS |
| --- | --- | --- |
| Hypervisor | QEMU with KVM, machine `q35` | Virtualization.framework, macOS 14 or newer |
| Architecture | x86_64 | arm64 |
| Shared directories | One `virtiofsd` each | In the framework |
| Root disk | `snapshot=on`, writes are dropped | A clone in the run directory |
| Host to guest | vsock, by context ID | Unix socket of the helper |
| Guest to host | vsock | vsock, relayed to Unix sockets |
| `direct` network | `passt` | NAT of the framework |

Read-only shares are enforced by the host, not just by the mount in the guest.

### `fend-vz-helper`

macOS only lets a program start VMs if it is signed with the virtualization
entitlement. This helper is the only one that has it, and it does as little as
possible. All decisions are made in Rust.

- The daemon writes one line of JSON to its standard input. The structs
  `HelperConfig` in `macos_vz.rs` and in `HelperConfig.swift` must match.
- The helper answers `{"event":"ready"}`.
- When its standard input closes, it stops the VM. The VM cannot outlive the
  daemon.
- To reach a guest port, the host connects to a Unix socket and sends the port as
  a big-endian `u32`. The helper answers `0x00`, after which the connection is the
  guest's, or `0x01`, a `u16` length and an error message.

## Boot

```text
kernel ─► initrd: /init (busybox) ─► switch_root ─► /run/fend/fendd (PID 1)
```

1. `/init` loads the kernel modules in the initrd, among them virtio, ext4,
   virtiofs, vsock and overlay.
2. It finds the disk with the serial `fend-root` and mounts it.
3. It mounts a small tmpfs at `/run/fend`, which only root can enter, and copies
   `fendd` there. If `/run` or `/run/fend` is a symlink in the image, it refuses.
4. `switch_root` starts `fendd` in the root filesystem.

So the root filesystem contains nothing from fend, and cannot replace `fendd`.

`fendd` then mounts the system directories, reads the token, mounts the workspace,
shares, tools and cache, sets up the network, and starts to listen. If one of the
required steps fails, it turns the VM off.

### Kernel command line

| Parameter | Meaning |
| --- | --- |
| `fend.epoch` | Clock, in seconds since 1970 |
| `fend.cwd` | Workspace path in the guest, base64 |
| `fend.auth=1` | There is a token disk. `fendd` does not start without it |
| `fend.storage` | `direct-rw`, `persistent-disk` or `staged` |
| `fend.ro_shares` | Base64 of a JSON array with the tags of extra shares |
| `fend.egress_port` | Vsock port of the egress proxy, if there is one |
| `fend.bridges` | More tunnels, as `guest:host` ports |

Every process in the guest can read the command line, so it never has secrets.

### Disks

`fendd` finds disks by serial and not by name, since names depend on the order in
which the kernel finds them.

| Serial | Content |
| --- | --- |
| `fend-root` | Root filesystem. Changes are lost with the VM |
| `fend-auth` | The token, read-only |
| `fend-data` | Data of `persistent-disk` and `staged` |

## Host and guest protocol

`fendd` listens on these vsock ports. `crates/fend-core/src/wire.rs` and
`fendd/src/protocol.rs` have to agree on them.

| Port | Direction | Use |
| --- | --- | --- |
| 1024 | Host to guest | Commands, CA certificates, staged changes |
| 1025 | Host to guest | Events about TCP ports that open and close |
| 1026 | Host to guest | Connections to TCP ports of the guest |
| 1027 | Host to guest | Events about connections that the guest opens |
| 1028 | Guest to host | Egress proxy on macOS. On Linux, the kernel picks a port |

A frame is a type (`u8`), a big-endian `u32` length and the payload, at most
16 MiB. Payloads are JSON, except for file content. A connection runs one command.

**Token.** Each VM gets a random token on a disk of its own. `fendd` reads it
before any command runs and removes the device node. Connections to `fendd` must
start with it, and so do the tunnels from the guest to the host. The host takes it
off, so what is behind a tunnel does not get to see it.

**Commands** run as the owner of the working directory, or as user 1000 if that is
root or the directory is missing. They have no capabilities or supplementary
groups, have `NoNewPrivs` set, and are in a cgroup with at most 512 processes.
Except in very small VMs, 128 MiB of memory stay reserved for `fendd` and the
kernel. Kernels without cgroups still boot, without these limits.

## Network

| Mode | Network card | Way out |
| --- | --- | --- |
| `off` | No | None |
| `proxy` (default) | No | The egress proxy |
| `direct` | Yes | NAT, unfiltered |

```text
command ─► 127.0.0.1:18080 ─► fendd ─► vsock ─► egress proxy ─► internet
           (HTTP_PROXY)                         (in fend-daemon)
```

`fendd` sets the usual proxy variables, unless the command has its own. Programs
that ignore them have no network.

The proxy (`crates/fend-core/src/egress/`) works on the level of HTTP:

- **HTTPS** uses `CONNECT`. The proxy decides on host and port, then passes on the
  encrypted bytes. It does not look inside.
- **Plain HTTP** is parsed strictly and rewritten. Anything ambiguous is refused,
  so that no second request can hide in the first.
- **Addresses.** The name is resolved once, all results are checked, and the proxy
  connects to one that it has checked. One forbidden address refuses them all.
  This covers private networks, loopback, link-local and metadata services.
- **Linux** hosts also check the context ID, since every VM on the machine can
  connect to a vsock port of the host.
- **Limits**: 64 connections for each VM, 16 KiB for request headers and 10 seconds
  to send them.

Decisions go to `egress.jsonl` in the VM's run directory, up to 16 MiB. The
policy can change while the VM runs (`SyncPolicy`). Open connections go on.

With `--egress-proxy-sock`, connections go to a proxy of your own on a Unix socket
instead, and fend's policy does not apply. `--ca-cert` makes the guest trust its
certificate.

## Policies

| Layer | File | Can |
| --- | --- | --- |
| Org | `/etc/fend/policy.toml` | Set limits and defaults, define presets |
| User | `~/.config/fend/policy.toml` | The same |
| Project | `.fend.toml` | Make requests |
| Command line | | Make requests |

A request beyond a limit is reduced to it, with a note. Both limits apply, so the
stricter one wins. Denied hosts always win. The files are described at the top of
`crates/fend-core/src/policy/layers.rs`.

- If a limit restricts hosts, `direct` becomes `proxy`, and an external proxy is
  refused. Nothing would enforce the restriction otherwise.
- A project cannot ask for `direct`, IP addresses or private networks.
- Unknown keys are errors, in all files.

**Limits are checked twice.** `fend` applies them to build the request. The daemon
reads the org and user files again for each request (`policy/ceilings.rs`), as any
program of the user can connect to it. It also limits the number of VMs.

**Approvals.** Hosts and presets in `.fend.toml` need `fend policy approve`. This
stores the SHA-256 of the file in `~/.fend/approved-policies`, under the hash of the
project's path. If the file changes, the approval no longer fits.
`--trust-project-policy` allows it for one command.

## Storage

| | `direct-rw` (default) | `persistent-disk` | `staged` |
| --- | --- | --- | --- |
| Project in the VM | Read and write | Not there | Read-only, below an overlay |
| Changes go to | The project | A disk that is kept | A disk of the VM |
| Lost with the VM | No | No | Yes, unless applied |
| Size limit | None | `--disk-mb` | `--disk-mb` |

The disks are sparse files, 4 GiB by default. **The host never mounts them**, since
a crafted filesystem can attack its kernel. `fendd` formats new ones with
`mkfs.ext4` from the root filesystem, so custom images need that for these modes.

### `direct-rw` and quarantine

Git and fend itself act on `.git` and `.fend.toml`, so the guest must not control
them. Existing ones are mounted read-only. If one appears that was not there when
the VM started, the host moves it to `~/.fend/quarantine` and warns. It checks when
a session or VM ends, and on `CheckWorkspace`. All VMs of a project share one
`WorkspaceGuard`, so that a second VM does not take a planted file for an old one.

### `persistent-disk`

The disk is `~/.fend/disks/<hash of the project path>.img`, with a `flock` that
keeps a second VM away. Its size is fixed when it is created. Isolated VMs get a
temporary disk instead.

### `staged`

In the guest, overlayfs combines the read-only project with a layer on the data
disk. `fend diff` and `fend apply` ask `fendd` for that layer:

1. `fendd` reads the layer and sends files, directories, symlinks and deletions
   over vsock. It does not follow symlinks.
2. The host validates each entry and keeps the content in an unlinked file. Up to
   200,000 entries and 4 GiB are accepted.
3. The host blocks `.git` and `.fend.toml` at any depth and in any spelling, and
   symlinks that are absolute or leave the project.
4. To apply the rest, it opens one path component after the other with
   `O_NOFOLLOW`, relative to the directory above. Files are written to a temporary
   name and then renamed. Setuid, setgid and sticky bits are dropped.

**The overlay must be mounted with the user ID of the commands.** Overlayfs keeps
the credentials of whoever mounts it, and uses them to look at the lower layer.
Apple's virtiofs reports the asking user as the owner of every file. Mounted by
root, all project files would belong to root, and commands could not change them.
`with_fs_identity` in `fendd/src/storage.rs` therefore switches the filesystem user
and group for the mount and keeps the capabilities that overlayfs needs.

After that, the data disk is made read-only at its own mount point. Otherwise
commands could write to the layer directly and get around the protected files.

### Other directories

| In the guest | Content | Access |
| --- | --- | --- |
| `/mnt/fend-ro/<tag>` | `--ro-share`, up to 16 | Read |
| `/opt/tools` | Node.js, Bun, Claude Code | Read |
| `/home/user/.npm` | Package cache of the project | Read and write |

## Runtime bundles and root filesystems

A runtime is three files: `vmlinuz`, `initrd` and `rootfs.img`. Each release has
one bundle for `darwin-arm64` and one for `linux-x86_64`, named
`fend-runtime-<target>-v<version>.tar.xz` and built by the same script.

- `fend` has the SHA-256 of its bundle and of the manifest in it compiled in, and
  downloads it on first use. It lists the archive before extracting it, and refuses
  links, devices and paths that lead elsewhere. The manifest has the hashes of the
  three files, which are checked before the runtime is installed.
- The manifest also has a schema version, now 3. `fend` refuses other ones.
- In the repository, `crates/fend-core/src/runtime_bundle/<target>.rs` are `dev`
  placeholders. The release workflow generates the real ones. Development builds do
  not download anything and need `FEND_RUNTIME_DIR` or a runtime that was built
  locally. See [docs/RELEASING.md](./docs/RELEASING.md).

The default root filesystem is Ubuntu 24.04 with a few tools
(`scripts/rootfs.Dockerfile`). Since the initrd brings `fendd` and the drivers,
`--rootfs` takes any ext4 image of a Linux system for the same architecture.
`scripts/oci-to-rootfs.sh` makes one from a container image. Fend does not change
it. Some features use programs from the image: `mkfs.ext4` for data disks, and a
DHCP client for `direct`.

## Install audit

For `fend npm install` and similar npm commands, `crates/fend-cli/src/audit_flow.rs`:

1. installs with `--ignore-scripts=true`,
2. looks up what was installed at OSV.dev, from the host,
3. runs the install scripts only if the result is below the threshold.

An audit that cannot be completed is an error. So is an install that cannot be
audited, such as one with pnpm, Yarn or Bun, or in a `staged` or `persistent-disk`
project. `--no-audit` skips all of this.

## Files on the host

Below `~/.fend`, or `$FEND_HOME`:

| Path | Content |
| --- | --- |
| `approved-policies/` | Approvals of `.fend.toml` files |
| `cache/npm/` | A package cache for each project |
| `disks/` | Disks of `persistent-disk` projects |
| `quarantine/` | Planted files |
| `runtime/` | Kernel, initrd and root filesystem |
| `staged/` | Temporary data of `fend diff` and `fend apply` |
| `tools/` | Node.js, Bun, Claude Code |

Each running VM has a run directory in `vms/`, next to the daemon's socket unless
`$FEND_DAEMON_STATE_DIR` says otherwise. It has the token disk, logs and
`egress.jsonl`.

## Dependencies

- Rust, on the host and in `fendd`: `serde`, `serde_json` and `libc`. There are no
  other direct dependencies, not even for tests.
- Swift: none.

HTTP, TOML, SHA-256, base64 and the command line are small implementations in this
repository, limited to what fend needs. Downloads and requests to OSV.dev use the
host's `curl`. A tool that protects from supply chain attacks should not have a
large supply chain of its own.

## Tests

| Tests | What they cover |
| --- | --- |
| `cargo test --locked` | Host code, with fake VMs for the daemon and pool |
| `cargo test --locked` in `fendd` | Guest agent |
| `swift test --package-path macos/fend-vz-helper` | macOS helper |
| `crates/fend-core/tests/real_vm.rs` | Real VMs, attacked from the inside |

The last one only runs with `FEND_REAL_VM_TESTS=1`. CI runs it on Linux with KVM,
and boots a stock Alpine image to show that `fendd` does not depend on the root
filesystem. It does not run VMs on macOS. [CONTRIBUTING.md](./CONTRIBUTING.md) has
the commands.
