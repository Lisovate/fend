# Security Policy

Fend is a security tool. If you believe you have found a vulnerability, please
report it privately first so we can investigate and coordinate a fix.

- [Reporting a vulnerability](#reporting-a-vulnerability)
- [Threat model](#threat-model)
- [How the isolation works](#how-the-isolation-works)
- [What fend does not protect against](#what-fend-does-not-protect-against)
- [Testing the isolation](#testing-the-isolation)

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.1.x | ✅ |

The rest of this document describes the code in this repository.
`0.1.0-alpha.2` and older releases have another architecture, without most of
these protections.

## Reporting a Vulnerability

Preferred channel:

- Open a private report through [GitHub Security Advisories](https://github.com/Lisovate/fend/security/advisories/new).

Fallback channel:

- Email `security@fend.sh`

Please include:

- A clear description of the issue and why it matters
- Reproduction steps or a proof of concept
- The affected version or commit
- Any suggested mitigations, if you have them

We will aim to:

- Acknowledge and triage new reports within 7 days
- Provide a fix or mitigation plan within 30 days for confirmed issues

### Scope

In scope:

- The host programs in `crates/`: the CLI, the daemon, the egress proxy, policies,
  storage and the audit
- The guest agent in `fendd/`
- The macOS VM helper in `macos/fend-vz-helper/`
- The runtime bundles, and the scripts in `scripts/` that build them
- The npm packages and the release workflow

Out of scope:

- Vulnerabilities that only exist in third-party dependencies and not in Fend's
  own integration or update process
- The host operating system, hypervisor implementation, or firmware
- A user's own project code, dependencies, install scripts, or dev server logic
  running inside the VM
- What is listed under
  [What fend does not protect against](#what-fend-does-not-protect-against),
  though ideas for improving it are welcome

If you are not sure whether something is in scope, send it anyway. We would
rather sort that out privately than have a security issue disclosed in public
before a mitigation exists.

## Threat model

Fend assumes that **everything in the VM is hostile**: packages and their install
scripts, dev servers, tests, coding agents, and also the guest's kernel and
fend's own agent there, once an attacker has taken them over. A project's
`.fend.toml` is not trusted either, since it comes with the repository.

Fend trusts the host's kernel and hypervisor, the user who runs it, processes of
the same user on the host, the policy files of the user and the organisation, and
the releases of this repository.

What it is meant to protect:

- Files on the host outside of the project, such as `~/.ssh` and `~/.aws`
- The host's environment variables, keychain, processes and local services
- The local network and cloud metadata services
- The project's Git configuration and hooks, and fend's own policies
- Internet hosts that the policy does not allow

## How the isolation works

### The VM

Commands run under a Linux kernel of their own, in a VM of KVM with QEMU on Linux,
or of Virtualization.framework on macOS. To get to the host, an attacker needs a
vulnerability in the hypervisor, in the file sharing, or in one of the host
programs that talk to the VM. An exploit for the guest's kernel is not enough.

A VM belongs to one project. `--isolated` gives a command a VM and a package cache
of its own, which are thrown away afterwards. `fend claude` always does that.

On Linux, QEMU and `virtiofsd` run as your user. Without root, each `virtiofsd` is
confined to its directory with a user namespace and `chroot`. QEMU is not confined
any further.

### In the guest

The agent, `fendd`, is part of the initrd, so a custom root filesystem cannot
replace it. For each command, it:

- switches to the owner of the project directory, or to user 1000 if that would be
  root. Commands never run as root
- clears the capabilities and supplementary groups, and sets `NoNewPrivs`, so
  that setuid programs do not help
- puts it into a cgroup with limits for processes and memory, where the guest's
  kernel supports that

The host attaches a small disk with a random token to every VM. `fendd` reads it
and removes the device node before any command can run, and refuses to start
without it. Every connection to `fendd` needs this token, so commands in the VM
cannot give it orders. `fendd` itself is at `/run/fend/fendd`, in a directory that
only root can enter, and has mode 0700.

### Network

With `--network proxy`, which is the default, and `off`, **the VM has no network
card**. There is no route to the internet, the local network or the host that a
firewall would have to block. The only way out is a proxy on the host, which the
guest reaches over vsock and which does not exist with `off`. The proxy:

- allows no host by default. Hosts have to be allowed by name, with a preset, a
  policy file or an option
- looks up the name itself, checks every address it gets, and connects to an
  address that it has checked. An answer cannot change in between (DNS rebinding),
  and a single forbidden address is enough to refuse the connection
- refuses private, carrier-grade NAT, loopback, link-local, multicast and
  reserved addresses, and cloud metadata services. IPv6 is no way around this:
  mapped and NAT64 addresses are judged by the IPv4 address in them, and 6to4 and
  Teredo are refused
- never connects to loopback and metadata addresses, not even with
  `allow_private_ips`. That setting is only for private and carrier-grade NAT
  ranges
- refuses IP addresses in place of names, and HTTP without TLS, by default
- logs its decisions to `egress.jsonl`. `fend log` shows the latest

`--network direct` gives the VM an ordinary NAT connection, and none of this
applies. `--egress-proxy-sock` leaves all decisions to your own proxy. A project
can ask for neither. If a policy file of the user or the organisation restricts
hosts, `direct` is reduced to `proxy`, and a proxy of your own is refused.

### Policies

| Layer | File | Role |
| --- | --- | --- |
| Organisation | `/etc/fend/policy.toml` | Limits and defaults |
| User | `~/.config/fend/policy.toml` | Limits and defaults |
| Project | `.fend.toml` | A request |
| Command line | | A request |

Requests are reduced to the limits. The daemon reads the first two files again
for every request and applies the limits itself, so another program that uses the
daemon is bound by them, too. Denied hosts always win. Typos and unknown settings
in these files are errors, so they cannot silently switch off a limit.

A project that asks for network access needs your approval, with
`fend policy approve`. The approval is stored outside of the project, for the
SHA-256 of its `.fend.toml`. If the file changes, commands fail until you approve
it again.

These limits bind fend, not the user: whoever can run fend can also run commands
without it. `/etc/fend/policy.toml` should therefore only be writable by root.

### Files

The VM sees the project, its own package cache and a read-only directory with
Node.js, Bun and Claude Code, plus directories that you share with `--ro-share`.
These are read-only.

Git runs commands from its configuration, and fend obeys `.fend.toml`. Changing
them would be a way out of the VM, so:

- **Existing ones** at the top of the project are mounted read-only.
- **With `direct-rw`**, if the VM creates one that did not exist, fend moves it to
  `~/.fend/quarantine` and warns you. It checks after each command and when a VM
  stops, so there is a time window in which the file is there.
- **With `staged`**, the project is read-only and all changes stay on a disk of
  the VM. `fend diff` shows them and `fend apply` copies them. The host never
  mounts this disk, since a crafted file system can attack a kernel. It gets the
  changes from `fendd`, and does not trust them:
  - `.git` and `.fend.toml` are blocked at any depth, whatever their case, and so
    are symlinks to them
  - Symlinks that are absolute or lead out of the project are blocked
  - Existing symlinks are never followed. Each directory is opened with
    `O_NOFOLLOW`, relative to the one above
  - Setuid, setgid and sticky bits are removed
  - The number of files and their total size are limited
- **With `persistent-disk`**, the VM does not see the project at all. The host
  never mounts this disk either.

### Resources

| | Limit |
| --- | --- |
| Memory and CPUs | Fixed for each VM, within `max_memory_mib` and `max_cpus` |
| Number of VMs | `max_vms` |
| Disk, `staged` and `persistent-disk` | Hard limit, `--disk-mb`, within `max_disk_mib` |
| Disk, `direct-rw` | **None.** The VM can fill the file system of the project |
| Package cache | **None.** The same applies |
| Console and helper logs | 4 MiB each |
| `egress.jsonl` | 16 MiB |

To rule out `direct-rw`, set `allowed_storage_modes` in a policy file.

### On the host

- The daemon's socket has mode 0600 and is in a directory that only you can enter.
  The daemon and its clients also check that the other side has the same user ID.
- Runtime bundles are checked against SHA-256 hashes that are compiled into
  `fend`. Node.js, Bun and Claude Code are checked against published checksums.
- The host side and `fendd` have three direct dependencies from crates.io:
  `serde`, `serde_json` and `libc`. The macOS helper has none.
- Of the macOS programs, only `fend-vz-helper` has an entitlement, the one for
  virtualization.

### Install audit

`fend npm install` first downloads the packages without running their scripts,
then looks them up at OSV.dev, and runs the scripts only if the result is below
the threshold. If the audit cannot be completed, for instance because OSV.dev
cannot be reached, the scripts do not run.

This finds known vulnerabilities and known malicious packages. It is an addition
to the VM and no replacement for it.

## What fend does not protect against

- **Changes to your project.** With `direct-rw`, a package can change your source
  code, `package.json` scripts, `Makefile`, `.envrc`, editor settings or
  `node_modules`. If you, your editor or another tool then run them outside of
  fend, they run on the host. Only `.git` and `.fend.toml` at the top of the
  project are protected. Those in subdirectories, such as the `.git` of a
  submodule, are not. Use `staged` and read the diff, or review changes with Git.
- **Secrets in the project.** The VM can read its `.env` files, and whatever you
  pass in with `--env-file`. `fend claude` passes on the Claude token.
- **Leaks through allowed hosts.** For HTTPS, the proxy sees the name of the host
  and not the content. Data can be sent to any allowed host that accepts it. For
  instance, somebody with an account of their own can upload to a package registry
  or to GitHub. The proxy also does not notice if a client asks for another site
  behind the same address (domain fronting). To inspect content, use a proxy of
  your own with `--egress-proxy-sock` and `--ca-cert`.
- **Other commands in the same VM.** Commands of one project share a VM, a user and
  a package cache. A malicious package can interfere with later commands until the
  VM is stopped, and can leave something in the cache. Use `--isolated` to
  separate them, and `fend destroy` to empty the cache.
- **Open ports.** `--forward-port` and `--forward-ports` let the VM serve pages on
  your `localhost`.
- **Vulnerabilities of the hypervisor**, `virtiofsd` or the host's kernel, and side
  channels of the CPU. Keep them up to date.
- **Malicious processes of the same user on the host.** They can do everything
  that fend can.

## Testing the isolation

Unit tests cover the parts. `crates/fend-core/tests/real_vm.rs` boots VMs and
attacks them from the inside. It checks, among other things, that:

- there is no network card and no route, and the proxy does not lead to the host,
  to private addresses or to metadata services
- commands have no root, no capabilities and no access to the token's disk
- existing `.git` and `.fend.toml` cannot be changed or moved, and planted ones
  are quarantined
- disks do not grow beyond their limit, and a flood of output does not fill the
  logs
- harmful staged changes are blocked, and `--ro-share` directories cannot be
  written to
- isolated VMs have their own cache, and nothing is left if the daemon is killed

To run it on Linux, as a regular user with access to `/dev/kvm` and
`/dev/vhost-vsock`, and with Docker to build the runtime:

```bash
(cd fendd && cargo build --release --locked --target x86_64-unknown-linux-musl)
export FEND_RUNTIME_DIR="$HOME/.fend/runtime/dev"
./scripts/prepare-linux-runtime.sh
FEND_REAL_VM_TESTS=1 cargo test --locked -p fend-core --test real_vm -- \
  --test-threads=1 --nocapture
```

Without `FEND_REAL_VM_TESTS=1`, these tests do nothing and pass.
[CONTRIBUTING.md](./CONTRIBUTING.md#running-tests) says what is different on
macOS. CI runs them on Linux with KVM for every pull request. It does not run them
on macOS, where it only has unit tests and the build of the helper.
