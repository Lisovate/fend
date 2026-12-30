![CI](https://github.com/Lisovate/fend/actions/workflows/ci.yml/badge.svg) [![npm](https://img.shields.io/npm/v/@fendsh/cli/alpha?label=npm)](https://www.npmjs.com/package/@fendsh/cli) [![downloads](https://img.shields.io/npm/dm/@fendsh/cli?label=downloads%2Fmonth)](https://www.npmjs.com/package/@fendsh/cli) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg) ![Platforms: macOS arm64, Linux x86_64](https://img.shields.io/badge/platform-macOS%20arm64%20%7C%20Linux%20x86__64-111827) ![Status: alpha](https://img.shields.io/badge/status-alpha-f59e0b)

# fend

**Fend off risky dependencies.** Fend runs `npm install`, dev servers, tests and
coding agents in a small virtual machine that sees your project and nothing else
of your computer.

```bash
fend --preset npm npm install           # install in a VM that can only reach the npm registry
fend --forward-port 3000 npm run dev    # dev server in the VM, reachable on localhost:3000
fend --network off npm test             # no network at all
fend audit                              # check the lockfile against OSV.dev
```

> **Status: alpha.** This README describes the code in this repository.
> `0.1.0-alpha.2`, the version on npm, is older: it is for macOS only and has
> another command line, without most of what follows. Until the next release,
> [build from source](#build-from-source) to get what is described here.

## Why

Any package can run code on your computer when you install it, with everything
your account may do: read `~/.ssh` and `~/.aws`, collect `.env` files, leave a
process running. Advisory databases only know about attacks that somebody has
already found.

Fend assumes that the code is hostile and keeps it away from your computer. You
edit your project as usual. What runs, runs in a VM with a kernel of its own, and
that VM has:

- **Your project directory**, and no other directory with your files in it.
- **No network card.** The only way out is a proxy on the host, which allows no
  host until you say so.
- **No secrets.** Your environment variables are not passed on, except for
  harmless ones such as `TERM` and `LANG`. Files in the project are visible,
  though, and that includes its `.env` files.

[SECURITY.md](./SECURITY.md) says what this protects against and what it does
not.

## Requirements

| | macOS | Linux |
|---|---|---|
| Hardware | Apple silicon | x86_64 with KVM |
| System | macOS 14 or newer | `/dev/kvm` and `/dev/vhost-vsock` accessible to your user |
| Hypervisor | Virtualization.framework, part of macOS | QEMU |
| File sharing | Part of macOS | `virtiofsd`, plus `unshare` and subordinate IDs to run it without root |
| Other | | `passt`, only for `--network direct` |

You do not need Docker. The guest kernel and root filesystem come as a prebuilt
bundle from GitHub Releases, whose SHA-256 is compiled into `fend`. Node.js, Bun
and Claude Code for the VM are downloaded separately and checked as well. On
Linux nothing of this needs root; if your distribution's `virtiofsd` is too old
to run that way (Ubuntu 24.04's is), point `FEND_VIRTIOFSD` to a newer one.

`fend doctor` checks all of this.

## Quickstart

```bash
npm install -g @fendsh/cli    # needs Node.js 18 or newer; see the status note above

fend --version          # 0.1.0-alpha.2
fend doctor             # what is missing on this computer
fend setup              # download the runtime now, instead of with the first command
```

npm packages for Linux are paused. Releases have a tarball with the Linux
binaries instead.

Then put `fend` in front of a command:

```bash
cd my-project
fend --preset npm npm install
fend npm test
fend node scripts/seed.js
fend shell                    # a shell in the VM
```

The project is at `/workspace` in the VM. The first command boots the VM, and
later ones reuse it until it has been idle for 30 minutes. `fend status` lists
the running VMs, `fend log` shows which hosts they have tried to reach, and
`fend stop` stops the one of this project.

Options for `fend` go before the command: `fend --network off npm test`.
`fend help <command>` lists them all.

## Network

| `--network` | The VM can reach |
|---|---|
| `proxy` (default) | Allowed hosts, through the proxy on the host |
| `off` | Nothing |
| `direct` | Everything, over NAT. No host rules apply |

In `proxy` mode **nothing is allowed by default**. Allow hosts by name, or with
presets for common registries:

```bash
fend --preset npm --allow-host api.example.com npm install
fend --preset pypi --allow-host '*.example.org' --deny-host ads.example.org make
fend policy --list-presets
```

The presets are `npm`, `bun`, `pypi`, `cargo`, `go`, `github`, `claude`, `codex`,
`opencode`, and `offline`, which turns the network off.

A rule without a port stands for port 443. `*.example.org` covers subdomains, but
not `example.org` itself, and denied hosts win over allowed ones. The proxy also
refuses hosts that resolve to private, loopback, link-local and cloud metadata
addresses, even if their names are allowed.

If you have a filtering proxy of your own, `--egress-proxy-sock <path>` hands the
connections to its Unix socket, and it decides about them instead of the rules
above. `--ca-cert <file>` makes tools in the VM trust its certificate.

### Policy files

Settings that you do not want to repeat go into a file:

| File | Written by | Can |
|---|---|---|
| `/etc/fend/policy.toml` | Your organisation | Set defaults and limits |
| `~/.config/fend/policy.toml` | You | Set defaults and limits |
| `.fend.toml` in the project | The project | Ask for settings within these limits |

```toml
# ~/.config/fend/policy.toml
[egress]
presets = ["npm"]                    # now `fend npm install` works as it is
deny_hosts = ["telemetry.example.com"]

[resources]
memory_mib = 4096
max_memory_mib = 8192                # no project and no option can go above this
```

```toml
# .fend.toml
[runtime]
node = "22.12.0"

[egress]
allow_hosts = ["api.example.com"]

[resources]
cpus = 4
```

A `.fend.toml` can come from anybody whose repository you clone. If it asks for
hosts or presets, commands fail until you have looked at it and run
`fend policy approve`. The approval is for exactly this content: fend stores the
file's SHA-256, and you have to approve it again after any change.
`--trust-project-policy` accepts it for one command.

`fend policy` prints the policy that results from all of this. The daemon checks
the limits of the first two files once more, for every request.

## Where files go

| `--storage` | The project in the VM | Limit |
|---|---|---|
| `direct-rw` (default) | Shared, so changes are immediate in both directions | None: the VM can fill your disk |
| `staged` | Readable. Changes stay in the VM until you apply them | `--disk-mb`, 4096 by default |
| `persistent-disk` | Not visible. `/workspace` is a disk that is kept between VMs | `--disk-mb`, fixed when it is created |

```bash
fend --storage staged node codemod.js
fend diff                     # what did it change?
fend apply                    # copy the changes to the project
```

Staged changes are gone when their VM stops, so apply the ones you want to keep.

In no mode can the VM change the `.git` and `.fend.toml` at the top of your
project. If it creates one because there was none, `direct-rw` moves it to
`~/.fend/quarantine`, and `fend apply` refuses to copy it: with a `.git` of its
own making, the VM could otherwise run code on your computer the next time you use
Git. Other files that your tools obey, such as `package.json` scripts, are
[not protected](./SECURITY.md#what-fend-does-not-protect-against).

### Other directories

```bash
fend --ro-share docs=/srv/docs ls /mnt/fend-ro/docs
```

`--ro-share <tag>=<path>` shares another directory, read-only.

## Ports

`--forward-port 3000` makes port 3000 of the VM available on `localhost:3000`,
and `--forward-port 3000:8080` on `localhost:8080`. `--forward-ports` forwards
each port that something in the VM starts to listen on.

## Any language

By default, the VM has Ubuntu 24.04, with Node.js, npm and Bun. For anything else,
bring your own root filesystem. This makes one from a container image, which does
need Docker or Podman:

```bash
./scripts/oci-to-rootfs.sh python:3.13-slim python.img
fend --rootfs python.img python3 --version
```

Fend never changes the image. Its guest agent (`fendd`) and kernel modules live
in the initrd, so the image needs no fend-specific files (install `iproute2` for
proxy networking and `e2fsprogs`/`mkfs.ext4` if using `--storage staged` or
`persistent-disk`).

## Audit

`fend audit` looks up the packages in a lockfile at [OSV.dev](https://osv.dev/).
It reads `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`
and `bun.lock`:

```bash
fend audit                        # exits with 1 for "high" or worse
fend audit --threshold critical
fend audit --json
```

`fend npm install` does it on its own. It downloads the packages without running
their scripts, checks what was installed, and only then lets the scripts run. If
the check fails or cannot be completed, they do not run.

This is for npm only. Fend refuses to install with pnpm, Yarn or Bun, globally, or
to a `staged` or `persistent-disk` project unless you pass `--no-audit`. It does
not audit other package managers such as pip or Cargo, nor what you install in
`fend shell`. These run in the VM like any other command.

## Claude Code

```bash
fend claude
fend claude --preset npm -- --model opus
```

This runs Claude Code in a VM of its own, which can reach Anthropic's hosts and
what else you allow. It is given `$CLAUDE_CODE_OAUTH_TOKEN` or
`$ANTHROPIC_API_KEY`, or else your login from the macOS keychain. Code in that VM
can read this token.

## How it works

`fend` asks `fend-daemon`, which it starts when needed, for a VM. The daemon runs
it with QEMU/KVM on Linux, and on macOS with `fend-vz-helper`, a small Swift
program around Virtualization.framework. `fendd` is the first process in the VM.
It talks to the host over vsock and starts your commands as an unprivileged user.

The host side and `fendd` are written in Rust, with three direct dependencies
from crates.io: `serde`, `serde_json` and `libc`. The Swift helper has none. Other
programs can use the daemon as well, over a Unix socket.
[ARCHITECTURE.md](./ARCHITECTURE.md) has the details.

## Build from source

On macOS you need Xcode 15 or newer and Rust, on Linux only Rust:

```bash
FEND_AD_HOC=1 ./scripts/build-binary.sh       # macOS
cargo build -p fend-cli -p fend-daemon        # Linux
```

Such a build does not download a runtime, because its checksums are only known for
releases. [CONTRIBUTING.md](./CONTRIBUTING.md) explains how to build one, which
does take Docker, and how to run the tests.

## More

- [Roadmap](./docs/ROADMAP.md)
- [Security policy and threat model](./SECURITY.md). Please report
  vulnerabilities privately.
- [Contributing](./CONTRIBUTING.md) and [code of conduct](./CODE_OF_CONDUCT.md)
- [Release process](./docs/RELEASING.md)

## License

MIT. See [LICENSE](./LICENSE).

## Acknowledgements

- [Virtualization.framework](https://developer.apple.com/documentation/virtualization),
  [QEMU](https://www.qemu.org/) and KVM run the VMs
- [virtiofs](https://virtio-fs.gitlab.io/) shares the files
- [OSV.dev](https://osv.dev/) is the database behind `fend audit`
- [Apple Containerization](https://github.com/apple/containerization) and
  [OrbStack](https://orbstack.dev/) showed that a VM per workload is practical
