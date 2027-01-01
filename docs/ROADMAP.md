# Roadmap

Fend is in alpha. The version on npm, `0.1.0-alpha.2`, has the old architecture and
is for macOS only. The code in this repository has been rebuilt since then, in four
steps, and will be released as v0.1.0.

## Done

### Step 1: containment

- Fixes for the most serious security problems in the guest agent, both host
  implementations and CI
- A token for each boot, which every connection to the guest agent needs
- Runtime bundles that are checked against built-in SHA-256 hashes

### Step 2: one core

- One Rust workspace for Linux and macOS, instead of a Swift and a Rust
  implementation
- A small Swift helper without dependencies for Virtualization.framework
- One daemon protocol, version 3, for `fend` and other clients
- Three direct Rust dependencies: `serde`, `serde_json` and `libc`

### Step 3: network and policies

- No network card by default. The only way out is a proxy on the host
- Policies of the organisation and the user as limits, which the daemon enforces
- Approval of a project's network requests, tied to the content of `.fend.toml`

### Step 4: storage, runtimes and release

- Storage modes `direct-rw` with quarantine, `persistent-disk` and `staged`, with
  `fend diff` and `fend apply`
- `fendd` starts from the initrd, so any Linux image can be the root filesystem
  (`--rootfs`)
- Runtime bundles for Linux and macOS from the same scripts
- Tests that attack real VMs from the inside, in CI on Linux
- A release workflow that signs and notarizes the macOS binaries
- New documentation

## Next: v0.1.0

- Test signing and notarization with a dry run of the release workflow
- Run the real VM tests on Apple Silicon by hand, since CI only runs them on Linux
- Use fend on real projects for a while, on both platforms
- Publish for macOS on Apple Silicon to npm, and for Linux x86_64 on GitHub

[RELEASING.md](./RELEASING.md) has the release process.

## After that

### Veltic hostd integration

Let Veltic's hostd run its workloads in fend's VMs. The daemon already accepts
other clients on its socket and applies the policies to them. What else is needed
is still open.

### Linux on npm

Publishing the Linux package to npm is paused. Until it resumes, the binaries are
only on GitHub.

### Audits for more package managers

The audit before install scripts only covers npm. pnpm, Yarn and Bun are refused
unless you pass `--no-audit`.

### More platforms

- **macOS on Intel**: depends on demand. It needs another runtime bundle
- **Linux on arm64**: the same, and QEMU needs another machine type
- **Windows**: look into WSL2 first. A native hypervisor backend is not planned
  until that has shown what is needed

## Ideas

- AI-assisted review of packages
- A macOS app with a dashboard and a vault for secrets
- Integration with editors

## About this list

These are directions and not promises. Feedback on the alpha decides what comes
first, above all on platforms and on work with real projects.
