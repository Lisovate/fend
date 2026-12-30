# Contributing

Thanks for taking a look at Fend.

Fend is still alpha. The high-level architecture in
[ARCHITECTURE.md](./ARCHITECTURE.md) is real, but some parts are still being
explored. If you want to make a large architectural change, open an issue first
so we can discuss the direction before you spend time building it.

## Prerequisites

- macOS 14+ on Apple Silicon for the primary host path
- Xcode 15+ for `fend-vz-helper`, the small Swift program that runs VMs with
  Virtualization.framework
- Rust stable, for the CLI, the daemon and the guest agent
- Rust target: `aarch64-unknown-linux-musl` on macOS,
  `x86_64-unknown-linux-musl` on Linux
- Docker — **contributors only**, for building the guest runtime locally.
  End users never need Docker; they get a prebuilt runtime bundle from
  GitHub Releases.

Install the Rust target with:

```bash
rustup target add aarch64-unknown-linux-musl   # macOS
rustup target add x86_64-unknown-linux-musl    # Linux
```

## Building the guest runtime locally

The release pipeline publishes a `fend-runtime-<target>-v<VERSION>.tar.xz`
asset to GitHub Releases for every tag and target (`darwin-arm64` and
`linux-x86_64`), and the released `fend` auto-fetches + SHA-verifies the one
for its platform on first run. When you're working from a source tree the
baked SHA is the empty-string `dev` placeholder, so the prebuilt path is
intentionally disabled.

To get a runtime in your dev checkout, build `fendd` (see
[Building](#building)) and then the runtime. This downloads the Ubuntu cloud
kernel, builds the initrd, and builds the root filesystem with Docker:

```bash
export FEND_RUNTIME_DIR="$HOME/.fend/runtime/dev"
./scripts/prepare-linux-runtime.sh    # Linux
./scripts/prepare-macos-runtime.sh    # macOS
```

`fend` uses that runtime as long as `FEND_RUNTIME_DIR` is set.

The initrd contains `fendd` and the kernel modules, so the root filesystem
can be any Linux image. `scripts/oci-to-rootfs.sh` makes one from a container
image:

```bash
./scripts/oci-to-rootfs.sh python:3.13-slim python.img
fend --rootfs python.img python3 --version
```

The runtime must come from the same source tree as the host code: `fendd`
and the host authenticate each other with a per-boot token, and a runtime
built before that change will not boot.

`fend doctor` reports "developer (.git at …)" or "developer
(FEND_DEV=1)" in the contributor-tools section when it detects either
of these, and softens Docker/Rust warnings accordingly.

The files in `crates/fend-core/src/runtime_bundle/` must stay committed as
`dev` placeholders. `release.yml` generates the real one for each target with
`scripts/write-runtime-manifest.sh`, and `scripts/check-versions.sh` fails if
a generated copy is committed. If you change its items, update the
generator too; CI builds the workspace against both.

## Building

On macOS, build `fend`, `fend-daemon` and `fend-vz-helper`, and stage them
ad-hoc signed in `packages/cli-darwin-arm64/bin/`:

```bash
FEND_AD_HOC=1 ./scripts/build-binary.sh
node bin/fend.js --version
```

macOS only lets a program start VMs if it is signed with the virtualization
entitlement. Only `fend-vz-helper` needs it. `fend` finds the helper next to
itself, or wherever `FEND_VZ_HELPER` points, so you can also run a plain
`cargo build` against the staged helper.

On Linux:

```bash
cargo build -p fend-cli -p fend-daemon
```

Rust guest agent:

```bash
cd fendd && cargo build --release --target aarch64-unknown-linux-musl
```

## Running tests

Host workspace (`fend`, `fend-daemon`, `fend-core`, `fend-audit`):

```bash
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

Real VMs, which the command above skips. This needs a guest runtime in
`FEND_RUNTIME_DIR` and, on macOS, a signed helper in `FEND_VZ_HELPER`:

```bash
FEND_REAL_VM_TESTS=1 cargo test --locked -p fend-core --test real_vm -- \
  --test-threads=1 --nocapture
```

macOS VM helper:

```bash
swift test --package-path macos/fend-vz-helper
```

Rust guest agent:

```bash
cd fendd && cargo test
```

## Branch and PR conventions

- Create feature branches from `main`
- Use conventional commits such as `feat:`, `fix:`, `docs:`, `chore:`, `ci:`
- Signed commits are required
- Open one focused pull request per change set
- PRs are squash-merged into `main`

## What makes a good PR

- Small and focused on one problem
- Includes tests or explains why tests are not practical
- Updates docs when behavior, setup, or user-facing output changes
- Updates [ARCHITECTURE.md](./ARCHITECTURE.md) if the architecture or VM model
  changed in a meaningful way
- Calls out follow-up work instead of trying to hide unfinished edges

## Before you open a PR

- Rebase onto current `main`
- Run the relevant local test commands
- Check that new files and scripts use concise, clear naming
- Redact any logs or examples that contain local paths, tokens, or secrets
