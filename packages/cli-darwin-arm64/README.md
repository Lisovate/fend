# @fendsh/cli-darwin-arm64

Native `fend` binaries for macOS Apple Silicon. Installed automatically as an optional dependency of [`@fendsh/cli`](https://www.npmjs.com/package/@fendsh/cli) — you should not depend on this package directly.

This package contains:

- `fend`, the CLI
- `fend-daemon`, which keeps VMs warm between commands
- `fend-vz-helper`, which runs a VM with Apple's Virtualization.framework

The source tree intentionally tracks only this package metadata. The native
binaries under `bin/` are staged by `scripts/build-binary.sh` during release
packaging and are not committed to git.

See https://github.com/Lisovate/fend for the source and docs.
