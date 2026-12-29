# Releasing Fend

Pushing an annotated `v*` tag triggers `.github/workflows/release.yml`,
which runs these jobs in order:

1. `check-version` stops the release if the tag doesn't match
   `package.json` or any version source has drifted.
2. `build-runtime-darwin-arm64` builds the macOS guest runtime bundle
   (kernel + initrd + ext4 rootfs image) on an `ubuntu-24.04-arm` runner.
   Build provenance is attested via `actions/attest-build-provenance`, so
   anyone can check the bundle with `gh attestation verify`.
3. `build-linux-x64` builds the Linux x64 musl binaries, and
   `build-darwin-arm64` the signed + notarized macOS arm64 ones. Both first
   write the bundle's URL and SHA256 into a generated `runtime_manifest.rs`,
   so `fend` knows which bundle to download on first run and how to verify
   it. On macOS only `fend-vz-helper` is signed with the virtualization
   entitlement.
4. `github-release` creates the GitHub release with these assets:
   - `fend-runtime-darwin-arm64-v<version>.tar.xz`, its `.sha256`, and
     `manifest.json`
   - `fend-darwin-arm64-v<version>.tar.gz` (`fend`, `fend-daemon`,
     `fend-vz-helper`)
   - `fend-linux-x64-v<version>.tar.gz` (`fend`, `fend-daemon`, `fendd`)
   - `SHA256SUMS` for the two binary archives
5. `publish-npm` downloads the bundle from its public URL, checks its
   SHA256, then publishes `@fendsh/cli-darwin-arm64` and `@fendsh/cli` with
   Sigstore provenance.

**The GitHub release must exist before the npm publish.** The macOS binary
fetches the runtime bundle from the release on first run, so publishing to
npm first would give early installers a 404.

**Linux npm publishing is paused** until a Linux runtime bundle ships:
`@fendsh/cli-linux-x64` does not work without one. npm skips the missing
optional dependency when it installs `@fendsh/cli`.

The manual flow below the fold is the fallback when CI auth is
unavailable or the workflow is mid-fix.

## Release tag format

Use annotated tags in the form:

```bash
v0.1.0-alpha.1
v0.1.0-alpha.2
v0.2.0-beta.1
v1.0.0
```

The workflow assigns the npm dist-tag from the suffix:

| Tag                                          | npm dist-tag |
|----------------------------------------------|--------------|
| Prerelease (`-alpha.1`, `-beta.1`, `-rc.1`)  | `next`       |
| Stable (no suffix)                           | `latest`     |

`npm publish --tag` sets the dist-tag. The workflow never runs
`npm dist-tag`, which a trusted publisher may not do by default.

This means a prerelease does not move `latest`, so
`npm install -g @fendsh/cli` keeps installing whatever `latest` points at.
Prerelease users need `npm install -g @fendsh/cli@next`. To point `latest`
at a prerelease, run this from a maintainer's npm login once the workflow
has finished:

```bash
npm dist-tag add @fendsh/cli-darwin-arm64@<version>    latest
npm dist-tag add @fendsh/cli@<version>                 latest
```

## Required GitHub secrets (one-time setup)

The workflow can't sign or notarize without these. Set them under
`Settings → Secrets → Actions`:

| Secret                                 | Source                                                                              |
|----------------------------------------|-------------------------------------------------------------------------------------|
| `APPLE_DEVELOPER_ID_CERT_P12_BASE64`   | `Keychain Access → right-click Developer ID Application cert → Export → .p12`, then `base64 -i cert.p12` |
| `APPLE_DEVELOPER_ID_CERT_P12_PASSWORD` | Password used during the P12 export                                                 |
| `APPLE_ID`                             | The Apple ID associated with the Developer ID cert                                  |
| `APPLE_TEAM_ID`                        | `487XSFNFDS`                                                                        |
| `APPLE_APP_SPECIFIC_PASSWORD`          | `appleid.apple.com → Sign-In and Security → App-Specific Passwords`                 |

## npm Trusted Publishing (one-time setup)

npm auth uses **Trusted Publishing** (OIDC), so there is no `NPM_TOKEN`
secret. The workflow exchanges GitHub's id-token for a short-lived publish
credential at runtime, leaving nothing to rotate or leak.

Set this up once per package on npmjs.com, under the package's
`Settings → Trusted Publisher`:

- **Publisher**    GitHub Actions
- **Organization** `Lisovate`
- **Repository**   `fend`
- **Workflow**     `release.yml`
- **Environment**  *(blank)*

`@fendsh/cli` and `@fendsh/cli-darwin-arm64` need it now. Add
`@fendsh/cli-linux-x64` when its publishing resumes. Allow only
`npm publish`.

## Before tagging

- Make sure the release branch is merged to `main`
- Confirm the working tree is clean
- Run the release-facing checks:

```bash
./scripts/check-versions.sh                # every version source matches root package.json
bash scripts/test-write-runtime-manifest.sh
cargo test --locked
cargo test --locked --manifest-path fendd/Cargo.toml
swift test --package-path macos/fend-vz-helper   # macOS only
```

- On Linux you can stage a real npm payload locally:

```bash
./scripts/pack-npm.sh --platform linux-x64
./scripts/test-linux-npm-package.sh
```

  On macOS use the Docker variant — `scripts/build-linux-binary.sh`
  refuses to run on non-Linux hosts:

```bash
./scripts/build-linux-binary-docker.sh
```

- Review [CHANGELOG.md](../CHANGELOG.md) and move the release notes from
  `Unreleased` into the new version section if needed
- Confirm the README status text still matches reality

## Bumping the version

Every release touches at least these files. `check-versions.sh` is the
guard — it fails the PR if any drift:

- `package.json` (`version` and both `optionalDependencies` pins)
- `package-lock.json` (same fields)
- `packages/cli-darwin-arm64/package.json`
- `packages/cli-linux-x64/package.json`
- `crates/fend-core/Cargo.toml`, `crates/fend-audit/Cargo.toml`,
  `crates/fend-daemon/Cargo.toml` and `crates/fend-cli/Cargo.toml` (and
  `Cargo.lock` regenerates via `cargo check`)
- `README.md` (the `fend --version` sample comment)

Leave `crates/fend-core/src/runtime_manifest.rs` alone. It stays at
the `dev` placeholder, and the workflow generates the real one.

## Changing the runtime bundle format

`schema_version` in `scripts/build-runtime-bundle.sh` and `SCHEMA_VERSION` in
`scripts/write-runtime-manifest.sh` must match. `fend` refuses a bundle with
a newer schema than its own. Bump both when an older `fend` could not use
the new bundle:

| Schema | Change                                                         |
|--------|----------------------------------------------------------------|
| 1      | First bundle format                                            |
| 2      | `fendd` requires the per-boot auth disk (`auth.img`)           |

## Drafting release notes

- Start from the matching version entry in [CHANGELOG.md](../CHANGELOG.md)
- Keep the public notes concise:
  - what platforms are supported
  - what the headline features are
  - what remains explicitly alpha / not yet supported
- Link to the security policy and architecture docs where useful
- `release.yml` calls `gh release create --generate-notes` so the PR list
  since the previous tag is appended automatically — you only need to
  edit it if you want to lead with a narrative

## Manual fallback (workflow down)

If `release.yml` is broken or the secrets are not yet set, publish from a
clean checkout of the tag. Keep the same order as the workflow.

1. On an arm64 Ubuntu 24.04 machine with Docker, build the runtime bundle
   and copy `out/` to the Mac:

```bash
(cd fendd && cargo build --release --locked --target aarch64-unknown-linux-musl --bin fendd)
bash scripts/build-runtime-bundle.sh --version <version> --output-dir out
```

2. On Apple Silicon, bake the bundle's SHA256 into the binaries, build them,
   then restore the placeholder:

```bash
BUNDLE=fend-runtime-darwin-arm64-v<version>.tar.xz
bash scripts/write-runtime-manifest.sh \
    --version <version> \
    --bundle "$BUNDLE" \
    --sha256 "$(awk '{print $1}' "out/$BUNDLE.sha256")" \
    --output crates/fend-core/src/runtime_manifest.rs
./scripts/build-binary.sh                  # signed + notarized macOS arm64
git checkout -- crates/fend-core/src/runtime_manifest.rs
```

   Skipping the manifest step produces a `dev` binary that refuses to
   download a runtime.

3. Create the GitHub release with the bundle. Drop `--prerelease` for a
   stable version:

```bash
gh release create v<version> --verify-tag --prerelease --generate-notes \
    "out/$BUNDLE" "out/$BUNDLE.sha256" out/manifest.json
```

4. Publish to npm. Use `--tag latest` for a stable version:

```bash
(cd packages/cli-darwin-arm64 && npm publish --access public --tag next)
npm publish --access public --tag next
```

The platform package must publish first so the root's
`optionalDependencies` resolve cleanly. With WebAuthn 2FA each publish
opens a browser auth prompt — accept once and the session covers the
remaining publishes. Do not publish `@fendsh/cli-linux-x64` while it is
paused.

## After release

- Verify `npm install -g @fendsh/cli@<version>` from a clean machine
- Verify `fend --version` reports `<version>`
- Verify `fend doctor` — runtime section should report `[!]` (not
  installed) before the first `fend setup` / `fend <cmd>` run, then
  `[✓]` with the matching `version` afterwards
- Run `fend setup` and confirm the download/verify/install path picks
  up the GH Release asset under ~2 minutes on a normal connection
- Verify a real `fend npm install` run on macOS Apple Silicon
- Optional: `gh attestation verify
  fend-runtime-darwin-arm64-v<version>.tar.xz --owner Lisovate` should
  return a verified provenance record built from this exact tag
- Announce only after the install path, security policy links, and
  release notes all look correct
