# Releasing Fend

Pushing an annotated `v*` tag triggers `.github/workflows/release.yml`,
which runs these jobs in order:

1. `check-version` stops the release if the tag doesn't match
   `package.json` or any version source has drifted.
2. `build-runtime` builds a guest runtime bundle (kernel + initrd + ext4
   rootfs image) for each target: `darwin-arm64` on an `ubuntu-24.04-arm`
   runner and `linux-x86_64` on `ubuntu-24.04`. Build provenance is attested
   via `actions/attest-build-provenance`, so anyone can check a bundle with
   `gh attestation verify`.
3. `build-linux-x64` builds the Linux x64 musl binaries, and
   `build-darwin-arm64` the signed + notarized macOS arm64 ones. Each first
   writes the URL and SHA256s of its own target's bundle into
   `crates/fend-core/src/runtime_bundle/<target>.rs`, so `fend` knows which
   bundle to download on first run and how to verify it. The job fails if
   the binary mentions the other target's bundle. See
   [macOS signing and notarization](#macos-signing-and-notarization).
4. `github-release` creates the GitHub release with these assets:
   - `fend-runtime-<target>-v<version>.tar.xz`, its `.sha256`, and
     `fend-runtime-<target>-v<version>.manifest.json`, for both targets
   - `fend-darwin-arm64-v<version>.tar.gz` (`fend`, `fend-daemon`,
     `fend-vz-helper`)
   - `fend-linux-x64-v<version>.tar.gz` (`fend`, `fend-daemon`, `fendd`)
   - `SHA256SUMS` for the two binary archives
5. `publish-npm` downloads the bundles from their public URLs, checks their
   SHA256s, then publishes `@fendsh/cli-darwin-arm64` and `@fendsh/cli` with
   Sigstore provenance.

**The GitHub release must exist before the npm publish.** `fend`
fetches its runtime bundle from the release on first run, so publishing to
npm first would give early installers a 404.

**Linux npm publishing is paused.** The Linux binaries and their runtime
bundle are only attached to the GitHub release. npm skips the missing
optional dependency when it installs `@fendsh/cli`.

The [manual flow](#manual-fallback-workflow-down) is the fallback when CI
auth is unavailable or the workflow is mid-fix.

## Dry runs

To test the workflow without a release, start it by hand under
`Actions → Release → Run workflow`, or with `gh workflow run release.yml --ref
<branch>`. It builds the version in `package.json` from that branch:

- `check-version`, `build-runtime`, `build-linux-x64` and `build-darwin-arm64`
  run. Their results are artifacts of the workflow run.
- Bundles are not attested, and `github-release` and `publish-npm` are skipped.
- With the Apple secrets, the macOS binaries are signed and notarized for real,
  so this also tests the certificate and the credentials. Without them they are
  [signed ad hoc](#without-the-secrets).

The binaries of a dry run expect their runtime bundle in a GitHub release that
does not exist. To use them, unpack the bundle from the artifacts and set
`FEND_RUNTIME_DIR` to its directory.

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

A release needs all five. Set them under
`Settings → Secrets and variables → Actions`:

| Secret                                 | Source                                                                              |
|----------------------------------------|-------------------------------------------------------------------------------------|
| `APPLE_DEVELOPER_ID_CERT_P12_BASE64`   | `Keychain Access → right-click Developer ID Application cert → Export → .p12`, then `base64 -i cert.p12` |
| `APPLE_DEVELOPER_ID_CERT_P12_PASSWORD` | Password used during the P12 export. It must not be empty                           |
| `APPLE_ID`                             | An Apple ID that belongs to the team of the certificate                             |
| `APPLE_TEAM_ID`                        | `487XSFNFDS`                                                                        |
| `APPLE_APP_SPECIFIC_PASSWORD`          | `appleid.apple.com → Sign-In and Security → App-Specific Passwords`                 |

The certificate has to be a **Developer ID Application** one, exported together
with its private key. "Apple Development" and "Apple Distribution" certificates
do not work outside of the App Store. Changing the password of the Apple ID
revokes its app-specific passwords, so `APPLE_APP_SPECIFIC_PASSWORD` then needs
a new one.

## macOS signing and notarization

What `build-darwin-arm64` does, in order:

1. It checks which secrets exist, before anything is built.
2. It builds `fend`, `fend-daemon` and `fend-vz-helper`. The certificate is not
   on the machine yet, so no build script can use it.
3. It imports the certificate into a temporary keychain, which is deleted at the
   end even if the job fails.
4. It signs each binary with the Developer ID, the hardened runtime
   (`--options runtime`) and a secure timestamp (`--timestamp`). Only
   `fend-vz-helper` gets `macos/fend-vz-helper/entitlements.plist`, whose one
   entitlement is `com.apple.security.virtualization`. macOS lets no program
   start a VM without it, and the other two do not start any themselves.
5. It verifies the signatures. The job fails unless every binary has a valid
   signature of the right team, the hardened runtime and a timestamp, the
   entitlement is on `fend-vz-helper` and on nothing else, and `fend` and
   `fend-daemon` start and report the right version.
6. It submits a zip of the three binaries with `xcrun notarytool submit --wait`.
   Any status but `Accepted` fails the job and prints Apple's log.
7. It checks that Apple has a ticket for each binary.

The notary service takes zip archives, disk images and installer packages, but
no tarballs. That does not matter for the release: a ticket belongs to the hash
of a signed binary, not to the archive it was submitted in. The npm package and
`fend-darwin-arm64-v<version>.tar.gz` have the same binaries. A ticket cannot be
stapled to a bare executable, so Gatekeeper looks it up online.

### Without the secrets

If any of the five is missing, the binaries are signed ad hoc
(`codesign --sign -`), with the same hardened runtime and entitlement, and are
not notarized. A warning names the missing secrets. What happens next depends on
where the workflow runs:

| Run                                | Result                                             |
|------------------------------------|----------------------------------------------------|
| Dry run, in any repository         | Ad-hoc signed artifacts, nothing published         |
| `v*` tag in a fork                 | The same: `github-release` and `publish-npm` are skipped |
| `v*` tag in `Lisovate/fend`        | `build-darwin-arm64` fails                         |

Ad-hoc signed binaries work on the Mac that built them. On others, Gatekeeper
blocks them if they carry the quarantine attribute, which browsers set on
downloads. To try such an artifact, remove it:

```bash
xattr -d com.apple.quarantine fend fend-daemon fend-vz-helper
```

Artifacts of a workflow run also lose their executable bit; restore it with
`chmod +x`.

### Verifying a release

On a Mac, with the released binaries. `npm install -g @fendsh/cli` puts them
into `$(npm root -g)/@fendsh/cli/node_modules/@fendsh/cli-darwin-arm64/bin`, or
into `$(npm root -g)/@fendsh/cli-darwin-arm64/bin`:

```bash
for name in fend fend-daemon fend-vz-helper; do
    # The signature is valid and the file unchanged. --deep makes no difference
    # for a bare executable, but does no harm.
    codesign --verify --deep --strict --verbose=2 "$name"

    # Expect "Authority=Developer ID Application: ... (487XSFNFDS)",
    # "flags=0x10000(runtime)" and a "Timestamp=" line.
    codesign -dvv "$name"

    # Notarized: "explicit requirement satisfied".
    codesign --verify --strict --verbose=2 -R="notarized" --check-notarization "$name"
done

# com.apple.security.virtualization, and nothing for the other two.
codesign -d --entitlements - --xml fend-vz-helper
```

`spctl` asks Gatekeeper itself, but it is made for apps:

```bash
spctl --assess --type execute -vvv fend
```

For a bare executable it says `rejected (the code is valid but does not seem to
be an app)` even if everything is right. The part in parentheses confirms the
signature. Other reasons, such as `source=Unnotarized Developer ID` or `no usable
signature`, are real problems. The `codesign` check above is the one to rely on
for the notarization.

To test what users get, download the tarball with a browser on a Mac that has
never run this version, unpack it in the Finder, which passes the quarantine
attribute on, and run `./fend --version`.

### When notarization fails

The job prints the log of the submission. To look at it later, with a profile
that `xcrun notarytool store-credentials` has saved:

```bash
xcrun notarytool store-credentials fend-notarytool \
    --apple-id <apple-id> --team-id 487XSFNFDS     # asks for the app-specific password
xcrun notarytool history --keychain-profile fend-notarytool
xcrun notarytool info <submission-id> --keychain-profile fend-notarytool
xcrun notarytool log <submission-id> --keychain-profile fend-notarytool
```

`scripts/build-binary.sh` uses the same profile name. The job waits for an hour
at most. A submission that takes longer goes on at Apple, so check `history`
before you run the job again.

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

Leave the files in `crates/fend-core/src/runtime_bundle/` alone. They stay
`dev` placeholders, and the workflow generates the real ones.

## Changing the runtime bundle format

`schema_version` in `scripts/build-runtime-bundle.sh` and `SCHEMA_VERSION` in
`crates/fend-core/src/runtime_bundle.rs` must match. `fend` refuses a bundle
with another schema than its own. Bump both when `fend` stops working with
older bundles, or an older `fend` could not use the new one:

| Schema | Change                                                         |
|--------|----------------------------------------------------------------|
| 1      | First bundle format                                            |
| 2      | `fendd` requires the per-boot auth disk (`auth.img`)           |
| 3      | The initrd contains `fendd` and boots any root filesystem      |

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
   and copy `out/` to the Mac. For Linux, do the same on an x86_64 machine
   with `x86_64-unknown-linux-musl` and `--target linux-x86_64`:

```bash
(cd fendd && cargo build --release --locked --target aarch64-unknown-linux-musl --bin fendd)
bash scripts/build-runtime-bundle.sh --target darwin-arm64 --version <version> --output-dir out
```

2. On Apple Silicon, with the certificate in the login keychain and the
   `fend-notarytool` profile from [above](#when-notarization-fails), bake the bundle's SHA256s into the binaries, build them,
   then restore the placeholder:

```bash
NAME=fend-runtime-darwin-arm64-v<version>
bash scripts/write-runtime-manifest.sh \
    --target darwin-arm64 \
    --version <version> \
    --bundle "$NAME.tar.xz" \
    --sha256 "$(awk '{print $1}' "out/$NAME.tar.xz.sha256")" \
    --manifest-sha256 "$(shasum -a 256 "out/$NAME.manifest.json" | awk '{print $1}')"
./scripts/build-binary.sh                  # signed + notarized macOS arm64
git checkout -- crates/fend-core/src/runtime_bundle/
```

   Skipping the manifest step produces a `dev` binary that refuses to
   download a runtime.

3. Create the GitHub release with the bundle. Drop `--prerelease` for a
   stable version:

```bash
gh release create v<version> --verify-tag --prerelease --generate-notes \
    "out/$NAME.tar.xz" "out/$NAME.tar.xz.sha256" "out/$NAME.manifest.json"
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
- [Verify the signatures and the notarization](#verifying-a-release)
- Verify `fend doctor`: on macOS, `runtime` is `missing` before the first
  `fend setup` or `fend <command>`, and `ready` afterwards
- Run `fend setup` and confirm the download/verify/install path picks
  up the GH Release asset under ~2 minutes on a normal connection
- Verify a real `fend --preset npm npm install` on macOS Apple Silicon, and on
  Linux x86_64 with the binaries from the GitHub release
- Optional: `gh attestation verify
  fend-runtime-darwin-arm64-v<version>.tar.xz --owner Lisovate` should
  return a verified provenance record built from this exact tag
- Announce only after the install path, security policy links, and
  release notes all look correct
