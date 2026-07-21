# Releasing

How the Secure Bridge packages are published: the **npm** packages
(`@secure-bridge/core`, `@secure-bridge/web`, `@secure-bridge/react`,
`@secure-bridge/react-native`), the **Android** library (Maven Central + GitHub
Packages), and the **iOS** library (source-based Swift Package Manager).

> **React Native.** `@secure-bridge/react-native` is an npm package and rides the
> Changesets release below (it is in the same `fixed` group, so it versions in
> lockstep with the others). It ships thin native glue that binds to the
> **published** native SDKs — its pinned versions (`secureBridgeVersion` in
> `packages/react-native/android/build.gradle` and the `SecureBridge` pod
> dependency in `SecureBridgeReactNative.podspec`) must match the `v*` tag cut for
> the Android/iOS release. Bump them together with the version.

## npm — Trusted Publishing (OIDC)

The JS packages publish to npmjs from GitHub Actions using **npm Trusted
Publishing**. There is **no `NPM_TOKEN`** — GitHub Actions proves its identity to
npm over OIDC, and npm mints a short-lived publish credential. Provenance
attestations (the "Built and signed" badge on npmjs) are generated
automatically.

Workflow: [`.github/workflows/release-npm.yml`](../.github/workflows/release-npm.yml).

### One-time setup (connection requirements)

1. **Create the npm org.** The `@secure-bridge` scope must exist on npmjs
   (npmjs.com → _Add organization_ → `secure-bridge`).

2. **Configure the trusted publisher for each package.** On npmjs.com go to the
   package's **Settings → Trusted Publisher → GitHub Actions** and enter:

   | Field                  | Value             |
   | ---------------------- | ----------------- |
   | Organization or user   | `nabasp`          |
   | Repository             | `secure-bridge`   |
   | Workflow filename      | `release-npm.yml` |
   | Environment (optional) | _(leave blank)_   |
   | Allowed action         | `npm publish`     |

   Do this for **all four** packages: `@secure-bridge/core`, `@secure-bridge/web`,
   `@secure-bridge/react`, `@secure-bridge/react-native`.

3. **First-publish bootstrap (required).** npm cannot create a package's first
   version over OIDC, and a trusted publisher can only be added to a package that
   already exists ([npm/cli#8544](https://github.com/npm/cli/issues/8544)) — a
   brand-new package fails the workflow with a misleading `404`. So publish each
   package once with a local login, then wire up trusted publishing:

   ```sh
   npm login   # member of the secure-bridge org
   pnpm build
   for pkg in core web react react-native; do
     ( cd "packages/$pkg" && npm publish "$(pnpm pack | tail -n1)" --access public )
   done
   ```

   This creates all four at `0.1.0`; make the next CI release a bumped version
   (publishing over an existing version is rejected). After the packages exist,
   add the trusted publisher per the table above — every later release runs
   tokenless. The `nabasp` / `secure-bridge` / `release-npm.yml` values are
   **case-sensitive** and must match GitHub exactly, or the publish 404s again.

No repository secrets are required for steady-state releases — only the
`id-token: write` permission already declared in the workflow.

### Cutting a release (Changesets)

Releases are automated with [Changesets](https://github.com/changesets/changesets).
You never edit versions or push tags by hand. The three packages are **fixed** —
they always share one version and publish together.

1. **In any PR that changes a package**, record the change:

   ```sh
   pnpm changeset      # pick patch/minor/major + a one-line summary
   ```

   Commit the generated `.changeset/*.md` file with your PR.

2. **On merge to `main`**, `release-npm.yml` runs `changeset version` and opens (or
   updates) a **"chore: release packages"** PR that bumps all three versions and
   writes the CHANGELOGs.

3. **Merge that Release PR.** The same workflow then runs `scripts/release-npm.mjs`,
   which publishes every package whose version isn't already on npm and creates a
   GitHub Release per package.

No tags to remember; the next version is computed from the pending changesets.

> Repo setting: **Settings → Actions → General → Workflow permissions →** enable
> _"Allow GitHub Actions to create and approve pull requests"_ so the Release PR
> can be opened.

### How it works (implementation notes)

- Changesets handles versioning/changelogs and orchestrates the two phases
  (open Release PR ↔ publish) from the single `release-npm.yml` workflow.
- The publish step is `scripts/release-npm.mjs`, not `changeset publish`: it
  `pnpm pack`s each package (rewriting the `workspace:*` dep in
  `@secure-bridge/react` to the concrete version) and uploads with the **npm
  CLI**. We use the npm CLI because pnpm 11's OIDC path is broken
  ([pnpm/pnpm#11513](https://github.com/pnpm/pnpm/issues/11513)); it **skips any
  version already on the registry**, so re-runs never fail with "cannot publish
  over &lt;version&gt;".
- Each `package.json` carries a `repository` field, which npm requires to
  generate provenance.
- Requirements baked into the workflow: npm ≥ 11.5.1 (installed via
  `npm i -g npm@latest`) and Node ≥ 22.14.

## Android — Maven Central + GitHub Packages

The `:securebridge` library publishes to **Maven Central** (via the Sonatype
Central Portal) as the primary registry, and is mirrored to **GitHub Packages**.
Coordinate: **`io.github.nabasp:securebridge:<version>`** (the Kotlin
`namespace` stays `dev.securebridge`). Publishing uses the
[vanniktech gradle-maven-publish-plugin](https://vanniktech.github.io/gradle-maven-publish-plugin/),
which handles Central Portal upload, GPG signing, the sources/javadoc JARs, POM
generation, and automatic close/release of the deployment.

Workflow: [`.github/workflows/android-release.yml`](../.github/workflows/android-release.yml).
Publishing config lives in `android/gradle.properties` (coordinates, POM,
`SONATYPE_HOST`, signing) and `android/securebridge/build.gradle.kts`.

### Required GitHub secrets

Add these under **Repo → Settings → Secrets and variables → Actions**. Never
hardcode them.

| Secret                   | What it is                                                           |
| ------------------------ | -------------------------------------------------------------------- |
| `MAVEN_CENTRAL_USERNAME` | Sonatype Central Portal user-token **username**                      |
| `MAVEN_CENTRAL_PASSWORD` | Sonatype Central Portal user-token **password**                      |
| `SIGNING_KEY`            | ASCII-armored GPG **private** key (whole block, incl. header/footer) |
| `SIGNING_PASSWORD`       | passphrase for that GPG key                                          |

`GITHUB_TOKEN` (used for GitHub Packages and the Release) is provided
automatically — no setup.

### One-time setup (connection requirements)

1. **Verify the namespace.** Register at
   [central.sonatype.com](https://central.sonatype.com) and verify the
   `io.github.nabasp` namespace — it is confirmed automatically through your
   GitHub account (no domain needed). Then generate a **user token** (Account →
   Generate User Token) and store the two halves as `MAVEN_CENTRAL_USERNAME` /
   `MAVEN_CENTRAL_PASSWORD`.

2. **Create a GPG signing key** and publish its public half so Central can verify
   signatures:

   ```sh
   gpg --gen-key                                   # note the KEY_ID
   gpg --keyserver keyserver.ubuntu.com --send-keys KEY_ID
   gpg --armor --export-secret-keys KEY_ID         # -> paste into SIGNING_KEY
   ```

   Store the armored private key as `SIGNING_KEY` and its passphrase as
   `SIGNING_PASSWORD`. (The workflow passes these to Gradle as
   `ORG_GRADLE_PROJECT_signingInMemoryKey` / `...KeyPassword`.)

### Cutting a release

The Android library is versioned in lockstep with the JS packages. Pushing a
`v*` tag triggers **both** `release-npm.yml` and `android-release.yml`.

```sh
# bump android/gradle.properties VERSION_NAME (and the JS versions), commit, then:
git tag v0.2.0
git push origin v0.2.0
```

You can also run it from the **Actions** tab via _Run workflow_ and pass an
explicit `version` input (manual runs skip the GitHub Release step).

The job: sets up JDK 17 + Android SDK + Gradle cache → verifies the required
secrets are present → clean build + unit tests → assembles the AAR and runs
`publishToMavenLocal` to **verify every publication artifact** (`.aar`,
`-sources.jar`, `-javadoc.jar`, `.module`, `.pom`) and exercise signing → uploads
to Maven Central (auto-released) → mirrors to GitHub Packages → creates a GitHub
Release with the AAR attached. It fails fast on failing tests, a broken build,
signing errors, missing secrets, or a missing artifact.

### Consuming from GitHub Packages

Maven Central needs no consumer config. GitHub Packages requires the consumer to
add the repo with a token that has `read:packages` (see
[`android/securebridge/README.md`](../android/securebridge/README.md)) — which is
why Maven Central is the primary channel.

### JitPack (secondary, build-on-demand)

[JitPack](https://jitpack.io/#nabasp/secure-bridge) is a convenience mirror: it
builds the `:securebridge` module from a `v*` tag the first time a consumer
requests it, serving it as **`com.github.nabasp.secure-bridge:securebridge:<version>`**
(note the `com.github.…` group, distinct from the Maven Central
`io.github.nabasp` group).

There is **nothing to release and no secrets** — it is driven entirely by the
existing tags. The build is configured by [`jitpack.yml`](../jitpack.yml) at the
repo root: JDK 17, and `publishToMavenLocal` with `-PVERSION_NAME=$VERSION`
(JitPack's checked-out tag, so the POM/`.module` version matches the served
coordinate) and `-PRELEASE_SIGNING_ENABLED=false` (JitPack has no signing key).
To pre-build/verify a tag, open the JitPack page above, pick the tag and click
**Get it**. Maven Central remains the primary, signed channel.

## iOS — Swift Package Manager (source-based)

The iOS library is distributed as **source** via SwiftPM. A root
[`Package.swift`](../Package.swift) makes the repo itself the package (it reuses
the sources under `ios/SecureBridge/`), so consumers install straight from a Git
tag — no registry, no credentials, no secrets:

```swift
.package(url: "https://github.com/nabasp/secure-bridge.git", from: "0.1.0")
```

Workflow: [`.github/workflows/ios-release.yml`](../.github/workflows/ios-release.yml).

### Cutting a release

There is nothing to provision. Push a `v*` tag (the same tag used by the other
pipelines) and SwiftPM picks it up as the version:

```sh
git tag v0.2.0
git push origin v0.2.0
```

The job selects the latest stable Xcode, then **validates** the package
(`swift package describe` → `resolve` → `swift build` → `swift test`) and builds
for **iOS Simulator and iOS Device**, and finally creates a GitHub Release with
auto-generated notes (marked _prerelease_ when the tag contains a hyphen, e.g.
`v1.0.0-rc.1`). It fails on an invalid manifest, a build failure, a test failure,
or a failed resolution. You can also run it from the **Actions** tab.

A pre-release tag must include the root `Package.swift`, so the first
SwiftPM-installable version is the first tag cut after this change landed.

### CocoaPods (secondary channel)

The library is also published to the public **CocoaPods trunk** so Pods-based
projects can consume it (`pod 'SecureBridge', '~> 0.2.0'`). The manifest is
[`SecureBridge.podspec`](../SecureBridge.podspec) at the repo root; it ships the
same sources as the Swift package, so the module (`import SecureBridge`) is
identical. SwiftPM stays the primary path.

The release runs inside [`ios-release.yml`](../.github/workflows/ios-release.yml):
`pod lib lint` validates on every run (local sources, no tag needed), and
`pod trunk push` publishes on a `v*` tag only. The podspec version is taken from
`POD_VERSION` (the resolved tag version), so there is no version to hand-edit.

One-time setup:

1. **Register with trunk** from a machine with CocoaPods installed:

   ```sh
   pod trunk register nabasp06@gmail.com 'nabasp' --description='CI'
   ```

   Click the confirmation link in the email.

2. **Store the session token as a secret.** Read it with `pod trunk me --verbose`
   (the token under `~/.netrc` / the session list) and save it as the repository
   secret **`COCOAPODS_TRUNK_TOKEN`** (Settings → Secrets and variables → Actions).

> Pod names are **global** on the trunk. Before the first push, confirm the name
> is free with `pod trunk info SecureBridge`; if it's taken, rename `s.name` in
> the podspec (the Swift module name is unaffected).

### Why no XCFramework?

A module-stable XCFramework requires `BUILD_LIBRARY_FOR_DISTRIBUTION=YES`, which
emits a `.swiftinterface`. That fails to verify here because the public
`SecureBridge` type has the **same name as its module** — references like
`SecureBridge.Mode` resolve to the type instead of the module. Shipping a binary
without library evolution would tie it to one exact Xcode version. So the library
stays source-based (the primary, best-practice path for a pure-Swift package with
no binary dependencies). A proper XCFramework would require renaming the
`SecureBridge` type — a breaking API change deferred for now.
