# Releasing

How the Secure Bridge packages are published. Currently covers the **npm**
packages (`@secure-bridge/core`, `@secure-bridge/web`, `@secure-bridge/react`).
Android (Maven) and iOS (SwiftPM/CocoaPods) release jobs are planned but not yet
wired up.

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

   Do this for **all three** packages: `@secure-bridge/core`, `@secure-bridge/web`,
   `@secure-bridge/react`.

3. **First-publish note (chicken-and-egg).** A trusted publisher can only be
   configured on a package that already exists on npm. For the very first
   release of each brand-new package you have two options:
   - Preferred: use npm's _pending trusted publisher_ setup if available for your
     account (configure the publisher before the package exists), then run the
     workflow; **or**
   - One-time bootstrap: publish `0.1.0` once from your machine with
     `npm publish --access public` (requires an npm login/token locally), then
     add the trusted publisher per the table above. Every subsequent release goes
     through the tokenless workflow.

No repository secrets are required for steady-state releases — only the
`id-token: write` permission already declared in the workflow.

### Cutting a release

All three packages are versioned in lockstep (`core` is the source of truth).

```sh
# 1. bump the three package.json versions to the new version (e.g. 0.2.0)
# 2. commit, then tag and push:
git tag v0.2.0
git push origin v0.2.0
```

The tag push triggers `release-npm.yml`, which lint/builds/tests, verifies the
tag matches `packages/core/package.json`, then publishes `core → web → react`.
You can also run it from the **Actions** tab via _Run workflow_ (manual dispatch
skips the tag-match check).

### How it works (implementation notes)

- `pnpm pack` builds each tarball and rewrites the `workspace:*` dependency in
  `@secure-bridge/react` to the concrete version. `npm publish <tarball>` then
  uploads it.
- We publish with the **npm CLI**, not `pnpm publish`, because pnpm 11's OIDC
  publishing is currently broken ([pnpm/pnpm#11513](https://github.com/pnpm/pnpm/issues/11513)).
- Each `package.json` carries a `repository` field, which npm requires to
  generate provenance.
- Requirements baked into the workflow: npm ≥ 11.5.1 (installed via
  `npm i -g npm@latest`) and Node ≥ 22.14.
