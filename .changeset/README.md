# Changesets

This folder is managed by [changesets](https://github.com/changesets/changesets).

To record a change that should trigger an npm release, run:

```sh
pnpm changeset
```

Pick the bump type and write a one-line summary. Commit the generated file with
your PR. On merge to `main`, a bot opens a **"Release packages"** PR that bumps
the versions and updates the changelogs; merging that PR publishes to npm.

The three packages (`@secure-bridge/core`, `@secure-bridge/web`,
`@secure-bridge/react`) are **fixed** — they always share one version and release
together. See [docs/RELEASING.md](../docs/RELEASING.md).
