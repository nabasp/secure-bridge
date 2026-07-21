// Publishes the @secure-bridge/* packages to npm, in dependency order, skipping
// any version already on the registry (so re-runs are safe and "cannot publish
// over 0.1.0" can never fail the job).
//
// Invoked by changesets/action as the `publish` command once a "Release packages"
// PR has been merged. We publish with `pnpm pack` (rewrites the workspace:* dep in
// @secure-bridge/react to the concrete version) + `npm publish` (the npm CLI's
// OIDC trusted publishing works; pnpm 11's own OIDC path is broken — pnpm#11513).
//
// For every package it does publish, it prints `New tag: <name>@<version>` so
// changesets/action creates the matching GitHub Release.
import { execFileSync, execSync } from 'node:child_process'
import { readFileSync } from 'node:fs'

// dependency order: core -> web -> react -> react-native
// (react-native has no internal dep; it binds to the published native SDKs.)
const dirs = ['packages/core', 'packages/web', 'packages/react', 'packages/react-native']

for (const dir of dirs) {
  const { name, version } = JSON.parse(readFileSync(`${dir}/package.json`, 'utf8'))

  let alreadyPublished = false
  try {
    execFileSync('npm', ['view', `${name}@${version}`, 'version'], { stdio: 'pipe' })
    alreadyPublished = true
  } catch {
    alreadyPublished = false
  }
  if (alreadyPublished) {
    console.log(`skip ${name}@${version} (already on npm)`)
    continue
  }

  // pnpm pack prints the tarball path on the last stdout line.
  const tarball = execSync('pnpm pack', { cwd: dir, encoding: 'utf8' })
    .trim()
    .split('\n')
    .pop()
    .trim()
  execFileSync('npm', ['publish', tarball, '--access', 'public'], { cwd: dir, stdio: 'inherit' })

  // Signals changesets/action to create a GitHub Release for this package.
  console.log(`New tag: ${name}@${version}`)
}
