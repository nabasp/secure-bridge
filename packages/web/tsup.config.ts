import { defineConfig } from 'tsup'

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm', 'cjs'],
  dts: true,
  sourcemap: true,
  clean: true,
  target: 'es2022',
  // Core is bundled in so the published package has zero runtime dependencies
  // and the 12 kB size budget covers everything the browser actually loads.
  noExternal: ['@secure-bridge/core'],
})
