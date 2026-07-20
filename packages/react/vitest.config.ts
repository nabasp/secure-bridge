import { resolve } from 'node:path'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts', 'test/**/*.test.tsx'],
    environment: 'jsdom',
  },
  resolve: {
    // test against workspace sources, not possibly stale dist builds
    alias: {
      '@secure-bridge/web': resolve(__dirname, '../web/src/index.ts'),
      '@secure-bridge/core': resolve(__dirname, '../core/src/index.ts'),
    },
  },
})
