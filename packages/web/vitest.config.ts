import { resolve } from 'node:path'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
  },
  resolve: {
    // test against core source, not a possibly stale dist build
    alias: {
      '@secure-bridge/core': resolve(__dirname, '../core/src/index.ts'),
    },
  },
})
