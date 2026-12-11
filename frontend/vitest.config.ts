// Test configuration, kept apart from vite.config.ts and outside every
// tsconfig "include", so `npm run build` (vue-tsc -b && vite build) never
// needs the test packages.
//
// Dev dependencies: vitest, @vue/test-utils, jsdom.
// Run: npx vitest run --config vitest.config.ts
import { fileURLToPath, URL } from 'node:url'

import { defineConfig } from 'vitest/config'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  test: {
    include: ['tests/**/*.test.ts'],
    // Pure modules run in Node; a test file that mounts components opts into
    // a DOM with a `// @vitest-environment jsdom` comment.
    environment: 'node',
  },
})
