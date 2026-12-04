import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: [
      'src/**/*.test.ts',
      'packages/**/src/**/*.test.ts',
      'apps/server/src/**/*.test.ts',
    ],
    environment: 'node',
    testTimeout: 15000,
  },
});
