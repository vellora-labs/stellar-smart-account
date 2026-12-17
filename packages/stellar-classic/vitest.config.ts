import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    // Unit tests never touch the network; Horizon is mocked.
    environment: 'node',
  },
});
