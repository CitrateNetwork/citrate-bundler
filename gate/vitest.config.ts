import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // The test chains are plain-http servers on 127.0.0.1; see tests/setup-chain-rpc.ts.
    setupFiles: ['tests/setup-chain-rpc.ts'],
  },
});
