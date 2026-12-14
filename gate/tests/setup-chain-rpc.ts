/**
 * Test-only chain RPC policy: the fixtures are plain-http JSON-RPC servers on 127.0.0.1, so the
 * suite allows plaintext to a loopback address. The TLS group stays `required` (an https
 * endpoint in a test still needs X25519MLKEM768). Production sets the policy from loadConfig,
 * which refuses plaintext; tests/chain-rpc-tls.test.ts covers the strict default.
 */
import { beforeEach } from 'vitest';

import { setChainRpcPolicy } from '../src/chain-rpc.js';

beforeEach(() => {
  setChainRpcPolicy({ tls: 'required', allowPlaintextLocal: true });
});
