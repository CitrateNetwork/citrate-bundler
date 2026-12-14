/**
 * Boot: own system user (CUT-339) -> config -> sponsor key (file) -> identity KYC secret (file) -> PQ-TLS RPC -> boot checks -> listen.
 *
 * Boot refuses (exit 1) when the RPC is on another chain, the factory's implementation is not
 * the pinned PQ_ACCOUNT_IMPLEMENTATION, the paymaster's entry point is not ours, or the
 * paymaster's sponsorPkHash is not keccak256 of our public key (a mismatched key can sponsor
 * nothing, and the operator must see that at once). A paused paymaster or a low deposit only
 * degrades /healthz (they can change on-chain without a restart).
 */
import { Redis } from 'ioredis';

import { createChainReader, createRpc } from './chain.js';
import { gasSettingsReport, loadConfig } from './config.js';
import { createLogger } from './log.js';
import { createSponsorServer } from './server.js';
import { createSponsor } from './sponsor.js';
import { loadSponsorKey } from './sponsor-key.js';
import { assertServiceUser } from './service-user.js';
import { createKycChecker, loadKycSecret } from './kyc-check.js';

async function main(): Promise<void> {
  const log = createLogger();
  // CUT-339: never as root or as the gate/bundler uid; before any key file is opened.
  assertServiceUser(process.getuid?.());
  const config = loadConfig(process.env);
  const gas = gasSettingsReport(config);
  log(gas.level, gas.event, gas.fields);
  const key = loadSponsorKey(config.seedFile);
  const rpc = createRpc({ url: config.rpcUrl, tls: config.rpcTls, allowPlaintextLocal: config.rpcAllowPlaintextLocal });
  const chain = createChainReader(
    rpc,
    { paymaster: config.paymaster, entryPoint: config.entryPoint, factory: config.factory },
    { readCallGas: config.readCallGas },
  );

  const chainId = await chain.chainId();
  if (chainId !== config.chainId) throw new Error(`RPC chain id ${chainId} != PAYMASTER_CHAIN_ID ${config.chainId}`);
  const impl = await chain.factoryImplementation();
  if (impl.toLowerCase() !== config.implementation.toLowerCase()) {
    throw new Error('PQ_ACCOUNT_FACTORY.implementation() is not PQ_ACCOUNT_IMPLEMENTATION');
  }
  const state = await chain.paymasterState();
  if (state.entryPoint.toLowerCase() !== config.entryPoint.toLowerCase()) {
    throw new Error('PAYMASTER_ADDRESS.entryPoint() is not PAYMASTER_ENTRY_POINT');
  }
  if (state.sponsorPkHash.toLowerCase() !== key.publicKeyHash.toLowerCase()) {
    throw new Error(`the paymaster's sponsorPkHash is not keccak256 of this sponsor key (${key.publicKeyHash})`);
  }

  const redis = new Redis(config.redisUrl, { maxRetriesPerRequest: 1, enableOfflineQueue: false });
  redis.on('error', () => log('warn', 'sponsor.redis_error', {}));
  // Owner decision 2026-12-09: member mints are sponsored only after identity's KYC check. The
  // service secret is a file (never env); loadConfig refused the boot if a mint rule lacks it.
  const kyc =
    config.kycStatusUrl && config.kycSecretFile
      ? createKycChecker({
          url: config.kycStatusUrl,
          secret: loadKycSecret(config.kycSecretFile),
          tls: config.rpcTls,
          allowPlaintextLocal: config.rpcAllowPlaintextLocal,
        })
      : undefined;
  const sponsor = createSponsor({ config, key, chain, redis, log, ...(kyc ? { kyc } : {}) });
  const server = createSponsorServer({ config, sponsor, chain, key, redis, log });
  server.listen(config.port, () =>
    log('info', 'sponsor.listening', {
      port: config.port,
      chainId: config.chainId.toString(),
      paymaster: config.paymaster,
      sponsorPkHash: key.publicKeyHash,
      paused: state.paused,
    }),
  );
}

main().catch((e: unknown) => {
  // The message names the rule that failed; no error here ever carries key bytes.
  process.stderr.write(`paymaster-sponsor refused to start: ${(e as Error)?.message ?? 'unknown error'}\n`);
  process.exit(1);
});
