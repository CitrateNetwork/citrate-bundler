/**
 * The chain's wrapped re-proof rule (citrate-chain tx_size, owner decision 2026-12-20 "consensus
 * fix in rc.3"): from a fixed TOK1B activation height a PQAccount-wrapped
 * `MemberSBTv2.reprove` gets the same large-input cap as a wrapped mint; before it the chain
 * refuses it (over 128 KiB). The node's mempool admits one once the next block (applied tip + 1)
 * is at or above the height, so the gate does the same: an op the gate admits lands in a block
 * at or above the tip it read.
 *
 * Unset height: never (today's behaviour). Unreadable tip: no (fails closed, the op is refused
 * as before and the member's device retries later).
 */

/** Parse a decimal activation height; empty or unset = undefined. Throws on anything else. */
export function parseActivationHeight(raw: string | undefined, name: string): bigint | undefined {
  const v = (raw ?? '').trim();
  if (v === '') return undefined;
  if (!/^[1-9][0-9]{0,18}$/.test(v)) throw new Error(`${name} must be a positive decimal block height (got ${JSON.stringify(v)})`);
  return BigInt(v);
}

export interface ReproveClock {
  /** Whether the next block is at or above the activation height. */
  active(): Promise<boolean>;
}

export interface ReproveClockOpts {
  /** The activation height; undefined = the rule is not scheduled (never active). */
  height: bigint | undefined;
  /** The chain's latest block number (eth_blockNumber). */
  blockNumber: () => Promise<bigint>;
  now?: () => number;
  /** How long one read of the tip is reused (default 5 s; the chain makes one block a second). */
  cacheMs?: number;
  onError?: (e: unknown) => void;
}

/** Whether a block at `next` admits the wrapped re-proof under `height` (pure, inclusive). */
export function reproveActiveAt(height: bigint | undefined, next: bigint): boolean {
  return height !== undefined && next > 0n && next >= height;
}

export function createReproveClock(opts: ReproveClockOpts): ReproveClock {
  const now = opts.now ?? Date.now;
  const cacheMs = opts.cacheMs ?? 5_000;
  let cached: { at: number; tip: bigint } | undefined;
  return {
    async active() {
      if (opts.height === undefined) return false;
      const t = now();
      if (!cached || t - cached.at >= cacheMs) {
        try {
          cached = { at: t, tip: await opts.blockNumber() };
        } catch (e) {
          opts.onError?.(e);
          cached = undefined;
          return false;
        }
      }
      return reproveActiveAt(opts.height, cached.tip + 1n);
    },
  };
}
