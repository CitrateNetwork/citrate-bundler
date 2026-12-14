/**
 * Receipts, past events and send outcomes in the vendored bundler (DEPLOY.md "Receipts and past
 * events").
 *
 * ext/packages/bundler/src/CitrateOps.ts is copied over the pinned upstream by the Dockerfile and
 * wired in by patches/citrate-20-receipts.patch. This file runs that SAME source against a node
 * double that, like the chain node, refuses an eth_getLogs range ending more than 1000 blocks
 * past its start. On the 2026-12-14 devnet run a receipt request past block 1000 failed for an
 * operation that was included and paid.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import {
  CITRATE_LOG_DEFAULTS,
  CITRATE_MAX_LOOKBACK_PAGES,
  CITRATE_OP_REFUSED_CODE,
  CITRATE_RESCAN_BLOCKS,
  CitrateOpTracker,
  citrateFindOpEvent,
  citrateLogSettings,
  citrateLogWindows,
  citrateNextScanStart,
  citrateNoReceiptAnswer,
  citratePastEvents,
  citrateReasonText,
  citrateRefusalError,
  citrateRpcError,
} from '../../ext/packages/bundler/src/CitrateOps.js';

const ROOT = resolve(__dirname, '..', '..');
const PATCH = readFileSync(resolve(ROOT, 'patches', 'citrate-20-receipts.patch'), 'utf8');
const DOCKERFILE = readFileSync(resolve(ROOT, 'Dockerfile'), 'utf8');
const COMPOSE = readFileSync(resolve(ROOT, 'docker-compose.yml'), 'utf8');
const ENTRYPOINT = join(ROOT, 'scripts', 'citrate-bundler-entrypoint.sh');

function addedIn(file: string): string {
  const part = PATCH.split(/^diff --git /m).find((p) => p.startsWith(`a/${file} `));
  if (!part) throw new Error(`patch does not touch ${file}`);
  return part
    .split('\n')
    .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
    .map((l) => l.slice(1))
    .join('\n');
}
function removedIn(file: string): string {
  const part = PATCH.split(/^diff --git /m).find((p) => p.startsWith(`a/${file} `));
  if (!part) throw new Error(`patch does not touch ${file}`);
  return part
    .split('\n')
    .filter((l) => l.startsWith('-') && !l.startsWith('---'))
    .map((l) => l.slice(1))
    .join('\n');
}

interface Ev {
  blockNumber: number;
  hash: string;
}
/** The node's rule (core/api eth_getLogs): a range ending more than 1000 past its start is refused. */
const NODE_MAX_RANGE = 1000;
function node(tip: number, events: Ev[] = []) {
  const asked: Array<[number, number]> = [];
  const state = { tip, events };
  const source = (hash?: string) => ({
    tip: async () => state.tip,
    query: async (from: number, to: number) => {
      asked.push([from, to]);
      if (to > from + NODE_MAX_RANGE) {
        throw Object.assign(new Error(`block range too large: ${to - from} blocks (max ${NODE_MAX_RANGE})`), { code: 'SERVER_ERROR' });
      }
      return state.events.filter((e) => e.blockNumber >= from && e.blockNumber <= to && (hash === undefined || e.hash === hash));
    },
  });
  return { asked, state, source };
}
const HASH = '0x' + 'ab'.repeat(32);
const OTHER = '0x' + 'cd'.repeat(32);

describe('block windows', () => {
  it('splits a range into inclusive pages, oldest first', () => {
    expect(citrateLogWindows(0, 2500, 1000)).toEqual([[0, 999], [1000, 1999], [2000, 2500]]);
    expect(citrateLogWindows(7, 7, 1000)).toEqual([[7, 7]]);
    expect(citrateLogWindows(8, 7, 1000)).toEqual([]);
    expect(citrateLogWindows(1, 1000, 1000)).toEqual([[1, 1000]]);
  });

  it('every page is one the node answers', () => {
    for (const [a, b] of citrateLogWindows(0, 245_923, CITRATE_LOG_DEFAULTS.citrateLogPageBlocks)) {
      expect(b).toBeLessThanOrEqual(a + NODE_MAX_RANGE);
    }
  });

  it('refuses a malformed range or page', () => {
    expect(() => citrateLogWindows(-1, 5, 10)).toThrow(/block range/);
    expect(() => citrateLogWindows(0, 5, 0)).toThrow(/page size/);
    expect(() => citrateLogWindows(0.5, 5, 10)).toThrow(/block range/);
  });
});

describe('settings', () => {
  it('defaults: 1000 blocks per request, 10000 blocks of lookback', () => {
    expect(CITRATE_LOG_DEFAULTS).toEqual({ citrateLogPageBlocks: 1000, citrateReceiptLookbackBlocks: 10_000 });
    expect(citrateLogSettings(undefined)).toEqual(CITRATE_LOG_DEFAULTS);
    expect(citrateLogSettings({})).toEqual(CITRATE_LOG_DEFAULTS);
  });

  it('takes each from the config; refuses a bad value or a lookback below one page', () => {
    expect(citrateLogSettings({ citrateLogPageBlocks: 500 })).toEqual({ citrateLogPageBlocks: 500, citrateReceiptLookbackBlocks: 10_000 });
    expect(() => citrateLogSettings({ citrateLogPageBlocks: 0 })).toThrow(/citrateLogPageBlocks/);
    expect(() => citrateLogSettings({ citrateReceiptLookbackBlocks: 2.5 })).toThrow(/citrateReceiptLookbackBlocks/);
    expect(() => citrateLogSettings({ citrateLogPageBlocks: 2000, citrateReceiptLookbackBlocks: 1000 })).toThrow(/must not be below/);
  });
});

describe('lookback and page size are bounded against each other', () => {
  it('a lookup is at most 100 node requests', () => {
    expect(CITRATE_MAX_LOOKBACK_PAGES).toBe(100);
    expect(citrateLogSettings({ citrateLogPageBlocks: 100, citrateReceiptLookbackBlocks: 10_000 }).citrateReceiptLookbackBlocks).toBe(10_000);
    expect(() => citrateLogSettings({ citrateLogPageBlocks: 100, citrateReceiptLookbackBlocks: 10_001 })).toThrow(/at most 100 pages/);
    expect(() => citrateLogSettings({ citrateLogPageBlocks: 1, citrateReceiptLookbackBlocks: 9_999_999 })).toThrow(/at most 100 pages/);
    // the defaults are 10 pages
    expect(CITRATE_LOG_DEFAULTS.citrateReceiptLookbackBlocks / CITRATE_LOG_DEFAULTS.citrateLogPageBlocks).toBe(10);
  });

  it('with the widest settings allowed an unknown hash costs at most 100 requests', async () => {
    const n = node(5_000_000);
    const settings = citrateLogSettings({ citrateLogPageBlocks: 10, citrateReceiptLookbackBlocks: 1000 });
    expect(await citrateFindOpEvent(HASH, n.source(HASH), settings, new CitrateOpTracker())).toBeUndefined();
    expect(n.asked).toHaveLength(100);
  });
});

describe('the live listener and the past-event scan share one start', () => {
  it('an event never moves the start backward', () => {
    expect(citrateNextScanStart(undefined, 500)).toBe(501);
    expect(citrateNextScanStart(400, 500)).toBe(501);
    // the scan already went past block 900; an event from block 500 arrives late
    expect(citrateNextScanStart(901, 500)).toBe(901);
    expect(citrateNextScanStart(501, 500)).toBe(501);
  });

  it('a late event after a scan: the next scan does not hand the same events over twice', async () => {
    const n = node(900, [{ blockNumber: 500, hash: HASH }, { blockNumber: 880, hash: OTHER }]);
    const seen: Ev[] = [];
    let lastBlock: number | undefined = await citratePastEvents<Ev>(100, n.source(), (e) => seen.push(e));
    expect(seen).toHaveLength(2);
    // the live listener now delivers the block-500 event again, as the handler would see it
    lastBlock = citrateNextScanStart(lastBlock, 500);
    n.state.tip = 905;
    lastBlock = await citratePastEvents<Ev>(lastBlock, n.source(), (e) => seen.push(e));
    expect(seen).toHaveLength(2);
    expect(lastBlock).toBe(906);
  });

  it('the patch uses it in the handler every event goes through', () => {
    const file = 'packages/bundler/src/modules/EventsManager.ts';
    expect(removedIn(file)).toContain('this.lastBlock = ev.blockNumber + 1');
    expect(addedIn(file)).toContain('this.lastBlock = citrateNextScanStart(this.lastBlock, ev.blockNumber)');
  });
});

describe('finding the event of an operation', () => {
  it('the node double refuses what the unpatched lookup asked (block 0 to the tip)', async () => {
    const n = node(1500, [{ blockNumber: 1400, hash: HASH }]);
    await expect(n.source(HASH).query(0, 1500)).rejects.toThrow(/block range too large/);
  });

  it('past block 1000 an included operation is found, one page per request', async () => {
    const n = node(5000, [{ blockNumber: 4200, hash: HASH }]);
    const ev = await citrateFindOpEvent(HASH, n.source(HASH), CITRATE_LOG_DEFAULTS, new CitrateOpTracker());
    expect(ev).toEqual({ blockNumber: 4200, hash: HASH });
    // newest page first: found in the first one
    expect(n.asked).toEqual([[4001, 5000]]);
  });

  it('pages back from the tip until it finds an older one', async () => {
    const n = node(245_923, [{ blockNumber: 240_100, hash: HASH }]);
    const ev = await citrateFindOpEvent(HASH, n.source(HASH), CITRATE_LOG_DEFAULTS, new CitrateOpTracker());
    expect(ev?.blockNumber).toBe(240_100);
    expect(n.asked.length).toBe(6);
    for (const [a, b] of n.asked) expect(b).toBeLessThanOrEqual(a + NODE_MAX_RANGE);
    // contiguous, newest first, nothing asked twice
    for (let i = 1; i < n.asked.length; i++) expect(n.asked[i]![1]).toBe(n.asked[i - 1]![0] - 1);
  });

  it('an operation this process sent is read from the block its bundle was mined in', async () => {
    const n = node(90_000, [{ blockNumber: 20_000, hash: HASH }]);
    const tracker = new CitrateOpTracker();
    tracker.noteSent([HASH.toUpperCase().replace('0X', '0x')], '0x' + '11'.repeat(32), 20_000);
    const ev = await citrateFindOpEvent(HASH, n.source(HASH), CITRATE_LOG_DEFAULTS, tracker);
    // older than the lookback, still found, with one single-block request
    expect(ev?.blockNumber).toBe(20_000);
    expect(n.asked).toEqual([[20_000, 20_000]]);
  });

  it('a sent operation whose block no longer shows it is looked for by scanning', async () => {
    const n = node(5000, [{ blockNumber: 4990, hash: HASH }]);
    const tracker = new CitrateOpTracker();
    tracker.noteSent([HASH], '0x' + '11'.repeat(32), 4980);
    const ev = await citrateFindOpEvent(HASH, n.source(HASH), CITRATE_LOG_DEFAULTS, tracker);
    expect(ev?.blockNumber).toBe(4990);
    expect(n.asked[0]).toEqual([4980, 4980]);
  });

  it('nothing inside the lookback answers undefined after a bounded number of requests', async () => {
    const n = node(245_923, [{ blockNumber: 100, hash: HASH }]);
    const tracker = new CitrateOpTracker();
    expect(await citrateFindOpEvent(HASH, n.source(HASH), CITRATE_LOG_DEFAULTS, tracker)).toBeUndefined();
    expect(n.asked.length).toBe(10);
    expect(Math.min(...n.asked.map(([a]) => a))).toBe(245_923 - 10_000 + 1);
    expect(tracker.scannedTo(HASH)).toBe(245_923);
  });

  it('asking again only reads the blocks since (and a few under the old tip)', async () => {
    const n = node(50_000);
    const tracker = new CitrateOpTracker();
    expect(await citrateFindOpEvent(HASH, n.source(HASH), CITRATE_LOG_DEFAULTS, tracker)).toBeUndefined();
    n.asked.length = 0;
    n.state.tip = 50_004;
    expect(await citrateFindOpEvent(HASH, n.source(HASH), CITRATE_LOG_DEFAULTS, tracker)).toBeUndefined();
    expect(n.asked).toEqual([[50_000 - CITRATE_RESCAN_BLOCKS + 1, 50_004]]);
    // the operation lands: found by the next request, and the scan memory is dropped
    n.state.events.push({ blockNumber: 50_006, hash: HASH });
    n.state.tip = 50_007;
    n.asked.length = 0;
    expect((await citrateFindOpEvent(HASH, n.source(HASH), CITRATE_LOG_DEFAULTS, tracker))?.blockNumber).toBe(50_006);
    expect(n.asked.length).toBe(1);
    expect(tracker.scannedTo(HASH)).toBeUndefined();
  });

  it('a block that fills in just under the tip already scanned is still found', async () => {
    const n = node(50_000);
    const tracker = new CitrateOpTracker();
    await citrateFindOpEvent(HASH, n.source(HASH), CITRATE_LOG_DEFAULTS, tracker);
    n.state.events.push({ blockNumber: 49_995, hash: HASH });
    n.state.tip = 50_001;
    expect((await citrateFindOpEvent(HASH, n.source(HASH), CITRATE_LOG_DEFAULTS, tracker))?.blockNumber).toBe(49_995);
  });

  it('works on a young chain (tip under one page) and follows a smaller page setting', async () => {
    const young = node(40, [{ blockNumber: 3, hash: HASH }]);
    expect((await citrateFindOpEvent(HASH, young.source(HASH), CITRATE_LOG_DEFAULTS, new CitrateOpTracker()))?.blockNumber).toBe(3);
    expect(young.asked).toEqual([[0, 40]]);
    const n = node(5000, [{ blockNumber: 4200, hash: HASH }]);
    const settings = citrateLogSettings({ citrateLogPageBlocks: 250, citrateReceiptLookbackBlocks: 1000 });
    expect((await citrateFindOpEvent(HASH, n.source(HASH), settings, new CitrateOpTracker()))?.blockNumber).toBe(4200);
    for (const [a, b] of n.asked) expect(b - a).toBeLessThan(250);
  });
});

describe('past events before a bundle', () => {
  it('a quiet chain: the next run starts past the tip, so the range never grows', async () => {
    const n = node(5000);
    const seen: Ev[] = [];
    let last = await citratePastEvents(undefined, n.source(), (e) => seen.push(e));
    expect(n.asked).toEqual([[4001, 5000]]);
    expect(last).toBe(5001);
    // 3000 quiet blocks later (the unpatched bundler asked 4000..8000 here, which the node refuses)
    n.state.tip = 8000;
    n.asked.length = 0;
    last = await citratePastEvents(last, n.source(), (e) => seen.push(e));
    expect(n.asked).toEqual([[5001, 6000], [6001, 7000], [7001, 8000]]);
    expect(last).toBe(8001);
    expect(seen).toEqual([]);
  });

  it('hands every event over once, in chain order', async () => {
    const events = [
      { blockNumber: 5100, hash: HASH },
      { blockNumber: 6100, hash: OTHER },
      { blockNumber: 7999, hash: HASH },
    ];
    const n = node(8000, events);
    const seen: Ev[] = [];
    expect(await citratePastEvents(5001, n.source(), (e) => seen.push(e))).toBe(8001);
    expect(seen).toEqual(events);
  });

  it('no new block: nothing is asked', async () => {
    const n = node(8000);
    expect(await citratePastEvents(8001, n.source(), () => undefined)).toBe(8001);
    expect(n.asked).toEqual([]);
  });

  it('a start older than the lookback is moved up and reported', async () => {
    const n = node(100_000);
    const warned: string[] = [];
    expect(await citratePastEvents(10, n.source(), () => undefined, CITRATE_LOG_DEFAULTS, (m) => warned.push(m))).toBe(100_001);
    expect(n.asked.length).toBe(10);
    expect(n.asked[0]![0]).toBe(90_001);
    expect(warned.join()).toMatch(/blocks 10\.\.90000 are older than the lookback/);
  });

  it('a node error leaves the start where it was (the caller keeps its lastBlock)', async () => {
    const n = node(8000);
    const broken = { tip: n.source().tip, query: async () => Promise.reject(new Error('node unavailable')) };
    await expect(citratePastEvents(5001, broken, () => undefined)).rejects.toThrow(/node unavailable/);
  });
});

describe('what the bundler remembers of an operation', () => {
  it('a refusal is kept with its reason and count until the operation is sent', () => {
    const t = new CitrateOpTracker();
    t.noteFailed([HASH], 'exceeds block gas limit', false);
    t.noteFailed([HASH], 'exceeds block gas limit', true);
    expect(t.failure(HASH.toUpperCase().replace('0X', '0x'))).toEqual({ reason: 'exceeds block gas limit', dropped: true, failures: 2 });
    t.noteSent([HASH], '0x' + '22'.repeat(32), 77);
    expect(t.failure(HASH)).toBeUndefined();
    expect(t.sentOp(HASH)).toEqual({ transactionHash: '0x' + '22'.repeat(32), blockNumber: 77 });
  });

  it('is bounded: the oldest entries leave first', () => {
    const t = new CitrateOpTracker(3);
    for (let i = 0; i < 5; i++) t.noteFailed([`0x${i}`], 'r', true);
    expect(t.failure('0x0')).toBeUndefined();
    expect(t.failure('0x1')).toBeUndefined();
    expect(t.failure('0x4')?.reason).toBe('r');
    for (let i = 0; i < 5; i++) t.noteScanned(`0x${i}`, i);
    expect(t.scannedTo('0x1')).toBeUndefined();
    expect(t.scannedTo('0x4')).toBe(4);
  });

  it('an operation is known from its admission; a drop is kept with its reason', () => {
    const t = new CitrateOpTracker();
    expect(t.seen(HASH)).toBe(false);
    t.noteSeen(HASH);
    expect(t.seen(HASH.toUpperCase().replace('0X', '0x'))).toBe(true);
    expect(t.dropNote(HASH)).toBeUndefined();
    t.noteDropped(HASH, 'no longer valid at bundling:\nAA32 paymaster expired or not due');
    expect(t.dropNote(HASH)).toBe('no longer valid at bundling: AA32 paymaster expired or not due');
    // found on chain: nothing more to say about a drop
    t.noteFound(HASH);
    expect(t.dropNote(HASH)).toBeUndefined();
  });

  it('a reason never carries a URL (a node address may hold a credential)', () => {
    expect(citrateReasonText('missing response (url="https://user:secret@node.example:8545/v1/abc?key=xyz", code=SERVER_ERROR)')).toBe('missing response (url="[url]", code=SERVER_ERROR)');
    expect(citrateReasonText('could not reach http://10.0.0.5:8545 in time')).toBe('could not reach [url] in time');
    expect(citrateReasonText('wss://node/ws closed')).toBe('[url] closed');
  });

  it('reasons are one short line', () => {
    expect(citrateReasonText('a\nb\u0000c')).toBe('a b c');
    expect(citrateReasonText('')).toBe('no reason given');
    expect(citrateReasonText(undefined)).toBe('no reason given');
    expect(citrateReasonText('x'.repeat(900))).toHaveLength(300);
  });
});

describe('answers a client can read', () => {
  it('a refused bundle answers a coded error with the reason, not "pending"', () => {
    const e = citrateRefusalError(HASH, { reason: 'exceeds block gas limit', dropped: true, failures: 3 });
    expect(e.code).toBe(CITRATE_OP_REFUSED_CODE);
    expect(e.code).toBe(-32004);
    // one reason word a client can map, then the node's own words
    expect(e.message).toBe('op_dropped: exceeds block gas limit');
    expect(e.data).toEqual({ userOpHash: HASH, reason: 'exceeds block gas limit', dropped: true, failures: 3 });
    expect(citrateRefusalError(HASH, { reason: 'nonce too low', dropped: false, failures: 1 }).message).toBe('bundle_refused: nonce too low');
  });

  describe('no event on chain: the answer follows the mempool, not only the last record', () => {
    const APPROVAL = 'no longer valid at bundling: AA32 paymaster expired or not due';

    it('waiting, never refused: null (pending)', () => {
      const t = new CitrateOpTracker();
      t.noteSeen(HASH);
      expect(citrateNoReceiptAnswer(HASH, true, t)).toBeUndefined();
    });

    it('still in the mempool after a refused send: bundle_refused, with the count', () => {
      const t = new CitrateOpTracker();
      t.noteSeen(HASH);
      t.noteFailed([HASH], 'nonce too low', false);
      const e = citrateNoReceiptAnswer(HASH, true, t)!;
      expect(e.code).toBe(-32004);
      expect(e.message).toBe('bundle_refused: nonce too low');
      expect(e.data).toEqual({ userOpHash: HASH, reason: 'nonce too low', dropped: false, failures: 1, known: true });
    });

    it('refused, then left the mempool another way (its sponsor approval ran out): op_dropped, and why', () => {
      const t = new CitrateOpTracker();
      t.noteSeen(HASH);
      t.noteFailed([HASH], 'nonce too low', false);
      // before the fix this state answered "bundle_refused ... still waiting" for good
      t.noteDropped(HASH, APPROVAL);
      const e = citrateNoReceiptAnswer(HASH, false, t)!;
      expect(e.message).toBe(`op_dropped: ${APPROVAL} (the last send was refused: nonce too low)`);
      expect(e.data).toEqual({ userOpHash: HASH, reason: `${APPROVAL} (the last send was refused: nonce too low)`, dropped: true, failures: 1, known: true });
    });

    it('refused, then gone with no note of how: still op_dropped, never "waiting"', () => {
      const t = new CitrateOpTracker();
      t.noteSeen(HASH);
      t.noteFailed([HASH], 'nonce too low', false);
      const e = citrateNoReceiptAnswer(HASH, false, t)!;
      expect(e.message).toMatch(/^op_dropped: the operation is no longer in the mempool/);
      expect(e.message).toContain('(the last send was refused: nonce too low)');
      expect(e.data.dropped).toBe(true);
    });

    it('never refused, dropped at bundling (approval ran out before any send): op_dropped, and why', () => {
      const t = new CitrateOpTracker();
      t.noteSeen(HASH);
      t.noteDropped(HASH, APPROVAL);
      const e = citrateNoReceiptAnswer(HASH, false, t)!;
      expect(e.message).toBe(`op_dropped: ${APPROVAL}`);
      expect(e.data).toEqual({ userOpHash: HASH, reason: APPROVAL, dropped: true, failures: 0, known: true });
    });

    it('dropped by the send itself (the EntryPoint refused it): op_dropped with the EntryPoint reason', () => {
      const t = new CitrateOpTracker();
      t.noteSeen(HASH);
      t.noteFailed([HASH], 'the EntryPoint refused the operation: AA25 invalid account nonce', true);
      expect(citrateNoReceiptAnswer(HASH, false, t)!.message).toBe('op_dropped: the EntryPoint refused the operation: AA25 invalid account nonce');
    });

    it('sent and mined by this process, the event not visible yet: null (pending), not an error', () => {
      const t = new CitrateOpTracker();
      t.noteSeen(HASH);
      t.noteSent([HASH], '0x' + '22'.repeat(32), 77);
      expect(citrateNoReceiptAnswer(HASH, false, t)).toBeUndefined();
    });

    it('known, gone, nothing recorded: op_dropped (replaced or no longer valid), never null for good', () => {
      const t = new CitrateOpTracker();
      t.noteSeen(HASH);
      const e = citrateNoReceiptAnswer(HASH, false, t)!;
      expect(e.message).toMatch(/^op_dropped: the operation is no longer in the mempool/);
      expect(e.data.known).toBe(true);
    });

    it('no record at all (after a restart, or a hash never sent here): op_unknown, which is not a refusal', () => {
      const before = new CitrateOpTracker();
      before.noteSeen(HASH);
      before.noteFailed([HASH], 'nonce too low', false);
      // a restart: a new process, an empty mempool, an empty record
      const after = new CitrateOpTracker();
      const e = citrateNoReceiptAnswer(HASH, false, after)!;
      expect(e.code).toBe(-32004);
      expect(e.message).toMatch(/^op_unknown: this bundler has no record of the operation/);
      expect(e.message).toMatch(/in memory/);
      expect(e.message).not.toMatch(/refused|dropped/);
      expect(e.data).toEqual({ userOpHash: HASH, reason: 'op_unknown', dropped: false, failures: 0, known: false });
      // and the three words are distinct on the wire
      const words = [citrateNoReceiptAnswer(HASH, true, before)!, citrateNoReceiptAnswer(HASH, false, before)!, e].map((x) => x.message.split(':')[0]);
      expect(words).toEqual(['bundle_refused', 'op_dropped', 'op_unknown']);
    });

    it('in the mempool with no record (the record was evicted): null (pending)', () => {
      expect(citrateNoReceiptAnswer(HASH, true, new CitrateOpTracker())).toBeUndefined();
    });
  });

  it('an error always carries an integer code', () => {
    expect(citrateRpcError({ message: 'Missing/invalid userOpHash', code: -32602, data: { a: 1 } }, 'ignored')).toEqual({ message: 'Missing/invalid userOpHash', code: -32602, data: { a: 1 } });
    // an ethers provider error: its code is a word
    const provider = Object.assign(new Error('processing response error (body="...", url="http://node:8545")'), { code: 'SERVER_ERROR' });
    expect(citrateRpcError(provider, 'block range too large: 4000 blocks (max 1000)')).toEqual({ message: 'internal error: block range too large: 4000 blocks (max 1000)', code: -32603 });
    expect(citrateRpcError(new Error('boom'), 'boom')).toEqual({ message: 'internal error: boom', code: -32603 });
    expect(citrateRpcError(undefined, '')).toEqual({ message: 'internal error: no reason given', code: -32603 });
    expect(citrateRpcError({ code: 1.5, message: 'm' }, 't').code).toBe(-32603);
  });
});

describe('the patch wires it into the bundler', () => {
  it('the receipt lookup no longer asks from block 0', () => {
    const file = 'packages/bundler/src/UserOpMethodHandler.ts';
    expect(removedIn(file)).toContain('this.entryPoint.queryFilter(this.entryPoint.filters.UserOperationEvent(userOpHash))');
    const h = addedIn(file);
    expect(h).toContain('citrateFindOpEvent<UserOperationEventEvent>(userOpHash, {');
    expect(h).toContain('query: async (from, to) => await this.entryPoint.queryFilter(filter, from, to)');
    expect(h).toContain('}, citrateLogSettings(this.config))');
  });

  it('a receipt request with no event answers from the mempool and the record', () => {
    const h = addedIn('packages/bundler/src/UserOpMethodHandler.ts');
    expect(h).toContain('const refusal = citrateNoReceiptAnswer(userOpHash, this.execManager.citrateInMempool(userOpHash))');
    expect(h).toContain('throw new RpcError(refusal.message, refusal.code, refusal.data)');
    expect(h).not.toContain('citrateOps.failure(userOpHash)');
    const x = addedIn('packages/bundler/src/modules/ExecutionManager.ts');
    expect(x).toContain('citrateInMempool (userOpHash: string): boolean {');
    // an operation is known from the moment the mempool takes it
    expect(x).toContain('citrateOps.noteSeen(userOpHash)');
  });

  it('every way an operation leaves the mempool without a bundle is noted with its reason', () => {
    const b = addedIn('packages/bundler/src/modules/BundleManager.ts');
    // second validation (the usual end: the sponsor approval ran out)
    expect(b).toContain('citrateOps.noteDropped(entry.userOpHash, `no longer valid at bundling: ${citrateErrorText(e)}`)');
    // a banned paymaster or factory
    expect(b).toContain("citrateOps.noteDropped(entry.userOpHash, 'its paymaster or factory is banned by this bundler')");
    // replaced by a newer operation for the same sender and nonce
    const m = addedIn('packages/bundler/src/modules/MempoolManager.ts');
    expect(m).toContain("citrateOps.noteDropped(oldEntry.userOpHash, 'replaced by a newer operation for the same sender and nonce')");
  });

  it('past events are paged and the start moves past the tip', () => {
    const file = 'packages/bundler/src/modules/EventsManager.ts';
    expect(removedIn(file)).toContain('this.entryPoint.queryFilter({ address: this.entryPoint.address }, this.lastBlock)');
    const e = addedIn(file);
    expect(e).toContain('this.lastBlock = await citratePastEvents(');
    expect(e).toContain('queryFilter({ address: this.entryPoint.address }, from, to)');
    expect(addedIn('packages/bundler/src/modules/initServer.ts')).toContain('new EventsManager(entryPoint, mempoolManager, reputationManager, citrateLogSettings(config))');
  });

  it('every send outcome is kept by hash, and hashes come from the mempool (no chain call after a send)', () => {
    const file = 'packages/bundler/src/modules/BundleManager.ts';
    const b = addedIn(file);
    expect(b).toContain('const citrateHashes = this.citrateUserOpHashes(userOps)');
    expect(b).toContain('citrateOps.noteSent(citrateHashes, ret, rcpt.blockNumber)');
    expect(b).toContain('citrateOps.noteFailed(citrateHashes, citrateErrorText(e), citrateDropped)');
    expect(b).toContain('citrateOps.noteFailed([citrateHashes[opIndex]], `the EntryPoint refused the operation: ${reasonStr}`, true)');
    expect(b).toContain('entries.find(e => e.userOp === op)?.userOpHash ??');
    expect(b).toContain('userOpHashes: citrateHashes');
    expect(removedIn(file)).toContain('const hashes = await this.getUserOpHashes(userOps)');
  });

  it('the RPC server answers every error with an integer code', () => {
    expect(addedIn('packages/bundler/src/BundlerServer.ts')).toContain('const error = citrateRpcError(err, citrateErrorText(err))');
  });

  it('the settings are part of the config shape', () => {
    const cfg = addedIn('packages/bundler/src/BundlerConfig.ts');
    for (const k of ['citrateLogPageBlocks', 'citrateReceiptLookbackBlocks']) {
      expect(cfg).toContain(`${k}?: number`);
      expect(cfg).toContain(`${k}: ow.optional.number`);
    }
  });

  it('the image applies the patch after the gas patch, fail closed', () => {
    expect(DOCKERFILE).toContain('COPY patches/citrate-20-receipts.patch');
    expect(DOCKERFILE).toMatch(/git apply --check \/tmp\/citrate-20-receipts\.patch/);
    expect(DOCKERFILE).toContain('test -f packages/bundler/src/CitrateOps.ts');
    expect(DOCKERFILE).toContain('! grep -q "queryFilter(this.entryPoint.filters.UserOperationEvent(userOpHash))"');
    expect(DOCKERFILE.indexOf('citrate-20-receipts.patch')).toBeGreaterThan(DOCKERFILE.indexOf('git apply /tmp/citrate-10-gas-limits.patch'));
    expect(statSync(resolve(ROOT, 'ext', 'packages', 'bundler', 'src', 'CitrateOps.ts')).isFile()).toBe(true);
  });
});

function runEntrypoint(extraEnv: Record<string, string>) {
  const cfgDir = mkdtempSync(join(tmpdir(), 'bun-log-'));
  const res = spawnSync('sh', [ENTRYPOINT], {
    env: {
      ...process.env,
      MNEMONIC: 'test test test test test test test test test test test junk',
      NETWORK: 'https://rpc.citrate.ai',
      ENTRYPOINT: '0x6D4179b8D1e8A0E66EeFD1726782aAF7F519019C',
      BUNDLER_UNSAFE: 'true',
      GATE_REQUIRE_API_KEY: 'true',
      CITRATE_ENTRYPOINT_DRY_RUN: '1',
      CFG_DIR: cfgDir,
      ...extraEnv,
    },
    encoding: 'utf8',
  });
  const cfg = res.status === 0 ? (JSON.parse(readFileSync(join(cfgDir, 'bundler.config.json'), 'utf8')) as Record<string, unknown>) : undefined;
  return { ...res, cfg };
}

describe('the bundler config carries the log settings (entrypoint, compose)', () => {
  it('defaults', () => {
    const r = runEntrypoint({});
    expect(r.status).toBe(0);
    expect(r.cfg).toMatchObject({ citrateLogPageBlocks: 1000, citrateReceiptLookbackBlocks: 10_000 });
    expect(citrateLogSettings(r.cfg as never)).toEqual(CITRATE_LOG_DEFAULTS);
  });

  it('each is a setting; a bad value or a lookback below one page refuses the start', () => {
    const r = runEntrypoint({ BUNDLER_LOG_PAGE_BLOCKS: '500', BUNDLER_RECEIPT_LOOKBACK_BLOCKS: '20000' });
    expect(r.cfg).toMatchObject({ citrateLogPageBlocks: 500, citrateReceiptLookbackBlocks: 20_000 });
    const refused: Record<string, string>[] = [
      { BUNDLER_LOG_PAGE_BLOCKS: '0' },
      { BUNDLER_LOG_PAGE_BLOCKS: 'all' },
      { BUNDLER_RECEIPT_LOOKBACK_BLOCKS: '99999999' },
      { BUNDLER_RECEIPT_LOOKBACK_BLOCKS: '500' },
      // more than 100 pages of lookback: one lookup would be more than 100 node requests
      { BUNDLER_RECEIPT_LOOKBACK_BLOCKS: '100001' },
      { BUNDLER_LOG_PAGE_BLOCKS: '10', BUNDLER_RECEIPT_LOOKBACK_BLOCKS: '1001' },
    ];
    for (const env of refused) {
      const bad = runEntrypoint(env);
      expect(bad.status, JSON.stringify(env)).toBe(1);
      expect(bad.stderr).toMatch(/LOG-PAGE/);
    }
  });

  it('compose passes both through', () => {
    expect(COMPOSE).toContain('BUNDLER_LOG_PAGE_BLOCKS: ${BUNDLER_LOG_PAGE_BLOCKS:-1000}');
    expect(COMPOSE).toContain('BUNDLER_RECEIPT_LOOKBACK_BLOCKS: ${BUNDLER_RECEIPT_LOOKBACK_BLOCKS:-10000}');
  });
});
