// Citrate: receipts, past events and send outcomes on a node that answers eth_getLogs only for
// a bounded block range. Dependency-free on purpose: the bundler imports it, and the gate's
// tests (gate/tests/bundler-receipts.test.ts) run this same source.

export interface CitrateLogSettings {
  /** most blocks one eth_getLogs request spans */
  citrateLogPageBlocks: number
  /** how far back from the tip a receipt or past-event scan looks */
  citrateReceiptLookbackBlocks: number
}

export const CITRATE_LOG_DEFAULTS: CitrateLogSettings = {
  citrateLogPageBlocks: 1000,
  citrateReceiptLookbackBlocks: 10000
}

/** Blocks under the tip a finished scan looks at again (a block that fills in late). */
export const CITRATE_RESCAN_BLOCKS = 16

/** JSON-RPC error code of eth_getUserOperationReceipt for an operation whose bundle was refused. */
export const CITRATE_OP_REFUSED_CODE = -32004

/** Most pages one receipt lookup may span: the lookback is at most this many pages. */
export const CITRATE_MAX_LOOKBACK_PAGES = 100

/** Most operations the tracker remembers per map; the oldest leave first. */
export const CITRATE_TRACKED_OPS = 4096

/** The log settings of a bundler config; a missing value takes its default. */
export function citrateLogSettings (config?: Partial<CitrateLogSettings> | null): CitrateLogSettings {
  const out: CitrateLogSettings = { ...CITRATE_LOG_DEFAULTS }
  for (const key of Object.keys(CITRATE_LOG_DEFAULTS) as Array<keyof CitrateLogSettings>) {
    const v = config?.[key]
    if (v == null) continue
    if (!Number.isSafeInteger(v) || v <= 0) {
      throw new Error(`${key} must be a positive integer (got ${String(v)})`)
    }
    out[key] = v
  }
  if (out.citrateReceiptLookbackBlocks < out.citrateLogPageBlocks) {
    throw new Error('citrateReceiptLookbackBlocks must not be below citrateLogPageBlocks')
  }
  if (out.citrateReceiptLookbackBlocks > out.citrateLogPageBlocks * CITRATE_MAX_LOOKBACK_PAGES) {
    throw new Error(`citrateReceiptLookbackBlocks must be at most ${CITRATE_MAX_LOOKBACK_PAGES} pages of citrateLogPageBlocks (one lookup is one node request per page)`)
  }
  return out
}

/** [from, to] split into inclusive windows of at most `page` blocks, oldest first. */
export function citrateLogWindows (from: number, to: number, page: number): Array<[number, number]> {
  if (!Number.isSafeInteger(from) || !Number.isSafeInteger(to) || from < 0) {
    throw new Error(`not a block range: ${String(from)}..${String(to)}`)
  }
  if (!Number.isSafeInteger(page) || page <= 0) {
    throw new Error(`not a page size: ${String(page)}`)
  }
  const out: Array<[number, number]> = []
  for (let a = from; a <= to; a += page) {
    out.push([a, Math.min(to, a + page - 1)])
  }
  return out
}

export interface CitrateSentOp {
  transactionHash: string
  blockNumber?: number
}

export interface CitrateOpFailure {
  /** why the bundle carrying the operation did not go through, in the node's or the EntryPoint's words */
  reason: string
  /** true when the operation left the mempool (it will not be sent again) */
  dropped: boolean
  /** failed sends seen for this operation */
  failures: number
}

/**
 * A short, single-line reason: control characters out, any URL replaced (a provider error can
 * quote the node address, and an address can hold a credential), at most 300 characters.
 */
export function citrateReasonText (text: unknown): string {
  // eslint-disable-next-line no-control-regex
  const s = String(text ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\b(?:https?|wss?):\/\/[^\s"'<>)]+/gi, '[url]').trim()
  return (s === '' ? 'no reason given' : s).slice(0, 300)
}

/**
 * What the bundler knows of the operations it handled, by userOpHash: where a sent bundle
 * landed, why a bundle was refused, and how far a receipt scan already looked. In memory and
 * bounded: a restart forgets it, and the receipt scan then finds an included operation again.
 */
export class CitrateOpTracker {
  private readonly sent = new Map<string, CitrateSentOp>()
  private readonly failed = new Map<string, CitrateOpFailure>()
  private readonly scanned = new Map<string, number>()
  private readonly known = new Map<string, true>()
  private readonly drops = new Map<string, string>()

  constructor (readonly max: number = CITRATE_TRACKED_OPS) {}

  private put<T> (map: Map<string, T>, hash: string, value: T): void {
    const key = hash.toLowerCase()
    map.delete(key)
    map.set(key, value)
    while (map.size > this.max) {
      const oldest = map.keys().next().value
      if (oldest === undefined) break
      map.delete(oldest)
    }
  }

  /** the bundle carrying these operations was mined */
  noteSent (hashes: string[], transactionHash: string, blockNumber?: number): void {
    for (const h of hashes) {
      this.put(this.sent, h, { transactionHash, blockNumber })
      this.failed.delete(h.toLowerCase())
    }
  }

  /** the bundle carrying these operations was refused */
  noteFailed (hashes: string[], reason: unknown, dropped: boolean): void {
    for (const h of hashes) {
      const failures = (this.failed.get(h.toLowerCase())?.failures ?? 0) + 1
      this.put(this.failed, h, { reason: citrateReasonText(reason), dropped, failures })
    }
  }

  /** the mempool took the operation: from here on this process knows the hash */
  noteSeen (hash: string): void {
    this.put(this.known, hash, true)
  }

  /** the operation left the mempool without a bundle (no longer valid, banned entity, replaced) */
  noteDropped (hash: string, reason: unknown): void {
    this.put(this.drops, hash, citrateReasonText(reason))
  }

  noteScanned (hash: string, block: number): void {
    this.put(this.scanned, hash, block)
  }

  /** the operation was found on chain: nothing more to remember about scanning or failing */
  noteFound (hash: string): void {
    this.scanned.delete(hash.toLowerCase())
    this.failed.delete(hash.toLowerCase())
    this.drops.delete(hash.toLowerCase())
  }

  seen (hash: string): boolean {
    return this.known.has(hash.toLowerCase())
  }

  dropNote (hash: string): string | undefined {
    return this.drops.get(hash.toLowerCase())
  }

  sentOp (hash: string): CitrateSentOp | undefined {
    return this.sent.get(hash.toLowerCase())
  }

  failure (hash: string): CitrateOpFailure | undefined {
    return this.failed.get(hash.toLowerCase())
  }

  scannedTo (hash: string): number | undefined {
    return this.scanned.get(hash.toLowerCase())
  }
}

/** The one tracker of this process (BundleManager writes it, the RPC handler reads it). */
export const citrateOps = new CitrateOpTracker()

export interface CitrateLogSource<T> {
  /** the chain's latest block number */
  tip: () => Promise<number>
  /** the matching logs of the inclusive block range, in chain order */
  query: (fromBlock: number, toBlock: number) => Promise<T[]>
}

/**
 * The UserOperationEvent of one operation, or undefined when the chain shows none inside the
 * lookback. Never asks the node for more than one page of blocks: first the block the bundle
 * was mined in (when this process sent it), then pages from the tip backward. A scan that found
 * nothing is remembered, so asking again only looks at the blocks since.
 */
export async function citrateFindOpEvent<T> (
  userOpHash: string,
  source: CitrateLogSource<T>,
  settings: CitrateLogSettings = CITRATE_LOG_DEFAULTS,
  tracker: CitrateOpTracker = citrateOps
): Promise<T | undefined> {
  const sent = tracker.sentOp(userOpHash)
  if (sent?.blockNumber != null) {
    const events = await source.query(sent.blockNumber, sent.blockNumber)
    if (events.length > 0) {
      tracker.noteFound(userOpHash)
      return events[0]
    }
  }
  const tip = await source.tip()
  const floor = Math.max(0, tip - settings.citrateReceiptLookbackBlocks + 1)
  const already = tracker.scannedTo(userOpHash)
  const from = already == null ? floor : Math.max(floor, Math.min(already, tip) - CITRATE_RESCAN_BLOCKS + 1)
  // newest page first: a receipt is asked for soon after the send
  const page = settings.citrateLogPageBlocks
  for (let b = tip; b >= from; b -= page) {
    const a = Math.max(from, b - page + 1)
    const events = await source.query(a, b)
    if (events.length > 0) {
      tracker.noteFound(userOpHash)
      return events[0]
    }
  }
  tracker.noteScanned(userOpHash, tip)
  return undefined
}

/**
 * Hand every EntryPoint event since `lastBlock` to `handle`, one page of blocks per request,
 * and answer the block the next run starts from (always past the tip it saw, so a quiet chain
 * never leaves a range too wide to ask for). A start further back than the lookback is moved
 * up to it and reported through `warn`.
 */
export async function citratePastEvents<T> (
  lastBlock: number | undefined,
  source: CitrateLogSource<T>,
  handle: (event: T) => void,
  settings: CitrateLogSettings = CITRATE_LOG_DEFAULTS,
  warn: (message: string) => void = () => {}
): Promise<number> {
  const tip = await source.tip()
  let from = lastBlock ?? Math.max(1, tip - settings.citrateLogPageBlocks + 1)
  const floor = tip - settings.citrateReceiptLookbackBlocks + 1
  if (from < floor) {
    warn(`past events: blocks ${from}..${floor - 1} are older than the lookback and are not scanned`)
    from = floor
  }
  for (const [a, b] of citrateLogWindows(from, tip, settings.citrateLogPageBlocks)) {
    for (const event of await source.query(a, b)) {
      handle(event)
    }
  }
  return Math.max(from, tip + 1)
}

/**
 * Where the next past-event scan starts after an event from `eventBlock` was handled. The live
 * listener and the scan hand events to the same handler, and the listener can deliver an old
 * block after the scan went past it: the start only ever moves forward, so no event is handed
 * over twice.
 */
export function citrateNextScanStart (lastBlock: number | undefined, eventBlock: number): number {
  return Math.max(lastBlock ?? 0, eventBlock + 1)
}

export interface CitrateNoReceipt {
  message: string
  code: number
  data: { userOpHash: string, reason: string, dropped: boolean, failures: number, known: boolean }
}

/**
 * What eth_getUserOperationReceipt answers when the chain shows no event for the operation:
 * undefined (the caller answers null: the operation is waiting, or its bundle was mined and the
 * event is not visible yet), or a coded error whose message starts with one word a client maps.
 *   bundle_refused  the last send was refused; the operation is still in the mempool
 *   op_dropped      the operation left the mempool and will not be sent (send a new one)
 *   op_unknown      this process has no record of the hash: not a refusal. The record is in
 *                   memory, so this is the answer for every earlier operation after a restart.
 * `inMempool` decides between the first two: a refusal on record says nothing about now, and an
 * operation usually leaves later, when its sponsor approval runs out.
 */
export function citrateNoReceiptAnswer (userOpHash: string, inMempool: boolean, tracker: CitrateOpTracker = citrateOps): CitrateNoReceipt | undefined {
  const failure = tracker.failure(userOpHash)
  const answer = (word: string, reason: string, dropped: boolean, known: boolean): CitrateNoReceipt => ({
    message: word === reason ? `${word}: this bundler has no record of the operation and found no event for it inside its lookback (its record is in memory and does not survive a restart); if a bundle already carried it, it can still be included, otherwise send it again` : `${word}: ${reason}`,
    code: CITRATE_OP_REFUSED_CODE,
    data: { userOpHash, reason, dropped, failures: failure?.failures ?? 0, known }
  })
  if (inMempool) {
    return failure == null ? undefined : answer('bundle_refused', failure.reason, false, true)
  }
  if (failure?.dropped === true) {
    return answer('op_dropped', failure.reason, true, true)
  }
  const note = tracker.dropNote(userOpHash)
  if (failure != null) {
    const how = note ?? 'the operation is no longer in the mempool (it stopped being valid, or a newer one replaced it)'
    return answer('op_dropped', citrateReasonText(`${how} (the last send was refused: ${failure.reason})`), true, true)
  }
  if (note != null) {
    return answer('op_dropped', note, true, true)
  }
  if (tracker.sentOp(userOpHash) != null) {
    return undefined
  }
  if (tracker.seen(userOpHash)) {
    return answer('op_dropped', 'the operation is no longer in the mempool (it stopped being valid, or a newer one replaced it)', true, true)
  }
  return answer('op_unknown', 'op_unknown', false, false)
}

/** The JSON-RPC error of a receipt request for an operation whose bundle was refused. */
export function citrateRefusalError (userOpHash: string, failure: CitrateOpFailure): { message: string, code: number, data: { userOpHash: string, reason: string, dropped: boolean, failures: number } } {
  // One reason word a client can map, then the node's or the EntryPoint's own words:
  // op_dropped = the operation left the mempool (send it again); bundle_refused = the last
  // send was refused and the operation is still waiting to be sent.
  const word = failure.dropped ? 'op_dropped' : 'bundle_refused'
  return {
    message: `${word}: ${failure.reason}`,
    code: CITRATE_OP_REFUSED_CODE,
    data: { userOpHash, reason: failure.reason, dropped: failure.dropped, failures: failure.failures }
  }
}

/**
 * The error member of a JSON-RPC answer. An error raised with an integer code keeps its code,
 * message and data. Anything else (a provider error whose code is a word, a plain Error) is
 * answered as -32603 with `text`, so a client always gets a code it can read.
 */
export function citrateRpcError (err: any, text: string): { message: string, code: number, data?: unknown } {
  if (Number.isInteger(err?.code)) {
    return { message: String(err.message ?? text), data: err.data, code: err.code }
  }
  return { message: `internal error: ${citrateReasonText(text)}`, code: -32603 }
}
