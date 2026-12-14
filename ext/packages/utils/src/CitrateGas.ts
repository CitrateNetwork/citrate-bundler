/**
 * Citrate gas settings and arithmetic for the bundler (copied over the pinned upstream by the
 * Dockerfile; exported from @account-abstraction/utils by patches/bundler-gas-limits.patch).
 *
 * Every number the bundler needs to agree on with the node, the gate and the sponsor is a named
 * setting here, read from the generated bundler.config.json (scripts/citrate-bundler-entrypoint.sh):
 *
 *   citrateBlockGasCeiling    the node's per-block gas ceiling; a transaction above it is refused
 *   citrateSimulationGasCap   the most gas the node lets one eth_call / eth_estimateGas name
 *   citrateBundleGasOverhead  fixed gas added to a handleOps transaction over its operations' limits
 *
 * This file imports nothing, so the same source runs under the upstream build (ES2017, CommonJS)
 * and under this repository's tests (gate/tests/bundler-gas.test.ts).
 */

/** Gas of a transaction before any data (EVM intrinsic). */
export const CITRATE_TX_BASE_GAS = 21000
/** Gas per zero / non-zero byte of transaction data (EIP-2028). */
export const CITRATE_ZERO_BYTE_GAS = 4
export const CITRATE_NONZERO_BYTE_GAS = 16
/** EntryPoint v0.7 INNER_GAS_OVERHEAD: gas the inner call frame needs beyond its own limits. */
export const CITRATE_INNER_GAS_OVERHEAD = 10000

export interface CitrateGasSettings {
  citrateBlockGasCeiling: number
  citrateSimulationGasCap: number
  citrateBundleGasOverhead: number
}

/** Defaults: the node's 30M block ceiling and 50M RPC gas cap; 100k of fixed handleOps overhead. */
export const CITRATE_GAS_DEFAULTS: CitrateGasSettings = {
  citrateBlockGasCeiling: 30000000,
  citrateSimulationGasCap: 50000000,
  citrateBundleGasOverhead: 100000
}

/** The settings in `config` (each a positive safe integer), the default for any that is absent. */
export function citrateGasSettings (config: Partial<CitrateGasSettings> | undefined): CitrateGasSettings {
  const out: CitrateGasSettings = { ...CITRATE_GAS_DEFAULTS }
  const keys: Array<keyof CitrateGasSettings> = ['citrateBlockGasCeiling', 'citrateSimulationGasCap', 'citrateBundleGasOverhead']
  for (const k of keys) {
    const v = config == null ? undefined : config[k]
    if (v == null) continue
    if (typeof v !== 'number' || !Number.isSafeInteger(v) || v <= 0) {
      throw new Error(`${k} must be a positive integer (got ${String(v)})`)
    }
    out[k] = v
  }
  return out
}

/** A gas quantity from a number, a decimal or 0x string, or an object with toString (BigNumber). */
export function citrateGasNumber (v: any, name = 'gas'): number {
  if (v == null || v === '0x') return 0
  const n = typeof v === 'number' ? v : Number(typeof v === 'string' ? v : v.toString())
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new Error(`${name} is not a gas quantity`)
  }
  return n
}

/** Intrinsic gas of a transaction (or a top-level eth_call) that carries `dataHex`. */
export function citrateIntrinsicGas (dataHex: string): number {
  if (typeof dataHex !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(dataHex)) {
    throw new Error('data must be 0x-prefixed even-length hex')
  }
  let zero = 0
  const bytes = (dataHex.length - 2) / 2
  for (let i = 2; i < dataHex.length; i += 2) {
    if (dataHex.charCodeAt(i) === 48 && dataHex.charCodeAt(i + 1) === 48) zero++
  }
  return CITRATE_TX_BASE_GAS + zero * CITRATE_ZERO_BYTE_GAS + (bytes - zero) * CITRATE_NONZERO_BYTE_GAS
}

/** The gas fields of an operation in the unpacked v0.7 form (absent = 0). */
export interface CitrateOpGasFields {
  preVerificationGas?: any
  verificationGasLimit?: any
  callGasLimit?: any
  paymasterVerificationGasLimit?: any
  paymasterPostOpGasLimit?: any
}

/** The most gas one operation may use: the sum of its five limits. */
export function citrateOpGasLimit (op: CitrateOpGasFields): number {
  return citrateGasNumber(op.preVerificationGas, 'preVerificationGas') +
    citrateGasNumber(op.verificationGasLimit, 'verificationGasLimit') +
    citrateGasNumber(op.callGasLimit, 'callGasLimit') +
    citrateGasNumber(op.paymasterVerificationGasLimit, 'paymasterVerificationGasLimit') +
    citrateGasNumber(op.paymasterPostOpGasLimit, 'paymasterPostOpGasLimit')
}

/**
 * Gas to name on an eth_call that simulates `op` with call data `dataHex`: the data's own
 * intrinsic cost plus the operation's limits, never above the node's cap. The node charges the
 * intrinsic cost inside an eth_call and, when no gas is named, simulates with a small default
 * that a large operation's data alone exceeds.
 */
export function citrateSimulationGas (dataHex: string, op: CitrateOpGasFields, settings: CitrateGasSettings): number {
  return Math.min(settings.citrateSimulationGasCap, citrateIntrinsicGas(dataHex) + citrateOpGasLimit(op))
}

/**
 * Gas the EntryPoint needs on top of `inner` (callGasLimit + postOp gas + its own 10,000) before
 * it runs one operation. EntryPoint v0.7 runs the operation in a call to itself, which forwards
 * all but 1/64th, and inside that call requires gasleft * 63 / 64 >= inner (else AA95 and the
 * whole bundle reverts). So two 1/64ths are kept back, not one: the gas before the self-call
 * must be at least inner * (64/63)^2.
 */
export function citrateInnerCallReserve (inner: number): number {
  const insideSelfCall = Math.ceil(inner * 64 / 63)
  const beforeSelfCall = Math.ceil(insideSelfCall * 64 / 63)
  // one more unit per division: the EVM rounds both of its divisions down
  return beforeSelfCall + 2 - inner
}

/**
 * The gas limit of one handleOps transaction: the operations' own limits, what the EntryPoint
 * keeps back around each inner call (citrateInnerCallReserve), and the fixed overhead; never
 * above the block ceiling (the node refuses such a transaction, so it could never be included).
 * A sum that the ceiling cuts short may leave an operation short: the pre-flight call made with
 * this same limit before the send (citratePreflightParams) then fails and nothing is sent.
 */
export function citrateBundleGasLimit (ops: CitrateOpGasFields[], settings: CitrateGasSettings): number {
  return Math.min(settings.citrateBlockGasCeiling, citrateBundleGasNeed(ops, settings))
}

/** What citrateBundleGasLimit would be with no block ceiling: a bundle whose need is above the ceiling cannot run. */
export function citrateBundleGasNeed (ops: CitrateOpGasFields[], settings: CitrateGasSettings): number {
  if (ops.length === 0) throw new Error('a bundle needs at least one operation')
  let total = settings.citrateBundleGasOverhead
  for (const op of ops) {
    const inner = citrateGasNumber(op.callGasLimit, 'callGasLimit') +
      citrateGasNumber(op.paymasterPostOpGasLimit, 'paymasterPostOpGasLimit') + CITRATE_INNER_GAS_OVERHEAD
    total += citrateOpGasLimit(op) + CITRATE_INNER_GAS_OVERHEAD + citrateInnerCallReserve(inner)
  }
  return total
}

/**
 * The figure the bundle gas limit (maxBundleGas) is compared with for one operation: the gas its
 * validation used (preOpGas, which contains preVerificationGas) plus its callGasLimit. A value
 * that is not a gas quantity (absent, negative, beyond a safe integer) gives Infinity, so it is
 * above every limit.
 */
export function citrateOpBundleGas (preOpGas: any, callGasLimit: any): number {
  if (preOpGas == null || callGasLimit == null) return Infinity
  try {
    const sum = citrateGasNumber(preOpGas, 'preOpGas') + citrateGasNumber(callGasLimit, 'callGasLimit')
    return Number.isSafeInteger(sum) ? sum : Infinity
  } catch (_) {
    return Infinity
  }
}

/**
 * Why an operation whose own figure is `opGas` can be in no bundle, or undefined when it can.
 * One bundle holds operations up to maxBundleGas in total, so an operation above it alone never
 * fits. It is refused when it is submitted, and if it is ever met while a bundle is filled it
 * leaves the mempool and the operations behind it are still looked at: such an operation never
 * waits in front of others.
 */
export function citrateBundleGasRefusal (opGas: number, maxBundleGas: number): string | undefined {
  if (!Number.isSafeInteger(maxBundleGas) || maxBundleGas <= 0) {
    throw new Error(`maxBundleGas must be a positive integer (got ${String(maxBundleGas)})`)
  }
  const counted = Number.isSafeInteger(opGas) && opGas >= 0
  if (counted && opGas <= maxBundleGas) return undefined
  const figure = counted ? String(opGas) : 'not a gas quantity this bundler can count'
  return `the operation alone is above the bundle gas limit: validation gas plus callGasLimit is ${figure}, one bundle carries at most ${maxBundleGas}; send it with a lower callGasLimit`
}

/**
 * The eth_call that runs a populated handleOps transaction before it is sent: the same data, the
 * same sender and the same explicit gas limit. With an explicit limit the signer asks the node for
 * no estimate, so this call is the only run of the bundle before it is mined: a bundle the
 * EntryPoint refuses fails here with FailedOp(opIndex, reason) and is never sent.
 */
export function citratePreflightParams (
  tx: { to?: string, data?: any, gasLimit?: any },
  from: string
): [{ from: string, to: string, data: string, gas: string }, string] {
  if (typeof tx.to !== 'string' || typeof tx.data !== 'string' || tx.gasLimit == null) {
    throw new Error('pre-flight needs a transaction with to, data and an explicit gasLimit')
  }
  const gas = citrateGasNumber(tx.gasLimit, 'gasLimit')
  if (gas <= 0) throw new Error('pre-flight needs a positive gasLimit')
  return [{ from, to: tx.to, data: tx.data, gas: '0x' + gas.toString(16) }, 'latest']
}

/** The text of a node or provider error, without assuming any shape (bounded). */
export function citrateErrorText (e: any): string {
  let msg: any
  try {
    const body = e?.error?.error?.body ?? e?.error?.body ?? e?.body
    if (typeof body === 'string') {
      msg = JSON.parse(body)?.error?.message
    }
  } catch (_) {
    msg = undefined
  }
  msg = msg ?? e?.error?.error?.message ?? e?.error?.message ?? e?.reason ?? e?.message ?? String(e)
  return String(msg).slice(0, 300)
}

/** Revert data carried by a node or provider error, or undefined when it carries none. */
export function citrateRevertData (e: any): string | undefined {
  const candidates = [e?.data?.data, e?.data, e?.error?.data?.data, e?.error?.data, e?.error?.error?.data?.data, e?.error?.error?.data]
  try {
    const body = e?.error?.error?.body ?? e?.error?.body ?? e?.body
    if (typeof body === 'string') {
      const j = JSON.parse(body)
      candidates.push(j?.error?.data?.data, j?.error?.data)
    }
  } catch (_) {
    // no JSON body
  }
  for (const c of candidates) {
    if (typeof c === 'string' && /^0x([0-9a-fA-F]{2}){4,}$/.test(c)) return c
  }
  return undefined
}
