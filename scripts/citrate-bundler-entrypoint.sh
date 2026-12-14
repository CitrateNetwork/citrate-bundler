#!/bin/sh
# citrate-bundler entrypoint.
#
# Templates the upstream eth-infinitism bundler's
# localconfig/bundler.config.json + mnemonic.txt from compose env vars,
# enforces the BUN-B-001 boot guard, then execs the real bundler.
#
# The upstream bundler reads its config from disk (the only injection point
# is `--config <path>`); we write the file at boot rather than baking it in
# so secrets stay out of the image.
#
# Testable in isolation: set CITRATE_ENTRYPOINT_DRY_RUN=1 to write the
# config + run the boot guard and print (rather than exec) the launch
# command. CFG_DIR is overridable so tests can template into a temp dir.
set -eu

: "${MNEMONIC:?MNEMONIC env required (12-word BIP-39)}"
: "${NETWORK:?NETWORK env required (chain JSON-RPC URL)}"
: "${ENTRYPOINT:?ENTRYPOINT env required (chain EntryPoint address)}"
: "${PORT:=3000}"
: "${BENEFICIARY:=}"
: "${AUTO_BUNDLE_INTERVAL:=3}"
: "${CFG_DIR:=/app/packages/bundler/localconfig}"

# TOK1B zero-fee EOA mode (citrate-chain tok1b_eoa): the bundler EOA holds no SALT and its
# handleOps must carry zero fees (E-4); the EntryPoint's gas refund goes to BENEFICIARY, which
# must hold code (E-6: SALT may not land at a codeless address), so it is required here and
# the bundler's preflight refuses a beneficiary without code. "true" or "false" only.
: "${BUNDLER_ZERO_FEE_EOA:=false}"
case "${BUNDLER_ZERO_FEE_EOA}" in
  true|false) ;;
  *)
    echo "FATAL [TOK1B-EOA]: BUNDLER_ZERO_FEE_EOA must be true or false (got '${BUNDLER_ZERO_FEE_EOA}')." >&2
    exit 1
    ;;
esac
if [ "${BUNDLER_ZERO_FEE_EOA}" = "true" ] && [ -z "${BENEFICIARY}" ]; then
  echo "FATAL [TOK1B-EOA]: BUNDLER_ZERO_FEE_EOA=true needs BENEFICIARY (BUNDLER_BENEFICIARY in .env):" >&2
  echo "  a PQ account (an address with code) that receives the EntryPoint's gas refund. Left" >&2
  echo "  empty, the bundler would pay it to its own codeless EOA and every handleOps would revert." >&2
  exit 1
fi

# --unsafe skips the bundler's debug_traceCall full-validation step: NO
# ERC-7562 opcode/storage-access checking and NO entity stake checking.
# Default true because chain 40204 RPC does not yet expose debug_traceCall.
# When the Citrate node gains debug_traceCall, set BUNDLER_UNSAFE=false.
: "${BUNDLER_UNSAFE:=true}"

# Mirror of the gate sidecar's GATE_REQUIRE_API_KEY. When true, the /rpc
# front door mandates a bk_ API key, so the endpoint is not anonymous.
: "${GATE_REQUIRE_API_KEY:=false}"

# ---- BUN-B-001 boot guard ---------------------------------------------------
# Refuse to start in unsafe mode on an anonymous (open) RPC front door.
# --unsafe disables all ERC-7562 checking; without a mandatory API key any
# internet client can submit UserOps that pass off-chain simulation and then
# revert on-chain, burning the operator EOA's gas one transaction at a time
# (funds-loss DoS). Unsafe mode is only permissible when the gate makes the
# API key mandatory (GATE_REQUIRE_API_KEY=true) and egress is restricted.
if [ "${BUNDLER_UNSAFE}" = "true" ] && [ "${GATE_REQUIRE_API_KEY}" != "true" ]; then
  echo "FATAL [BUN-B-001]: refusing to start." >&2
  echo "  --unsafe (no ERC-7562 opcode/storage/stake checking) on an anonymous" >&2
  echo "  RPC front door is a funds-loss DoS: any client can feed the bundler" >&2
  echo "  UserOps that pass off-chain simulation and revert on-chain, burning" >&2
  echo "  the operator EOA's gas per op." >&2
  echo "  Fix ONE of:" >&2
  echo "    - GATE_REQUIRE_API_KEY=true   (mandate a bk_ key + restrict egress), or" >&2
  echo "    - BUNDLER_UNSAFE=false        (once chain 40204 exposes debug_traceCall)." >&2
  exit 1
fi

# ---- PBA-L3b-I04 boot guard ------------------------------------------------
# GATE_SELF_SERVE_KEYS declares that bk_ keys can be minted by anyone (the
# auth.citrate.ai self-serve surface) rather than only by the operator. A key
# anyone can mint for themselves is not a gate, so with --unsafe it reopens the
# BUN-B-001 funds-loss DoS above. Refuse that combination outright. Anything but
# an explicit "false" (or unset) counts as on, so a typo fails closed. `=` not
# `:=`: a variable that is SET but empty stays empty and so counts as on, the
# same verdict the gate's loadConfig reaches (verifier nit on PBA-L3b-I04).
: "${GATE_SELF_SERVE_KEYS=false}"
if [ "${BUNDLER_UNSAFE}" = "true" ] && [ "${GATE_SELF_SERVE_KEYS}" != "false" ]; then
  echo "FATAL [PBA-L3b-I04]: refusing to start." >&2
  echo "  GATE_SELF_SERVE_KEYS=${GATE_SELF_SERVE_KEYS} with --unsafe: a bk_ key anyone can" >&2
  echo "  mint is an anonymous front door, which BUN-B-001 forbids for --unsafe." >&2
  echo "  Fix ONE of:" >&2
  echo "    - GATE_SELF_SERVE_KEYS=false  (operator-issued keys only), or" >&2
  echo "    - BUNDLER_UNSAFE=false        (once chain 40204 exposes debug_traceCall)." >&2
  exit 1
fi

# ---- Mint gas settings (MINT-GAS) -------------------------------------------
# One place for the numbers the bundler must agree on with the node, the gate and the sponsor
# (DEPLOY.md "Mint gas settings"). A STARK membership mint op is declared at about 25M gas
# (~10M of calldata for the ~630 KB op, the 0x0131 verify, memory copies):
#   BUNDLER_BLOCK_GAS_CEILING    the node's per-block gas ceiling (it refuses a transaction above it)
#   BUNDLER_MAX_BUNDLE_GAS       most gas of the ops in one handleOps (maxBundleGas)
#   BUNDLER_BUNDLE_GAS_OVERHEAD  fixed gas a handleOps transaction gets over its ops' limits
#   BUNDLER_SIMULATION_GAS_CAP   most gas the node lets one eth_call / eth_estimateGas name
# The per-op cap of the gate and the sponsor (28M) must stay below BUNDLER_MAX_BUNDLE_GAS.
: "${BUNDLER_BLOCK_GAS_CEILING:=30000000}"
: "${BUNDLER_MAX_BUNDLE_GAS:=29000000}"
: "${BUNDLER_BUNDLE_GAS_OVERHEAD:=100000}"
: "${BUNDLER_SIMULATION_GAS_CAP:=50000000}"
for citrate_gas_name in BUNDLER_BLOCK_GAS_CEILING BUNDLER_MAX_BUNDLE_GAS BUNDLER_BUNDLE_GAS_OVERHEAD BUNDLER_SIMULATION_GAS_CAP; do
  eval "citrate_gas_value=\${${citrate_gas_name}}"
  case "${citrate_gas_value}" in
    ''|0*|*[!0-9]*)
      echo "FATAL [MINT-GAS]: ${citrate_gas_name} must be a positive integer (got '${citrate_gas_value}')." >&2
      exit 1
      ;;
  esac
  if [ "${#citrate_gas_value}" -gt 9 ]; then
    echo "FATAL [MINT-GAS]: ${citrate_gas_name} is out of range (got '${citrate_gas_value}')." >&2
    exit 1
  fi
done
if [ "$((BUNDLER_MAX_BUNDLE_GAS + BUNDLER_BUNDLE_GAS_OVERHEAD))" -gt "${BUNDLER_BLOCK_GAS_CEILING}" ]; then
  echo "FATAL [MINT-GAS]: BUNDLER_MAX_BUNDLE_GAS + BUNDLER_BUNDLE_GAS_OVERHEAD must not exceed" >&2
  echo "  BUNDLER_BLOCK_GAS_CEILING (${BUNDLER_BLOCK_GAS_CEILING}): the node refuses a transaction above it." >&2
  exit 1
fi
# Log paging (LOG-PAGE): the node answers eth_getLogs for a bounded block range only.
#   BUNDLER_LOG_PAGE_BLOCKS          most blocks one eth_getLogs request spans
#   BUNDLER_RECEIPT_LOOKBACK_BLOCKS  how far back from the tip a receipt lookup scans
: "${BUNDLER_LOG_PAGE_BLOCKS:=1000}"
: "${BUNDLER_RECEIPT_LOOKBACK_BLOCKS:=10000}"
for citrate_log_name in BUNDLER_LOG_PAGE_BLOCKS BUNDLER_RECEIPT_LOOKBACK_BLOCKS; do
  eval "citrate_log_value=\${${citrate_log_name}}"
  case "${citrate_log_value}" in
    ''|0*|*[!0-9]*)
      echo "FATAL [LOG-PAGE]: ${citrate_log_name} must be a positive integer (got '${citrate_log_value}')." >&2
      exit 1
      ;;
  esac
  if [ "${#citrate_log_value}" -gt 7 ]; then
    echo "FATAL [LOG-PAGE]: ${citrate_log_name} is out of range (got '${citrate_log_value}')." >&2
    exit 1
  fi
done
if [ "${BUNDLER_RECEIPT_LOOKBACK_BLOCKS}" -lt "${BUNDLER_LOG_PAGE_BLOCKS}" ]; then
  echo "FATAL [LOG-PAGE]: BUNDLER_RECEIPT_LOOKBACK_BLOCKS must not be below BUNDLER_LOG_PAGE_BLOCKS." >&2
  exit 1
fi
# One receipt lookup is one node request per page: at most 100 pages of lookback.
if [ "${BUNDLER_RECEIPT_LOOKBACK_BLOCKS}" -gt "$((BUNDLER_LOG_PAGE_BLOCKS * 100))" ]; then
  echo "FATAL [LOG-PAGE]: BUNDLER_RECEIPT_LOOKBACK_BLOCKS must be at most 100 x BUNDLER_LOG_PAGE_BLOCKS" >&2
  echo "  (got ${BUNDLER_RECEIPT_LOOKBACK_BLOCKS} with pages of ${BUNDLER_LOG_PAGE_BLOCKS}): one lookup would be more than 100 node requests." >&2
  exit 1
fi
if [ "${BUNDLER_BLOCK_GAS_CEILING}" -gt "${BUNDLER_SIMULATION_GAS_CAP}" ]; then
  echo "FATAL [MINT-GAS]: BUNDLER_SIMULATION_GAS_CAP must be at least BUNDLER_BLOCK_GAS_CEILING" >&2
  echo "  (a bundle that fits a block must also fit a simulation)." >&2
  exit 1
fi
# Said at every start (R33-5): the effective numbers, and the largest per-op cap whose own
# one-op handleOps still fits a block (cap + overhead + 10000 + the two 1/64ths the EntryPoint
# keeps back around the inner call). The gate and the sponsor refuse to start above it.
citrate_gas_cap_fit="$(( (BUNDLER_BLOCK_GAS_CEILING - BUNDLER_BUNDLE_GAS_OVERHEAD - 10000) * 3969 / 4096 - 10004 ))"
if [ "${citrate_gas_cap_fit}" -gt "${BUNDLER_MAX_BUNDLE_GAS}" ]; then
  citrate_gas_cap_fit="${BUNDLER_MAX_BUNDLE_GAS}"
fi
echo "[MINT-GAS] settings: block ceiling ${BUNDLER_BLOCK_GAS_CEILING}, bundle limit ${BUNDLER_MAX_BUNDLE_GAS}, overhead ${BUNDLER_BUNDLE_GAS_OVERHEAD}, simulation cap ${BUNDLER_SIMULATION_GAS_CAP}, largest per-op cap that fits a block ${citrate_gas_cap_fit} (GATE_MAX_SPONSORED_OP_GAS and SPONSOR_MAX_OP_GAS must not exceed it; a membership mint declares 28000000)."
if [ "${citrate_gas_cap_fit}" -lt 28000000 ]; then
  echo "WARNING [MINT-GAS]: with these settings no operation of 28000000 gas fits a block: every membership mint will be refused." >&2
fi

mkdir -p "${CFG_DIR}"

# The runtime user the bundler is exec'd as (see the `exec su` at the bottom).
RUNTIME_USER="${CITRATE_RUNTIME_USER:-node}"

printf '%s\n' "${MNEMONIC}" > "${CFG_DIR}/mnemonic.txt"
# BUN-B-011: this entrypoint runs as root but execs the bundler as `${RUNTIME_USER}`,
# and upstream Config.ts does a fatal `fs.readFileSync(mnemonic)`. A root-owned
# 0600 mnemonic.txt is UNREADABLE by that user, so the container would die on
# boot. Hand the file to the runtime user and lock it to owner-read-only (0400),
# which also fixes BUN-B-010's over-broad 0600. Only root can chown, so the
# chown is guarded (dry-run tests run unprivileged and simply skip it).
if [ "$(id -u)" = "0" ]; then
  chown "${RUNTIME_USER}:${RUNTIME_USER}" "${CFG_DIR}/mnemonic.txt"
fi
chmod 0400 "${CFG_DIR}/mnemonic.txt"

# ERC-7562 reputation floors (constant table): an entity is "staked" only
# when it locks >= MIN_STAKE_VALUE for >= MIN_UNSTAKE_DELAY. Shipping
# minStake:"1"/minUnstakeDelay:0 marks any 1-wei/zero-delay entity as staked,
# defeating the unstaked-entity mempool caps (UREP-010/UREP-020/GREP-020).
#   MIN_STAKE_VALUE   = 1e18 wei (1 SALT)
#   MIN_UNSTAKE_DELAY = 86400 s (1 day)
# If no beneficiary supplied, the bundler defaults to the operator EOA.
# Leave the field as an empty string to trigger that.
cat > "${CFG_DIR}/bundler.config.json" <<JSON
{
  "gasFactor": "1",
  "port": "${PORT}",
  "network": "${NETWORK}",
  "entryPoint": "${ENTRYPOINT}",
  "beneficiary": "${BENEFICIARY}",
  "minBalance": "1",
  "mnemonic": "./localconfig/mnemonic.txt",
  "maxBundleGas": ${BUNDLER_MAX_BUNDLE_GAS},
  "citrateBlockGasCeiling": ${BUNDLER_BLOCK_GAS_CEILING},
  "citrateBundleGasOverhead": ${BUNDLER_BUNDLE_GAS_OVERHEAD},
  "citrateSimulationGasCap": ${BUNDLER_SIMULATION_GAS_CAP},
  "citrateLogPageBlocks": ${BUNDLER_LOG_PAGE_BLOCKS},
  "citrateReceiptLookbackBlocks": ${BUNDLER_RECEIPT_LOOKBACK_BLOCKS},
  "minStake": "1000000000000000000",
  "minUnstakeDelay": 86400,
  "autoBundleInterval": ${AUTO_BUNDLE_INTERVAL},
  "autoBundleMempoolSize": 10,
  "citrateZeroFeeEoa": ${BUNDLER_ZERO_FEE_EOA}
}
JSON

# BUN-B-010/011: the generated config is also read by the runtime user; hand it
# over and drop it from world-readable (0644) to owner+group (0640).
if [ "$(id -u)" = "0" ]; then
  chown "${RUNTIME_USER}:${RUNTIME_USER}" "${CFG_DIR}/bundler.config.json"
fi
chmod 0640 "${CFG_DIR}/bundler.config.json"

# Build the flag list. --unsafe is conditional (see boot guard above).
# `--auto` enables the autobundling loop (otherwise the bundler accepts
# UserOps but never submits batches; upstream treats --auto as the
# production default).
UNSAFE_FLAG=""
if [ "${BUNDLER_UNSAFE}" = "true" ]; then
  UNSAFE_FLAG="--unsafe"
fi

# PQ-TLS: the bundler process always starts under this preload. It makes every TLS connection the
# process opens (its chain RPC reads and sends) TLS 1.3 with the hybrid X25519MLKEM768 group
# only; an endpoint that does not offer the group is refused. Plain http (a local devnet RPC)
# is not affected. The path is fixed: there is no setting that leaves the preload out.
PQ_TLS_PRELOAD=/usr/local/lib/citrate/pq-tls-preload.cjs

# The preload is named twice: on the command line for the bundler itself, and in the variable
# node reads its options from, so a node child or a Worker the bundler starts loads it too. The
# variable is set here, in the launch line: a value handed to the container is replaced, so it
# cannot put another preload in front of this one or leave this one out.
LAUNCH="NODE_OPTIONS='--require ${PQ_TLS_PRELOAD}' node --require ${PQ_TLS_PRELOAD} dist/src/exec.js --config ${CFG_DIR}/bundler.config.json ${UNSAFE_FLAG} --auto"

if [ "${CITRATE_ENTRYPOINT_DRY_RUN:-}" = "1" ]; then
  echo "DRY_RUN launch: ${LAUNCH}"
  exit 0
fi

if [ ! -r "${PQ_TLS_PRELOAD}" ]; then
  echo "FATAL [PQ-TLS]: ${PQ_TLS_PRELOAD} is missing from this image; the bundler does not start without it." >&2
  exit 1
fi

cd /app/packages/bundler
# Drop privileges to `node` for the runtime.
exec su -s /bin/sh node -c "${LAUNCH}"
