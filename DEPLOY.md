---
created: 2026-06-05T07:35:00Z
branch: main
author: Larry Klosowski (@SaulBuilds) + Claude Opus 4.7 (1M context)
status: active
---

# Deploy — `bundler.citrate.ai`

Stand the bundler up on its dedicated droplet. Same pattern as the
auth.citrate.ai deploy: Caddy terminates TLS at the edge, Docker
Compose orchestrates the service stack, secrets live in a 0600 `.env`
on the host only.

## What you're deploying

- **eth-infinitism v0.7 reference bundler** (Apache 2.0) packaged
  into a runnable Docker image by this repo's Dockerfile.
- **Redis** for gate admission records, key digests and limits.
- **Caddy** terminating TLS for `bundler.citrate.ai`.

## Prereqs

1. **Droplet** — already provisioned 2026-06-05 at `159.223.174.220`
   (nyc1, `s-2vcpu-4gb` $24/mo, Docker on Ubuntu 22.04 marketplace
   image). SSH key: `~/.ssh/citrate-do`.
2. **DNS** — A record `bundler.citrate.ai → 159.223.174.220` at
   Cloudflare, **DNS-only (gray cloud)** so ACME HTTP-01 reaches the
   droplet. Same pattern as auth/infer/rpc.
3. **EntryPoint v0.7 on chain 40204** — must be deployed *before* the
   bundler boots (the bundler refuses to start with no EntryPoint at
   the configured address). One-time deploy via
   `eth-infinitism/account-abstraction`'s own forge script targeting
   our chain RPC.
4. **Operator wallet mnemonic** — a BIP-39 mnemonic for an EOA the
   bundler uses to submit batched UserOps. Must hold native SALT
   for gas; refilled from treasury when low.

## Runbook (≈10 min after DNS propagates)

```bash
# 0) SSH in as the deploy user.
ssh -i ~/.ssh/citrate-do root@159.223.174.220

# 1) Clone the repo + env template.
git clone https://github.com/CitrateNetwork/citrate-bundler.git /opt/citrate-bundler
cd /opt/citrate-bundler
cp .env.production.example .env
chmod 0600 .env

# 2) Fill in .env:
#    BUNDLER_HOST=bundler.citrate.ai
#    BUNDLER_NETWORK_RPC=https://rpc.citrate.ai
#    BUNDLER_ENTRYPOINT=0x...               # from the EntryPoint deploy
#    BUNDLER_MNEMONIC=<bip39-12-words>      # operator wallet
#    REDIS_PASSWORD=$(openssl rand -hex 32)
#
#    BUN-B-001 boot guard: the bundler runs --unsafe (no ERC-7562 checking)
#    because chain 40204 has no debug_traceCall yet. The container REFUSES to
#    boot when BUNDLER_UNSAFE=true AND GATE_REQUIRE_API_KEY!=true — an unsafe
#    bundler on an anonymous /rpc is a funds-loss DoS. So set EITHER
#    GATE_REQUIRE_API_KEY=true (mandate a bk_ key + restrict egress, the
#    default in the template) OR BUNDLER_UNSAFE=false (once debug_traceCall
#    lands). CI: `cd gate && npm run check:floors` asserts the generated
#    bundler.config.json stays at the ERC-7562 reputation floors.
$EDITOR .env

# 3) Bring it up.
docker compose up -d --build

# 4) Watch the boot.
docker compose ps
docker compose logs -f bundler caddy
```

Caddy will pull a Let's Encrypt certificate on first boot once DNS
resolves. If the cert is staging-fallback'd (LE prod intermittent),
clear `caddy_data` + `caddy_config` volumes and restart Caddy (same
gotcha + fix as `auth.citrate.ai`'s deploy; see
`handoffs/IDENTITY_DEPLOY_HANDOFF.md` §"Known operational
gotcha").

## Verify

```bash
# Health (Caddy-handled — no upstream call).
curl -s https://bundler.citrate.ai/health
# → ok

# JSON-RPC chainId (proves bundler ↔ chain RPC works).
curl -s -X POST https://bundler.citrate.ai/rpc \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}'
# → {"jsonrpc":"2.0","id":1,"result":"0x9d0c"}   (40204 in hex)

# Supported EntryPoints.
curl -s -X POST https://bundler.citrate.ai/rpc \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"eth_supportedEntryPoints","params":[],"id":1}'
# → {"jsonrpc":"2.0","id":1,"result":["0x..."]}  ← matches BUNDLER_ENTRYPOINT
```

## Persistence + backups

| Volume | What's in it | Backup |
|---|---|---|
| `redis_data` | Gate admissions, deduplication, key digests and limits | Retain the append-only volume across restarts. Protect backups as access-control data. |
| `caddy_data` | TLS cert + ACME state | `tar -cz` then off-host |
| `caddy_config` | Caddy auto-generated config | Together with caddy_data |

The bundler holds no durable state in v1 (its operator wallet's nonce
is read off-chain; in-flight UserOps queue in memory). Persistence
will become a concern when slice B (Redis-backed mempool) lands.

## Updating

```bash
ssh -i ~/.ssh/citrate-do root@159.223.174.220 \
  'cd /opt/citrate-bundler && git pull && docker compose up -d --build'
```

To bump the upstream eth-infinitism bundler version, override
`BUNDLER_REF` at build time:

```bash
docker compose build --build-arg BUNDLER_REF=<new tag or commit>
docker compose up -d
```

## Rollback

```bash
# Pin to a previous git SHA and rebuild.
git reset --hard <PREVIOUS_SHA>
docker compose up -d --build
```

Full take-down (only for incident response — kills every UserOp in
flight):

```bash
docker compose down
```

## Follow-up (WP-4 slice B)

A small Node sidecar (`citrate-bundler-auth/`) will land between Caddy
and the bundler to:

- Validate `Authorization: Bearer bk_…` against a Redis-backed key set
  minted by `auth.citrate.ai`.
- Pre-check paymaster eligibility so the bundler doesn't waste cycles on
  doomed UserOps: the shipped gate calls `CitratePaymaster.isRegistered(sender)`
  and checks the paymaster holds a non-zero `EntryPoint` deposit (DOC4). A
  per-account spend budget is NOT consulted at the edge — that cap is enforced
  authoritatively on-chain by the paymaster during `validatePaymasterUserOp`.
  On a chain-RPC error the pre-check fails CLOSED by default (BUN-B-006); set
  `GATE_PRECHECK_FAIL_OPEN=true` to trade that cost control for availability.
- Surface structured rate-limit / budget rejections to clients with
  the exact JSON-RPC shape the SDK expects.

Until slice B lands, the bundler accepts any JSON-RPC client that can
reach `bundler.citrate.ai` — Caddy edge rate-limit is the only check.
Do not list the URL in any public documentation that a non-Citrate
client could find before slice B.

## WP-4 slice B — the gate (2026-06-11)

`gate/` is the Citrate sidecar between Caddy and the bundler:
`bk_` API keys (mint with `cd gate && GATE_REDIS_URL=… npm run mint-key -- "<label>"`),
Redis-backed per-IP + per-key rate limits, the CitratePaymaster
pre-check on `eth_sendUserOperation`, structured JSON logs, `/metrics`
(droplet-internal) and threshold alerts (low paymaster deposit / low
operator balance → `GATE_ALERT_WEBHOOK_URL`).

Deploy delta on the droplet:

```bash
cd /opt/citrate-bundler
git pull                       # or rsync
nano .env                      # fill the new "Gate" block from .env.production.example
docker compose up -d --build   # builds the gate image, reroutes Caddy /rpc through it
curl -s https://bundler.citrate.ai/healthz   # {"status":"ok","redis":true,"upstream":true}
docker compose exec gate wget -qO- http://localhost:3001/metrics | head
```

R3 gate satisfied: metrics + alerts exist BEFORE any RP integrates.

## Gate chain RPC transport (2026-12-14)

Every chain read the gate makes (paymaster pre-check, inner-call simulation, the
anonymous-sponsored checks, the balance gauges) goes to `BUNDLER_NETWORK_RPC` over TLS 1.3
offering only the hybrid `X25519MLKEM768` group, the same transport file the sponsor uses
(`gate/src/pq-rpc.ts` = `sponsor/src/pq-rpc.ts`). The gate image is Node 24 for that reason.

- `GATE_CHAIN_RPC_TLS=required` is the default and the only value production accepts. An RPC
  endpoint that does not offer the hybrid group is refused: sponsored ops are then rejected with
  `precheck unavailable` (or pass unchecked only if `GATE_PRECHECK_FAIL_OPEN=true` was set on
  purpose), and the gauges stop updating. It never falls back to a classical key exchange.
- `BUNDLER_NETWORK_RPC` must be `https`. Plain http is accepted only for a loopback or private
  devnet address with `GATE_CHAIN_RPC_ALLOW_PLAINTEXT_LOCAL=true`, which production refuses.
- Before deploying, check the endpoint from the bundler host (read-only handshake, prints the
  negotiated group; needs OpenSSL 3.5 or the gate image):
  `docker run --rm node:24-alpine node -e "require('tls').connect({host:'rpc.citrate.ai',port:443,servername:'rpc.citrate.ai',minVersion:'TLSv1.3',ecdhCurve:'X25519MLKEM768'},function(){console.log(this.getEphemeralKeyInfo());this.end()}).on('error',e=>{console.error('REFUSED',e.message);process.exit(1)})"`
- The eth-infinitism bundler process makes its own connection to the same RPC (`NETWORK`):
  see the next section.

## Bundler process chain RPC transport (2026-12-15)

The bundler process itself (not the gate) reads and sends on the chain RPC named by
`BUNDLER_NETWORK_RPC`: the pre-flight before a bundle is sent, the paged event scan, receipt
lookups and the sends. From this version that hop is TLS 1.3 with the hybrid `X25519MLKEM768`
group only, for the whole process and any node child or Worker it starts. The entrypoint always starts it under
`/usr/local/lib/citrate/pq-tls-preload.cjs`; there is no setting for it and nothing to add to
`.env`.

What changes for a deploy:

- **The image must be rebuilt** (`docker compose build bundler`): the runtime base is now pinned
  to `node:22.24.0-alpine` and the image carries the preload file. An old image keeps the old
  behaviour until it is rebuilt.
- **The RPC endpoint must offer the group.** Check before the deploy, from the host, with the
  gate's probe in the section above, or with:
  `docker compose run --rm --no-deps --entrypoint node bundler --require /usr/local/lib/citrate/pq-tls-preload.cjs -e "require('https').get(process.argv[1], (r) => { console.log('OK', r.statusCode); r.resume(); }).on('error', (e) => { console.log('REFUSED', e.code || e.message); process.exit(1); })" "$BUNDLER_NETWORK_RPC"`
  `OK` with any status means the handshake completed. `REFUSED` means the endpoint did not
  offer the group: do not deploy this version against it.
- **If the endpoint stops offering the group later**, every chain read and send from the
  bundler fails at the handshake: operations are not bundled and receipt lookups return errors.
  The log does not say "TLS": the bundler's provider reports it as `could not detect network`
  (at start, or on its first call) or `missing response` (on a later call). Either message with
  an RPC that answers other clients means: run the check above. Whether the bundler process
  stays up or exits when the endpoint is refused at start has not been observed; expect either.
  Fix the endpoint, or run the previous image (`## Rollback`). There is no switch that turns
  the rule off.
- **Start-up refusals** are printed as `FATAL [PQ-TLS]`: the preload file is missing from the
  image, or the Node runtime in the image does not have the group.
- A plain-http RPC (a local devnet) is not TLS and is not affected.

## Paymaster sponsorship service (TOK1B soak, 2026-12-09)

`sponsor/` signs sponsorships for the block-0 `Tok1bVerifyingPaymaster`
(owner round 7 item 8b). The contract accepts only an ML-DSA-65 signature
(FIPS 204 context `citrate-paymaster/v1`) by the key whose keccak256 is its
`sponsorPkHash`; this service holds that key and approves an op only when:

1. the sender is a PQAccount the block-0 `PQAccountFactory` created (the op
   deploys it through `createAccount`, or the caller names the account's
   `createAccount` data in the ERC-7677 context and the code at the sender is
   the factory clone of the pinned implementation);
2. every call is on `SPONSOR_ALLOW_RULES` (account setup on itself, the
   membership mint, native transfers to another factory PQAccount, a verified
   member's own WorkMarket join/withdraw);
3. `maxCost` is within `SPONSOR_MAX_COST_PER_OP_WEI` and the on-chain
   `maxCostPerOp`, the paymaster is not paused, and its EntryPoint deposit
   stays at or above `SPONSOR_DEPOSIT_FLOOR_WEI` after the op;
4. the caller's IP and the account are under their rate limits (lockouts
   double per excursion, `SPONSOR_BACKOFF_*`), and the UTC-day budget
   `SPONSOR_DAILY_BUDGET_WEI` has room (reserved before signing);
5. the paymaster's own `sponsorDigest(op)` (eth_call) equals the digest the
   service computed.

**STARK membership mint ops** (owner round 8 item 5): a member's mint UserOp carries a
~622 KB proof. `SPONSOR_MINT_CONTRACT` = the MemberSBTv2 address (book): only
`execute(MemberSBTv2, 0, mint(...))` (selector `0x0c8e0e23`) may carry callData over
16 KiB (up to 960 KiB, the chain's large-input cap, citrate-chain#627), and the
`membership-mint` allow rule must still admit it. The sponsor and the gate read bodies up to
3 MiB only for the UserOp methods; the vendored bundler's body limit is patched to 3 MB
(`patches/bundler-body-limit.patch`) and `maxBundleGas` is 29M ("Mint gas settings" below). The bundler sends a large (mint) op ALONE and
caps multi-op bundles at 120 KiB (`patches/bundler-single-large-op.patch`); a single-op
bundle the chain refuses is dropped from the mempool instead of retried forever. The gate
sizes every op (self-paid too) as its single-op `handleOps` against the chain rule
(`GATE_MINT_CONTRACT` = the MemberSBTv2; vectors shared with citrate-chain
`core/consensus/tests/vectors/wrapped_mint_v1.json`); the sponsor only signs canonical
callData, initCode <= 4 KiB, and whole ops within the chain caps. The per-op cost cap
(`SPONSOR_MAX_COST_PER_OP_WEI` and the on-chain `maxCostPerOp`) must cover a mint op
(~15-20M gas, measured on the devnet rehearsal).

**Relayed member mint** (MEMBER-TOKEN-064, 0.6.4): `MemberSBTv2.mint` is permissionless and
the STARK proof binds `to`, so identity's attestor account (`SPONSOR_ATTESTOR_ACCOUNT`) may send
`execute(MemberSBTv2, 0, mint(to, ...))` for a member whose ID was just verified, with no action
on the member's device. The existing `membership-mint` rule admits it (no new rule). For such an
op the sponsor asks identity's KYC verdict for each RECIPIENT `to` (never the attestor), refuses a
mint to the attestor itself (`mint_recipient_not_member`), and prices it with
`SPONSOR_MAX_COST_PER_OP_WEI` (a mint costs what it costs), not the attestor's service cap. A
mint from any other sender must still be to the sender itself.

**Re-proof size** (`SPONSOR_REPROVE_ACTIVATION_HEIGHT`, `GATE_REPROVE_ACTIVATION_HEIGHT`, both
unset by default): a `MemberSBTv2.reprove(uint256,(bytes,bytes,bytes))` (`0xc2f397d9`) carries a
proof as large as a mint. The chain's transaction-size rule (citrate-chain
`core/consensus/src/tx_size.rs` `is_wrapped_membership_proof`) gives a PQAccount-wrapped re-proof
the large cap from a fixed TOK1B height (`hardening::TOK1B_MEMBERSHIP_REPROVE_HEIGHT`,
870,000; citrate-chain#664); before it the chain refuses one. Set both variables to that height (the same value)
together with a
`{"name":"membership-reprove","target":"<MemberSBTv2>","selectors":["0xc2f397d9"],"senders":["<role:InitialAttestor>"]}`
rule. The gate and the sponsor then treat a wrapped re-proof as large once the next block
(`eth_blockNumber` + 1) is at or above the height, as the node's mempool does, and refuse it
when the tip cannot be read. Setting them early is safe: nothing changes until the chain gets
there. The old `SPONSOR_LARGE_REPROVE` / `GATE_LARGE_REPROVE` switches are refused at start.

**Attestor mint profile** (soak AttestorRegistry fallback, lead decision
2026-12-09T12:39:58Z (3); citrate-identity#87 sends
`execute(MemberSBTv2, 0, mintByAttestor(member, personTag))` from the
`role:InitialAttestor` PQAccount):

- rule: `{"name":"attestor-mint","target":"<MemberSBTv2>","selectors":["0xcf0c16a7"],"senders":["<role:InitialAttestor>"]}`.
  The boot refuses any rule with `0xcf0c16a7` that is not scoped to exactly
  `SPONSOR_ATTESTOR_ACCOUNT` (another sender's op would revert in the SBT and
  still burn sponsored gas).
- `SPONSOR_ATTESTOR_ACCOUNT` = the role:InitialAttestor address (book);
  `SPONSOR_ATTESTOR_LIMIT_PER_HOUR` (default 600);
  `SPONSOR_ATTESTOR_MAX_FEE_PER_GAS_WEI` (the attestor's fee ceiling; higher
  fees are refused); `SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI` must cover
  2.6M gas (1.5M call + 1M verification + 100k pre-verification) plus the
  paymaster gas at that ceiling (the boot refuses less). CUTOVER: D/10000
  unless that is lower, then D/5000 for the attestor only.
- The on-chain `maxCostPerOp` still bounds every op: it must be at least the
  attestor cap, or attestor mints are refused (`cost_above_cap`).

API (Caddy `https://<BUNDLER_HOST>/paymaster`): ERC-7677
`pm_getPaymasterStubData` and `pm_getPaymasterData` with the v0.7 unpacked
UserOperation, plus `pm_supportedEntryPoints`; `GET /paymaster/healthz`.

Outbound: the only outbound calls are JSON-RPC reads to `PAYMASTER_RPC_URL`
over TLS 1.3 offering only the hybrid `X25519MLKEM768` group (production
refuses anything else). Logs carry addresses, reasons, amounts and digests,
never key material.

Go-day steps (OWNER; live host change):

The sponsor runs as its OWN system user, `citrate-sponsor` (CUT-339, owner 2026-12-09): never the
image `node` user (uid 1000, shared with the gate and the bundler) nor root. It owns the two key
files (mode 0400), so no other container uid can read them; the sponsor refuses to start as uid 0
or 1000, and its key loaders refuse any file it does not own.

```bash
# 0. the sponsor's own system user (once), and its uid/gid in .env (compose `user:`; unset = the
#    sponsor container does not start)
ssh citrate-bundler 'useradd --system --no-create-home --shell /usr/sbin/nologin citrate-sponsor; \
  echo "SPONSOR_UID=$(id -u citrate-sponsor)" >> /opt/citrate-bundler/.env; \
  echo "SPONSOR_GID=$(id -g citrate-sponsor)" >> /opt/citrate-bundler/.env'
# 1. the seed file (64 hex chars, owner citrate-sponsor, mode 0400); never in .env or argv
op read "op://citrate-soak/<item id>/ml_dsa_65_seed" | ssh citrate-bundler \
  'umask 077; install -d -m 700 -o citrate-sponsor -g citrate-sponsor /etc/citrate-paymaster-sponsor; \
   cat > /etc/citrate-paymaster-sponsor/sponsor.seed; \
   chown citrate-sponsor:citrate-sponsor /etc/citrate-paymaster-sponsor/sponsor.seed; chmod 400 /etc/citrate-paymaster-sponsor/sponsor.seed'
# 2. fill the "TOK1B paymaster sponsorship service" block of .env from the book
# 3. start it; boot refuses unless the RPC chain id, the factory implementation,
#    the paymaster entry point and the paymaster sponsorPkHash all match
docker compose --profile sponsor up -d --build sponsor caddy
curl -s https://bundler.citrate.ai/paymaster/healthz   # "status":"ok","keyMatches":true
docker compose --profile sponsor exec -T sponsor id -u   # the uid of citrate-sponsor, not 1000
```

Optional `SPONSOR_MAX_CHAIN_CLOCK_DRIFT_SEC` (seconds, unset = off): the sponsor signs windows
on chain time (the paymaster checks `block.timestamp`); with the limit set it refuses to sign
(`chain_clock_drift`) and `/healthz` degrades when the latest block is further than that from the
host clock (a stalled or wrong chain, or a wrong host clock). Suggested for 40204: `300`. Leave it
unset on devnets whose block time runs on a slot grid.

### Keyless member access to the bundler (owner decision 2026-12-09T20:09Z)

With `GATE_ANON_SPONSORED=true` the gate admits callers WITHOUT a `bk_` key for:

- `eth_sendUserOperation` when the op names `BUNDLER_ENTRYPOINT` and the
  Tok1bVerifyingPaymaster, its sender is a block-0 `PQAccountFactory` account,
  and the paymaster itself (eth_call `validatePaymasterUserOp` from the
  EntryPoint, ML-DSA-65 precompile 0x0123) accepts the sponsor signature with
  the validity window open at the latest block's time. The sponsor signs only
  what its rules approve, so this is the sponsor rules' approval of that op;
- `eth_estimateUserOperationGas` for the same op with the ERC-7677 stub (zero
  signature) when the stub's key is the on-chain `sponsorPkHash` and the
  paymaster is not paused;
- `eth_supportedEntryPoints`, `eth_chainId` (read-only, the general per-IP limit);
- `eth_getUserOperationReceipt`, `eth_getUserOperationByHash` only for the hashes
  of ops admitted through this keyless path (kept 7 days); any other hash needs a key.

Every other method, and any op that fails a check, needs a key. A presented key
that is invalid is refused and never falls back to keyless. Factory origin:
a first-op deploy proves itself (`factory`/`factoryData` = `createAccount`, CREATE2
address = sender); a deployed account sends its `createAccount` calldata once in
the `X-Citrate-PQ-Account-Creation` header (or was deployed through this gate),
the gate re-derives the CREATE2 address and requires the clone code of
`PQ_ACCOUNT_IMPLEMENTATION` at the sender. The gate also checks once that the
factory's on-chain `implementation()` is the pinned one. Every chain error
refuses (no fail-open setting applies here).

Limits (per IP = per IPv4 address or per IPv6 /64):
- sends: `GATE_ANON_IP_LIMIT_PER_MINUTE` (20) before any chain read, then
  `GATE_ANON_ACCOUNT_LIMIT_PER_HOUR` (30) per sender, charged once per distinct
  sponsor approval (`sponsorDigest`): a resend of an approved op with other account
  signature bytes is not charged (at most 3 such resends), an exact duplicate is
  dropped before the bundler; the first request over a window locks out 60 s,
  doubling per excursion to 1 h;
- estimates: `GATE_ANON_ESTIMATE_IP_LIMIT_PER_MINUTE` (20) and
  `GATE_ANON_ESTIMATE_SENDER_LIMIT_PER_MINUTE` (10) per (IP, sender) without
  lockout; they never count against a member's send limit.
The creation-proof memo is written only for an admitted send, at most 16 KiB, kept
30 days (refreshed on use). Metrics: `bundler_gate_anon_admitted_total{method,kind}`,
`bundler_gate_anon_refused_total{reason}`,
`bundler_gate_rate_limited_total{bucket="anon_ip"|"anon_account"|"anon_estimate_ip"|"anon_estimate_sender"}`; logs
`anonymous admitted` / `anonymous refused` with ip, sender and reason.

`--unsafe` (BUN-B-001) stays acceptable: every validation entity of an admitted
op is known code (the pinned factory, a clone of the pinned PQAccount, our
paymaster), and the paymaster deposit spend is bounded by the sponsor's caps,
budget and per-account limits. `GATE_REQUIRE_API_KEY` stays `true`.

#### Receipt recovery

After the anonymous admission, simulation and deposit checks, the gate derives the
EntryPoint v0.7 operation hash locally from the packed operation, chain ID and pinned
EntryPoint. It requires Redis to acknowledge the seven-day lookup grant before relay.
If that write fails the operation stays local and the gate returns `-32003` with
`operation not relayed`. Monitor `bundler_gate_sponsored_op_rejects_total` with reason
`receipt_store_unavailable`. Estimates and API-key submissions do not issue grants.

The operation hash excludes the account signature. Each of the bounded signature
attempts has a separate Redis slot. An explicit matching validation refusal removes
only that attempt's grant and duplicate record. A lost response, upstream error,
malformed reply or wrong hash leaves delivery uncertain. The gate returns
`-32003`, preserves lookup by the original hash, keeps the duplicate guard for the
sponsorship window and never automatically resends. Check the original operation
against its chain event before any retry. A change of nonce alone cannot identify it.

The first slot remains compatible with existing seven-day grants. Upgrade gate
instances together so all readers recognize the additional slots. Preserve the
Redis volume. The gate cannot reconstruct missing historical grants from a hash
provided by a caller. For an old `op_hash_not_keyless` result, reconcile the approved
operation against the EntryPoint event and transaction. Keep authenticated receipt
access with authorized operators. Never distribute an operator key with a client.

Go-day steps (OWNER; live host change, after the sponsor is up and chain#646 is live so
simulation of PQAccount ops works on the node):

```bash
# 1. .env: CITRATE_AA_PAYMASTER_KIND=tok1b-verifying, CITRATE_AA_PAYMASTER=<book @paymaster>,
#    BUNDLER_ENTRYPOINT=<book EntryPoint>, PQ_ACCOUNT_FACTORY / PQ_ACCOUNT_IMPLEMENTATION (book),
#    GATE_ANON_SPONSORED=true
docker compose up -d --build gate
docker compose logs gate | grep -m1 'bundler gate listening'   # a pin missing = boot refused
# 2. keyless self-paid op is refused, metrics show the refusal reason:
curl -s https://bundler.citrate.ai/ -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}'   # -32001 API key required
docker compose exec gate wget -qO- http://localhost:3001/metrics | grep bundler_gate_anon_
# Rollback: GATE_ANON_SPONSORED=false and `docker compose up -d gate`.
```

### Member mints: KYC check, simulation, gas cap (owner decision 2026-12-09; STARK-SOAK F4/F5)

- **KYC.** The sponsor sponsors an op that calls `MemberSBTv2.mint` (0x0c8e0e23, in `execute` or
  `executeBatch`, minting TO the sender) only when citrate-identity `GET /membership/kyc-status?account=`
  answers 200 `status: "verified"` for that account (the membership KYC person gate: verified, not
  expired, adult, live person). Every other outcome (expired, not adult, no identity, two
  identities, identity unreachable, no checker) is refused with ONE generic reason, `kyc_refused`,
  on the stub and on the signature; the detail is only in the sponsor log
  (`sponsor.mint_kyc_refused` with `verdict`). Other ops are unchanged.
  The sponsor authenticates with its own service secret (`Authorization: Bearer`, a file at
  `SPONSOR_KYC_STATUS_SECRET_FILE`), the `paymaster-sponsor` entry of identity's
  `MEMBERSHIP_KYC_STATUS_SECRETS`; it never holds a user token. TLS is the same hybrid PQ policy
  as the RPC (auth.citrate.ai negotiates X25519MLKEM768, checked 2026-12-10).
  A rule allowing 0x0c8e0e23 without `SPONSOR_KYC_STATUS_URL` + the secret file refuses the boot.
  Identity resolves the member ONLY from proof of control of the account: its PQAccount binding
  (POST /aa/pq-account, signed by the account) or a wallet-registry link of the account itself.
  Co-signer addresses in the account's config are never used (they prove nothing). A member's
  account that is neither bound nor linked cannot get a sponsored mint.
- **Simulation.** Before signing a mint the sponsor `eth_call`s its execution phase with the op's
  callGasLimit (a first-op deploy: each inner call FROM the sender; a deployed account: the
  EntryPoint's call into it, which needs chain#646). Revert -> `mint_would_revert`; no answer ->
  `mint_simulation_unavailable`. The gate does the same for every op naming our paymaster and
  drops inner reverts (-32521); keyless ops it cannot simulate are refused, keyed ones relayed
  (metric `bundler_gate_sponsored_op_rejects_total{reason}`).
- **Gas.** See "Mint gas settings" below: every number is a named setting with one default.

### Mint gas settings (lead default 2026-12-14)

A STARK mint used about 19.6M gas on a devnet and is declared at about 25M (its ~630 KB of
calldata alone costs about 10M). Three limits must nest, each a named setting:

| Setting | Default | Service | Meaning |
|---|---|---|---|
| `BUNDLER_BLOCK_GAS_CEILING` | 30000000 | bundler | the node's per-block gas ceiling; `handleOps` never carries more |
| `BUNDLER_MAX_BUNDLE_GAS` | 29000000 | bundler | most gas of the ops in one `handleOps` (`maxBundleGas`) |
| `BUNDLER_BUNDLE_GAS_OVERHEAD` | 100000 | bundler | fixed gas a `handleOps` gets over its ops' limits |
| `BUNDLER_SIMULATION_GAS_CAP` | 50000000 | bundler | gas the node lets one `eth_call` / `eth_estimateGas` name |
| `GATE_MAX_SPONSORED_OP_GAS` | 28000000 | gate | most total gas of one op naming our paymaster |
| `GATE_SIMULATION_GAS_CAP` | 50000000 | gate | most gas the inner-call simulation names |
| `SPONSOR_MAX_OP_GAS` | 28000000 | sponsor | most total gas of one sponsored op |
| `SPONSOR_PM_VERIFICATION_GAS` | 150000 | sponsor | paymaster verification gas of an ordinary op (50000 to 2000000) |
| `SPONSOR_PM_VERIFICATION_GAS_MINT` | 1250000 | sponsor | the same for a membership mint (the paymaster hashes the whole callData); never below the ordinary value |
| `SPONSOR_PM_POSTOP_GAS` | 0 | sponsor | paymaster postOp gas (0 to 1000000) |
| `SPONSOR_READ_CALL_GAS` | 50000000 | sponsor | gas named on every chain read |

Rules the services enforce at start: the bundler refuses `BUNDLER_MAX_BUNDLE_GAS` +
`BUNDLER_BUNDLE_GAS_OVERHEAD` above the ceiling and a ceiling above the simulation cap. The gate
and the sponsor are handed the bundler's `BUNDLER_MAX_BUNDLE_GAS` by compose (as
`GATE_BUNDLE_GAS_LIMIT` and `SPONSOR_BUNDLE_GAS_LIMIT`; set the one bundler name only) and refuse
to start when their per-op cap is above it, or when one op at the cap could not fit a block (the
cap, the overhead, 10000, and the two 1/64ths the EntryPoint keeps back: 28M gives a `handleOps`
of 29,006,267; the largest cap that fits a 30M block is about 28.95M).

One operation against the bundle limit (`patches/citrate-30-bundle-gas-limit.patch`): the bundler
compares the gas an operation's validation used plus its `callGasLimit` with
`BUNDLER_MAX_BUNDLE_GAS`. An operation above it by itself fits no bundle, so
`eth_sendUserOperation` refuses it (JSON-RPC error `-32602`, the message names both numbers) and
it never enters the mempool. If such an operation is met while a bundle is filled it leaves the
mempool (`eth_getUserOperationReceipt` then answers `op_dropped` with the same words) and the
operations behind it are still bundled. An operation that fits a bundle, only not the current
one, keeps its place and goes first in the next. A sponsored operation is capped at 28M by the
gate and the sponsor, so it is never refused by this rule under the default 29M.

Each service says its effective gas numbers at start: the bundler one `[MINT-GAS] settings:`
line, the gate `bundler gate gas settings`, the sponsor `sponsor.gas_settings`. A per-op cap
below the 28,000,000 a membership mint declares is logged as a WARNING that says every mint will
be refused (a host `.env` that still pins the old 24000000 starts, and refuses mints: read the
start log after every deploy).

**Two sponsor settings take effect for the first time at this deploy.** Compose did not pass
`SPONSOR_PM_VERIFICATION_GAS` and `SPONSOR_PM_POSTOP_GAS` through before; it does now. A value
that has sat unused in the host `.env` becomes live: check both names before the deploy. An
ordinary value above `SPONSOR_PM_VERIFICATION_GAS_MINT` refuses the start; a postOp value above
zero is signed into every op (the sponsor logs a WARNING for it), and the identity service
refuses a sponsor answer whose postOp gas is above 100,000.

What the bundler does with the numbers: every simulation names its gas (the data's intrinsic
cost plus the op's own limits, at most the simulation cap). `handleOps` carries an explicit gas
limit (the ops' limits, what the EntryPoint keeps back around each inner call, the overhead; at
most the ceiling), and because an explicit limit means the node is asked for no estimate, the
bundler first runs the same `handleOps` once as an `eth_call` with the same gas: a bundle the
EntryPoint refuses is not sent, the refused op is removed with the EntryPoint's reason, and the
rest go in the next bundle. An op that would take a bundle past the block ceiling waits for the
next bundle. The gate and the sponsor add the data's intrinsic cost to the callGasLimit when
they simulate an inner call, and for a first op (the account is deployed by the same op) they
name 63/64 of the callGasLimit, which is the most the account can forward. The account's own
cost before its call is not taken off, so that simulation is still an upper bound.
`SPONSOR_MAX_COST_PER_OP_WEI` and the on-chain `maxCostPerOp` must cover 28M gas at the soak fee
(5e16 wei covers it up to about 1.78 gwei).

The cost caps apply to the stub request too (`pm_getPaymasterStubData`), on the limits the
client declares there. The identity service asks its stub with verificationGasLimit 10,000,000
(a placeholder for the estimate), so `SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI` (the attestor
account), `SPONSOR_MAX_COST_PER_OP_WEI` (every other service account) and the on-chain
`maxCostPerOp` must cover 10,000,000 + the op's call, pre-verification and paymaster gas at the
fee ceiling in force, or the stub is refused with `cost_above_cap`. The start-up floor
(`ATTESTOR_MIN_OP_GAS`, 2.6M) is lower than that on purpose: it is a minimum, not the figure
to set.

### Receipts and past events

The node answers `eth_getLogs` only when the range ends at most 1000 blocks past its start. The
bundler therefore never asks for more than `BUNDLER_LOG_PAGE_BLOCKS` (default 1000) blocks at once:

- **Receipt** (`eth_getUserOperationReceipt`, `eth_getUserOperationByHash`): first the block this
  bundler mined the bundle in, then pages back from the tip, at most
  `BUNDLER_RECEIPT_LOOKBACK_BLOCKS` (default 10000). A lookup that found nothing is remembered,
  so the next one only reads the blocks since. The lookback may be at most 100 pages (the
  bundler refuses to start otherwise): one lookup is one node request per page, 10 with the
  defaults.
- **Past events** (run before every bundle): paged the same way, and the next run starts past the
  tip it saw even when no event arrived. The live listener shares that start and never moves it
  backward.
- **No event on chain: the answer says where the operation is now.** `eth_getUserOperationReceipt`
  answers `null` only while the operation is waiting in the mempool with no refused send, or
  after this process saw its bundle mined and the event is not visible yet. Otherwise it answers
  JSON-RPC error `-32004`, whose message starts with one word:
  - `bundle_refused: <text>`: the last send was refused (the node's or the EntryPoint's own
    words) and the operation is still in the mempool, to be tried with the next send.
  - `op_dropped: <text>`: the operation left the mempool and will not be sent; send a new one.
    The text says why: the EntryPoint's or the node's refusal, `no longer valid at bundling:
    ...` (the usual end of a refused operation: its sponsor approval ran out), a banned
    paymaster or factory, or a replacement. A refusal on record is never repeated as "still
    waiting" once the operation has left the mempool.
  - `op_unknown: ...`: this process has no record of the hash and found no event inside the
    lookback. It is not a refusal. The record (4,096 operations) and the mempool are in memory,
    so after a bundler restart every earlier operation that was not included answers this; an
    operation whose bundle was already sent can still be included, any other must be sent again.

  `data` is `{ userOpHash, reason, dropped, failures, known }` (`known` is false only for
  `op_unknown`, whose `reason` is the word itself). Reason text is one line, at most 300
  characters, and never carries a URL.
- Every error answer carries an integer code (a provider error is answered as `-32603` with the
  node's own words).

Go-day steps (OWNER; with the identity deploy that carries `/membership/kyc-status`):

```bash
# 1. one secret, two places, never in argv or env:
op read "op://<vault>/<item id>/secret" | ssh citrate-bundler \
  'umask 077; cat > /etc/citrate-paymaster-sponsor/kyc-status.secret; \
   chown citrate-sponsor:citrate-sponsor /etc/citrate-paymaster-sponsor/kyc-status.secret; chmod 400 /etc/citrate-paymaster-sponsor/kyc-status.secret'
#    identity: MEMBERSHIP_KYC_STATUS_SECRETS=paymaster-sponsor:<the same secret> (op:// reference in its env template)
# 2. .env: SPONSOR_KYC_STATUS_URL=https://auth.citrate.ai/membership/kyc-status, SPONSOR_MAX_OP_GAS=28000000,
#    GATE_MAX_SPONSORED_OP_GAS=28000000 (or leave both unset: 28M is the default)
docker compose --profile sponsor up -d --build sponsor gate
```

### FL coordinator sponsorship rules (owner round 8 item 4, CUTOVER G-16)

The FL coordinator's chain writes leave as UserOps from two block-0 PQAccounts
(`citrate-fl-pq-send`, citrate-compute-pool). Add three sender-scoped rules to
`SPONSOR_ALLOW_RULES` (addresses from the book; selectors from `cast sig`):

```json
{ "name": "fl-commit", "target": "<book FederatedRoundLedger>",
  "selectors": ["<registerCluster>", "<commitRound>"], "senders": ["<role:FLCommitter>"] },
{ "name": "fl-post-payout", "target": "<book WorkMarket>",
  "selectors": ["<postPayout>"], "senders": ["<role:FLCoordinator>"],
  "maxValueWei": "<the largest coordinator bond the soak's offers set>" },
{ "name": "fl-coordinator-claims", "target": "<book WorkMarket>",
  "selectors": ["<claimBond>", "<withdraw>"], "senders": ["<role:FLCoordinator>"] }
```

- Only `fl-post-payout` carries value (the offer's coordinator bond, paid from the coordinator
  account's own balance; the paymaster pays gas only). `claimBond` / `withdraw` carry none.
- `maxValueWei` bounds the **total** value of that rule's calls in one op: a batched op cannot
  move more than one cap (`tests/fl-rules.test.ts`). It is a **per-op** bound, not a rate: how
  much value can move over time is bounded by the account's own balance (unfunded at genesis),
  the per-account rate limit and the daily sponsorship budget, not by this cap. It is refused without `senders`; every other
  contract call still carries 0.
- Funding (aligned with citrate-pqc#31): both FL accounts are **unfunded at genesis**. Any bond the
  coordinator posts during the soak comes from Treasury by a governance vote; until then
  `fl-post-payout` has nothing to move and the sponsored path covers the zero-value calls.

### How allow rules are chosen (order does not matter)

`SPONSOR_ALLOW_RULES` is a set, not a sequence:

- A rule whose `senders` name the sender decides its calls before a `members` or unscoped rule
  that matches the same call. A service account's rule can be listed anywhere.
- Two rules that would decide the same call for the same sender (the same selector on the same
  target, or two native-transfer rules, both for every sender or sharing a named sender) refuse
  the start with `rules "a" and "b" both match ...`. Give them different selectors, targets or
  senders, or merge them.
- A native-transfer rule scoped to `senders` must carry `maxValueWei`, the most value its calls
  move in one op (a batch cannot multiply it). Over the cap: `transfer_value_above_cap`.
- `limitPerHour` (1 to 10000, only with `senders`) is the hourly sponsorship limit of those
  accounts instead of `SPONSOR_ACCOUNT_LIMIT_PER_HOUR`. An account named in any rule's `senders`
  (and the attestor account) is counted per account and source address; every other account is
  counted per account.

A service account that pays a fixed amount to member accounts (starter grant):

```json
{ "name": "starter-faucet", "nativeTransfer": true, "senders": ["<the paying PQAccount>"],
  "maxValueWei": "<the amount of one payment, in wei>", "limitPerHour": <payments per hour> }
```

Before changing the rules on a host, load the new list once where it cannot hurt: the sponsor
refuses to start on a list it accepted before if two rules overlap or a `senders` transfer rule
has no `maxValueWei`. In a checkout with the sponsor built (`sponsor/`, Node 24, `npm ci && npm
run build`), with the candidate list in `SPONSOR_ALLOW_RULES`:

```bash
node -e "import('./dist/calldata-policy.js').then(m => console.log(m.parseAllowRules(process.env.SPONSOR_ALLOW_RULES).map(r => r.name)))"
```

It prints the rule names, or the refusal with the two rule names.

### Member sends and FL join/withdraw (PQ-SEND, Citrate Core 0.6.1)

Under `tok1b_eoa` a member's wallet key (EOA) moves no value and pays no fee, so Core 0.6.1 sends
value and FL calls from the member's PQAccount as sponsored UserOps. In `SPONSOR_ALLOW_RULES`
(all three are in the template):

```json
{ "name": "transfer", "nativeTransfer": true, "members": true },
{ "name": "member-fl-join", "target": "<book WorkMarket>", "selectors": ["0xb46d20fa"],
  "members": true, "maxValueWei": "<the largest join bond the soak's offers set>" },
{ "name": "member-fl-withdraw", "target": "<book WorkMarket>", "selectors": ["0x3ccfd60b"],
  "members": true }
```

- `transfer` (`nativeTransfer`): value with empty data, only to another block-0-factory
  PQAccount (never the sender, never into a contract's receive/fallback), and only from a
  KYC-verified member (`members: true`, lead decision 2026-12-12: the sponsor pays the gas).
  The per-account and per-IP rate limits and the daily budget apply as to every op. Core refuses
  the recipient cases before it asks the sponsor.
- `members: true` scopes a rule to verified members instead of a fixed `senders` list: the
  sponsor asks identity's `GET /membership/kyc-status` for the sender (the mint's check and
  secret; one generic `kyc_refused` to the client, the verdict only in the operator log). A
  `members` rule needs `SPONSOR_KYC_STATUS_URL` and the secret file, or the sponsor refuses to
  start. `members` and `senders` are exclusive.
- `join(uint256,uint128,bytes32[])` carries exactly the offer's join bond from the member
  account's own balance; `maxValueWei` bounds the total per op. `withdraw()` carries none.
- An op with a `members` call (transfers included) is simulated before signing, as the mint is:
  an offer that is full or past its deadline, a wrong bond, an empty pull balance or a transfer
  the recipient refuses is refused, not paid for.

## TOK1B zero-fee EOA mode (soak, 2026-12-11)

On the TOK1B network the consensus rule `tok1b_eoa` (citrate-chain `core/consensus/src/tok1b_eoa.rs`)
admits an EOA transaction only when it CALLS the block-0 `PQAccountFactory` or the `EntryPoint`, with
no value, no contract creation and zero fees (E-1, E-3, E-4); and SALT may not land at an address
without code (E-6). The bundler EOA therefore holds no SALT and pays no fee. `patches/bundler-tok1b-zero-fee.patch`:

- never deploys anything: upstream v0.7 `connectContracts` CREATE2-deployed the canonical EntryPoint
  through the Arachnid proxy at every start (a ~7.3M-gas, fee-paying transaction from the bundler EOA)
  and ignored the configured address; the bundler now connects to `BUNDLER_ENTRYPOINT`;
- with `BUNDLER_ZERO_FEE_EOA=true` (`citrateZeroFeeEoa` in the generated config): `handleOps` is sent
  with `maxFeePerGas = maxPriorityFeePerGas = 0` (ethers' `getFeeData` would add a 1.5 gwei tip to any
  block with a base fee), a zero signer balance is not fatal at boot, and the beneficiary is never
  redirected to the codeless signer;
- the beneficiary (`BUNDLER_BENEFICIARY`) must be a PQ account (an address with code): the entrypoint
  refuses to boot without one, and the bundler's preflight refuses one without code.

Validation in `--unsafe` mode needs no deployed helper: `simulateValidation` / `simulateHandleOp` run as
an `eth_call` with a state override of `EntryPointSimulations` at the EntryPoint address.

```bash
# .env on the bundler host (TOK1B soak)
BUNDLER_ENTRYPOINT=<book contracts.EntryPoint>
BUNDLER_ZERO_FEE_EOA=true
BUNDLER_BENEFICIARY=<a PQ account address, with code>
BUNDLER_OPERATOR_ADDRESS=            # empty: a 0-SALT operator is not an alert here
docker compose build bundler && docker compose up -d bundler
docker compose logs --tail 50 bundler | grep -v -i mnemonic   # "citrateZeroFeeEoa: zero-fee handleOps, beneficiary 0x..."
```
