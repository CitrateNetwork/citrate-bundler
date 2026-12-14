// created: 2026-12-15 | branch: hardening/bundler-process-hybrid-tls
// author: Larry Klosowski (PQ-NOW lane; Claude Fable 5.2)
// status: active
//
// Loaded into the bundler process before anything else (`node --require`, set by
// scripts/citrate-bundler-entrypoint.sh; there is no setting that leaves it out).
//
// The bundler is the upstream process and its HTTP client is not ours, so the transport rule
// for its chain RPC hop is set for the whole process: every TLS context this process builds
// is TLS 1.3 only and offers one key-exchange group, the hybrid X25519MLKEM768. An endpoint
// that does not offer the group is refused at the handshake; nothing is sent to it. There is
// no classical fallback and no option a caller can pass to get one.
//
// Plain http (a local devnet RPC, the gate on the compose network) is not TLS and is not
// touched here. The process serves no TLS itself.
'use strict';

const tls = require('node:tls');

const GROUP = 'X25519MLKEM768';
const MIN_VERSION = 'TLSv1.3';

const createSecureContext = tls.createSecureContext;

function fatal(why) {
  process.stderr.write(`FATAL [PQ-TLS]: ${why}. The bundler does not start without the hybrid ${GROUP} TLS group.\n`);
  process.exit(1);
}

// The runtime must know the group (OpenSSL 3.5 or later). Checked once, at start, so an image
// built on an older runtime stops here instead of failing call by call. The self-test name is
// only an extra name to check (the tests use it to show the refusal); it never changes GROUP.
const selfTest = process.env.CITRATE_PQ_TLS_GROUP_SELFTEST;
for (const name of selfTest ? [GROUP, selfTest] : [GROUP]) {
  try {
    createSecureContext({ ecdhCurve: name, minVersion: MIN_VERSION });
  } catch (e) {
    fatal(`this Node runtime (${process.version}, OpenSSL ${process.versions.openssl}) does not have the TLS group ${name}`);
  }
}

// Defaults, for any code that reads them.
tls.DEFAULT_MIN_VERSION = MIN_VERSION;
tls.DEFAULT_ECDH_CURVE = GROUP;

// The rule itself: whatever a caller asks for, the context is built with the floor and the one
// group. https, http2 and the global fetch all build their contexts through this function.
function pqSecureContext(options) {
  return createSecureContext({
    ...(options || {}),
    ecdhCurve: GROUP,
    minVersion: MIN_VERSION,
    maxVersion: MIN_VERSION,
  });
}

Object.defineProperty(tls, 'createSecureContext', {
  value: pqSecureContext,
  writable: false,
  configurable: false,
  enumerable: true,
});
