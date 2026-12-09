/**
 * Structured JSON logs, one object per line on stdout (same shape as the gate's).
 * Callers pass only public fields (addresses, reasons, amounts, digests). As a second line of
 * defence every string value is scanned and any hex run longer than 32 bytes or long base64 run
 * (a public key, a signature) is replaced. The seed itself is never handed to the logger:
 * tests/sponsor.test.ts asserts it never appears in any log line.
 */
export type LogLevel = 'debug' | 'info' | 'warn' | 'error';
export type Logger = (level: LogLevel, msg: string, fields?: Record<string, unknown>) => void;

const LONG_HEX = /0x[0-9a-fA-F]{65,}|\b[0-9a-fA-F]{65,}\b/g;
const LONG_B64 = /[A-Za-z0-9_\-+/]{80,}={0,2}/g;

export function redact(v: unknown): unknown {
  if (typeof v === 'string') return v.replace(LONG_HEX, '[redacted]').replace(LONG_B64, '[redacted]');
  if (typeof v === 'bigint') return v.toString();
  if (Array.isArray(v)) return v.map(redact);
  if (v && typeof v === 'object') {
    return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, redact(x)]));
  }
  return v;
}

export function createLogger(write: (line: string) => void = (l) => process.stdout.write(l + '\n')): Logger {
  return (level, msg, fields = {}) => {
    write(
      JSON.stringify({
        ts: new Date().toISOString(),
        level,
        msg,
        service: 'paymaster-sponsor',
        ...(redact(fields) as Record<string, unknown>),
      }),
    );
  };
}
