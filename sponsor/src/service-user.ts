/**
 * CUT-339 (owner 2026-12-09T23:38Z item 2): the paymaster sponsor runs under its OWN system user.
 *
 * The gate and the bundler containers run as the image `node` user (uid 1000). A sponsor under the
 * same uid would let either of them read the sponsor's ML-DSA-65 seed and identity service secret
 * (both are owner-only files: owner-only means nothing when the owner is shared). So the sponsor
 * refuses to start as root (0) or as 1000; the deploy runs it as the host's `citrate-sponsor` user
 * (compose `user: ${SPONSOR_UID}:${SPONSOR_GID}`), which owns both files (mode 0400), and the key
 * loaders refuse any file not owned by the uid the process runs as.
 */
export const SHARED_UIDS: readonly number[] = [0, 1000];

/** `uid` is explicit (main passes process.getuid?.()): an unknown uid must refuse, never default. */
export function assertServiceUser(uid: number | undefined): void {
  if (uid === undefined || SHARED_UIDS.includes(uid)) {
    throw new Error(
      `the sponsor must run as its own system user (citrate-sponsor), not uid ${uid ?? 'unknown'}: set SPONSOR_UID / SPONSOR_GID (CUT-339)`,
    );
  }
}
