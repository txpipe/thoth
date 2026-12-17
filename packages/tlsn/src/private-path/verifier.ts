// The hidden-path-parameter ZK proof verifier backed by `thoth-tlsn verify-params`.

import { runNative, TlsnNativeError } from '../native.js';
import type { TlsnParamProofCheck, TlsnParamProofVerifier } from './index.js';

export { TlsnNativeError };

/**
 * A {@link TlsnParamProofVerifier} that runs `thoth-tlsn verify-params`.
 *
 * @example
 * ```ts
 * const paramVerifier = nativeParamProofVerifier({ binary: '/usr/local/bin/thoth-tlsn' });
 * ```
 */
export const nativeParamProofVerifier = (options: {
  /** Path to the `thoth-tlsn` binary. */
  binary: string;
  /** Defaults to 30 seconds. */
  timeoutMs?: number;
}): TlsnParamProofVerifier => ({
  verifyParams: async (checks: readonly TlsnParamProofCheck[]): Promise<void> => {
    const result = (await runNative({
      binary: options.binary,
      args: ['verify-params'],
      stdin: JSON.stringify({ checks }),
      timeoutMs: options.timeoutMs ?? 30_000,
    })) as { ok?: unknown };
    if (result?.ok !== true) {
      throw new Error('thoth-tlsn verify-params did not confirm verification');
    }
  },
});
