// The presentation verifier backed by the thoth-tlsn binary's `verify` subcommand.

import type { TlsnPresentationVerifier } from '../index.js';
import { runNative, TlsnNativeError } from '../native.js';

export { TlsnNativeError };

/**
 * A {@link TlsnPresentationVerifier} that runs `thoth-tlsn verify`.
 *
 * @example
 * ```ts
 * const verifier = nativePresentationVerifier({ binary: '/usr/local/bin/thoth-tlsn' });
 * ```
 */
export const nativePresentationVerifier = (options: {
  /** Path to the `thoth-tlsn` binary. */
  binary: string;
  /** A DER root certificate to trust in place of the Mozilla roots, for test servers. */
  rootCert?: string;
  /** Defaults to 60 seconds. */
  timeoutMs?: number;
}): TlsnPresentationVerifier => ({
  verify: (evidence, notaryKey) =>
    runNative({
      binary: options.binary,
      args: [
        'verify',
        ...(options.rootCert === undefined ? [] : ['--root-cert', options.rootCert]),
      ],
      stdin: JSON.stringify({
        presentation: evidence.presentation,
        ...(evidence.hidden === undefined ? {} : { hidden: evidence.hidden }),
        ...(notaryKey === undefined
          ? {}
          : { notaryKey: { alg: notaryKey.alg, key: notaryKey.key } }),
      }),
      timeoutMs: options.timeoutMs ?? 60_000,
    }),
});
