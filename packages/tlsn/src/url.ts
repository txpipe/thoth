// Host canonicalization, hidden-param validation and the single tlsn@1 URL parser.
// Client, prover and `tlsnSubjectOf` all go through `parseTlsnUrl` so both sides agree.

import type { ByteRange } from './http.js';

/** Maximum number of hidden params allowed in one request. */
export const MAX_HIDDEN_PARAMS = 8;

/** Maximum byte length of one hidden param. */
export const HIDDEN_PARAM_MAX_BYTES = 64;

/** Byte length of the client salt in a hidden-param commitment. */
export const HIDDEN_PARAM_SALT_BYTES = 32;

const HIDDEN_PARAM_CHARSET = new RegExp(`^[0-9A-Za-z_-]{1,${HIDDEN_PARAM_MAX_BYTES}}$`);

/** Compare two byte arrays for exact equality. */
export const sameBytes = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((byte, index) => byte === b[index]);

/**
 * Validate a hidden param value: 1–64 bytes from `[0-9A-Za-z_-]`.
 *
 * Error messages name only the parameter index, never the value itself.
 *
 * @param index — optional zero-based slot index for diagnostics.
 * @throws if the value is empty, longer than 64 bytes, or contains a disallowed byte.
 */
export const assertValidHiddenParamValue = (value: string, index?: number): void => {
  // `RegExp.test` coerces its argument, so an untyped caller's array or number is refused here.
  if (typeof value !== 'string' || !HIDDEN_PARAM_CHARSET.test(value)) {
    const label = index === undefined ? 'hidden param' : `hidden param ${index}`;
    throw new Error(`${label} must be 1–${HIDDEN_PARAM_MAX_BYTES} bytes from [0-9A-Za-z_-]`);
  }
};

/**
 * Validate a hidden-param salt: a `Uint8Array` of 32 bytes.
 *
 * Error messages name only the parameter index, never the salt itself.
 *
 * @param index — optional zero-based slot index for diagnostics.
 * @throws if `salt` is not a 32-byte `Uint8Array`.
 */
export function assertHiddenParamSalt(
  salt: Uint8Array | undefined,
  index?: number,
): asserts salt is Uint8Array {
  // A 32-character string from an untyped caller has the right length, but its characters
  // are written into the preimage as zero bytes, which makes the commitment guessable.
  if (!(salt instanceof Uint8Array) || salt.length !== HIDDEN_PARAM_SALT_BYTES) {
    const label = index === undefined ? 'hidden param salt' : `hidden param ${index} salt`;
    throw new Error(`${label} must be ${HIDDEN_PARAM_SALT_BYTES} bytes`);
  }
}

/** Whether `text` carries a C0 control, space, or DEL. */
const hasControlOrSpace = (text: string): boolean => {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
};

/** Whether every code unit of `text` is ASCII. */
const isAscii = (text: string): boolean => {
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) >= 0x80) {
      return false;
    }
  }
  return true;
};

/** Drop at most one trailing dot, matching DNS root-dot notation without hiding `..`. */
const stripTrailingDot = (host: string): string => (host.endsWith('.') ? host.slice(0, -1) : host);

/** Whether `entry` carries a URL delimiter outside a host. */
const hasUrlDelimiter = (entry: string): boolean =>
  entry.includes('/') ||
  entry.includes('\\') ||
  entry.includes('?') ||
  entry.includes('#') ||
  entry.includes('@');

const DNS_NAME =
  /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;

/**
 * The canonical WHATWG host form of an `allowedHosts` entry (no port), or a
 * suggested canonical spelling when `URL` would rewrite the entry.
 */
const hostEntryOf = (
  entry: string,
): { canonical?: string; suggestion?: string; hasPort?: true } => {
  if (entry === '' || hasControlOrSpace(entry) || hasUrlDelimiter(entry) || entry.endsWith(':')) {
    return {};
  }
  if (entry.includes(':')) {
    return { hasPort: true };
  }
  const url = URL.parse(`https://${entry}`);
  if (
    url === null ||
    url.pathname !== '/' ||
    url.search !== '' ||
    url.hash !== '' ||
    url.username !== '' ||
    url.password !== '' ||
    url.port !== '' ||
    url.hostname.includes('*') ||
    url.hostname.includes('%')
  ) {
    return {};
  }
  const canonical = stripTrailingDot(url.hostname);
  if (canonical === '' || !DNS_NAME.test(canonical)) {
    return {};
  }
  if (isAscii(entry) && !entry.includes('%') && !entry.includes('*')) {
    const normalized = stripTrailingDot(entry.toLowerCase());
    if (normalized === canonical) {
      return { canonical };
    }
  }
  return { suggestion: canonical };
};

/** The schema error for an `allowedHosts` entry, or `undefined` when it is admitted. */
export const hostEntryIssue = (entry: string, maxLength: number): string | undefined => {
  const { canonical, suggestion, hasPort } = hostEntryOf(entry);
  if (canonical !== undefined) {
    return undefined;
  }
  if (hasPort) {
    return 'an allowedHosts entry must be a host without a port';
  }
  if (suggestion !== undefined && suggestion.length <= maxLength) {
    return `an allowedHosts entry must be written as '${suggestion}', not '${entry}'`;
  }
  return 'an allowedHosts entry must be a canonical WHATWG host without a port';
};

/** A DNS name in canonical form: lowercased, without a single trailing dot. */
export const canonicalHost = (host: string): string => stripTrailingDot(host.toLowerCase());

/** Whether a canonical host is an allowed entry or a subdomain of one. */
export const hostAllowed = (host: string, allowedHosts: readonly string[]): boolean =>
  allowedHosts.some((entry) => {
    const allowed = canonicalHost(entry);
    return host === allowed || host.endsWith(`.${allowed}`);
  });

/** Parsed and validated form of a tlsn@1 request URL, with or without `{}` hidden params. */
export interface ParsedTlsnUrl {
  /** Canonical host (lowercased, without a trailing dot or port). */
  readonly host: string;
  /** Origin-form target template with `{}` for each hidden param. */
  readonly templateTarget: string;
  /** Number of `{}` hidden params in the path (0–8). */
  readonly hiddenCount: number;
  /** Filled target with hidden values substituted (equals `templateTarget` when none supplied). */
  readonly filledTarget: string;
  /** Byte ranges `[start, end)` of each hidden value inside `filledTarget`, in order. */
  readonly hiddenTargetRanges: readonly ByteRange[];
}

const RAW_HTTPS_URL = /^(https:\/\/[^/?#\\]+)(\/[^#]*)?$/;

/**
 * Parse and validate a tlsn@1 HTTPS URL, with or without `{}` hidden params.
 *
 * Splits the raw string into origin and target without passing `{}` to `URL`,
 * validates the probe URL (`{}` replaced by `0`) under the same canonical
 * predicate the attestor applies (`pathname + search === probe`, no port,
 * userinfo or fragment), and optionally substitutes `hiddenValues` while
 * recording their exact positional ranges in `filledTarget`.
 *
 * @param hiddenValues — when supplied, must match the `{}` slot count; callers
 *   validate values with {@link assertValidHiddenParamValue} before committing or proving.
 * @throws if the URL is not canonical HTTPS without port/userinfo/fragment, has
 *   more than 8 `{}` segments, or `hiddenValues` disagrees in count.
 */
export const parseTlsnUrl = (rawUrl: string, hiddenValues?: readonly string[]): ParsedTlsnUrl => {
  const match = RAW_HTTPS_URL.exec(rawUrl);
  if (match === null) {
    throw new Error('the request URL must be an https URL without a fragment');
  }
  const origin = match[1] as string;
  const rawTarget = match[2] ?? '/';
  const authority = origin.slice('https://'.length);
  if (authority.includes('@')) {
    throw new Error('userinfo is not allowed in a tlsn@1 URL');
  }
  if (authority.startsWith('[')) {
    throw new Error('IPv6 literals are not allowed in a tlsn@1 URL');
  }
  if (authority.includes(':')) {
    throw new Error('ports are not allowed in a tlsn@1 URL');
  }
  // WHATWG `URL.parse` strips ASCII tab and newline from the host instead of rejecting them.
  if (hasControlOrSpace(authority)) {
    throw new Error('the request URL host is invalid');
  }

  const queryIndex = rawTarget.indexOf('?');
  const rawPath = queryIndex >= 0 ? rawTarget.slice(0, queryIndex) : rawTarget;
  const rawQuery = queryIndex >= 0 ? rawTarget.slice(queryIndex) : '';
  const segments = rawPath.split('/');

  let hiddenCount = 0;
  const probeSegments = segments.map((segment, index) => {
    if (index > 0 && segment === '{}') {
      hiddenCount += 1;
      return '0';
    }
    return segment;
  });
  if (hiddenCount > MAX_HIDDEN_PARAMS) {
    throw new Error(`a request can have at most ${MAX_HIDDEN_PARAMS} hidden params`);
  }
  const probeTarget = `${probeSegments.join('/')}${rawQuery}`;

  const parsed = URL.parse(`${origin}${probeTarget}`);
  if (parsed === null) {
    throw new Error('the request URL is invalid');
  }
  const host = canonicalHost(parsed.hostname);
  if (host === '' || !DNS_NAME.test(host)) {
    throw new Error('the request URL host is invalid');
  }
  if (`${parsed.pathname}${parsed.search}` !== probeTarget) {
    throw new Error('the request target is not in canonical URL form');
  }

  if (hiddenValues === undefined) {
    return {
      host,
      templateTarget: rawTarget,
      hiddenCount,
      filledTarget: rawTarget,
      hiddenTargetRanges: [],
    };
  }
  if (hiddenValues.length !== hiddenCount) {
    throw new Error(`expected ${hiddenCount} hidden param(s), got ${hiddenValues.length}`);
  }
  const filledParts: string[] = [];
  const hiddenTargetRanges: ByteRange[] = [];
  let offset = 0;
  let slotIndex = 0;
  for (let index = 1; index < segments.length; index += 1) {
    offset += 1; // leading `/`
    const segment = segments[index] as string;
    if (segment === '{}') {
      const value = hiddenValues[slotIndex] as string;
      hiddenTargetRanges.push([offset, offset + value.length]);
      filledParts.push(value);
      offset += value.length;
      slotIndex += 1;
    } else {
      filledParts.push(segment);
      offset += segment.length;
    }
  }
  const filledTarget = `/${filledParts.join('/')}${rawQuery}`;
  return {
    host,
    templateTarget: rawTarget,
    hiddenCount,
    filledTarget,
    hiddenTargetRanges,
  };
};
