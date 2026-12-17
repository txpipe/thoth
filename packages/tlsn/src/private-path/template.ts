// Path templates for tlsn-private@1: parse `/path/{id}/baba`, validate parameter
// charsets and lengths, locate hidden parameter byte ranges in a sent HTTP request
// for the prover, and verify the revealed template framing for the attestor.

import { createHash } from 'node:crypto';
import { type ByteRange, maskOf, type RevealedBytes } from '../http.js';
import { mergeRanges } from '../redact.js';

/** Allowed safe ASCII path-segment charsets, matching `thoth-tlsn`'s ZK circuit. */
export const PATH_PARAM_CHARSETS = ['digits', 'hex', 'uuid', 'alnum', 'slug'] as const;

/** A policy charset name enforced inside the ZK proof. */
export type PathParamCharset = (typeof PATH_PARAM_CHARSETS)[number];

/** Maximum byte length of one hidden path parameter (two SHA-256 blocks in-circuit). */
export const MAX_PATH_PARAM_LENGTH = 64;

/** Maximum number of hidden path parameters in one policy template. */
export const MAX_PATH_PARAMS = 8;

/** Domain tag for `idCommit`, 20 bytes, matching `param_proof::ID_COMMIT_DOMAIN`. */
const ID_COMMIT_DOMAIN = new TextEncoder().encode('thoth:tlsn-param:v1\0');

const CR = 0x0d;
const LF = 0x0a;
const HEADER_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const ALWAYS_REVEALED = new Set(['host', 'connection', 'content-length', 'transfer-encoding']);
const PARAM_NAME_RE = /^[A-Za-z][A-Za-z0-9_]{0,31}$/;

const CHARSET_PATTERNS: Readonly<Record<PathParamCharset, RegExp>> = {
  digits: /^[0-9]+$/,
  hex: /^[0-9a-fA-F]+$/,
  uuid: /^[0-9a-fA-F-]+$/,
  alnum: /^[0-9A-Za-z]+$/,
  slug: /^[0-9A-Za-z_-]+$/,
};

/** Per-parameter policy rule: allowed charset and optional maximum length (1..=64). */
export interface PathParamRule {
  readonly charset: PathParamCharset;
  /** Maximum byte length, 1–64. Defaults to 64. */
  readonly maxLength?: number;
}

/** A parsed path template such as `/path/{id}/baba`. */
export interface ParsedPathTemplate {
  /** Original template string. */
  readonly template: string;
  /** Literal segments around the placeholders; length is `paramNames.length + 1`. */
  readonly literals: readonly string[];
  /** Parameter names in order of appearance. */
  readonly paramNames: readonly string[];
}

/** One hidden parameter's byte range inside the sent transcript. */
export interface LocatedPathParam {
  readonly name: string;
  readonly range: ByteRange;
}

/** A request parsed from a partially revealed sent transcript under a path template. */
export interface PrivatePathRequest {
  readonly method: 'GET' | 'POST' | 'PUT' | 'PATCH';
  readonly host: string;
  readonly body: Uint8Array;
  /** Each template parameter's unrevealed `[start, end)` range in `sent`, in template order. */
  readonly paramRanges: readonly LocatedPathParam[];
}

const latin1 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('latin1');

const trimOws = (value: string): string => value.replace(/^[ \t]+|[ \t]+$/g, '');

/**
 * Compute `idCommit = SHA256("thoth:tlsn-param:v1\0" || padded[64] || len_u8 || idSalt[32])`.
 *
 * Matches `thoth-tlsn`'s in-circuit `id_commit` bit-for-bit.
 *
 * @throws if `value` is empty, longer than {@link MAX_PATH_PARAM_LENGTH} bytes, or `idSalt` is not 32 bytes.
 */
export const computePathParamIdCommit = (
  value: string | Uint8Array,
  idSalt: Uint8Array,
): Uint8Array => {
  const bytes = typeof value === 'string' ? new TextEncoder().encode(value) : value;
  if (bytes.length === 0 || bytes.length > MAX_PATH_PARAM_LENGTH) {
    throw new Error(
      `path parameter length must be 1..=${MAX_PATH_PARAM_LENGTH}, got ${bytes.length}`,
    );
  }
  if (idSalt.length !== 32) {
    throw new Error(`idSalt must be 32 bytes, got ${idSalt.length}`);
  }
  const padded = new Uint8Array(MAX_PATH_PARAM_LENGTH);
  padded.set(bytes);
  return new Uint8Array(
    createHash('sha256')
      .update(ID_COMMIT_DOMAIN)
      .update(padded)
      .update(Uint8Array.of(bytes.length))
      .update(idSalt)
      .digest(),
  );
};

/**
 * Validate one concrete parameter value against its policy rule.
 *
 * @throws if the value is empty, exceeds `maxLength`, or contains a disallowed byte.
 */
export const validatePathParamValue = (
  name: string,
  value: string,
  rule: PathParamRule,
): Uint8Array => {
  const bytes = new TextEncoder().encode(value);
  const maxLength = rule.maxLength ?? MAX_PATH_PARAM_LENGTH;
  if (bytes.length === 0 || bytes.length > maxLength || bytes.length > MAX_PATH_PARAM_LENGTH) {
    throw new Error(
      `path parameter '${name}' length ${bytes.length} is outside 1..=${Math.min(maxLength, MAX_PATH_PARAM_LENGTH)}`,
    );
  }
  if (!CHARSET_PATTERNS[rule.charset].test(value)) {
    throw new Error(`path parameter '${name}' does not match charset '${rule.charset}'`);
  }
  return bytes;
};

/**
 * Parse and validate a path template like `/path/{id}/baba`.
 *
 * Requires a leading `/`, at least one `{name}` placeholder, non-empty literals
 * separating placeholders, no stray braces or `#`/whitespace, and canonical URL
 * form when dummy single-segment values are substituted.
 *
 * @throws if the template is malformed or non-canonical.
 */
export const parsePathTemplate = (template: string): ParsedPathTemplate => {
  if (!template.startsWith('/')) {
    throw new Error('pathTemplate must start with /');
  }
  if (template.includes('#')) {
    throw new Error('pathTemplate cannot contain a fragment (#)');
  }
  for (let i = 0; i < template.length; i += 1) {
    const code = template.charCodeAt(i);
    if (code <= 0x20 || code >= 0x7f) {
      throw new Error('pathTemplate must contain printable ASCII without spaces');
    }
  }

  const literals: string[] = [];
  const paramNames: string[] = [];
  const seen = new Set<string>();
  let cursor = 0;

  while (cursor < template.length) {
    const open = template.indexOf('{', cursor);
    const closeBefore = template.indexOf('}', cursor);
    if (closeBefore >= 0 && (open < 0 || closeBefore < open)) {
      throw new Error("pathTemplate has an unmatched '}'");
    }
    if (open < 0) {
      literals.push(template.slice(cursor));
      break;
    }
    const close = template.indexOf('}', open + 1);
    if (close < 0) {
      throw new Error("pathTemplate has an unmatched '{'");
    }
    const literal = template.slice(cursor, open);
    if (paramNames.length > 0 && literal.length === 0) {
      throw new Error('adjacent placeholders in pathTemplate must be separated by a literal');
    }
    const name = template.slice(open + 1, close);
    if (!PARAM_NAME_RE.test(name)) {
      throw new Error(`invalid placeholder name ${JSON.stringify(name)} in pathTemplate`);
    }
    if (seen.has(name)) {
      throw new Error(`duplicate placeholder '${name}' in pathTemplate`);
    }
    seen.add(name);
    literals.push(literal);
    paramNames.push(name);
    cursor = close + 1;
    if (cursor === template.length) {
      literals.push('');
    }
  }

  if (paramNames.length === 0) {
    throw new Error('pathTemplate must declare at least one {param} placeholder');
  }
  if (paramNames.length > MAX_PATH_PARAMS) {
    throw new Error(`pathTemplate declares more than ${MAX_PATH_PARAMS} placeholders`);
  }

  // Every placeholder must sit inside the path component (before any `?` query),
  // separated as a path segment or inside a literal segment, and the substituted
  // URL must stay in canonical WHATWG form (refusing `..`, `.`, or backslashes).
  const queryStart = template.indexOf('?');
  if (queryStart >= 0 && template.indexOf('{', queryStart) >= 0) {
    throw new Error('pathTemplate placeholders are only supported in the path, not the query');
  }
  const dummy = literals.reduce(
    (acc, lit, idx) => acc + lit + (idx < paramNames.length ? '0' : ''),
    '',
  );
  const parsed = URL.parse(`https://example.invalid${dummy}`);
  if (parsed === null || `${parsed.pathname}${parsed.search}` !== dummy) {
    throw new Error('pathTemplate is not in canonical URL form');
  }

  return { template, literals, paramNames };
};

/**
 * Substitute validated parameter values into a parsed template to form the concrete
 * request path (and optional literal query string).
 *
 * @throws if any template parameter is missing, extra, or violates its rule.
 */
export const renderPathTemplate = (
  parsed: ParsedPathTemplate,
  values: Readonly<Record<string, string>>,
  rules: Readonly<Record<string, PathParamRule>>,
): string => {
  const expected = new Set(parsed.paramNames);
  for (const key of Object.keys(values)) {
    if (!expected.has(key)) {
      throw new Error(`unexpected path parameter '${key}' not in pathTemplate`);
    }
  }
  let out = parsed.literals[0] as string;
  for (let i = 0; i < parsed.paramNames.length; i += 1) {
    const name = parsed.paramNames[i] as string;
    if (!Object.hasOwn(values, name)) {
      throw new Error(`missing value for path parameter '${name}'`);
    }
    const rule = rules[name];
    if (rule === undefined) {
      throw new Error(`missing policy rule for path parameter '${name}'`);
    }
    const value = values[name] as string;
    validatePathParamValue(name, value, rule);
    out += value + (parsed.literals[i + 1] as string);
  }
  return out;
};

/**
 * Prover-side helper: compute which sent transcript ranges to reveal and which exact
 * `[start, end)` ranges belong to the hidden path parameters.
 *
 * Every secret header value and every hidden path parameter slice is excluded from
 * `revealedSent`.
 *
 * @throws if the sent transcript does not start with the expected request line or
 *   hides a structural header.
 */
export const privateRequestReveals = (
  sent: Uint8Array,
  parsed: ParsedPathTemplate,
  values: Readonly<Record<string, string>>,
  rules: Readonly<Record<string, PathParamRule>>,
  secretHeaderNames: ReadonlySet<string>,
): { revealedSent: ByteRange[]; paramRanges: LocatedPathParam[] } => {
  for (const name of ['host', 'connection', 'content-length', 'transfer-encoding']) {
    if (secretHeaderNames.has(name)) {
      throw new Error(`the ${name} header cannot be secret`);
    }
  }
  const text = latin1(sent);
  const firstCrLf = text.indexOf('\r\n');
  const headerEnd = text.indexOf('\r\n\r\n');
  if (firstCrLf < 0 || headerEnd < 0) {
    throw new Error('the request headers do not end');
  }

  const requestLine = text.slice(0, firstCrLf);
  const renderedTarget = renderPathTemplate(parsed, values, rules);
  const match = /^(GET|POST|PUT|PATCH) (.+) HTTP\/1\.1$/.exec(requestLine);
  if (match === null || match[2] !== renderedTarget) {
    throw new Error('the sent request line does not match the rendered pathTemplate');
  }

  // Locate each parameter's exact byte range inside line 0.
  const targetStart = (match[1] as string).length + 1;
  const paramRanges: LocatedPathParam[] = [];
  const hidden: ByteRange[] = [];
  let offset = targetStart + (parsed.literals[0] as string).length;
  for (let i = 0; i < parsed.paramNames.length; i += 1) {
    const name = parsed.paramNames[i] as string;
    const len = Buffer.byteLength(values[name] as string, 'latin1');
    const range: ByteRange = [offset, offset + len];
    paramRanges.push({ name, range });
    hidden.push(range);
    offset += len + (parsed.literals[i + 1] as string).length;
  }

  // Hide secret header values, matching `requestReveals` in `../redact.ts`.
  let lineStart = firstCrLf + 2;
  while (lineStart < headerEnd + 2) {
    const lineEnd = text.indexOf('\r\n', lineStart);
    const line = text.slice(lineStart, lineEnd);
    const colon = line.indexOf(':');
    if (colon > 0 && secretHeaderNames.has(line.slice(0, colon).toLowerCase())) {
      const valueStart = lineStart + colon + 1 + (line[colon + 1] === ' ' ? 1 : 0);
      hidden.push([valueStart, lineEnd]);
    }
    lineStart = lineEnd + 2;
  }

  const reveals: ByteRange[] = [];
  let cursor = 0;
  for (const [start, end] of mergeRanges(hidden)) {
    reveals.push([cursor, start]);
    cursor = end;
  }
  reveals.push([cursor, sent.length]);
  return { revealedSent: mergeRanges(reveals), paramRanges };
};

/**
 * Attestor-side helper: read a partially revealed sent transcript whose request line
 * hides only the exact `{param}` slots declared by `parsed`.
 *
 * Checks:
 * - Method, spaces, every template literal, and ` HTTP/1.1\r\n` are fully revealed
 *   and match byte-for-byte.
 * - Between consecutive template literals sits a single contiguous unrevealed run
 *   whose length is within `1..=maxLength`.
 * - `Host`, `Connection: close`, header framing, `Content-Length`, and body follow
 *   the same rules as `readRequest`.
 *
 * @throws on any hidden structural byte, template mismatch, or malformed framing.
 */
export const readPrivatePathRequest = (
  sent: RevealedBytes,
  parsed: ParsedPathTemplate,
  rules: Readonly<Record<string, PathParamRule>>,
): PrivatePathRequest => {
  const { data } = sent;
  const mask = maskOf(sent);

  const revealedSpan = (start: number, end: number): boolean => {
    if (start < 0 || end > data.length || start > end) return false;
    for (let i = start; i < end; i += 1) {
      if (mask[i] !== 1) return false;
    }
    return true;
  };

  const matchRevealedLiteral = (pos: number, expected: string): number => {
    const bytes = Buffer.from(expected, 'latin1');
    const end = pos + bytes.length;
    if (!revealedSpan(pos, end)) {
      throw new Error('a required literal in the request line is hidden or truncated');
    }
    for (let i = 0; i < bytes.length; i += 1) {
      if (data[pos + i] !== bytes[i]) {
        throw new Error('the request line does not match the policy pathTemplate');
      }
    }
    return end;
  };

  // Line 0: revealed method + ' ' + template literals with unrevealed param gaps + ' HTTP/1.1\r\n'.
  let pos = 0;
  let method: PrivatePathRequest['method'] | undefined;
  for (const candidate of ['GET', 'POST', 'PUT', 'PATCH'] as const) {
    const prefix = `${candidate} `;
    if (revealedSpan(0, prefix.length) && latin1(data.subarray(0, prefix.length)) === prefix) {
      method = candidate;
      pos = prefix.length;
      break;
    }
  }
  if (method === undefined) {
    throw new Error('the request line does not start with a revealed GET, POST, PUT or PATCH');
  }

  pos = matchRevealedLiteral(pos, parsed.literals[0] as string);

  const paramRanges: LocatedPathParam[] = [];
  for (let i = 0; i < parsed.paramNames.length; i += 1) {
    const name = parsed.paramNames[i] as string;
    const rule = rules[name];
    if (rule === undefined) {
      throw new Error(`missing policy rule for path parameter '${name}'`);
    }
    const maxLen = Math.min(rule.maxLength ?? MAX_PATH_PARAM_LENGTH, MAX_PATH_PARAM_LENGTH);

    // Every byte of the hidden parameter must be unrevealed.
    const start = pos;
    while (pos < data.length && mask[pos] !== 1) {
      pos += 1;
    }
    const end = pos;
    const len = end - start;
    if (len < 1 || len > maxLen) {
      throw new Error(`hidden path parameter '${name}' length ${len} is outside 1..=${maxLen}`);
    }
    paramRanges.push({ name, range: [start, end] });
    pos = matchRevealedLiteral(pos, parsed.literals[i + 1] as string);
  }

  pos = matchRevealedLiteral(pos, ' HTTP/1.1\r\n');

  // Remaining headers and body: identical framing rules to `readRequest` in `../http.ts`.
  const headers: { name: string; value?: string }[] = [];
  let bodyStart = -1;
  while (bodyStart < 0) {
    if (pos + 1 >= data.length) {
      throw new Error('the request headers do not end');
    }
    if (data[pos] === CR && data[pos + 1] === LF) {
      if (!revealedSpan(pos, pos + 2)) {
        throw new Error('the request header terminator is hidden');
      }
      bodyStart = pos + 2;
      break;
    }
    let end = pos;
    let hidden = false;
    let colon = -1;
    for (;;) {
      if (end + 1 >= data.length) {
        throw new Error('a request header line has no ending');
      }
      if (mask[end] !== 1) {
        if (colon < 0) {
          throw new Error('a request header name is hidden');
        }
        hidden = true;
        end += 1;
        continue;
      }
      if (data[end] === 0x3a && colon < 0) colon = end;
      if (data[end] === CR || data[end] === LF) {
        if (data[end] === CR && data[end + 1] === LF && mask[end + 1] === 1) break;
        throw new Error('a request header line has a bare line break');
      }
      end += 1;
    }
    const name = latin1(data.subarray(pos, colon));
    if (!HEADER_TOKEN.test(name)) {
      throw new Error(`a request header name is not a token: ${JSON.stringify(name)}`);
    }
    const lowered = name.toLowerCase();
    if (hidden && ALWAYS_REVEALED.has(lowered)) {
      throw new Error(`the request hides its ${lowered} header`);
    }
    headers.push(
      hidden
        ? { name: lowered }
        : { name: lowered, value: trimOws(latin1(data.subarray(colon + 1, end))) },
    );
    pos = end + 2;
  }

  const [hostLine, connectionLine, ...rest] = headers;
  if (hostLine?.name !== 'host' || hostLine.value === undefined || hostLine.value === '') {
    throw new Error('the first request header is not a revealed Host');
  }
  if (connectionLine?.name !== 'connection' || connectionLine.value?.toLowerCase() !== 'close') {
    throw new Error('the second request header is not Connection: close');
  }
  if (rest.some(({ name }) => name === 'host' || name === 'connection')) {
    throw new Error('the request repeats its Host or Connection header');
  }
  if (rest.some(({ name }) => name === 'transfer-encoding')) {
    throw new Error('the request cannot use Transfer-Encoding');
  }
  if (!revealedSpan(bodyStart, data.length)) {
    throw new Error('the request body has hidden bytes');
  }
  const body = data.slice(bodyStart);
  const lengths = rest.filter(({ name }) => name === 'content-length');
  if (lengths.length > 1) {
    throw new Error('the request repeats Content-Length');
  }
  const contentLength = lengths[0]?.value;
  if (contentLength === undefined ? body.length !== 0 : contentLength !== String(body.length)) {
    throw new Error('the request Content-Length does not match its body');
  }

  return {
    method,
    host: hostLine.value,
    body,
    paramRanges,
  };
};
