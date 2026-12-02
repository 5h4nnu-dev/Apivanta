export interface RedactionResult {
  text: string;
  redacted: boolean;
  /** Present only when headers were supplied to `redact()`. */
  headers?: Record<string, string>;
}

const SECRET_HEADERS = [
  "authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-csrf-token",
];

const SECRET_BODY =
  /("?(password|passwd|pwd|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|authorization|session[_-]?id|session|cookie|private[_-]?key)"?\s*[:=]\s*"?)([^"&,\s}]+)/gi;

const BEARER = /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi;

/** Query/hash parameter names whose values should never leave the browser. */
const SECRET_PARAM =
  /^(password|passwd|pwd|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|authorization|auth|session|session[_-]?id|ssn|credit[_-]?card|card|cvv|pin|private[_-]?key)$/i;

/** Strip secrets from arbitrary text/headers before AI analysis or export. */
export function redact(input: string, headers?: Record<string, string>): RedactionResult {
  let text = input;
  let redacted = false;

  text = text.replace(BEARER, () => {
    redacted = true;
    return "Bearer [REDACTED]";
  });

  text = text.replace(SECRET_BODY, (_m, p1: string) => {
    redacted = true;
    return `${p1}[REDACTED]`;
  });

  const result: RedactionResult = { text, redacted };

  if (headers) {
    const safeHeaders = redactHeaders(headers);
    const headerChanged = Object.keys(safeHeaders).some((k) => safeHeaders[k] !== headers[k]);
    result.headers = safeHeaders;
    result.redacted = redacted || headerChanged;
  }

  return result;
}

/** Redact secret query-string and fragment parameters from a URL. */
export function redactUrl(url: string): string {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return redact(url).text;
  }

  let changed = false;
  for (const key of [...parsed.searchParams.keys()]) {
    if (SECRET_PARAM.test(key)) {
      parsed.searchParams.set(key, "REDACTED");
      changed = true;
    }
  }

  if (parsed.hash) {
    const rawHash = parsed.hash.startsWith("#") ? parsed.hash.slice(1) : parsed.hash;
    const hashParams = new URLSearchParams(rawHash);
    let hashChanged = false;
    for (const key of [...hashParams.keys()]) {
      if (SECRET_PARAM.test(key)) {
        hashParams.set(key, "REDACTED");
        changed = true;
        hashChanged = true;
      }
    }
    if (hashChanged) parsed.hash = hashParams.toString();
  }

  return changed ? parsed.toString() : url;
}

export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  const copy: Record<string, string> = { ...headers };
  for (const k of Object.keys(copy)) {
    if (SECRET_HEADERS.includes(k.toLowerCase())) copy[k] = "[REDACTED]";
  }
  return copy;
}
