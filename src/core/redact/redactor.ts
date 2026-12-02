export interface RedactionResult {
  text: string;
  redacted: boolean;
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
  /("?(password|passwd|secret|token|api[_-]?key|access_token|refresh_token|authorization|session|cookie)"?\s*[:=]\s*"?)([^"&,\s}]+)/gi;

const BEARER = /\bBearer\s+[A-Za-z0-9._-]+/gi;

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

  if (headers) {
    const copy = { ...headers };
    for (const h of SECRET_HEADERS) {
      for (const k of Object.keys(copy)) {
        if (k.toLowerCase() === h) {
          copy[k] = "[REDACTED]";
          redacted = true;
        }
      }
    }
    // Note: caller should use returned copy if they need redacted headers
  }

  return { text, redacted };
}

export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  const copy: Record<string, string> = { ...headers };
  for (const k of Object.keys(copy)) {
    if (SECRET_HEADERS.includes(k.toLowerCase())) copy[k] = "[REDACTED]";
  }
  return copy;
}