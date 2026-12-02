import type { AuthIndicators, SchemaField } from "../models";

const SENSITIVE_KEY =
  /(password|passwd|secret|token|api[_-]?key|authorization|auth|session|ssn|credit|card|cvv|pin|private)/i;

export function detectAuth(headers: Record<string, string>): AuthIndicators {
  const lower: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = v;
  const auth = lower["authorization"] || "";
  return {
    hasCookie: "cookie" in lower,
    hasAuthHeader: "authorization" in lower,
    hasBearer: /^bearer\s/i.test(auth),
    hasApiKey:
      "x-api-key" in lower ||
      "api-key" in lower ||
      Object.keys(lower).some((k) => /api[_-]?key/.test(k)),
  };
}

export function extractSchema(body?: string): SchemaField[] {
  if (!body) return [];
  let json: unknown;
  try {
    json = JSON.parse(body);
  } catch {
    return [];
  }
  const fields: SchemaField[] = [];
  walk(json, "", fields, 0);
  return fields;
}

function walk(value: unknown, prefix: string, out: SchemaField[], depth: number): void {
  if (depth > 4 || value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    if (value.length) walk(value[0], `${prefix}[]`, out, depth + 1);
    return;
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const name = prefix ? `${prefix}.${k}` : k;
    out.push({ name, type: valueType(v), sensitive: SENSITIVE_KEY.test(k) });
    if (v && typeof v === "object") walk(v, name, out, depth + 1);
  }
}

function valueType(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  return typeof v;
}

export function authPatternLabel(a: AuthIndicators): string {
  if (a.hasBearer) return "bearer";
  if (a.hasApiKey) return "api-key";
  if (a.hasCookie) return "cookie";
  if (a.hasAuthHeader) return "authorization";
  return "none";
}