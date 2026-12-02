import type { Endpoint, TrafficEntry } from "../models";
import { endpointKey, normalizeUrl } from "./url";
import { authPatternLabel, extractSchema } from "./schema";

/** Merge a traffic entry into the endpoint registry (pure; returns updated endpoint). */
export function upsertEndpoint(registry: Map<string, Endpoint>, t: TrafficEntry): Endpoint {
  const { normalizedPath, params } = normalizeUrl(t.url);
  const key = endpointKey(t.method, normalizedPath);
  const existing = registry.get(key);
  const reqSchema = extractSchema(t.reqBody);
  const respSchema = extractSchema(t.respBody);
  const sensitive = respSchema.filter((f) => f.sensitive).map((f) => f.name);

  if (!existing) {
    const ep: Endpoint = {
      id: key,
      method: t.method.toUpperCase(),
      normalizedPath,
      protocol: t.protocol,
      paramTypes: paramTypeMap(params),
      reqSchema,
      respSchema,
      sensitiveFields: sensitive,
      authPattern: authPatternLabel(t.auth),
      sampleTrafficIds: [t.id],
      activity: 1,
      firstSeen: t.ts,
      lastSeen: t.ts,
      relatedEndpointIds: [],
    };
    registry.set(key, ep);
    return ep;
  }

  existing.activity += 1;
  existing.lastSeen = Math.max(existing.lastSeen, t.ts);
  if (existing.sampleTrafficIds.length < 50) existing.sampleTrafficIds.push(t.id);
  if (!existing.respSchema.length && respSchema.length) existing.respSchema = respSchema;
  if (!existing.reqSchema.length && reqSchema.length) existing.reqSchema = reqSchema;
  for (const s of sensitive) if (!existing.sensitiveFields.includes(s)) existing.sensitiveFields.push(s);
  for (const [name, type] of Object.entries(paramTypeMap(params))) {
    if (!(name in existing.paramTypes)) existing.paramTypes[name] = type;
  }
  if (existing.authPattern === "none") {
    const label = authPatternLabel(t.auth);
    if (label !== "none") existing.authPattern = label;
  }
  return existing;
}

function paramTypeMap(params: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.keys(params).map((key) => [key, "string"]));
}

export function buildRegistry(entries: TrafficEntry[]): Endpoint[] {
  const registry = new Map<string, Endpoint>();
  for (const t of entries) {
    if (t.kind !== "api") continue;
    upsertEndpoint(registry, t);
  }
  linkRelated([...registry.values()]);
  return [...registry.values()];
}

/** Link endpoints that share path prefixes (e.g. /users and /users/{id}). */
export function linkRelated(endpoints: Endpoint[]): void {
  for (const a of endpoints) {
    for (const b of endpoints) {
      if (a.id === b.id) continue;
      const aSeg = a.normalizedPath.split("/").filter(Boolean);
      const bSeg = b.normalizedPath.split("/").filter(Boolean);
      
      // Only link if one is a prefix of the other (parent/child relationship)
      const isPrefix = aSeg.length < bSeg.length && aSeg.every((seg, i) => seg === bSeg[i]);
      const isChild = bSeg.length < aSeg.length && bSeg.every((seg, i) => seg === aSeg[i]);
      
      if (isPrefix || isChild) {
        if (!a.relatedEndpointIds.includes(b.id)) a.relatedEndpointIds.push(b.id);
      }
    }
  }
}