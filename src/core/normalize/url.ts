const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const HEX = /\b[0-9a-f]{24,}\b/gi;
const NUMERIC = /\b\d+\b/g;

export interface NormalizedUrl {
  normalizedPath: string;
  params: Record<string, string>;
}

/**
 * Replace dynamic path segments (numbers, UUIDs, hex ids) with {param}
 * placeholders so /users/101 and /users/102 collapse to /users/{id}.
 */
export function normalizeUrl(url: string): NormalizedUrl {
  let path: string;
  try {
    path = new URL(url).pathname;
  } catch {
    path = url;
  }
  const params: Record<string, string> = {};
  const segments = path.split("/").map((seg) => {
    if (!seg) return seg;
    if (UUID.test(seg)) {
      UUID.lastIndex = 0;
      return addParam(params, "uuid");
    }
    if (HEX.test(seg)) {
      HEX.lastIndex = 0;
      return addParam(params, "hex");
    }
    if (NUMERIC.test(seg)) {
      NUMERIC.lastIndex = 0;
      return addParam(params, "id");
    }
    return seg;
  });
  return { normalizedPath: segments.join("/"), params };
}

function addParam(params: Record<string, string>, base: string): string {
  let name = base;
  let i = 1;
  while (params[name] !== undefined) {
    name = `${base}${i++}`;
  }
  params[name] = "*";
  return `{${name}}`;
}

export function endpointKey(method: string, normalizedPath: string): string {
  return `${method.toUpperCase()} ${normalizedPath}`;
}