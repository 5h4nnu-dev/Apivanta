import type { ApiProtocol, TrafficKind } from "../models";

const STATIC_EXT = /\.(png|jpe?g|gif|svg|webp|ico|css|js|mjs|woff2?|ttf|eot|map|mp4|webm)$/i;

export function classifyKind(url: string, contentType?: string): TrafficKind {
  const ct = (contentType || "").toLowerCase();
  if (ct.includes("text/html")) return "document";
  if (
    ct.includes("image/") ||
    ct.includes("font/") ||
    ct.includes("text/css") ||
    ct.includes("javascript") ||
    ct.includes("video/") ||
    ct.includes("audio/")
  ) {
    return "static";
  }
  if (STATIC_EXT.test(url)) return "static";
  if (ct.includes("json") || ct.includes("graphql") || ct.includes("x-protobuf")) return "api";
  const path = urlPath(url);
  if (/\/api\b|\/graphql\b|\/rest\b|\/v\d+\//i.test(path)) return "api";
  return "other";
}

export function detectProtocol(url: string, reqBody?: string, contentType?: string): ApiProtocol {
  const path = urlPath(url).toLowerCase();
  if (path.includes("/graphql") || (contentType || "").includes("graphql")) return "graphql";
  if (reqBody && /"?query"?\s*[:,]|mutation\s|subscription\s/.test(reqBody)) return "graphql";
  if (/\/api\b|\/rest\b|\/v\d+\//i.test(path)) return "rest";
  return "unknown";
}

function urlPath(url: string): string {
  try {
    return new URL(url).pathname;
  } catch {
    return url;
  }
}