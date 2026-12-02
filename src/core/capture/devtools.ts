import type { TrafficEntry } from "../models";
import { classifyKind, detectProtocol } from "./classifier";
import { detectAuth } from "../normalize/schema";

function headersToObject(h: { name: string; value: string }[] | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const item of h ?? []) out[item.name] = item.value;
  return out;
}

function genId(): string {
  return `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

/**
 * Convert a HAR entry's start time to an epoch-millisecond timestamp.
 * `chrome.devtools.network` hands us HAR entries, where `time` is the request
 * duration in milliseconds — NOT a timestamp. `startedDateTime` is the real one.
 */
export function entryTimestamp(startedDateTime: string | undefined, fallback = Date.now()): number {
  if (!startedDateTime) return fallback;
  const parsed = Date.parse(startedDateTime);
  return Number.isFinite(parsed) ? parsed : fallback;
}

/** Decode a base64 response body into UTF-8 text. */
export function decodeBase64Body(content: string): string {
  const binary = atob(content);
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

/** Attach a passive devtools.network listener and stream normalized TrafficEntry objects. */
export function startDevtoolsCapture(onEntry: (e: TrafficEntry) => void): () => void {
  const tabId = chrome.devtools.inspectedWindow.tabId;

  const handler: Parameters<typeof chrome.devtools.network.onRequestFinished.addListener>[0] = (req) => {
    const res = req.response;
    const contentType = res.content?.mimeType;
    const kind = classifyKind(req.request.url, contentType);
    const protocol = detectProtocol(req.request.url, req.request.postData?.text, contentType);
    const reqHeaders = headersToObject(req.request.headers);

    const entry: TrafficEntry = {
      id: genId(),
      tabId,
      ts: entryTimestamp(req.startedDateTime),
      url: req.request.url,
      method: req.request.method,
      reqHeaders,
      reqBody: req.request.postData?.text,
      status: res.status,
      respHeaders: headersToObject(res.headers),
      contentType,
      kind,
      protocol,
      auth: detectAuth(reqHeaders),
    };

    const emit = () => {
      try {
        onEntry(entry);
      } catch (err) {
        console.debug("[Apivanta] Failed to process traffic entry:", err);
      }
    };

    try {
      // NOTE: getContent() lives on the HAR entry (the request), not on response.
      req.getContent((body, encoding) => {
        try {
          entry.respBody = encoding === "base64" ? decodeBase64Body(body) : body;
        } catch (err) {
          // Binary/compressed content may not be decodable as UTF-8 — keep raw text.
          console.debug("[Apivanta] Could not decode response body:", err);
          entry.respBody = body;
        }
        emit();
      });
    } catch (err) {
      // getContent failed (e.g., opaque response, network error) - still emit entry
      console.debug("[Apivanta] getContent failed:", err);
      emit();
    }
  };

  chrome.devtools.network.onRequestFinished.addListener(handler);
  return () => chrome.devtools.network.onRequestFinished.removeListener(handler);
}
