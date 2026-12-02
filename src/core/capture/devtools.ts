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

/** Attach a passive devtools.network listener and stream normalized TrafficEntry objects. */
export function startDevtoolsCapture(onEntry: (e: TrafficEntry) => void): () => void {
  const tabId = chrome.devtools.inspectedWindow.tabId;

  const handler: Parameters<typeof chrome.devtools.network.onRequestFinished.addListener>[0] = (req) => {
    const res = req.response;
    const contentType = res.content?.mimeType;
    const kind = classifyKind(req.request.url, contentType);
    const protocol = detectProtocol(req.request.url, req.request.postData?.text, contentType);

    const entry: TrafficEntry = {
      id: genId(),
      tabId,
      ts: req.time ?? Date.now(),
      url: req.request.url,
      method: req.request.method,
      reqHeaders: headersToObject(req.request.headers),
      reqBody: req.request.postData?.text,
      status: res.status,
      respHeaders: headersToObject(res.headers),
      contentType,
      kind,
      protocol,
      auth: detectAuth(headersToObject(req.request.headers)),
    };

    try {
      (res as unknown as { getContent: (cb: (body: string) => void) => void }).getContent((body: string) => {
        entry.respBody = body;
        onEntry(entry);
      });
    } catch (err) {
      // getContent failed (e.g., opaque response, network error) - still emit entry
      console.debug("[Apivanta] getContent failed:", err);
      onEntry(entry);
    }
  };

  chrome.devtools.network.onRequestFinished.addListener(handler);
  return () => chrome.devtools.network.onRequestFinished.removeListener(handler);
}