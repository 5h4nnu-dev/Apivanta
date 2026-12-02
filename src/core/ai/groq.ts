import type { Finding } from "../models";
import { buildEvidenceBundle, parseAIResponse, SYSTEM_PROMPT, QA_SYSTEM_PROMPT } from "./provider";
import type { AIProvider, AIAnalysisRequest } from "./provider";

export interface GroqConfig {
  apiKey: string;
  model?: string;
  endpoint?: string;
  timeoutMs?: number;
}

const DEFAULT_ENDPOINT = "https://api.groq.com/openai/v1/chat/completions";
const DEFAULT_MODEL = "llama-3.3-70b-versatile";
const DEFAULT_TIMEOUT = 30000;

async function fetchWithTimeout(
  url: string,
  options: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(id);
  }
}

export class GroqProvider implements AIProvider {
  readonly name = "groq";
  constructor(private cfg: GroqConfig) {}

  async analyze(req: AIAnalysisRequest): Promise<Finding[]> {
    if (!this.cfg.apiKey) return [];
    const evidence = buildEvidenceBundle(req);
    const res = await fetchWithTimeout(
      this.cfg.endpoint ?? DEFAULT_ENDPOINT,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${this.cfg.apiKey}`,
        },
        body: JSON.stringify({
          model: this.cfg.model ?? DEFAULT_MODEL,
          temperature: 0,
          messages: [
            { role: "system", content: SYSTEM_PROMPT },
            { role: "user", content: `Analyze this endpoint evidence:\n${evidence}` },
          ],
        }),
      },
      this.cfg.timeoutMs ?? DEFAULT_TIMEOUT,
    );
    if (!res.ok) return [];
    const data = (await res.json()) as {
      choices?: { message?: { content?: string } }[];
    };
    const content = data.choices?.[0]?.message?.content ?? "";
    return parseAIResponse(content, req.endpoint.id, new Set(req.samples.map((s) => s.id)));
  }

  async askQuestion(req: AIAnalysisRequest, question: string): Promise<string> {
    if (!this.cfg.apiKey) return "AI not configured.";
    const evidence = buildEvidenceBundle(req);
    const res = await fetchWithTimeout(
      this.cfg.endpoint ?? DEFAULT_ENDPOINT,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${this.cfg.apiKey}`,
        },
        body: JSON.stringify({
          model: this.cfg.model ?? DEFAULT_MODEL,
          temperature: 0.2,
          messages: [
            { role: "system", content: QA_SYSTEM_PROMPT },
            { role: "user", content: `Evidence:\n${evidence}\n\nQuestion: ${question}` },
          ],
        }),
      },
      this.cfg.timeoutMs ?? DEFAULT_TIMEOUT,
    );
    if (!res.ok) return "Failed to get answer.";
    const data = (await res.json()) as {
      choices?: { message?: { content?: string } }[];
    };
    return data.choices?.[0]?.message?.content ?? "No answer received.";
  }
}