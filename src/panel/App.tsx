import { useCallback, useEffect, useRef, useState } from "react";
import type { Finding, TrafficEntry } from "../core/models";
import { useStore } from "./store";
import { startDevtoolsCapture } from "../core/capture/devtools";
import { db } from "../core/db";
import { loadSettings, saveSettings, type Settings } from "../core/settings";
import { GroqProvider } from "../core/ai/groq";
import { buildRegistry, linkRelated } from "../core/normalize/registry";
import { runDeterministic } from "../core/analyze/rules";
import { EndpointGraph } from "./Graph";
import { FindingExplanation } from "./FindingExplanation";
import { buildReport, generateHtmlReport, generateJsonReport } from "../core/report/report";

type Tab = "traffic" | "endpoints" | "findings" | "reports" | "settings";

export function App() {
  const [tab, setTab] = useState<Tab>("traffic");
  const [capturing, setCapturing] = useState(false);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [aiRunning, setAiRunning] = useState(false);
  const [explainFinding, setExplainFinding] = useState<Finding | null>(null);
  const [targetUrl, setTargetUrl] = useState("");
  const stopRef = useRef<(() => void) | null>(null);
  const settingsRef = useRef<Settings | null>(null);
  const saveChainRef = useRef<Promise<void>>(Promise.resolve());
  const { traffic, endpoints, findings, addTraffic, selectedEndpointId, selectEndpoint } = useStore();

  useEffect(() => {
    let cancelled = false;

    loadSettings()
      .then((s) => {
        if (cancelled) return;
        settingsRef.current = s;
        setSettings(s);
      })
      .catch((err) => console.error("[Apivanta] Failed to load settings:", err));

    Promise.all([db.getAllTraffic(), db.getAllEndpoints(), db.getAllFindings()])
      .then(([savedTraffic, savedEndpoints, savedFindings]) => {
        if (cancelled) return;

        // Rebuild from traffic so schemas/relations reflect retained data, then
        // keep any persisted endpoints whose traffic has been pruned.
        const byId = new Map(buildRegistry(savedTraffic).map((ep) => [ep.id, ep]));
        for (const ep of savedEndpoints) {
          if (!byId.has(ep.id)) byId.set(ep.id, ep);
        }
        const eps = [...byId.values()];
        linkRelated(eps);

        // Regenerate deterministic findings so they survive reloads even for
        // data captured before findings were persisted. Saved AI findings are
        // kept as-is.
        const regenerated = eps.flatMap((ep) =>
          runDeterministic(
            ep,
            savedTraffic.filter((t) => ep.sampleTrafficIds.includes(t.id)),
          ),
        );
        const findingsById = new Map<string, Finding>();
        for (const f of savedFindings) {
          // Drop legacy deterministic findings that used a non-unique id.
          if (f.source === "deterministic" && !f.id.includes("::")) continue;
          findingsById.set(f.id, f);
        }
        for (const f of regenerated) findingsById.set(f.id, f);

        useStore.getState().hydrate(savedTraffic, eps, [...findingsById.values()]);

        const firstApi = savedTraffic.find((x) => x.kind === "api");
        if (firstApi) {
          try {
            const u = new URL(firstApi.url);
            setTargetUrl(`${u.protocol}//${u.host}`);
          } catch {
            // Ignore invalid URLs
          }
        }
      })
      .catch((err) => console.error("[Apivanta] Failed to load captured data:", err));

    return () => {
      cancelled = true;
    };
  }, []);

  const handleEntry = useCallback(
    (e: TrafficEntry) => {
      const { endpoint, newFindings } = addTraffic(e);
      void db.putTraffic(e).catch((err) => console.error("[Apivanta] Failed to save traffic:", err));
      if (endpoint) {
        void db
          .putEndpoint(endpoint)
          .catch((err) => console.error("[Apivanta] Failed to save endpoint:", err));
      }
      for (const f of newFindings) {
        void db.putFinding(f).catch((err) => console.error("[Apivanta] Failed to save finding:", err));
      }
    },
    [addTraffic],
  );

  const toggleCapture = () => {
    if (stopRef.current) {
      stopRef.current();
      stopRef.current = null;
      setCapturing(false);
    } else {
      try {
        stopRef.current = startDevtoolsCapture(handleEntry);
        setCapturing(true);
      } catch (err) {
        console.error("[Apivanta] Failed to start capture:", err);
      }
    }
  };

  // Auto-start capture when the "monitoring" setting is enabled.
  useEffect(() => {
    if (!settings?.monitoring || stopRef.current) return;
    try {
      stopRef.current = startDevtoolsCapture(handleEntry);
      setCapturing(true);
    } catch (err) {
      console.error("[Apivanta] Failed to auto-start capture:", err);
      return;
    }
    return () => {
      stopRef.current?.();
      stopRef.current = null;
      setCapturing(false);
    };
  }, [settings?.monitoring, handleEntry]);

  // Always release the devtools listener when the panel closes.
  useEffect(
    () => () => {
      stopRef.current?.();
      stopRef.current = null;
    },
    [],
  );

  const runAI = async () => {
    if (!settings?.aiConsent || !settings.groqApiKey || aiRunning) return;
    setAiRunning(true);
    const provider = new GroqProvider({ apiKey: settings.groqApiKey });
    try {
      for (const ep of endpoints) {
        const samples = traffic.filter((t) => ep.sampleTrafficIds.includes(t.id));
        let res: Finding[] = [];
        try {
          res = await provider.analyze({ endpoint: ep, samples });
        } catch (err) {
          console.error(`[Apivanta] AI analysis failed for ${ep.id}:`, err);
          continue;
        }

        const seen = new Set(
          useStore
            .getState()
            .findings.filter((f) => f.source === "ai")
            .map((f) => `${f.endpointId}::${f.title}`),
        );
        const fresh = res.filter((f) => !seen.has(`${f.endpointId}::${f.title}`));
        if (!fresh.length) continue;

        useStore.setState((s) => ({ findings: [...s.findings, ...fresh] }));
        for (const f of fresh) {
          void db.putFinding(f).catch((err) => console.error("[Apivanta] Failed to save finding:", err));
        }
      }
    } finally {
      setAiRunning(false);
    }
  };

  const askQuestion = async (question: string): Promise<string> => {
    if (!settings?.aiConsent || !settings.groqApiKey || !explainFinding) return "AI not configured.";
    const provider = new GroqProvider({ apiKey: settings.groqApiKey });
    const ep = endpoints.find((e) => e.id === explainFinding.endpointId);
    if (!ep) return "Endpoint not found.";
    const samples = traffic.filter((t) => ep.sampleTrafficIds.includes(t.id));
    try {
      return await provider.askQuestion({ endpoint: ep, samples }, question);
    } catch (err) {
      console.error("[Apivanta] AI question failed:", err);
      return "Failed to get an answer. Check your network connection and API key.";
    }
  };

  const updateSettings = (patch: Partial<Settings>) => {
    const current = settingsRef.current;
    if (!current) return;
    const next = { ...current, ...patch };
    settingsRef.current = next;
    setSettings(next);
    // Serialize writes so rapid edits (e.g. typing an API key) cannot land
    // out of order.
    saveChainRef.current = saveChainRef.current
      .then(() => saveSettings(next))
      .catch((err) => console.error("[Apivanta] Failed to save settings:", err));
  };

  const clearData = async () => {
    try {
      await db.clearAll();
      useStore.getState().reset();
      setExplainFinding(null);
    } catch (err) {
      console.error("[Apivanta] Failed to clear captured data:", err);
    }
  };

  const exportHtml = () => {
    const report = buildReport(targetUrl || "unknown", endpoints, findings);
    const html = generateHtmlReport(report);
    const blob = new Blob([html], { type: "text/html" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `apivanta-report-${Date.now()}.html`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportJson = () => {
    const report = buildReport(targetUrl || "unknown", endpoints, findings);
    const json = generateJsonReport(report);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `apivanta-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const selected = endpoints.find((e) => e.id === selectedEndpointId) ?? null;

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">Apivanta</div>
        <nav className="tabs">
          {(["traffic", "endpoints", "findings", "reports", "settings"] as Tab[]).map((t) => (
            <button key={t} className={tab === t ? "tab active" : "tab"} onClick={() => setTab(t)}>
              {t}
            </button>
          ))}
        </nav>
        <button className={capturing ? "btn danger" : "btn primary"} onClick={toggleCapture}>
          {capturing ? "Stop" : "Monitor"}
        </button>
      </header>

      <main className="content">
        {tab === "traffic" && (
          <TrafficView traffic={traffic} />
        )}
        {tab === "endpoints" && (
          <div className="split">
            <EndpointList endpoints={endpoints} selectedId={selectedEndpointId} onSelect={selectEndpoint} />
            <div className="detail">
              <EndpointGraph endpoints={endpoints} selectedId={selectedEndpointId} onSelect={selectEndpoint} />
              {selected && <EndpointDetail endpoint={selected} traffic={traffic} />}
            </div>
          </div>
        )}
        {tab === "findings" && (
          <FindingsView
            findings={findings}
            onRunAI={runAI}
            aiReady={!!settings?.aiConsent && !!settings?.groqApiKey}
            aiRunning={aiRunning}
            endpoints={endpoints}
            onExplain={setExplainFinding}
          />
        )}
        {tab === "reports" && (
          <ReportsView
            targetUrl={targetUrl}
            setTargetUrl={setTargetUrl}
            endpoints={endpoints}
            findings={findings}
            onExportHtml={exportHtml}
            onExportJson={exportJson}
          />
        )}
        {tab === "settings" && settings && (
          <SettingsView settings={settings} onChange={updateSettings} onClear={clearData} />
        )}
      </main>

      {explainFinding && (
        <FindingExplanation
          finding={explainFinding}
          traffic={traffic}
          onClose={() => setExplainFinding(null)}
          onAskQuestion={askQuestion}
        />
      )}
    </div>
  );
}

function TrafficView({ traffic }: { traffic: ReturnType<typeof useStore.getState>["traffic"] }) {
  return (
    <table className="table">
      <thead>
        <tr><th>Method</th><th>Status</th><th>Type</th><th>URL</th></tr>
      </thead>
      <tbody>
        {traffic.map((t) => (
          <tr key={t.id + t.ts}>
            <td>{t.method}</td>
            <td>{t.status}</td>
            <td>{t.kind}</td>
            <td className="url">{t.url}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function EndpointList({
  endpoints,
  selectedId,
  onSelect,
}: {
  endpoints: ReturnType<typeof useStore.getState>["endpoints"];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  return (
    <ul className="list">
      {endpoints.map((e) => (
        <li key={e.id} className={selectedId === e.id ? "list-item active" : "list-item"} onClick={() => onSelect(e.id)}>
          <span className="method">{e.method}</span> {e.normalizedPath}
          <span className="count">×{e.activity}</span>
        </li>
      ))}
      {!endpoints.length && <li className="empty">No endpoints yet.</li>}
    </ul>
  );
}

function EndpointDetail({
  endpoint,
  traffic,
}: {
  endpoint: ReturnType<typeof useStore.getState>["endpoints"][number] | null;
  traffic: ReturnType<typeof useStore.getState>["traffic"];
}) {
  if (!endpoint) return <div className="detail empty">Select an endpoint.</div>;
  const sample = traffic.find((t) => endpoint.sampleTrafficIds.includes(t.id));
  return (
    <div className="detail">
      <h2>{endpoint.method} {endpoint.normalizedPath}</h2>
      <p>Protocol: {endpoint.protocol} · Auth: {endpoint.authPattern} · Calls: {endpoint.activity}</p>
      <h3>Related</h3>
      <p>{endpoint.relatedEndpointIds.join(", ") || "none"}</p>
      <h3>Sensitive fields</h3>
      <p>{endpoint.sensitiveFields.join(", ") || "none"}</p>
      <h3>Response schema</h3>
      <pre>{JSON.stringify(endpoint.respSchema, null, 2)}</pre>
      {sample && (
        <>
          <h3>Sample response</h3>
          <pre>{sample.respBody?.slice(0, 1000) ?? "(no body)"}</pre>
        </>
      )}
    </div>
  );
}

function FindingsView({
  findings,
  onRunAI,
  aiReady,
  aiRunning,
  endpoints,
  onExplain,
}: {
  findings: Finding[];
  onRunAI: () => void;
  aiReady: boolean;
  aiRunning: boolean;
  endpoints: ReturnType<typeof useStore.getState>["endpoints"];
  onExplain: (f: Finding) => void;
}) {
  const [confirmOpen, setConfirmOpen] = useState(false);

  const handleRunAI = () => {
    if (!aiReady) return;
    setConfirmOpen(true);
  };

  const handleConfirm = () => {
    setConfirmOpen(false);
    onRunAI();
  };

  return (
    <div>
      <div className="row">
        <button className="btn" disabled={!aiReady || aiRunning} onClick={handleRunAI}>
          {aiRunning ? "Analyzing…" : "Run AI analysis"}
        </button>
        {!aiReady && <span className="hint">Enable AI consent + key in Settings.</span>}
      </div>
      {confirmOpen && (
        <div className="confirm-dialog" role="dialog" aria-modal="true">
          <h3>Confirm AI Analysis</h3>
          <p>
            This will send <strong>redacted</strong> request/response data for {endpoints.length} endpoints to Groq AI.
            No secrets, tokens, or cookies are transmitted.
          </p>
          <div className="confirm-actions">
            <button className="btn" onClick={() => setConfirmOpen(false)}>Cancel</button>
            <button className="btn primary" onClick={handleConfirm}>Proceed</button>
          </div>
        </div>
      )}
      {findings.map((f) => (
        <div key={f.id} className="finding">
          <div className="finding-head">
            <span className={`sev ${f.severity}`}>{f.severity}</span>
            <strong>{f.title}</strong>
            <span className="conf">confidence: {f.confidence}</span>
            <span className="status">{f.verificationStatus}</span>
          </div>
          <p>{f.description}</p>
          <p className="muted">Evidence: {f.evidence.join(", ")} · {f.source}</p>
          <p className="muted">Remediation: {f.remediation}</p>
          <div className="finding-actions">
            <button className="btn" onClick={() => onExplain(f)}>Explain</button>
          </div>
        </div>
      ))}
      {!findings.length && <div className="empty">No findings yet.</div>}
    </div>
  );
}

function SettingsView({
  settings,
  onChange,
  onClear,
}: {
  settings: Settings;
  onChange: (p: Partial<Settings>) => void;
  onClear: () => void;
}) {
  return (
    <div className="settings">
      <label>
        <input type="checkbox" checked={settings.monitoring} onChange={(e) => onChange({ monitoring: e.target.checked })} />
        Passive monitoring
      </label>
      <label>
        <input type="checkbox" checked={settings.aiConsent} onChange={(e) => onChange({ aiConsent: e.target.checked })} />
        Consent to send redacted data to Groq AI
      </label>
      <label>
        Groq API key
        <input
          type="password"
          value={settings.groqApiKey}
          onChange={(e) => onChange({ groqApiKey: e.target.value })}
          placeholder="gsk_..."
        />
      </label>
      <label>
        Retention (days)
        <input
          type="number"
          min={1}
          value={settings.retentionDays}
          onChange={(e) => onChange({ retentionDays: Number(e.target.value) || 7 })}
        />
      </label>
      <button className="btn danger" onClick={() => void onClear()}>
        Delete all captured data
      </button>
    </div>
  );
}

function ReportsView({
  targetUrl,
  setTargetUrl,
  endpoints,
  findings,
  onExportHtml,
  onExportJson,
}: {
  targetUrl: string;
  setTargetUrl: (url: string) => void;
  endpoints: ReturnType<typeof useStore.getState>["endpoints"];
  findings: ReturnType<typeof useStore.getState>["findings"];
  onExportHtml: () => void;
  onExportJson: () => void;
}) {
  const highFindings = findings.filter((f) => f.severity === "critical" || f.severity === "high").length;
  const verifiedFindings = findings.filter((f) => f.verificationStatus === "verified").length;

  return (
    <div className="reports">
      <div className="report-header">
        <h2>Security Assessment Report</h2>
        <label className="target-input">
          Target URL
          <input
            type="url"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            placeholder="https://example.com"
          />
        </label>
      </div>

      <div className="summary-cards">
        <div className="stat-card">
          <div className="stat-value">{endpoints.length}</div>
          <div className="stat-label">Endpoints Discovered</div>
        </div>
        <div className="stat-card">
          <div className="stat-value">{findings.length}</div>
          <div className="stat-label">Total Findings</div>
        </div>
        <div className="stat-card warn">
          <div className="stat-value">{highFindings}</div>
          <div className="stat-label">High / Critical</div>
        </div>
        <div className="stat-card ok">
          <div className="stat-value">{verifiedFindings}</div>
          <div className="stat-label">Verified</div>
        </div>
      </div>

      <div className="export-actions">
        <button className="btn primary" onClick={onExportHtml} disabled={!endpoints.length && !findings.length}>
          Export HTML Report
        </button>
        <button className="btn" onClick={onExportJson} disabled={!endpoints.length && !findings.length}>
          Export JSON Report
        </button>
      </div>

      {(!endpoints.length && !findings.length) && (
        <div className="empty">No data captured yet. Enable monitoring and interact with a target application.</div>
      )}
    </div>
  );
}