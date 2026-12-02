import { useEffect, useRef, useState } from "react";
import { useStore } from "./store";
import { startDevtoolsCapture } from "../core/capture/devtools";
import { db } from "../core/db";
import { loadSettings, saveSettings, type Settings } from "../core/settings";
import { GroqProvider } from "../core/ai/groq";
import { buildRegistry } from "../core/normalize/registry";
import { EndpointGraph } from "./Graph";
import { FindingExplanation } from "./FindingExplanation";
import { buildReport, generateHtmlReport, generateJsonReport } from "../core/report/report";

type Tab = "traffic" | "endpoints" | "findings" | "reports" | "settings";

export function App() {
  const [tab, setTab] = useState<Tab>("traffic");
  const [capturing, setCapturing] = useState(false);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [explainFinding, setExplainFinding] = useState<ReturnType<typeof useStore.getState>["findings"][number] | null>(null);
  const [targetUrl, setTargetUrl] = useState("");
  const stopRef = useRef<(() => void) | null>(null);
  const { traffic, endpoints, findings, addTraffic, selectedEndpointId, selectEndpoint } = useStore();

  useEffect(() => {
    loadSettings().then(setSettings);
    db.getAllTraffic().then((t) => {
      if (t.length) {
        const eps = buildRegistry(t);
        useStore.getState().hydrate(t, eps, []);
        // Extract target from first API traffic
        const firstApi = t.find((x) => x.kind === "api");
        if (firstApi) {
          try {
            const u = new URL(firstApi.url);
            setTargetUrl(`${u.protocol}//${u.host}`);
          } catch {
            // Ignore invalid URLs
          }
        }
      }
    });
  }, []);

  const toggleCapture = () => {
    if (capturing) {
      stopRef.current?.();
      stopRef.current = null;
      setCapturing(false);
    } else {
      stopRef.current = startDevtoolsCapture((e) => {
        addTraffic(e);
        void db.putTraffic(e);
      });
      setCapturing(true);
    }
  };

  const runAI = async () => {
    if (!settings?.aiConsent || !settings.groqApiKey) return;
    const provider = new GroqProvider({ apiKey: settings.groqApiKey });
    for (const ep of endpoints) {
      const samples = traffic.filter((t) => ep.sampleTrafficIds.includes(t.id));
      const res = await provider.analyze({ endpoint: ep, samples });
      for (const f of res) {
        useStore.setState((s) => ({ findings: [...s.findings, f] }));
        void db.putFinding(f);
      }
    }
  };

  const askQuestion = async (question: string): Promise<string> => {
    if (!settings?.aiConsent || !settings.groqApiKey || !explainFinding) return "AI not configured.";
    const provider = new GroqProvider({ apiKey: settings.groqApiKey });
    const ep = endpoints.find((e) => e.id === explainFinding.endpointId);
    if (!ep) return "Endpoint not found.";
    const samples = traffic.filter((t) => ep.sampleTrafficIds.includes(t.id));
    return provider.askQuestion({ endpoint: ep, samples }, question);
  };

  const updateSettings = async (patch: Partial<Settings>) => {
    if (!settings) return;
    const next = { ...settings, ...patch };
    setSettings(next);
    await saveSettings(next);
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
          <SettingsView settings={settings} onChange={updateSettings} />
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
  endpoints,
  onExplain,
}: {
  findings: ReturnType<typeof useStore.getState>["findings"];
  onRunAI: () => void;
  aiReady: boolean;
  endpoints: ReturnType<typeof useStore.getState>["endpoints"];
  onExplain: (f: ReturnType<typeof useStore.getState>["findings"][number]) => void;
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
        <button className="btn" disabled={!aiReady} onClick={handleRunAI}>
          Run AI analysis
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
}: {
  settings: Settings;
  onChange: (p: Partial<Settings>) => void;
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
      <button className="btn danger" onClick={() => db.clearAll()}>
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