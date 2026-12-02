import { useState, useEffect, useRef } from "react";
import type { Finding, TrafficEntry } from "../core/models";

interface FindingExplanationProps {
  finding: Finding;
  traffic: TrafficEntry[];
  onClose: () => void;
  onAskQuestion: (question: string) => Promise<string>;
}

export function FindingExplanation({ finding, traffic, onClose, onAskQuestion }: FindingExplanationProps) {
  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState("");
  const [loading, setLoading] = useState(false);
  const evidenceTraffic = traffic.filter((t) => finding.evidence.includes(t.id));
  const modalRef = useRef<HTMLDivElement>(null);
  const closeBtnRef = useRef<HTMLButtonElement>(null);
  const previousActiveElement = useRef<HTMLElement | null>(null);

  useEffect(() => {
    previousActiveElement.current = document.activeElement as HTMLElement;
    closeBtnRef.current?.focus();
    document.body.style.overflow = "hidden";
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.body.style.overflow = "";
      document.removeEventListener("keydown", handleKeyDown);
      previousActiveElement.current?.focus();
    };
  }, [onClose]);

  const handleOverlayClick = (e: React.MouseEvent) => {
    if (e.target === e.currentTarget) onClose();
  };

  const handleAsk = async () => {
    if (!question.trim() || loading) return;
    setLoading(true);
    try {
      const res = await onAskQuestion(question);
      setAnswer(res);
    } finally {
      setLoading(false);
    }
  };

  const handleFocusTrap = (e: React.KeyboardEvent) => {
    if (e.key !== "Tab") return;
    const focusable = modalRef.current?.querySelectorAll<HTMLElement>(
      'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
    );
    if (!focusable || focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  };

  return (
    <div
      ref={modalRef}
      className="explanation-modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="explanation-title"
      onClick={handleOverlayClick}
      onKeyDown={handleFocusTrap}
    >
      <div className="explanation-content">
        <header className="explanation-header">
          <h2 id="explanation-title">{finding.title}</h2>
          <button
            ref={closeBtnRef}
            className="close-btn"
            onClick={onClose}
            aria-label="Close explanation"
          >
            ×
          </button>
        </header>

        <section className="explanation-section">
          <h3>What this means</h3>
          <p>{finding.description}</p>
        </section>

        <section className="explanation-section">
          <h3>Why it's suspicious</h3>
          <p>{finding.aiReasoning || finding.description}</p>
        </section>

        <section className="explanation-section">
          <h3>Potential impact</h3>
          <p>{finding.impact}</p>
        </section>

        <section className="explanation-section">
          <h3>Evidence</h3>
          {evidenceTraffic.map((t) => (
            <details key={t.id} className="evidence-item">
              <summary>{t.method} {t.url} → {t.status}</summary>
              <pre>{t.respBody?.slice(0, 1000) || "(no body)"}</pre>
            </details>
          ))}
        </section>

        <section className="explanation-section">
          <h3>Investigation steps</h3>
          <ol>
            {finding.investigationSteps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>
        </section>

        <section className="explanation-section">
          <h3>Remediation</h3>
          <p>{finding.remediation}</p>
        </section>

        <section className="explanation-section qa-section">
          <h3>Ask a question</h3>
          <div className="qa-input">
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && handleAsk()}
              placeholder="e.g., How would I test this manually?"
              disabled={loading}
              aria-label="Your question about this finding"
            />
            <button className="btn primary" onClick={handleAsk} disabled={loading || !question.trim()}>
              {loading ? "Thinking..." : "Ask"}
            </button>
          </div>
          {answer && (
            <div className="qa-answer">
              <h4>Answer:</h4>
              <p>{answer}</p>
            </div>
          )}
        </section>

        <div className="explanation-footer">
          <span className={`sev ${finding.severity}`}>{finding.severity}</span>
          <span className="conf">confidence: {finding.confidence}</span>
          <span className="status">{finding.verificationStatus}</span>
        </div>
      </div>
    </div>
  );
}