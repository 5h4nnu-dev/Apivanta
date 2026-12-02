# Apivanta

**AI-powered passive API security analyst and learning companion**

A browser extension that passively observes API traffic in web applications, automatically discovers endpoints, identifies security weaknesses through deterministic rules and AI analysis, and helps developers and security learners understand API architectures.

## Features

### Passive Traffic Capture
- Observes network traffic via `chrome.devtools.network` (full request/response bodies)
- Classifies traffic: API (REST/GraphQL) vs static assets vs documents
- No request modification, replay, or injection — strictly passive

### Endpoint Intelligence
- URL normalization: `/users/101` → `/users/{id}` grouping
- Schema extraction from observed request/response bodies
- Authentication pattern detection (Bearer, API key, cookies)
- Sensitive field identification (PII, secrets, tokens)
- Endpoint relationship mapping (parent/child paths)

### Deterministic Security Analysis (17 rules)
| Category | Rules |
|----------|-------|
| Security Misconfiguration | Missing headers, CORS (wildcard/credentials), debug endpoints |
| Authentication/Session | Insecure cookies, missing auth indicators |
| Information Disclosure | Verbose errors, sensitive data in URLs, PII exposure |
| Injection | SQL/NoSQL error patterns |
| Rate Limiting | Missing rate-limit headers |
| OWASP API Top 10 | BOLA/IDOR, BFLA, Mass Assignment, Deprecated versions |

### AI-Powered Analysis (Groq)
- Evidence-grounded findings (must cite traffic IDs)
- Prompt injection defenses via delimited evidence + system prompts
- Per-endpoint and contextual Q&A assistant
- Explicit consent required before any data leaves browser

### Privacy-First Design
- Local-first: IndexedDB storage, configurable retention
- Redaction before egress: Bearer tokens, JSON secrets, sensitive headers
- Encrypted API key storage (AES-GCM + PBKDF2)
- No telemetry, no external calls without consent

### Reporting & UX
- Interactive DevTools panel: live traffic, endpoint graph, findings, reports
- HTML/JSON export with redaction
- Finding explanations with investigation steps + AI Q&A
- Beginner-friendly severity/confidence separation

## Installation

### Chrome/Edge (Developer Mode)
1. Build: `npm run build` → outputs to `dist/`
2. Open `chrome://extensions` → Enable **Developer mode**
3. Click **Load unpacked** → Select `dist/` folder
 4. Open DevTools (F12) → **Apivanta** panel appears

### First-run Setup (AI Features)
On first install, a setup page opens automatically:
1. Get a Groq API key at <https://console.groq.com/keys>
2. Paste it in the setup page
3. Check the consent checkbox (data is redacted before sending)
4. Click **Save & Continue** — key is encrypted and stored

You can reopen setup anytime: right-click extension → **Options**.

### Development
```bash
# Install dependencies
npm install

# Development with HMR
npm run dev

# Type-check + lint + test + build
npm run typecheck && npm run lint && npm test && npm run build
```

## Usage

1. **Open target application** in browser tab
2. **Open DevTools** → Click **Apivanta** panel
3. **Click "Monitor"** to start passive capture
4. **Interact normally** with the application
5. **Review results:**
   - **Traffic** tab: raw request/response list
   - **Endpoints** tab: grouped endpoints + relationship graph
   - **Findings** tab: deterministic + AI findings with "Explain" dialogs
   - **Reports** tab: export HTML/JSON assessment reports
   - **Settings**: configure retention, AI consent, Groq API key

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Chrome DevTools Panel                     │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌────────────┐  │
│  │ Traffic  │  │Endpoints │  │ Findings │  │  Reports   │  │
│  └──────────┘  └──────────┘  └──────────┘  └────────────┘  │
└─────────────────────────────────────────────────────────────┘
                              │
                    ┌─────────┴─────────┐
                    ▼                   ▼
            ┌─────────────┐      ┌──────────────┐
            │  Zustand    │      │  IndexedDB   │
            │  (state)    │◄────►│  (persistence)│
            └─────────────┘      └──────────────┘
                              │
                    ┌─────────┴─────────┐
                    ▼                   ▼
            ┌─────────────┐      ┌──────────────┐
            │ Normalizer  │      │  Deterministic│
            │ + Registry  │      │  Analyzer    │
            └─────────────┘      └──────────────┘
                              │
                              ▼
                      ┌──────────────┐
                      │ Redactor     │
                      │ (secrets)    │
                      └──────────────┘
                              │
              ┌───────────────┴───────────────┐
              ▼                               ▼
      ┌───────────────┐               ┌────────────────┐
      │ AI Analyzer   │               │ User Consent   │
      │ (Groq)        │               │ Gate           │
      └───────────────┘               └────────────────┘
```

### Core Modules
| Path | Responsibility |
|------|----------------|
| `src/core/capture/` | DevTools network capture, classification |
| `src/core/normalize/` | URL normalization, schema extraction, endpoint registry |
| `src/core/analyze/` | 17 deterministic rules (OWASP API Top 10 aligned) |
| `src/core/redact/` | Secret stripping (tokens, headers, JSON, URL parameters) |
| `src/core/ai/` | Provider abstraction + Groq adapter with injection defenses |
| `src/core/db/` | IndexedDB persistence with retention cleanup |
| `src/core/report/` | HTML/JSON report generation |
| `src/panel/` | React DevTools panel UI |

## Configuration

Settings stored in `chrome.storage.local` (API key encrypted separately):

| Setting | Description | Default |
|---------|-------------|---------|
| `monitoring` | Auto-start capture on panel open | `false` |
| `aiConsent` | Allow redacted data to Groq | `false` |
| `groqApiKey` | Groq API key (encrypted at rest) | `""` |
| `retentionDays` | Auto-delete data older than N days | `7` |

## Security Model

- **Passive only**: No request modification, replay, or payload injection
- **Local-first**: All traffic stored in browser IndexedDB
- **Redaction pipeline**: Runs before any AI analysis or export
- **Consent gate**: Explicit per-session confirmation before Groq calls
- **Prompt injection defense**: Evidence wrapped in `<evidence>` delimiters; system prompt forbids instruction execution from payload
- **Encrypted secrets**: Groq key encrypted with AES-GCM using PBKDF2 and a per-install random salt

## Testing

```bash
# Run all tests
npm test

# Watch mode
npm run test:watch
```

Test coverage: deterministic rules, normalization, redaction, classifier, AI response parsing, graph layout, report generation.

## Project Structure

```
src/
├── background/          # Service worker (retention alarm)
├── core/
│   ├── ai/              # AI provider abstraction + Groq
│   ├── analyze/         # Deterministic rules
│   ├── capture/         # DevTools network capture
│   ├── db/              # IndexedDB persistence
│   ├── normalize/       # URL normalization, registry
│   ├── redact/          # Secret redaction
│   ├── report/          # HTML/JSON export
│   ├── models.ts        # TypeScript interfaces
│   └── settings.ts      # Encrypted settings storage
├── devtools/            # DevTools panel entry point
├── panel/               # React DevTools panel
│   ├── App.tsx          # Main panel component
│   ├── Graph.tsx        # Endpoint relationship graph
│   ├── FindingExplanation.tsx  # AI explanation modal
│   └── store.ts         # Zustand state
├── popup/               # Toolbar popup
└── manifest.config.ts   # MV3 manifest definition
```

## Requirements

- Chrome 88+ / Edge 88+ (Manifest V3, `devtools.network`)
- Node 18+ for development

## License

MIT