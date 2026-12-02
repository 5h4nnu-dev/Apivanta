import type { Endpoint, Finding, TrafficEntry } from "../models";
import type { Rule, RuleContext } from "./types";

function mk(
  id: string,
  title: string,
  category: string,
  endpointId: string,
  description: string,
  evidence: string[],
  severity: Finding["severity"],
  confidence: Finding["confidence"],
  impact: string,
  investigationSteps: string[],
  remediation: string,
  verificationStatus: Finding["verificationStatus"] = "suspicious",
): Omit<Finding, "ts" | "source"> {
  return {
    id,
    title,
    category,
    endpointId,
    description,
    evidence,
    impact,
    severity,
    confidence,
    investigationSteps,
    remediation,
    verificationStatus,
  };
}

const MISSING_SECURITY_HEADERS = ["content-security-policy", "x-content-type-options", "strict-transport-security"];

const SENSITIVE_PARAMS = /(password|passwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|authorization|auth|ssn|credit|card|cvv|pin|private|dob|address|phone|email)/i;

function getQueryString(url: string): string {
  try {
    return new URL(url).search;
  } catch {
    const q = url.indexOf("?");
    return q >= 0 ? url.slice(q) : "";
  }
}

const PII_FIELDS = /(email|phone|address|ssn|dob|date[_-]?of[_-]?birth|credit|card|iban|passport|license)/i;

const SQL_INJECTION_PATTERNS = /(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b|\binsert\b.*\binto\b|\bupdate\b.*\bset\b|\bdelete\b.*\bfrom\b|\bdrop\b|\bexec\b|\bexecute\b)/i;

const NOSQL_INJECTION_PATTERNS = /(\$where|\$ne|\$gt|\$lt|\$gte|\$lte|\$in|\$nin|\$or|\$and|\$not|\$regex)/i;

export const RULES: Rule[] = [
  {
    id: "missing-security-headers",
    title: "Missing security headers",
    category: "Security Misconfiguration",
    run: ({ endpoint, samples }: RuleContext) => {
      const s = samples[0];
      if (!s) return null;
      const lower: Record<string, string> = {};
      for (const [k, v] of Object.entries(s.respHeaders)) lower[k.toLowerCase()] = v;
      const missing = MISSING_SECURITY_HEADERS.filter((h) => !(h in lower));
      if (missing.length < 2) return null;
      return mk(
        "missing-security-headers",
        "Missing security headers",
        "Security Misconfiguration",
        endpoint.id,
        `Response is missing: ${missing.join(", ")}.`,
        [s.id],
        "low",
        "high",
        "Increases exposure to content-sniffing, XSS, and downgrade attacks.",
        ["Inspect response headers in DevTools", "Compare with a known secure baseline"],
        "Add the missing security headers at the server or edge.",
        "observed",
      );
    },
  },
  {
    id: "insecure-cors-credentials",
    title: "Permissive CORS with credentials",
    category: "Security Misconfiguration",
    run: ({ endpoint, samples }) => {
      const s = samples[0];
      if (!s) return null;
      const lower: Record<string, string> = {};
      for (const [k, v] of Object.entries(s.respHeaders)) lower[k.toLowerCase()] = v;
      const allow = lower["access-control-allow-origin"];
      const creds = (lower["access-control-allow-credentials"] || "").toLowerCase() === "true";
      if (allow === "*" && creds) {
        return mk(
          "insecure-cors-credentials",
          "Permissive CORS with credentials",
          "Security Misconfiguration",
          endpoint.id,
          "ACAO is '*' while ACAC is true — an invalid and dangerous combination.",
          [s.id],
          "high",
          "medium",
          "Could allow cross-origin reads of sensitive data if a browser accepts it.",
          ["Send a credentialed cross-origin request from an authorized origin"],
          "Reflect only trusted origins and avoid wildcard with credentials.",
        );
      }
      return null;
    },
  },
  {
    id: "insecure-cors-wildcard",
    title: "Wildcard CORS",
    category: "Security Misconfiguration",
    run: ({ endpoint, samples }) => {
      const s = samples[0];
      if (!s) return null;
      const lower: Record<string, string> = {};
      for (const [k, v] of Object.entries(s.respHeaders)) lower[k.toLowerCase()] = v;
      const allow = lower["access-control-allow-origin"];
      if (allow === "*") {
        return mk(
          "insecure-cors-wildcard",
          "Wildcard CORS",
          "Security Misconfiguration",
          endpoint.id,
          "Access-Control-Allow-Origin is wildcard.",
          [s.id],
          "low",
          "high",
          "Any origin can read responses if they contain sensitive data.",
          ["Check whether responses include sensitive data"],
          "Restrict allowed origins to trusted domains.",
          "observed",
        );
      }
      return null;
    },
  },
  {
    id: "insecure-cookie",
    title: "Insecure cookie attributes",
    category: "Authentication/Session Weakness",
    run: ({ endpoint, samples }) => {
      const s = samples[0];
      if (!s) return null;
      const setCookie = Object.entries(s.respHeaders).find(
        ([k]) => k.toLowerCase() === "set-cookie",
      )?.[1];
      if (!setCookie) return null;
      const issues: string[] = [];
      if (!/secure/i.test(setCookie)) issues.push("missing Secure");
      if (!/httponly/i.test(setCookie)) issues.push("missing HttpOnly");
      if (!/samesite/i.test(setCookie)) issues.push("missing SameSite");
      if (!issues.length) return null;
      return mk(
        "insecure-cookie",
        "Insecure cookie attributes",
        "Authentication/Session Weakness",
        endpoint.id,
        `Set-Cookie has ${issues.join(", ")}.`,
        [s.id],
        "medium",
        "high",
        "Cookie may be exposed to XSS or sent over insecure channels.",
        ["Inspect Set-Cookie in response"],
        "Set Secure, HttpOnly, and SameSite attributes.",
        "observed",
      );
    },
  },
  {
    id: "verbose-error",
    title: "Verbose error / stack trace disclosure",
    category: "Information Disclosure",
    run: ({ endpoint, samples }) => {
      const s = samples.find((x) => x.status >= 500) || samples[0];
      if (!s || !s.respBody) return null;
      if (/stack\s*trace|at\s+\w+\.\w+\(|\.java:\d+|Traceback|SyntaxError|Warning:/i.test(s.respBody)) {
        return mk(
          "verbose-error",
          "Verbose error / stack trace disclosure",
          "Information Disclosure",
          endpoint.id,
          "Response body appears to contain a stack trace or internal error detail.",
          [s.id],
          "medium",
          "medium",
          "Leaks internal structure, file paths, and library versions.",
          ["Trigger an error condition in an authorized test"],
          "Return generic error messages; log details server-side.",
        );
      }
      return null;
    },
  },
  {
    id: "sensitive-exposure",
    title: "Potential sensitive data exposure",
    category: "Excessive Data Exposure / API3",
    run: ({ endpoint }) => {
      if (!endpoint.sensitiveFields.length) return null;
      return mk(
        "sensitive-exposure",
        "Potential sensitive data exposure",
        "Excessive Data Exposure (API3)",
        endpoint.id,
        `Response schema includes potentially sensitive fields: ${endpoint.sensitiveFields.join(", ")}.`,
        endpoint.sampleTrafficIds.slice(0, 3),
        "medium",
        "low",
        "Sensitive fields may be returned to clients that do not need them.",
        ["Confirm whether the caller is authorized to see these fields"],
        "Return only required fields; apply field-level authorization.",
        "potential",
      );
    },
  },
  {
    id: "no-auth",
    title: "No authentication indicators",
    category: "Authentication Weakness",
    run: ({ endpoint }) => {
      if (endpoint.authPattern !== "none") return null;
      return mk(
        "no-auth",
        "No authentication indicators",
        "Authentication Weakness",
        endpoint.id,
        "Observed requests carried no cookie, bearer, or API-key credentials.",
        endpoint.sampleTrafficIds.slice(0, 3),
        "low",
        "low",
        "Endpoint may be unintentionally public.",
        ["Confirm whether the endpoint is meant to be public"],
        "Require authentication if the data is not public.",
        "inconclusive",
      );
    },
  },
  {
    id: "bola-indicator",
    title: "Potential BOLA / IDOR indicator",
    category: "Broken Object Level Authorization (API1)",
    run: ({ endpoint, samples }) => {
      if (endpoint.method !== "GET" && endpoint.method !== "DELETE" && endpoint.method !== "PUT" && endpoint.method !== "PATCH") return null;
      if (!endpoint.normalizedPath.includes("{")) return null;
      const hasAuth = samples.some((s) => s.auth.hasBearer || s.auth.hasCookie || s.auth.hasApiKey);
      if (!hasAuth) return null;
      const idParams = Object.keys(endpoint.paramTypes).filter((k) => /id|uuid|key/.test(k.toLowerCase()));
      if (!idParams.length) return null;
      return mk(
        "bola-indicator",
        "Potential BOLA / IDOR indicator",
        "Broken Object Level Authorization (API1)",
        endpoint.id,
        `Endpoint ${endpoint.method} ${endpoint.normalizedPath} accepts object identifiers (${idParams.join(", ")}) with authentication. Verify that users can only access their own objects.`,
        endpoint.sampleTrafficIds.slice(0, 3),
        "high",
        "low",
        "If authorization is not enforced per-object, users may access or modify other users' data.",
        ["Test with different user accounts accessing same object IDs", "Check if 403/404 returned for unauthorized access"],
        "Implement object-level authorization checks; verify ownership before access.",
        "potential",
      );
    },
  },
  {
    id: "bfla-indicator",
    title: "Potential BFLA indicator",
    category: "Broken Function Level Authorization (API2)",
    run: ({ endpoint, samples }) => {
      const sensitiveMethods = ["DELETE", "PUT", "PATCH", "POST"];
      if (!sensitiveMethods.includes(endpoint.method)) return null;
      const hasAuth = samples.some((s) => s.auth.hasBearer || s.auth.hasCookie || s.auth.hasApiKey);
      if (!hasAuth) return null;
      const adminLike = /admin|manage|delete|update|create|modify|config|setting/.test(endpoint.normalizedPath);
      if (!adminLike) return null;
      return mk(
        "bfla-indicator",
        "Potential BFLA indicator",
        "Broken Function Level Authorization (API2)",
        endpoint.id,
        `Sensitive method ${endpoint.method} on administrative endpoint ${endpoint.normalizedPath} requires authentication. Verify that non-admin users cannot access this function.`,
        endpoint.sampleTrafficIds.slice(0, 3),
        "high",
        "low",
        "If function-level authorization is missing, regular users may perform privileged actions.",
        ["Test with non-admin user account", "Verify 403 is returned for unauthorized roles"],
        "Implement role-based access control (RBAC) for sensitive functions.",
        "potential",
      );
    },
  },
  {
    id: "mass-assignment",
    title: "Potential mass assignment",
    category: "Mass Assignment (API6)",
    run: ({ endpoint, samples }) => {
      if (!["POST", "PUT", "PATCH"].includes(endpoint.method)) return null;
      const reqSample = samples.find((s) => s.reqBody);
      if (!reqSample || !reqSample.reqBody) return null;
      let fieldCount = 0;
      try {
        const parsed = JSON.parse(reqSample.reqBody);
        if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
          fieldCount = Object.keys(parsed).length;
        }
      } catch {
        // Not JSON - fall back to rough heuristic
        fieldCount = (reqSample.reqBody.match(/:/g) || []).length;
      }
      if (fieldCount < 5) return null;
      return mk(
        "mass-assignment",
        "Potential mass assignment",
        "Mass Assignment (API6)",
        endpoint.id,
        `Request body contains ${fieldCount} fields — may allow overwriting unintended properties (e.g., isAdmin, role, balance).`,
        [reqSample.id],
        "medium",
        "low",
        "Attacker could modify sensitive fields not intended for client input.",
        ["Submit request with extra fields like 'isAdmin: true'", "Verify server ignores or rejects unknown fields"],
        "Use allowlists for bindable fields; never bind directly to domain models.",
        "potential",
      );
    },
  },
  {
    id: "rate-limiting-absent",
    title: "No rate-limiting headers observed",
    category: "Rate Limiting (API4)",
    run: ({ endpoint, samples }) => {
      const s = samples[0];
      if (!s) return null;
      const lower: Record<string, string> = {};
      for (const [k, v] of Object.entries(s.respHeaders)) lower[k.toLowerCase()] = v;
      const hasRateLimit = "x-ratelimit-limit" in lower || "ratelimit-limit" in lower || "x-rate-limit-limit" in lower;
      const hasRetryAfter = "retry-after" in lower;
      if (hasRateLimit || hasRetryAfter) return null;
      return mk(
        "rate-limiting-absent",
        "No rate-limiting headers observed",
        "Rate Limiting (API4)",
        endpoint.id,
        "Response lacks rate-limit headers (X-RateLimit-Limit, Retry-After). Endpoint may be vulnerable to brute-force or DoS.",
        [s.id],
        "medium",
        "low",
        "Attackers can make unlimited requests, enabling credential stuffing, enumeration, or DoS.",
        ["Send rapid requests to observe if 429 is returned", "Check if IP-based limiting exists without headers"],
        "Implement rate limiting with appropriate headers; return 429 when exceeded.",
        "potential",
      );
    },
  },
  {
    id: "sensitive-in-url",
    title: "Sensitive data in URL parameters",
    category: "Information Disclosure",
    run: ({ endpoint, samples }) => {
      const s = samples[0];
      if (!s) return null;
      const queryString = getQueryString(s.url);
      if (SENSITIVE_PARAMS.test(queryString)) {
        return mk(
          "sensitive-in-url",
          "Sensitive data in URL parameters",
          "Information Disclosure",
          endpoint.id,
          "URL contains potentially sensitive parameters (tokens, passwords, PII). These may be logged in server logs, proxies, and browser history.",
          [s.id],
          "medium",
          "medium",
          "Sensitive data exposed in logs, Referer headers, and browser history.",
          ["Check server/proxy logs for parameter leakage", "Move sensitive params to request body or headers"],
          "Use POST body or headers for sensitive data; avoid query strings.",
          "observed",
        );
      }
      return null;
    },
  },
  {
    id: "pii-exposure",
    title: "PII fields in response",
    category: "Excessive Data Exposure / API3",
    run: ({ endpoint }) => {
      const piiFields = endpoint.respSchema.filter((f) => PII_FIELDS.test(f.name));
      if (!piiFields.length) return null;
      return mk(
        "pii-exposure",
        "PII fields in response",
        "Excessive Data Exposure (API3)",
        endpoint.id,
        `Response includes PII fields: ${piiFields.map((f) => f.name).join(", ")}. Verify the client needs all these fields.`,
        endpoint.sampleTrafficIds.slice(0, 3),
        "medium",
        "low",
        "Unnecessary PII exposure increases privacy risk and regulatory exposure.",
        ["Confirm business need for each PII field", "Test if field-level permissions restrict access"],
        "Return only required fields; apply data minimization; consider pseudonymization.",
        "potential",
      );
    },
  },
  {
    id: "sql-injection-indicator",
    title: "Potential SQL injection in error",
    category: "Injection (API8)",
    run: ({ endpoint, samples }) => {
      const s = samples.find((x) => x.status >= 400 && x.respBody);
      if (!s || !s.respBody) return null;
      if (SQL_INJECTION_PATTERNS.test(s.respBody)) {
        return mk(
          "sql-injection-indicator",
          "Potential SQL injection in error",
          "Injection (API8)",
          endpoint.id,
          "Error response contains SQL keywords suggestive of failed injection or verbose SQL errors.",
          [s.id],
          "high",
          "low",
          "May indicate unsanitized input reaching database or verbose error leakage.",
          ["Test with SQL injection payloads in parameters", "Verify parameterized queries are used"],
          "Use parameterized queries/ORM; never concatenate user input into SQL.",
          "potential",
        );
      }
      return null;
    },
  },
  {
    id: "nosql-injection-indicator",
    title: "Potential NoSQL injection in error",
    category: "Injection (API8)",
    run: ({ endpoint, samples }) => {
      const s = samples.find((x) => x.status >= 400 && x.respBody);
      if (!s || !s.respBody) return null;
      if (NOSQL_INJECTION_PATTERNS.test(s.respBody)) {
        return mk(
          "nosql-injection-indicator",
          "Potential NoSQL injection in error",
          "Injection (API8)",
          endpoint.id,
          "Error response contains NoSQL operator syntax suggestive of injection or verbose errors.",
          [s.id],
          "high",
          "low",
          "May indicate unsanitized input reaching NoSQL database or verbose error leakage.",
          ["Test with NoSQL injection payloads (e.g., {'$ne': null})", "Verify input validation and query sanitization"],
          "Validate and sanitize all inputs; use query builders with allowlisted operators.",
          "potential",
        );
      }
      return null;
    },
  },
  {
    id: "deprecated-api-version",
    title: "Deprecated API version in use",
    category: "Improper Assets Management (API9)",
    run: ({ endpoint }) => {
      // Only flag v0, v0.x, v1alpha, v1beta, v1rc - not stable v1
      if (/\/v0(\/\d+)?\//i.test(endpoint.normalizedPath) || /\/v1(alpha|beta|rc)\d*\//i.test(endpoint.normalizedPath)) {
        return mk(
          "deprecated-api-version",
          "Deprecated API version in use",
          "Improper Assets Management (API9)",
          endpoint.id,
          `Endpoint uses potentially deprecated API version path: ${endpoint.normalizedPath}.`,
          endpoint.sampleTrafficIds.slice(0, 3),
          "low",
          "low",
          "Old versions may lack security patches and have known vulnerabilities.",
          ["Check if newer API version exists", "Verify deprecation policy and migration timeline"],
          "Deprecate old versions; enforce migration to current version; document sunset dates.",
          "inconclusive",
        );
      }
      return null;
    },
  },
  {
    id: "debug-endpoint",
    title: "Potential debug/actuator endpoint",
    category: "Security Misconfiguration",
    run: ({ endpoint }) => {
      // Match known debug/actuator paths more precisely - avoid legitimate endpoints like health-check, user-config
      if (
        /\b(actuator|swagger|api-docs|graphiql|playground)\b/i.test(endpoint.normalizedPath) ||
        /\/(debug|metrics|env|trace|dump|beans|configprops|loggers|heapdump|threaddump)(\/|$)/i.test(endpoint.normalizedPath)
      ) {
        return mk(
          "debug-endpoint",
          "Potential debug/actuator endpoint",
          "Security Misconfiguration",
          endpoint.id,
          `Endpoint path suggests debug or actuator functionality: ${endpoint.normalizedPath}.`,
          endpoint.sampleTrafficIds.slice(0, 3),
          "medium",
          "medium",
          "Debug endpoints may leak sensitive configuration, metrics, or allow runtime manipulation.",
          ["Verify endpoint is intentionally exposed", "Check if authentication is required"],
          "Disable or restrict debug endpoints in production; require authentication.",
          "observed",
        );
      }
      return null;
    },
  },
];

export function runDeterministic(endpoint: Endpoint, samples: TrafficEntry[]): Finding[] {
  const out: Finding[] = [];
  const ctx: RuleContext = { endpoint, samples };
  for (const rule of RULES) {
    const r = rule.run(ctx);
    if (r) {
      out.push({
        ...r,
        // Keep the rule id, but make the finding instance unique per endpoint so
        // it can be persisted and used as a stable React key.
        id: `${r.id}::${endpoint.id}`,
        ruleId: r.id,
        source: "deterministic",
        ts: Date.now(),
      });
    }
  }
  return out;
}