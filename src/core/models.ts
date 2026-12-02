export type TrafficKind = "api" | "static" | "document" | "other";

export type ApiProtocol = "rest" | "graphql" | "unknown";

export type VerificationStatus =
  | "observed"
  | "suspicious"
  | "potential"
  | "verified"
  | "falsePositive"
  | "inconclusive";

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type Confidence = "low" | "medium" | "high";

export interface AuthIndicators {
  hasCookie: boolean;
  hasAuthHeader: boolean;
  hasBearer: boolean;
  hasApiKey: boolean;
}

export interface TrafficEntry {
  id: string;
  tabId: number;
  ts: number;
  url: string;
  method: string;
  reqHeaders: Record<string, string>;
  reqBody?: string;
  status: number;
  respHeaders: Record<string, string>;
  respBody?: string;
  contentType?: string;
  kind: TrafficKind;
  protocol: ApiProtocol;
  auth: AuthIndicators;
}

export interface SchemaField {
  name: string;
  type: string;
  sensitive: boolean;
}

export interface Endpoint {
  id: string;
  method: string;
  normalizedPath: string;
  protocol: ApiProtocol;
  paramTypes: Record<string, string>;
  reqSchema: SchemaField[];
  respSchema: SchemaField[];
  sensitiveFields: string[];
  authPattern: string;
  sampleTrafficIds: string[];
  activity: number;
  firstSeen: number;
  lastSeen: number;
  relatedEndpointIds: string[];
}

export interface Finding {
  /** Unique instance id (for deterministic findings this includes the endpoint). */
  id: string;
  /** Stable rule identifier for deterministic findings. */
  ruleId?: string;
  title: string;
  endpointId: string;
  category: string;
  description: string;
  evidence: string[];
  aiReasoning?: string;
  impact: string;
  severity: Severity;
  confidence: Confidence;
  investigationSteps: string[];
  remediation: string;
  verificationStatus: VerificationStatus;
  source: "deterministic" | "ai";
  ts: number;
}

export interface AssessmentReport {
  target: string;
  endpoints: Endpoint[];
  findings: Finding[];
  generatedAt: number;
}