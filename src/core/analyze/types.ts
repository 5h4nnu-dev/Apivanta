import type { Endpoint, Finding, TrafficEntry } from "../models";

export interface RuleContext {
  endpoint: Endpoint;
  samples: TrafficEntry[];
}

export interface Rule {
  id: string;
  title: string;
  category: string;
  run: (ctx: RuleContext) => Omit<Finding, "ts" | "source"> | null;
}