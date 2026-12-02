import { create } from "zustand";
import type { Endpoint, Finding, TrafficEntry } from "../core/models";
import { upsertEndpoint } from "../core/normalize/registry";
import { runDeterministic } from "../core/analyze/rules";

interface AppState {
  traffic: TrafficEntry[];
  endpoints: Endpoint[];
  endpointRegistry: Map<string, Endpoint>;
  findings: Finding[];
  selectedEndpointId: string | null;
  addTraffic: (e: TrafficEntry) => void;
  selectEndpoint: (id: string | null) => void;
  reset: () => void;
  hydrate: (t: TrafficEntry[], eps: Endpoint[], f: Finding[]) => void;
}

export const useStore = create<AppState>((set) => ({
  traffic: [],
  endpoints: [],
  endpointRegistry: new Map(),
  findings: [],
  selectedEndpointId: null,

  addTraffic: (e) =>
    set((state) => {
      const newTraffic = [e, ...state.traffic].slice(0, 2000);
      if (e.kind !== "api") return { traffic: newTraffic };
      const ep = upsertEndpoint(state.endpointRegistry, e);
      const endpoints = [...state.endpointRegistry.values()];
      const samples = state.traffic.filter((t) => ep.sampleTrafficIds.includes(t.id));
      const det = runDeterministic(ep, [e, ...samples]);
      const findings = [...state.findings];
      for (const f of det) {
        if (!findings.some((x) => x.id === f.id && x.endpointId === f.endpointId)) findings.push(f);
      }
      return {
        traffic: newTraffic,
        endpoints,
        endpointRegistry: state.endpointRegistry,
        findings,
      };
    }),

  selectEndpoint: (id) => set({ selectedEndpointId: id }),
  reset: () => set({ traffic: [], endpoints: [], endpointRegistry: new Map(), findings: [], selectedEndpointId: null }),
  hydrate: (t, eps, f) => {
    const registry = new Map(eps.map((ep) => [ep.id, ep]));
    set({ traffic: t, endpoints: eps, endpointRegistry: registry, findings: f });
  },
}));