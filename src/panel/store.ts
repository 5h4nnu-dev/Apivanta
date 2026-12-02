import { create } from "zustand";
import type { Endpoint, Finding, TrafficEntry } from "../core/models";
import { linkRelated, upsertEndpoint } from "../core/normalize/registry";
import { runDeterministic } from "../core/analyze/rules";

export interface AddTrafficResult {
  endpoint: Endpoint | null;
  newFindings: Finding[];
}

interface AppState {
  traffic: TrafficEntry[];
  endpoints: Endpoint[];
  endpointRegistry: Map<string, Endpoint>;
  findings: Finding[];
  selectedEndpointId: string | null;
  addTraffic: (e: TrafficEntry) => AddTrafficResult;
  selectEndpoint: (id: string | null) => void;
  reset: () => void;
  hydrate: (t: TrafficEntry[], eps: Endpoint[], f: Finding[]) => void;
}

export const useStore = create<AppState>((set, get) => ({
  traffic: [],
  endpoints: [],
  endpointRegistry: new Map(),
  findings: [],
  selectedEndpointId: null,

  addTraffic: (e) => {
    const state = get();
    const newTraffic = [e, ...state.traffic].slice(0, 2000);

    if (e.kind !== "api") {
      set({ traffic: newTraffic });
      return { endpoint: null, newFindings: [] };
    }

    const ep = upsertEndpoint(state.endpointRegistry, e);
    // Relations only change when a brand-new endpoint appears, so avoid the
    // O(n²) relink on every captured request.
    if (ep.activity === 1) {
      linkRelated([...state.endpointRegistry.values()]);
    }

    const endpoints = [...state.endpointRegistry.values()];
    const samples = [e, ...state.traffic.filter((t) => ep.sampleTrafficIds.includes(t.id))];
    const det = runDeterministic(ep, samples);

    const findings = [...state.findings];
    const newFindings: Finding[] = [];
    for (const f of det) {
      if (!findings.some((x) => x.id === f.id && x.endpointId === f.endpointId)) {
        findings.push(f);
        newFindings.push(f);
      }
    }

    set({ traffic: newTraffic, endpoints, findings });
    return { endpoint: ep, newFindings };
  },

  selectEndpoint: (id) => set({ selectedEndpointId: id }),
  reset: () =>
    set({
      traffic: [],
      endpoints: [],
      endpointRegistry: new Map(),
      findings: [],
      selectedEndpointId: null,
    }),
  hydrate: (t, eps, f) => {
    const state = get();
    const registry = new Map(eps.map((ep) => [ep.id, ep]));

    // Keep anything captured while the initial DB read was in flight.
    for (const [id, live] of state.endpointRegistry) {
      const loaded = registry.get(id);
      if (!loaded || live.activity > loaded.activity) registry.set(id, live);
    }

    const trafficById = new Map<string, TrafficEntry>();
    for (const item of [...state.traffic, ...t]) {
      const existing = trafficById.get(item.id);
      if (!existing || item.ts >= existing.ts) trafficById.set(item.id, item);
    }
    const traffic = [...trafficById.values()].sort((a, b) => b.ts - a.ts).slice(0, 2000);

    const findingsById = new Map<string, Finding>();
    for (const finding of [...f, ...state.findings]) findingsById.set(finding.id, finding);

    const endpoints = [...registry.values()];
    linkRelated(endpoints);
    set({
      traffic,
      endpoints,
      endpointRegistry: registry,
      findings: [...findingsById.values()],
    });
  },
}));
