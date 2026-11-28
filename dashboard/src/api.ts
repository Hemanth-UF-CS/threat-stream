export interface Technique { id: string; name: string; tactics: string[] }

export interface Alert {
  id: string; rule_id: string; title: string; level: string; kind: string;
  techniques: Technique[]; tactics: string[]; entity: string; host?: string; user?: string; src_ip?: string;
  event_time: string; ingested_at: string; created_at: string; event_ids: string[]; count: number;
  score?: number; reason?: string;
}

export interface Event {
  id: string; ts: string; category: string; source: string; host?: string; user?: string;
  src_ip?: string; dst_ip?: string; dst_port?: number; bytes?: number; action?: string; outcome?: string;
  fields?: Record<string, string>;
}

export interface Point { t: string; v: number }

export interface Stats {
  events: number; events_per_minute: Point[]; alerts_by_level: Record<string, number>; alerts_per_minute: Point[];
  techniques: (Technique & { count: number })[]; top_rules: { key: string; title: string; count: number }[];
  top_entities: { key: string; count: number }[]; detection_latency_p50_ms: number; detection_latency_p95_ms: number;
}

export interface Finding { text: string; evidence: string[] }
export interface Report {
  mode: string; model?: string; summary: string; timeline: Finding[]; assessment: Finding[];
  next_steps: string[]; dropped_uncited_claims: number; evidence_events: number; note?: string;
}

export interface Rule { id: string; title: string; level: string; kind: string; description?: string; techniques: Technique[]; alerts: boolean }

async function get<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, init);
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
  return r.json() as Promise<T>;
}

export const api = {
  stats: (w: string) => get<Stats>(`/api/stats?window=${w}`),
  alerts: (w: string, level = "") => get<{ alerts: Alert[] }>(`/api/alerts?window=${w}&limit=300${level ? `&level=${level}` : ""}`).then((r) => r.alerts),
  alert: (id: string) => get<{ alert: Alert; evidence: Event[]; related: Event[]; investigation: Report | null }>(`/api/alerts/${id}`),
  investigate: (id: string) => get<Report>(`/api/alerts/${id}/investigate`, { method: "POST" }),
  rules: () => get<{ rules: Rule[] }>("/api/rules").then((r) => r.rules),
  attack: () => get<{ tactics: string[]; techniques: Technique[] }>("/api/attack"),
  stream: (on: (a: Alert) => void) => {
    const es = new EventSource("/api/stream");
    es.addEventListener("alert", (m) => on(JSON.parse((m as MessageEvent).data)));
    return () => es.close();
  },
};

export const fmt = {
  int: (n: number) => new Intl.NumberFormat("en-US").format(Math.round(n)),
  time: (s: string) => new Date(s).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
  ms: (n: number) => (n < 100 ? `${n.toFixed(0)} ms` : `${(n / 1000).toFixed(2)} s`),
};

export function eventSummary(e: Event): string {
  const parts = [`${e.category}/${e.action ?? ""}`];
  if (e.user) parts.push(`user=${e.user}`);
  if (e.host) parts.push(`host=${e.host}`);
  if (e.src_ip) parts.push(`src=${e.src_ip}`);
  if (e.dst_ip) parts.push(`dst=${e.dst_ip}${e.dst_port ? `:${e.dst_port}` : ""}`);
  if (e.outcome) parts.push(e.outcome);
  const f = e.fields ?? {};
  for (const k of ["CommandLine", "eventName", "query", "TargetFilename"]) if (f[k]) parts.push(f[k]);
  return parts.join("  ");
}
