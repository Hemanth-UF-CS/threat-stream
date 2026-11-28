import { useEffect, useMemo, useState } from "react";
import { api, eventSummary, fmt, type Alert, type Event, type Point, type Report, type Rule, type Stats, type Technique } from "./api";

type Tab = "alerts" | "attack" | "rules";
const WINDOWS = ["15m", "1h", "6h", "24h"];
const LEVELS = ["critical", "high", "medium", "low"];

export default function App() {
  const initial = (["alerts", "attack", "rules"] as Tab[]).find((t) => location.search.includes("tab=" + t));
  const [tab, setTab] = useState<Tab>(initial ?? "alerts");
  const [win, setWin] = useState(new URLSearchParams(location.search).get("window") ?? "1h");
  const [stats, setStats] = useState<Stats | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [level, setLevel] = useState("");
  const [sel, setSel] = useState<string | null>(new URLSearchParams(location.search).get("alert"));

  useEffect(() => {
    const load = () => {
      api.stats(win).then(setStats).catch(() => {});
      api.alerts(win, level).then(setAlerts).catch(() => {});
    };
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [win, level]);

  useEffect(() => {
    if (location.hash.includes("nolive")) return;
    return api.stream((a) => setAlerts((prev) => [a, ...prev.filter((x) => x.id !== a.id)].slice(0, 300)));
  }, []);

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand"><Logo /> ThreatStream</div>
        <nav>
          {(["alerts", "attack", "rules"] as Tab[]).map((t) => (
            <button key={t} className={`tab ${tab === t ? "active" : ""}`} onClick={() => setTab(t)}>
              {t === "attack" ? "ATT&CK" : t[0].toUpperCase() + t.slice(1)}
            </button>
          ))}
        </nav>
        <div className="who">
          <div className="segmented">
            {WINDOWS.map((w) => <button key={w} className={win === w ? "on" : ""} onClick={() => setWin(w)}>{w}</button>)}
          </div>
        </div>
      </header>
      {tab === "alerts" && <Alerts stats={stats} alerts={alerts} level={level} setLevel={setLevel} sel={sel} setSel={setSel} />}
      {tab === "attack" && <Matrix stats={stats} />}
      {tab === "rules" && <Rules />}
    </div>
  );
}

function Alerts(p: { stats: Stats | null; alerts: Alert[]; level: string; setLevel: (l: string) => void; sel: string | null; setSel: (s: string | null) => void }) {
  const s = p.stats;
  const total = s ? Object.values(s.alerts_by_level).reduce((a, b) => a + b, 0) : 0;
  return (
    <>
      <section className="grid" style={{ paddingBottom: 0 }}>
        <div className="tiles">
          <Tile label="Events stored" value={s ? fmt.int(s.events) : "–"} sub={<Spark points={s?.events_per_minute ?? []} />} />
          <Tile label="Alerts" value={fmt.int(total)} sub={LEVELS.map((l) => `${s?.alerts_by_level[l] ?? 0} ${l}`).join(" · ")} />
          <Tile label="Detection latency p95" value={s ? fmt.ms(s.detection_latency_p95_ms) : "–"} sub={`p50 ${s ? fmt.ms(s.detection_latency_p50_ms) : "–"} · ingest to alert`} />
          <Tile label="Techniques observed" value={String(s?.techniques?.length ?? 0)} sub={(s?.techniques ?? []).slice(0, 3).map((t) => t.id).join(" · ")} />
        </div>
      </section>
      <main className={`events-view ${p.sel ? "with-drawer" : ""}`} style={p.sel ? { gridTemplateColumns: "minmax(0,1fr) 520px" } : undefined}>
        <section className="panel">
          <div className="toolbar">
            <select value={p.level} onChange={(e) => p.setLevel(e.target.value)} aria-label="Level">
              <option value="">All levels</option>
              {LEVELS.map((l) => <option key={l} value={l}>{l}</option>)}
            </select>
            <span className="dim">{p.alerts.length} alerts · newest first</span>
          </div>
          <div className="table-scroll">
            <table className="data events">
              <thead><tr><th>Time</th><th>Level</th><th>Alert</th><th>ATT&CK</th><th>Entity</th><th className="num">Events</th></tr></thead>
              <tbody>
                {p.alerts.map((a) => (
                  <tr key={a.id} onClick={() => p.setSel(a.id)} className={p.sel === a.id ? "selected" : ""} tabIndex={0}
                    onKeyDown={(k) => k.key === "Enter" && p.setSel(a.id)}>
                    <td className="mono">{fmt.time(a.created_at)}</td>
                    <td><span className={`lvl lvl-${a.level}`}>{a.level}</span></td>
                    <td>{a.title}<div className="dim" style={{ fontSize: 12 }}>{a.kind}</div></td>
                    <td className="mono">{a.techniques.map((t) => t.id).join(", ")}</td>
                    <td className="mono">{a.entity}</td>
                    <td className="num mono">{a.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
        {p.sel && <AlertDetail id={p.sel} onClose={() => p.setSel(null)} />}
      </main>
    </>
  );
}

function AlertDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const [d, setD] = useState<{ alert: Alert; evidence: Event[]; related: Event[]; investigation: Report | null } | null>(null);
  const [rep, setRep] = useState<Report | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setD(null); setRep(null);
    api.alert(id).then((x) => { setD(x); if (x.investigation) setRep(x.investigation); }).catch(() => {});
  }, [id]);
  if (!d) return <aside className="drawer"><p className="empty">Loading…</p></aside>;
  const a = d.alert;
  const ev = new Map(d.evidence.concat(d.related).map((e) => [e.id, e]));
  return (
    <aside className="drawer" aria-label="Alert detail">
      <div className="drawer-head">
        <div>
          <span className={`lvl lvl-${a.level}`}>{a.level}</span>
          <h3>{a.title}</h3>
          <p className="dim mono">{a.id}</p>
        </div>
        <button className="ghost" onClick={onClose} aria-label="Close">✕</button>
      </div>
      <dl className="kv">
        <dt>Entity</dt><dd className="mono">{a.entity}</dd>
        <dt>Rule</dt><dd className="mono">{a.rule_id} · {a.kind}</dd>
        <dt>ATT&CK</dt><dd>{a.techniques.map((t) => `${t.id} ${t.name}`).join("; ")}</dd>
        <dt>Why</dt><dd>{a.reason || "–"}</dd>
        <dt>Event time</dt><dd>{new Date(a.event_time).toLocaleString()}</dd>
        <dt>Latency</dt><dd className="mono">{fmt.ms(new Date(a.created_at).getTime() - new Date(a.ingested_at).getTime())} ingest → alert</dd>
      </dl>
      <h4>Evidence ({d.evidence.length})</h4>
      <ul className="findings">
        {d.evidence.slice(0, 8).map((e) => <li key={e.id}><span className="mono dim">{fmt.time(e.ts)}</span> <span className="mono" style={{ fontSize: 12 }}>{eventSummary(e)}</span></li>)}
      </ul>
      <h4>Investigation</h4>
      {!rep && <button onClick={() => { setBusy(true); api.investigate(id).then(setRep).finally(() => setBusy(false)); }} disabled={busy}>{busy ? "Investigating…" : "Investigate"}</button>}
      {rep && (
        <div className="report">
          <div className="dim" style={{ fontSize: 12 }}>{rep.mode === "llm" ? `LLM (${rep.model})` : "Deterministic summary"} · {rep.evidence_events} evidence events{rep.dropped_uncited_claims ? ` · ${rep.dropped_uncited_claims} uncited claims dropped` : ""}</div>
          <p style={{ margin: 0 }}>{rep.summary}</p>
          <b>Timeline</b>
          <ul>{rep.timeline.map((f, i) => <li key={i}>{f.text}<Cites ids={f.evidence} ev={ev} /></li>)}</ul>
          {rep.assessment.length > 0 && (<><b>Assessment</b><ul>{rep.assessment.map((f, i) => <li key={i}>{f.text}<Cites ids={f.evidence} ev={ev} /></li>)}</ul></>)}
          <b>Next steps</b>
          <ul>{rep.next_steps.map((s, i) => <li key={i}>{s}</li>)}</ul>
        </div>
      )}
    </aside>
  );
}

function Cites({ ids, ev }: { ids: string[]; ev: Map<string, Event> }) {
  return <span className="cite" title={ids.map((i) => (ev.get(i) ? eventSummary(ev.get(i)!) : i)).join("\n")}>[{ids.length} event{ids.length === 1 ? "" : "s"}]</span>;
}

function Matrix({ stats }: { stats: Stats | null }) {
  const [cat, setCat] = useState<{ tactics: string[]; techniques: Technique[] } | null>(null);
  useEffect(() => { api.attack().then(setCat).catch(() => {}); }, []);
  const counts = useMemo(() => new Map((stats?.techniques ?? []).map((t) => [t.id, t.count])), [stats]);
  if (!cat) return <p className="empty" style={{ padding: 24 }}>Loading…</p>;
  const max = Math.max(1, ...counts.values());
  const tactics = cat.tactics.filter((t) => cat.techniques.some((x) => x.tactics.includes(t)));
  return (
    <main className="grid">
      <section className="panel wide">
        <h2>ATT&CK coverage · techniques with shipped detections, shaded by alerts in this window</h2>
        <div className="matrix" style={{ gridTemplateColumns: `repeat(${tactics.length}, minmax(0,1fr))` }}>
          {tactics.map((tac) => (
            <div key={tac} className="tactic">
              <h3>{tac.replace(/_/g, " ")}</h3>
              {cat.techniques.filter((t) => t.tactics.includes(tac)).sort((a, b) => a.id.localeCompare(b.id)).map((t) => {
                const n = counts.get(t.id) ?? 0;
                const shade = n === 0 ? "" : n / max > 0.66 ? "hit-3" : n / max > 0.33 ? "hit-2" : "hit-1";
                return <div key={t.id} className={`tech ${shade}`} title={t.name}><b>{t.id}</b>{t.name.split(":").pop()}{n > 0 && <span> · {n}</span>}</div>;
              })}
            </div>
          ))}
        </div>
      </section>
    </main>
  );
}

function Rules() {
  const [rules, setRules] = useState<Rule[]>([]);
  useEffect(() => { api.rules().then(setRules).catch(() => {}); }, []);
  return (
    <main className="grid">
      <section className="panel wide">
        <h2>Detection catalogue · {rules.filter((r) => r.alerts).length} alerting, {rules.filter((r) => !r.alerts).length} feeding correlations</h2>
        <div className="table-scroll">
          <table className="data">
            <thead><tr><th>Rule</th><th>Type</th><th>Level</th><th>ATT&CK</th><th>Alerts</th></tr></thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td>{r.title}<div className="dim mono" style={{ fontSize: 11.5 }}>{r.id}</div></td>
                  <td className="mono">{r.kind}</td>
                  <td><span className={`lvl lvl-${r.level}`}>{r.level}</span></td>
                  <td className="mono">{r.techniques.map((t) => t.id).join(", ") || "–"}</td>
                  <td>{r.alerts ? "yes" : "feeds correlation"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  );
}

function Tile({ label, value, sub }: { label: string; value: string; sub: React.ReactNode }) {
  return <div className="tile"><div className="tile-label">{label}</div><div className="tile-value">{value}</div><div className="tile-sub">{sub}</div></div>;
}

function Spark({ points }: { points: Point[] }) {
  if (points.length < 2) return <span>events per minute</span>;
  const max = Math.max(...points.map((p) => p.v));
  const d = points.map((p, i) => `${i ? "L" : "M"}${(i / (points.length - 1)) * 200},${40 - (p.v / max) * 36}`).join(" ");
  return <svg className="spark" viewBox="0 0 200 42" preserveAspectRatio="none" aria-label="events per minute" style={{ height: 34 }}><path d={d} fill="none" stroke="var(--series-1)" strokeWidth="2" vectorEffect="non-scaling-stroke" /></svg>;
}

function Logo() {
  return <svg width="20" height="20" viewBox="0 0 24 24" aria-hidden><path d="M3 12h4l3-8 4 16 3-8h4" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" /></svg>;
}
