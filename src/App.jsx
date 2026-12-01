import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle, ArrowDownToLine, ArrowUpRight, Check, ChevronDown,
  CircleHelp, Command, Cpu, Database, FileSearch, FileText,
  Globe2, LayoutDashboard, LoaderCircle, LockKeyhole, Menu, Network, RefreshCw,
  Search, Shield, ShieldAlert, SlidersHorizontal, Sparkles, Upload,
  X,
} from "lucide-react";
import {
  Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer,
  Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis,
} from "recharts";
import "./styles.css";

const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "alerts", label: "Alerts & forensics", icon: ShieldAlert },
  { id: "automaton", label: "Signature lab", icon: Network },
  { id: "settings", label: "Engine settings", icon: SlidersHorizontal },
];
const COLORS = ["#d846ff", "#9d64ff", "#ff5ea8", "#704bff", "#c291ff"];
const SEVERITY_COLORS = { 1: "#8e81b0", 2: "#8d6bff", 3: "#bb5bff", 4: "#ed55ba", 5: "#ff5c86" };
const PRESETS = [
  { label: "Sample request", value: "GET /status HTTP/1.1" },
  { label: "Custom text", value: "" },
];
const DEFAULT_THRESHOLDS = { login_limit: 5, window_seconds: 60, port_limit: 10, top_k: 5 };

async function request(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...options.headers },
  });
  const type = response.headers.get("content-type") || "";
  if (!response.ok) {
    const body = type.includes("application/json") ? await response.json() : {};
    throw new Error(body.error || `Request failed (${response.status}).`);
  }
  return type.includes("application/json") ? response.json() : response;
}

function formatNumber(number) {
  return new Intl.NumberFormat("en-US").format(number || 0);
}

function PanelTitle({ eyebrow, title, action }) {
  return <div className="panel-title"><div><span className="eyebrow">{eyebrow}</span><h2>{title}</h2></div>{action}</div>;
}

function MetricCard({ label, value, note, icon: Icon, tone, trend }) {
  return (
    <article className={`metric-card tone-${tone}`}>
      <div className="metric-top"><span>{label}</span><span className="metric-icon"><Icon size={17} /></span></div>
      <div className="metric-value">{value}</div>
      <div className="metric-foot"><span>{note}</span>{trend && <span className="metric-trend"><ArrowUpRight size={13} /> live</span>}</div>
      <div className="metric-glow" />
    </article>
  );
}

function ChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return <div className="chart-tooltip"><strong>{label ?? payload[0].name}</strong>{payload.map((item) => <span key={item.dataKey || item.name} style={{ color: item.color || item.fill }}>{item.name}: {item.value}</span>)}</div>;
}

function ThreatLandscape({ rows }) {
  const points = rows.slice(0, 120).map((row) => ({
    ...row,
    x: row.distinct_ports,
    y: row.signature_hits,
    z: Math.max(row.score, 1),
  }));
  return (
    <div className="landscape-wrap">
      <div className="landscape-grid" />
      {points.length ? (
        <ResponsiveContainer width="100%" height="100%">
          <ScatterChart margin={{ top: 16, right: 24, bottom: 8, left: 0 }}>
            <CartesianGrid stroke="#292232" strokeDasharray="4 6" />
            <XAxis type="number" dataKey="x" name="Distinct ports" stroke="#887d95" tickLine={false} axisLine={false} label={{ value: "DISTINCT PORTS", position: "insideBottom", offset: -3, fill: "#887d95", fontSize: 9 }} />
            <YAxis type="number" dataKey="y" name="Signature hits" stroke="#887d95" tickLine={false} axisLine={false} width={32} />
            <ZAxis type="number" dataKey="z" range={[55, 460]} name="Risk score" />
            <Tooltip cursor={{ strokeDasharray: "4 4" }} content={<ChartTooltip />} />
            <Scatter data={points} fill="#ce50ff" fillOpacity={0.75} stroke="#f2bcff" strokeOpacity={0.45} />
          </ScatterChart>
        </ResponsiveContainer>
      ) : <div className="empty-chart"><Globe2 size={26} /><span>No IP telemetry in this log</span></div>}
      <div className="landscape-caption"><span><i className="legend-dot magenta" /> IP activity</span><span>Bubble size = risk score</span><span className="landscape-depth">3D TELEMETRY VIEW</span></div>
    </div>
  );
}

function Overview({ data }) {
  const severityData = useMemo(() => [1, 2, 3, 4, 5].map((level) => ({
    name: `Level ${level}`,
    value: data.alerts.filter((alert) => alert.severity === level).length,
  })).filter((item) => item.value), [data.alerts]);
  const attackData = data.attack_counts.slice(0, 6);
  const maxScore = Math.max(...data.top_attackers.map((row) => row.score), 1);
  return (
    <>
      <section className="hero-strip">
        <div className="hero-copy"><span className="eyebrow"><span className="status-pulse" /> LIVE THREAT MONITORING</span><h1>Security, in <span>focus.</span></h1><p>Native C analysis across <strong>{data.log_name}</strong> · updated {new Date(data.updated_at).toLocaleTimeString()}</p></div>
        <div className="hero-emblem"><div className="emblem-orbit orbit-a" /><div className="emblem-orbit orbit-b" /><div className="emblem-core"><Shield size={31} strokeWidth={1.5} /></div><span className="emblem-dot dot-a" /><span className="emblem-dot dot-b" /></div>
      </section>
      <section className="metric-grid">
        <MetricCard label="Log lines analyzed" value={formatNumber(data.summary.lines_read)} note={`${formatNumber(data.summary.lines_with_ip)} with source IP`} icon={FileSearch} tone="violet" trend />
        <MetricCard label="Unique IP addresses" value={formatNumber(data.summary.unique_ips)} note="Observed in selected log" icon={Globe2} tone="pink" />
        <MetricCard label="Alerts generated" value={formatNumber(data.summary.alert_count)} note={`${data.alerts.filter((item) => item.severity >= 4).length} high severity`} icon={AlertTriangle} tone="rose" />
        <MetricCard label="Signatures loaded" value={formatNumber(data.summary.pattern_count)} note={`${formatNumber(data.summary.node_count)} trie nodes`} icon={Command} tone="blue" />
      </section>
      <section className="dashboard-grid">
        <article className="panel landscape-panel">
          <PanelTitle eyebrow="BEHAVIORAL TELEMETRY" title="Threat landscape" action={<span className="live-tag"><span className="status-pulse" /> ANALYZED</span>} />
          <p className="panel-description">Per-source signature hits and distinct ports. Bubble size reflects the C engine’s suspicious score.</p>
          <ThreatLandscape rows={data.ip_stats} />
        </article>
        <article className="panel attacker-panel">
          <PanelTitle eyebrow="NATIVE MIN-HEAP RANKING" title="Top sources" action={<span className="subtle-count">TOP {data.summary.top_k}</span>} />
          {data.top_attackers.length ? <div className="attacker-list">{data.top_attackers.slice(0, 5).map((row) => (
            <div className="attacker-row" key={row.ip}>
              <span className="rank">{String(row.rank).padStart(2, "0")}</span>
              <span className="attacker-main"><strong>{row.ip}</strong><small>{row.signature_hits} matches · {row.distinct_ports} ports</small></span>
              <span className="score-wrap"><span className="score-track"><i style={{ width: `${Math.min(100, (row.score / maxScore) * 100)}%` }} /></span><b>{row.score}</b></span>
            </div>
          ))}</div> : <div className="empty-state"><Check size={18} /> No suspicious sources detected.</div>}
          <div className="panel-footnote"><Cpu size={13} /> Ranked by the native C min-heap</div>
        </article>
        <article className="panel chart-panel">
          <PanelTitle eyebrow="SIGNATURE MATCHES" title="Attack categories" />
          {attackData.length ? <ResponsiveContainer width="100%" height={220}><BarChart data={attackData} margin={{ top: 10, right: 8, bottom: 20, left: -22 }}><CartesianGrid vertical={false} stroke="#292232" /><XAxis dataKey="attack_type" stroke="#998ea4" tickLine={false} axisLine={false} interval={0} angle={-16} textAnchor="end" height={48} tick={{ fontSize: 9 }} /><YAxis stroke="#887d95" tickLine={false} axisLine={false} tick={{ fontSize: 10 }} /><Tooltip content={<ChartTooltip />} cursor={{ fill: "#ffffff08" }} /><Bar dataKey="count" name="Matches" radius={[5, 5, 0, 0]}>{attackData.map((item, index) => <Cell key={item.attack_type} fill={COLORS[index % COLORS.length]} />)}</Bar></BarChart></ResponsiveContainer> : <div className="empty-state">No signature matches recorded.</div>}
        </article>
        <article className="panel chart-panel severity-panel">
          <PanelTitle eyebrow="RISK COMPOSITION" title="Severity breakdown" />
          {severityData.length ? <div className="donut-layout"><div className="donut-chart"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={severityData} dataKey="value" nameKey="name" innerRadius="68%" outerRadius="92%" paddingAngle={5} stroke="none">{severityData.map((item) => <Cell key={item.name} fill={SEVERITY_COLORS[Number(item.name.slice(-1))]} />)}</Pie><Tooltip content={<ChartTooltip />} /></PieChart></ResponsiveContainer><div className="donut-center"><strong>{formatNumber(data.alerts.length)}</strong><span>alerts</span></div></div><div className="severity-legend">{severityData.map((item) => <div key={item.name}><span><i className="legend-dot" style={{ background: SEVERITY_COLORS[Number(item.name.slice(-1))] }} />{item.name}</span><strong>{item.value}</strong></div>)}</div></div> : <div className="empty-state">No severity data to display.</div>}
        </article>
      </section>
    </>
  );
}

function AlertsPage({ data }) {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");
  const filtered = useMemo(() => data.alerts.filter((alert) => {
    const matchesText = `${alert.ip} ${alert.attack_type} ${alert.detail}`.toLowerCase().includes(query.toLowerCase());
    return matchesText && (severity === "all" || alert.severity === Number(severity));
  }), [data.alerts, query, severity]);
  return <>
    <section className="page-intro"><div><span className="eyebrow">INVESTIGATION WORKSPACE</span><h1>Alerts <span>& forensics</span></h1><p>Review C-engine detections, narrow by severity, and export a report.</p></div><a className="button button-primary" href="/api/export"><ArrowDownToLine size={16} /> Export CSV</a></section>
    <article className="panel table-panel">
      <PanelTitle eyebrow="MERGE-SORTED ALERT LIST" title="Detection events" action={<span className="subtle-count">{filtered.length} / {data.alerts.length} EVENTS</span>} />
      <div className="filter-row"><label className="search-field"><Search size={16} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search IP, attack, or detail…" /></label><label className="select-field"><SlidersHorizontal size={15} /><select value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="all">All severities</option>{[5, 4, 3, 2, 1].map((level) => <option value={level} key={level}>Level {level}</option>)}</select><ChevronDown size={14} /></label></div>
      {filtered.length ? <div className="table-scroll"><table><thead><tr><th>SEVERITY</th><th>SOURCE IP</th><th>ATTACK TYPE</th><th>LINE</th><th>OCCURRENCES</th><th>DETECTION DETAIL</th></tr></thead><tbody>{filtered.map((alert, index) => <tr key={`${alert.line_number}-${alert.ip}-${index}`}><td><span className={`severity-pill severity-${alert.severity}`}>L{alert.severity} · {alert.level}</span></td><td className="mono">{alert.ip}</td><td>{alert.attack_type}</td><td className="mono muted">{alert.line_number}</td><td>{alert.occurrences}</td><td className="detail-cell" title={alert.detail}>{alert.detail}</td></tr>)}</tbody></table></div> : <div className="empty-state roomy"><FileSearch size={20} /> No alerts match these filters.</div>}
    </article>
    <article className="panel telemetry-panel"><PanelTitle eyebrow="SOURCE CONTEXT" title="IP behavior" action={<span className="subtle-count">{data.ip_stats.length} ADDRESSES</span>} /><div className="table-scroll"><table><thead><tr><th>IP ADDRESS</th><th>RISK SCORE</th><th>SIGNATURE HITS</th><th>FAILED LOGINS</th><th>PORTS</th><th>FLAGS</th></tr></thead><tbody>{data.ip_stats.slice(0, 12).map((row) => <tr key={row.ip}><td className="mono">{row.ip}</td><td><span className="score-number">{row.score}</span></td><td>{row.signature_hits}</td><td>{row.failed_login_total}</td><td>{row.distinct_ports}</td><td>{row.login_flagged && <span className="flag-chip">LOGIN FLOOD</span>} {row.scan_flagged && <span className="flag-chip">PORT SCAN</span>} {!row.login_flagged && !row.scan_flagged && <span className="muted">—</span>}</td></tr>)}</tbody></table></div></article>
    <article className="panel raw-panel"><details><summary><span><FileText size={16} /> Raw log preview</span><span className="subtle-count">FIRST {data.raw_log.length} LINES</span></summary><pre>{data.raw_log.map((line, index) => `${String(index + 1).padStart(4, "0")}  ${line}`).join("\n") || "No lines in this log."}</pre></details></article>
  </>;
}

function SignatureLab({ data }) {
  const [preset, setPreset] = useState(PRESETS[0].label);
  const [text, setText] = useState(PRESETS[0].value);
  const [matches, setMatches] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [showFailures, setShowFailures] = useState(true);
  const submit = async (event) => {
    event.preventDefault();
    if (!text.trim()) return;
    setBusy(true); setError("");
    try { setMatches((await request("/api/match", { method: "POST", body: JSON.stringify({ text }) })).matches); }
    catch (err) { setError(err.message); }
    finally { setBusy(false); }
  };
  const nodes = data.trie_nodes;
  const regularEdges = data.trie_edges.filter((edge) => !edge.is_fail);
  const failEdges = data.trie_edges.filter((edge) => edge.is_fail);
  const maxDepth = Math.max(1, ...nodes.map((node) => node.depth));
  const levels = new Map();
  nodes.forEach((node) => {
    const level = levels.get(node.depth) || [];
    level.push(node);
    levels.set(node.depth, level);
  });
  const positions = new Map();
  [...levels.entries()].forEach(([depth, level]) => {
    level.sort((a, b) => a.id - b.id);
    level.forEach((node, index) => positions.set(node.id, {
      x: 32 + (depth / maxDepth) * 836,
      y: 22 + ((index + 1) / (level.length + 1)) * 396,
    }));
  });
  return <>
    <section className="page-intro"><div><span className="eyebrow">PATTERN INTELLIGENCE</span><h1>Signature <span>lab</span></h1><p>Inspect the loaded Aho–Corasick automaton and test text against the native matcher.</p></div><span className="engine-pill"><Cpu size={14} /> C ENGINE ONLINE</span></section>
    <section className="dashboard-grid lab-grid">
      <article className="panel matcher-panel"><PanelTitle eyebrow="LIVE SIGNATURE TEST" title="Match a text sample" /><p className="panel-description">Scan a line or request against the selected signature set. Matching runs through the compiled C engine.</p>
        <div className="preset-row">{PRESETS.map((item) => <button key={item.label} className={`preset-button ${preset === item.label ? "selected" : ""}`} onClick={() => { setPreset(item.label); setText(item.value); setMatches(null); }}>{item.label}</button>)}</div>
        <form onSubmit={submit}><textarea value={text} onChange={(event) => { setText(event.target.value); setPreset("Custom text"); }} placeholder="Paste text to scan…" rows={4} maxLength={10000} /><button className="button button-primary match-button" disabled={busy || !text.trim()}>{busy ? <LoaderCircle className="spin" size={16} /> : <Sparkles size={16} />} Run signature check</button></form>
        {error && <div className="inline-error"><AlertTriangle size={15} />{error}</div>}
        {matches && <div className={`match-result ${matches.length ? "matched" : "clean"}`}><div className="result-heading">{matches.length ? <AlertTriangle size={17} /> : <Check size={17} />}{matches.length ? `${matches.length} signature match${matches.length > 1 ? "es" : ""}` : "No signatures matched"}</div>{matches.map((item) => <div className="match-row" key={`${item.id}-${item.pattern}`}><span className={`severity-pill severity-${item.severity}`}>L{item.severity}</span><strong>{item.name}</strong><code>{item.pattern}</code></div>)}</div>}
      </article>
      <article className="panel automaton-panel"><PanelTitle eyebrow="LIVE STRUCTURE" title="Automaton map" action={<button className={`toggle-chip ${showFailures ? "active" : ""}`} onClick={() => setShowFailures(!showFailures)}><span className="toggle-dot" /> Failure links</button>} /><p className="panel-description">{formatNumber(data.summary.node_count)} nodes · {regularEdges.length} trie edges · {showFailures ? `${failEdges.length} failure links` : "failure links hidden"}</p><div className="automaton-stage"><div className="automaton-grid" /><svg className="automaton-tilt automaton-svg" viewBox="0 0 900 440" role="img" aria-label="Trie nodes with optional BFS failure links"><g>{regularEdges.map((edge) => { const from = positions.get(edge.src_id); const to = positions.get(edge.dst_id); return from && to ? <line key={`trie-${edge.src_id}-${edge.dst_id}`} x1={from.x} y1={from.y} x2={to.x} y2={to.y} stroke="#9860ad" strokeOpacity=".5" strokeWidth="1" /> : null; })}{showFailures && failEdges.map((edge) => { const from = positions.get(edge.src_id); const to = positions.get(edge.dst_id); return from && to ? <path key={`fail-${edge.src_id}-${edge.dst_id}`} d={`M ${from.x} ${from.y} Q ${(from.x + to.x) / 2} ${Math.min(from.y, to.y) - 24} ${to.x} ${to.y}`} fill="none" stroke="#ed5bd7" strokeDasharray="4 5" strokeOpacity=".52" strokeWidth="1" /> : null; })}</g><g>{nodes.map((node) => { const point = positions.get(node.id); return point ? <circle key={node.id} cx={point.x} cy={point.y} r={node.output_count ? 4.2 : 2.5} fill={node.output_count ? "#f17bdd" : "#b47bd1"} stroke={node.output_count ? "#ffd0f5" : "#dcb5ec"} strokeOpacity=".7" strokeWidth=".75"><title>{`Node ${node.id} · depth ${node.depth} · ${node.output_count} outputs`}</title></circle> : null; })}</g></svg><span className="automaton-caption">TRIE TRANSITIONS · DASHED = BFS FAILURE LINKS</span></div></article>
    </section>
    <article className="panel table-panel signature-table"><PanelTitle eyebrow="ACTIVE DETECTION RULES" title="Loaded signatures" action={<span className="subtle-count">{data.patterns.length} RULES</span>} />{data.patterns.length ? <div className="table-scroll"><table><thead><tr><th>ID</th><th>NAME</th><th>SEVERITY</th><th>PATTERN</th></tr></thead><tbody>{data.patterns.map((pattern) => <tr key={pattern.id}><td className="mono muted">{String(pattern.id).padStart(2, "0")}</td><td>{pattern.name}</td><td><span className={`severity-pill severity-${pattern.severity}`}>LEVEL {pattern.severity}</span></td><td><code className="pattern-code">{pattern.pattern}</code></td></tr>)}</tbody></table></div> : <div className="empty-state roomy">No patterns loaded.</div>}</article>
  </>;
}

function SettingsPage({ config, onApply, onUpload, saving }) {
  const [draft, setDraft] = useState(config);
  const [uploading, setUploading] = useState(false);
  const [message, setMessage] = useState("");
  useEffect(() => setDraft(config), [config]);
  const changeThreshold = (key, value) => setDraft((current) => ({ ...current, thresholds: { ...current.thresholds, [key]: Number(value) } }));
  const submit = async (event) => { event.preventDefault(); setMessage(""); try { await onApply(draft); setMessage("Settings applied. C analysis is refreshed."); } catch (error) { setMessage(error.message); } };
  const upload = async (event) => { const file = event.target.files?.[0]; if (!file) return; setUploading(true); setMessage(""); try { const content = await file.text(); await onUpload(file.name, content); setMessage(`${file.name} analyzed successfully.`); } catch (error) { setMessage(error.message); } finally { setUploading(false); event.target.value = ""; } };
  const fields = [
    { key: "login_limit", label: "Failed login limit", min: 1, max: 1000, suffix: "attempts" },
    { key: "window_seconds", label: "Login detection window", min: 1, max: 86400, suffix: "seconds" },
    { key: "port_limit", label: "Port scan threshold", min: 1, max: 65535, suffix: "ports" },
    { key: "top_k", label: "Top source count", min: 1, max: 100, suffix: "sources" },
  ];
  return <>
    <section className="page-intro"><div><span className="eyebrow">ANALYSIS CONFIGURATION</span><h1>Engine <span>settings</span></h1><p>Choose data sources and tune the native behavioral detection thresholds.</p></div><span className="engine-pill"><Cpu size={14} /> NATIVE C · CTYPES</span></section>
    <section className="settings-grid">
      <article className="panel settings-panel"><PanelTitle eyebrow="DETECTION PARAMETERS" title="Behavior thresholds" /><p className="panel-description">These settings are passed directly into the C analyzer.</p><form onSubmit={submit} className="settings-form">{fields.map((field) => <label className="number-setting" key={field.key}><span><strong>{field.label}</strong><small>{field.suffix}</small></span><input type="number" min={field.min} max={field.max} value={draft.thresholds?.[field.key] ?? DEFAULT_THRESHOLDS[field.key]} onChange={(event) => changeThreshold(field.key, event.target.value)} /></label>)}<button className="button button-primary" disabled={saving}>{saving ? <LoaderCircle className="spin" size={16} /> : <Check size={16} />} Apply & re-run analysis</button></form></article>
      <article className="panel settings-panel"><PanelTitle eyebrow="LOG & SIGNATURE SOURCES" title="Data inputs" /><p className="panel-description">Select a bundled file or upload a local text log for analysis.</p><label className="setting-select"><span>Active log file</span><select value={draft.log || ""} onChange={(event) => setDraft({ ...draft, log: event.target.value })}>{(config.logs || []).map((name) => <option key={name}>{name}</option>)}</select></label><label className="setting-select"><span>Signature set</span><select value={draft.signature || ""} onChange={(event) => setDraft({ ...draft, signature: event.target.value })}>{(config.signatures || []).map((name) => <option key={name}>{name}</option>)}</select></label><button className="button button-secondary apply-data" onClick={submit} disabled={saving}><RefreshCw size={15} /> Apply selected sources</button><div className="upload-box"><div className="upload-mark"><Upload size={19} /></div><div><strong>Upload a log file</strong><p>UTF-8 .log or .txt · up to 5 MB</p></div><label className="button button-secondary upload-button">{uploading ? <LoaderCircle className="spin" size={15} /> : <span>Choose file</span>}<input type="file" accept=".log,.txt,text/plain" onChange={upload} disabled={uploading} /></label></div>{message && <div className={`notice-message ${message.includes("successfully") || message.includes("refreshed") ? "success" : "error"}`}>{message}</div>}</article>
    </section>
    <article className="panel engine-summary"><PanelTitle eyebrow="CURRENT ANALYSIS" title="Engine status" action={<span className="live-tag"><span className="status-pulse" /> READY</span>} /><div className="engine-summary-grid"><div><span>LINES READ</span><strong>{formatNumber(config.summary?.lines_read || 0)}</strong></div><div><span>ALERTS</span><strong>{formatNumber(config.summary?.alert_count || 0)}</strong></div><div><span>UNIQUE IPS</span><strong>{formatNumber(config.summary?.unique_ips || 0)}</strong></div><div><span>TRIE NODES</span><strong>{formatNumber(config.summary?.node_count || 0)}</strong></div></div></article>
  </>;
}

function App() {
  const [view, setView] = useState("overview");
  const [data, setData] = useState(null);
  const [config, setConfig] = useState(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const load = useCallback(async () => {
    setError("");
    try {
      const [analysis, settings] = await Promise.all([request("/api/analysis"), request("/api/config")]);
      setData(analysis);
      setConfig({ ...settings, summary: analysis.summary });
    } catch (err) { setError(err.message); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const applyConfig = async (draft) => {
    setSaving(true);
    try {
      const result = await request("/api/config", { method: "POST", body: JSON.stringify(draft) });
      setData(result);
      const refreshed = await request("/api/config");
      setConfig({ ...refreshed, summary: result.summary });
    } finally { setSaving(false); }
  };
  const upload = async (name, content) => {
    const result = await request("/api/upload", { method: "POST", body: JSON.stringify({ name, content }) });
    setData(result);
    const refreshed = await request("/api/config");
    setConfig({ ...refreshed, summary: result.summary });
  };
  const activeTitle = NAV_ITEMS.find((item) => item.id === view)?.label || "Overview";
  return <div className={`app-shell ${sidebarOpen ? "sidebar-open" : ""}`}>
    <div className="mobile-backdrop" onClick={() => setSidebarOpen(false)} />
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><Shield size={19} /></div><div><strong>NOCTURNE<span>.</span></strong><small>SECURITY INTELLIGENCE</small></div><button className="close-sidebar" onClick={() => setSidebarOpen(false)} aria-label="Close menu"><X size={18} /></button></div>
      <div className="workspace-label">WORKSPACE</div>
      <nav className="nav-list">{NAV_ITEMS.map(({ id, label, icon: Icon }) => <button key={id} onClick={() => { setView(id); setSidebarOpen(false); }} className={`nav-item ${view === id ? "active" : ""}`}><Icon size={17} /><span>{label}</span>{id === "alerts" && data?.summary.alert_count > 0 && <span className="nav-count">{data.summary.alert_count}</span>}{view === id && <i />}</button>)}</nav>
      <div className="sidebar-bottom"><div className="native-card"><div className="native-icon"><Cpu size={16} /></div><div><strong>C engine active</strong><span>Aho–Corasick · Native</span></div><span className="status-pulse" /></div><div className="sidebar-footer"><span><span className="status-pulse" /> All systems operational</span><button aria-label="Help"><CircleHelp size={15} /></button></div></div>
    </aside>
    <main className="main-area">
      <header className="topbar"><button className="menu-button" onClick={() => setSidebarOpen(true)} aria-label="Open menu"><Menu size={19} /></button><div className="breadcrumb"><span>Workspace</span><span className="crumb-slash">/</span><strong>{activeTitle}</strong></div><div className="topbar-actions"><span className="topbar-engine"><span className="status-pulse" /> SYSTEM LIVE</span><button className="icon-button" title="Refresh analysis" onClick={load} disabled={loading}><RefreshCw size={16} className={loading ? "spin" : ""} /></button><div className="avatar">N</div></div></header>
      <div className="page-content">
        {error && <div className="error-banner"><AlertTriangle size={18} /><div><strong>Unable to load analysis</strong><span>{error}. Start the Python API server and refresh.</span></div><button onClick={load}>Try again</button></div>}
        {loading && !data ? <div className="loading-screen"><div className="loading-orb"><LoaderCircle className="spin" size={23} /></div><strong>Connecting to analysis engine</strong><span>Loading your local security workspace…</span></div> : data && <>
          {view === "overview" && <Overview data={data} />}
          {view === "alerts" && <AlertsPage data={data} />}
          {view === "automaton" && <SignatureLab data={data} />}
          {view === "settings" && config && <SettingsPage config={config} onApply={applyConfig} onUpload={upload} saving={saving} />}
        </>}
        {!loading && !data && !error && <div className="loading-screen"><Database size={25} /><strong>No analysis available</strong><span>Check your local engine configuration and try again.</span></div>}
        <footer className="page-footer"><span>NOCTURNE SECURITY INTELLIGENCE</span><span><LockKeyhole size={12} /> LOCAL ANALYSIS · NOTHING LEAVES THIS DEVICE</span><span>POWERED BY NATIVE C</span></footer>
      </div>
    </main>
  </div>;
}

export default App;
