import { useEffect, useMemo, useState, useRef } from "react";
import {
  PieChart, Pie, Cell, Tooltip,
  BarChart, Bar, XAxis, YAxis, CartesianGrid, ResponsiveContainer,
  LineChart, Line,
} from "recharts";
import "./App.css";

const API = "http://127.0.0.1:8000";

function DetectionBadge({ type }) {
  const map = {
    suricata: { label: "🛡 Suricata", cls: "badge-suricata" },
    ml:       { label: "🤖 ML Only", cls: "badge-ml" },
    hybrid:   { label: "⚡ Hybrid",  cls: "badge-hybrid" },
  };
  const { label, cls } = map[type] || { label: type, cls: "" };
  return <span className={`badge ${cls}`}>{label}</span>;
}

function SeverityBadge({ severity }) {
  return <span className={`badge badge-sev-${severity}`}>{severity?.toUpperCase()}</span>;
}

function MLBadge({ label }) {
  return <span className={`badge ${label === "attack" ? "badge-attack" : "badge-normal"}`}>{label}</span>;
}

function StatCard({ label, value, sub, icon, accent }) {
  return (
    <div className="stat-card">
      <div className="stat-card-top">
        <span className="stat-label">{label}</span>
        <span className="stat-icon">{icon}</span>
      </div>
      <div className="stat-value" style={{ color: accent }}>{value}</div>
      <div className="stat-sub">{sub}</div>
      <div className="stat-accent-line" style={{ background: accent }} />
    </div>
  );
}

function LiveAlertPopup({ alerts, onDismiss }) {
  return (
    <div className="popup-container">
      {alerts.map((alert) => (
        <div key={alert.id} className="popup-alert">
          <div className="popup-top">
            <span className="popup-icon">🔴</span>
            <span className="popup-title">New Alert Detected</span>
            <button className="popup-close" onClick={() => onDismiss(alert.id)}>✕</button>
          </div>
          <div className="popup-body">
            <div className="popup-sig">{alert.signature || "Unknown signature"}</div>
            <div className="popup-meta">
              <DetectionBadge type={alert.detection_type} />
              <SeverityBadge severity={alert.severity} />
            </div>
            <div className="popup-ips">{alert.src_ip} → {alert.dest_ip}</div>
          </div>
        </div>
      ))}
    </div>
  );
}

function exportCSV(alerts) {
  const headers = ["ID","Timestamp","Detection","Severity","Src IP","Src Port","Dest IP","Dest Port","Protocol","Signature","ML Label","Confidence"];
  const rows = alerts.map((a) => [
    a.id, a.timestamp, a.detection_type, a.severity,
    a.src_ip, a.src_port ?? 0, a.dest_ip, a.dest_port ?? 0,
    a.proto || "-",
    `"${(a.signature || "-").replace(/"/g, "'")}"`,
    a.ml_label,
    a.confidence ? `${(a.confidence * 100).toFixed(1)}%` : "-",
  ]);
  const csv = [headers.join(","), ...rows.map((r) => r.join(","))].join("\n");
  const blob = new Blob([csv], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `hybrid-nids-alerts-${new Date().toISOString().slice(0,10)}.csv`;
  a.click();
  URL.revokeObjectURL(url);
}

function exportPDF(alerts, stats) {
  const win = window.open("", "_blank");
  const now = new Date().toLocaleString();
  const rows = alerts.slice(0, 50).map((a) => `
    <tr>
      <td>${new Date(a.timestamp).toLocaleString()}</td>
      <td><span class="badge ${a.detection_type}">${a.detection_type.toUpperCase()}</span></td>
      <td><span class="badge ${a.severity}">${a.severity.toUpperCase()}</span></td>
      <td>${a.src_ip}:${a.src_port ?? 0}</td>
      <td>${a.dest_ip}:${a.dest_port ?? 0}</td>
      <td>${a.proto || "-"}</td>
      <td>${(a.signature || "-").substring(0, 50)}</td>
      <td><span class="badge ${a.ml_label}">${a.ml_label}</span></td>
      <td>${a.confidence ? (a.confidence * 100).toFixed(1) + "%" : "-"}</td>
    </tr>
  `).join("");

  win.document.write(`
    <!DOCTYPE html><html><head><title>Hybrid NIDS Report</title>
    <style>
      body { font-family: Arial, sans-serif; font-size: 12px; color: #111; padding: 30px; }
      h1 { color: #0f172a; font-size: 22px; margin-bottom: 4px; }
      .meta { color: #64748b; font-size: 11px; margin-bottom: 24px; }
      .stats { display: flex; gap: 16px; margin-bottom: 24px; flex-wrap: wrap; }
      .stat { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 18px; }
      .stat-label { font-size: 10px; color: #64748b; text-transform: uppercase; }
      .stat-value { font-size: 24px; font-weight: bold; color: #0f172a; }
      table { width: 100%; border-collapse: collapse; font-size: 11px; }
      th { background: #0f172a; color: white; padding: 8px 10px; text-align: left; }
      td { padding: 7px 10px; border-bottom: 1px solid #e2e8f0; }
      tr:nth-child(even) { background: #f8fafc; }
      .badge { padding: 2px 7px; border-radius: 10px; font-size: 10px; font-weight: bold; }
      .hybrid { background: #ede9fe; color: #5b21b6; }
      .suricata { background: #dbeafe; color: #1d4ed8; }
      .ml { background: #fef3c7; color: #b45309; }
      .attack { background: #fee2e2; color: #b91c1c; }
      .normal { background: #d1fae5; color: #065f46; }
      .high { background: #fee2e2; color: #b91c1c; }
      .medium { background: #fef3c7; color: #b45309; }
      .low { background: #d1fae5; color: #065f46; }
    </style></head><body>
    <h1>🛡 Hybrid NIDS — Security Report</h1>
    <div class="meta">Generated: ${now} | Total Alerts: ${alerts.length}</div>
    <div class="stats">
      <div class="stat"><div class="stat-label">Total Alerts</div><div class="stat-value">${alerts.length}</div></div>
      <div class="stat"><div class="stat-label">Suricata</div><div class="stat-value">${stats?.detection_type_counts?.suricata || 0}</div></div>
      <div class="stat"><div class="stat-label">ML Only</div><div class="stat-value">${stats?.detection_type_counts?.ml || 0}</div></div>
      <div class="stat"><div class="stat-label">Hybrid</div><div class="stat-value">${stats?.detection_type_counts?.hybrid || 0}</div></div>
      <div class="stat"><div class="stat-label">Attacks</div><div class="stat-value">${alerts.filter(a => a.ml_label === "attack").length}</div></div>
      <div class="stat"><div class="stat-label">High Severity</div><div class="stat-value">${alerts.filter(a => a.severity === "high").length}</div></div>
    </div>
    <table>
      <thead><tr>
        <th>Timestamp</th><th>Detection</th><th>Severity</th>
        <th>Source</th><th>Destination</th><th>Proto</th>
        <th>Signature</th><th>ML Label</th><th>Confidence</th>
      </tr></thead>
      <tbody>${rows}</tbody>
    </table>
    <script>window.onload = () => window.print();</script>
    </body></html>
  `);
  win.document.close();
}

export default function App() {
  const [alerts, setAlerts]           = useState([]);
  const [stats, setStats]             = useState(null);
  const [loading, setLoading]         = useState(true);
  const [search, setSearch]           = useState("");
  const [severityFilter, setSeverityFilter]   = useState("all");
  const [detectionFilter, setDetectionFilter] = useState("all");
  const [error, setError]             = useState("");
  const [lastUpdated, setLastUpdated] = useState(null);
  const [popupAlerts, setPopupAlerts] = useState([]);
  const [newAlertIds, setNewAlertIds] = useState(new Set());
  const [showExport, setShowExport]   = useState(false);
  const prevAlertIds = useRef(new Set());
  const exportRef    = useRef(null);

  // Close dropdown when clicking outside
  useEffect(() => {
    const handler = (e) => {
      if (exportRef.current && !exportRef.current.contains(e.target)) {
        setShowExport(false);
      }
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, []);

  const fetchData = async () => {
    try {
      setError("");
      const [alertsRes, statsRes] = await Promise.all([
        fetch(`${API}/alerts?limit=200&offset=0`),
        fetch(`${API}/stats?window_minutes=1440`),
      ]);
      if (!alertsRes.ok || !statsRes.ok) throw new Error("Failed");
      const alertsData = await alertsRes.json();
      const statsData  = await statsRes.json();
      const items = alertsData.items || [];

      const currentIds = new Set(items.map((a) => a.id));
      const newIds = new Set([...currentIds].filter((id) => !prevAlertIds.current.has(id)));

      if (newIds.size > 0) {
        setNewAlertIds(newIds);
        const newItems = items.filter((a) => newIds.has(a.id));
        setPopupAlerts((prev) => [...newItems, ...prev].slice(0, 5));
        setTimeout(() => setNewAlertIds(new Set()), 3000);
      }

      prevAlertIds.current = currentIds;
      setAlerts(items);
      setStats(statsData);
      setLastUpdated(new Date());
    } catch {
      setError("Cannot connect to backend.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 3000);
    return () => clearInterval(interval);
  }, []);

  const dismissPopup = (id) => setPopupAlerts((prev) => prev.filter((a) => a.id !== id));

  const filteredAlerts = useMemo(() => {
    return alerts.filter((a) => {
      if (severityFilter !== "all" && a.severity !== severityFilter) return false;
      if (detectionFilter !== "all" && a.detection_type !== detectionFilter) return false;
      const text = `${a.src_ip} ${a.dest_ip} ${a.signature} ${a.ml_label}`.toLowerCase();
      if (search && !text.includes(search.toLowerCase())) return false;
      return true;
    });
  }, [alerts, search, severityFilter, detectionFilter]);

  const totalAlerts   = alerts.length;
  const suricataCount = alerts.filter((a) => a.detection_type === "suricata" || a.detection_type === "hybrid").length;
  const mlOnlyCount   = alerts.filter((a) => a.detection_type === "ml").length;
  const hybridCount   = alerts.filter((a) => a.detection_type === "hybrid").length;
  const attackCount   = alerts.filter((a) => a.ml_label === "attack").length;
  const highSevCount  = alerts.filter((a) => a.severity === "high").length;
  const severityTotal = Math.max(stats?.total_events || 1, 1);

  const detectionPieData = [
    { name: "Suricata", value: stats?.detection_type_counts?.suricata || 0 },
    { name: "ML Only",  value: stats?.detection_type_counts?.ml       || 0 },
    { name: "Hybrid",   value: stats?.detection_type_counts?.hybrid   || 0 },
  ];

  const mlPieData = [
    { name: "Attack", value: attackCount },
    { name: "Normal", value: Math.max(totalAlerts - attackCount, 0) },
  ];

  const topSourceData = stats?.top_src_ips?.map((item) => ({
    ip: item.src_ip, count: item.count,
  })) || [];

  const dailyAttackData = useMemo(() => {
    const dayMap = {};
    alerts.filter((a) => a.ml_label === "attack").forEach((a) => {
      const day = new Date(a.timestamp).toLocaleDateString("en-GB", { day: "2-digit", month: "short" });
      dayMap[day] = (dayMap[day] || 0) + 1;
    });
    return Object.entries(dayMap).map(([day, count]) => ({ day, count })).slice(-7);
  }, [alerts]);

  const targetedPortsData = useMemo(() => {
    const portMap = {};
    alerts.forEach((a) => {
      if (a.dest_port) {
        const key = `${a.dest_port}/${a.proto || "TCP"}`;
        portMap[key] = (portMap[key] || 0) + 1;
      }
    });
    return Object.entries(portMap)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([port, count]) => ({ port, count }));
  }, [alerts]);

  const tooltipStyle = {
    contentStyle: {
      background: "#0d1f1f",
      border: "1px solid #2dd4bf44",
      borderRadius: 8,
      color: "#e2e8f0",
      fontSize: 12,
    },
  };

  return (
    <div className="dashboard">
      <LiveAlertPopup alerts={popupAlerts} onDismiss={dismissPopup} />

      {/* HEADER */}
      <header className="topbar">
        <div className="topbar-left">
          <div className="logo-icon">⬡</div>
          <div>
            <div className="logo-title">HYBRID NIDS</div>
            <div className="logo-sub">ML-Enhanced Network Intrusion Detection</div>
          </div>
        </div>
        <div className="topbar-right">

          {/* EXPORT DROPDOWN */}
          <div className="export-wrap" ref={exportRef}>
            <button className="export-main-btn" onClick={() => setShowExport((v) => !v)}>
              ⬇ Export Report ▾
            </button>
            {showExport && (
              <div className="export-dropdown">
                <button className="export-option" onClick={() => { exportCSV(filteredAlerts); setShowExport(false); }}>
                  📊 Export CSV
                  <span className="export-hint">Alerts table as spreadsheet</span>
                </button>
                <button className="export-option" onClick={() => { exportPDF(alerts, stats); setShowExport(false); }}>
                  📄 Export PDF
                  <span className="export-hint">Full report with charts summary</span>
                </button>
              </div>
            )}
          </div>

          <div className="live-badge"><span className="pulse-dot" />LIVE MONITORING</div>
          <div className="version-badge">v1.0.0</div>
          <div className={`status-badge ${error ? "status-error" : "status-ok"}`}>
            <span className="pulse-dot" />
            {error ? "DISCONNECTED" : "RUNNING"}
          </div>
        </div>
      </header>

      {error && <div className="error-banner">⚠ {error}</div>}

      {/* STAT CARDS */}
      <div className="stat-cards-grid">
        <StatCard label="Total Alerts"      value={loading ? "..." : totalAlerts}   sub="All detected events"       icon="🔔" accent="#2dd4bf" />
        <StatCard label="Suricata Alerts"   value={loading ? "..." : suricataCount} sub="Signature-based detection" icon="🛡" accent="#60a5fa" />
        <StatCard label="ML Detections"     value={loading ? "..." : mlOnlyCount}   sub="Anomaly-based detection"   icon="🤖" accent="#f59e0b" />
        <StatCard label="Hybrid Detections" value={loading ? "..." : hybridCount}   sub="Both engines triggered"    icon="⚡" accent="#a78bfa" />
        <StatCard label="Attack Traffic"    value={loading ? "..." : attackCount}   sub="ML classified as attack"   icon="⚠" accent="#f87171" />
        <StatCard label="High Severity"     value={loading ? "..." : highSevCount}  sub="Critical priority events"  icon="🚨" accent="#fb923c" />
      </div>

      {/* ROW 1 — Pies + Severity */}
      <div className="charts-row">
        <div className="panel flex-1">
          <div className="panel-header">
            <span className="panel-title">Detection Source</span>
            <span className="panel-sub">By engine type</span>
          </div>
          <ResponsiveContainer width="100%" height={170}>
            <PieChart>
              <Pie data={detectionPieData} dataKey="value" cx="50%" cy="50%" outerRadius={62} labelLine={false}>
                <Cell fill="#60a5fa" /><Cell fill="#f59e0b" /><Cell fill="#a78bfa" />
              </Pie>
              <Tooltip {...tooltipStyle} />
            </PieChart>
          </ResponsiveContainer>
          <div className="pie-legend">
            <span className="pie-item"><span className="pie-dot" style={{ background: "#60a5fa" }} />Suricata</span>
            <span className="pie-item"><span className="pie-dot" style={{ background: "#f59e0b" }} />ML Only</span>
            <span className="pie-item"><span className="pie-dot" style={{ background: "#a78bfa" }} />Hybrid</span>
          </div>
        </div>

        <div className="panel flex-1">
          <div className="panel-header">
            <span className="panel-title">Attack vs Normal</span>
            <span className="panel-sub">ML classification</span>
          </div>
          <ResponsiveContainer width="100%" height={170}>
            <PieChart>
              <Pie data={mlPieData} dataKey="value" cx="50%" cy="50%" outerRadius={62} labelLine={false}>
                <Cell fill="#f87171" /><Cell fill="#2dd4bf" />
              </Pie>
              <Tooltip {...tooltipStyle} />
            </PieChart>
          </ResponsiveContainer>
          <div className="pie-legend">
            <span className="pie-item"><span className="pie-dot" style={{ background: "#f87171" }} />Attack</span>
            <span className="pie-item"><span className="pie-dot" style={{ background: "#2dd4bf" }} />Normal</span>
          </div>
        </div>

        <div className="panel flex-1">
          <div className="panel-header">
            <span className="panel-title">Severity Breakdown</span>
            <span className="panel-sub">All time</span>
          </div>
          {[
            { label: "High",   key: "high",   color: "#f87171" },
            { label: "Medium", key: "medium", color: "#f59e0b" },
            { label: "Low",    key: "low",    color: "#2dd4bf" },
          ].map(({ label, key, color }) => {
            const val = stats?.severity_counts?.[key] || 0;
            const pct = Math.round((val / severityTotal) * 100);
            return (
              <div key={key} className="sev-row">
                <div className="sev-row-top">
                  <span className="sev-label">{label}</span>
                  <span className="sev-count" style={{ color }}>{val}</span>
                </div>
                <div className="sev-track">
                  <div className="sev-fill" style={{ width: `${pct}%`, background: color }} />
                </div>
              </div>
            );
          })}
          <div className="backend-status-box">
            <div className={`bs-value ${error ? "bs-error" : "bs-ok"}`}>● {error ? "Backend Disconnected" : "Backend Connected"}</div>
            <div className="bs-value bs-ok">● Suricata Active on enp0s3</div>
            {lastUpdated && <div className="bs-time">Updated {lastUpdated.toLocaleTimeString()}</div>}
          </div>
        </div>
      </div>

      {/* ROW 2 — Daily Attacks + Top IPs + Targeted Ports */}
      <div className="charts-row">
        <div className="panel flex-1">
          <div className="panel-header">
            <span className="panel-title">📅 Daily Attack Count</span>
            <span className="panel-sub">Last 7 days</span>
          </div>
          {dailyAttackData.length > 0 ? (
            <ResponsiveContainer width="100%" height={180}>
              <LineChart data={dailyAttackData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1a3535" />
                <XAxis dataKey="day" stroke="#374151" tick={{ fill: "#6b7280", fontSize: 10 }} />
                <YAxis stroke="#374151" tick={{ fill: "#6b7280", fontSize: 10 }} allowDecimals={false} />
                <Tooltip {...tooltipStyle} />
                <Line type="monotone" dataKey="count" stroke="#f87171" strokeWidth={2} dot={{ fill: "#f87171", r: 4 }} />
              </LineChart>
            </ResponsiveContainer>
          ) : (
            <div className="no-data">No attack data yet</div>
          )}
        </div>

        <div className="panel flex-1">
          <div className="panel-header">
            <span className="panel-title">🌐 Top Attacker IPs</span>
            <span className="panel-sub">Most active sources</span>
          </div>
          {topSourceData.length > 0 ? (
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={topSourceData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#1a3535" horizontal={false} />
                <XAxis type="number" stroke="#374151" tick={{ fill: "#6b7280", fontSize: 10 }} allowDecimals={false} />
                <YAxis type="category" dataKey="ip" stroke="#374151" tick={{ fill: "#9ca3af", fontSize: 10 }} width={110} />
                <Tooltip {...tooltipStyle} />
                <Bar dataKey="count" fill="#60a5fa" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <div className="no-data">No data yet</div>
          )}
        </div>

        <div className="panel flex-1">
          <div className="panel-header">
            <span className="panel-title">🎯 Most Targeted Ports</span>
            <span className="panel-sub">By destination port</span>
          </div>
          {targetedPortsData.length > 0 ? (
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={targetedPortsData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1a3535" />
                <XAxis dataKey="port" stroke="#374151" tick={{ fill: "#6b7280", fontSize: 10 }} />
                <YAxis stroke="#374151" tick={{ fill: "#6b7280", fontSize: 10 }} allowDecimals={false} />
                <Tooltip {...tooltipStyle} />
                <Bar dataKey="count" fill="#a78bfa" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <div className="no-data">No port data yet</div>
          )}
        </div>
      </div>

      {/* ALERTS TABLE */}
      <div className="panel">
        <div className="panel-header table-panel-header">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span className="panel-title">⚠ Recent Intrusion Alerts</span>
            <span className="count-badge">{filteredAlerts.length} shown</span>
            {newAlertIds.size > 0 && <span className="new-badge">+{newAlertIds.size} NEW</span>}
          </div>
          <div className="table-controls">
            <input className="ctrl-input" type="text" placeholder="Search IP, signature..." value={search} onChange={(e) => setSearch(e.target.value)} />
            <select className="ctrl-select" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
              <option value="all">All Severity</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select className="ctrl-select" value={detectionFilter} onChange={(e) => setDetectionFilter(e.target.value)}>
              <option value="all">All Detection</option>
              <option value="suricata">Suricata</option>
              <option value="ml">ML Only</option>
              <option value="hybrid">Hybrid</option>
            </select>
            <button className="ctrl-btn" onClick={fetchData}>↻ Refresh</button>
          </div>
        </div>

        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>TIMESTAMP</th><th>DETECTION</th><th>SEVERITY</th>
                <th>SOURCE IP</th><th>DESTINATION</th><th>PROTO</th>
                <th>SIGNATURE</th><th>ML LABEL</th><th>CONFIDENCE</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan="9" className="empty-state">Loading alerts...</td></tr>
              ) : filteredAlerts.length === 0 ? (
                <tr><td colSpan="9" className="empty-state">No alerts found.</td></tr>
              ) : (
                filteredAlerts.map((alert) => (
                  <tr key={alert.id} className={[alert.ml_label === "attack" ? "row-attack" : "", newAlertIds.has(alert.id) ? "row-new" : ""].join(" ").trim()}>
                    <td className="td-time">{new Date(alert.timestamp).toLocaleString()}</td>
                    <td><DetectionBadge type={alert.detection_type} /></td>
                    <td><SeverityBadge severity={alert.severity} /></td>
                    <td className="td-ip">{alert.src_ip}<span className="td-port">:{alert.src_port ?? 0}</span></td>
                    <td className="td-ip">{alert.dest_ip}<span className="td-port">:{alert.dest_port ?? 0}</span></td>
                    <td>{alert.proto || "-"}</td>
                    <td className="td-sig" title={alert.signature}>{alert.signature || "-"}</td>
                    <td><MLBadge label={alert.ml_label} /></td>
                    <td className="td-conf">{alert.confidence ? `${(alert.confidence * 100).toFixed(1)}%` : "-"}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <footer className="footer">
        HYBRID NIDS v1.0.0 · Suricata + Logistic Regression · FastAPI + React · ⚡ Auto-refresh every 3s
      </footer>
    </div>
  );
}