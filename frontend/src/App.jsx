import { useEffect, useMemo, useState } from "react";
import {
  PieChart,
  Pie,
  Cell,
  Tooltip,
  Legend,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  ResponsiveContainer,
} from "recharts";
import "./App.css";

function App() {
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [error, setError] = useState("");

  const fetchData = async () => {
    try {
      setError("");

      const [alertsRes, statsRes] = await Promise.all([
        fetch("http://127.0.0.1:8000/alerts?limit=100&offset=0"),
        fetch("http://127.0.0.1:8000/stats?window_minutes=60"),
      ]);

      if (!alertsRes.ok) throw new Error("Failed to fetch alerts");
      if (!statsRes.ok) throw new Error("Failed to fetch stats");

      const alertsData = await alertsRes.json();
      const statsData = await statsRes.json();

      setAlerts(alertsData.items || []);
      setStats(statsData);
    } catch (err) {
      console.error(err);
      setError("Could not connect to backend. Make sure FastAPI is running.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 5000);
    return () => clearInterval(interval);
  }, []);

  const filteredAlerts = useMemo(() => {
    return alerts.filter((alert) => {
      const matchesSeverity =
        severityFilter === "all" ? true : alert.severity === severityFilter;

      const text = `${alert.src_ip} ${alert.dest_ip} ${alert.signature} ${alert.ml_label}`.toLowerCase();
      const matchesSearch = text.includes(search.toLowerCase());

      return matchesSeverity && matchesSearch;
    });
  }, [alerts, search, severityFilter]);

  const totalAlerts = alerts.length;
  const attackCount = alerts.filter((a) => a.ml_label === "attack").length;
  const normalCount = alerts.filter((a) => a.ml_label === "normal").length;
  const highSeverityCount = alerts.filter((a) => a.severity === "high").length;

  const pieData = [
    { name: "Attack", value: attackCount },
    { name: "Normal", value: normalCount },
  ];

  const topSourceData =
    stats?.top_src_ips?.map((item) => ({
      ip: item.src_ip,
      count: item.count,
    })) || [];

  return (
    <div className="dashboard">
      <header className="topbar">
        <div>
          <h1>Hybrid NIDS Live Dashboard</h1>
          <p>Weekly Progress Demo • Suricata + ML Model + FastAPI Backend</p>
        </div>

        <button className="refresh-btn" onClick={fetchData}>
          Refresh
        </button>
      </header>

      {error && <div className="error-banner">{error}</div>}

      <section className="cards">
        <div className="card">
          <span className="card-title">Total Alerts</span>
          <h2>{loading ? "..." : totalAlerts}</h2>
          <p>All detected events stored in backend</p>
        </div>

        <div className="card attack-card">
          <span className="card-title">ML Attack Labels</span>
          <h2>{loading ? "..." : attackCount}</h2>
          <p>Events classified as attack</p>
        </div>

        <div className="card">
          <span className="card-title">ML Normal Labels</span>
          <h2>{loading ? "..." : normalCount}</h2>
          <p>Events classified as normal</p>
        </div>

        <div className="card">
          <span className="card-title">High Severity</span>
          <h2>{loading ? "..." : highSeverityCount}</h2>
          <p>Critical events needing attention</p>
        </div>
      </section>

      <section className="status-panel">
        <div className="status-box">
          <h3>Backend Status</h3>
          <p>{error ? "Disconnected" : "Connected"}</p>
        </div>

        <div className="status-box">
          <h3>Window Minutes</h3>
          <p>{stats?.window_minutes ?? "-"}</p>
        </div>

        <div className="status-box">
          <h3>Stats Total Events</h3>
          <p>{stats?.total_events ?? "-"}</p>
        </div>

        <div className="status-box">
          <h3>Top Source IP</h3>
          <p>{stats?.top_src_ips?.[0]?.src_ip ?? "No data"}</p>
        </div>
      </section>

      <section className="controls">
        <input
          type="text"
          placeholder="Search by IP, signature, or ML label..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
        >
          <option value="all">All Severity</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </section>

      <section className="table-section">
        <div className="table-header">
          <h2>Recent Alerts</h2>
          <span>{filteredAlerts.length} shown</span>
        </div>

        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Severity</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Protocol</th>
                <th>Signature</th>
                <th>ML Label</th>
                <th>Confidence</th>
              </tr>
            </thead>

            <tbody>
              {loading ? (
                <tr>
                  <td colSpan="8" className="empty-state">
                    Loading alerts...
                  </td>
                </tr>
              ) : filteredAlerts.length === 0 ? (
                <tr>
                  <td colSpan="8" className="empty-state">
                    No alerts found.
                  </td>
                </tr>
              ) : (
                filteredAlerts.map((alert) => (
                  <tr
                    key={alert.id}
                    className={alert.ml_label === "attack" ? "attack-row" : ""}
                  >
                    <td>{formatDate(alert.timestamp)}</td>
                    <td>
                      <span className={`badge severity-${alert.severity}`}>
                        {alert.severity}
                      </span>
                    </td>
                    <td>{alert.src_ip}:{alert.src_port ?? 0}</td>
                    <td>{alert.dest_ip}:{alert.dest_port ?? 0}</td>
                    <td>{alert.proto || "-"}</td>
                    <td className="signature-cell" title={alert.signature}>
                      {alert.signature || "-"}
                    </td>
                    <td>
                      <span className={`badge ml-${alert.ml_label}`}>
                        {alert.ml_label}
                      </span>
                    </td>
                    <td>{formatConfidence(alert.confidence)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="charts-grid">
        <div className="summary-card chart-card">
          <h3>Attack vs Normal</h3>
          <div className="chart-wrap">
            <ResponsiveContainer width="100%" height={260}>
              <PieChart>
                <Pie
                  data={pieData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  outerRadius={85}
                  label
                >
                  <Cell fill="#ef4444" />
                  <Cell fill="#3b82f6" />
                </Pie>
                <Tooltip />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="summary-card chart-card">
          <h3>Top Source IPs</h3>
          <div className="chart-wrap">
            {topSourceData.length > 0 ? (
              <ResponsiveContainer width="100%" height={260}>
                <BarChart data={topSourceData}>
                  <CartesianGrid strokeDasharray="3 3" />
                  <XAxis dataKey="ip" hide />
                  <YAxis allowDecimals={false} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#0f172a" radius={[8, 8, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="no-chart-data">No source IP data yet.</div>
            )}
          </div>
        </div>
      </section>

      <section className="summary-grid">
        <div className="summary-card">
          <h3>Severity Counts</h3>
          <ul>
            <li>High: {stats?.severity_counts?.high ?? 0}</li>
            <li>Medium: {stats?.severity_counts?.medium ?? 0}</li>
            <li>Low: {stats?.severity_counts?.low ?? 0}</li>
          </ul>
        </div>

        <div className="summary-card">
          <h3>ML Counts</h3>
          <ul>
            <li>Attack: {stats?.ml_counts?.attack ?? 0}</li>
            <li>Normal: {stats?.ml_counts?.normal ?? 0}</li>
          </ul>
        </div>

        <div className="summary-card">
          <h3>Project Progress</h3>
          <ul>
            <li>Suricata alert generation: Done</li>
            <li>Collector to backend flow: Done</li>
            <li>FastAPI endpoints: Done</li>
            <li>React dashboard MVP: Done</li>
          </ul>
        </div>
      </section>
    </div>
  );
}

function formatDate(value) {
  if (!value) return "-";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString();
}

function formatConfidence(value) {
  if (value === null || value === undefined) return "-";
  return `${(Number(value) * 100).toFixed(1)}%`;
}

export default App;