import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowUpRight, RefreshCw, ShieldCheck, Upload } from "lucide-react";
import PlotlyChart from "../components/PlotlyChart";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../hooks/useAuth";
import {
  analyticsApi,
  healthApi,
  incidentsApi,
  logsApi,
  threatsApi,
} from "../services/api";

const RADIAL_RADIUS = 96;
const RADIAL_CIRCUMFERENCE = 2 * Math.PI * RADIAL_RADIUS;

const SEVERITY_META = [
  { key: "critical", label: "Critical", color: "#B83B3B" },
  { key: "high", label: "High", color: "#C86428" },
  { key: "medium", label: "Medium", color: "#A97820" },
  { key: "low", label: "Low", color: "#477F7A" },
];

function formatUtcTimestamp(isoValue) {
  if (!isoValue) return "—";
  const d = new Date(isoValue);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

function getPostureProfile(overview) {
  if (!overview || overview.total_security_events === 0) {
    return { label: "Awaiting Telemetry", accent: "#477F7A" };
  }
  const score = Number(overview.average_threat_risk_score || 0);
  const criticalCount = Number(overview.threat_severity_distribution?.critical || 0);
  if (criticalCount > 0 || score >= 75) {
    return { label: "Critical Exposure", accent: "#B83B3B" };
  }
  if (score >= 50 || overview.open_threats > 0) {
    return { label: "Elevated Watch", accent: "#C86428" };
  }
  if (score >= 25) {
    return { label: "Guarded Baseline", accent: "#A97820" };
  }
  return { label: "Nominal Posture", accent: "#477F7A" };
}

function getSeverityDotColor(severity) {
  const key = String(severity || "").toLowerCase();
  if (key === "critical") return "#B83B3B";
  if (key === "high") return "#C86428";
  if (key === "medium") return "#A97820";
  if (key === "low") return "#477F7A";
  return "#52616B";
}

export default function DashboardPage() {
  const { user, isAnalystOrAdmin } = useAuth();
  const rootRef = useRef(null);
  const rafRef = useRef(null);

  const [overview, setOverview] = useState(null);
  const [recentEvents, setRecentEvents] = useState([]);
  const [recentThreats, setRecentThreats] = useState([]);
  const [recentIncidents, setRecentIncidents] = useState([]);
  const [readiness, setReadiness] = useState(null);
  const [vizMode, setVizMode] = useState("intensity");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [analyticsRes, logsRes, threatsRes, incidentsRes, readyRes] =
        await Promise.all([
          analyticsApi.overview({ interval: "hour" }),
          logsApi.list({ page: 1, page_size: 7 }),
          threatsApi.list({ page: 1, page_size: 5 }),
          incidentsApi.list({ page: 1, page_size: 6 }),
          healthApi.ready().catch(() => null),
        ]);
      setOverview(analyticsRes);
      setRecentEvents(logsRes.items || []);
      setRecentThreats(threatsRes.items || []);
      setRecentIncidents(incidentsRes.items || []);
      setReadiness(readyRes);
    } catch (err) {
      setError(err.message || "Failed to load platform intelligence overview.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  useEffect(() => {
    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
    };
  }, []);

  const handleMouseMove = useCallback((event) => {
    const el = rootRef.current;
    if (!el) return;
    const { clientX, clientY } = event;
    if (rafRef.current) cancelAnimationFrame(rafRef.current);
    rafRef.current = requestAnimationFrame(() => {
      const rect = el.getBoundingClientRect();
      el.style.setProperty("--cursor-x", `${clientX - rect.left}px`);
      el.style.setProperty("--cursor-y", `${clientY - rect.top}px`);
    });
  }, []);

  const riskScore = useMemo(() => {
    const raw = Number(overview?.average_threat_risk_score || 0);
    return Math.max(0, Math.min(100, Math.round(raw)));
  }, [overview]);

  const posture = useMemo(() => getPostureProfile(overview), [overview]);

  const dashOffset = useMemo(() => {
    return RADIAL_CIRCUMFERENCE * (1 - riskScore / 100);
  }, [riskScore]);

  const severityBreakdown = useMemo(() => {
    const dist = overview?.threat_severity_distribution || {};
    const total = SEVERITY_META.reduce((acc, item) => acc + Number(dist[item.key] || 0), 0);
    return {
      total,
      items: SEVERITY_META.map((item) => {
        const count = Number(dist[item.key] || 0);
        const pct = total > 0 ? (count / total) * 100 : 0;
        return { ...item, count, pct };
      }),
    };
  }, [overview]);

  const intelligenceChart = useMemo(() => {
    if (!overview) return null;

    const baseLayout = {
      paper_bgcolor: "rgba(0,0,0,0)",
      plot_bgcolor: "rgba(0,0,0,0)",
      margin: { t: 22, r: 16, b: 44, l: 44 },
      font: {
        family: "Plus Jakarta Sans, system-ui, sans-serif",
        size: 12,
        color: "#52616B",
      },
      hoverlabel: {
        bgcolor: "#1E282D",
        bordercolor: "#477F7A",
        font: { color: "#FAFAF8", size: 12 },
      },
      legend: { orientation: "h", y: 1.12, x: 0 },
      xaxis: {
        gridcolor: "rgba(82, 97, 107, 0.1)",
        zerolinecolor: "rgba(82, 97, 107, 0.16)",
      },
      yaxis: {
        gridcolor: "rgba(82, 97, 107, 0.1)",
        zerolinecolor: "rgba(82, 97, 107, 0.16)",
      },
    };

    if (vizMode === "intensity") {
      const eventTrace = overview.charts?.event_trends?.data?.[0];
      const threatTrace = overview.charts?.threat_trends?.data?.[0];
      const anomalyTrace = overview.charts?.anomaly_trends?.data?.[0];
      const hasPoints =
        (eventTrace?.x?.length || 0) > 0 || (threatTrace?.x?.length || 0) > 0;
      if (!hasPoints) return null;

      const traces = [];
      if (eventTrace?.x?.length) {
        traces.push({
          ...eventTrace,
          name: "Security Events",
          fill: "tozeroy",
          fillcolor: "rgba(71, 127, 122, 0.11)",
          line: { color: "#477F7A", width: 2.2 },
          marker: { color: "#477F7A", size: 5 },
          hovertemplate: "%{x}<br><b>%{y}</b> event(s)<extra></extra>",
        });
      }
      if (threatTrace?.x?.length) {
        traces.push({
          ...threatTrace,
          name: "Detected Threats",
          line: { color: "#C86428", width: 2.2 },
          marker: { color: "#C86428", size: 6 },
          hovertemplate: "%{x}<br><b>%{y}</b> threat(s)<extra></extra>",
        });
      }
      if (anomalyTrace?.x?.length) {
        traces.push({
          ...anomalyTrace,
          type: "bar",
          name: "ML / Correlated Anomalies",
          marker: { color: "rgba(82, 97, 107, 0.45)" },
          hovertemplate: "%{x}<br><b>%{y}</b> anomaly signal(s)<extra></extra>",
        });
      }
      return { data: traces, layout: baseLayout };
    }

    if (vizMode === "ips") {
      const ips = overview.top_suspicious_ips || [];
      if (ips.length === 0) return null;
      return {
        data: [
          {
            type: "bar",
            name: "Detected Threats",
            x: ips.map((item) => item.source_ip),
            y: ips.map((item) => item.threat_count),
            marker: { color: "#477F7A" },
            customdata: ips.map((item) => [
              item.event_count,
              item.high_or_critical_count,
              item.max_risk_score,
            ]),
            hovertemplate:
              "<b>%{x}</b><br>Threats: %{y}<br>Total Events: %{customdata[0]}<br>" +
              "High/Critical Events: %{customdata[1]}<br>Max Risk Score: %{customdata[2]}/100<extra></extra>",
          },
          {
            type: "bar",
            name: "High / Critical Logs",
            x: ips.map((item) => item.source_ip),
            y: ips.map((item) => item.high_or_critical_count),
            marker: { color: "#E8DCC5" },
            hovertemplate: "<b>%{x}</b><br>High/Critical Events: %{y}<extra></extra>",
          },
        ],
        layout: { ...baseLayout, barmode: "group" },
      };
    }

    const categories = Object.entries(overview.event_category_distribution || {});
    if (categories.length === 0) return null;
    return {
      data: [
        {
          type: "bar",
          name: "Event Categories",
          x: categories.map(([name]) => name),
          y: categories.map(([, count]) => count),
          marker: {
            color: categories.map((_, idx) =>
              idx % 2 === 0 ? "#477F7A" : "#52616B"
            ),
          },
          hovertemplate: "<b>%{x}</b><br>Count: %{y}<extra></extra>",
        },
      ],
      layout: baseLayout,
    };
  }, [overview, vizMode]);

  const detectionMethods = overview?.detection_method_distribution || {};

  return (
    <div
      ref={rootRef}
      className="intel-dashboard"
      onMouseMove={handleMouseMove}
    >
      <div className="intel-grid-bg" aria-hidden="true" />
      <div className="intel-spotlight" aria-hidden="true" />

      {/* MASTHEAD */}
      <header className="intel-masthead intel-section">
        <div>
          <div className="intel-kicker">
            <span
              className={`intel-live-dot ${
                readiness && !readiness.mongodb_connected ? "degraded" : ""
              }`}
            />
            <span>Intelligence Briefing</span>
            <span>·</span>
            <span>{readiness?.environment || "workspace"}</span>
          </div>
          <h1>Security Intelligence Overview</h1>
          <p className="intel-masthead-tagline">
            Detect Threats. Analyze Data. Investigate Smarter.
          </p>
        </div>

        <div className="intel-masthead-actions">
          {overview?.generated_at && (
            <span className="intel-sync-stamp">
              Synced {formatUtcTimestamp(overview.generated_at)}
            </span>
          )}
          <button
            type="button"
            className="intel-btn-ghost"
            onClick={loadDashboard}
            disabled={loading}
          >
            <RefreshCw size={14} />
            {loading ? "Syncing..." : "Refresh"}
          </button>
          {isAnalystOrAdmin ? (
            <Link to="/logs/upload" className="intel-btn-teal">
              <Upload size={14} />
              Ingest Logs
            </Link>
          ) : (
            <Link to="/threats" className="intel-btn-teal">
              Inspect Threats
              <ArrowUpRight size={14} />
            </Link>
          )}
        </div>
      </header>

      {error && (
        <div className="alert alert-error" style={{ marginTop: 18 }}>
          {error}
        </div>
      )}

      {/* SECTION A — INTELLIGENCE OVERVIEW */}
      <section className="intel-overview intel-section" aria-label="Intelligence Overview">
        <div className="intel-radial-stage">
          <div className="intel-radial-wrap">
            <svg
              className="intel-radial-svg"
              viewBox="0 0 220 220"
              role="img"
              aria-label={`Average Threat Risk Index ${riskScore} out of 100`}
            >
              <circle
                cx="110"
                cy="110"
                r={RADIAL_RADIUS + 8}
                fill="none"
                stroke="#DFD3BD"
                strokeWidth="1"
                strokeDasharray="2 7"
              />
              <circle
                cx="110"
                cy="110"
                r={RADIAL_RADIUS}
                fill="none"
                stroke="#E8DCC5"
                strokeWidth="11"
              />
              <circle
                className="intel-radial-arc"
                cx="110"
                cy="110"
                r={RADIAL_RADIUS}
                fill="none"
                stroke={posture.accent}
                strokeWidth="11"
                strokeLinecap="round"
                strokeDasharray={RADIAL_CIRCUMFERENCE}
                strokeDashoffset={dashOffset}
              />
            </svg>
            <div className="intel-radial-center">
              <span className="intel-radial-eyebrow">Risk Index</span>
              <span className="intel-radial-score">
                {overview ? riskScore : "—"}
              </span>
              <span className="intel-radial-scale">of 100 avg</span>
              <span className="intel-posture-pill">{posture.label}</span>
            </div>
          </div>
        </div>

        <div className="intel-overview-body">
          <div className="intel-section-label" style={{ marginBottom: 0 }}>
            <h2 className="intel-section-title">Section A · Intelligence Posture</h2>
            <span className="intel-section-sub">
              Computed directly from MongoDB telemetry
            </span>
          </div>

          <p className="intel-summary-text">
            {!overview ? (
              "Loading normalized telemetry and threat intelligence..."
            ) : overview.total_security_events === 0 ? (
              <>
                No security logs have been ingested yet. Upload a CSV or JSON event batch
                to activate <strong>rule-based correlation</strong>,{" "}
                <strong>Isolation Forest anomaly scoring</strong>, and live analytics.
              </>
            ) : (
              <>
                Tracking{" "}
                <strong>{overview.total_security_events.toLocaleString()}</strong>{" "}
                normalized security events across stored telemetry.{" "}
                <strong>{overview.total_detected_threats}</strong> threat signal(s) have
                been identified ({overview.open_threats} active/open) with an
                authentication failure rate of{" "}
                <strong>{overview.auth_failure_analysis.failure_rate_percent}%</strong>.
              </>
            )}
          </p>

          <div className="intel-figures-strip">
            <div className="intel-figure">
              <div className="intel-figure-label">Security Events</div>
              <div className="intel-figure-num">
                {overview ? overview.total_security_events.toLocaleString() : "—"}
              </div>
              <div className="intel-figure-note">Stored in security_logs</div>
            </div>
            <div className="intel-figure">
              <div className="intel-figure-label">Detected Threats</div>
              <div className="intel-figure-num">
                {overview ? overview.total_detected_threats : "—"}
              </div>
              <div className="intel-figure-note">
                {overview ? `${overview.open_threats} open / investigating` : ""}
              </div>
            </div>
            <div className="intel-figure">
              <div className="intel-figure-label">Auth Failure Rate</div>
              <div className="intel-figure-num">
                {overview
                  ? `${overview.auth_failure_analysis.failure_rate_percent}%`
                  : "—"}
              </div>
              <div className="intel-figure-note">
                {overview
                  ? `${overview.auth_failure_analysis.failed_auth_events} of ${overview.auth_failure_analysis.total_auth_events} auth events`
                  : ""}
              </div>
            </div>
          </div>

          <div className="intel-severity-block">
            <div className="intel-severity-head">
              <span>Threat Severity Distribution</span>
              <span className="intel-mono-id">
                {severityBreakdown.total} total threat(s)
              </span>
            </div>
            <div className="intel-severity-track" aria-hidden="true">
              {severityBreakdown.total > 0 &&
                severityBreakdown.items.map((item) =>
                  item.count > 0 ? (
                    <div
                      key={item.key}
                      className="intel-severity-seg"
                      style={{
                        width: `${item.pct}%`,
                        backgroundColor: item.color,
                      }}
                    />
                  ) : null
                )}
            </div>
            <div className="intel-severity-legend">
              {severityBreakdown.items.map((item) => (
                <div key={item.key} className="intel-sev-item">
                  <span className="intel-sev-name">
                    <span
                      className="intel-sev-dot"
                      style={{ backgroundColor: item.color }}
                    />
                    {item.label}
                  </span>
                  <span className="intel-sev-count">{item.count}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* SECTION B & C — ASYMMETRIC TIMELINE + INTERACTIVE INTELLIGENCE VISUALIZATION */}
      <section className="intel-middle-band intel-section">
        {/* SECTION B — THREAT ACTIVITY TIMELINE */}
        <div className="intel-timeline-col" aria-label="Threat Activity Timeline">
          <div className="intel-section-label">
            <h2 className="intel-section-title">Section B · Activity Timeline</h2>
            <Link to="/logs" style={{ fontSize: 12.5, fontWeight: 600 }}>
              Explore logs &rarr;
            </Link>
          </div>

          {loading && recentEvents.length === 0 ? (
            <div className="intel-empty-editorial">Loading recent security events...</div>
          ) : recentEvents.length === 0 ? (
            <div className="intel-empty-editorial">
              <strong>No recent security events recorded</strong>
              Ingest CSV or JSON security logs to observe real-time event categories,
              timestamps, severity levels, and source IP provenance along this timeline.
              {isAnalystOrAdmin && (
                <div style={{ marginTop: 12 }}>
                  <Link to="/logs/upload" className="intel-btn-ghost">
                    Upload First Log Batch
                  </Link>
                </div>
              )}
            </div>
          ) : (
            <ol className="intel-timeline-list">
              {recentEvents.map((ev) => (
                <li
                  key={ev.id}
                  className="intel-timeline-item"
                  tabIndex={0}
                >
                  <span
                    className="intel-timeline-node"
                    style={{ backgroundColor: getSeverityDotColor(ev.severity) }}
                    aria-hidden="true"
                  />
                  <div className="intel-timeline-meta">
                    <span className="intel-timeline-time">
                      {formatUtcTimestamp(ev.timestamp)}
                    </span>
                    <StatusBadge value={ev.severity} />
                  </div>
                  <div className="intel-timeline-primary">
                    <span className="intel-timeline-event">{ev.event_type}</span>
                    {ev.source_ip && (
                      <span className="intel-timeline-ip">{ev.source_ip}</span>
                    )}
                  </div>
                  <div className="intel-timeline-source">Source: {ev.source}</div>

                  <div className="intel-timeline-expand">
                    <div className="intel-timeline-extra">
                      <div>{ev.message}</div>
                      <div style={{ marginTop: 4, color: "#707E87" }}>
                        {ev.username ? `User: ${ev.username}` : "User: —"}
                        {" · "}
                        {ev.action ? `Action: ${ev.action}` : "Action: —"}
                        {" · "}
                        {ev.status ? `Status: ${ev.status}` : "Status: —"}
                      </div>
                    </div>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </div>

        {/* SECTION C — THREAT INTELLIGENCE VISUALIZATION */}
        <div className="intel-viz-col" aria-label="Threat Intelligence Visualization">
          <div className="intel-section-label">
            <h2 className="intel-section-title">
              Section C · Threat Intelligence Visualization
            </h2>
            <Link to="/analytics" style={{ fontSize: 12.5, fontWeight: 600 }}>
              Full Analytics &rarr;
            </Link>
          </div>

          <div className="intel-viz-tabs" role="tablist" aria-label="Visualization modes">
            <button
              type="button"
              role="tab"
              aria-selected={vizMode === "intensity"}
              className={`intel-viz-tab ${vizMode === "intensity" ? "active" : ""}`}
              onClick={() => setVizMode("intensity")}
            >
              Intensity Over Time
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={vizMode === "ips"}
              className={`intel-viz-tab ${vizMode === "ips" ? "active" : ""}`}
              onClick={() => setVizMode("ips")}
            >
              Suspicious IP Activity
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={vizMode === "categories"}
              className={`intel-viz-tab ${vizMode === "categories" ? "active" : ""}`}
              onClick={() => setVizMode("categories")}
            >
              Event Categories
            </button>
          </div>

          <div className="intel-viz-canvas">
            {intelligenceChart ? (
              <PlotlyChart chart={intelligenceChart} height={315} />
            ) : (
              <div className="intel-empty-editorial">
                <strong>No visualization series available for this view</strong>
                {vizMode === "ips"
                  ? "No suspicious source IPs have crossed high/critical or threat thresholds yet. Run threat detection after ingesting logs."
                  : "Upload security logs and run the detection engine to populate interactive Plotly threat intelligence."}
                <div style={{ marginTop: 12 }}>
                  <Link to="/threats" className="intel-btn-ghost">
                    Open Threat Detection
                  </Link>
                </div>
              </div>
            )}
          </div>

          <div className="intel-threat-ribbon">
            <div className="intel-section-label" style={{ marginBottom: 4 }}>
              <span className="intel-section-sub" style={{ fontWeight: 600 }}>
                Latest Threat Detections
              </span>
              <Link to="/threats" style={{ fontSize: 12 }}>
                View all threats &rarr;
              </Link>
            </div>

            {recentThreats.length === 0 ? (
              <div style={{ fontSize: 13, color: "#707E87" }}>
                No threat events stored yet. Trigger rule-based and Isolation Forest
                analysis from Threat Detection.
              </div>
            ) : (
              recentThreats.map((threat) => (
                <div key={threat.id} className="intel-threat-row">
                  <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
                    <StatusBadge value={threat.severity} />
                    <Link
                      to={`/threats/${threat.id}`}
                      style={{
                        fontWeight: 600,
                        color: "#1E282D",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {threat.title}
                    </Link>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 12, flexShrink: 0 }}>
                    <span className="intel-mono-id">
                      {threat.source_ip || "—"}
                    </span>
                    <span className="intel-mono-id" style={{ color: "#1E282D" }}>
                      {threat.risk_score}/100
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </section>

      {/* SECTION D — INCIDENT INVESTIGATION */}
      <section className="intel-incidents-band intel-section" aria-label="Incident Investigation">
        <div className="intel-section-label">
          <h2 className="intel-section-title">Section D · Incident Investigation</h2>
          <Link to="/incidents" style={{ fontSize: 12.5, fontWeight: 600 }}>
            All Incidents &amp; PDF Reports &rarr;
          </Link>
        </div>

        {loading && recentIncidents.length === 0 ? (
          <div className="intel-empty-editorial">Loading incident investigations...</div>
        ) : recentIncidents.length === 0 ? (
          <div className="intel-empty-editorial">
            <strong>No active incidents under investigation</strong>
            Promote a detected threat from Threat Detection or open a manual incident in
            Incident Management to begin triage, AI investigation, and PDF reporting.
            <div style={{ marginTop: 12 }}>
              <Link to="/incidents" className="intel-btn-ghost">
                Go to Incident Management
              </Link>
            </div>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="intel-table">
              <thead>
                <tr>
                  <th>Incident ID</th>
                  <th>Investigation Subject</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Detection Time</th>
                  <th>Last Activity</th>
                </tr>
              </thead>
              <tbody>
                {recentIncidents.map((inc) => (
                  <tr key={inc.id}>
                    <td>
                      <Link to={`/incidents/${inc.id}`} className="intel-mono-id">
                        #{inc.id.slice(-8)}
                      </Link>
                    </td>
                    <td>
                      <Link
                        to={`/incidents/${inc.id}`}
                        style={{ fontWeight: 600, color: "#1E282D" }}
                      >
                        {inc.title}
                      </Link>
                      <div style={{ fontSize: 12, color: "#707E87", marginTop: 2 }}>
                        {inc.related_threat_ids.length} threat(s) · {inc.notes.length} note(s)
                        {inc.owner_email ? ` · Owner: ${inc.owner_email}` : ""}
                      </div>
                    </td>
                    <td>
                      <StatusBadge value={inc.severity} />
                    </td>
                    <td>
                      <StatusBadge value={inc.status} />
                    </td>
                    <td className="intel-mono-id" style={{ color: "#52616B" }}>
                      {formatUtcTimestamp(inc.created_at)}
                    </td>
                    <td className="intel-mono-id" style={{ color: "#52616B" }}>
                      {formatUtcTimestamp(inc.updated_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* SECTION E — SYSTEM ACTIVITY */}
      <footer className="intel-system-band intel-section" aria-label="System Activity">
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <ShieldCheck size={16} color="#477F7A" />
          <span className="intel-section-title" style={{ margin: 0 }}>
            Section E · System Activity
          </span>
        </div>

        <div className="intel-system-items">
          <div className="intel-sys-item">
            <span className="intel-sys-label">API Readiness</span>
            <span className="intel-sys-val">
              {readiness?.status || (loading ? "checking" : "unknown")}
            </span>
          </div>
          <div className="intel-sys-item">
            <span className="intel-sys-label">MongoDB Atlas</span>
            <span className="intel-sys-val">
              {readiness
                ? readiness.mongodb_connected
                  ? "connected"
                  : "disconnected"
                : "—"}
            </span>
          </div>
          <div className="intel-sys-item">
            <span className="intel-sys-label">Detection Engines</span>
            <span className="intel-sys-val">
              R:{detectionMethods.rule_based || 0} · ML:{detectionMethods.isolation_forest || 0} · C:{detectionMethods.correlated || 0}
            </span>
          </div>
          <div className="intel-sys-item">
            <span className="intel-sys-label">Operator</span>
            <span className="intel-sys-val">
              {user?.name || "—"} ({user?.role || "—"})
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
