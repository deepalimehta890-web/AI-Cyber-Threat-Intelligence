import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Cpu, Play } from "lucide-react";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../hooks/useAuth";
import { threatsApi } from "../services/api";

export default function ThreatsPage() {
  const { isAnalystOrAdmin } = useAuth();
  const [items, setItems] = useState([]);
  const [stats, setStats] = useState(null);
  const [page, setPage] = useState(1);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(0);
  const [severity, setSeverity] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [threatType, setThreatType] = useState("");
  const [loading, setLoading] = useState(true);
  const [runningDetect, setRunningDetect] = useState(false);
  const [runningEval, setRunningEval] = useState(false);
  const [detectMsg, setDetectMsg] = useState("");
  const [evalReport, setEvalReport] = useState(null);
  const [error, setError] = useState("");

  const loadData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [listRes, statsRes] = await Promise.all([
        threatsApi.list({
          page,
          page_size: 15,
          severity,
          status: statusFilter,
          threat_type: threatType,
        }),
        threatsApi.stats(),
      ]);
      setItems(listRes.items || []);
      setTotal(listRes.total || 0);
      setTotalPages(listRes.total_pages || 0);
      setStats(statsRes);
    } catch (err) {
      setError(err.message || "Failed to load threats.");
    } finally {
      setLoading(false);
    }
  }, [page, severity, statusFilter, threatType]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleRunDetection = async () => {
    setRunningDetect(true);
    setDetectMsg("");
    setError("");
    try {
      const res = await threatsApi.detect({ run_ml: true });
      setDetectMsg(
        `Analyzed ${res.logs_analyzed} log(s): ${res.new_threats_stored} new threat(s), ` +
          `${res.deduplicated_updates} deduplicated update(s). ML status: ${res.ml_status} (${res.ml_message})`
      );
      await loadData();
    } catch (err) {
      setError(err.message || "Threat detection failed.");
    } finally {
      setRunningDetect(false);
    }
  };

  const handleEvaluateMl = async () => {
    setRunningEval(true);
    setError("");
    try {
      const report = await threatsApi.evaluateMl();
      setEvalReport(report);
    } catch (err) {
      setError(err.message || "ML evaluation failed.");
    } finally {
      setRunningEval(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Threat Detection Dashboard</h1>
          <p>Rule-based correlation and Isolation Forest anomaly detection across stored logs.</p>
        </div>
        {isAnalystOrAdmin && (
          <div style={{ display: "flex", gap: 10 }}>
            <button type="button" className="btn btn-secondary" onClick={handleEvaluateMl} disabled={runningEval}>
              <Cpu size={15} />
              {runningEval ? "Evaluating..." : "Evaluate ML (Synthetic)"}
            </button>
            <button type="button" className="btn btn-primary" onClick={handleRunDetection} disabled={runningDetect}>
              <Play size={15} />
              {runningDetect ? "Running Detection..." : "Run Threat Detection"}
            </button>
          </div>
        )}
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {detectMsg && <div className="alert alert-info">{detectMsg}</div>}

      {evalReport && (
        <div className="card" style={{ marginBottom: 16 }}>
          <h2 className="card-title">Isolation Forest Synthetic Evaluation</h2>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 18, fontSize: 13.5 }}>
            <span>Samples: <strong>{evalReport.sample_count}</strong></span>
            <span>Precision: <strong>{evalReport.precision}</strong></span>
            <span>Recall: <strong>{evalReport.recall}</strong></span>
            <span>F1 Score: <strong>{evalReport.f1_score}</strong></span>
            <span>Accuracy: <strong>{evalReport.accuracy}</strong></span>
          </div>
        </div>
      )}

      {stats && (
        <div className="grid grid-4" style={{ marginBottom: 16 }}>
          <div className="kpi-card">
            <div className="kpi-label">Total Threats</div>
            <div className="kpi-value">{stats.total_threats}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Open / Investigating</div>
            <div className="kpi-value">{stats.open_threats}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Avg Risk Score</div>
            <div className="kpi-value">{stats.average_risk_score}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Critical Threats</div>
            <div className="kpi-value">{stats.by_severity?.critical || 0}</div>
          </div>
        </div>
      )}

      <div className="card">
        <div className="form-row" style={{ marginBottom: 14 }}>
          <div className="field">
            <label htmlFor="th-sev">Severity</label>
            <select
              id="th-sev"
              className="select"
              value={severity}
              onChange={(e) => {
                setPage(1);
                setSeverity(e.target.value);
              }}
            >
              <option value="">All severities</option>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="th-status">Status</label>
            <select
              id="th-status"
              className="select"
              value={statusFilter}
              onChange={(e) => {
                setPage(1);
                setStatusFilter(e.target.value);
              }}
            >
              <option value="">All statuses</option>
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
              <option value="dismissed">Dismissed</option>
            </select>
          </div>
          <div className="field" style={{ flex: 1 }}>
            <label htmlFor="th-type">Threat Type</label>
            <input
              id="th-type"
              className="input"
              value={threatType}
              onChange={(e) => {
                setPage(1);
                setThreatType(e.target.value);
              }}
              placeholder="e.g. brute_force_login, sql_injection_indicator, ml_anomaly"
            />
          </div>
        </div>

        {loading ? (
          <div className="empty-state">Loading threats...</div>
        ) : items.length === 0 ? (
          <div className="empty-state">No threats detected for these filters.</div>
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Threat</th>
                    <th>Type</th>
                    <th>Method</th>
                    <th>Severity</th>
                    <th>Risk</th>
                    <th>Source IP</th>
                    <th>Status</th>
                    <th>Hits</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((t) => (
                    <tr key={t.id}>
                      <td><Link to={`/threats/${t.id}`}>{t.title}</Link></td>
                      <td><code>{t.threat_type}</code></td>
                      <td>{t.detection_method}</td>
                      <td><StatusBadge value={t.severity} /></td>
                      <td><strong>{t.risk_score}</strong>/100</td>
                      <td><code>{t.source_ip || "—"}</code></td>
                      <td><StatusBadge value={t.status} /></td>
                      <td>{t.occurrence_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pagination">
              <span>Total: {total} threat(s)</span>
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <button type="button" className="btn btn-secondary btn-sm" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
                  Previous
                </button>
                <span>Page {page} of {Math.max(1, totalPages)}</span>
                <button type="button" className="btn btn-secondary btn-sm" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
