import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../hooks/useAuth";
import { agentsApi, assistantApi, incidentsApi, threatsApi } from "../services/api";

export default function ThreatDetailPage() {
  const { threatId } = useParams();
  const { isAnalystOrAdmin } = useAuth();
  const navigate = useNavigate();

  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [newStatus, setNewStatus] = useState("investigating");
  const [note, setNote] = useState("");
  const [savingStatus, setSavingStatus] = useState(false);
  const [aiExplanation, setAiExplanation] = useState("");
  const [explaining, setExplaining] = useState(false);
  const [creatingIncident, setCreatingIncident] = useState(false);
  const [investigating, setInvestigating] = useState(false);

  const loadDetail = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await threatsApi.detail(threatId);
      setDetail(res);
      setNewStatus(res.threat.status);
    } catch (err) {
      setError(err.message || "Failed to load threat details.");
    } finally {
      setLoading(false);
    }
  }, [threatId]);

  useEffect(() => {
    loadDetail();
  }, [loadDetail]);

  const handleStatusUpdate = async (e) => {
    e.preventDefault();
    setSavingStatus(true);
    setError("");
    try {
      await threatsApi.updateStatus(threatId, newStatus, note);
      setNote("");
      await loadDetail();
    } catch (err) {
      setError(err.message || "Failed to update threat status.");
    } finally {
      setSavingStatus(false);
    }
  };

  const handleExplain = async () => {
    setExplaining(true);
    setError("");
    try {
      const res = await assistantApi.explainThreat(threatId);
      setAiExplanation(res.answer);
    } catch (err) {
      setError(err.message || "Unable to get Claude AI explanation.");
    } finally {
      setExplaining(false);
    }
  };

  const handleCreateIncident = async () => {
    setCreatingIncident(true);
    setError("");
    try {
      const inc = await incidentsApi.createFromThreat(threatId, {});
      navigate(`/incidents/${inc.id}`);
    } catch (err) {
      setError(err.message || "Failed to create incident.");
    } finally {
      setCreatingIncident(false);
    }
  };

  const handleRunInvestigation = async () => {
    setInvestigating(true);
    setError("");
    try {
      const report = await agentsApi.investigate({
        target_type: "threat",
        target_id: threatId,
      });
      navigate(`/investigations?id=${encodeURIComponent(report.investigation_id)}`);
    } catch (err) {
      setError(err.message || "Failed to run AI investigation.");
    } finally {
      setInvestigating(false);
    }
  };

  if (loading) return <div className="empty-state">Loading threat details...</div>;
  if (!detail) return <div className="alert alert-error">{error || "Threat not found."}</div>;

  const { threat, related_logs } = detail;

  return (
    <div>
      <div className="page-header">
        <div>
          <div style={{ fontSize: 12.5, marginBottom: 4 }}>
            <Link to="/threats">&larr; Back to Threats</Link>
          </div>
          <h1>{threat.title}</h1>
          <p>{threat.description}</p>
        </div>
        {isAnalystOrAdmin && (
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            <button type="button" className="btn btn-secondary" onClick={handleExplain} disabled={explaining}>
              {explaining ? "Asking Claude..." : "Explain with Claude"}
            </button>
            <button type="button" className="btn btn-secondary" onClick={handleRunInvestigation} disabled={investigating}>
              {investigating ? "Investigating..." : "Run AI Investigation"}
            </button>
            <button type="button" className="btn btn-primary" onClick={handleCreateIncident} disabled={creatingIncident}>
              {creatingIncident ? "Creating..." : "Promote to Incident"}
            </button>
          </div>
        )}
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="grid grid-4" style={{ marginBottom: 16 }}>
        <div className="kpi-card">
          <div className="kpi-label">Severity</div>
          <div style={{ marginTop: 8 }}><StatusBadge value={threat.severity} /></div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Risk Score</div>
          <div className="kpi-value" style={{ fontSize: 22 }}>{threat.risk_score}/100</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Status</div>
          <div style={{ marginTop: 8 }}><StatusBadge value={threat.status} /></div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Source IP</div>
          <div className="kpi-value" style={{ fontSize: 18 }}><code>{threat.source_ip || "N/A"}</code></div>
        </div>
      </div>

      {aiExplanation && (
        <div className="card">
          <h2 className="card-title">Claude AI Alert Explanation</h2>
          <div style={{ whiteSpace: "pre-wrap", fontSize: 13.5, lineHeight: 1.55 }}>{aiExplanation}</div>
        </div>
      )}

      <div className="grid grid-2" style={{ marginTop: 16 }}>
        <div className="card">
          <h2 className="card-title">Detection Reasons &amp; Explainability</h2>
          <ul>
            {(threat.reasons || []).map((r, i) => (
              <li key={i} style={{ marginBottom: 6, fontSize: 13.5 }}>{r}</li>
            ))}
          </ul>
          {threat.explainability && threat.explainability.length > 0 && (
            <div style={{ marginTop: 12 }}>
              <strong style={{ fontSize: 13 }}>ML Feature Contributions:</strong>
              <ul>
                {threat.explainability.map((ex, i) => (
                  <li key={i} style={{ fontSize: 13 }}>
                    <code>{ex.feature}</code> = {ex.value} (z={ex.z_score}) — {ex.reason}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        {isAnalystOrAdmin && (
          <div className="card">
            <h2 className="card-title">Update Threat Status</h2>
            <form className="form-grid" onSubmit={handleStatusUpdate}>
              <div className="field">
                <label htmlFor="t-status">Status</label>
                <select id="t-status" className="select" value={newStatus} onChange={(e) => setNewStatus(e.target.value)}>
                  <option value="open">Open</option>
                  <option value="investigating">Investigating</option>
                  <option value="resolved">Resolved</option>
                  <option value="dismissed">Dismissed</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="t-note">Audit Note</label>
                <input
                  id="t-note"
                  className="input"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  placeholder="Optional analyst rationale..."
                />
              </div>
              <button type="submit" className="btn btn-primary" disabled={savingStatus}>
                {savingStatus ? "Updating..." : "Save Status"}
              </button>
            </form>
          </div>
        )}
      </div>

      <div className="card" style={{ marginTop: 16 }}>
        <h2 className="card-title">Related Security Logs ({related_logs.length})</h2>
        {related_logs.length === 0 ? (
          <div className="empty-state">No linked log records resolved.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Source</th>
                  <th>Event Type</th>
                  <th>Severity</th>
                  <th>Source IP</th>
                  <th>Message</th>
                </tr>
              </thead>
              <tbody>
                {related_logs.map((l) => (
                  <tr key={l.id}>
                    <td>{new Date(l.timestamp).toISOString().replace("T", " ").slice(0, 19)}</td>
                    <td>{l.source}</td>
                    <td>{l.event_type}</td>
                    <td><StatusBadge value={l.severity} /></td>
                    <td><code>{l.source_ip}</code></td>
                    <td>{l.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
