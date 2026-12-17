import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Bot } from "lucide-react";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../hooks/useAuth";
import { agentsApi } from "../services/api";

export default function InvestigationsPage() {
  const { isAnalystOrAdmin } = useAuth();
  const [searchParams] = useSearchParams();
  const initialId = searchParams.get("id");

  const [history, setHistory] = useState([]);
  const [selected, setSelected] = useState(null);
  const [targetType, setTargetType] = useState("threat");
  const [targetId, setTargetId] = useState("");
  const [instructions, setInstructions] = useState("");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");

  const loadHistory = useCallback(async () => {
    try {
      const items = await agentsApi.list();
      setHistory(items || []);
      if (initialId) {
        const match = (items || []).find((i) => i.investigation_id === initialId);
        if (match) setSelected(match);
      } else if (items && items.length > 0 && !selected) {
        setSelected(items[0]);
      }
    } catch (err) {
      setError(err.message || "Failed to load investigation history.");
    }
  }, [initialId, selected]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleInvestigate = async (e) => {
    e.preventDefault();
    if (!targetId.trim()) return;
    setRunning(true);
    setError("");
    try {
      const report = await agentsApi.investigate({
        target_type: targetType,
        target_id: targetId.trim(),
        analyst_instructions: instructions.trim() || undefined,
      });
      setSelected(report);
      await loadHistory();
    } catch (err) {
      setError(err.message || "AI investigation failed.");
    } finally {
      setRunning(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>AI Investigation Agent</h1>
          <p>LangChain + Claude read-only evidence gathering, correlation, and human-approved remediation plans.</p>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      {isAnalystOrAdmin && (
        <div className="card" style={{ marginBottom: 16 }}>
          <h2 className="card-title"><Bot size={15} /> Launch Controlled Investigation</h2>
          <form className="form-row" onSubmit={handleInvestigate}>
            <div className="field">
              <label htmlFor="inv-type">Target Type</label>
              <select id="inv-type" className="select" value={targetType} onChange={(e) => setTargetType(e.target.value)}>
                <option value="threat">Threat Event</option>
                <option value="incident">Incident</option>
              </select>
            </div>
            <div className="field" style={{ flex: 1 }}>
              <label htmlFor="inv-id">Target ID (MongoDB ObjectId)</label>
              <input id="inv-id" className="input" required value={targetId} onChange={(e) => setTargetId(e.target.value)} placeholder="Paste Threat or Incident ID..." />
            </div>
            <div className="field" style={{ flex: 1 }}>
              <label htmlFor="inv-notes">Analyst Instructions (Optional)</label>
              <input id="inv-notes" className="input" value={instructions} onChange={(e) => setInstructions(e.target.value)} placeholder="Focus on lateral movement or auth anomalies..." />
            </div>
            <button type="submit" className="btn btn-primary" disabled={running}>
              {running ? "Investigating..." : "Run Investigation"}
            </button>
          </form>
        </div>
      )}

      <div className="grid" style={{ gridTemplateColumns: "300px 1fr", gap: 16 }}>
        <div className="card">
          <h2 className="card-title">Investigation History</h2>
          {history.length === 0 ? (
            <div className="empty-state">No investigations recorded yet.</div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {history.map((item) => (
                <button
                  key={item.investigation_id}
                  type="button"
                  className={`btn ${selected?.investigation_id === item.investigation_id ? "btn-primary" : "btn-secondary"} btn-sm`}
                  style={{ justifyContent: "space-between" }}
                  onClick={() => setSelected(item)}
                >
                  <span>{item.target_type}: {item.target_id.slice(-6)}</span>
                  <span>{new Date(item.created_at).toLocaleDateString()}</span>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          {!selected ? (
            <div className="empty-state">Select or launch an investigation to inspect findings.</div>
          ) : (
            <div>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
                <h2 className="card-title" style={{ margin: 0 }}>Investigation Report</h2>
                <StatusBadge value="human approval required" />
              </div>
              <p style={{ fontSize: 13.5, lineHeight: 1.55 }}>{selected.summary}</p>

              <h3 style={{ fontSize: 14 }}>Observed Evidence</h3>
              <ul>{(selected.observed_evidence || []).map((e, i) => <li key={i} style={{ fontSize: 13 }}>{e}</li>)}</ul>

              <h3 style={{ fontSize: 14 }}>AI Hypotheses</h3>
              <ul>{(selected.ai_hypotheses || []).map((h, i) => <li key={i} style={{ fontSize: 13 }}>{h}</li>)}</ul>

              <h3 style={{ fontSize: 14 }}>Correlated Activity</h3>
              <ul>{(selected.correlated_activity || []).map((c, i) => <li key={i} style={{ fontSize: 13 }}>{c}</li>)}</ul>

              <h3 style={{ fontSize: 14 }}>Recommended Defensive Next Steps (Human Approval Mandatory)</h3>
              <ul>
                {(selected.recommended_actions || []).map((act, i) => (
                  <li key={i} style={{ fontSize: 13, marginBottom: 6 }}>
                    <StatusBadge value={act.priority} /> <strong>{act.action}</strong> — {act.rationale}
                  </li>
                ))}
              </ul>

              <div style={{ fontSize: 12.5, color: "#475569", marginTop: 12 }}>
                Supporting Threats: {selected.supporting_threat_ids.length} | Supporting Logs: {selected.supporting_log_ids.length} | Tools Executed: {selected.tool_trace.length}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
