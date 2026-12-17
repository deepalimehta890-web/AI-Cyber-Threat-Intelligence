import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Download } from "lucide-react";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../hooks/useAuth";
import { agentsApi, incidentsApi } from "../services/api";

export default function IncidentDetailPage() {
  const { incidentId } = useParams();
  const { isAnalystOrAdmin } = useAuth();
  const navigate = useNavigate();

  const [incident, setIncident] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusVal, setStatusVal] = useState("open");
  const [ownerEmail, setOwnerEmail] = useState("");
  const [resolutionSummary, setResolutionSummary] = useState("");
  const [noteText, setNoteText] = useState("");
  const [saving, setSaving] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [investigating, setInvestigating] = useState(false);

  const loadIncident = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await incidentsApi.detail(incidentId);
      setIncident(data);
      setStatusVal(data.status);
      setOwnerEmail(data.owner_email || "");
      setResolutionSummary(data.resolution_summary || "");
    } catch (err) {
      setError(err.message || "Failed to load incident.");
    } finally {
      setLoading(false);
    }
  }, [incidentId]);

  useEffect(() => {
    loadIncident();
  }, [loadIncident]);

  const handleUpdate = async (e) => {
    e.preventDefault();
    setSaving(true);
    setError("");
    try {
      await incidentsApi.update(incidentId, {
        status: statusVal,
        owner_email: ownerEmail,
        resolution_summary: resolutionSummary,
      });
      await loadIncident();
    } catch (err) {
      setError(err.message || "Failed to update incident.");
    } finally {
      setSaving(false);
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!noteText.trim()) return;
    setSaving(true);
    setError("");
    try {
      await incidentsApi.addNote(incidentId, noteText.trim());
      setNoteText("");
      await loadIncident();
    } catch (err) {
      setError(err.message || "Failed to add note.");
    } finally {
      setSaving(false);
    }
  };

  const handleDownloadPdf = async () => {
    setDownloading(true);
    setError("");
    try {
      const blob = await incidentsApi.downloadPdf(incidentId);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `incident-${incidentId}.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err.message || "Failed to download PDF report.");
    } finally {
      setDownloading(false);
    }
  };

  const handleInvestigate = async () => {
    setInvestigating(true);
    setError("");
    try {
      const report = await agentsApi.investigate({
        target_type: "incident",
        target_id: incidentId,
      });
      navigate(`/investigations?id=${encodeURIComponent(report.investigation_id)}`);
    } catch (err) {
      setError(err.message || "Failed to launch AI investigation.");
    } finally {
      setInvestigating(false);
    }
  };

  if (loading) return <div className="empty-state">Loading incident...</div>;
  if (!incident) return <div className="alert alert-error">{error || "Incident not found."}</div>;

  return (
    <div>
      <div className="page-header">
        <div>
          <div style={{ fontSize: 12.5, marginBottom: 4 }}>
            <Link to="/incidents">&larr; Back to Incidents</Link>
          </div>
          <h1>{incident.title}</h1>
          <p>{incident.description}</p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          {isAnalystOrAdmin && (
            <button type="button" className="btn btn-secondary" onClick={handleInvestigate} disabled={investigating}>
              {investigating ? "Investigating..." : "Run AI Investigation"}
            </button>
          )}
          <button type="button" className="btn btn-primary" onClick={handleDownloadPdf} disabled={downloading}>
            <Download size={15} />
            {downloading ? "Generating PDF..." : "Download PDF Report"}
          </button>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="grid grid-4" style={{ marginBottom: 16 }}>
        <div className="kpi-card">
          <div className="kpi-label">Status</div>
          <div style={{ marginTop: 8 }}><StatusBadge value={incident.status} /></div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Severity / Priority</div>
          <div style={{ marginTop: 8, display: "flex", gap: 6 }}>
            <StatusBadge value={incident.severity} />
            <StatusBadge value={incident.priority} />
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Owner</div>
          <div style={{ marginTop: 8, fontSize: 14 }}>{incident.owner_email || "Unassigned"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Linked Evidence</div>
          <div style={{ marginTop: 8, fontSize: 13.5 }}>
            {incident.related_threat_ids.length} threat(s), {incident.related_log_ids.length} log(s)
          </div>
        </div>
      </div>

      {isAnalystOrAdmin && (
        <div className="grid grid-2" style={{ marginBottom: 16 }}>
          <div className="card">
            <h2 className="card-title">Update Incident</h2>
            <form className="form-grid" onSubmit={handleUpdate}>
              <div className="field">
                <label htmlFor="u-status">Status</label>
                <select id="u-status" className="select" value={statusVal} onChange={(e) => setStatusVal(e.target.value)}>
                  <option value="open">Open</option>
                  <option value="in_progress">In Progress</option>
                  <option value="contained">Contained</option>
                  <option value="resolved">Resolved</option>
                  <option value="closed">Closed</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="u-owner">Owner Email</label>
                <input id="u-owner" className="input" value={ownerEmail} onChange={(e) => setOwnerEmail(e.target.value)} placeholder="owner@organization.com" />
              </div>
              <div className="field">
                <label htmlFor="u-res">Resolution Summary</label>
                <textarea id="u-res" className="textarea" rows={2} value={resolutionSummary} onChange={(e) => setResolutionSummary(e.target.value)} />
              </div>
              <button type="submit" className="btn btn-primary" disabled={saving}>Save Changes</button>
            </form>
          </div>

          <div className="card">
            <h2 className="card-title">Add Analyst Note</h2>
            <form className="form-grid" onSubmit={handleAddNote}>
              <div className="field">
                <label htmlFor="n-text">Note Content</label>
                <textarea id="n-text" className="textarea" rows={5} required value={noteText} onChange={(e) => setNoteText(e.target.value)} placeholder="Document triage findings or containment actions..." />
              </div>
              <button type="submit" className="btn btn-secondary" disabled={saving}>Append Note</button>
            </form>
          </div>
        </div>
      )}

      <div className="grid grid-2">
        <div className="card">
          <h2 className="card-title">Analyst Notes ({incident.notes.length})</h2>
          {incident.notes.length === 0 ? (
            <div className="empty-state">No analyst notes yet.</div>
          ) : (
            <ul>
              {incident.notes.map((n) => (
                <li key={n.id} style={{ marginBottom: 10, fontSize: 13.5 }}>
                  <strong>{n.author}</strong> ({new Date(n.created_at).toLocaleString()}):<br />
                  {n.content}
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="card">
          <h2 className="card-title">Timeline &amp; Audit History</h2>
          <ul>
            {incident.timeline.map((entry, idx) => (
              <li key={idx} style={{ marginBottom: 8, fontSize: 13 }}>
                [{new Date(entry.timestamp).toLocaleString()}] <strong>{entry.actor}</strong>: {entry.summary}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
