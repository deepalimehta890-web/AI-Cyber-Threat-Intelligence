import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Plus } from "lucide-react";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../hooks/useAuth";
import { incidentsApi } from "../services/api";

export default function IncidentsPage() {
  const { isAnalystOrAdmin } = useAuth();
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(0);
  const [statusFilter, setStatusFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState("medium");
  const [priority, setPriority] = useState("p3");
  const [creating, setCreating] = useState(false);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await incidentsApi.list({ page, page_size: 15, status: statusFilter });
      setItems(res.items || []);
      setTotal(res.total || 0);
      setTotalPages(res.total_pages || 0);
    } catch (err) {
      setError(err.message || "Failed to load incidents.");
    } finally {
      setLoading(false);
    }
  }, [page, statusFilter]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  const handleCreate = async (e) => {
    e.preventDefault();
    setCreating(true);
    setError("");
    try {
      await incidentsApi.create({
        title: title.trim(),
        description: description.trim(),
        severity,
        priority,
      });
      setTitle("");
      setDescription("");
      await loadIncidents();
    } catch (err) {
      setError(err.message || "Failed to create incident.");
    } finally {
      setCreating(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Incident Management</h1>
          <p>Track security incidents, analyst notes, timelines, audit logs, and PDF reports.</p>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      {isAnalystOrAdmin && (
        <div className="card" style={{ marginBottom: 16 }}>
          <h2 className="card-title"><Plus size={15} /> Create Manual Incident</h2>
          <form className="form-grid" onSubmit={handleCreate}>
            <div className="form-row">
              <div className="field" style={{ flex: 2 }}>
                <label htmlFor="inc-title">Title</label>
                <input id="inc-title" className="input" required minLength={3} value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Incident title..." />
              </div>
              <div className="field">
                <label htmlFor="inc-sev">Severity</label>
                <select id="inc-sev" className="select" value={severity} onChange={(e) => setSeverity(e.target.value)}>
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="inc-pri">Priority</label>
                <select id="inc-pri" className="select" value={priority} onChange={(e) => setPriority(e.target.value)}>
                  <option value="p1">P1</option>
                  <option value="p2">P2</option>
                  <option value="p3">P3</option>
                  <option value="p4">P4</option>
                </select>
              </div>
            </div>
            <div className="field">
              <label htmlFor="inc-desc">Description</label>
              <textarea id="inc-desc" className="textarea" rows={2} required minLength={5} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Describe the security incident..." />
            </div>
            <div>
              <button type="submit" className="btn btn-primary" disabled={creating}>
                {creating ? "Creating..." : "Create Incident"}
              </button>
            </div>
          </form>
        </div>
      )}

      <div className="card">
        <div className="form-row" style={{ marginBottom: 14 }}>
          <div className="field">
            <label htmlFor="inc-filter-status">Filter Status</label>
            <select
              id="inc-filter-status"
              className="select"
              value={statusFilter}
              onChange={(e) => {
                setPage(1);
                setStatusFilter(e.target.value);
              }}
            >
              <option value="">All statuses</option>
              <option value="open">Open</option>
              <option value="in_progress">In Progress</option>
              <option value="contained">Contained</option>
              <option value="resolved">Resolved</option>
              <option value="closed">Closed</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="empty-state">Loading incidents...</div>
        ) : items.length === 0 ? (
          <div className="empty-state">No incidents found.</div>
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Title</th>
                    <th>Severity</th>
                    <th>Priority</th>
                    <th>Status</th>
                    <th>Owner</th>
                    <th>Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((inc) => (
                    <tr key={inc.id}>
                      <td><Link to={`/incidents/${inc.id}`}>{inc.title}</Link></td>
                      <td><StatusBadge value={inc.severity} /></td>
                      <td><StatusBadge value={inc.priority} /></td>
                      <td><StatusBadge value={inc.status} /></td>
                      <td>{inc.owner_email || "Unassigned"}</td>
                      <td>{new Date(inc.updated_at).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pagination">
              <span>Total: {total} incident(s)</span>
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <button type="button" className="btn btn-secondary btn-sm" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>Previous</button>
                <span>Page {page} of {Math.max(1, totalPages)}</span>
                <button type="button" className="btn btn-secondary btn-sm" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>Next</button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
