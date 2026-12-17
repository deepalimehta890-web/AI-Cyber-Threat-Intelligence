import { useCallback, useEffect, useState } from "react";
import StatusBadge from "../components/StatusBadge";
import { assistantApi, logsApi } from "../services/api";
import { useAuth } from "../hooks/useAuth";

export default function LogExplorerPage() {
  const { isAnalystOrAdmin } = useAuth();
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(0);
  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState("");
  const [sourceIp, setSourceIp] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selectedIds, setSelectedIds] = useState([]);
  const [aiAnalysis, setAiAnalysis] = useState("");
  const [analyzing, setAnalyzing] = useState(false);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await logsApi.list({
        page,
        page_size: 20,
        severity,
        source_ip: sourceIp,
        search,
      });
      setItems(data.items || []);
      setTotal(data.total || 0);
      setTotalPages(data.total_pages || 0);
    } catch (err) {
      setError(err.message || "Failed to load security logs.");
    } finally {
      setLoading(false);
    }
  }, [page, severity, sourceIp, search]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  const toggleSelection = (id) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleExplainSelected = async () => {
    if (selectedIds.length === 0) return;
    setAnalyzing(true);
    setError("");
    setAiAnalysis("");
    try {
      const res = await assistantApi.explainLogs({ log_ids: selectedIds.slice(0, 20) });
      setAiAnalysis(res.answer);
    } catch (err) {
      setError(err.message || "Unable to explain selected logs.");
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Security Log Explorer</h1>
          <p>Search, filter, and inspect normalized security events stored in MongoDB.</p>
        </div>
        {isAnalystOrAdmin && (
          <button
            type="button"
            className="btn btn-primary"
            disabled={selectedIds.length === 0 || analyzing}
            onClick={handleExplainSelected}
          >
            {analyzing
              ? "Analyzing with Claude..."
              : `Explain Selected (${selectedIds.length})`}
          </button>
        )}
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {aiAnalysis && (
        <div className="card" style={{ marginBottom: 16 }}>
          <h2 className="card-title">Claude AI Log Analysis</h2>
          <div style={{ whiteSpace: "pre-wrap", fontSize: 13.5, lineHeight: 1.55 }}>{aiAnalysis}</div>
        </div>
      )}

      <div className="card">
        <div className="form-row" style={{ marginBottom: 14 }}>
          <div className="field">
            <label htmlFor="filter-sev">Severity</label>
            <select
              id="filter-sev"
              className="select"
              value={severity}
              onChange={(e) => {
                setPage(1);
                setSeverity(e.target.value);
              }}
            >
              <option value="">All severities</option>
              <option value="info">Info</option>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="filter-ip">Source IP</label>
            <input
              id="filter-ip"
              className="input"
              value={sourceIp}
              onChange={(e) => {
                setPage(1);
                setSourceIp(e.target.value);
              }}
              placeholder="e.g. 203.0.113.10"
            />
          </div>
          <div className="field" style={{ flex: 1 }}>
            <label htmlFor="filter-search">Search</label>
            <input
              id="filter-search"
              className="input"
              value={search}
              onChange={(e) => {
                setPage(1);
                setSearch(e.target.value);
              }}
              placeholder="Search message, user, source, event_type..."
            />
          </div>
        </div>

        {loading ? (
          <div className="empty-state">Loading security logs...</div>
        ) : items.length === 0 ? (
          <div className="empty-state">No security logs matched the current filters.</div>
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    {isAnalystOrAdmin && <th style={{ width: 34 }}>Sel</th>}
                    <th>Timestamp (UTC)</th>
                    <th>Source</th>
                    <th>Event Type</th>
                    <th>Severity</th>
                    <th>Source IP</th>
                    <th>User</th>
                    <th>Message</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((log) => (
                    <tr key={log.id}>
                      {isAnalystOrAdmin && (
                        <td>
                          <input
                            type="checkbox"
                            checked={selectedIds.includes(log.id)}
                            onChange={() => toggleSelection(log.id)}
                          />
                        </td>
                      )}
                      <td>{new Date(log.timestamp).toISOString().replace("T", " ").slice(0, 19)}</td>
                      <td>{log.source}</td>
                      <td>{log.event_type}</td>
                      <td><StatusBadge value={log.severity} /></td>
                      <td><code>{log.source_ip}</code></td>
                      <td>{log.username || "—"}</td>
                      <td>{log.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pagination">
              <span>Total: {total} record(s)</span>
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => p - 1)}
                >
                  Previous
                </button>
                <span>Page {page} of {Math.max(1, totalPages)}</span>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => p + 1)}
                >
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
