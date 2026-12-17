import { useState } from "react";
import { UploadCloud } from "lucide-react";
import StatusBadge from "../components/StatusBadge";
import { logsApi } from "../services/api";

export default function LogUploadPage() {
  const [file, setFile] = useState(null);
  const [fileFormat, setFileFormat] = useState("");
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (!file) {
      setError("Please select a CSV or JSON log file first.");
      return;
    }
    setError("");
    setResult(null);
    setUploading(true);
    try {
      const response = await logsApi.upload(file, fileFormat || undefined);
      setResult(response);
    } catch (err) {
      if (err.data && err.data.status === "invalid") {
        setResult(err.data);
      } else {
        setError(err.message || "Log upload failed.");
      }
    } finally {
      setUploading(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Security Log Upload</h1>
          <p>Upload CSV or JSON security logs (max 10 MB, max 1,000 records per file).</p>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="card">
        <form className="form-grid" onSubmit={handleSubmit}>
          <div className="form-row">
            <div className="field" style={{ flex: 2 }}>
              <label htmlFor="log-file">Security Log File (.csv or .json)</label>
              <input
                id="log-file"
                type="file"
                accept=".csv,.json"
                className="input"
                onChange={(e) => setFile(e.target.files?.[0] || null)}
              />
            </div>

            <div className="field" style={{ width: 180 }}>
              <label htmlFor="log-format">Format Override (Optional)</label>
              <select
                id="log-format"
                className="select"
                value={fileFormat}
                onChange={(e) => setFileFormat(e.target.value)}
              >
                <option value="">Auto-detect from extension</option>
                <option value="csv">CSV</option>
                <option value="json">JSON</option>
              </select>
            </div>
          </div>

          <div>
            <button type="submit" className="btn btn-primary" disabled={uploading}>
              <UploadCloud size={16} />
              {uploading ? "Processing & Storing..." : "Upload & Ingest Logs"}
            </button>
          </div>
        </form>
      </div>

      {result && (
        <div className="card">
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 12 }}>
            <h2 className="card-title" style={{ margin: 0 }}>Ingestion Result</h2>
            <StatusBadge value={result.status} />
          </div>

          <div className="grid grid-4" style={{ marginBottom: 14 }}>
            <div className="kpi-card">
              <div className="kpi-label">Format</div>
              <div className="kpi-value" style={{ fontSize: 20 }}>{String(result.file_format).toUpperCase()}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Received</div>
              <div className="kpi-value" style={{ fontSize: 20 }}>{result.records_received}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Valid / Stored</div>
              <div className="kpi-value" style={{ fontSize: 20 }}>{result.records_stored}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Invalid Records</div>
              <div className="kpi-value" style={{ fontSize: 20 }}>{result.invalid_records}</div>
            </div>
          </div>

          {result.errors && result.errors.length > 0 && (
            <div>
              <h3 style={{ fontSize: 14, marginBottom: 8 }}>Validation Errors</h3>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Record Index</th>
                      <th>Field</th>
                      <th>Type</th>
                      <th>Message</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.errors.map((errItem, idx) => (
                      <tr key={`${errItem.index}-${errItem.field}-${idx}`}>
                        <td>{errItem.index}</td>
                        <td><code>{errItem.field}</code></td>
                        <td>{errItem.error_type}</td>
                        <td>{errItem.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
