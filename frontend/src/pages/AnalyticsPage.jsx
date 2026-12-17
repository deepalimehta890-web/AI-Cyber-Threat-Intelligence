import { useCallback, useEffect, useState } from "react";
import PlotlyChart from "../components/PlotlyChart";
import { analyticsApi } from "../services/api";

export default function AnalyticsPage() {
  const [interval, setInterval] = useState("hour");
  const [startTime, setStartTime] = useState("");
  const [endTime, setEndTime] = useState("");
  const [overview, setOverview] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadAnalytics = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await analyticsApi.overview({
        interval,
        start_time: startTime ? new Date(startTime).toISOString() : undefined,
        end_time: endTime ? new Date(endTime).toISOString() : undefined,
      });
      setOverview(res);
    } catch (err) {
      setError(err.message || "Failed to load analytics.");
    } finally {
      setLoading(false);
    }
  }, [interval, startTime, endTime]);

  useEffect(() => {
    loadAnalytics();
  }, [loadAnalytics]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Data Intelligence &amp; Analytics</h1>
          <p>Pandas &amp; NumPy statistical aggregations rendered via Plotly from stored telemetry.</p>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="card" style={{ marginBottom: 16 }}>
        <div className="form-row">
          <div className="field">
            <label htmlFor="an-interval">Bucket Interval</label>
            <select id="an-interval" className="select" value={interval} onChange={(e) => setInterval(e.target.value)}>
              <option value="hour">Hourly</option>
              <option value="day">Daily</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="an-start">Start Time (Local)</label>
            <input id="an-start" type="datetime-local" className="input" value={startTime} onChange={(e) => setStartTime(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="an-end">End Time (Local)</label>
            <input id="an-end" type="datetime-local" className="input" value={endTime} onChange={(e) => setEndTime(e.target.value)} />
          </div>
          <button type="button" className="btn btn-primary" onClick={loadAnalytics} disabled={loading}>
            {loading ? "Computing..." : "Apply Filter"}
          </button>
        </div>
      </div>

      {loading && !overview ? (
        <div className="empty-state">Computing analytics...</div>
      ) : overview ? (
        <>
          <div className="grid grid-2" style={{ marginBottom: 16 }}>
            <div className="card"><PlotlyChart chart={overview.charts.event_trends} /></div>
            <div className="card"><PlotlyChart chart={overview.charts.threat_trends} /></div>
            <div className="card"><PlotlyChart chart={overview.charts.anomaly_trends} /></div>
            <div className="card"><PlotlyChart chart={overview.charts.severity_distribution} /></div>
            <div className="card"><PlotlyChart chart={overview.charts.event_categories} /></div>
            <div className="card"><PlotlyChart chart={overview.charts.http_status_distribution} /></div>
            <div className="card"><PlotlyChart chart={overview.charts.detection_methods} /></div>
            <div className="card"><PlotlyChart chart={overview.charts.top_suspicious_ips} /></div>
          </div>

          <div className="card">
            <h2 className="card-title">Top Suspicious Source IPs</h2>
            {overview.top_suspicious_ips.length === 0 ? (
              <div className="empty-state">No suspicious IP activity recorded in this time window.</div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Source IP</th>
                      <th>Total Events</th>
                      <th>High/Critical Events</th>
                      <th>Threats</th>
                      <th>Max Risk Score</th>
                    </tr>
                  </thead>
                  <tbody>
                    {overview.top_suspicious_ips.map((ip) => (
                      <tr key={ip.source_ip}>
                        <td><code>{ip.source_ip}</code></td>
                        <td>{ip.event_count}</td>
                        <td>{ip.high_or_critical_count}</td>
                        <td>{ip.threat_count}</td>
                        <td>{ip.max_risk_score}/100</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      ) : null}
    </div>
  );
}
