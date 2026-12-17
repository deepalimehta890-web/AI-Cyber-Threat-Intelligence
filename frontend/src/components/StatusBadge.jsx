const BADGE_MAP = {
  critical: "badge-critical",
  p1: "badge-critical",
  high: "badge-high",
  p2: "badge-high",
  medium: "badge-medium",
  p3: "badge-medium",
  open: "badge-high",
  investigating: "badge-medium",
  in_progress: "badge-medium",
  contained: "badge-low",
  low: "badge-low",
  p4: "badge-low",
  resolved: "badge-success",
  closed: "badge-success",
  stored: "badge-success",
  partial: "badge-medium",
  invalid: "badge-critical",
  dismissed: "badge-neutral",
  info: "badge-info",
};

export default function StatusBadge({ value }) {
  const key = String(value || "info").toLowerCase();
  const cls = BADGE_MAP[key] || "badge-neutral";
  return <span className={`badge ${cls}`}>{String(value || "N/A").replace(/_/g, " ")}</span>;
}
