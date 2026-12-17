import { useEffect, useRef } from "react";
import Plotly from "plotly.js-dist-min";

export default function PlotlyChart({ chart, height = 310 }) {
  const containerRef = useRef(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || !chart) return;

    const layout = {
      autosize: true,
      height,
      margin: { t: 42, r: 18, b: 48, l: 48 },
      paper_bgcolor: "#ffffff",
      plot_bgcolor: "#ffffff",
      font: { family: "Inter, system-ui, sans-serif", size: 12, color: "#0f172a" },
      ...(chart.layout || {}),
    };

    Plotly.react(el, chart.data || [], layout, {
      responsive: true,
      displayModeBar: false,
    });

    return () => {
      Plotly.purge(el);
    };
  }, [chart, height]);

  return <div ref={containerRef} style={{ width: "100%", minHeight: `${height}px` }} />;
}
