import { JsonView } from "./components";

function object(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
}
function numericArray(value: unknown): value is number[] {
  return Array.isArray(value) && value.every(v => typeof v === "number" && Number.isFinite(v));
}

export function ModelMetrics({ metrics }: { metrics: Record<string, unknown> }) {
  const matrix = metrics.confusion_matrix;
  const labels = Array.isArray(metrics.labels) && metrics.labels.every(v => typeof v === "string") ? metrics.labels : ["benign", "attack"];
  const binary = object(metrics.binary) ?? metrics;
  const curve = object(binary.pr_curve);
  const precision = curve?.precision;
  const recall = curve?.recall;
  const points = numericArray(precision) && numericArray(recall) && precision.length === recall.length
    ? precision.map((p, i) => `${35 + recall[i] * 280},${195 - p * 160}`).join(" ") : null;
  const table = Array.isArray(matrix) && matrix.every(numericArray) ? matrix : null;
  return <div className="measured-metrics">
    {table && <><h3>Confusion matrix</h3><p>Rows: actual · columns: predicted</p><div className="table-scroll"><table><thead><tr><th>Class</th>{labels.map(label => <th key={label}>{label}</th>)}</tr></thead><tbody>
      {table.map((row, i) => <tr key={i}><th>{labels[i] ?? i}</th>{row.map((count, j) => <td key={j}>{count}</td>)}</tr>)}
    </tbody></table></div></>}
    {points && <><h3>Precision–recall curve</h3><svg viewBox="0 0 340 235" role="img" aria-label="Measured test precision recall curve">
      <path d="M35 30 V195 H315" fill="none" stroke="#66735B" /><polyline points={points} fill="none" stroke="#C85C43" strokeWidth="2" />
      <text x="140" y="225" fontSize="11">Recall (0–1)</text><text x="2" y="18" fontSize="11">Precision</text>
    </svg></>}
    <p>Drift: not measured. No comparable live feature-distribution baseline is configured.</p>
    <details><summary>Full measured metrics and thresholds</summary><JsonView value={metrics} /></details>
  </div>;
}
