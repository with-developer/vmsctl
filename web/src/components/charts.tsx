import { useEffect, useId, useRef, useState } from "react";
import { type Translate, useI18n } from "../lib/i18n";
import { percent, shortDate } from "../lib/format";

/** One point of a trend: when, the pass rate (null: nothing was decided), what to say about it, and what moved it (marked under the line). */
export interface ChartPoint {
  at: string;
  score: number | null;
  detail: string;
  worse?: number;
  fixed?: number;
}

const H = 220;
const PAD = { l: 44, r: 16, t: 14, b: 28 };
const MARKS = 22; // the strip under the plot for the marks of the days that changed

/**
 * The path of a line over points where some have no value: a gap ends one segment and starts the next, so a day with
 * no hosts is a break in the line, not a drop to zero.
 */
export function segments(scores: (number | null)[], x: (i: number) => number, y: (v: number) => number): string[] {
  const out: string[] = [];
  let cur = "";
  scores.forEach((v, i) => {
    if (v === null) {
      if (cur) out.push(cur);
      cur = "";
      return;
    }
    cur += `${cur ? "L" : "M"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`;
  });
  if (cur) out.push(cur);
  return out;
}

/**
 * The vertical axis: the data with some room, on round values (ticks every 5, 10 or 25 points), and at least three
 * steps tall, so a change of a few points does not look like a collapse and a flat line does not look like a cliff.
 */
export function yAxis(scores: (number | null)[]): { lo: number; hi: number; step: number } {
  const vals = scores.filter((v): v is number => v !== null);
  if (vals.length === 0) return { lo: 0, hi: 1, step: 0.25 };
  const rawLo = Math.min(...vals) - 0.03;
  const rawHi = Math.max(...vals) + 0.03;
  const span = rawHi - rawLo;
  const step = span <= 0.25 ? 0.05 : span <= 0.6 ? 0.1 : 0.25;
  // work in whole steps: no floating point drift in the ticks
  let lo = Math.max(0, Math.floor(rawLo / step + 1e-9));
  let hi = Math.min(Math.round(1 / step), Math.ceil(rawHi / step - 1e-9));
  while (hi - lo < 3) {
    if (lo > 0) lo--;
    if (hi - lo < 3 && hi < Math.round(1 / step)) hi++;
  }
  return { lo: lo * step, hi: hi * step, step };
}

/** The area under a run of points, closed down to the axis. */
function area(line: string, baseline: number): string {
  const nums = line.match(/-?\d+(\.\d+)?/g)?.map(Number) ?? [];
  if (nums.length < 4) return "";
  const firstX = nums[0];
  const lastX = nums[nums.length - 2];
  return `${line} L${lastX} ${baseline} L${firstX} ${baseline} Z`;
}

/** The line of a pass rate with the area under it, which fades out toward the axis. */
function Run({ line, baseline, fade }: { line: string; baseline: number; fade: string }) {
  return (
    <g>
      <path fill={`url(#${fade})`} d={area(line, baseline)} />
      <path className="trend-line" d={line} />
    </g>
  );
}

function Fade({ id }: { id: string }) {
  return (
    <defs>
      <linearGradient id={id} x1="0" x2="0" y1="0" y2="1">
        <stop className="trend-fade" offset="0" stopOpacity="0.18" />
        <stop className="trend-fade" offset="1" stopOpacity="0" />
      </linearGradient>
    </defs>
  );
}

/**
 * What the chart says in a sentence, for a screen reader: its period, and the first and the last pass rate in it (the table under
 * it has every value). Just the label when nothing was decided.
 */
export function trendSummary(points: Pick<ChartPoint, "at" | "score">[], label: string, date: (iso: string) => string, t: Translate): string {
  const scored = points.filter((p) => p.score !== null);
  if (points.length === 0 || scored.length === 0) return label;
  return t("trend.summary", {
    label,
    from: date(points[0].at),
    to: date(points[points.length - 1].at),
    first: percent(scored[0].score ?? 0),
    last: percent(scored[scored.length - 1].score ?? 0),
  });
}

/** The pass rate over time, with a guide and a tooltip under the pointer; its values in a table for a screen reader. */
export function TrendChart({ points, label }: { points: ChartPoint[]; label: string }) {
  const { lang, t } = useI18n();
  const marked = points.some((p) => (p.worse ?? 0) > 0 || (p.fixed ?? 0) > 0);
  const strip = marked ? MARKS : 0;
  const fade = useId();
  const [hover, setHover] = useState<number | null>(null);
  const box = useRef<SVGSVGElement>(null);
  // Drawn at the width it has, not scaled to it: the text keeps its size and the line its weight in any window.
  const frame = useRef<HTMLDivElement>(null);
  const [W, setW] = useState(800);
  useEffect(() => {
    if (!frame.current) return;
    const watch = new ResizeObserver(([e]) => setW(Math.max(240, Math.round(e.contentRect.width))));
    watch.observe(frame.current);
    return () => watch.disconnect();
  }, []);
  const n = points.length;
  const x = (i: number) => PAD.l + (n <= 1 ? 0.5 : i / (n - 1)) * (W - PAD.l - PAD.r);
  const scores = points.map((p) => p.score);
  const { lo, hi, step } = yAxis(scores);
  const y = (v: number) => PAD.t + (1 - (v - lo) / (hi - lo)) * (H - PAD.t - PAD.b - strip);
  const lines = segments(scores, x, y);
  const baseline = H - PAD.b - strip;
  const date = (iso: string) => shortDate(iso, lang);
  const ticks = Array.from({ length: Math.round((hi - lo) / step) + 1 }, (_, k) => lo + k * step);
  const labelAt = n <= 1 ? [0] : n === 2 ? [0, 1] : [0, Math.floor((n - 1) / 2), n - 1];
  const summary = trendSummary(points, label, date, t);

  const move = (e: React.MouseEvent<SVGSVGElement>) => {
    const r = box.current?.getBoundingClientRect();
    if (!r || r.width === 0 || n === 0) return;
    const px = ((e.clientX - r.left) / r.width) * W;
    const i = Math.round(((px - PAD.l) / (W - PAD.l - PAD.r)) * (n - 1));
    setHover(Math.max(0, Math.min(n - 1, i)));
  };
  const h = hover === null ? null : points[hover];
  const tipLeft = hover === null ? 0 : (x(hover) / W) * 100;

  return (
    <div className="trend" ref={frame}>
      <svg ref={box} className="trend-svg" width={W} height={H} viewBox={`0 0 ${W} ${H}`} role="img" aria-label={summary} onMouseMove={move} onMouseLeave={() => setHover(null)}>
        {ticks.map((t) => (
          <g key={t}>
            <line className="trend-grid" x1={PAD.l} x2={W - PAD.r} y1={y(t)} y2={y(t)} />
            <text className="trend-axis" x={PAD.l - 8} y={y(t) + 4} textAnchor="end">
              {Math.round(t * 100)}%
            </text>
          </g>
        ))}
        {labelAt.map((i) => (
          <text key={i} className="trend-axis" x={x(i)} y={H - 8} textAnchor={i === 0 ? "start" : i === n - 1 ? "end" : "middle"}>
            {date(points[i].at)}
          </text>
        ))}
        <Fade id={fade} />
        {lines.map((l, k) => (
          <Run key={k} line={l} baseline={baseline} fade={fade} />
        ))}
        {/* a run of one point shows as a dot */}
        {scores.map((v, i) =>
          v !== null && scores[i - 1] == null && scores[i + 1] == null ? <circle key={i} className="trend-dot" cx={x(i)} cy={y(v)} r="3.5" /> : null,
        )}
        {/* what moved the line: a red mark under a day when controls got worse, a green one when some were fixed */}
        {points.map((p, i) => (
          <g key={`m${i}`}>
            {(p.worse ?? 0) > 0 && <path className="trend-mark-worse" d={`M${x(i) - 4} ${baseline + 4}h8l-4 6z`} />}
            {(p.fixed ?? 0) > 0 && <path className="trend-mark-fixed" d={`M${x(i) - 4} ${baseline + 19}h8l-4 -6z`} />}
          </g>
        ))}
        {hover !== null && h && (
          <g>
            <line className="trend-guide" x1={x(hover)} x2={x(hover)} y1={PAD.t} y2={baseline} />
            {h.score !== null && <circle className="trend-dot" cx={x(hover)} cy={y(h.score)} r="4.5" />}
          </g>
        )}
      </svg>
      {h && (
        <div className="trend-tip" style={{ left: `${Math.min(86, Math.max(14, tipLeft))}%` }} role="status">
          <strong>{h.score === null ? "–" : percent(h.score)}</strong> <span className="muted">{date(h.at)}</span>
          <div className="muted small">{h.detail}</div>
          {((h.worse ?? 0) > 0 || (h.fixed ?? 0) > 0) && <div className="muted small">{t("trend.changes", { worse: h.worse ?? 0, fixed: h.fixed ?? 0 })}</div>}
        </div>
      )}
      {/* the values under the line, for a screen reader (the chart shows them only to a pointer); the table in a hidden box, as a
          table is as wide as its text whatever its own width, and would widen the page */}
      <div className="sr-only">
        <table>
          <caption>{label}</caption>
          <thead>
            <tr>
              <th scope="col">{t("trend.colDate")}</th>
              <th scope="col">{t("trend.colRate")}</th>
              <th scope="col">{t("trend.colDetail")}</th>
              {marked && <th scope="col">{t("trend.colChanges")}</th>}
            </tr>
          </thead>
          <tbody>
            {points.map((p, i) => (
              <tr key={i}>
                <th scope="row">{date(p.at)}</th>
                <td>{p.score === null ? "–" : percent(p.score)}</td>
                <td>{p.detail}</td>
                {marked && <td>{(p.worse ?? 0) > 0 || (p.fixed ?? 0) > 0 ? t("trend.changes", { worse: p.worse ?? 0, fixed: p.fixed ?? 0 }) : ""}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {marked && (
        <p className="trend-legend muted small" aria-hidden="true">
          <svg width="10" height="8" aria-hidden="true"><path className="trend-mark-worse" d="M1 1h8l-4 6z" /></svg> {t("trend.legendWorse")}{" "}
          <svg width="10" height="8" aria-hidden="true"><path className="trend-mark-fixed" d="M1 7h8l-4 -6z" /></svg> {t("trend.legendFixed")}
        </p>
      )}
    </div>
  );
}

/** The pass rate over time as a line alone, as wide as its place; what stands beside it says the values and what it is of. */
export function Spark({ scores }: { scores: (number | null)[] }) {
  const fade = useId();
  const w = 300;
  const h = 64;
  const { lo, hi } = yAxis(scores);
  const lines = segments(scores, (i) => (i * w) / Math.max(1, scores.length - 1), (v) => h - ((v - lo) / (hi - lo)) * h);
  return (
    <svg className="spark" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" aria-hidden="true">
      <Fade id={fade} />
      {lines.map((l, k) => (
        <Run key={k} line={l} baseline={h} fade={fade} />
      ))}
    </svg>
  );
}

/** A host's pass rate over its latest scans, small enough for a table row. One that did not move is quiet. */
export function MiniSpark({ values }: { values: number[] }) {
  if (values.length < 2) return null;
  const flat = values.every((v) => percent(v) === percent(values[0]));
  const w = 76;
  const h = 22;
  // At least ten points of pass rate fill the height: a few points of change must not look like a collapse.
  const mid = (Math.min(...values) + Math.max(...values)) / 2;
  const span = Math.max(Math.max(...values) - Math.min(...values), 0.1);
  const lo = mid - span / 2;
  const x = (i: number) => 2 + (i / (values.length - 1)) * (w - 4);
  const y = (v: number) => h - 3 - ((v - lo) / span) * (h - 6);
  const d = values.map((v, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join(" ");
  return (
    <svg className={`mini${flat ? " flat" : ""}`} width={w} height={h} viewBox={`0 0 ${w} ${h}`} role="img" aria-label={values.map(percent).join(" → ")}>
      <path d={d} />
      {!flat && <circle cx={x(values.length - 1)} cy={y(values[values.length - 1])} r="2.2" />}
    </svg>
  );
}
