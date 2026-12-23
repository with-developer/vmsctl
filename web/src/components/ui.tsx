import { Fragment, type ReactNode } from "react";
import { useI18n } from "../lib/i18n";
import { IconDownload, IconKey, IconSearch } from "./icons";
import { percent, total } from "../lib/format";
import { STATUSES, type Counts, type HostSummary, type Status } from "../lib/types";
import { MiniSpark } from "./charts";
import type { Async } from "../lib/hooks";
import { ApiError, problemText } from "../lib/api";
import { useProfile } from "../lib/profile";

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="pagehead">
      <div>
        <h1>{title}</h1>
        {subtitle && <p className="muted">{subtitle}</p>}
      </div>
      {actions && <div className="pagehead-actions">{actions}</div>}
    </div>
  );
}

/** The sign of each status on a grid of 10: with the colour and the name, the third way to tell a status. N/A is an empty square. */
const SIGNS: Record<Status, string> = {
  FAIL: "M2 2l6 6M8 2l-6 6",
  ERROR: "M5 1.5v4.2M5 8.4v.1",
  MANUAL: "M3.2 3.4a1.8 1.8 0 1 1 2.6 1.6c-.6.3-.8.6-.8 1.1M5 8.4v.1",
  WAIVED: "M2 5h6",
  PASS: "M1.8 5.3l2.2 2.2 4.2-5",
  NOT_APPLICABLE: "",
};

/** The square with the sign, for the eyes only: what stands next to it says the status in words. */
export function Sign({ status }: { status: Status }) {
  return (
    <span className={`sign s-${status}`} aria-hidden="true">
      <svg viewBox="0 0 10 10">
        <path d={SIGNS[status]} />
      </svg>
    </span>
  );
}

/** A status in a list, before the title it belongs to: the sign alone, its name for a screen reader. The title is the value that the
 * command line, the exports and the API have for it. */
export function StatusSign({ status }: { status: Status }) {
  const { t } = useI18n();
  return (
    <span className="status-sign" title={status}>
      <Sign status={status} />
      <span className="sr-only">{t(`status.${status}`)}</span>
    </span>
  );
}

/** A status on its own or in a sentence: the sign and the name. */
export function StatusLabel({ status }: { status: Status | "" }) {
  const { t } = useI18n();
  if (!status) return <span className="muted">–</span>;
  return (
    <span className={`status s-${status}`} title={status}>
      <Sign status={status} />
      {t(`status.${status}`)}
    </span>
  );
}

/** How many controls need work, next to a bar: each status that has any, by its sign and number. */
export function Findings({ counts }: { counts: Counts }) {
  const { t } = useI18n();
  return (
    <div className="findings">
      {(["FAIL", "ERROR", "MANUAL"] as const)
        .filter((s) => counts[s])
        .map((s) => (
          <span key={s} title={`${t(`status.${s}`)} (${s})`}>
            <Sign status={s} />
            <span className="sr-only">{t(`status.${s}`)}</span> {counts[s]}
          </span>
        ))}
    </div>
  );
}

/** The statuses to show in a list, each with how many there are. One with none is dim, and can still be chosen. */
export function StatusChips({ statuses = STATUSES, counts, shown, onToggle }: { statuses?: Status[]; counts: Counts; shown: Set<Status>; onToggle: (s: Status) => void }) {
  const { t } = useI18n();
  return (
    <div className="chips" role="group" aria-label={t("filter.show")}>
      {statuses.map((s) => (
        <button key={s} className={`chip${shown.has(s) ? " on" : ""}${counts[s] ? "" : " zero"}`} aria-pressed={shown.has(s)} title={s} onClick={() => onToggle(s)}>
          <Sign status={s} />
          {t(`status.${s}`)} <span className="count">{counts[s] ?? 0}</span>
        </button>
      ))}
    </div>
  );
}

/** A word about a host, an image or a waiver that is not a control's status: it has no colour. */
export function Tag({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span className="tag" title={title}>
      {children}
    </span>
  );
}

/** The host signs its results: shown with the key it registered. */
export function SignedBadge({ fingerprint }: { fingerprint?: string }) {
  const { t } = useI18n();
  return (
    <span className="signed" title={t("signed.help", { key: fingerprint ?? "" })}>
      <IconKey /> {t("signed")}
    </span>
  );
}

const SEVERITY_BARS: Record<string, number> = { high: 3, medium: 2, low: 1 };

/** A severity: one to three bars, and the word unless there is room only for the bars (a screen reader has it either way). */
export function Severity({ value, bare = false }: { value: string; bare?: boolean }) {
  const { t } = useI18n();
  const name = t(`severity.${value}`);
  return (
    <span className="sev" title={bare ? name : undefined}>
      <span className="sev-bars" aria-hidden="true">
        {[1, 2, 3].map((n) => (
          <i key={n} className={n <= (SEVERITY_BARS[value] ?? 0) ? "on" : ""} />
        ))}
      </span>
      <span className={bare ? "sr-only" : ""}>{name}</span>
    </span>
  );
}

/** The counts as one stacked bar, with the legend when asked for. In a row of a list (thin) only what fails has its full colour. */
export function StatusBar({ counts, legend = false, thin = false }: { counts: Counts; legend?: boolean; thin?: boolean }) {
  const { t } = useI18n();
  const sum = total(counts);
  return (
    <div className="bar">
      <div className={`statusbar${thin ? " thin" : ""}`} role="img" aria-label={STATUSES.map((s) => `${t(`status.${s}`)} ${counts[s] ?? 0}`).join(", ")}>
        {STATUSES.filter((s) => (counts[s] ?? 0) > 0).map((s) => (
          <span key={s} className={`seg s-${s}`} style={{ width: `${(100 * (counts[s] ?? 0)) / sum}%` }} title={`${t(`status.${s}`)}: ${counts[s]}`} />
        ))}
      </div>
      {legend && (
        <ul className="legend">
          {STATUSES.map((s) => (
            <li key={s} title={s}>
              <Sign status={s} />
              <strong>{counts[s] ?? 0}</strong> {t(`status.${s}`)}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** The pass rate: a number, without a colour. */
export function Score({ score }: { score: number | null }) {
  return <span className="score">{percent(score)}</span>;
}

/** A half-circle gauge with the pass rate. */
export function Gauge({ score, label }: { score: number | null; label: string }) {
  const r = 70;
  const arc = Math.PI * r;
  const v = score ?? 0;
  return (
    <div className="gauge">
      <svg width="180" height="104" viewBox="0 0 180 104" role="img" aria-label={`${label}: ${percent(score)}`}>
        <path className="gauge-bg" d="M20 90 A70 70 0 0 1 160 90" />
        {v > 0 && <path className="gauge-fg" d="M20 90 A70 70 0 0 1 160 90" strokeDasharray={`${arc * v} ${arc}`} />}
        <text x="90" y="86" textAnchor="middle" className="gauge-value">
          {percent(score)}
        </text>
      </svg>
      <div className="gauge-label">{label}</div>
    </div>
  );
}

/** A ring chart of the counts with the number of controls in the middle. */
export function Donut({ counts, label }: { counts: Counts; label: string }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  const sum = total(counts);
  let offset = 0;
  return (
    <svg className="donut" width="140" height="140" viewBox="0 0 140 140" role="img" aria-label={label}>
      {STATUSES.filter((s) => (counts[s] ?? 0) > 0).map((s) => {
        const len = (c * (counts[s] ?? 0)) / sum;
        const el = <circle key={s} className={`donut-seg s-${s}`} cx="70" cy="70" r={r} strokeDasharray={`${Math.max(len - 1.5, 0)} ${c}`} strokeDashoffset={-offset} transform="rotate(-90 70 70)" />;
        offset += len;
        return el;
      })}
      <text x="70" y="72" textAnchor="middle" className="donut-total">
        {sum}
      </text>
      <text x="70" y="90" textAnchor="middle" className="donut-caption">
        {label}
      </text>
    </svg>
  );
}

/** A number of the fleet with what it counts. */
export function Stat({ icon, value, label, help }: { icon: ReactNode; value: ReactNode; label: string; help?: string }) {
  return (
    <div className="card stat" title={help}>
      <span className="stat-icon">{icon}</span>
      <div>
        <div className="stat-value">{value}</div>
        <div className="muted small">{label}</div>
      </div>
    </div>
  );
}

/** The cells of a host or an image in its list: its controls, and its pass rate with the scans before. */
export function ResultCells({ host: h }: { host: HostSummary }) {
  const { t } = useI18n();
  return (
    <>
      <td className="bar-cell">
        {h.otherProfile ? (
          <span className="muted small">{t("profile.otherHost")}</span>
        ) : (
          <>
            <StatusBar counts={h.counts} thin />
            <Findings counts={h.counts} />
          </>
        )}
      </td>
      <td className="num scorecell">
        {h.otherProfile ? (
          "–"
        ) : (
          <>
            {h.trend && <MiniSpark values={h.trend} />}
            <Score score={h.score} />
          </>
        )}
      </td>
    </>
  );
}

/** The host's agent is connected. */
export function AgentTag({ text, help }: { text: string; help?: string }) {
  return (
    <span className="agent" title={help}>
      {text}
    </span>
  );
}

export function Skeleton({ height = 16, width = "100%" }: { height?: number; width?: number | string }) {
  return <div className="skeleton" style={{ height, width }} />;
}

export function PageSkeleton() {
  return (
    <div className="stack" aria-busy="true">
      <div className="grid4">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="card">
            <Skeleton height={28} width="40%" />
            <Skeleton height={12} width="70%" />
          </div>
        ))}
      </div>
      <div className="card">
        <Skeleton height={12} width="30%" />
        <Skeleton height={140} />
      </div>
    </div>
  );
}

/**
 * Loading, error and refresh states around an async result. notFound says what a 404 means on this page; notFoundTitle is the
 * page's heading then, on a page whose own heading comes with its data (a host's name).
 */
export function Await<T>({
  state,
  children,
  skeleton,
  notFound,
  notFoundTitle,
}: {
  state: Async<T>;
  children: (data: T) => ReactNode;
  skeleton?: ReactNode;
  notFound?: string;
  notFoundTitle?: string;
}) {
  const { t } = useI18n();
  if (state.error && !state.data) {
    const status = state.error instanceof ApiError ? state.error.status : -1;
    const gone = status === 404; // nothing at the address (a host deleted since): asking again would not help
    const text = problemText(state.error, t);
    return (
      <>
        {gone && notFoundTitle && <PageHeader title={notFoundTitle} />}
        <div className="notice error" role="alert">
          {/* the server unreachable or the page gone say so in full; a server's own message needs the lead-in */}
          <p>{gone ? (notFound ?? t("notFound")) : status === 0 ? text : text ? `${t("error")}: ${text}` : t("error")}</p>
          {!gone && <button onClick={state.reload}>{t("retry")}</button>}
        </div>
      </>
    );
  }
  if (!state.data) return <>{skeleton ?? <PageSkeleton />}</>;
  return <div className={state.loading ? "refreshing" : ""}>{children(state.data)}</div>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

/** Nothing has reported to the server: no result of any host or image, so no profile in use (a fleet whose only results are of
 * another kind, such as images, is not this). False while the profiles are not known. */
export function useNoResults(): boolean {
  const { list } = useProfile();
  return list !== null && list.profiles.length === 0;
}

/** A list with nothing in it because no host has sent a result yet: the overview says how to send the first one. */
export function NoResults() {
  const { t } = useI18n();
  return (
    <Empty>
      {t("noResults")} <a href="#/">{t("noResults.how")}</a>
    </Empty>
  );
}

/** A page of the fleet's hosts on a profile only container images have results of: what the page shows, and where those results are. */
export function ImagesOnly({ text }: { text: string }) {
  const { t } = useI18n();
  return (
    <>
      {text} <a href="#/images">{t("profile.toImages")}</a>
    </>
  );
}

/**
 * The CSV export of a page: a download link, or a disabled button when the page has nothing to export (the file would be only its
 * header row). The button stays in the tab order (aria-disabled, not disabled), so that the keyboard reaches why: its title, shown
 * under it while it has the focus (a title shows only to a pointer).
 */
export function ExportLink({ href, title, empty }: { href: string; title?: string; empty: boolean }) {
  const { t } = useI18n();
  return empty ? (
    <span className="focus-tip">
      <button className="button" aria-disabled="true" title={t("export.nothing")}>
        <IconDownload /> {t("hosts.export")}
      </button>
      {/* the title again, for the eyes only (a screen reader has it from the title) */}
      <span className="focus-tip-text" aria-hidden="true">
        {t("export.nothing")}
      </span>
    </span>
  ) : (
    <a className="button" href={href} download title={title}>
      <IconDownload /> {t("hosts.export")}
    </a>
  );
}

/**
 * Text with `code` spans, as the rules write their prose. Every part is React text (escaped); only the backticks mean
 * anything, and an odd one out stays a plain character.
 */
export function Inline({ text }: { text: string }) {
  const parts = text.split("`");
  if (parts.length % 2 === 0) {
    // an unclosed backtick: the last two parts are plain text again
    const tail = parts.splice(-2).join("`");
    parts.push(tail);
  }
  return (
    <>
      {parts.map((p, i) => (i % 2 === 1 ? <code key={i}>{p}</code> : <span key={i}>{p}</span>))}
    </>
  );
}

/** What a host's latest result says of itself: its OS and its labels, each label ("key=value") drawn by chip. */
export function HostMeta({ os, labels, chip }: { os?: string; labels?: Record<string, string>; chip: (label: string) => ReactNode }) {
  if (!os && !labels) return null;
  return (
    <div className="hostmeta muted small">
      {os && <span>{os}</span>}
      {Object.entries(labels ?? {}).map(([k, v]) => (
        <Fragment key={k}>{chip(`${k}=${v}`)}</Fragment>
      ))}
    </div>
  );
}

/** A choice with its name in front of it: a filter of a list, or its order. */
export function SelectField({ label, value, options, onChange }: { label: string; value: string; options: [value: string, text: string][]; onChange: (value: string) => void }) {
  return (
    <label className="select-field">
      <span>{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map(([v, text]) => (
          <option key={v} value={v}>
            {text}
          </option>
        ))}
      </select>
    </label>
  );
}

/** The severity and area filters of a list of controls. It offers only the choices given (those the controls have); a value that is not
 * one of them shows as "all", and the caller filters by it as such. */
export function ControlFilters(props: {
  severities: string[];
  areas: string[];
  severity: string;
  area: string;
  onSeverity: (s: string) => void;
  onArea: (a: string) => void;
}) {
  const { t } = useI18n();
  const all: [string, string] = ["", t("filter.all")];
  return (
    <>
      <SelectField label={t("filter.severity")} value={props.severity} options={[all, ...props.severities.map((s): [string, string] => [s, t(`severity.${s}`)])]} onChange={props.onSeverity} />
      {props.areas.length > 0 && <SelectField label={t("filter.area")} value={props.area} options={[all, ...props.areas.map((a): [string, string] => [a, t(`area.${a}`)])]} onChange={props.onArea} />}
    </>
  );
}

/** The search box of a list. */
export function SearchBox({ label, value, onChange }: { label: string; value: string; onChange: (value: string) => void }) {
  return (
    <label className="search">
      <IconSearch />
      <input type="search" placeholder={label} aria-label={label} value={value} onChange={(e) => onChange(e.target.value)} />
    </label>
  );
}

/** The heading of the three views of the controls (the list, the order to fix them in, the matrix): one page with tabs, each tab with an
 * address of its own. */
export function ControlsHeader({ view, subtitle, actions }: { view: "controls" | "fix" | "matrix"; subtitle: string; actions?: ReactNode }) {
  const { t } = useI18n();
  return (
    <>
      <PageHeader title={t("controls.title")} subtitle={subtitle} actions={actions} />
      <nav className="tabs" aria-label={t("controls.views")}>
        {(["controls", "fix", "matrix"] as const).map((v) => (
          <a key={v} href={`#/${v}`} aria-current={v === view ? "page" : undefined}>
            {t(`controls.view.${v}`)}
          </a>
        ))}
      </nav>
    </>
  );
}
