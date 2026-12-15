import { Fragment, type ReactNode } from "react";
import { useI18n } from "../lib/i18n";
import { IconDownload, IconKey } from "./icons";
import { avatarLetter, hue, percent, total } from "../lib/format";
import { STATUSES, type Counts, type Status } from "../lib/types";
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

export function StatusBadge({ status }: { status: Status | "" }) {
  const { t } = useI18n();
  if (!status) return <span className="badge none">–</span>;
  return <span className={`badge s-${status}`}>{t(`status.${status}`)}</span>;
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

export function Severity({ value }: { value: string }) {
  const { t } = useI18n();
  return (
    <span className={`sev sev-${value}`}>
      <span className="sev-dot" />
      {t(`severity.${value}`)}
    </span>
  );
}

/** A round avatar with the host's initial, in a colour that is the same every time. */
export function Avatar({ name, size = 32 }: { name: string; size?: number }) {
  return (
    <span className="avatar" style={{ width: size, height: size, background: `hsl(${hue(name)} 55% 46%)`, fontSize: size * 0.42 }} aria-hidden="true">
      {avatarLetter(name)}
    </span>
  );
}

/** The counts as one stacked bar, with the legend when asked for. */
export function StatusBar({ counts, legend = false, thin = false }: { counts: Counts; legend?: boolean; thin?: boolean }) {
  const { t } = useI18n();
  const sum = total(counts);
  return (
    <div className="statusbar-wrap">
      <div className={`statusbar ${thin ? "thin" : ""}`} role="img" aria-label={STATUSES.map((s) => `${t(`status.${s}`)} ${counts[s] ?? 0}`).join(", ")}>
        {STATUSES.filter((s) => (counts[s] ?? 0) > 0).map((s) => (
          <span key={s} className={`seg s-${s}`} style={{ width: `${(100 * (counts[s] ?? 0)) / sum}%` }} title={`${t(`status.${s}`)}: ${counts[s]}`} />
        ))}
      </div>
      {legend && (
        <ul className="legend">
          {STATUSES.map((s) => (
            <li key={s}>
              <span className={`dot s-${s}`} />
              {t(`status.${s}`)} <strong>{counts[s] ?? 0}</strong>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function tone(score: number | null): "none" | "good" | "warn" | "bad" {
  return score === null ? "none" : score >= 0.9 ? "good" : score >= 0.6 ? "warn" : "bad";
}

/** The pass rate as a pill: green, amber or red. */
export function ScorePill({ score }: { score: number | null }) {
  return <span className={`pill pill-${tone(score)}`}>{percent(score)}</span>;
}

/** A half-circle gauge with the pass rate. */
export function Gauge({ score, label }: { score: number | null; label: string }) {
  const r = 70;
  const arc = Math.PI * r;
  const v = score ?? 0;
  return (
    <div className={`gauge gauge-${tone(score)}`}>
      <svg viewBox="0 0 180 104" role="img" aria-label={`${label}: ${percent(score)}`}>
        <path className="gauge-bg" d="M20 90 A70 70 0 0 1 160 90" />
        <path className="gauge-fg" d="M20 90 A70 70 0 0 1 160 90" strokeDasharray={`${arc * v} ${arc}`} />
        <text x="90" y="82" textAnchor="middle" className="gauge-value">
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
    <svg className="donut" viewBox="0 0 140 140" role="img" aria-label={label}>
      <circle className="donut-bg" cx="70" cy="70" r={r} />
      {STATUSES.filter((s) => (counts[s] ?? 0) > 0).map((s) => {
        const len = (c * (counts[s] ?? 0)) / sum;
        const el = <circle key={s} className={`donut-seg s-${s}`} cx="70" cy="70" r={r} strokeDasharray={`${Math.max(len - 1.5, 0)} ${c}`} strokeDashoffset={-offset} transform="rotate(-90 70 70)" />;
        offset += len;
        return el;
      })}
      <text x="70" y="68" textAnchor="middle" className="donut-total">
        {sum}
      </text>
      <text x="70" y="86" textAnchor="middle" className="donut-caption">
        {label}
      </text>
    </svg>
  );
}

/** The pass rate over scans, oldest to newest. */
export function Stat({ icon, value, label, tone, help }: { icon: ReactNode; value: ReactNode; label: string; tone?: "bad" | "warn" | "good"; help?: string }) {
  return (
    <div className={`stat ${tone ?? ""}`} title={help}>
      <span className="stat-icon">{icon}</span>
      <div>
        <div className="stat-value">{value}</div>
        <div className="stat-label">{label}</div>
      </div>
    </div>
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

/** The severity and area filters of a list of controls. It offers only the choices given (those the controls have); a value that is not
 * one of them shows as "all", and the caller filters by it as such. */
export function ControlFilters(props: {
  className: string;
  severities: string[];
  areas: string[];
  severity: string;
  area: string;
  onSeverity: (s: string) => void;
  onArea: (a: string) => void;
}) {
  const { t } = useI18n();
  return (
    <div className={props.className}>
      <select aria-label={t("filter.severity")} value={props.severity} onChange={(e) => props.onSeverity(e.target.value)}>
        <option value="">{t("filter.allSeverities")}</option>
        {props.severities.map((s) => (
          <option key={s} value={s}>
            {t(`severity.${s}`)}
          </option>
        ))}
      </select>
      {props.areas.length > 0 && (
        <select aria-label={t("filter.area")} value={props.area} onChange={(e) => props.onArea(e.target.value)}>
          <option value="">{t("filter.allAreas")}</option>
          {props.areas.map((a) => (
            <option key={a} value={a}>
              {t(`area.${a}`)}
            </option>
          ))}
        </select>
      )}
    </div>
  );
}
