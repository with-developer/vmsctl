import { type CSSProperties, Fragment, type ReactNode, useState } from "react";
import { useI18n } from "../lib/i18n";
import { IconDown, IconDownload, IconKey, IconSearch } from "./icons";
import { errorControls, type Sentence, standing } from "../lib/conclusion";
import { ago, fleetUses, hostsAddress, percent, total } from "../lib/format";
import { STATUSES, type Counts, type HostSummary, type Overview, type Status } from "../lib/types";
import { MiniSpark } from "./charts";
import type { Async } from "../lib/hooks";
import { ApiError, problemText } from "../lib/api";
import { imagesOnly, useProfile } from "../lib/profile";

/** The line at the top of every page: its title, or the way back to the list where the page's own heading is of one host or control; at the
 * right the search for a host and the button of the page (action). find false: the page is the list of hosts, which has a search of its
 * own; "always": on a phone too, where the other pages leave it out. */
export function PageHeader({ title, back, find = true, action }: { find?: boolean | "always"; action?: ReactNode } & ({ title: string; back?: undefined } | { title?: undefined; back: { href: string; text: string } })) {
  const { list } = useProfile();
  return (
    <div className="pagehead">
      {back ? <a href={back.href}>{back.text}</a> : <h1>{title}</h1>}
      <div className="pagehead-tools">
        {/* no host at all: nothing to find */}
        {find && list?.hosts !== 0 && <FindHost always={find === "always"} />}
        {action}
      </div>
    </div>
  );
}

/** From any page straight to the hosts whose name has a text. */
function FindHost({ always }: { always: boolean }) {
  const { t } = useI18n();
  return (
    <form
      className={`search${always ? "" : " wide-only"}`}
      role="search"
      onSubmit={(e) => {
        e.preventDefault();
        const q = String(new FormData(e.currentTarget).get("q") ?? "").trim();
        location.hash = hostsAddress({ q, filter: "", sort: "name", label: "" });
      }}
    >
      <IconSearch />
      <input type="search" name="q" placeholder={t("overview.findHost")} aria-label={t("overview.findHost")} />
    </form>
  );
}

/** How the hosts are, in a line: what it speaks of is a link. */
export function Standing({ o, now }: { o: Overview; now: number }) {
  return <Sentences list={standing(o, now)} />;
}

/** Sentences one after another: what each speaks of is a link. */
export function Sentences({ list }: { list: Sentence[] }) {
  return list.map((s) => (
    <Fragment key={s.key}>
      <Linked sentence={s} />{" "}
    </Fragment>
  ));
}

/** A sentence whose part in brackets is a link. */
function Linked({ sentence: { key, vars, href } }: { sentence: Sentence }) {
  const { t } = useI18n();
  const [before, link, after] = t(key, vars).split(/[[\]]/);
  return (
    <>
      {before}
      {link && (href ? <a href={href}>{link}</a> : link)}
      {after}
    </>
  );
}

/** The sign of each status on a grid of 10: with the colour and the name, the third way to tell a status. N/A is an empty circle. */
const SIGNS: Record<Status, string> = {
  FAIL: "M2 2l6 6M8 2l-6 6",
  ERROR: "M5 1.5v4.2M5 8.4v.1",
  MANUAL: "M3.2 3.4a1.8 1.8 0 1 1 2.6 1.6c-.6.3-.8.6-.8 1.1M5 8.4v.1",
  WAIVED: "M2 5h6",
  PASS: "M1.8 5.3l2.2 2.2 4.2-5",
  NOT_APPLICABLE: "",
};

/** The circle with the sign, for the eyes only: what stands next to it says the status in words. cell: in the shape and the colour that a
 * cell of the matrix has. */
export function Sign({ status, cell = false }: { status: Status; cell?: boolean }) {
  return (
    <span className={`sign s-${status}${cell ? " in-cell" : ""}`} aria-hidden="true">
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

/** The statuses to show in a list, each with how many there are. One with none is dim, and can still be chosen. */
export function StatusChips({ statuses = STATUSES, counts, shown, onToggle }: { statuses?: Status[]; counts: Counts; shown: Set<Status>; onToggle: (s: Status) => void }) {
  const { t, lang } = useI18n();
  return (
    <div className="chips" role="group" aria-label={t("filter.show")}>
      {statuses.map((s) => (
        <button key={s} className={`chip${shown.has(s) ? " on" : ""}${counts[s] ? "" : " zero"}`} aria-pressed={shown.has(s)} title={s} onClick={() => onToggle(s)}>
          <Sign status={s} />
          {t(`status.${s}`)} <span className="count">{(counts[s] ?? 0).toLocaleString(lang)}</span>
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

/** The host signs its results: shown with the key it registered. bare: the sign alone, in a row of a list. */
export function SignedBadge({ fingerprint, bare = false }: { fingerprint?: string; bare?: boolean }) {
  const { t } = useI18n();
  return (
    <span className="signed" title={t("signed.help", { key: fingerprint ?? "" })}>
      <IconKey /> <span className={bare ? "sr-only" : ""}>{t("signed")}</span>
    </span>
  );
}

const SEVERITY_BARS: Record<string, number> = { high: 3, medium: 2, low: 1 };

/** A severity: one to three bars and its word. bare: in a row of a list the bars alone, whose name a screen reader and the title have; on a
 * phone, which has no pointer, the word stays where the row has room for it. */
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
      <span className={bare ? "sev-name" : ""}>{name}</span>
    </span>
  );
}

/** The counts as one stacked bar, with the legend under it when asked for. In a row of a list (thin) only what fails has its full colour. */
export function StatusBar({ counts, legend = false, thin = false }: { counts: Counts; legend?: boolean; thin?: boolean }) {
  const { t } = useI18n();
  const sum = total(counts);
  const bar = (
    <div className={`statusbar${thin ? " thin" : ""}`} role="img" aria-label={STATUSES.map((s) => `${t(`status.${s}`)} ${counts[s] ?? 0}`).join(", ")}>
      {STATUSES.filter((s) => (counts[s] ?? 0) > 0).map((s) => (
        <span key={s} className={`seg s-${s}`} style={{ width: `${(100 * (counts[s] ?? 0)) / sum}%` }} title={`${t(`status.${s}`)}: ${counts[s]}`} />
      ))}
    </div>
  );
  if (!legend) return bar;
  return (
    <div className="bar">
      {bar}
      <StatusLegend counts={counts} />
    </div>
  );
}

/** How many results have each status, by its sign and its name. */
function StatusLegend({ counts }: { counts: Counts }) {
  const { t, lang } = useI18n();
  return (
    <ul className="legend">
      {STATUSES.map((s) => (
        <li key={s} title={s}>
          <Sign status={s} />
          <strong>{(counts[s] ?? 0).toLocaleString(lang)}</strong> {t(`status.${s}`)}
        </li>
      ))}
    </ul>
  );
}

/** The pass rate: a number, without a colour. */
export function Score({ score }: { score: number | null }) {
  return <span className="score">{percent(score)}</span>;
}

/** The columns of a list of hosts or images for what the latest result says, as ResultCells fills them. */
export function ResultHeads() {
  const { t } = useI18n();
  return (
    <>
      <th scope="col" className="num">
        {t("overview.score")}
      </th>
      <th scope="col" className="trend-cell">
        {t("hosts.trend")}
      </th>
      <th scope="col">{t("hosts.status")}</th>
      {(["FAIL", "ERROR"] as const).map((s) => (
        <th key={s} scope="col" className="num">
          {t(`status.${s}`)}
        </th>
      ))}
      <th scope="col" className="num">
        {t("overview.lastResult")}
      </th>
    </>
  );
}

/** The latest result of a host or an image in its list: the pass rate with that of the scans before, the controls as a bar, how many failed
 * or ended in an error, and when it came. */
export function ResultCells({ host: h, now }: { host: HostSummary; now: number }) {
  const { t, lang } = useI18n();
  return (
    <>
      <td className="num scorecell">{h.otherProfile ? <span className="muted">–</span> : <Score score={h.score} />}</td>
      <td className="trend-cell">{!h.otherProfile && h.trend && <MiniSpark values={h.trend} />}</td>
      <td className="bar-cell">{h.otherProfile ? <span className="muted small">{t("profile.otherHost")}</span> : (
          <>
            <StatusBar counts={h.counts} thin />
            {/* the bar is too much for a phone: of what is only in it, the manual checks are what someone has to do */}
            {!!h.counts.MANUAL && (
              <span className="phone-label">
                <StatusSign status="MANUAL" /> {h.counts.MANUAL.toLocaleString(lang)}
              </span>
            )}
          </>
        )}</td>
      {(["FAIL", "ERROR"] as const).map((s) => (
        <td key={s} className={`num count-cell s-${s}${h.counts[s] ? "" : " none"}`}>
          {!h.otherProfile && (
            <>
              <span className="phone-label">
                <StatusSign status={s} />{" "}
              </span>
              {(h.counts[s] ?? 0).toLocaleString(lang)}
            </>
          )}
        </td>
      ))}
      <td className="num last-cell">
        <LastResult host={h} now={now} />
      </td>
    </>
  );
}

/** When the latest result of a host came. One that stopped reporting stands out, in words too. */
export function LastResult({ host: h, now }: { host: { lastScanAt: string; stale: boolean }; now: number }) {
  const { t } = useI18n();
  return h.stale ? (
    <span className="last-result silent-host">
      <Tag>{t("stale")}</Tag> {ago(h.lastScanAt, now, t)}
    </span>
  ) : (
    <span className="last-result muted">{ago(h.lastScanAt, now, t)}</span>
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

/** How high something is while it loads, and on a phone where it takes more lines there (styles.css). */
const high = (height: number, phone = height) => ({ "--high": `${height}px`, "--phone": `${phone}px` }) as CSSProperties;

/** A grey bar where an answer will be. box: how high the line is that it stands in the middle of. */
export function Skeleton({ height = 12, width = "100%", box = height, phone }: { height?: number; width?: number | string; box?: number; phone?: number }) {
  return (
    <div className="skeleton-box" style={high(box, phone)}>
      <div className="skeleton" style={{ height, width }} />
    </div>
  );
}

/** How wide the titles of the rows are, one after the other: about as uneven as titles are. */
const TITLES = [38, 52, 30, 45, 60, 34, 48, 41];

/** The rows of a list that is loading, each as high as a row will be: something at its start, a title, and a number at its end. */
export function Lines({ n, height, phone }: { n: number; height: number; phone?: number }) {
  return (
    <div className="skeleton-lines">
      {Array.from({ length: n }, (_, i) => (
        <div key={i} className="skeleton-line" style={high(height, phone)}>
          <div className="skeleton" style={{ height: 12, width: 16 }} />
          <div className="skeleton" style={{ height: 12, width: `${TITLES[i % TITLES.length]}%` }} />
          <div className="skeleton" style={{ height: 12, width: 40 }} />
        </div>
      ))}
    </div>
  );
}

/** The heading of a part that is loading. */
export function BandSkeleton() {
  return (
    <div className="part-head">
      <Skeleton width={120} box={21} />
    </div>
  );
}

/** The tools of a list that come with it. phone: how high they are there, in more than one row. */
export function ToolsSkeleton({ phone = 112 }: { phone?: number }) {
  return (
    <div className="toolbar">
      <Skeleton height={32} width={280} phone={phone} />
    </div>
  );
}

/** A list beside the details of one of its rows, both loading. row: how high a row will be. */
export function SplitSkeleton({ row, phone, className = "" }: { row: number; phone?: number; className?: string }) {
  return (
    <div className={`split ${className}`}>
      <div className="split-list">
        <Skeleton width={0} box={33} />
        <Lines n={12} height={row} phone={phone} />
      </div>
      <div className="split-detail wide-only">
        <Skeleton height={16} width="50%" box={22} />
        <Skeleton height={72} />
        <Skeleton height={72} />
      </div>
    </div>
  );
}

/** What stands where the answer will be, as high as the answer is likely to be, so that nothing jumps when it comes. It shows only after a
 * moment: most answers are there sooner, and a flash of grey would be the only thing to see of it. */
export function Loading({ className = "", children }: { className?: string; children: ReactNode }) {
  const { t } = useI18n();
  return (
    <div className={`loading ${className}`} aria-busy="true">
      <span className="sr-only">{t("loading")}</span>
      {children}
    </div>
  );
}

/** A list that is loading: the line over its columns (head: how high, 0 for none; a phone has none) and its rows. */
export function RowsSkeleton({ rows = 12, height = 32, phone, head = 0 }: { rows?: number; height?: number; phone?: number; head?: number }) {
  return (
    <Loading>
      {head > 0 && <div className="skeleton-head" style={{ height: head }} />}
      <Lines n={rows} height={height} phone={phone} />
    </Loading>
  );
}

/** The page of a host or a control that is loading, under the title it has by then: the lines on it, the tabs of a host (tabs), and the list
 * beside the details. */
export function PageSkeleton({ tabs = false, row }: { tabs?: boolean; row: number }) {
  return (
    <Loading>
      <div className="skeleton-says">
        <Skeleton height={14} width="min(420px, 100%)" box={24} />
        <Skeleton width="min(300px, 100%)" box={18} />
      </div>
      {tabs && (
        <div className="tabs">
          <Skeleton width={200} box={40} />
        </div>
      )}
      <ToolsSkeleton phone={tabs ? 140 : 100} />
      <SplitSkeleton row={row} phone={60} />
    </Loading>
  );
}

/**
 * Loading, error and refresh states around an async result. title is the heading of a page whose own heading comes with its data (a host's
 * name): it stands there while that loads and when it failed. notFound says what a 404 means on this page, under notFoundTitle.
 */
export function Await<T>({
  state,
  children,
  skeleton,
  title,
  notFound,
  notFoundTitle,
}: {
  state: Async<T>;
  children: (data: T) => ReactNode;
  skeleton?: ReactNode;
  title?: string;
  notFound?: string;
  notFoundTitle?: string;
}) {
  const { t } = useI18n();
  if (state.error && !state.data) {
    const status = state.error instanceof ApiError ? state.error.status : -1;
    const gone = status === 404; // nothing at the address (a host deleted since): asking again would not help
    const text = problemText(state.error, t);
    const heading = (gone && notFoundTitle) || title;
    return (
      <>
        {heading && <h1 className="page-title">{heading}</h1>}
        <div className="empty" role="alert">
          {/* the server unreachable or the page gone say so in full; a server's own message comes under what it is about */}
          <p className="empty-title">{gone ? (notFound ?? t("notFound")) : status === 0 ? text : t("error")}</p>
          {!gone && status !== 0 && text && <p className="small">{text}</p>}
          {!gone && <button onClick={state.reload}>{t("retry")}</button>}
        </div>
      </>
    );
  }
  if (!state.data)
    return (
      <>
        {title && <h1 className="page-title">{title}</h1>}
        {skeleton ?? <RowsSkeleton />}
      </>
    );
  return <div className={state.loading ? "refreshing" : ""}>{children(state.data)}</div>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

/** Nothing to show, said in a panel of its own: a page, or a part of it, that has no other. */
export function EmptyPanel({ children }: { children: ReactNode }) {
  return (
    <section className="card flush">
      <Empty>{children}</Empty>
    </section>
  );
}

/** No control fails: that is all, or there are results that nobody knows yet, which come next. */
export function NothingFails({ counts }: { counts: Counts }) {
  const { t } = useI18n();
  const left = counts.ERROR ? { text: t("overview.noneErrors"), href: errorControls, to: t("overview.toErrors") } : counts.MANUAL ? { text: t("overview.noneManual"), href: "#/controls", to: t("overview.toControls") } : null;
  if (!left) return <Empty>{t("fix.none")}</Empty>;
  return (
    <Empty>
      <p>{left.text}</p>
      <a className="go" href={left.href}>
        {left.to}
      </a>
    </Empty>
  );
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
      <p>{t("noResults")}</p>
      <a className="go" href="#/">
        {t("noResults.how")}
      </a>
    </Empty>
  );
}

/** No host has a result of the profile shown, though the server has results: why, and the ways to those. */
export function NoHosts() {
  const { t } = useI18n();
  const { list, selected, select } = useProfile();
  const images = imagesOnly(list, selected);
  return (
    <Empty>
      <p>{t(images ? "profile.imagesOnly" : "profile.noHosts")}</p>
      <div className="empty-actions">
        {images && (
          <a className="go" href="#/images">
            {t("profile.toImages")}
          </a>
        )}
        {fleetUses(list)
          .filter((p) => p.id !== selected)
          .map((p) => (
            <button key={p.id} onClick={() => select(p.id)}>
              {t("profile.switch", { profile: p.id })}
            </button>
          ))}
      </div>
    </Empty>
  );
}

/** Nothing passes the filters of a list. */
export function NoMatch({ text, onClear }: { text: string; onClear: () => void }) {
  const { t } = useI18n();
  return (
    <Empty>
      <p>{text}</p>
      <button onClick={onClear}>{t("filter.clear")}</button>
    </Empty>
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

/** The parts of a text with `code` spans, as the rules write their prose: every second one is code. Only the backticks mean anything,
 * and an odd one out stays a plain character. */
function codeParts(text: string): string[] {
  const parts = text.split("`");
  if (parts.length % 2 === 0) {
    // an unclosed backtick: the last two parts are plain text again
    const tail = parts.splice(-2).join("`");
    parts.push(tail);
  }
  return parts;
}

/** Text with `code` spans. Every part is React text (escaped). */
export function Inline({ text }: { text: string }) {
  return (
    <>
      {codeParts(text).map((p, i) => (i % 2 === 1 ? <code key={i}>{p}</code> : <span key={i}>{p}</span>))}
    </>
  );
}

/** Text with `code` spans as the page shows it, without the backticks: to copy. */
export function plainText(text: string): string {
  return codeParts(text).join("");
}

/** Copies a text; of says to a screen reader which one, where a page has several. */
export function CopyButton({ text, label, of }: { text: string; label: string; of?: string }) {
  const { t } = useI18n();
  const [done, setDone] = useState(false);
  const copy = () => {
    // The clipboard is not there on plain http or without permission: the text is selectable anyway.
    navigator.clipboard?.writeText(text).then(
      () => {
        setDone(true);
        setTimeout(() => setDone(false), 1500);
      },
      () => {},
    );
  };
  return (
    <button type="button" onClick={copy}>
      {done ? t("copied") : label}
      {of && <span className="sr-only">: {of}</span>}
    </button>
  );
}

/** The words of a command with each option and its value together: where it may go on in the next line. */
export function commandParts(text: string): string[] {
  const parts: string[] = [];
  for (const word of text.split(" ")) {
    const last = parts.at(-1);
    if (last?.startsWith("-") && !last.includes(" ") && !word.startsWith("-")) parts[parts.length - 1] = `${last} ${word}`;
    else parts.push(word);
  }
  return parts;
}

/** A command to copy. It wraps between its options and never inside one, so that it is all in view on a phone too. */
export function Command({ text }: { text: string }) {
  const { t } = useI18n();
  return (
    <div className="command">
      <code>
        {commandParts(text).map((part, i) => (
          <Fragment key={i}>
            {i > 0 && " "}
            <span>{part}</span>
          </Fragment>
        ))}
      </code>
      <CopyButton text={text} label={t("copy")} of={text} />
    </div>
  );
}

/** What a host's latest result says of itself: its OS and its labels, each ("key=value") drawn by label; then what else there is to say in
 * the same line. most: how many labels a row of a list has room for; the rest is a number. first: the label the list is filtered by. */
export function HostMeta({ os, labels, label, most, first, children }: { os?: string; labels?: Record<string, string>; label: (text: string) => ReactNode; most?: number; first?: string; children?: ReactNode }) {
  if (!os && !labels && !children) return null;
  const all = Object.entries(labels ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .sort((a, b) => Number(b === first) - Number(a === first));
  const shown = all.slice(0, most);
  const rest = all.slice(shown.length).join(", ");
  return (
    <div className="hostmeta muted small">
      {os && <span title={os}>{os}</span>}
      {shown.map((l) => (
        <Fragment key={l}>{label(l)}</Fragment>
      ))}
      {rest && (
        <span className="rest" title={rest}>
          +{all.length - shown.length}
          <span className="sr-only">: {rest}</span>
        </span>
      )}
      {children}
    </div>
  );
}

/** The browser's own select, in the shape of the other fields. label: its name, where none stands in front of it. */
export function Select({ label, value, options, onChange }: { label?: string; value: string; options: [value: string, text: string][]; onChange: (value: string) => void }) {
  return (
    <span className="select">
      <select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map(([v, text]) => (
          <option key={v} value={v}>
            {text}
          </option>
        ))}
      </select>
      <IconDown />
    </span>
  );
}

/** A choice with its name in front of it: a filter of a list, or its order. */
export function SelectField({ label, value, options, onChange }: { label: string; value: string; options: [value: string, text: string][]; onChange: (value: string) => void }) {
  return (
    <label className="select-field">
      <span>{label}</span>
      <Select value={value} options={options} onChange={onChange} />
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
export function ControlsHeader({ view }: { view: "controls" | "fix" | "matrix" }) {
  const { t } = useI18n();
  return (
    <>
      <PageHeader title={t("controls.title")} />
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
