import { useEffect, useRef, useState } from "react";
import { api, problemText } from "../lib/api";
import { useAsync, useDebounced, useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { ago, ctitle, total } from "../lib/format";
import { type HostView, controlKey } from "../lib/hostView";
import { Await, EmptyPanel, Score, SearchBox, SignedBadge, Skeleton, StatusLabel } from "../components/ui";
import { TrendChart } from "../components/charts";
import type { ControlChange, Diff, HostDetail } from "../lib/types";
import { STALE_DAYS } from "./Overview";

/** The way from a line of a comparison to the control on this host's page: its address (none for a control that the latest result does
 * not have), and what a plain click on it does besides. */
export interface ControlLink {
  href: (key: string) => string | undefined;
  onOpen: (key: string) => void;
}

/** The columns of numbers in the history: what a scan has of each status that counts in the pass rate. */
const COUNTED = ["FAIL", "ERROR", "MANUAL", "PASS"] as const;

/** The host's scans: the pass rate over time, and each scan with its numbers. One of them can be compared with the one before it. */
export function History({ host, scan, setScan, link }: { host: HostDetail; scan: number; setScan: (scan: number) => void; link: ControlLink }) {
  const { t, lang } = useI18n();
  const now = useNow();
  const scans = host.scans;
  const at = scans.findIndex((s) => s.id === scan);
  const newer = scans[at];
  const older = at < 0 ? undefined : scans[at + 1];
  const table = useRef<HTMLTableElement>(null);
  const asked = useRef(false); // by a button here, not by the address
  if (scans.length === 0) return <EmptyPanel>{t("host.noControls")}</EmptyPanel>;
  const image = host.kind === "image";
  const name = (id: number) => t("host.scan", { id });
  return (
    <div className="stack">
      {scans.length >= 2 && (
        <section className="card">
          <h2>{t("overview.trend")}</h2>
          <TrendChart
            label={t("overview.trend")}
            points={[...scans].reverse().map((s) => ({ at: s.receivedAt, score: s.score, detail: t("trend.scanDetail", { scan: name(s.id), fail: s.counts.FAIL ?? 0 }) }))}
          />
        </section>
      )}
      {newer && older && (
        <Compared
          key={newer.id}
          pair={[older.id, newer.id]}
          size={total(newer.counts)}
          host={host}
          link={link}
          asked={asked}
          onClose={() => {
            table.current?.querySelector<HTMLElement>('[aria-pressed="true"]')?.focus(); // the button that opens it
            setScan(0);
          }}
        />
      )}
      <section className="card flush" aria-labelledby="host-scans">
        <h2 className="card-head" id="host-scans">
          {t("host.history")}
        </h2>
        <table className="scans" ref={table}>
          <thead>
            <tr>
              <th scope="col">{t("host.colScan")}</th>
              <th scope="col">{t("host.colReceived")}</th>
              <th scope="col" className="num">
                {t("host.passRate")}
              </th>
              {COUNTED.map((s) => (
                <th key={s} scope="col" className="num" title={s}>
                  {t(`status.${s}`)}
                </th>
              ))}
              <th scope="col" className="scan-with">
                {t(image ? "host.image" : "host.tool")}
              </th>
              <th scope="col">
                <span className="sr-only">{t("host.colActions")}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {scans.map((s, i) => (
              <tr key={s.id} className={s.id === newer?.id && older ? "on" : undefined}>
                <th scope="row">
                  {DEMO ? (
                    name(s.id)
                  ) : (
                    <a href={`/api/v1/scans/${s.id}`} target="_blank" rel="noreferrer" title={t("host.raw")}>
                      {name(s.id)}
                    </a>
                  )}
                </th>
                <td className="scan-when">
                  <span title={new Date(s.receivedAt).toLocaleString(lang)}>{ago(s.receivedAt, now, t)}</span> {s.signed && <SignedBadge fingerprint={host.keyFingerprint} />}
                </td>
                <td className="num scan-rate">
                  <Score score={s.score} />
                </td>
                {COUNTED.map((status) => (
                  <td key={status} className={`num${s.counts[status] ? "" : " none"}`}>
                    <span className="phone-label">{t(`status.${status}`)} </span>
                    {s.score === null && !s.counts[status] ? "–" : (s.counts[status] ?? 0)}
                  </td>
                ))}
                <td className="scan-with muted small mono" title={s.imageDigest}>
                  {s.imageRef ? `${s.imageRef} ${(s.imageDigest ?? "").slice(7, 19)}` : s.toolVersion}
                </td>
                <td className="scan-actions">
                  {!DEMO && (
                    <a className="button compact" href={api.scanCSV(s.id)} download title={t("host.csv")} aria-label={t("host.csvOf", { scan: name(s.id) })}>
                      CSV
                    </a>
                  )}
                  {scans[i + 1] && (
                    <button
                      className="compact"
                      aria-pressed={s.id === newer?.id}
                      title={t("host.compareHelp", { scan: name(s.id), before: name(scans[i + 1].id) })}
                      onClick={() => {
                        asked.current = true;
                        setScan(s.id === newer?.id ? 0 : s.id);
                      }}
                    >
                      {t("host.compare")} <span className="sr-only">{name(s.id)}</span>
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!DEMO && <p className="tablefoot">{t("host.asReported")}</p>}
      </section>
    </div>
  );
}

/** A scan of the history compared with the one before it. */
function Compared({ pair: [older, newer], size, host, link, asked, onClose }: { pair: [number, number]; size: number; host: HostDetail; link: ControlLink; asked: React.RefObject<boolean>; onClose: () => void }) {
  const { t } = useI18n();
  const diff = useAsync(() => api.diff(older, newer), [older, newer], false);
  // The button that opened it is below, under other scans: bring it into view, and go on from it. (Not when the address opened it.)
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (!asked.current) return;
    title.current?.focus({ preventScroll: true });
    title.current?.scrollIntoView({ block: "nearest" });
  }, [asked]);
  return (
    <section className="card">
      <div className="titlebar">
        <h2 ref={title} tabIndex={-1}>
          {t("host.scan", { id: older })} → {t("host.scan", { id: newer })}
        </h2>
        <button className="compact" onClick={onClose}>
          {t("diff.close")}
        </button>
      </div>
      <Await state={diff} skeleton={<Skeleton height={120} />}>
        {/* a host whose latest result is of other profiles shows no controls to cut it to */}
        {(d) => <DiffView diff={host.otherProfile ? d : ofProfiles(d, host.controls, size)} link={link} />}
      </Await>
    </section>
  );
}

/**
 * A comparison of whole results, cut to the profiles that the page shows. unchanged is of these too then: size is how many controls
 * the newer result has of them, and those on none of the lists are the same in both.
 */
export function ofProfiles(d: Diff, shown: { profile: string }[], size: number): Diff {
  const profiles = new Set(shown.map((c) => c.profile));
  const here = (list: ControlChange[]) => list.filter((c) => profiles.has(c.profile));
  const [regressed, fixed, changed, added] = [d.regressed, d.fixed, d.changed, d.added].map(here);
  const unchanged = Math.max(0, size - regressed.length - fixed.length - changed.length - added.length);
  return { ...d, regressed, fixed, changed, added, removed: here(d.removed), unchanged };
}

/** How many controls a comparison lists. */
export const changesOf = (d: Diff): number => d.regressed.length + d.fixed.length + d.changed.length + d.added.length + d.removed.length;

/** The notes of a comparison that say nothing about two hosts compared on purpose: that they differ, and in which order they
 * scanned (both meant for two scans of one host). */
const sameHostNotes = ["the results are of different hosts", "the first file is newer than the second"];

/** This host's latest result next to another host's of the same kind: where it is worse, where better (a host built from the same
 * image, a peer that should be configured alike). Not in the live demo, which has recorded only the comparisons of a host's own scans. */
export function CompareHosts({ self, view, choose, link, onClose }: { self: HostDetail; view: HostView; choose: (id: number) => void; link: ControlLink; onClose: () => void }) {
  const { t } = useI18n();
  const image = self.kind === "image";
  const [q, setQ] = useState("");
  const needle = useDebounced(q.trim(), 250);
  const list = useAsync(() => api.hosts({ q: needle, kind: image ? "image" : "host", sort: "name", limit: 500, staleDays: STALE_DAYS }), [needle, image]);
  // The one chosen, asked for by its ID: a search that does not list it, or a link to the comparison, keeps it.
  const chosen = useAsync(() => (view.with ? api.host(view.with, STALE_DAYS) : Promise.resolve(null)), [view.with], false);
  const other = chosen.data;
  const usable = other && other.id !== self.id && other.latestScan > 0 && !other.otherProfile;
  const others = (list.data?.hosts ?? []).filter((h) => h.id !== self.id && h.latestScan > 0 && !h.otherProfile);
  const diff = useAsync(() => (usable ? api.diff(other.latestScan, self.latestScan) : Promise.resolve(null as Diff | null)), [usable ? other.latestScan : 0, self.latestScan], false);
  const panel = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!view.with) panel.current?.querySelector("input")?.focus();
    // only as it opens
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <section className="card" id="host-compare" ref={panel} aria-labelledby="host-compare-title">
      <div className="titlebar">
        <h2 id="host-compare-title">{t(image ? "cmp.titleImage" : "cmp.title")}</h2>
        <button className="compact" onClick={onClose}>
          {t("diff.close")}
        </button>
      </div>
      <p className="muted small">{t(image ? "cmp.helpImage" : "cmp.help")}</p>
      <div className="toolbar plain">
        <SearchBox label={t(image ? "images.search" : "hosts.search")} value={q} onChange={setQ} />
        <select aria-label={t(image ? "cmp.pickImage" : "cmp.pick")} value={usable ? other.id : ""} onChange={(e) => choose(Number(e.target.value))}>
          <option value="">{t(image ? "cmp.pickImage" : "cmp.pick")}</option>
          {usable && !others.some((h) => h.id === other.id) && <option value={other.id}>{other.name}</option>}
          {others.map((h) => (
            <option key={h.id} value={h.id}>
              {h.name}
            </option>
          ))}
        </select>
        {list.error && <span className="error-text small">{problemText(list.error, t)}</span>}
        {(list.data?.total ?? 0) > (list.data?.hosts.length ?? 0) && <span className="muted small">{t("cmp.more", { n: list.data?.hosts.length ?? 0 })}</span>}
      </div>
      {chosen.error && <p className="error-text small">{t("host.notFound")}</p>}
      {other && !usable && other.id === view.with && other.id !== self.id && <p className="notice">{t("cmp.unusable", { host: other.name })}</p>}
      {usable && (
        <>
          <p className="muted small">{t("cmp.order", { host: other.name })}</p>
          <Await state={diff} skeleton={<Skeleton height={120} />}>
            {(d) => {
              if (!d) return null;
              const mine = ofProfiles(d, self.controls, self.controls.length);
              return <DiffView diff={{ ...mine, notes: mine.notes.filter((n) => !sameHostNotes.some((s) => n.startsWith(s))) }} versus={other.name} link={link} />;
            }}
          </Await>
        </>
      )}
    </section>
  );
}

/** What changed from one result to another; with versus, the other result is another host's (named so), not an earlier scan. */
export function DiffView({ diff, versus, link }: { diff: Diff; versus?: string; link: ControlLink }) {
  const { t, lang } = useI18n();
  const section = (title: string, list: ControlChange[]) =>
    list.length === 0 ? null : (
      <div key={title}>
        <h3>
          {title} <span className="count">{list.length}</span>
        </h3>
        <ul className="difflist">
          {list.map((c) => {
            const key = controlKey(c);
            const href = link.href(key);
            return (
              <li key={key}>
                <span className="diff-status">
                  <StatusLabel status={c.old} />
                  {c.old === c.new ? (
                    <span className="muted small">{versus ? t("cmp.checksDiffer") : t("diff.checksChanged")}</span>
                  ) : (
                    <>
                      <span aria-hidden="true">→</span>
                      <span className="sr-only">{t("diff.to")}</span> <StatusLabel status={c.new} />
                    </>
                  )}
                </span>
                <span className="id">{c.id}</span>
                <span className="diff-what">
                  {href ? (
                    <a href={href} onClick={(e) => !(e.ctrlKey || e.metaKey || e.shiftKey) && link.onOpen(key)}>
                      {ctitle(c, lang)}
                    </a>
                  ) : (
                    ctitle(c, lang)
                  )}
                  {c.checks.length > 0 && (
                    <ul>
                      {c.checks.map((ch) => (
                        <li key={ch.ref}>
                          <span className="id">{ch.ref}</span>{" "}
                          <span className="diff-status">
                            <StatusLabel status={ch.old} /> <span aria-hidden="true">→</span>
                            <span className="sr-only">{t("diff.to")}</span> <StatusLabel status={ch.new} />
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </span>
              </li>
            );
          })}
        </ul>
      </div>
    );
  return (
    <div className="diff">
      {diff.notes.map((n) => (
        <p key={n} className="notice">
          {n}
        </p>
      ))}
      {section(versus ? t("cmp.worse", { host: versus }) : t("diff.regressed"), diff.regressed)}
      {section(versus ? t("cmp.better", { host: versus }) : t("diff.fixed"), diff.fixed)}
      {section(versus ? t("cmp.changed") : t("diff.changed"), diff.changed)}
      {section(versus ? t("cmp.onlyHere") : t("diff.added"), diff.added)}
      {section(versus ? t("cmp.onlyThere", { host: versus }) : t("diff.removed"), diff.removed)}
      <p className="muted small">{versus ? t("cmp.same", diff.unchanged) : t("diff.unchanged", diff.unchanged)}</p>
    </div>
  );
}
