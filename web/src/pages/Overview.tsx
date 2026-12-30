import { Fragment, type ReactNode, useState } from "react";
import { api, problemText } from "../lib/api";
import { conclusion, errorControls, type Sentence, silentDays, standing } from "../lib/conclusion";
import { imagesOnly, useProfile } from "../lib/profile";
import { type Async, useAsync, useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { ago, AREAS, ctitle, fixAddress, fleetUses, hostsAddress, percent, points, shortDate } from "../lib/format";
import { controlKey, hostAddress } from "../lib/hostView";
import { Await, Empty, LastResult, Loading, NoHosts, PageHeader, RowsSkeleton, Score, Severity, Skeleton, StatusBar, StatusSign, Tag } from "../components/ui";
import { IconChevron, IconSilent } from "../components/icons";
import { Spark, TrendChart, trendSummary } from "../components/charts";
import { GettingStarted } from "../components/start";
import type { Counts, Overview, OverviewHost, RegressedControl, Status, TrendPoint } from "../lib/types";

export const STALE_DAYS = 7;

/** The first page: how the hosts are, what to fix first, what changed, and the hosts that need it most. Everything but the trend comes
 * in one answer; the trend takes the server longer, so it is asked for after it. */
export function OverviewPage() {
  const { t } = useI18n();
  const { list, selected } = useProfile();
  const state = useAsync(() => api.overview(STALE_DAYS), []);
  const first = state.data?.topFailing[0];
  return (
    <>
      <PageHeader
        title={t("overview.title")}
        find="always"
        action={
          first && (
            <a className="button primary" href={fixAddress(first)}>
              {t("overview.start")}
            </a>
          )
        }
      />
      <Await state={state} skeleton={<OverviewSkeleton />}>
        {(o) =>
          o.hosts === 0 ? (
            <div className="stack">
              {(o.hostsOther || imagesOnly(list, selected)) && (
                <section className="card flush">
                  <NoHosts />
                </section>
              )}
              {!o.hostsOther && <GettingStarted />}
              <Standards />
            </div>
          ) : (
            <div className="stack">
              <TopParts o={o} />
              <Standards />
              <LowestHosts o={o} />
            </div>
          )
        }
      </Await>
    </>
  );
}

/** The parts of the first screen, each about as high as it will be. */
function OverviewSkeleton() {
  return (
    <div className="overview">
      <div className="overview-head">
        <Loading>
          <Skeleton height={32} width="min(420px, 100%)" />
          <Skeleton height={20} width="min(560px, 100%)" />
          <Skeleton height={8} />
        </Loading>
      </div>
      <div className="overview-trend">
        <Loading>
          <Skeleton height={96} />
        </Loading>
      </div>
      <div>
        <RowsSkeleton rows={16} />
      </div>
      <div>
        <RowsSkeleton rows={16} />
      </div>
    </div>
  );
}

/** The first screen: the conclusion with its trend beside it, and under them what to fix first beside what changed. The trend takes a row
 * of its own while its chart is open. */
function TopParts({ o }: { o: Overview }) {
  const [open, setOpen] = useState(false);
  const month = useAsync(() => api.trend(30), []);
  return (
    <div className={`overview${open ? " trend-open" : ""}`}>
      <Head o={o} fresh={month.data !== null && sinceFirst(month.data.points).length < 2} />
      <section className="overview-trend">
        <TrendButton state={month} open={open} toggle={() => setOpen(!open)} />
        {open && <Trend month={month} />}
      </section>
      <FixFirst o={o} />
      <Changes o={o} />
    </div>
  );
}

/** The conclusion in a line, the hosts behind it in another, and the counts. fresh: the server is too new to have a chart, which
 * otherwise says how the rate is counted. */
function Head({ o, fresh }: { o: Overview; fresh: boolean }) {
  const { t } = useI18n();
  const now = useNow();
  const { key, vars } = conclusion(o);
  return (
    <section className="overview-head" aria-labelledby="conclusion">
      <h2 className="headline" id="conclusion">
        {t(key, vars)}
      </h2>
      <p className="lead">
        {standing(o, now).map((s) => (
          <Fragment key={s.key}>
            <Linked sentence={s} />{" "}
          </Fragment>
        ))}
      </p>
      {o.hostsOther ? <p className="muted small">{t("profile.other", { n: o.hostsOther })}</p> : null}
      <StatusBar counts={o.counts} legend />
      {fresh && <p className="muted small">{t("overview.scoreHelp")}</p>}
    </section>
  );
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

/** The days of a trend from the first with a result on: the days before it have nothing to show. */
function sinceFirst(points: TrendPoint[]): TrendPoint[] {
  const first = points.findIndex((p) => p.score !== null);
  return first < 0 ? [] : points.slice(first);
}

/** The pass rate of the last 30 days as a small line, which opens the chart. */
function TrendButton({ state, open, toggle }: { state: Async<{ points: TrendPoint[] }>; open: boolean; toggle: () => void }) {
  const { t, lang } = useI18n();
  const points = sinceFirst(state.data?.points ?? []);
  if (!state.error && points.length < 2)
    return (
      <>
        <h2>{t("overview.trend")}</h2>
        {/* one day is a dot, not a trend */}
        {state.data ? <p className="muted small">{t("trend.none")}</p> : <Skeleton height={88} />}
      </>
    );
  const last = points.filter((p) => p.score !== null).at(-1) ?? points[0];
  return (
    <>
      <h2>
        {/* its area is all of the part: the line is as good to press as the title */}
        <button className="trend-button" aria-expanded={open} aria-controls="trend" onClick={toggle}>
          {t("overview.trend")}
          {/* the line in words, for a screen reader */}
          {!state.error && <span className="sr-only">. {trendSummary(points, t("trend.last", 30), (iso) => shortDate(iso, lang), t)}</span>}
          <IconChevron open={open} />
        </button>
      </h2>
      {state.error ? (
        // it still opens: the chart asks again, and for fewer days
        !open && <p className="muted small">{problemText(state.error, t)}</p>
      ) : (
        !open && (
          <>
            <Spark scores={points.map((p) => p.score)} />
            <p className="spark-ends" aria-hidden="true">
              <span>
                {shortDate(points[0].at, lang)} {percent(points[0].score)}
              </span>
              <span>
                {last === points[points.length - 1] ? t("trend.today") : shortDate(last.at, lang)} {percent(last.score)}
              </span>
            </p>
          </>
        )
      )}
    </>
  );
}

/** The chart of the pass rate over 7, 30 or 90 days, one point a day, with a mark under each day that changed something. */
function Trend({ month }: { month: Async<{ points: TrendPoint[] }> }) {
  const { t } = useI18n();
  const [days, setDays] = useState(30);
  const other = useAsync(() => (days === 30 ? Promise.resolve(null) : api.trend(days)), [days]);
  const state = days === 30 ? month : other;
  const points = sinceFirst(state.data?.points ?? []);
  return (
    <div className="trend-chart" id="trend">
      <div className="titlebar">
        <p className="muted small">{t("overview.trendHelp")}</p>
        <div className="segmented" role="group" aria-label={t("overview.trend")}>
          {[7, 30, 90].map((d) => (
            <button key={d} aria-pressed={days === d} onClick={() => (days === d && state.error ? state.reload() : setDays(d))}>
              {t("trend.days", { n: d })}
            </button>
          ))}
        </div>
      </div>
      {state.error ? (
        <p className="error-text">{problemText(state.error, t)}</p>
      ) : !state.data ? (
        <Skeleton height={220} />
      ) : points.length < 2 ? (
        <Empty>{t("trend.none")}</Empty>
      ) : (
        <TrendChart
          label={t("overview.trend")}
          points={points.map((p) => ({ at: p.at, score: p.score, detail: p.hosts === 0 ? "" : t("trend.detail", { hosts: p.hosts, failing: p.failing }), worse: p.worse, fixed: p.fixed }))}
        />
      )}
      <p className="muted small">{t("overview.scoreHelp")}</p>
    </div>
  );
}

/** The heading of a part of the overview: what it is, how to read it, and the page that has all of it. */
function PartHead({ title, help, children }: { title: string; help?: string; children?: ReactNode }) {
  return (
    <div className="part-head">
      <h2>{title}</h2>
      {help && <p className="muted small">{help}</p>}
      {children}
    </div>
  );
}

/** The failing controls in the order to fix them, severity times the hosts that fail, with what each adds to the pass rate. A line is a
 * link to how to fix it, and to the hosts by name. */
function FixFirst({ o }: { o: Overview }) {
  const { t, lang } = useI18n();
  const list = o.topFailing;
  return (
    <section>
      <PartHead title={t("overview.fixFirst")} help={list.length > 0 ? t("overview.fixFirstHelp") : undefined}>
        {list.length > 0 && <a href="#/fix">{t("overview.viewAll")}</a>}
      </PartHead>
      {list.length === 0 ? (
        <NothingFails counts={o.counts} />
      ) : (
        <ol className="fixfirst">
          {list.map((c) => (
            <li key={`${c.profile}/${c.id}`}>
              <a className="row-link" href={fixAddress(c)}>
                <Severity value={c.severity} bare />
                <span className="id">{c.id}</span>
                <span className="fixfirst-title">{ctitle(c, lang)}</span>
                <span className="fixfirst-hosts">{t("profile.hosts", c.hosts)}</span>
                <span className="gain" title={t("fix.gainHelp")}>
                  {(c.gain ?? 0) > 0 && (
                    <>
                      <span className="sr-only">{t("overview.score")} </span>
                      {t("overview.gain", { n: points(c.gain ?? 0) })}
                    </>
                  )}
                </span>
              </a>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

/** No control fails: that is all, or there are results that nobody knows yet, which come next. */
function NothingFails({ counts }: { counts: Counts }) {
  const { t } = useI18n();
  const left = counts.ERROR ? { text: t("overview.noneErrors"), href: errorControls, to: t("overview.toErrors") } : counts.MANUAL ? { text: t("overview.noneManual"), href: "#/controls", to: t("overview.toControls") } : null;
  if (!left) return <Empty>{t("fix.none")}</Empty>;
  return (
    <Empty>
      <p>{left.text}</p>
      <a className="button" href={left.href}>
        {left.to}
      </a>
    </Empty>
  );
}

type Change = { key: string; at: string; href: string; host: string; what: string; id?: string; kind?: "regressed" | "fixed"; status?: Status };

/** What changed lately, newest first: controls that got worse or were fixed, and hosts that stopped reporting. */
function Changes({ o }: { o: Overview }) {
  const { t, lang } = useI18n();
  const now = useNow();
  const control = (kind: "regressed" | "fixed") => (r: RegressedControl): Change => ({
    kind, key: `${r.status}/${r.hostId}/${r.profile}/${r.id}`, at: r.receivedAt, href: hostAddress(r.hostId, { control: controlKey(r) }), host: r.host, what: ctitle(r, lang), id: r.id, status: r.status,
  });
  const silent = o.silentHosts.map((h): Change => ({
    key: `silent/${h.id}`, at: h.lastScanAt, href: hostAddress(h.id), host: h.name, what: t("change.staleWhat", silentDays(Date.parse(h.lastScanAt), now)),
  }));
  // A share for each kind, so that a burst of regressions does not hide the fixes and the silent hosts.
  const all = [...o.recentRegressions.slice(0, 5).map(control("regressed")), ...(o.recentFixes ?? []).slice(0, 3).map(control("fixed")), ...silent].sort((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : 0));
  return (
    <section>
      <PartHead title={t("overview.changes")} help={all.length > 0 ? t("overview.changesHelp") : undefined} />
      {all.length === 0 ? (
        <Empty>{t("overview.noChanges")}</Empty>
      ) : (
        <ul className="changes">
          {all.map((c) => (
            <li key={c.key}>
              <a className="row-link" href={c.href}>
                {c.status ? <StatusSign status={c.status} /> : <IconSilent />}
                <span className="changes-host">{c.host}</span>
                {/* a silent host says how long already */}
                <span className="changes-when">{c.kind && `${t(`change.${c.kind}`)} · ${ago(c.at, now, t)}`}</span>
                <span className="changes-what">
                  {c.id && <span className="id">{c.id}</span>} {c.what}
                </span>
              </a>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** The results of a host, or of one area of it, as a bar where only what fails stands out, and how many those are. */
function HostBar({ counts }: { counts?: Counts }) {
  if (!counts) return null;
  const bad = (counts.FAIL ?? 0) + (counts.ERROR ?? 0);
  return (
    <div className="hostbar">
      <StatusBar counts={counts} thin />
      {/* the bar says it to a screen reader */}
      <span aria-hidden="true">{bad || ""}</span>
    </div>
  );
}

/** The hosts with the lowest pass rate, each with its results by area. A profile without areas (a policy pack's) has one bar for all
 * of a host's results, and so has every host on a phone. */
function LowestHosts({ o }: { o: Overview }) {
  const { t } = useI18n();
  const now = useNow();
  const list = o.lowestHosts;
  const areas = [...AREAS, "other"].filter((a) => list.some((h) => h.areas?.[a]));
  return (
    <section className="card flush">
      <PartHead title={t("overview.hosts")} help={o.hosts > list.length ? t("overview.hostsHelpSome", { n: list.length, total: o.hosts }) : t("overview.hostsHelp")}>
        <a href={hostsAddress({ q: "", filter: "", sort: "score", label: "" })}>{t("overview.viewAll")}</a>
      </PartHead>
      <table className={`lowest${areas.length > 0 ? " by-area" : ""}`}>
        <thead>
          <tr>
            <th scope="col">{t("hosts.name")}</th>
            <th scope="col" className="num">
              {t("overview.score")}
            </th>
            <th scope="col" className="lowest-all">
              {t("hosts.status")}
            </th>
            {areas.map((a) => (
              <th key={a} scope="col" className={`lowest-area area-${a}`} title={t(`area.${a}`)}>
                {t(`areaShort.${a}`)}
              </th>
            ))}
            <th scope="col" className="num">
              {t("overview.lastResult")}
            </th>
          </tr>
        </thead>
        <tbody>
          {list.map((h: OverviewHost) => (
            <tr key={h.id}>
              <td>
                <a className="hostname" href={`#/hosts/${h.id}`}>
                  {h.name}
                </a>
                {h.os && <div className="muted small">{h.os}</div>}
              </td>
              <td className="num">
                <Score score={h.score} />
              </td>
              <td className="lowest-all">
                <HostBar counts={h.counts} />
              </td>
              {areas.map((a) => (
                <td key={a} className="lowest-area">
                  <HostBar counts={h.areas?.[a]} />
                </td>
              ))}
              <td className="num">
                <LastResult host={h} now={now} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

/** Every standard the hosts are scanned with, each with its pass rate; choosing one shows its numbers on every page. One that no host was
 * scanned with for long keeps its results, and says how old they are. */
function Standards() {
  const { t, lang } = useI18n();
  const now = useNow();
  const { list, selected, select } = useProfile();
  const several = fleetUses(list).length > 1;
  // Asked again with the overview, so that the line of the shown standard agrees with the numbers above it.
  const fresh = useAsync(() => (several ? api.profiles() : Promise.resolve(null)), [several]);
  const used = fleetUses(fresh.data ?? list);
  if (used.length < 2) return null; // one standard: the page is all about it
  return (
    <section className="card flush">
      <PartHead title={t("overview.standards")} help={t("overview.standardsHelp")} />
      <ul className="standards">
        {used.map((p) => (
          <li key={p.id}>
            <button className="standard" aria-pressed={p.id === selected} onClick={() => select(p.id)}>
              <span className="standard-name">
                {p.id} {p.id === selected && <Tag>{t("standard.shown")}</Tag>}
              </span>
              {/* a profile that has only some of its standard's controls says so */}
              <span className="standard-part">
                {[p.fleet.lastScanAt && now - Date.parse(p.fleet.lastScanAt) > STALE_DAYS * 86400000 && t("standard.last", { ago: ago(p.fleet.lastScanAt, now, t) }), (lang === "ko" && p.titleKo) || p.title, p.standardControls && p.controls && p.controls < p.standardControls && t("standard.coverage", { n: p.controls, total: p.standardControls })]
                  .filter(Boolean)
                  .join(" · ")}
              </span>
              <span className="standard-hosts">{t("standard.failing", { n: p.fleet.failing, hosts: p.fleet.hosts })}</span>
              <Score score={p.fleet.score} />
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
