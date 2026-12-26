import { Fragment, type ReactNode, useState } from "react";
import { api, problemText } from "../lib/api";
import { imagesOnly, useProfile } from "../lib/profile";
import { type Async, useAsync, useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { ago, AREAS, ctitle, fixAddress, fleetUses, hostsAddress, percent, points, shortDate, topThree } from "../lib/format";
import { controlKey, hostAddress } from "../lib/hostView";
import { Await, Empty, LastResult, Loading, NoHosts, PageHeader, RowsSkeleton, Score, Severity, Skeleton, StatusBar, StatusLegend, StatusSign, Tag } from "../components/ui";
import { IconChevron, IconSearch } from "../components/icons";
import { Spark, TrendChart, trendSummary } from "../components/charts";
import { GettingStarted } from "../components/start";
import type { Counts, FailingControl, Overview, OverviewHost, RegressedControl, Status, TrendPoint } from "../lib/types";

export const STALE_DAYS = 7;

/** How many controls the "fix first" table shows. */
const FIX_FIRST = 7;

/** The first page: how the hosts are, what to fix first, what changed, and the hosts that need it most. Everything but the trend comes
 * in one answer; the trend takes the server longer, so it is asked for after it. */
export function OverviewPage() {
  const { t } = useI18n();
  const { list, selected } = useProfile();
  const state = useAsync(() => api.overview(STALE_DAYS), []);
  return (
    <>
      {/* nothing to find among no hosts; the list has those of the other profiles too */}
      <PageHeader title={t("overview.title")} actions={!state.data || state.data.hosts || state.data.hostsOther ? <FindHost /> : undefined} />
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
              <Summary o={o} />
              <div className="overview-work">
                <FixFirst o={o} />
                <Changes o={o} />
              </div>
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
    <div className="stack">
      <div className="card">
        <Loading>
          <Skeleton height={78} />
        </Loading>
      </div>
      <div className="overview-work">
        <div className="card flush">
          <RowsSkeleton rows={18} />
        </div>
        <div className="card flush">
          <RowsSkeleton rows={14} />
        </div>
      </div>
    </div>
  );
}

/** From the overview straight to the hosts whose name has a text; the list of hosts has a search box of its own. */
function FindHost() {
  const { t } = useI18n();
  return (
    <form
      className="search"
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

/** The pass rate with the counts behind it, how many hosts it is about, and its trend. */
function Summary({ o }: { o: Overview }) {
  const { t } = useI18n();
  const after = topThree(o);
  const [open, setOpen] = useState(false);
  const month = useAsync(() => api.trend(30), []);
  const hosts = (filter: "failing" | "stale", text: string) => <a href={hostsAddress({ q: "", filter, sort: "name", label: "" })}>{text}</a>;
  return (
    <section className="card" aria-label={t("overview.score")}>
      <div className="summary">
        <div className="summary-rate">
          <div className="muted small">{t("overview.score")}</div>
          <div className="rate">{percent(o.score)}</div>
          {after !== null && <div className="muted small">{t("overview.topThree", { score: percent(after) })}</div>}
        </div>
        <div className="summary-counts">
          <StatusLegend counts={o.counts} />
          <StatusBar counts={o.counts} />
          <p className="muted small">
            {o.hostsFailing === 0 ? t("overview.noneFailing") : hosts("failing", o.hosts === 1 ? t("overview.failingOnly") : t("overview.failing", { n: o.hostsFailing, total: o.hosts }))}
            {o.hostsStale > 0 && <> · {hosts("stale", t("overview.stale", { n: o.hostsStale, days: o.staleAfterDays }))}</>}
          </p>
          {o.hostsOther ? <p className="muted small">{t("profile.other", { n: o.hostsOther })}</p> : null}
          {/* the chart says how the rate is counted; a new server has no chart to open yet */}
          {month.data && sinceFirst(month.data.points).length < 2 && <p className="muted small">{t("overview.scoreHelp")}</p>}
        </div>
        <TrendButton state={month} open={open} toggle={() => setOpen(!open)} />
      </div>
      {open && <Trend month={month} />}
    </section>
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
  const head = (
    <span className="spark-head">
      <span>{t("overview.trend")}</span>
      <IconChevron open={open} />
    </span>
  );
  if (state.error) {
    // it still opens: the chart asks again, and for fewer days
    return (
      <button className="summary-trend spark-button" aria-expanded={open} aria-controls="trend" onClick={toggle}>
        {head}
        <span>{problemText(state.error, t)}</span>
      </button>
    );
  }
  if (!state.data) {
    return (
      <div className="summary-trend">
        <Skeleton height={64} />
      </div>
    );
  }
  const points = sinceFirst(state.data.points);
  if (points.length < 2) return <p className="summary-trend muted small">{t("trend.none")}</p>; // one day is a dot, not a trend
  const last = points.filter((p) => p.score !== null).at(-1) ?? points[0];
  return (
    <button className="summary-trend spark-button" aria-expanded={open} aria-controls="trend" onClick={toggle}>
      {head}
      {/* the line in words, for a screen reader */}
      <span className="sr-only">. {trendSummary(points, t("trend.last", 30), (iso) => shortDate(iso, lang), t)}</span>
      <Spark scores={points.map((p) => p.score)} />
      <span className="spark-ends" aria-hidden="true">
        <span>
          {shortDate(points[0].at, lang)} {percent(points[0].score)}
        </span>
        <span>
          {last === points[points.length - 1] ? t("trend.today") : shortDate(last.at, lang)} {percent(last.score)}
        </span>
      </span>
    </button>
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
    <div className="summary-chart" id="trend">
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

/** The failing controls in the order to fix them: severity times the hosts that fail, with what each adds to the pass rate. */
function FixFirst({ o }: { o: Overview }) {
  const { t, lang } = useI18n();
  const list = o.topFailing.slice(0, FIX_FIRST);
  return (
    <section className="card flush">
      <PartHead title={t("overview.fixFirst")} help={list.length > 0 ? t("overview.fixFirstHelp") : undefined}>
        {list.length > 0 && (
          <a className="small" href="#/fix">
            {t("overview.viewAll")}
          </a>
        )}
      </PartHead>
      {list.length === 0 ? (
        <Empty>{t("fix.none")}</Empty>
      ) : (
        <table className="fixfirst">
          <thead>
            <tr>
              <th scope="col">
                <span className="sr-only">{t("overview.rank")}</span>
              </th>
              <th scope="col">{t("overview.control")}</th>
              <th scope="col">{t("fix.hosts")}</th>
              <th scope="col" className="num">
                {t("overview.score")}
              </th>
              <th scope="col">
                <span className="sr-only">{t("overview.howToFix")}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {list.map((c, i) => (
              <tr key={`${c.profile}/${c.id}`}>
                <td className="num muted">{i + 1}</td>
                <td>
                  <div className="fixfirst-title">{ctitle(c, lang)}</div>
                  <div className="facts">
                    <span className="id">{c.id}</span>
                    <Severity value={c.severity} />
                  </div>
                </td>
                <td>
                  <FailingHosts c={c} />
                </td>
                <td className="num score">{(c.gain ?? 0) > 0 && t("overview.gain", { n: points(c.gain ?? 0) })}</td>
                <td className="num">
                  {/* the links read the same: their names say the control (after the words they show, which voice control uses) */}
                  <a href={fixAddress(c)} aria-label={`${t("overview.howToFix")}: ${c.id} ${ctitle(c, lang)}`}>
                    {t("overview.howToFix")}
                  </a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

/** How many hosts fail a control, and the first of them by name. */
function FailingHosts({ c }: { c: FailingControl }) {
  const { t } = useI18n();
  const more = c.hosts - c.failingHosts.length;
  return (
    <>
      <div className="score">
        <span className="phone-label">{t("overview.failsOn")}</span> {t("overview.hostCount", c.hosts)}
      </div>{" "}
      <div className="muted small names">
        {c.failingHosts.map((h, i) => (
          <Fragment key={h.id}>
            <span className="name">
              {h.name}
              {i < c.failingHosts.length - 1 && ","}
            </span>{" "}
          </Fragment>
        ))}
        {more > 0 && <span className="names-more">{t("overview.andMore", more)}</span>}
      </div>
    </>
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
    key: `silent/${h.id}`, at: h.lastScanAt, href: hostAddress(h.id), host: h.name, what: t("change.staleWhat", Math.max(1, Math.floor((now - Date.parse(h.lastScanAt)) / 86400000))),
  }));
  // A share for each kind, so that a burst of regressions does not hide the fixes and the silent hosts.
  const all = [...o.recentRegressions.slice(0, 5).map(control("regressed")), ...(o.recentFixes ?? []).slice(0, 3).map(control("fixed")), ...silent].sort((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : 0));
  return (
    <section className="card flush">
      <PartHead title={t("overview.changes")} help={all.length > 0 ? t("overview.changesHelp") : undefined} />
      {all.length === 0 ? (
        <Empty>{t("overview.noChanges")}</Empty>
      ) : (
        <ul className="changes">
          {all.map((c) => (
            <li key={c.key}>
              {c.status ? <StatusSign status={c.status} /> : <span className="silent" aria-hidden="true" />}
              <span className="changes-what">
                <a className="hostname" href={c.href}>
                  {c.host}
                </a>{" "}
                {c.id && <span className="id">{c.id}</span>} {c.what}
              </span>
              {/* a silent host says how long already */}
              {c.kind && (
                <span className="muted small">
                  {t(`change.${c.kind}`)} · {ago(c.at, now, t)}
                </span>
              )}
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
        <a className="small" href={hostsAddress({ q: "", filter: "", sort: "score", label: "" })}>
          {t("overview.viewAll")}
        </a>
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
              <span className="muted small">{t("standard.failing", { n: p.fleet.failing, hosts: p.fleet.hosts })}</span>
              <Score score={p.fleet.score} />
              {/* a profile that has only some of its standard's controls says so */}
              <span className="standard-part muted small">
                {[p.fleet.lastScanAt && now - Date.parse(p.fleet.lastScanAt) > STALE_DAYS * 86400000 && t("standard.last", { ago: ago(p.fleet.lastScanAt, now, t) }), (lang === "ko" && p.titleKo) || p.title, p.standardControls && p.controls && p.controls < p.standardControls && t("standard.coverage", { n: p.controls, total: p.standardControls })]
                  .filter(Boolean)
                  .join(" · ")}
              </span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
