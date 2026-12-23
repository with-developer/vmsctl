import { useMemo, useState } from "react";
import { api, problemText } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { type ControlSort, type ControlStatusFilter, type ControlsView, controlAddress, controlsAddress, ctitle, filterChoices, firstShown, matchesControl, mostFailing, parseControlsView } from "../lib/format";
import { controlKey } from "../lib/hostView";
import { lastListAddress, useListAddress } from "../lib/listAddress";
import { Await, ControlFilters, ControlsHeader, Empty, ImagesOnly, NoResults, SearchBox, SelectField, Severity, Skeleton, StatusBar, StatusChips, StatusSign, useNoResults } from "../components/ui";
import type { ControlDetail, ControlHost, ControlInfo, ControlSummary, Status } from "../lib/types";
import { ControlHead, ControlParts, hostOrder } from "../components/control";
import { WaiverPanel } from "../components/waiver";
import { Done, WaiveOnServer, useOpener } from "../components/serverWaiver";
import { waivableHosts, waiversAddress } from "../lib/serverWaiver";
import { useSession } from "../lib/session";
import { profileOf, usableProfile, type WaiverHost } from "../lib/waiver";
import { imagesOnly, useProfile } from "../lib/profile";
import { STALE_DAYS } from "./Overview";

const passesStatus = (c: ControlSummary, status: ControlStatusFilter): boolean => !status || (c.counts[status === "failing" ? "FAIL" : "ERROR"] ?? 0) > 0;

export function ControlsPage() {
  const { t, lang } = useI18n();
  const state = useAsync(() => api.controls(), []);
  const nothing = useNoResults();
  const { list, selected } = useProfile();
  // The filters and the order are in the address, as on the host list.
  const [view, setView] = useState(() => parseControlsView(location.hash));
  const change = (some: Partial<ControlsView>) => setView((v) => ({ ...v, ...some }));
  useListAddress("controls", view, setView, parseControlsView, controlsAddress);
  const all = useMemo(() => state.data?.controls ?? [], [state.data]);
  const choices = useMemo(() => filterChoices(all), [all]);
  // a severity or area from the address that these controls do not have filters nothing: the select could not clear it
  const severity = choices.severities.includes(view.severity) ? view.severity : "";
  const area = choices.areas.includes(view.area) ? view.area : "";
  const found = useMemo(() => all.filter((c) => matchesControl(c, { q: view.q, severity, area })), [all, view.q, severity, area]);
  const rows = useMemo(
    () => found.filter((c) => passesStatus(c, view.status)).sort(view.sort === "id" ? (a, b) => a.id.localeCompare(b.id, undefined, { numeric: true }) : mostFailing),
    [found, view.status, view.sort],
  );
  const statuses: [ControlStatusFilter, string][] = [
    ["", t("filter.all")],
    ["failing", t("status.FAIL")],
    ["error", t("status.ERROR")],
  ];
  return (
    <>
      <ControlsHeader view="controls" subtitle={t("controls.subtitle")} />
      <section className="card flush" aria-label={t("controls.view.controls")}>
        <div className="toolbar">
          <SearchBox label={t("controls.search")} value={view.q} onChange={(q) => change({ q })} />
          <div className="segmented" role="group" aria-label={t("filter.show")}>
            {statuses.map(([status, text]) => (
              <button key={status} aria-pressed={view.status === status} onClick={() => change({ status })}>
                {text} {state.data && <span className="count">{found.filter((c) => passesStatus(c, status)).length}</span>}
              </button>
            ))}
          </div>
          <ControlFilters {...choices} severity={severity} area={area} onSeverity={(v) => change({ severity: v })} onArea={(v) => change({ area: v })} />
          <SelectField
            label={t("hosts.sortBy")}
            value={view.sort}
            options={[
              ["failing", t("controls.sortFailing")],
              ["id", t("controls.sortId")],
            ]}
            onChange={(sort) => change({ sort: sort as ControlSort })}
          />
        </div>
        <Await state={state} skeleton={<div className="pad"><Skeleton height={260} /></div>}>
          {() =>
            nothing ? (
              <NoResults />
            ) : all.length === 0 && imagesOnly(list, selected) ? (
              // no host result of the profile now, not only when the profile list (reloaded every few minutes) was fetched
              <Empty>
                <ImagesOnly text={t("controls.imagesOnly")} />
              </Empty>
            ) : rows.length === 0 ? (
              <Empty>
                <p>{t(view.status === "failing" && found.length === all.length ? "fix.none" : "controls.noMatch")}</p>
                {all.length > 0 && <button onClick={() => change({ q: "", status: "", severity: "", area: "" })}>{t("filter.clear")}</button>}
              </Empty>
            ) : (
              <div className="table-wrap">
                <table className="controltable">
                  <thead>
                    <tr>
                      <th scope="col">ID</th>
                      <th scope="col">{t("overview.control")}</th>
                      <th scope="col">{t("filter.severity")}</th>
                      <th scope="col">{t("controls.hosts")}</th>
                      {WORK.map((s) => (
                        <th scope="col" key={s} className="num">
                          {t(`status.${s}`)}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((c) => (
                      <tr key={controlKey(c)} className="clickable" onClick={() => (location.hash = controlAddress(c.profile, c.id))}>
                        <td className="id">{c.id}</td>
                        <td>
                          <a className="hostname" href={controlAddress(c.profile, c.id)} onClick={(e) => e.stopPropagation()}>
                            {ctitle(c, lang)}
                          </a>
                        </td>
                        <td>
                          <Severity value={c.severity} />
                        </td>
                        <td className="bar-cell">
                          <StatusBar counts={c.counts} thin />
                        </td>
                        {WORK.map((s) => (
                          <td key={s} className={`num${c.counts[s] ? "" : " none"}`}>
                            <span className="phone-label">
                              <StatusSign status={s} />{" "}
                            </span>
                            {(c.counts[s] ?? 0).toLocaleString(lang)}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          }
        </Await>
      </section>
    </>
  );
}

/** The statuses that need work, each with a column of the list. */
const WORK = ["FAIL", "ERROR", "MANUAL"] as const;

/** The most failing hosts a waiver lists: each one's latest result is read for its profile revision. */
const WAIVER_HOSTS = 100;

/** A waiver of the control on the hosts that fail it, for vmsctl.yaml: each host's revision of the profile from its latest result. */
function ControlWaiver({ profile, id, hosts, onClose }: { profile: string; id: string; hosts: ControlHost[]; onClose: () => void }) {
  const { t } = useI18n();
  const failing = useMemo(() => hosts.filter((h) => h.status === "FAIL").sort((a, b) => (a.host < b.host ? -1 : a.host > b.host ? 1 : 0)), [hosts]);
  const listed = failing.slice(0, WAIVER_HOSTS);
  const state = useAsync(
    async () => {
      const found: WaiverHost[] = [];
      const missing: string[] = [];
      // a few at a time: a large fleet does not ask for every result at once
      for (let i = 0; i < listed.length; i += 6) {
        // past the cache of the host pages, which these would push out
        const docs = await Promise.all(listed.slice(i, i + 6).map((h) => api.scanUncached(h.scanId)));
        docs.forEach((doc, j) => {
          const h = listed[i + j];
          const p = profileOf(doc, profile);
          // a host whose result gives no usable revision is named, and the others still get their waiver
          if (p && usableProfile(profile, p.revision, p.digest)) found.push({ name: h.host, revision: p.revision, digest: p.digest });
          else missing.push(h.host);
        });
      }
      return { found, missing };
    },
    [listed.map((h) => h.scanId).join(","), profile],
    false,
  );
  return (
    <WaiverPanel
      profile={profile}
      control={id}
      hosts={state.data?.found ?? null}
      missing={state.data?.missing}
      capped={failing.length > WAIVER_HOSTS ? WAIVER_HOSTS : 0}
      error={state.error ? problemText(state.error, t) || t("error") : undefined}
      onClose={onClose}
    />
  );
}

/** From how many hosts on a search box is worth its place. */
const SEARCH_FROM = 20;

export function ControlPage({ profile, id }: { profile: string; id: string }) {
  const { t } = useI18n();
  const state = useAsync(() => api.control(profile, id, STALE_DAYS), [profile, id]);
  // kept here: loading the control again after a waiver can fail, which takes the hosts away until it is there
  const [view, setView] = useState<HostsView>({ chosen: null, q: "", done: null });
  return (
    <>
      <p className="crumb">
        <a href={lastListAddress("controls")}>{t("controls.back")}</a>
      </p>
      <Await state={state} notFound={t("controls.notFound")} notFoundTitle={t("controls.notFoundTitle")}>
        {({ control, info }) => (
          <div className="stack">
            <ControlHead c={control} info={info} as="h1" />
            <ControlHosts c={control} info={info} view={view} change={(some) => setView((v) => ({ ...v, ...some }))} reload={state.reload} />
          </div>
        )}
      </Await>
    </>
  );
}

interface HostsView {
  /** the statuses chosen; null for those shown at first */
  chosen: Set<Status> | null;
  q: string;
  /** the waivers just made */
  done: { hosts: number; expires: string; batch: string } | null;
}

type ControlHostsProps = { c: ControlDetail; info: ControlInfo | null; view: HostsView; change: (some: Partial<HostsView>) => void; reload: () => void };

/** The hosts of a control with the filters for them and the waivers to make, and how to fix it beside them. */
function ControlHosts({ c, info, view: { chosen, q, done }, change, reload }: ControlHostsProps) {
  const { t } = useI18n();
  const session = useSession();
  const [waiving, setWaiving] = useState<"" | "server" | "yaml">("");
  const openServer = useOpener(waiving === "server");
  const openYaml = useOpener(waiving === "yaml");
  const shown = useMemo(() => chosen ?? firstShown(c.hosts), [chosen, c.hosts]);
  const hosts = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return c.hosts.filter((h) => shown.has(h.status) && h.host.toLowerCase().includes(needle)).sort(hostOrder);
  }, [c.hosts, shown, q]);
  const toggle = (s: Status) => {
    const next = new Set(shown);
    if (!next.delete(s)) next.add(s);
    change({ chosen: next });
  };
  const waivable = waivableHosts(c.hosts);
  const open = (what: "server" | "yaml") => {
    change({ done: null });
    setWaiving(what);
  };
  return (
    <div className="card flush">
      <h2 className="sr-only">{t("controls.hosts")}</h2> {/* over the title of a waiver's form */}
      <div className="toolbar">
        {c.hosts.length > SEARCH_FROM && <SearchBox label={t("matrix.search")} value={q} onChange={(q) => change({ q })} />}
        <StatusChips counts={c.counts} shown={shown} onToggle={toggle} />
        {!waiving && (
          <div className="toolbar-actions">
            {session.canWaive && waivable.length > 0 && (
              <button ref={openServer} onClick={() => open("server")}>
                {t("swaiver.open")}
              </button>
            )}
            {(c.counts.FAIL ?? 0) > 0 && (
              <button ref={openYaml} onClick={() => open("yaml")}>
                {t("waiver.openFailing")}
              </button>
            )}
          </div>
        )}
      </div>
      {waiving === "yaml" && (
        <div className="pad part">
          <ControlWaiver profile={c.profile} id={c.id} hosts={c.hosts} onClose={() => setWaiving("")} />
        </div>
      )}
      {waiving === "server" && (
        <div className="pad part">
          <WaiveOnServer
            profile={c.profile}
            control={c.id}
            hosts={waivable}
            pick
            left={(c.counts.FAIL ?? 0) + (c.counts.MANUAL ?? 0) - waivable.length}
            onDone={(n, expires, batch) => {
              setWaiving("");
              change({ done: { hosts: n, expires, batch } });
              reload();
            }}
            onStale={() => {
              setWaiving("");
              reload();
            }}
            onClose={() => setWaiving("")}
          />
        </div>
      )}
      {done && (
        <div className="pad part">
          <Done key={done.batch}>
            {t("swaiver.doneHosts", { n: done.hosts, expires: done.expires })} <a href={waiversAddress({ batch: done.batch })}>{t("swaiver.manage")}</a>
          </Done>
        </div>
      )}
      <ControlParts
        c={c}
        info={info}
        hosts={hosts}
        as="h2"
        none={
          <>
            <p>{t("hosts.none")}</p>
            <button onClick={() => change({ q: "", chosen: null })}>{t("filter.clear")}</button>
          </>
        }
      />
    </div>
  );
}
