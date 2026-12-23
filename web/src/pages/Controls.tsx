import { Fragment, useMemo, useState } from "react";
import { api, problemText } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { compareControls, controlAddress, controlsAddress, ctitle, filterChoices, localized, matchesControl, parseControlsView } from "../lib/format";
import { controlKey, hostAddress } from "../lib/hostView";
import { lastListAddress, useListAddress } from "../lib/listAddress";
import { Await, ControlFilters, ControlsHeader, Empty, ImagesOnly, Inline, NoResults, SearchBox, Severity, Skeleton, StatusBar, StatusChips, StatusSign, Tag, useNoResults } from "../components/ui";
import { STATUSES, type ControlHost, type ControlInfo, type Status } from "../lib/types";
import { ruleScan, useCheckRules } from "../components/checks";
import { WaiverPanel } from "../components/waiver";
import { Done, WaiveOnServer, WaiverSource, useOpener } from "../components/serverWaiver";
import { actorName, waivableHosts, waiversAddress } from "../lib/serverWaiver";
import { useSession } from "../lib/session";
import { profileOf, usableProfile, type WaiverHost } from "../lib/waiver";
import { imagesOnly, useProfile } from "../lib/profile";
import { STALE_DAYS } from "./Overview";

export function ControlsPage() {
  const { t, lang } = useI18n();
  const state = useAsync(() => api.controls(), []);
  const nothing = useNoResults();
  const { list, selected } = useProfile();
  const [initial] = useState(() => parseControlsView(location.hash));
  const [q, setQ] = useState(initial.q);
  const [failing, setFailing] = useState(initial.failing);
  const [severity, setSeverity] = useState(initial.severity);
  const [area, setArea] = useState(initial.area);
  // The filters are in the address, as on the host list.
  useListAddress(
    "controls",
    { q, failing, severity, area },
    (v) => {
      setQ(v.q);
      setFailing(v.failing);
      setSeverity(v.severity);
      setArea(v.area);
    },
    parseControlsView,
    controlsAddress,
  );
  const choices = useMemo(() => filterChoices(state.data?.controls ?? []), [state.data]);
  // a severity or area from the address that these controls do not have filters nothing: the select could not clear it
  const shownSeverity = choices.severities.includes(severity) ? severity : "";
  const shownArea = choices.areas.includes(area) ? area : "";
  const rows = useMemo(
    () =>
      (state.data?.controls ?? [])
        .filter((c) => (!failing || (c.counts.FAIL ?? 0) > 0) && matchesControl(c, { q, severity: shownSeverity, area: shownArea }))
        .sort((a, b) => (b.counts.FAIL ?? 0) - (a.counts.FAIL ?? 0) || compareControls({ status: "PASS", severity: a.severity, id: a.id }, { status: "PASS", severity: b.severity, id: b.id })),
    [state.data, q, failing, shownSeverity, shownArea],
  );
  return (
    <>
      <ControlsHeader view="controls" subtitle={t("controls.subtitle")} />
      <section className="card flush" aria-label={t("controls.view.controls")}>
        <div className="toolbar">
          <SearchBox label={t("controls.search")} value={q} onChange={setQ} />
          <div className="segmented" role="group" aria-label={t("filter.show")}>
            <button aria-pressed={!failing} onClick={() => setFailing(false)}>
              {t("filter.all")}
            </button>
            <button aria-pressed={failing} onClick={() => setFailing(true)}>
              {t("controls.failingOnly")}
            </button>
          </div>
          <ControlFilters {...choices} severity={shownSeverity} area={shownArea} onSeverity={setSeverity} onArea={setArea} />
        </div>
        <Await state={state} skeleton={<div className="pad"><Skeleton height={260} /></div>}>
          {() =>
            nothing ? (
              <NoResults />
            ) : state.data?.controls.length === 0 && imagesOnly(list, selected) ? (
              // no host result of the profile now, not only when the profile list (reloaded every few minutes) was fetched
              <Empty>
                <ImagesOnly text={t("controls.imagesOnly")} />
              </Empty>
            ) : rows.length === 0 ? (
              <Empty>{t("controls.noMatch")}</Empty>
            ) : (
              <div className="table-wrap">
                <table className="controltable">
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>{t("controls.title")}</th>
                      <th>{t("filter.severity")}</th>
                      <th>{t("controls.hosts")}</th>
                      <th className="num">{t("status.FAIL")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((c) => (
                      <tr key={`${c.profile}/${c.id}`} className="clickable" onClick={() => (location.hash = controlAddress(c.profile, c.id))}>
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
                        <td className="num">
                          <span className="phone-label muted small">{t("status.FAIL")} </span>
                          {c.counts.FAIL ? <strong>{c.counts.FAIL}</strong> : <span className="muted">0</span>}
                        </td>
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

function CheckCards({ profile, id, info, scanId, fails }: { profile: string; id: string; info: ControlInfo | null; scanId: number | undefined; fails?: Record<string, number> }) {
  const { t, lang } = useI18n();
  return useCheckRules(profile, id, info, scanId).map((ch) => (
    <section className="card" key={ch.id}>
      <h2>
        {ctitle(ch, lang)} <span className="id">{ch.id}</span>
        {fails?.[ch.id] ? <span className="muted small"> · {t("controls.failsOn", fails[ch.id])}</span> : null}
      </h2>
      {[
        ["controls.what", localized(lang, ch.description, ch.descriptionKo), "prose"],
        ["controls.why", localized(lang, ch.rationale, ch.rationaleKo), "prose"],
        ["controls.fix", localized(lang, ch.remediation, ch.remediationKo), "prose remedy"],
      ].map(
        ([key, text, cls]) =>
          text && (
            <Fragment key={key}>
              <h3>{t(key as "controls.what")}</h3>
              <p className={cls}><Inline text={text} /></p>
            </Fragment>
          ),
      )}
    </section>
  ));
}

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

export function ControlPage({ profile, id }: { profile: string; id: string }) {
  const { t, lang } = useI18n();
  const state = useAsync(() => api.control(profile, id, STALE_DAYS), [profile, id]);
  const session = useSession();
  const [shown, setShown] = useState<Set<Status>>(new Set(["FAIL", "ERROR", "MANUAL", "WAIVED"]));
  const [waiving, setWaiving] = useState<"" | "server" | "yaml">("");
  const [done, setDone] = useState<{ hosts: number; expires: string; batch: string } | null>(null);
  const openServer = useOpener(waiving === "server");
  const openYaml = useOpener(waiving === "yaml");
  return (
    <>
      <p className="crumb">
        <a href={lastListAddress("controls")}>{t("controls.back")}</a>
      </p>
      <Await state={state} notFound={t("controls.notFound")} notFoundTitle={t("controls.notFoundTitle")}>
        {({ control: c, info }) => {
          const toggle = (s: Status) =>
            setShown((prev) => {
              const next = new Set(prev);
              if (next.has(s)) next.delete(s);
              else next.add(s);
              return next;
            });
          const hosts = c.hosts.filter((h) => shown.has(h.status));
          const waivable = waivableHosts(c.hosts);
          const open = (what: "server" | "yaml") => {
            setDone(null);
            setWaiving(what);
          };
          return (
            <div className="stack">
              <header className="card">
                <div className="titlebar">
                  <h1>
                    <span className="id">{c.id}</span> {ctitle({ title: c.title, titleKo: c.titleKo ?? info?.titleKo }, lang)}
                  </h1>
                  <Severity value={c.severity} />
                </div>
                <p className="muted small">{c.profile}</p>
                <StatusBar counts={c.counts} legend />
              </header>

              {info?.manual && (
                <section className="card">
                  <h2>{t("controls.review")}</h2>
                  <p>{localized(lang, info.manual, info.manualKo)}</p>
                </section>
              )}
              <CheckCards profile={c.profile} id={c.id} info={info} scanId={ruleScan(c.hosts)} fails={c.checkFails} />

              <section className="card flush">
                <div className="toolbar">
                  <h2>{t("controls.onHosts")}</h2>
                  <StatusChips statuses={STATUSES.filter((s) => (c.counts[s] ?? 0) > 0)} counts={c.counts} shown={shown} onToggle={toggle} />
                  {session.canWaive && waivable.length > 0 && !waiving && (
                    <button className="compact" ref={openServer} onClick={() => open("server")}>
                      {t("swaiver.open")}
                    </button>
                  )}
                  {(c.counts.FAIL ?? 0) > 0 && !waiving && (
                    <button className="compact" ref={openYaml} onClick={() => open("yaml")}>
                      {t("waiver.openFailing")}
                    </button>
                  )}
                </div>
                {waiving === "yaml" && (
                  <div className="pad">
                    <ControlWaiver profile={c.profile} id={c.id} hosts={c.hosts} onClose={() => setWaiving("")} />
                  </div>
                )}
                {waiving === "server" && (
                  <div className="pad">
                    <WaiveOnServer
                      profile={c.profile}
                      control={c.id}
                      hosts={waivable}
                      pick
                      left={(c.counts.FAIL ?? 0) + (c.counts.MANUAL ?? 0) - waivable.length}
                      onDone={(n, expires, batch) => {
                        setWaiving("");
                        setDone({ hosts: n, expires, batch });
                        state.reload();
                      }}
                      onStale={() => {
                        setWaiving("");
                        state.reload();
                      }}
                      onClose={() => setWaiving("")}
                    />
                  </div>
                )}
                {done && (
                  <div className="pad">
                    <Done key={done.batch}>
                      {t("swaiver.doneHosts", { n: done.hosts, expires: done.expires })} <a href={waiversAddress({ batch: done.batch })}>{t("swaiver.manage")}</a>
                    </Done>
                  </div>
                )}
                {hosts.length === 0 ? (
                  <Empty>{t("overview.none")}</Empty>
                ) : (
                  <ul className="hostlist">
                    {hosts.map((h) => (
                      <li key={h.hostId}>
                        <StatusSign status={h.status} />
                        <a className="hostname" href={hostAddress(h.hostId, { control: controlKey(c) })}>
                          {h.host}
                        </a>
                        {h.stale && <Tag>{t("stale")}</Tag>}
                        {h.status === "WAIVED" && (
                          <span className="waived-by muted small">
                            <WaiverSource waiver={h.waiver} />
                            {h.waiver?.source === "server" && <span>{t("swaiver.brief", { reason: h.waiver.reason ?? "", expires: h.waiver.expires ?? "", who: actorName(h.waiver.createdBy, t) })}</span>}
                          </span>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>
          );
        }}
      </Await>
    </>
  );
}
