import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, api, problemText } from "../lib/api";
import { type Async, useAsync, useNow } from "../lib/hooks";
import { conclusion } from "../lib/conclusion";
import { useI18n } from "../lib/i18n";
import { ago, firstShown, hostsAddress, parseHostsView, parseRoute, percent } from "../lib/format";
import { HOST_TABS, type HostTab, controlKey, hostAddress, useHostView } from "../lib/hostView";
import { lastListAddress } from "../lib/listAddress";
import { useProfile } from "../lib/profile";
import { rovingMove } from "../lib/roving";
import { useSession } from "../lib/session";
import { SelectField } from "../components/fields";
import { AgentTag, Await, Empty, EmptyPanel, HostMeta, PageHeader, PageSkeleton, RowsSkeleton, SignedBadge, Tag } from "../components/ui";
import type { Diff, HostDetail, ScanRow } from "../lib/types";
import { type Filters, Controls } from "./HostControls";
import { CompareHosts, type ControlLink, DiffView, History, changesOf, ofProfiles } from "./HostHistory";
import { STALE_DAYS } from "./Overview";

/** A host or a container image: how it is, its controls, what changed since the scan before, and its history. */
export function HostPage({ id }: { id: number }) {
  const { t } = useI18n();
  // A reload keeps the page shown while it asks again, so that "scan now" can say the scan arrived (another host is another page: the
  // key of HostPage).
  const state = useAsync(() => api.host(id, STALE_DAYS), [id]);
  const image = state.data ? state.data.kind === "image" : parseRoute(location.hash)[0] === "images";
  return (
    <>
      <PageHeader back={image ? { href: lastListAddress("images"), text: t("host.backImages") } : { href: lastListAddress("hosts"), text: t("host.back") }} />
      <Await state={state} title={t(image ? "host.image" : "hosts.name")} skeleton={<PageSkeleton tabs row={37} />} notFoundTitle={t(image ? "images.notFoundTitle" : "host.notFoundTitle")}>
        {(h) => <HostBody h={h} reload={state.reload} />}
      </Await>
    </>
  );
}

function HostBody({ h, reload }: { h: HostDetail; reload: () => void }) {
  const { t } = useI18n();
  const image = h.kind === "image";
  const [view, go] = useHostView(h.id);
  const [filters, setFilters] = useState<Filters | null>(null); // null until something is filtered
  const shown = useMemo(() => filters ?? { q: "", area: "", shown: firstShown(h.controls) }, [filters, h.controls]);
  const [landing, setLanding] = useState(view.tab === "controls" && !view.with ? view.control : ""); // a link to a control leads to its row, from another page too
  const [latest, previous] = h.scans;
  const since = useAsync(() => (previous ? api.diff(previous.id, latest.id) : Promise.resolve(null as Diff | null)), [previous?.id, latest?.id], false);
  // The comparison covers the whole scans; the page shows the controls of the chosen profile.
  const changes = useMemo(() => since.data && ofProfiles(since.data, h.controls, h.controls.length), [h.controls, since.data]);
  const before = useMemo(() => (previous ? { scan: previous, diff: changes } : null), [previous, changes]);

  const known = useMemo(() => new Set(h.controls.map(controlKey)), [h.controls]);
  const link: ControlLink = { href: (key) => (known.has(key) ? hostAddress(h.id, { page: view.page, control: key }) : undefined), onOpen: setLanding };

  // The comparison with another host takes the place of the tabs until it is closed, or a line of it followed to its control.
  const canCompare = !DEMO && h.latestScan > 0 && !h.otherProfile;
  const [comparing, setComparing] = useState(false);
  const compareButton = useRef<HTMLButtonElement>(null);
  const openCompare = canCompare && (comparing || view.with > 0);
  const closeCompare = () => {
    setComparing(false);
    go({ with: 0 }, true);
    compareButton.current?.focus();
  };

  // the tabs are one tab stop: the arrows, Home and End choose a tab and move the focus to it (the WAI-ARIA tabs pattern)
  const tabButtons = useRef<(HTMLButtonElement | null)[]>([]);
  const tabKey = (e: React.KeyboardEvent) => {
    const to = rovingMove(e, { row: 0, col: HOST_TABS.indexOf(view.tab) }, 1, HOST_TABS.length, { wrap: true });
    if (!to) return;
    e.preventDefault();
    go({ tab: HOST_TABS[to.col], scan: 0 });
    tabButtons.current[to.col]?.focus();
  };
  const counts: Record<HostTab, number | undefined> = { controls: h.otherProfile ? undefined : h.controls.length, changes: changes && !h.otherProfile ? changesOf(changes) : undefined, history: h.scans.length };

  let panel: ReactNode;
  if (view.tab === "history") panel = <History host={h} scan={view.scan} setScan={(scan) => go({ scan }, true)} link={link} />;
  else if (h.otherProfile) panel = <OtherProfile profiles={h.profiles ?? []} />;
  else if (h.controls.length === 0) panel = <EmptyPanel>{t("host.noControls")}</EmptyPanel>;
  else if (view.tab === "changes") panel = <Changes state={since} diff={changes} previous={previous} waived={h.controls.some((c) => c.waiver?.source === "server")} link={link} />;
  else
    panel = (
      <>
        <Missing h={h} control={known.has(view.control) ? "" : view.control} />
        <Controls
          host={h}
          view={view}
          go={go}
          filters={shown}
          setFilters={setFilters}
          before={before}
          landing={landing}
          onLanded={() => setLanding("")}
          reload={reload}
        />
      </>
    );

  return (
    <div className="stack">
      <Head h={h} previous={previous} reload={reload}>
        {canCompare && (
          <button ref={compareButton} aria-expanded={openCompare} aria-controls={openCompare ? "host-compare" : undefined} onClick={() => (openCompare ? closeCompare() : setComparing(true))}>
            {t(image ? "cmp.titleImage" : "cmp.title")}
          </button>
        )}
        {!DEMO && h.latestScan > 0 && (
          <a className="button" href={api.scanCSV(h.latestScan)} download title={t("host.csv")}>
            CSV
          </a>
        )}
      </Head>
      {openCompare ? (
        <CompareHosts
          self={h}
          view={view}
          choose={(id) => {
            setComparing(id === 0); // chosen, the address keeps it open, and the back button closes it
            go({ with: id }, true);
          }}
          link={{
            ...link,
            onOpen: (key) => {
              setComparing(false);
              setLanding(key);
            },
          }}
          onClose={closeCompare}
        />
      ) : (
        <>
          <div className="tabs" role="tablist" aria-label={h.name} onKeyDown={tabKey}>
            {HOST_TABS.map((name, i) => (
              <button
                key={name}
                ref={(el) => {
                  tabButtons.current[i] = el;
                }}
                role="tab"
                id={`host-tab-${name}`}
                aria-selected={view.tab === name}
                aria-controls="host-tabpanel"
                tabIndex={view.tab === name ? 0 : -1}
                onClick={() => view.tab !== name && go({ tab: name, scan: 0 }, true)}
              >
                {t(`host.tab.${name}`)} {counts[name] !== undefined && <span className="count">{counts[name]}</span>}
              </button>
            ))}
          </div>
          <div role="tabpanel" id="host-tabpanel" aria-labelledby={`host-tab-${view.tab}`}>
            {panel}
          </div>
        </>
      )}
    </div>
  );
}

/** The address names a control that is not among those shown, as a link that somebody sent can: of another profile, or gone since. */
function Missing({ h, control }: { h: HostDetail; control: string }) {
  const { t } = useI18n();
  const { select } = useProfile();
  if (!control) return null;
  const profile = h.profiles?.find((p) => control.startsWith(`${p}/`));
  const id = control.slice(control.indexOf("/") + 1);
  const other = profile && !h.controls.some((c) => c.profile === profile);
  return (
    <div className="notice page-note">
      <p>{other ? t("host.linkOther", { control: id, profile }) : t("host.linkGone", { control: id })}</p>
      {other && <button onClick={() => select(profile)}>{t("profile.switch", { profile })}</button>}
    </div>
  );
}

/** The host has results of other profiles than the chosen one only: which, and the way to them. */
function OtherProfile({ profiles }: { profiles: string[] }) {
  const { t } = useI18n();
  const { select } = useProfile();
  return (
    <EmptyPanel>
      <p>{t("profile.hostOther", { profiles: profiles.join(", ") })}</p>
      <p className="other-profiles">
        {profiles.map((p) => (
          <button key={p} onClick={() => select(p)}>
            {t("profile.switch", { profile: p })}
          </button>
        ))}
      </p>
    </EmptyPanel>
  );
}

/** The name, the conclusion of its controls, what the latest result says of the host, and on the right what can be done (children, and asking the
 * agent for a scan). What is seldom looked at is folded. */
function Head({ h, previous, reload, children }: { h: HostDetail; previous?: ScanRow; reload: () => void; children: ReactNode }) {
  const { t } = useI18n();
  const now = useNow();
  const image = h.kind === "image";
  const scan = useScanNow(h.id, !image, reload);
  const [more, setMore] = useState(false);
  const says = conclusion({ hosts: 1, counts: h.counts, score: h.score, topFailing: [] });
  const rare: [string, ReactNode][] = [];
  if (h.hostId) rare.push([t("host.hostId"), <span className="mono">{h.hostId}</span>]);
  if (h.imageDigest) rare.push([t("host.imageId"), <span className="mono">{h.imageDigest}</span>]);
  if (h.keyFingerprint) rare.push([t("host.key"), <span className="mono">{h.keyFingerprint}</span>]);
  if (h.scans[0]?.toolVersion) rare.push([t("host.tool"), <span className="mono">{h.scans[0].toolVersion}</span>]);
  for (const p of h.packs ?? []) rare.push([t("host.packs"), <>{p.name} {p.version} <span className="mono">{p.digest}</span></>]);
  if (scan.hint) rare.push([t("scan.title"), scan.hint]);
  return (
    <header className="hosthead">
      <div className="hosthead-main">
        <h1>{h.name}</h1>
        {!h.otherProfile && (
          <p className="hosthead-says">
            <strong title={h.latestScan > 0 ? t("overview.scoreHelp") : undefined}>{h.latestScan > 0 ? t(says.key, says.vars) : t("host.neverScanned")}</strong>
            {h.score !== null && previous && previous.score !== null && <span className="muted small">{t("host.rateBefore", { ago: ago(previous.receivedAt, now, t), score: percent(previous.score) })}</span>}
          </p>
        )}
        <HostMeta
          os={h.os}
          labels={h.labels}
          label={(label) =>
            image ? (
              <span>{label}</span>
            ) : (
              <a className="label" href={hostsAddress({ ...parseHostsView(lastListAddress("hosts")), label })} title={t("hosts.filterLabel", { label })}>
                {label}
              </a>
            )
          }
        >
          {image && h.imageRef && <span className="mono">{h.imageRef}</span>}
          {h.latestScan > 0 && <span className={h.stale ? "silent-host" : ""}>{t("host.scanned", { ago: ago(h.lastScanAt, now, t) })}</span>}
          {h.stale && <Tag>{t("stale")}</Tag>}
          {h.signed && <SignedBadge fingerprint={h.keyFingerprint} />}
          {scan.online && <AgentTag text={t("scan.agentOnline")} help={t("hosts.agentHelp")} />}
          {rare.length > 0 && (
            <button className="linkbutton" aria-expanded={more} aria-controls="host-more" onClick={() => setMore(!more)}>
              {t(more ? "host.less" : "host.more")}
            </button>
          )}
        </HostMeta>
        {more && (
          <dl className="host-more" id="host-more">
            {rare.map(([name, value], i) => (
              <div key={i}>
                <dt>{name}</dt>
                <dd>{value}</dd>
              </div>
            ))}
          </dl>
        )}
      </div>
      <div className="hosthead-actions">
        {scan.action}
        {children}
      </div>
      <p className="hosthead-status small" role="status">
        {scan.status}
      </p>
    </header>
  );
}

/** What changed between the host's previous scan and its latest one: the two compared, every line a way to the control. */
function Changes({ state, diff, previous, waived, link }: { state: Async<Diff | null>; diff: Diff | null; previous?: ScanRow; waived: boolean; link: ControlLink }) {
  const { t } = useI18n();
  const now = useNow();
  if (!previous) return <EmptyPanel>{t("since.first")}</EmptyPanel>;
  return (
    <section className="card flush" aria-labelledby="host-changes">
      <h2 id="host-changes" className="sr-only">
        {t("host.tab.changes")}
      </h2>
      <p className="card-note">
        {t("since.help", { prev: t("host.scan", { id: previous.id }), ago: ago(previous.receivedAt, now, t) })} {waived && t("swaiver.diff")}
      </p>
      <Await state={state} skeleton={<RowsSkeleton rows={6} />}>
        {() =>
          diff && (
            <>
              {changesOf(diff) === 0 && <Empty>{t("since.none")}</Empty>}
              <DiffView diff={diff} link={link} />
            </>
          )
        }
      </Await>
    </section>
  );
}

/**
 * "Scan now": asks the agent of the host for a scan (ADR 0014). It is offered only for a host whose agent is connected, and only to a
 * session that may ask (an operator token), to which hint says how otherwise; the server decides either way. status says how it goes.
 * It asks for the profile that the page shows, when the agent allows it: the result is then what the page is about.
 */
function useScanNow(hostId: number, hasAgent: boolean, onDone: () => void): { online: boolean; action: ReactNode; status: string; hint: string } {
  const { t } = useI18n();
  const session = useSession();
  const agent = useAsync(() => (hasAgent ? api.hostAgent(hostId) : Promise.resolve(null)), [hostId, hasAgent]);
  const { selected } = useProfile();
  const [profile, setProfile] = useState("");
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState("");
  const data = agent.data;
  const job = data?.job;
  const pending = job?.state === "queued" || job?.state === "claimed";
  const reloadAgent = agent.reload;
  useEffect(() => {
    if (!pending) return;
    // The state of a request is asked for every few seconds while it is open.
    const id = setInterval(reloadAgent, 3000);
    return () => clearInterval(id);
  }, [pending, reloadAgent]);
  // The request this page made: when its result comes in, the host's page is loaded again once.
  const [awaiting, setAwaiting] = useState(0);
  const [arrived, setArrived] = useState(false);
  useEffect(() => {
    if (awaiting && job?.id === awaiting && job.state === "done") {
      setArrived(true);
      setAwaiting(0);
      onDone();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [awaiting, job?.id, job?.state]);

  if (!data || !data.online || data.profiles.length === 0) return { online: false, action: null, status: "", hint: "" };
  const chosen = [profile, selected].find((p) => data.profiles.includes(p)) ?? data.profiles[0];
  const ask = async () => {
    setBusy(true);
    setRefused("");
    try {
      const res = await api.requestScan(hostId, chosen);
      setArrived(false);
      setAwaiting(res.job.id);
      reloadAgent();
    } catch (e) {
      const err = e as ApiError;
      setRefused(err.status === 429 ? t("scan.tooSoon") : t("scan.refused", { error: problemText(err, t) }));
    } finally {
      setBusy(false);
    }
  };
  const said = job && job.state !== "done" ? (job.state === "failed" ? t("scan.failed", { error: job.error ?? "" }) : t(`scan.${job.state}`)) : "";
  return {
    online: true,
    status: refused || (arrived ? t("scan.done") : said),
    hint: session.canScan === false ? t("scan.hint") : "",
    action: session.canScan ? (
      <>
        {data.profiles.length > 1 && <SelectField label={t("scan.profile")} value={chosen} options={data.profiles.map((p): [string, string] => [p, p])} onChange={setProfile} />}
        <button disabled={busy || pending} onClick={ask}>
          {t("scan.button")}
        </button>
      </>
    ) : null,
  };
}
