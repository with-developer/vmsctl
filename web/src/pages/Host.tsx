import { useEffect, useMemo, useRef, useState } from "react";
import { ApiError, api, problemText } from "../lib/api";
import { type Async, useAsync, useDebounced, useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { AREAS, ago, compareControls, ctitle, hostsAddress, localized, parseHostsView } from "../lib/format";
import { lastListAddress } from "../lib/listAddress";
import { Avatar, Await, Empty, Gauge, HostMeta, Inline, ScorePill, Severity, SignedBadge, StatusBadge, StatusBar } from "../components/ui";
import { TrendChart } from "../components/charts";
import { Done, ServerWaiverNote, WaiveOnServer, WaiverSource, useOpener } from "../components/serverWaiver";
import { WaiverPanel } from "../components/waiver";
import { useSession } from "../lib/session";
import { IconChevron, IconDownload, IconSearch } from "../components/icons";
import { STATUSES, type CheckInfo, type ControlChange, type ControlHost, type ControlInfo, type ControlRow, type Diff, type DocCheck, type HostDetail, type ScanDoc, type ScanRow, type Status } from "../lib/types";
import { profileOf } from "../lib/waiver";
import { rovingMove } from "../lib/roving";
import { STALE_DAYS } from "./Overview";

export function HostPage({ id }: { id: number }) {
  const { t } = useI18n();
  // The tab lives here, outside Await, so that a reload (after "scan now") keeps it.
  const [tab, setTab] = useState<Tab>("controls");
  // A reload keeps the page shown while it asks again, so that "scan now" can say the scan arrived (another host is another page: the
  // key of HostPage).
  const state = useAsync(() => api.host(id, STALE_DAYS), [id]);
  return (
    <Await state={state} skeleton={<p className="crumb"><a href={lastListAddress("hosts")}>{t("host.back")}</a></p>} notFound={t("host.notFound")} notFoundTitle={t("host.notFoundTitle")}>
      {(h) => <HostBody h={h} id={id} reload={state.reload} tab={tab} setTab={setTab} />}
    </Await>
  );
}

/** How many changes the "since the previous scan" card lists before it points at the comparison. */
const SINCE_MAX = 8;

const TABS = ["controls", "history"] as const;
type Tab = (typeof TABS)[number];

function HostBody({ h, id, reload, tab, setTab }: { h: HostDetail; id: number; reload: () => void; tab: Tab; setTab: (t: Tab) => void }) {
  const { t } = useI18n();
  const now = useNow();
  // A control to open in the list, until the list has opened it; and a pair of scans to compare (n makes every click a new one).
  const [focus, setFocus] = useState<string | null>(null);
  const [compare, setCompare] = useState<{ pair: [number, number]; n: number } | null>(null);
  const [latest, previous] = h.scans;
  const since = useAsync(() => (previous ? api.diff(previous.id, latest.id) : Promise.resolve(null as Diff | null)), [previous?.id, latest?.id], false);
  // The comparison covers the whole scans; the page shows the controls of the chosen profile.
  const sinceHere = useMemo(() => since.data && ofProfiles(since.data, h.controls), [h.controls, since.data]);
  const worse = useMemo(() => new Set((sinceHere?.regressed ?? []).map((c) => `${c.profile}/${c.id}`)), [sinceHere]);
  const show = (next: Tab) => {
    setCompare(null);
    setTab(next);
  };
  // the tabs are one tab stop: the arrows, Home and End choose a tab and move the focus to it (the WAI-ARIA tabs pattern)
  const tabButtons = useRef<(HTMLButtonElement | null)[]>([]);
  const tabKey = (e: React.KeyboardEvent) => {
    const to = rovingMove(e, { row: 0, col: TABS.indexOf(tab) }, 1, TABS.length, { wrap: true });
    if (!to) return;
    e.preventDefault();
    if (TABS[to.col] !== tab) show(TABS[to.col]);
    tabButtons.current[to.col]?.focus();
  };
  return (
    <div className="stack">
      <p className="crumb">
        {h.kind === "image" ? <a href={lastListAddress("images")}>{t("host.backImages")}</a> : <a href={lastListAddress("hosts")}>{t("host.back")}</a>}
      </p>
      <header className="card hosthead">
        <Avatar name={h.name} size={52} />
        <div className="hosthead-main">
          <h1>{h.name}</h1>
          <p className="muted small">
            {h.hostId && (
              <>
                {t("host.hostId")}: <span className="mono">{h.hostId}</span> ·{" "}
              </>
            )}
            {h.kind === "image" && (
              <>
                <span className="badge s-WAIVED">{t("host.image")}</span>{" "}
                {h.imageRef && <span className="mono">{h.imageRef}</span>}{" "}
                {h.imageDigest && (
                  <span className="mono" title={h.imageDigest}>
                    {t("host.imageId")} {h.imageDigest.slice(7, 19)}
                  </span>
                )}{" "}
                ·{" "}
              </>
            )}
            {t("host.lastScan")}: {ago(h.lastScanAt, now, t)} {h.stale && <span className="badge s-MANUAL">{t("stale")}</span>} {h.signed && <SignedBadge fingerprint={h.keyFingerprint} />}
          </p>
          <HostMeta
            os={h.os}
            labels={h.labels}
            chip={(label) =>
              h.kind === "image" ? (
                <span className="chip-label">{label}</span>
              ) : (
                <a className="chip-label" href={hostsAddress({ ...parseHostsView(lastListAddress("hosts")), label })} title={t("hosts.filterLabel", { label })}>
                  {label}
                </a>
              )
            }
          />
          <StatusBar counts={h.counts} legend />
        </div>
        <Gauge score={h.score} label={t("host.passRate")} />
      </header>
      {h.kind !== "image" && <ScanNow hostId={id} onDone={reload} />}
      {(h.packs?.length ?? 0) > 0 && (
        <p className="muted small packs">
          {t("host.packs")}:{" "}
          {h.packs?.map((p) => (
            <span key={`${p.name}/${p.version}/${p.digest}`} className="chip-label" title={p.digest}>
              {p.name} {p.version} <span className="mono">{(p.digest ?? "").slice(0, 19)}</span>
            </span>
          ))}
        </p>
      )}
      {h.otherProfile ? <p className="muted small">{t("profile.hostOther", { profiles: (h.profiles ?? []).join(", ") })}</p> : null}
      {previous && (
        <SinceLast
          diff={{ ...since, data: sinceHere }}
          waived={h.controls.some((c) => c.waiver?.source === "server")}
          previous={previous}
          onOpen={(key) => {
            show("controls");
            setFocus(key);
          }}
          onCompare={() => {
            setTab("history");
            setCompare({ pair: [previous.id, latest.id], n: Date.now() });
          }}
        />
      )}

      <div className="tabs" role="tablist" onKeyDown={tabKey}>
        {TABS.map((name, i) => (
          <button
            key={name}
            ref={(el) => {
              tabButtons.current[i] = el;
            }}
            role="tab"
            id={`host-tab-${name}`}
            aria-selected={tab === name}
            aria-controls="host-tabpanel"
            tabIndex={tab === name ? 0 : -1}
            className={tab === name ? "on" : ""}
            onClick={() => show(name)}
          >
            {name === "controls" ? t("host.tabControls") : t("host.tabHistory")} <span className="count">{name === "controls" ? h.controls.length : h.scans.length}</span>
          </button>
        ))}
      </div>

      <div role="tabpanel" id="host-tabpanel" aria-labelledby={`host-tab-${tab}`}>
        {tab === "controls" ? <Controls host={h} reload={reload} controls={h.controls} scanId={h.latestScan} worse={worse} focus={focus} onFocused={() => setFocus(null)} /> : <History key={compare?.n ?? 0} host={h} initial={compare?.pair ?? null} />}
      </div>
    </div>
  );
}

/** What changed between the host's previous scan and its latest one: the controls that got worse or were fixed. */
function SinceLast({ diff, waived, previous, onOpen, onCompare }: { diff: Async<Diff | null>; waived: boolean; previous: ScanRow; onOpen: (key: string) => void; onCompare: () => void }) {
  const { t, lang } = useI18n();
  const now = useNow();
  if (diff.error) return null; // the history still compares the scans and says what went wrong
  const d = diff.data;
  const items = d ? [...d.regressed.map((c) => ({ c, kind: "regressed" as const })), ...d.fixed.map((c) => ({ c, kind: "fixed" as const }))] : [];
  const more = d ? d.changed.length + d.added.length + d.removed.length + Math.max(0, items.length - SINCE_MAX) : 0;
  // Nothing got worse or was fixed because the two scans checked other controls (another profile, a new revision): say so.
  const other = d ? d.added.length + d.removed.length : 0;
  return (
    <section className="card">
      <div className="titlebar">
        <div>
          <h2>{t("since.title")}</h2>
          <p className="muted small">{t("since.help", { prev: t("host.scan", { id: previous.id }), ago: ago(previous.receivedAt, now, t) })}</p>
        </div>
        <button className="compact" onClick={onCompare}>
          {t("since.compare")}
        </button>
      </div>
      {!d ? (
        <p className="muted">{t("loading")}</p>
      ) : items.length === 0 ? (
        <p className="muted small">{t(other > 0 ? "since.other" : "since.none")}</p>
      ) : (
        <ul className="changes">
          {items.slice(0, SINCE_MAX).map(({ c, kind }) => (
            <li key={`${kind}/${c.profile}/${c.id}`}>
              <span className={`kind kind-${kind}`}>{t(`change.${kind}`)}</span>
              <span className="changes-what">
                <button className="linkbutton" onClick={() => onOpen(`${c.profile}/${c.id}`)}>
                  <span className="mono id">{c.id}</span> {ctitle(c, lang)}
                </button>
              </span>
              <span className="since-status">
                {c.old === c.new ? (
                  <>
                    <StatusBadge status={c.new} /> <span className="muted small">{t("diff.checksChanged")}</span>
                  </>
                ) : (
                  <>
                    <StatusBadge status={c.old} /> → <StatusBadge status={c.new} />
                  </>
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
      {more > 0 && <p className="muted small">{t("since.more", more)}</p>}
      {waived && <p className="muted small">{t("swaiver.diff")}</p>}
    </section>
  );
}

function Controls({ host, reload, controls, scanId, worse, focus, onFocused }: { host: HostDetail; reload: () => void; controls: ControlRow[]; scanId: number; worse: Set<string>; focus: string | null; onFocused: () => void }) {
  const { t, lang } = useI18n();
  const [q, setQ] = useState("");
  const [shown, setShown] = useState<Set<Status>>(new Set(["FAIL", "ERROR", "MANUAL", "WAIVED"]));
  const [open, setOpen] = useState<string | null>(null);
  // The control just waived on the server, and until when: said in its place while it is open.
  const [waived, setWaived] = useState<{ key: string; expires: string } | null>(null);
  // The stored result holds the evidence. It is fetched the first time a control is opened and kept.
  const [wanted, setWanted] = useState(false);
  // not the previous scan's evidence next to a newer scan's status, while the newer one loads ("scan now")
  const doc = useAsync(() => (wanted ? api.scan(scanId) : Promise.resolve(null as ScanDoc | null)), [wanted, scanId], false);
  // The open control's rules on the server: its fix text (ADR 0018). A control the server does not know answers 404: null.
  const openControl = controls.find((c) => `${c.profile}/${c.id}` === open);
  // the answer carries the control it is for, so that the previous control's answer is never taken for this one's
  const infoState = useAsync(
    () => (openControl ? api.controlInfo(openControl.profile, openControl.id).then((info) => ({ key: open, info })) : Promise.resolve(null)),
    [openControl?.profile, openControl?.id],
    false,
  );
  const info = infoState.data && infoState.data.key === open && !infoState.error ? infoState.data.info : undefined;
  // A policy pack's control (no rules on the server): the rules of the built-in checks it lists, by ID (ADR 0019).
  const packChecks = info === null && doc.data && openControl ? packCheckIDs(doc.data, openControl.profile, openControl.id) : [];
  const builtinState = useAsync(() => api.checksInfo(packChecks), [packChecks.join(",")], false);
  const builtin = builtinState.error ? undefined : (builtinState.data ?? undefined);

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return controls.filter((c) => shown.has(c.status) && (!needle || c.id.toLowerCase().includes(needle) || c.title.toLowerCase().includes(needle) || (c.titleKo ?? "").toLowerCase().includes(needle))).sort(compareControls);
  }, [controls, q, shown]);

  // A control picked in "since the previous scan": clear the search, show its status, open it, once.
  const scrollTo = useRef<string | null>(null);
  const [jump, setJump] = useState(0); // a second pick of the control already open still scrolls to it
  useEffect(() => {
    if (!focus) return;
    const c = controls.find((x) => `${x.profile}/${x.id}` === focus);
    if (c) {
      setQ("");
      setShown((prev) => (prev.has(c.status) ? prev : new Set([...prev, c.status])));
      setWanted(true);
      setOpen(focus);
      scrollTo.current = focus;
      setJump((n) => n + 1);
    }
    onFocused();
  }, [focus, controls, onFocused]);
  // and bring it into view once it is in the list
  useEffect(() => {
    if (!scrollTo.current || open !== scrollTo.current) return;
    const row = document.getElementById(`control-${scrollTo.current}`)?.querySelector<HTMLElement>(".control-row");
    scrollTo.current = null;
    row?.scrollIntoView({ block: "center" });
    row?.focus({ preventScroll: true });
  }, [open, rows, jump]);

  if (controls.length === 0) return <Empty>{t("host.noControls")}</Empty>;
  const toggleStatus = (s: Status) =>
    setShown((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });
  const toggleOpen = (key: string) => {
    setWanted(true);
    setWaived(null);
    setOpen((cur) => (cur === key ? null : key));
  };

  return (
    <section className="card flush" aria-labelledby="host-controls">
      {/* the areas below are h3: the list is a section of the page under h1 */}
      <h2 id="host-controls" className="sr-only">
        {t("host.controls")}
      </h2>
      <div className="toolbar pad">
        <label className="search">
          <IconSearch />
          <input type="search" placeholder={t("host.filter")} aria-label={t("host.filter")} value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
        <div className="chips" role="group" aria-label={t("filter.show")}>
          {STATUSES.map((s) => (
            <button key={s} className={`chip s-${s} ${shown.has(s) ? "on" : ""} ${controls.some((c) => c.status === s) ? "" : "zero"}`} aria-pressed={shown.has(s)} onClick={() => toggleStatus(s)}>
              {t(`status.${s}`)} <span className="count">{controls.filter((c) => c.status === s).length}</span>
            </button>
          ))}
        </div>
      </div>
      {rows.length === 0 ? (
        <Empty>{t("host.empty")}</Empty>
      ) : (
        <div className="areas">
          {groupByArea(rows, controls).map((g) => (
            <section key={g.key} aria-labelledby={g.area ? `area-${g.key}` : undefined}>
              {g.area !== "" && (
                <h3 className="area-head" id={`area-${g.key}`}>
                  {g.profile && <span className="mono">{g.profile}</span>} {t(`area.${g.area}`)}{" "}
                  <span className="muted small">
                    {(["FAIL", "ERROR", "MANUAL"] as Status[])
                      .filter((st) => g.counts[st])
                      .map((st) => `${t(`status.${st}`)} ${g.counts[st]}`)
                      .join(" · ")}
                  </span>
                </h3>
              )}
              <ul className="controls">
                {g.rows.map((c) => {
                  const key = `${c.profile}/${c.id}`;
                  const expanded = open === key;
                  return (
                    <li key={key} id={`control-${key}`} className={expanded ? "open" : ""}>
                      <div
                        className="control-row"
                        role="button"
                        tabIndex={0}
                        aria-expanded={expanded}
                        onClick={() => toggleOpen(key)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault(); // Space must not scroll the page
                            toggleOpen(key);
                          }
                        }}
                      >
                        <IconChevron open={expanded} />
                        <span className="mono id">{c.id}</span>
                        <span className="control-title">
                          {worse.has(key) && <span className="kind kind-regressed">{t("change.regressed")}</span>} {ctitle(c, lang)} {c.status === "WAIVED" && <WaiverSource waiver={c.waiver} />}
                        </span>
                        <Severity value={c.severity} />
                        <StatusBadge status={c.status} />
                      </div>
                      {expanded && (
                        <div className="control-body">
                          {doc.loading && !doc.data && <p className="muted">{t("loading")}</p>}
                          {doc.error && <p className="error-text">{problemText(doc.error, t)}</p>}
                          {waived?.key === key && <Done>{t("swaiver.done", { expires: waived.expires })}</Done>}
                          <ServerWaiverNote by={c} asset={host.id} />
                          {c.waiver?.source === "host" && doc.data && !doc.data.controls.some((x) => x.profile === c.profile && x.id === c.id && x.waiver) && (
                            <p className="notice">{t("swaiver.hostNote")}</p>
                          )}
                          {doc.data && <ControlDetail control={c} doc={doc.data} info={info} builtin={builtin} />}
                          {doc.data && (c.status === "FAIL" || c.status === "MANUAL") && (
                            <HostWaiver
                              key={key}
                              host={host}
                              control={c}
                              doc={doc.data}
                              onDone={(expires) => {
                                setWaived({ key, expires });
                                setShown((s) => new Set(s).add("WAIVED")); // or the row goes away, with what was done
                                reload();
                              }}
                              onStale={reload}
                            />
                          )}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            </section>
          ))}
        </div>
      )}
    </section>
  );
}


/** What accepts a control on this host: a waiver the server keeps, for an admin, and for a failing one a waiver for the host's vmsctl.yaml, with
 * the revision (and a pack's digest) from the host's latest result. */
function HostWaiver({ host, control, doc, onDone, onStale }: { host: HostDetail; control: ControlRow; doc: ScanDoc; onDone: (expires: string) => void; onStale: () => void }) {
  const { t } = useI18n();
  const session = useSession();
  const [open, setOpen] = useState<"" | "server" | "yaml">("");
  const server = useOpener(open === "server");
  const yaml = useOpener(open === "yaml");
  const close = () => setOpen("");
  if (open === "server") {
    return (
      <WaiveOnServer
        profile={control.profile}
        control={control.id}
        hosts={[{ hostId: host.id, host: host.name, status: control.status, stale: host.stale, scanId: host.latestScan, waivable: control.waivable }]}
        pick={false}
        image={host.kind === "image"}
        onDone={(_, expires) => {
          close();
          onDone(expires);
        }}
        onStale={() => {
          close();
          onStale();
        }}
        onClose={close}
      />
    );
  }
  if (open === "yaml") {
    const p = profileOf(doc, control.profile);
    return <WaiverPanel profile={control.profile} control={control.id} hosts={[{ name: host.name, revision: p?.revision ?? 0, digest: p?.digest ?? "" }]} onClose={close} />;
  }
  const onServer = session.canWaive && control.waivable;
  if (!onServer && control.status !== "FAIL") return null;
  return (
    <p className="waiver-open">
      {onServer && (
        <button className="compact" ref={server} onClick={() => setOpen("server")}>
          {t("swaiver.open")}
        </button>
      )}
      {control.status === "FAIL" && (
        <button className="compact" ref={yaml} onClick={() => setOpen("yaml")}>
          {t("waiver.open")}
        </button>
      )}
    </p>
  );
}

type AreaGroup = { key: string; profile: string; area: string; rows: ControlRow[]; counts: Partial<Record<Status, number>> };

/**
 * The shown rows in the areas of their profile, each area in the profiles' order, with what the whole area has (not only the shown
 * rows) for its heading. Controls of a profile without areas (a policy pack's) come last, as "other"; with no area at all there is one
 * group and no heading. With several profiles on the page, each profile has its own areas, named with the profile.
 */
function groupByArea(rows: ControlRow[], all: ControlRow[]): AreaGroup[] {
  if (!all.some((c) => c.area)) return [{ key: "", profile: "", area: "", rows, counts: {} }];
  const profiles = [...new Set(all.map((c) => c.profile))].sort();
  const several = profiles.length > 1;
  const areaOf = (c: ControlRow) => (c.area && AREAS.includes(c.area) ? c.area : "other");
  const groups = new Map<string, AreaGroup>();
  for (const p of profiles) {
    for (const a of [...AREAS, "other"]) {
      groups.set(`${p}/${a}`, { key: `${p}/${a}`, profile: several ? p : "", area: a, rows: [], counts: {} });
    }
  }
  for (const c of all) {
    const g = groups.get(`${c.profile}/${areaOf(c)}`);
    if (g) g.counts[c.status] = (g.counts[c.status] ?? 0) + 1;
  }
  for (const c of rows) groups.get(`${c.profile}/${areaOf(c)}`)?.rows.push(c);
  return [...groups.values()].filter((g) => g.rows.length > 0);
}

/**
 * The checks of a control and what they observed. All of it is host text: shown as text only. The fix of a built-in check is the
 * server's own (info, from its rules; ADR 0018): a host cannot change it. Only a check the server does not know (a policy pack's)
 * shows the fix the scan reported, labelled so. info is undefined while it loads.
 */
export function ControlDetail({ control, doc, info, builtin, showFix = true }: { control: Pick<ControlRow, "profile" | "id">; doc: ScanDoc; info: ControlInfo | null | undefined; builtin?: Record<string, CheckInfo>; showFix?: boolean }) {
  const { t, lang } = useI18n();
  const dc = doc.controls.find((x) => x.profile === control.profile && x.id === control.id);
  const checks = (dc?.checks ?? []).map((ref) => doc.checks.find((c) => c.ref === ref)).filter((c) => c !== undefined);
  return (
    <>
      {dc?.reason && <p className="muted">{dc.reason}</p>}
      {dc?.waiver && <p className="notice">{t("host.waived", { reason: dc.waiver.reason, expires: dc.waiver.expires })}</p>}
      {checks.length === 0 && <p className="muted">{t("host.noEvidence")}</p>}
      {checks.map((ch) => (
        <div key={ch.ref} className="check">
          <div className="check-head">
            <StatusBadge status={ch.status} /> <span className="mono">{ch.ref}</span> <span className="muted">{localized(lang, ch.title, ch.titleKo)}</span>
          </div>
          {ch.reason && <p className="muted small">{localized(lang, ch.reason, ch.reasonKo)}</p>}
          {showFix && <Fix check={ch} info={info} builtin={builtin} />}
          {(ch.evidence?.length ?? 0) > 0 ? (
            <pre className="evidence">
              {ch.evidence?.map((e) => `${e.text.startsWith(e.key) ? "" : `${e.key} `}${e.text}${e.source ? `   ${e.source}` : ""}`).join("\n")}
              {(ch.evidenceOmitted ?? 0) > 0 ? `\n… +${ch.evidenceOmitted}` : ""}
            </pre>
          ) : (
            <p className="muted small">{t("host.noEvidence")}</p>
          )}
        </div>
      ))}
    </>
  );
}

/**
 * How to fix a failed check (ADR 0018): undefined info (loading, or failed) shows nothing. When the server knows the control (info),
 * only its rules speak: a check the rule does not list shows nothing, whatever the scan says. Only for a control the server has no
 * rules for (null: a policy pack's) is the scan's own text shown, marked as such, and only for the pack's own checks (x-).
 */
export function fixFor(ch: DocCheck, info: ControlInfo | null | undefined, lang: string, builtin?: Record<string, CheckInfo>): { text: string; fromScan: boolean } | null {
  if (ch.status !== "FAIL" || info === undefined) return null;
  const id = ch.id ?? ch.ref.split("#")[0];
  // a control the server knows: only its rules; a policy pack's control (null): a built-in check's rule by ID (ADR 0021), and only
  // a pack's own check (x-) shows the scan's guidance
  if (info !== null || !id.startsWith("x-")) {
    const rule = info !== null ? info.checks.find((c) => c.id === id) : builtin?.[id];
    const text = rule ? localized(lang, rule.remediation, rule.remediationKo) : "";
    return text ? { text, fromScan: false } : null;
  }
  const text = ch.remediation ? localized(lang, ch.remediation, ch.remediationKo) : "";
  return text ? { text, fromScan: true } : null;
}

const CHECK_ID = /^[a-z0-9]+(-[a-z0-9]+)*\.[a-z0-9]+(-[a-z0-9]+)*$/; // as internal/engine writes check IDs

/** The built-in checks a policy pack's control lists in a stored result: valid check IDs only, not a pack's (x-), at most 50, for
 * /api/v1/checks. The result is a host's: an ID it made up must not spoil the request for the rest. */
export function packCheckIDs(doc: ScanDoc, profile: string, id: string): string[] {
  const refs = doc.controls.find((x) => x.profile === profile && x.id === id)?.checks ?? [];
  const ids = refs.map((ref) => ref.split("#")[0]).filter((c) => c.length <= 200 && CHECK_ID.test(c) && !c.startsWith("x-"));
  return [...new Set(ids)].slice(0, 50);
}

/** The stored result that the pages of a pack's control take its checks from: the newest of a host that fails it (of any host when none
 * does), a host still reporting before a stale one, which may be on an older version of the pack. */
export function ruleScan(hosts: ControlHost[]): number | undefined {
  const failing = hosts.filter((h) => h.status === "FAIL");
  return [...(failing.length > 0 ? failing : hosts)].sort((a, b) => Number(a.stale) - Number(b.stale) || b.scanId - a.scanId)[0]?.scanId;
}

/** The rules of a control's checks for the pages that show a control without a host's result at hand: the control's own (ADR 0018),
 * or for a policy pack's control (info null), those of the built-in checks it lists in the stored result scanId (ADR 0021). */
export function useCheckRules(profile: string, id: string, info: ControlInfo | null, scanId: number | undefined): CheckInfo[] {
  const state = useAsync(
    async () => {
      if (info !== null || scanId === undefined) return [];
      const ids = packCheckIDs(await api.scan(scanId), profile, id);
      const rules = await api.checksInfo(ids);
      return ids.flatMap((c) => rules[c] ?? []);
    },
    [info === null, scanId, profile, id],
    false,
  );
  return info ? info.checks : (state.data ?? []);
}

function Fix({ check, info, builtin }: { check: DocCheck; info: ControlInfo | null | undefined; builtin?: Record<string, CheckInfo> }) {
  const { t, lang } = useI18n();
  const fix = fixFor(check, info, lang, builtin);
  if (!fix) return null;
  return fix.fromScan ? (
    <p className="prose remedy small">
      <strong>{t("host.howToFix")}</strong> <span className="muted">({t("host.fixFromScan")})</span> {fix.text}
    </p>
  ) : (
    <p className="prose remedy small">
      <strong>{t("host.howToFix")}</strong> <Inline text={fix.text} />
    </p>
  );
}

function History({ host, initial }: { host: HostDetail; initial: [number, number] | null }) {
  const { t } = useI18n();
  const scans = host.scans;
  const now = useNow();
  const [pair, setPair] = useState<[number, number] | null>(initial);
  // A comparison asked for from "since the previous scan" is below the chart and the list: bring it into view.
  const card = useRef<HTMLElement>(null);
  useEffect(() => {
    if (pair) card.current?.scrollIntoView({ block: "start" });
  }, [pair]);
  const diff = useAsync(() => (pair ? api.diff(pair[0], pair[1]) : Promise.resolve(null as Diff | null)), [pair?.[0], pair?.[1]], false);
  return (
    <div className="stack">
      <section className="card">
        <h2>{t("host.history")}</h2>
        {scans.length >= 2 && (
          <TrendChart
            label={t("host.history")}
            points={[...scans].reverse().map((s) => ({
              at: s.receivedAt,
              score: s.score,
              detail: t("trend.scanDetail", { scan: t("host.scan", { id: s.id }), fail: s.counts.FAIL ?? 0 }),
            }))}
          />
        )}
      </section>
      <section className="card flush">
        {!DEMO && <p className="muted small waivers-help">{t("host.asReported")}</p>}
        <ul className="scans">
          {scans.map((s, i) => {
            const previous = scans[i + 1];
            return (
              <li key={s.id}>
                {DEMO ? (
                  <span>{t("host.scan", { id: s.id })}</span>
                ) : (
                  <a href={`/api/v1/scans/${s.id}`} target="_blank" rel="noreferrer" title={t("host.raw")}>
                    {t("host.scan", { id: s.id })}
                  </a>
                )}
                <span className="muted small">{ago(s.receivedAt, now, t)}</span>
                {s.imageRef ? (
                  <span className="muted small mono" title={s.imageDigest}>
                    {s.imageRef} {(s.imageDigest ?? "").slice(7, 19)}
                  </span>
                ) : (
                  <span className="muted small mono">{s.toolVersion}</span>
                )}
                <ScorePill score={s.score} />
                {s.signed && <SignedBadge />}
                <span className="small">
                  {s.counts.FAIL ? <span className="badge s-FAIL">{s.counts.FAIL}</span> : null}
                  {s.counts.ERROR ? <span className="badge s-ERROR">{s.counts.ERROR}</span> : null}
                </span>
                <span className="push">
                  {!DEMO && (
                    <a className="button compact" href={api.scanCSV(s.id)} download title={t("host.csv")} aria-label={t("host.csvOf", { scan: t("host.scan", { id: s.id }) })}>
                      <IconDownload /> CSV
                    </a>
                  )}
                  {previous && (
                    <button className="compact" title={t("host.compare")} onClick={() => setPair([previous.id, s.id])}>
                      {t("host.compare")}
                    </button>
                  )}
                </span>
              </li>
            );
          })}
        </ul>
      </section>
      <CompareHosts self={host} />
      {pair && (
        <section className="card" ref={card}>
          <div className="titlebar">
            <h2>
              {t("host.scan", { id: pair[0] })} → {t("host.scan", { id: pair[1] })}
            </h2>
            <button onClick={() => setPair(null)}>{t("diff.close")}</button>
          </div>
          <Await state={diff} skeleton={<p className="muted">{t("loading")}</p>}>
            {(d) => (d ? <DiffView diff={d} /> : null)}
          </Await>
        </section>
      )}
    </div>
  );
}

/** A comparison of whole results, cut to the profiles of the controls the page shows. */
export function ofProfiles(d: Diff, controls: { profile: string }[]): Diff {
  const profiles = new Set(controls.map((c) => c.profile));
  const here = (list: ControlChange[]) => list.filter((c) => profiles.has(c.profile));
  return { ...d, regressed: here(d.regressed), fixed: here(d.fixed), changed: here(d.changed), added: here(d.added), removed: here(d.removed) };
}

/** The notes of a comparison that say nothing about two hosts compared on purpose: that they differ, and in which order they
 * scanned (both meant for two scans of one host). */
const sameHostNotes = ["the results are of different hosts", "the first file is newer than the second"];

/** This host's latest result next to another host's of the same kind: where it is worse, where better (a host built from the same
 * image, a peer that should be configured alike). The list of hosts is asked for when the card is opened. Not in the live demo,
 * which has recorded only the comparisons of a host's own scans. */
function CompareHosts({ self }: { self: HostDetail }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const needle = useDebounced(q.trim(), 250);
  const [otherId, setOtherId] = useState(0);
  const list = useAsync(
    () => (open ? api.hosts({ q: needle, kind: self.kind === "image" ? "image" : "host", sort: "name", limit: 500, staleDays: STALE_DAYS }) : Promise.resolve(null)),
    [open, needle, self.kind],
  );
  const others = (list.data?.hosts ?? []).filter((h) => h.id !== self.id && h.latestScan > 0 && !h.otherProfile);
  const other = others.find((h) => h.id === otherId);
  const diff = useAsync(() => (other ? api.diff(other.latestScan, self.latestScan) : Promise.resolve(null as Diff | null)), [other?.latestScan, self.latestScan], false);
  if (DEMO) return null;
  return (
    <section className="card">
      <div className="titlebar">
        <h2>{t("cmp.title")}</h2>
        {!open && (
          <button className="compact" onClick={() => setOpen(true)}>
            {t("cmp.open")}
          </button>
        )}
      </div>
      <p className="muted small">{t("cmp.help")}</p>
      {open && (
        <div className="toolbar">
          <label className="search">
            <IconSearch />
            <input type="search" placeholder={t("hosts.search")} aria-label={t("hosts.search")} value={q} onChange={(e) => setQ(e.target.value)} />
          </label>
          <select aria-label={t("cmp.pick")} value={other?.id ?? ""} onChange={(e) => setOtherId(Number(e.target.value))}>
            <option value="">{t("cmp.pick")}</option>
            {others.map((h) => (
              <option key={h.id} value={h.id}>
                {h.name}
              </option>
            ))}
          </select>
          {list.error && <span className="error-text small">{problemText(list.error, t)}</span>}
          {(list.data?.total ?? 0) > (list.data?.hosts.length ?? 0) && <span className="muted small">{t("cmp.more", { n: list.data?.hosts.length ?? 0 })}</span>}
        </div>
      )}
      {other && <p className="muted small">{t("cmp.order", { host: other.name })}</p>}
      {other && (
        <Await state={diff} skeleton={<p className="muted">{t("loading")}</p>}>
          {(d) => {
            if (!d) return null;
            const mine = ofProfiles(d, self.controls);
            const same = self.controls.length - mine.added.length - mine.regressed.length - mine.fixed.length - mine.changed.length;
            return <DiffView diff={{ ...mine, notes: mine.notes.filter((n) => !sameHostNotes.some((s) => n.startsWith(s))), unchanged: same }} versus={other.name} />;
          }}
        </Await>
      )}
    </section>
  );
}

/** What changed from one result to another; with versus, the other result is another host's (named so), not an earlier scan. */
function DiffView({ diff, versus }: { diff: Diff; versus?: string }) {
  const { t, lang } = useI18n();
  const section = (title: string, tone: string, list: ControlChange[]) =>
    !list || list.length === 0 ? null : (
      <div key={title} className={`diffgroup ${tone}`}>
        <h3>
          {title} <span className="count">{list.length}</span>
        </h3>
        <ul className="difflist">
          {list.map((c) => (
            <li key={`${c.profile}/${c.id}`}>
              <div>
                <span className="mono id">{c.id}</span> {ctitle(c, lang)} <StatusBadge status={c.old} />
                {c.old === c.new ? <span className="muted small"> {versus ? t("cmp.checksDiffer") : t("diff.checksChanged")}</span> : <> → <StatusBadge status={c.new} /></>}
              </div>
              {c.checks.length > 0 && (
                <ul>
                  {c.checks.map((ch) => (
                    <li key={ch.ref} className="small">
                      <span className="mono">{ch.ref}</span> <StatusBadge status={ch.old} /> → <StatusBadge status={ch.new} />
                    </li>
                  ))}
                </ul>
              )}
            </li>
          ))}
        </ul>
      </div>
    );
  return (
    <>
      {diff.notes.map((n) => (
        <p key={n} className="notice">
          {n}
        </p>
      ))}
      {section(versus ? t("cmp.worse", { host: versus }) : t("diff.regressed"), "bad", diff.regressed)}
      {section(versus ? t("cmp.better", { host: versus }) : t("diff.fixed"), "good", diff.fixed)}
      {section(versus ? t("cmp.changed") : t("diff.changed"), "warn", diff.changed)}
      {section(versus ? t("cmp.onlyHere") : t("diff.added"), "", diff.added)}
      {section(versus ? t("cmp.onlyThere", { host: versus }) : t("diff.removed"), "", diff.removed)}
      <p className="muted small">{versus ? t("cmp.same", diff.unchanged) : t("diff.unchanged", diff.unchanged)}</p>
    </>
  );
}

/**
 * "Scan now": asks the agent of the host for a scan (ADR 0014). It shows only for a host whose agent is connected,
 * and the button only for a session that may ask (an operator token); the server decides either way.
 */
function ScanNow({ hostId, onDone }: { hostId: number; onDone: () => void }) {
  const { t } = useI18n();
  const session = useSession();
  const agent = useAsync(() => api.hostAgent(hostId), [hostId], false);
  const [profile, setProfile] = useState("");
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState("");
  const data = agent.data;
  const pending = data?.job?.state === "queued" || data?.job?.state === "claimed";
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
  const job = data?.job;
  useEffect(() => {
    if (awaiting && job?.id === awaiting && job.state === "done") {
      setArrived(true);
      setAwaiting(0);
      onDone();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [awaiting, job?.id, job?.state]);

  if (!data || !data.online || data.profiles.length === 0) return null;
  const chosen = data.profiles.includes(profile) ? profile : data.profiles[0];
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
  return (
    <section className="card scannow" aria-label={t("scan.title")}>
      <div className="scannow-main">
        <span className="badge s-PASS">{t("scan.agentOnline")}</span>
        {session.canScan ? (
          <>
            {data.profiles.length > 1 && (
              <label className="inline">
                {t("scan.profile")}{" "}
                <select value={chosen} onChange={(e) => setProfile(e.target.value)}>
                  {data.profiles.map((p) => (
                    <option key={p} value={p}>
                      {p}
                    </option>
                  ))}
                </select>
              </label>
            )}
            <button className="primary" disabled={busy || pending} onClick={ask}>
              {t("scan.button")}
            </button>
          </>
        ) : session.canScan === false ? (
          <span className="muted small">{t("scan.hint")}</span>
        ) : null}
      </div>
      <p className="muted small" role="status" aria-live="polite">
        {refused || (arrived ? t("scan.done") : job && job.state !== "done" ? (job.state === "failed" ? t("scan.failed", { error: job.error ?? "" }) : t(`scan.${job.state}`)) : "")}
      </p>
    </section>
  );
}
