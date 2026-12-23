import { Fragment, useMemo, useState } from "react";
import { api, problemText } from "../lib/api";
import { useAsync, useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { ago, controlAddress, ctitle, filterChoices, localized, matchesControl } from "../lib/format";
import { controlKey, hostAddress } from "../lib/hostView";
import { Await, ControlFilters, ControlsHeader, Empty, ExportLink, ImagesOnly, Inline, NoResults, SearchBox, Severity, Skeleton, StatusSign, Tag, useNoResults } from "../components/ui";
import { ControlDetail, ruleScan, useCheckRules } from "../components/checks";
import { STALE_DAYS } from "./Overview";
import { imagesOnly, useProfile } from "../lib/profile";
import type { CheckInfo, ControlHost, ControlInfo, ControlSummary, ScanDoc } from "../lib/types";

/** The weight of a severity in the order to fix in, as the server's (internal/server, the overview's "fix first"). */
const WEIGHT: Record<string, number> = { high: 3, medium: 2, low: 1 };

/** The order to fix in, the overview's "fix first": severity times the hosts that fail, then the hosts, then the ID as text. */
export function fixOrder(a: ControlSummary, b: ControlSummary): number {
  const fa = a.counts.FAIL ?? 0;
  const fb = b.counts.FAIL ?? 0;
  return fb * (WEIGHT[b.severity] ?? 1) - fa * (WEIGHT[a.severity] ?? 1) || fb - fa || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}

/**
 * The remediation page: the failing controls in the order to fix them on the left, and on the right the chosen one's fix and the hosts
 * that fail it, how long each has, and the evidence of each.
 */
export function FixPage({ profile, id }: { profile?: string; id?: string }) {
  const { t, lang } = useI18n();
  const state = useAsync(() => api.controls(), []);
  const nothing = useNoResults();
  const { list, selected } = useProfile();
  const [q, setQ] = useState("");
  const [severity, setSeverity] = useState("");
  const [area, setArea] = useState("");
  const failing = useMemo(() => (state.data?.controls ?? []).filter((c) => (c.counts.FAIL ?? 0) > 0).sort(fixOrder), [state.data]);
  const choices = useMemo(() => filterChoices(failing), [failing]);
  const queue = useMemo(() => failing.filter((c) => matchesControl(c, { q, severity, area })), [failing, q, severity, area]);
  const exportable = useMemo(() => failing.some((c) => matchesControl(c, { q: "", severity, area })), [failing, severity, area]);
  const chosen = profile && id ? { profile, id } : queue[0] ? { profile: queue[0].profile, id: queue[0].id } : null;

  return (
    <>
      <ControlsHeader
        view="fix"
        subtitle={t("fix.subtitle")}
        actions={
          DEMO ? undefined : (
            // the export has the failing controls of the severity and area chosen (not of the search): none, only its header row
            <ExportLink href={api.remediationCSV(lang, severity, area)} title={t("fix.exportHelp")} empty={!!state.data && !exportable} />
          )
        }
      />
      <Await state={state} skeleton={<div className="card"><Skeleton height={260} /></div>}>
        {() =>
          nothing ? (
            <NoResults />
          ) : state.data?.controls.length === 0 && imagesOnly(list, selected) ? (
            // no host result of the profile now, not only when the profile list (reloaded every few minutes) was fetched
            <Empty>
              <ImagesOnly text={t("fix.imagesOnly")} />
            </Empty>
          ) : failing.length === 0 ? (
            <Empty>{t("fix.none")}</Empty>
          ) : (
            <div className="workbench">
              <section className="card flush queue" aria-label={t("fix.queue")}>
                <div className="queue-filters">
                  <SearchBox label={t("controls.search")} value={q} onChange={setQ} />
                  <ControlFilters {...choices} severity={severity} area={area} onSeverity={setSeverity} onArea={setArea} />
                </div>
                {queue.length === 0 ? (
                  <Empty>{t("controls.noMatch")}</Empty>
                ) : (
                  <ol className="queue-list">
                    {queue.map((c) => {
                      const on = chosen?.profile === c.profile && chosen.id === c.id;
                      return (
                        <li key={`${c.profile}/${c.id}`}>
                          <a href={`#/fix/${encodeURIComponent(c.profile)}/${encodeURIComponent(c.id)}`} aria-current={on ? "true" : undefined}>
                            <span className="queue-title">{ctitle(c, lang)}</span>
                            <span className="facts">
                              <span className="id">{c.id}</span>
                              <Severity value={c.severity} />
                              <span>{t("overview.onHosts", c.counts.FAIL ?? 0)}</span>
                            </span>
                          </a>
                        </li>
                      );
                    })}
                  </ol>
                )}
              </section>
              {chosen && <FixDetail key={`${chosen.profile}/${chosen.id}`} profile={chosen.profile} id={chosen.id} />}
            </div>
          )
        }
      </Await>
    </>
  );
}

/** One control: what to do, and the hosts to do it on. */
function FixDetail({ profile, id }: { profile: string; id: string }) {
  const { t, lang } = useI18n();
  const now = useNow();
  const state = useAsync(() => api.control(profile, id, STALE_DAYS), [profile, id], false);
  return (
    <div className="workbench-main">
      <Await state={state} skeleton={<div className="card"><Skeleton height={200} /></div>} notFound={t("controls.notFound")}>
        {({ control: c, info }) => {
          // the longest failing first: those have waited the longest
          const failing = c.hosts
            .filter((h) => h.status === "FAIL")
            .sort((a, b) => (a.failingSince && b.failingSince ? a.failingSince.localeCompare(b.failingSince) : a.failingSince ? -1 : b.failingSince ? 1 : 0) || a.host.localeCompare(b.host));
          return (
            <div className="stack">
              <section className="card">
                <div className="titlebar">
                  <h2>
                    <span className="id">{c.id}</span> {ctitle({ title: c.title, titleKo: c.titleKo ?? info?.titleKo }, lang)}
                  </h2>
                  <a href={controlAddress(c.profile, c.id)}>{t("fix.controlPage")}</a>
                </div>
                <p className="facts">
                  <Severity value={c.severity} />
                  <span>{c.profile}</span>
                  {c.area && <span>{t(`area.${c.area}`)}</span>}
                  <span>{t("overview.onHosts", failing.length)}</span>
                </p>
                <HowTo profile={c.profile} id={c.id} info={info ?? null} scanId={ruleScan(failing)} fails={failing.length > 0 ? c.checkFails : undefined} />
              </section>
              <section className="card flush">
                <h3 className="card-head">{t("fix.hosts")}</h3>
                {failing.length === 0 ? (
                  <Empty>{t("overview.none")}</Empty>
                ) : (
                  <ul className="fixhosts">
                    {failing.map((h) => (
                      <FixHost key={h.hostId} host={h} profile={c.profile} id={c.id} now={now} info={info ?? null} />
                    ))}
                  </ul>
                )}
              </section>
            </div>
          );
        }}
      </Await>
    </div>
  );
}

/** The checks, those that fail on the most of the hosts that fail the control first, and apart the others: not a PASS, since a check
 * may be MANUAL, ERROR, not run, or run there with the parameters of a host's vmsctl.yaml, which the counts leave out. All of them in
 * the first list when the server does not say (an older server, or no host fails the control). */
export function byFails<T extends { id: string }>(checks: T[], fails: Record<string, number> | undefined): { failing: T[]; passing: T[] } {
  if (!fails) return { failing: checks, passing: [] };
  const n = (c: T) => fails[c.id] ?? 0;
  return { failing: checks.filter((c) => n(c) > 0).sort((a, b) => n(b) - n(a)), passing: checks.filter((c) => n(c) === 0) };
}

function HowTo(props: { profile: string; id: string; info: ControlInfo | null; scanId: number | undefined; fails?: Record<string, number> }) {
  const { t, lang } = useI18n();
  const { info, fails } = props;
  const withFix = useCheckRules(props.profile, props.id, info, props.scanId).filter((ch) => localized(lang, ch.remediation, ch.remediationKo));
  const { failing, passing } = byFails(withFix, fails);
  const fix = (ch: CheckInfo) => (
    <Fragment key={ch.id}>
      <p>
        {ctitle(ch, lang)} <span className="id">{ch.id}</span>
        {fails?.[ch.id] ? <span className="muted small"> · {t("fix.failsOn", fails[ch.id])}</span> : null}
      </p>
      <p className="prose remedy">
        <Inline text={localized(lang, ch.remediation, ch.remediationKo)} />
      </p>
    </Fragment>
  );
  return (
    <>
      {(info?.manual || withFix.length > 0) && <h3>{t("fix.howTo")}</h3>}
      {info?.manual && <p className="prose">{localized(lang, info.manual, info.manualKo)}</p>}
      {failing.map(fix)}
      {passing.length > 0 && (
        <details className="fix-passing">
          <summary className="muted small">{t("fix.passing", passing.length)}</summary>
          {passing.map(fix)}
        </details>
      )}
    </>
  );
}

/** A host that fails the control: since when, and, on request, the evidence of its latest scan. */
function FixHost({ host: h, profile, id, now, info }: { host: ControlHost; profile: string; id: string; now: number; info: ControlInfo | null }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  // fetched the first time it is opened, and kept when it is closed
  const [wanted, setWanted] = useState(false);
  const doc = useAsync(() => (wanted ? api.scan(h.scanId) : Promise.resolve(null as ScanDoc | null)), [wanted, h.scanId]);
  return (
    <li className={open ? "open" : ""}>
      <div className="fixhost-row">
        <StatusSign status={h.status} />
        <a className="hostname" href={hostAddress(h.hostId, { control: controlKey({ profile, id }) })}>
          {h.host}
        </a>
        {h.stale && <Tag>{t("stale")}</Tag>}
        <span className="muted small">{h.failingSince ? t("fix.since", { ago: ago(h.failingSince, now, t) }) : ""}</span>
        <span className="push">
          <button
            className="compact"
            aria-expanded={open}
            onClick={() => {
              setWanted(true);
              setOpen((v) => !v);
            }}
          >
            {open ? t("fix.hideEvidence") : t("fix.showEvidence")}
          </button>
        </span>
      </div>
      {/* a control of one check: the list would name it on every host */}
      {(info?.checks.length ?? 0) > 1 && (h.failingChecks?.length ?? 0) > 0 && (
        <p className="fixhost-checks muted small">
          {t("fix.failingChecks")}:{" "}
          {h.failingChecks?.map((check) => (
            <span key={check} className="tag mono">
              {check}
            </span>
          ))}
        </p>
      )}
      {open && (
        <div className="control-body">
          {doc.loading && !doc.data && <p className="muted">{t("loading")}</p>}
          {doc.error && <p className="error-text">{problemText(doc.error, t)}</p>}
          {/* the fix is said once, above the hosts: the evidence alone here */}
          {doc.data && <ControlDetail control={{ profile, id }} doc={doc.data} info={info} showFix={false} />}
        </div>
      )}
    </li>
  );
}
