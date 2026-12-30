import { type ReactNode, useMemo, useState } from "react";
import { api, problemText } from "../lib/api";
import { controlSays } from "../lib/conclusion";
import { ago, ctitle, localized } from "../lib/format";
import { useAsync, useNow } from "../lib/hooks";
import { controlKey, hostAddress } from "../lib/hostView";
import { useI18n } from "../lib/i18n";
import { actorName } from "../lib/serverWaiver";
import { STATUSES, type CheckInfo, type ControlDetail as Control, type ControlHost, type ControlInfo, type ScanDoc } from "../lib/types";
import { ControlDetail, FixBox, ruleScan, useCheckRules } from "./checks";
import { IconChevron } from "./icons";
import { WaiverSource } from "./serverWaiver";
import { CopyButton, Empty, Inline, Severity, Skeleton, StatusSign, Tag, plainText } from "./ui";

// A control on all the hosts, as its own page and the order to fix in show it: what it is, the hosts it fails on, and beside them how to
// fix it.

/** What a control is: its title, how it is on the hosts, and a line of facts. */
export function ControlHead({ c, info, as: H, children }: { c: Control; info: ControlInfo | null; as: "h1" | "h2"; children?: ReactNode }) {
  const { t, lang } = useI18n();
  const says = controlSays(c.counts, c.hosts.length);
  return (
    <header className="controlhead">
      <H>{ctitle({ title: c.title, titleKo: c.titleKo ?? info?.titleKo }, lang)}</H>
      <p className="hosthead-says">
        <strong>{t(says.key, says.vars)}</strong>
      </p>
      <p className="facts">
        <Severity value={c.severity} />
        <span className="id">{c.id}</span>
        {c.area && <span>{t(`area.${c.area}`)}</span>}
        <span>{c.profile}</span>
        {children}
      </p>
    </header>
  );
}

/** The hosts of a control: the worst status first, and of those that fail it the longest failing first, which have waited the longest. */
export function hostOrder(a: ControlHost, b: ControlHost): number {
  return (
    STATUSES.indexOf(a.status) - STATUSES.indexOf(b.status) ||
    (a.failingSince && b.failingSince ? a.failingSince.localeCompare(b.failingSince) : a.failingSince ? -1 : b.failingSince ? 1 : 0) ||
    a.host.localeCompare(b.host)
  );
}

/** The checks, those that fail on the most of the hosts that fail the control first, and apart the others: not a PASS, since a check
 * may be MANUAL, ERROR, not run, or run there with the parameters of a host's vmsctl.yaml, which the counts leave out. All of them in
 * the first list when the counts name none of them (an older server, or only hosts with parameters of their own). */
export function byFails<T extends { id: string }>(checks: T[], fails: Record<string, number> | undefined): { failing: T[]; passing: T[] } {
  const n = (c: T) => fails?.[c.id] ?? 0;
  if (!checks.some((c) => n(c) > 0)) return { failing: checks, passing: [] };
  return { failing: checks.filter((c) => n(c) > 0).sort((a, b) => n(b) - n(a)), passing: checks.filter((c) => n(c) === 0) };
}

/**
 * The hosts beside the way to fix the control on them, or over it where there is no room for two columns (the style sheet decides by the
 * width that the parts have, not the window's). hosts are those to show, in their order. The way to fix scrolls by itself beside a long
 * list; not inside something that does so already (scrolls false). none is said in place of the hosts when there are none.
 */
export function ControlParts({ c, info, hosts, as: H, scrolls = true, none }: { c: Control; info: ControlInfo | null; hosts: ControlHost[]; as: "h2" | "h3"; scrolls?: boolean; none: ReactNode }) {
  const { t } = useI18n();
  const failing = (c.counts.FAIL ?? 0) > 0;
  return (
    <div className="parts">
      <div className="split">
        <section className="split-list" aria-label={t("controls.hosts")}>
          {hosts.length > 0 ? <Hosts c={c} info={info} hosts={hosts} as={H} /> : <Empty>{none}</Empty>}
        </section>
        <section className="split-detail" aria-labelledby="control-how" tabIndex={scrolls ? 0 : undefined}>
          <H id="control-how">{t(failing ? "fix.howTo" : "controls.what")}</H>
          <HowTo c={c} info={info} failing={failing} as={H === "h2" ? "h3" : "h4"} />
        </section>
      </div>
    </div>
  );
}

/** How many hosts are listed at first, and how many more at a time: the way to fix, under them on a phone, must not be far. */
const FIRST = 10;
const MORE = 100;

function Hosts({ c, info, hosts, as: H }: { c: Control; info: ControlInfo | null; hosts: ControlHost[]; as: "h2" | "h3" }) {
  const { t, lang } = useI18n();
  const now = useNow();
  const [rows, setRows] = useState(FIRST);
  // two more are no longer than the line that would say so
  const shown = hosts.length <= rows + 2 ? hosts : hosts.slice(0, rows);
  return (
    <>
      {STATUSES.map((s) => ({ s, group: shown.filter((h) => h.status === s) }))
        .filter(({ group }) => group.length > 0)
        .map(({ s, group }) => (
          <div key={s}>
            <H className="group-head">
              {t(s === "FAIL" ? "fix.hosts" : `status.${s}`)} <span className="count">{hosts.filter((h) => h.status === s).length.toLocaleString(lang)}</span>
            </H>
            <ul className="controlhosts">
              {group.map((h) => (
                <HostRow key={h.hostId} host={h} c={c} now={now} info={info} />
              ))}
            </ul>
          </div>
        ))}
      {shown.length < hosts.length && (
        <div className="tablefoot">
          <span>{t("hosts.showing", { n: shown.length, total: hosts.length })}</span>
          <button className="compact" onClick={() => setRows((n) => n + MORE)}>
            {t("matrix.moreHosts")}
          </button>
        </div>
      )}
    </>
  );
}

/** A host of the control: since when it fails and which checks fail there or, for a waived one, by whose waiver; and, on request, the
 * evidence of its latest scan. */
function HostRow({ host: h, c, now, info }: { host: ControlHost; c: Control; now: number; info: ControlInfo | null }) {
  const { t, lang } = useI18n();
  const [open, setOpen] = useState(false);
  // fetched the first time it is opened, and kept when it is closed
  const [wanted, setWanted] = useState(false);
  const doc = useAsync(() => (wanted ? api.scan(h.scanId) : Promise.resolve(null as ScanDoc | null)), [wanted, h.scanId]);
  // by the title that the server's rules have for them; a control of one check would name it on every host
  const failing = info && info.checks.length > 1 ? (h.failingChecks ?? []).map((id) => info.checks.find((ch) => ch.id === id) ?? { id, title: id }) : [];
  return (
    <li className={open ? "open" : ""}>
      <div className="controlhost">
        <StatusSign status={h.status} />
        <span className="controlhost-name">
          <a className="hostname" href={hostAddress(h.hostId, { control: controlKey(c) })}>
            {h.host}
          </a>
          {h.stale && <Tag>{t("stale")}</Tag>}
          {h.failingSince && <span className="muted small">{t("fix.since", { ago: ago(h.failingSince, now, t) })}</span>}
          {h.status === "WAIVED" && <WaiverSource waiver={h.waiver} />}
        </span>
        <button
          className="compact ghost"
          aria-expanded={open}
          onClick={() => {
            setWanted(true);
            setOpen((v) => !v);
          }}
        >
          {t("host.evidence")}
          <span className="sr-only">: {h.host}</span> <IconChevron open={open} />
        </button>
        {failing.length > 0 && !open && (
          // one of them and how many more: a screen reader and the title have them all, and so has the evidence
          <p className="controlhost-more muted small" title={failing.map((ch) => ctitle(ch, lang)).join("\n")}>
            {ctitle(failing[0], lang)}
            {failing.length > 1 && (
              <>
                {" "}
                <span aria-hidden="true">{t("fix.moreChecks", { n: failing.length - 1 })}</span>
                <span className="sr-only">{failing.slice(1).map((ch) => `, ${ctitle(ch, lang)}`)}</span>
              </>
            )}
          </p>
        )}
        {h.status === "WAIVED" && h.waiver?.source === "server" && (
          <p className="controlhost-more muted small">{t("swaiver.brief", { reason: h.waiver.reason ?? "", expires: h.waiver.expires ?? "", who: actorName(h.waiver.createdBy, t) })}</p>
        )}
      </div>
      {open && (
        <div className="controlhost-evidence">
          {doc.loading && !doc.data && <p className="muted">{t("loading")}</p>}
          {doc.error && (
            <p className="error-text" role="alert">
              {problemText(doc.error, t) || t("error")}{" "}
              <button className="linkbutton" onClick={doc.reload}>
                {t("retry")}
              </button>
            </p>
          )}
          {/* the fix of the server's rules is said once, beside the hosts; that of a policy pack's own check only its scan has (ADR 0019) */}
          {doc.data && <ControlDetail control={c} doc={doc.data} info={info} showFix={info === null} />}
        </div>
      )}
    </li>
  );
}

/** How to fix the control: the checks that fail on the most hosts first, and the others folded. Where no host fails it, what its checks are. */
function HowTo({ c, info, failing, as: H }: { c: Control; info: ControlInfo | null; failing: boolean; as: "h3" | "h4" }) {
  const { t, lang } = useI18n();
  const scan = useMemo(() => ruleScan(c.hosts), [c.hosts]);
  const { rules, own, loading, failed, reload } = useCheckRules(c.profile, c.id, info, scan);
  const { failing: open, passing: rest } = failing ? byFails(rules, c.checkFails) : { failing: [], passing: rules };
  return (
    <>
      {info?.manual && (
        <div className="notice">
          <strong>{t("controls.review")}</strong>
          <p className="prose">{localized(lang, info.manual, info.manualKo)}</p>
        </div>
      )}
      {loading && (
        <div aria-busy="true">
          <Skeleton height={72} />
        </div>
      )}
      {failed && (
        <p className="small" role="alert">
          {t("host.fixUnknown")}{" "}
          <button className="linkbutton" onClick={reload}>
            {t("retry")}
          </button>
        </p>
      )}
      {!loading && !failed && rules.length === 0 && !info?.manual && !own && <p className="muted">{t("control.noRules")}</p>}
      {own && <p className="muted small">{t("control.packOwn")}</p>}
      {open.map((ch) => (
        <FailingCheck key={ch.id} check={ch} hosts={c.checkFails?.[ch.id] ?? 0} several={rules.length > 1} as={H} />
      ))}
      {rest.length > 0 && (
        <div className="checklist">
          {open.length > 0 && <H className="muted small">{t("control.otherChecks", rest.length)}</H>}
          {rest.map((ch) => (
            <details key={ch.id} open={rules.length === 1}>
              <summary>
                {ctitle(ch, lang)} <span className="id">{ch.id}</span>
              </summary>
              <About check={ch} />
              <strong className="small">{t("controls.fix")}</strong>
              <RuleFix check={ch} />
            </details>
          ))}
        </div>
      )}
    </>
  );
}

/** A check that fails on some hosts: how to fix it, and folded what it is about. */
function FailingCheck({ check: ch, hosts, several, as: H }: { check: CheckInfo; hosts: number; several: boolean; as: "h3" | "h4" }) {
  const { t, lang } = useI18n();
  return (
    <div className="check rule">
      <div className="rule-head">
        <H>
          {ctitle(ch, lang)}
          {"\u2002"}
          <span className="id">{ch.id}</span>
        </H>
        {several && hosts > 0 && <span className="muted small">{t("control.checkFails", hosts)}</span>}
      </div>
      <RuleFix check={ch} />
      <details>
        <summary className="muted small">{t("control.about")}</summary>
        <About check={ch} />
      </details>
    </div>
  );
}

function RuleFix({ check: ch }: { check: CheckInfo }) {
  const { t, lang } = useI18n();
  const text = localized(lang, ch.remediation, ch.remediationKo);
  if (!text) return null;
  return (
    <FixBox action={<CopyButton text={plainText(text)} label={t("copy")} of={ctitle(ch, lang)} />}>
      <Inline text={text} />
    </FixBox>
  );
}

function About({ check: ch }: { check: CheckInfo }) {
  const { t, lang } = useI18n();
  const parts = [
    ["controls.what", localized(lang, ch.description, ch.descriptionKo)],
    ["controls.why", localized(lang, ch.rationale, ch.rationaleKo)],
  ].filter(([, text]) => text);
  return (
    <dl className="about">
      {parts.map(([key, text]) => (
        <div key={key}>
          <dt>{t(key)}</dt>
          <dd className="prose">
            <Inline text={text} />
          </dd>
        </div>
      ))}
    </dl>
  );
}
