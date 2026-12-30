import { type KeyboardEvent, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { type ControlFilter, controlAddress, ctitle, filterChoices, fixAddress, gains, matchesControl, points } from "../lib/format";
import { controlKey } from "../lib/hostView";
import { rovingMove } from "../lib/roving";
import { Await, ControlFilters, ControlsHeader, ExportLink, NoHosts, NoMatch, NoResults, NothingFails, SearchBox, Severity, Skeleton, SplitSkeleton, ToolsSkeleton, Loading, useNoResults } from "../components/ui";
import { ControlHead, ControlParts, hostOrder } from "../components/control";
import { STALE_DAYS } from "./Overview";
import { STATUSES, type ControlSummary, type Counts } from "../lib/types";

/** The weight of a severity in the order to fix in, as the server's (internal/server, the overview's "fix first"). */
const WEIGHT: Record<string, number> = { high: 3, medium: 2, low: 1 };

/** The order to fix in, the overview's "fix first": severity times the hosts that fail, then the hosts, then the ID as text. */
export function fixOrder(a: ControlSummary, b: ControlSummary): number {
  const fa = a.counts.FAIL ?? 0;
  const fb = b.counts.FAIL ?? 0;
  return fb * (WEIGHT[b.severity] ?? 1) - fa * (WEIGHT[a.severity] ?? 1) || fb - fa || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}

/**
 * The remediation page: the failing controls in the order to fix them, and beside them the chosen one, as its own page shows it: the hosts
 * that fail it and how to fix it.
 */
export function FixPage({ profile, id }: { profile?: string; id?: string }) {
  const state = useAsync(() => api.controls(), []);
  const nothing = useNoResults();
  const failing = useMemo(() => (state.data?.controls ?? []).filter((c) => (c.counts.FAIL ?? 0) > 0).sort(fixOrder), [state.data]);
  return (
    <>
      <ControlsHeader view="fix" />
      <Await state={state} skeleton={<FixSkeleton />}>
        {({ controls }) =>
          controls.length === 0 ? (
            <section className="card flush">{nothing ? <NoResults /> : <NoHosts />}</section>
          ) : failing.length === 0 && !(profile && id) ? (
            <section className="card flush"><NothingFails counts={sum(controls)} /></section>
          ) : (
            <Workbench failing={failing} all={controls} gain={gains(controls)} named={profile && id ? { profile, id } : null} />
          )
        }
      </Await>
    </>
  );
}

function FixSkeleton() {
  return (
    <Loading>
      <ToolsSkeleton />
      <SplitSkeleton className="workbench" row={37} />
    </Loading>
  );
}

/** All results of the controls by status. */
function sum(controls: ControlSummary[]): Counts {
  const all: Counts = {};
  for (const { counts } of controls) for (const s of STATUSES) all[s] = (all[s] ?? 0) + (counts[s] ?? 0);
  return all;
}

type Ref = { profile: string; id: string };

function Workbench({ failing, all, gain, named }: { failing: ControlSummary[]; all: ControlSummary[]; gain: (c: ControlSummary) => number; named: Ref | null }) {
  const { t, lang } = useI18n();
  const [f, setFilter] = useState<ControlFilter>({ q: "", severity: "", area: "" });
  const choices = useMemo(() => filterChoices(failing), [failing]);
  const queue = useMemo(() => failing.filter((c) => matchesControl(c, f)), [failing, f]);
  const exportable = useMemo(() => failing.some((c) => matchesControl(c, { ...f, q: "" })), [failing, f]);

  // The chosen control is the one of the address, or the first. The arrow keys and the filters are ahead of the address by a moment: they
  // replace it once they rest, so that going through the list neither asks for every control nor fills the history. A link is a step
  // of its own, which the back button undoes.
  const chosen = named ?? queue[0] ?? null;
  const chosenKey = chosen ? controlKey(chosen) : "";
  const [ahead, setAhead] = useState<Ref | null>(null);
  const current = ahead ? controlKey(ahead) : chosenKey;
  useEffect(() => setAhead(null), [chosenKey]);
  useEffect(() => {
    if (!ahead) return;
    const timer = setTimeout(() => location.replace(fixAddress(ahead)), 150);
    return () => clearTimeout(timer);
  }, [ahead]);
  const filter = (some: Partial<ControlFilter>) => {
    const next = { ...f, ...some };
    setFilter(next);
    // the chosen control is filtered away: the first of what is left takes its place
    const left = failing.filter((c) => matchesControl(c, next));
    if (left.length > 0 && !left.some((c) => controlKey(c) === current)) setAhead(left[0]);
  };

  const place = queue.findIndex((c) => controlKey(c) === current);
  const items = useRef<HTMLOListElement>(null);
  const keyDown = (e: KeyboardEvent) => {
    const links = [...(items.current?.querySelectorAll("a") ?? [])];
    const to = rovingMove(e, { row: links.indexOf(e.target as HTMLAnchorElement), col: 0 }, queue.length, 1);
    if (!to) return;
    e.preventDefault();
    setAhead(queue[to.row]);
    links[to.row]?.focus();
  };

  // Another control is chosen: its row and the top of its details come into view. The page itself stays where it is when it has just
  // opened, and when only the filters moved the row.
  const detail = useRef<HTMLElement>(null);
  const before = useRef("");
  useLayoutEffect(() => {
    const chose = before.current !== "" && before.current !== current;
    before.current = current;
    const box = items.current;
    const row = box?.children[place]?.getBoundingClientRect();
    if (box && row && box.scrollHeight > box.clientHeight) {
      // the list scrolls by itself in a narrow window: only the list moves
      const frame = box.getBoundingClientRect();
      if (row.top < frame.top) box.scrollTop -= frame.top - row.top;
      else if (row.bottom > frame.bottom) box.scrollTop += row.bottom - frame.bottom;
    } else if (chose) box?.children[place]?.scrollIntoView({ block: "nearest" });
    if (chose && detail.current) {
      detail.current.scrollTop = 0;
      // under the bar that sticks to the top its heading is not in view
      const bar = Number.parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--bar-height"));
      if (detail.current.getBoundingClientRect().top < bar) detail.current.scrollIntoView();
    }
  }, [current, place]);

  return (
    <section className="card flush" aria-label={t("fix.queue")}>
      <div className="toolbar">
        <SearchBox label={t("controls.search")} value={f.q} onChange={(q) => filter({ q })} />
        <ControlFilters {...choices} severity={f.severity} area={f.area} onSeverity={(severity) => filter({ severity })} onArea={(area) => filter({ area })} />
        {/* the export has the failing controls of the severity and area chosen (not of the search): none, only its header row */}
        {!DEMO && <ExportLink href={api.remediationCSV(lang, f.severity, f.area)} title={t("fix.exportHelp")} empty={!exportable} />}
      </div>
      <div className="split workbench">
        <div className="split-list">
          {failing.length === 0 ? (
            <NothingFails counts={sum(all)} />
          ) : queue.length === 0 ? (
            <NoMatch text={t("controls.noMatch")} onClear={() => filter({ q: "", severity: "", area: "" })} />
          ) : (
            <>
              <h2 className="group-head queue-head">
                <span>
                  {t("fix.queue")} <span className="count">{queue.length.toLocaleString(lang)}</span>
                </span>
                <span className="queue-order">{t("overview.fixFirstHelp")}</span>
              </h2>
              <ol className="queue" ref={items} onKeyDown={keyDown}>
                {queue.map((c, i) => {
                  const on = i === place;
                  return (
                    <li key={controlKey(c)}>
                      <a href={fixAddress(c)} aria-current={on ? "true" : undefined} tabIndex={on || (place < 0 && i === 0) ? 0 : -1}>
                        <Severity value={c.severity} bare />
                        <span className="id">{c.id}</span>
                        <span className="queue-title">{ctitle(c, lang)}</span>
                        <span className="queue-hosts">{t("profile.hosts", c.counts.FAIL ?? 0)}</span>
                        <span className="gain" title={t("fix.gainHelp")}>
                          {t("overview.gain", { n: points(gain(c)) })}
                        </span>
                      </a>
                    </li>
                  );
                })}
              </ol>
            </>
          )}
        </div>
        {chosen && (
          // focusable: it scrolls by itself, which the keyboard has to reach
          <section className="split-detail" aria-label={t("fix.chosen")} tabIndex={0} ref={detail}>
            <div className="stepper">
              <span className="muted small">{place >= 0 && t("fix.place", { n: place + 1, total: queue.length })}</span>
              <Step to={place > 0 ? queue[place - 1] : undefined} text={t("fix.previous")} />
              <Step to={queue[place + 1]} text={t("fix.next")} titled />
            </div>
            <Chosen profile={chosen.profile} id={chosen.id} />
          </section>
        )}
      </div>
    </section>
  );
}

/** A link to the control before or after the chosen one. It stays, without a target, where there is none: it keeps the focus. */
function Step({ to, text, titled = false }: { to?: ControlSummary; text: string; titled?: boolean }) {
  const { lang } = useI18n();
  return (
    <a className={`button compact${titled ? " step-titled" : ""}${titled && to ? " primary" : ""}`} {...(to ? { href: fixAddress(to) } : { role: "link", "aria-disabled": true, tabIndex: 0 })}>
      {text}
      {to && <span className={titled ? "step-title" : "sr-only"}>{ctitle(to, lang)}</span>}
    </a>
  );
}

/** The chosen control: the hosts that fail it and how to fix it. The one before stays, faint, until this one is there. */
function Chosen({ profile, id }: Ref) {
  const { t } = useI18n();
  const state = useAsync(() => api.control(profile, id, STALE_DAYS), [profile, id]);
  return (
    <Await state={state} skeleton={<Skeleton height={200} />} notFound={t("controls.notFound")}>
      {({ control: c, info }) => (
        <div className="stack" key={controlKey(c)}>
          <ControlHead c={c} info={info} as="h2">
            <a href={controlAddress(c.profile, c.id)}>{t("fix.controlPage")}</a>
          </ControlHead>
          <ControlParts c={c} info={info} hosts={c.hosts.filter((h) => h.status === "FAIL").sort(hostOrder)} as="h3" scrolls={false} none={t("control.noneFailing")} />
        </div>
      )}
    </Await>
  );
}
