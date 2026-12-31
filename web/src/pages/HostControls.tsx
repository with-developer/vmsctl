import { type RefObject, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { api, problemText } from "../lib/api";
import { useAsync, useMedia, useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { ago, compareControls, controlAddress, ctitle, filterChoices, firstShown, fleetUses, matchesControl } from "../lib/format";
import { type HostView, controlKey, hostAddress } from "../lib/hostView";
import { useProfile } from "../lib/profile";
import { rovingMove } from "../lib/roving";
import { useSession } from "../lib/session";
import { profileOf } from "../lib/waiver";
import { SelectField } from "../components/fields";
import { Empty, SearchBox, Severity, Skeleton, StatusChips, StatusLabel, StatusSign, Tag } from "../components/ui";
import { ControlDetail, packCheckIDs } from "../components/checks";
import { Done, Revoke, ServerWaiverNote, WaiveOnServer, WaiverSource, useOpener } from "../components/serverWaiver";
import { WaiverPanel } from "../components/waiver";
import { IconChevron } from "../components/icons";
import { STATUSES, type ControlRow, type Diff, type HostDetail, type ScanDoc, type ScanRow, type Status } from "../lib/types";

/** What the list of controls is filtered by; the page keeps it while another tab is open. */
export interface Filters {
  q: string;
  area: string; // "" for every area
  shown: Set<Status>;
}

/** Whether the filters let a control through. */
export function passes(c: ControlRow, f: Filters): boolean {
  return f.shown.has(c.status) && matchesControl(c, { q: f.q, severity: "", area: f.area });
}

/** The filters with as little changed as shows the control: a link to a control shows it whatever is filtered. */
export function revealing(c: ControlRow, f: Filters): Filters {
  const wide = { ...f, shown: f.shown.has(c.status) ? f.shown : new Set([...f.shown, c.status]) };
  return passes(c, wide) ? wide : { ...wide, q: "", area: "" };
}

/** The status a control had in the scan before, as the comparison of the two says it; "" when it was not checked then. */
export function statusBefore(c: ControlRow, d: Diff): { status: Status | ""; checksChanged: boolean } {
  const change = [d.regressed, d.fixed, d.changed, d.added].flat().find((x) => controlKey(x) === controlKey(c));
  // The comparison is of what the host reported, which a waiver of the server covers.
  return change ? { status: change.old, checksChanged: change.old === change.new } : { status: c.hostStatus ?? c.status, checksChanged: false };
}

/** From here on the list and the open control stand side by side (the width at which style.css lays out a phone). */
const WIDE = "(min-width: 761px)";

/**
 * The host's controls by status, and one of them open: beside the list in a wide window, where the first one is open to begin with,
 * and under its row in a narrow one. The list is one stop of the keyboard: the arrows go through it, and Tab goes on to the details.
 */
export function Controls({ host, view, go, filters: f, setFilters, before, landing, onLanded, reload }: {
  host: HostDetail;
  view: HostView;
  go: (change: Partial<HostView>) => void;
  filters: Filters;
  setFilters: (f: Filters) => void;
  /** The scan before the latest one, and how that compares with it (null while it is not known). */
  before: { scan: ScanRow; diff: Diff | null } | null;
  /** The control that a link on this page leads to: its row takes the focus, which the link had. */
  landing: string;
  onLanded: () => void;
  reload: () => void;
}) {
  const { t, lang } = useI18n();
  const wide = useMedia(WIDE);
  const controls = host.controls;
  const rows = useMemo(() => controls.filter((c) => passes(c, f)).sort(compareControls), [controls, f]);
  const counts = useMemo(() => Object.fromEntries(STATUSES.map((s) => [s, controls.filter((c) => c.status === s).length])), [controls]);
  const areas = useMemo(() => filterChoices(controls).areas, [controls]);
  const several = new Set(controls.map((c) => c.profile)).size > 1;
  const worse = useMemo(() => new Set((before?.diff?.regressed ?? []).map(controlKey)), [before?.diff]);

  // The open control: the one of the address, else (beside the list) the one that was open last, or the first.
  const last = useRef("");
  const find = (key: string) => rows.find((c) => controlKey(c) === key);
  // One that the address does not name stays open when the window gets narrow: a form in it may be half written.
  const [stays, setStays] = useState("");
  const [was, setWas] = useState(wide);
  if (was !== wide) {
    setWas(wide);
    setStays(wide || find(view.control) ? "" : last.current);
  }
  const open = find(view.control) ?? (wide ? (find(last.current) ?? rows[0]) : find(stays));
  const openKey = open ? controlKey(open) : "";
  const pick = (key: string) => go({ control: key });
  // Another one than what was just done was about: its message goes.
  const choose = (key: string) => {
    setDone(null);
    setStays("");
    pick(key);
  };
  // A filter that hides the control of the address opens another one, or none: the address follows, so that a link shows what is shown.
  const filter = (next: Filters) => {
    setFilters(next);
    if (controls.some((x) => controlKey(x) === stays && !passes(x, next))) setStays("");
    const c = controls.find((x) => controlKey(x) === view.control);
    if (!c || passes(c, next)) return;
    const first = wide ? controls.filter((x) => passes(x, next)).sort(compareControls)[0] : undefined;
    pick(first ? controlKey(first) : "");
  };

  // An address that names a control shows it, whatever the filters are.
  useLayoutEffect(() => {
    const c = controls.find((x) => controlKey(x) === view.control);
    if (c && !passes(c, f)) setFilters(revealing(c, f));
    // not when the filters change: they may hide it then
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view.control]);
  // A new result, or a waiver, gives what is open another status: it stays open and in the list.
  useLayoutEffect(() => {
    const c = controls.find((x) => controlKey(x) === last.current);
    if (!c || f.shown.has(c.status)) return;
    setFilters(revealing(c, f));
    pick(last.current);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [controls]);
  useLayoutEffect(() => {
    last.current = openKey;
  });

  const list = useRef<HTMLDivElement>(null);
  const rowOf = (key: string) => [...(list.current?.querySelectorAll<HTMLElement>("[data-key]") ?? [])].find((el) => el.dataset.key === key);
  // one tab stop: the open control beside the list, and without one there the row that had the focus last
  const [active, setActive] = useState("");
  const stop = wide ? openKey : controlKey(find(active) ?? open ?? rows[0] ?? { profile: "", id: "" });
  const keyDown = (e: React.KeyboardEvent) => {
    const from = rows.findIndex((c) => controlKey(c) === (e.target as HTMLElement).dataset.key);
    const to = from < 0 ? null : rovingMove(e, { row: from, col: 0 }, rows.length, 1);
    if (!to) return;
    e.preventDefault();
    const key = controlKey(rows[to.row]);
    if (wide) choose(key);
    rowOf(key)?.focus();
  };
  useEffect(() => {
    if (!landing || landing !== openKey) return;
    const row = rowOf(landing);
    row?.focus({ preventScroll: true });
    row?.scrollIntoView({ block: wide ? "nearest" : "start" });
    onLanded();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [landing, openKey]);

  // The stored result holds the evidence. It is asked for once something is open. Not the previous scan's evidence next to a newer
  // scan's status, while the newer one loads ("scan now").
  const wanted = open !== undefined;
  const doc = useAsync(() => (wanted ? api.scan(host.latestScan) : Promise.resolve(null as ScanDoc | null)), [wanted, host.latestScan], false);
  // What was just done to a control's waiver: said in its place while it is open.
  const [done, setDone] = useState<{ key: string; text: string } | null>(null);

  // The details are one element of the page that is moved between its two places, under the row and beside the list: drawn anew they would
  // lose what is written in a form, and the button that opened it.
  const [box] = useState(() => Object.assign(document.createElement("div"), { className: "moved" }));
  const focused = useRef<HTMLElement | null>(null);
  const place = <Moved box={box} focused={focused} row={() => rowOf(openKey)} />;
  const detail = open && (
    <Detail
      key={openKey}
      host={host}
      control={open}
      several={several}
      doc={doc}
      before={before}
      done={done?.key === openKey ? done.text : ""}
      onDone={(text) => {
        setDone({ key: openKey, text });
        reload();
      }}
      reload={reload}
      titled={wide}
    />
  );
  const row = (c: ControlRow) => {
    const key = controlKey(c);
    const on = key === openKey;
    return (
      <li key={key} className={on ? "open" : ""}>
        <a
          className="control-row"
          href={hostAddress(host.id, { page: view.page, control: key })}
          data-key={key}
          tabIndex={key === stop ? 0 : -1}
          {...(wide ? { "aria-current": on ? ("true" as const) : undefined, "aria-controls": "control-detail" } : { role: "button", "aria-expanded": on })}
          onFocus={() => setActive(key)}
          onClick={(e) => {
            if (e.ctrlKey || e.metaKey || e.shiftKey) return; // to another tab of the browser
            e.preventDefault();
            choose(on && !wide ? "" : key);
          }}
          onKeyDown={(e) => {
            if (wide || e.key !== " ") return;
            e.preventDefault(); // Space presses a button, and must not scroll the page
            e.currentTarget.click();
          }}
        >
          <StatusSign status={c.status} />
          <span className="id">{c.id}</span>
          <span className="control-title">
            <span>{ctitle(c, lang)}</span> {worse.has(key) && <Tag>{t("change.regressed")}</Tag>} {c.status === "WAIVED" && <WaiverSource waiver={c.waiver} />} {several && <span className="muted small">{c.profile}</span>}
          </span>
          <Severity value={c.severity} bare />
          {!wide && <IconChevron open={on} />}
        </a>
        {on && !wide && <div className="control-body">{place}</div>}
      </li>
    );
  };

  return (
    <section className="card flush" aria-labelledby="host-controls">
      <h2 id="host-controls" className="sr-only">
        {t("host.controls")}
      </h2>
      <div className="toolbar">
        <SearchBox label={t("controls.search")} value={f.q} onChange={(q) => filter({ ...f, q })} />
        {areas.length > 1 && (
          <SelectField label={t("filter.area")} value={f.area} options={[["", t("filter.all")], ...areas.map((a): [string, string] => [a, t(`area.${a}`)])]} onChange={(area) => filter({ ...f, area })} />
        )}
        <StatusChips
          counts={counts}
          shown={f.shown}
          onToggle={(s) => {
            const shown = new Set(f.shown);
            if (!shown.delete(s)) shown.add(s);
            filter({ ...f, shown });
          }}
        />
      </div>
      {rows.length === 0 ? (
        <Empty>
          <p>{t("host.empty")}</p>
          <button onClick={() => setFilters({ q: "", area: "", shown: firstShown(controls) })}>{t("filter.clear")}</button>
        </Empty>
      ) : (
        <div className="split">
          <div className="split-list" ref={list} onKeyDown={keyDown}>
            {STATUSES.map((s) => ({ s, group: rows.filter((c) => c.status === s) }))
              .filter(({ group }) => group.length > 0)
              .map(({ s, group }) => (
                <div key={s} role="group" aria-labelledby={`group-${s}`}>
                  <h3 className="group-head" id={`group-${s}`}>
                    {t(`status.${s}`)} <span className="count">{group.length}</span>
                  </h3>
                  <ul className="controls">{group.map(row)}</ul>
                </div>
              ))}
          </div>
          {wide && (
            // focusable: it scrolls by itself, which the keyboard has to reach
            <section className="split-detail" id="control-detail" aria-labelledby="control-title" tabIndex={0} key={openKey}>
              {place}
            </section>
          )}
        </div>
      )}
      {detail && createPortal(detail, box)}
    </section>
  );
}

/** Where the details are now. The focus that was in them as they left their last place goes with them; where it was on the pane around them, which
 * is only beside the list, it goes to the row. */
function Moved({ box, focused, row }: { box: HTMLElement; focused: RefObject<HTMLElement | null>; row: () => HTMLElement | undefined }) {
  const here = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    here.current?.append(box);
    for (const x of box.querySelectorAll<HTMLElement>("[popover]")) x.showPopover?.(); // an open calendar: moving it hid it
    focused.current?.focus();
    focused.current = null;
    return () => {
      const el = document.activeElement;
      focused.current = el instanceof HTMLElement && box.contains(el) ? el : el && el === box.closest("section.split-detail") ? (row() ?? null) : null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [box, focused]);
  return <div className="moved" ref={here} />;
}

/** A control of the host: what it is, how it was before, what its checks observed and how to fix them, and its waiver. titled is
 * false under a row of the list, which has its title already. */
function Detail({ host, control: c, several, doc, before, done, onDone, reload, titled }: {
  host: HostDetail;
  control: ControlRow;
  several: boolean;
  doc: ReturnType<typeof useAsync<ScanDoc | null>>;
  before: { scan: ScanRow; diff: Diff | null } | null;
  done: string;
  onDone: (text: string) => void;
  reload: () => void;
  titled: boolean;
}) {
  const { t, lang } = useI18n();
  const now = useNow();
  const { list } = useProfile();
  const infoState = useAsync(() => api.controlInfo(c.profile, c.id), [c.profile, c.id], false);
  // The control's rules on the server: its fix text (ADR 0018). null: a control the server does not know.
  const info = infoState.loading || infoState.error ? undefined : infoState.data;
  // A policy pack's control (no rules on the server): the rules of the built-in checks it lists, by ID (ADR 0019).
  const packChecks = info === null && doc.data ? packCheckIDs(doc.data, c.profile, c.id) : [];
  const builtinState = useAsync(() => api.checksInfo(packChecks), [packChecks.join(",")], false);
  const builtin = builtinState.error ? undefined : (builtinState.data ?? undefined);
  const failed = infoState.error ? infoState : builtinState.error ? builtinState : null;
  const was = before?.diff ? statusBefore(c, before.diff) : null;
  // the page of a control lists the hosts, not the images: it has nothing of a profile that only images have results of
  const hasPage = fleetUses(list).some((p) => p.id === c.profile);
  return (
    <>
      <header className="detail-head">
        {titled && <h2 id="control-title">{ctitle(c, lang)}</h2>}
        <p className="facts">
          {titled && (
            <>
              <StatusLabel status={c.status} />
              <Severity value={c.severity} />
              <span className="id">{c.id}</span>
            </>
          )}
          {c.area && <span>{t(`area.${c.area}`)}</span>}
          {several && <span>{c.profile}</span>}
          {before && was && (
            <span>
              {!was.status ? (
                t("host.beforeNone")
              ) : was.status === c.status ? (
                t(was.checksChanged ? "host.beforeChecks" : "host.beforeSame", { ago: ago(before.scan.receivedAt, now, t) })
              ) : (
                <>
                  {t("host.before", { ago: ago(before.scan.receivedAt, now, t) })} <StatusLabel status={was.status} />
                  {was.checksChanged && `, ${t("diff.checksChanged")}`}
                </>
              )}
            </span>
          )}
        </p>
      </header>
      {done && <Done>{done}</Done>}
      <ServerWaiverNote by={c} asset={host.id} />
      {c.waiver?.source === "host" && doc.data && !doc.data.controls.some((x) => controlKey(x) === controlKey(c) && x.waiver) && <p className="notice">{t("swaiver.hostNote")}</p>}
      {doc.error ? (
        <div className="notice error" role="alert">
          <p>{problemText(doc.error, t) || t("error")}</p>
          <button onClick={doc.reload}>{t("retry")}</button>
        </div>
      ) : doc.data ? (
        <ControlDetail control={c} doc={doc.data} info={info} builtin={builtin} />
      ) : (
        <div aria-busy="true">
          <Skeleton height={72} />
        </div>
      )}
      {failed && c.status === "FAIL" && (
        <p className="small">
          {t("host.fixUnknown")}{" "}
          <button className="linkbutton" onClick={failed.reload}>
            {t("retry")}
          </button>
        </p>
      )}
      <Actions host={host} control={c} doc={doc.data} hasPage={hasPage} onDone={onDone} onStale={reload} />
    </>
  );
}

/** What to do about a control on this host besides fixing it: accept it, with a waiver the server keeps, for an admin, or for a failing one with a
 * waiver for the host's vmsctl.yaml, which has the revision (and a pack's digest) of the host's latest result; end a waiver of the
 * server; or look at the other hosts. */
function Actions({ host, control, doc, hasPage, onDone, onStale }: { host: HostDetail; control: ControlRow; doc: ScanDoc | null; hasPage: boolean; onDone: (text: string) => void; onStale: () => void }) {
  const { t } = useI18n();
  const session = useSession();
  const [open, setOpen] = useState<"" | "server" | "yaml" | "revoke">("");
  const server = useOpener(open === "server");
  const yaml = useOpener(open === "yaml");
  const revoke = useOpener(open === "revoke");
  const close = () => setOpen("");
  const finish = (text: string) => {
    close();
    onDone(text);
  };
  const stale = () => {
    close();
    onStale();
  };
  const waiver = control.waiver?.source === "server" ? control.waiver : undefined;
  if (open === "server") {
    return (
      <WaiveOnServer
        profile={control.profile}
        control={control.id}
        hosts={[{ hostId: host.id, host: host.name, status: control.status, stale: host.stale, scanId: host.latestScan, waivable: control.waivable }]}
        pick={false}
        image={host.kind === "image"}
        onDone={(_, expires) => finish(t("swaiver.done", { expires }))}
        onStale={stale}
        onClose={close}
      />
    );
  }
  if (open === "yaml" && doc) {
    const p = profileOf(doc, control.profile);
    return <WaiverPanel profile={control.profile} control={control.id} hosts={[{ name: host.name, revision: p?.revision ?? 0, digest: p?.digest ?? "" }]} onClose={close} />;
  }
  if (open === "revoke" && waiver?.id) {
    return <Revoke id={waiver.id} control={control.id} host={host.name} onDone={finish} onStale={stale} onClose={close} />;
  }
  const accept = control.status === "FAIL" || control.status === "MANUAL";
  return (
    <div className="detail-actions">
      {accept && doc && session.canWaive && control.waivable && (
        <button ref={server} onClick={() => setOpen("server")}>
          {t("swaiver.open")}
        </button>
      )}
      {control.status === "FAIL" && doc && (
        <button ref={yaml} onClick={() => setOpen("yaml")}>
          {t("waiver.open")}
        </button>
      )}
      {session.canWaive && waiver?.id && (
        <button ref={revoke} onClick={() => setOpen("revoke")}>
          {t("swaiver.revoke")}
        </button>
      )}
      {hasPage && (
        <a className="go" href={controlAddress(control.profile, control.id)}>
          {t("host.allHosts")}
        </a>
      )}
    </div>
  );
}
