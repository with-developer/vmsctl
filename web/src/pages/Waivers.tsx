import { useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import { ago, controlAddress, controlsAddress, ctitle } from "../lib/format";
import { useAsync, useNow } from "../lib/hooks";
import { hostAddress } from "../lib/hostView";
import { useI18n } from "../lib/i18n";
import { useListAddress } from "../lib/listAddress";
import { WAIVER_TABS, actorName, daysLeft, parseWaiversView, replacement, waiverGroups, waiversAddress, type WaiverTab, type WaiversView } from "../lib/serverWaiver";
import { useSession } from "../lib/session";
import type { Waiver, WaiverList } from "../lib/types";
import { addDays, utcDay } from "../lib/waiver";
import { Await, Command, Empty, NoMatch, PageHeader, RowsSkeleton, Severity, StatusLabel, StatusSign, Tag } from "../components/ui";
import { Done, Revoke, WaiverForm } from "../components/serverWaiver";
import { DEFAULT_DAYS, WaiverPanel } from "../components/waiver";

const PAGE = 50;
const TABS = Object.keys(WAIVER_TABS) as WaiverTab[];

/** The waivers the server keeps (ADR 0023 §5): in force, ending soon, out of date, and those that ended, each decision with the hosts
 * it was made for. */
export function WaiversPage() {
  const { t, lang } = useI18n();
  const session = useSession();
  const [view, setView] = useState<WaiversView>(() => parseWaiversView(location.hash));
  const [pages, setPages] = useState(1);
  const [done, setDone] = useState<{ text: string; n: number } | null>(null);
  useListAddress("waivers", view, setView, parseWaiversView, waiversAddress);
  const filters = [view.tab, view.batch, view.host];
  useEffect(() => setPages(1), filters);
  const state = useAsync(async (): Promise<WaiverList> => {
    const ask = (page: number) => api.waivers({ state: WAIVER_TABS[view.tab], batch: view.batch, host: view.host, limit: PAGE, offset: page * PAGE });
    const list = await Promise.all(Array.from({ length: pages }, (_, i) => ask(i)));
    // a waiver made or revoked between two of the answers moves the others: none is listed twice
    const all = new Map(list.flatMap((l) => l.waivers).map((w) => [w.id, w]));
    return { ...list[list.length - 1], waivers: [...all.values()] };
  }, [...filters, pages]);
  const choose = (change: Partial<WaiversView>) => {
    setDone(null);
    setView((v) => ({ ...v, ...change }));
  };
  const finish = (text: string) => {
    setDone((d) => ({ text, n: (d?.n ?? 0) + 1 }));
    state.reload();
  };
  const counts = state.data?.counts;
  const count = (tab: WaiverTab) => (counts ? (tab === "ended" ? counts.expired + counts.revoked : counts[tab]) : null);
  const none = counts && counts.active + counts.stale + counts.expired + counts.revoked === 0;
  const hostName = state.data?.waivers.find((w) => w.asset.id === view.host)?.asset.name ?? `#${view.host}`;
  return (
    <>
      <PageHeader title={t("waivers.title")} subtitle={t("waivers.subtitle")} />
      {done && <Done key={done.n}>{done.text}</Done>}
      <section className="card flush" aria-labelledby="waivers-list">
        <div className="toolbar">
          <div className="segmented" role="group" aria-label={t("filter.show")}>
            {TABS.map((tab) => (
              <button key={tab} aria-pressed={view.tab === tab} onClick={() => choose({ tab })}>
                {t(`waivers.tab.${tab}`)} {count(tab) !== null && <span className="count">{count(tab)?.toLocaleString(lang)}</span>}
              </button>
            ))}
          </div>
          {view.batch && (
            <button className="tag" onClick={() => choose({ batch: "" })} title={t("waivers.clear")}>
              {t("waivers.batchFilter", { batch: view.batch })} ×
            </button>
          )}
          {view.host > 0 && (
            <button className="tag" onClick={() => choose({ host: 0 })} title={t("waivers.clear")}>
              {hostName} ×
            </button>
          )}
        </div>
        <h2 id="waivers-list" className="sr-only">
          {t(`waivers.tab.${view.tab}`)}
        </h2>
        <Await state={state} skeleton={<RowsSkeleton rows={8} />}>
          {(d) =>
            none && !view.batch && !view.host ? (
              <Empty>
                <p>{t("waivers.noneYet")}</p>
                {session.canWaive ? (
                  <>
                    <p className="small">{t("waivers.howAdmin")}</p>
                    <a className="button" href={controlsAddress({ q: "", status: "failing", sort: "failing", severity: "", area: "" })}>
                      {t("waivers.toControls")}
                    </a>
                  </>
                ) : (
                  <>
                    <p className="small">{t("waivers.howToken")}</p>
                    <Command text="vmsctl server token create --scope admin --name kim" />
                  </>
                )}
              </Empty>
            ) : d.waivers.length === 0 ? (
              view.batch || view.host ? (
                <NoMatch text={t("waivers.none")} onClear={() => choose({ batch: "", host: 0 })} />
              ) : (
                <Empty>{t("waivers.none")}</Empty>
              )
            ) : (
              <>
                <p className="card-note">{t(`waivers.help.${view.tab}`)}</p>
                <ul className="waivers">
                  {waiverGroups(d.waivers).map((g) => (
                    <WaiverItem key={g.key} waivers={g.waivers} may={session.canWaive === true} complete={d.waivers.length === d.total} batchShown={view.batch !== ""} onBatch={(batch) => choose({ batch })} onDone={finish} onStale={state.reload} />
                  ))}
                </ul>
                <div className="tablefoot">
                  <span>{t("waivers.showing", { n: d.waivers.length, total: d.total })}</span>
                  {d.waivers.length < d.total && <button onClick={() => setPages((p) => p + 1)}>{t("hosts.more")}</button>}
                </div>
              </>
            )
          }
        </Await>
      </section>
    </>
  );
}

/** How many hosts of a decision are listed at first. */
const HOSTS = 10;

type Open = { panel: "replace" | "revoke"; id: number } | { panel: "batch" | "yaml" };

/** One decision: the control, why and until when, and beside it the hosts and images it is for. */
function WaiverItem({ waivers, may, complete, batchShown, onBatch, onDone, onStale }: {
  waivers: Waiver[];
  may: boolean;
  /** Whether the list has every waiver that matches, not only the first pages. */
  complete: boolean;
  /** Whether the list shows only the waivers of one batch. */
  batchShown: boolean;
  onBatch: (batch: string) => void;
  onDone: (text: string) => void;
  onStale: () => void;
}) {
  const { t, lang } = useI18n();
  const now = useNow();
  const [open, setOpen] = useState<Open | null>(null);
  const [all, setAll] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  const close = () => {
    setOpen(null);
    opener.current?.focus(); // the button is still there: the keyboard goes on from it
  };
  const forms = {
    onClose: close,
    onStale: () => {
      close();
      onStale();
    },
    onDone: (text: string) => {
      setOpen(null); // a renewed waiver stays on the list of those that ended
      onDone(text);
    },
  };
  /** A button that opens a form of this decision, or closes it. */
  const opens = (what: Open, text: string, of: string) => {
    const on = open?.panel === what.panel && (!("id" in what) || ("id" in open && open.id === what.id));
    return (
      <button
        className="compact"
        aria-expanded={on}
        aria-label={`${text}: ${of}`}
        onClick={(e) => {
          opener.current = e.currentTarget;
          setOpen(on ? null : what);
        }}
      >
        {text}
      </button>
    );
  };

  const w = waivers[0];
  const inForce = w.state === "active" || w.state === "stale";
  const known = waivers.find((x) => x.title) ?? w; // the latest result of a host may not have the control
  const who = (a: Waiver["createdBy"] | undefined, at: string) => ({ who: actorName(a, t), ago: ago(at, now, t) });
  const left = daysLeft(w.expires, utcDay(new Date(now)));
  const shown = all || waivers.length <= HOSTS + 2 ? waivers : waivers.slice(0, HOSTS);
  // why a waiver does not apply: said once where it is the same for every host, else at each host
  const noteOf = (x: Waiver) => {
    if (x.state === "stale") return x.waivable && x.waivable.revision !== x.revision ? t("waivers.staleRevision", { old: x.revision, new: x.waivable.revision }) : t("waivers.staleWhy", { old: x.revision });
    return x.state === "active" && !x.applies ? t("waivers.idle") : "";
  };
  const note = noteOf(w);
  const sameNote = waivers.every((x) => noteOf(x) === note);
  return (
    <li className={inForce ? "" : "over"}>
      <div className="waiver-item">
        <div className="waiver-what">
          <h3>
            <a href={controlAddress(w.profile, w.control)}>{ctitle(known, lang) || w.control}</a>
          </h3>
          <p className="facts">
            <span className="id">{w.control}</span>
            {known.severity && <Severity value={known.severity} />}
            <span>{w.profile}</span>
          </p>
          <p className="waiver-reason">{w.reason}</p>
          <p className="muted small">
            {t("swaiver.madeBy", who(w.createdBy, w.createdAt))}
            {w.batchSize > 1 && (
              <>
                {" · "}
                {/* those not in this group: of another control, or ended since */}
                {batchShown || waivers.length === w.batchSize ? (
                  t("waivers.batch", w.batchSize)
                ) : (
                  <button className="linkbutton" onClick={() => onBatch(w.batch)}>
                    {t("waivers.batch", w.batchSize)}
                  </button>
                )}
              </>
            )}
          </p>
          {sameNote && note && <p className="small">{note}</p>}
          <div className="waiver-actions">
            {may && inForce && w.batchInForce > 1 && opens({ panel: "batch" }, t("waivers.revokeBatch", w.batchInForce), w.control)}
            {w.state === "active" && opens({ panel: "yaml" }, t("waivers.export"), w.control)}
          </div>
        </div>
        <div className="waiver-end">
          {inForce ? (
            <>
              <p className={w.ending ? "ending" : ""}>
                {left > 0 ? t("waivers.daysLeft", left) : t("waivers.lastDay")} {w.ending && left > 0 && <Tag>{t("waivers.soon")}</Tag>}
              </p>
              <p className="muted small">{t("waivers.until", { expires: w.expires })}</p>
            </>
          ) : (
            <>
              <p>
                <Tag>{t(`waivers.state.${w.state}`)}</Tag>
              </p>
              <p className="muted small">{t("waivers.wasUntil", { expires: w.expires })}</p>
            </>
          )}
          {w.revokedAt && !w.replacedBy && <p className="muted small">{t("waivers.revokedBy", { reason: w.revokeReason ?? "", ...who(w.revokedBy, w.revokedAt) })}</p>}
        </div>
        <ul className="waiver-assets" aria-label={t("overview.hosts")}>
          {shown.map((x) => (
            <li key={x.id}>
              <div className="waiver-asset">
                {x.applies && <StatusSign status="WAIVED" />}
                <span className="waiver-host-name">
                  {/* a waiver that ended can be of a host that was deleted since */}
                  {inForce ? (
                    <a className="hostname" href={hostAddress(x.asset.id, { page: x.asset.kind === "image" ? "images" : "hosts", control: `${x.profile}/${x.control}` })}>
                      {x.asset.name}
                    </a>
                  ) : (
                    <span className="hostname">{x.asset.name}</span>
                  )}
                  {x.asset.kind === "image" && <Tag>{t("host.image")}</Tag>}
                  {inForce && !x.applies && <Tag>{t(`waivers.state.${x.state}`)}</Tag>}
                  {x.hostStatus && (
                    <span className="muted small">
                      {t("swaiver.hostReported")} <StatusLabel status={x.hostStatus} />
                    </span>
                  )}
                  {x.revokedAt && x.replacedBy && <span className="muted small">{t("waivers.replacedBy", { id: x.replacedBy, ...who(x.revokedBy, x.revokedAt) })}</span>}
                </span>
                {/* the server says where another waiver could take its place: not where the host passes the control now */}
                {may && x.waivable && opens({ panel: "replace", id: x.id }, t(x.state === "expired" ? "waivers.renew" : "waivers.replace"), `${x.control}, ${x.asset.name}`)}
                {may && inForce && opens({ panel: "revoke", id: x.id }, t("waivers.revoke"), `${x.control}, ${x.asset.name}`)}
              </div>
              {!sameNote && noteOf(x) && <p className="waiver-note small">{noteOf(x)}</p>}
              {open?.panel === "replace" && open.id === x.id && <Replace w={x} {...forms} />}
              {open?.panel === "revoke" && open.id === x.id && <Revoke id={x.id} control={x.control} host={x.asset.name} {...forms} />}
            </li>
          ))}
          {shown.length < waivers.length && (
            <li>
              <button className="compact" onClick={() => setAll(true)}>
                {t("waivers.moreHosts", waivers.length - shown.length)}
              </button>
            </li>
          )}
        </ul>
      </div>
      {open?.panel === "batch" && <Revoke id={w.id} control={w.control} host={w.asset.name} batch={w.batchInForce} {...forms} />}
      {open?.panel === "yaml" && (
        <WaiverPanel
          profile={w.profile}
          control={w.control}
          hosts={waivers.map((x) => ({ name: x.asset.name, revision: x.revision, digest: x.digest ?? "" }))}
          note={!complete && waivers.length < w.batchSize ? t("waivers.exportPart", waivers.length) : undefined}
          reason={w.reason}
          expires={w.expires}
          onClose={close}
        />
      )}
    </li>
  );
}

type FormProps = { w: Waiver; onDone: (text: string) => void; onStale: () => void; onClose: () => void };

/** Another waiver in place of this one: a later day, another reason, or the same for the profile revision the host scans with now. */
function Replace({ w: now, onDone, onStale, onClose }: FormProps) {
  const { t } = useI18n();
  const [w] = useState(now); // what was shown when the form was opened
  const today = utcDay(new Date());
  const revision = w.waivable?.revision ?? w.revision;
  return (
    <WaiverForm
      title={t(w.state === "expired" ? "waivers.renewTitle" : "waivers.replaceTitle", { control: w.control, host: w.asset.name })}
      help={
        <>
          <p>{t("waivers.replaceHelp")}</p>
          {revision !== w.revision && <p>{t("waivers.replaceRevision", { old: w.revision, new: revision })}</p>}
        </>
      }
      reason={w.reason}
      expires={w.state === "expired" ? addDays(today, DEFAULT_DAYS) : w.expires}
      submit={t(w.state === "expired" ? "waivers.renew" : "waivers.replace")}
      onSubmit={async (reason, expires) => {
        await api.addWaivers(replacement(w, reason, expires));
        onDone(t("waivers.replaced", { control: w.control, host: w.asset.name, expires }));
      }}
      onStale={onStale}
      onClose={onClose}
    />
  );
}
