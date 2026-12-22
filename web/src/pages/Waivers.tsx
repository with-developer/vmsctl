import { useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import { ago, controlAddress, ctitle } from "../lib/format";
import { useAsync, useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { useListAddress } from "../lib/listAddress";
import { WAIVER_TABS, actorName, parseWaiversView, replacement, waiversAddress, type WaiverTab, type WaiversView } from "../lib/serverWaiver";
import { useSession } from "../lib/session";
import type { Waiver, WaiverList } from "../lib/types";
import { addDays, utcDay } from "../lib/waiver";
import { Avatar, Await, Empty, PageHeader, Severity, Skeleton, StatusBadge } from "../components/ui";
import { Done, WaiverForm } from "../components/serverWaiver";
import { DEFAULT_DAYS, WaiverPanel } from "../components/waiver";

const PAGE = 50;
const TABS = Object.keys(WAIVER_TABS) as WaiverTab[];

/** The waivers the server keeps (ADR 0023 §5): in force, ending soon, out of date, and those that ended, each with its host and batch. */
export function WaiversPage() {
  const { t } = useI18n();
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
      <div className="toolbar">
        <div className="segmented wrap" role="group" aria-label={t("filter.show")}>
          {TABS.map((tab) => (
            <button key={tab} className={view.tab === tab ? "on" : ""} aria-pressed={view.tab === tab} onClick={() => choose({ tab })}>
              {t(`waivers.tab.${tab}`)} {count(tab) !== null && <span className="count">{count(tab)}</span>}
            </button>
          ))}
        </div>
        {view.batch && (
          <button className="chip-label active" onClick={() => choose({ batch: "" })} title={t("waivers.clear")}>
            {t("waivers.batchFilter", { batch: view.batch })} ×
          </button>
        )}
        {view.host > 0 && (
          <button className="chip-label active" onClick={() => choose({ host: 0 })} title={t("waivers.clear")}>
            {hostName} ×
          </button>
        )}
      </div>
      {done && <Done key={done.n}>{done.text}</Done>}
      <Await state={state} skeleton={<div className="card"><Skeleton height={220} /></div>}>
        {(d) => (
          <section className="card flush" aria-labelledby="waivers-list">
            <h2 id="waivers-list" className="sr-only">
              {t(`waivers.tab.${view.tab}`)}
            </h2>
            <p className="muted small waivers-help">{t(`waivers.help.${view.tab}`)}</p>
            {d.waivers.length === 0 ? (
              <Empty>
                {t(none && !view.batch && !view.host ? "waivers.noneYet" : "waivers.none")}{" "}
                {none && !view.batch && !view.host && t(session.canWaive ? "waivers.howAdmin" : "waivers.howToken")}
              </Empty>
            ) : (
              <ul className="waivers">
                {d.waivers.map((w) => (
                  <WaiverItem key={w.id} w={w} may={session.canWaive === true} onBatch={(batch) => choose({ batch })} onDone={finish} onStale={state.reload} />
                ))}
              </ul>
            )}
            <div className="tablefoot">
              <span className="muted small">{t("waivers.showing", { n: d.waivers.length, total: d.total })}</span>
              {d.waivers.length < d.total && <button onClick={() => setPages((p) => p + 1)}>{t("hosts.more")}</button>}
            </div>
          </section>
        )}
      </Await>
    </>
  );
}

type Panel = "replace" | "revoke" | "batch" | "yaml";

function WaiverItem({ w, may, onBatch, onDone, onStale }: { w: Waiver; may: boolean; onBatch: (batch: string) => void; onDone: (text: string) => void; onStale: () => void }) {
  const { t, lang } = useI18n();
  const now = useNow();
  const [panel, setPanel] = useState<Panel | null>(null);
  const inForce = w.state === "active" || w.state === "stale";
  const who = (a: Waiver["createdBy"] | undefined, at: string) => ({ who: actorName(a, t), ago: ago(at, now, t) });
  const actions: [Panel, string][] = [];
  // the server says where another waiver could take its place: not where the host passes the control now
  if (may && w.waivable) actions.push(["replace", t(w.state === "expired" ? "waivers.renew" : "waivers.replace")]);
  if (may && inForce) actions.push(["revoke", t("waivers.revoke")]);
  if (may && inForce && w.batchInForce > 1) actions.push(["batch", t("waivers.revokeBatch", w.batchInForce)]);
  if (w.state === "active") actions.push(["yaml", t("waivers.export")]);
  const opener = useRef<HTMLButtonElement>(null);
  const close = () => {
    setPanel(null);
    opener.current?.focus(); // the button is still there: the keyboard goes on from it
  };
  const stale = () => {
    close();
    onStale();
  };
  const finish = (text: string) => {
    setPanel(null); // a renewed waiver stays on the list of those that ended
    onDone(text);
  };
  return (
    <li>
      <div className="waiver-item">
        <div className="waiver-what">
          <a href={controlAddress(w.profile, w.control)}>
            <span className="mono id">{w.control}</span> {ctitle(w, lang)}
          </a>{" "}
          {w.severity && <Severity value={w.severity} />}
          <span className="muted small mono">{w.profile}</span>
        </div>
        <div className="waiver-asset">
          <Avatar name={w.asset.name} size={24} />
          {/* a waiver that ended can be of a host that was deleted since */}
          {inForce ? <a href={`#/hosts/${w.asset.id}`}>{w.asset.name}</a> : <span>{w.asset.name}</span>}
          {w.asset.kind === "image" && <span className="chip-label">{t("host.image")}</span>}
        </div>
        <p className="waiver-reason">{w.reason}</p>
        <p className="muted small">
          <span className={w.ending ? "ending" : ""}>{t(inForce ? "waivers.until" : "waivers.wasUntil", { expires: w.expires })}</span> · {t("swaiver.madeBy", who(w.createdBy, w.createdAt))}
          {w.batchSize > 1 && (
            <>
              {" "}
              ·{" "}
              <button className="linkbutton" onClick={() => onBatch(w.batch)}>
                {t("waivers.batch", w.batchSize)}
              </button>
            </>
          )}
        </p>
        {w.revokedAt && (
          <p className="muted small">{w.replacedBy ? t("waivers.replacedBy", { id: w.replacedBy, ...who(w.revokedBy, w.revokedAt) }) : t("waivers.revokedBy", { reason: w.revokeReason ?? "", ...who(w.revokedBy, w.revokedAt) })}</p>
        )}
        {w.state === "stale" && <p className="small">{w.waivable && w.waivable.revision !== w.revision ? t("waivers.staleRevision", { old: w.revision, new: w.waivable.revision }) : t("waivers.staleWhy", { old: w.revision })}</p>}
        {w.state === "active" && !w.applies && <p className="small">{t("waivers.idle")}</p>}
        <div className="waiver-state">
          {w.applies ? <StatusBadge status="WAIVED" /> : <span className="chip-label">{t(`waivers.state.${w.state}`)}</span>}
          {w.hostStatus && (
            <span className="muted small">
              {t("swaiver.hostReported")} <StatusBadge status={w.hostStatus} />
            </span>
          )}
        </div>
        {actions.length > 0 && (
          <div className="waiver-actions">
            {actions.map(([name, text]) => (
              <button
                key={name}
                className="compact"
                aria-expanded={panel === name}
                aria-label={`${text}: ${w.control}, ${w.asset.name}`}
                onClick={(e) => {
                  opener.current = e.currentTarget;
                  setPanel(panel === name ? null : name);
                }}
              >
                {text}
              </button>
            ))}
          </div>
        )}
      </div>
      {panel === "replace" && <Replace w={w} onDone={finish} onStale={stale} onClose={close} />}
      {(panel === "revoke" || panel === "batch") && <Revoke key={panel} w={w} batch={panel === "batch"} onDone={finish} onStale={stale} onClose={close} />}
      {panel === "yaml" && (
        <WaiverPanel
          profile={w.profile}
          control={w.control}
          hosts={exported(w)}
          reason={w.reason}
          expires={w.expires}
          onClose={close}
        />
      )}
    </li>
  );
}

/** The host of a waiver for a vmsctl.yaml entry. */
function exported(w: Waiver) {
  return [{ name: w.asset.name, revision: w.revision, digest: w.digest ?? "" }];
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

/** Ends a waiver, or every one in force that was made with it. */
function Revoke({ w, batch, onDone, onStale, onClose }: FormProps & { batch: boolean }) {
  const { t } = useI18n();
  return (
    <WaiverForm
      title={batch ? t("waivers.revokeBatchTitle", w.batchInForce) : t("waivers.revokeTitle", { control: w.control, host: w.asset.name })}
      help={<p>{t(batch ? "waivers.revokeBatchHelp" : "waivers.revokeHelp")}</p>}
      day={false}
      submit={batch ? t("waivers.revokeBatch", w.batchInForce) : t("waivers.revoke")}
      onSubmit={async (reason) => {
        const { waivers } = await api.revokeWaiver(w.id, reason, batch);
        onDone(batch ? t("waivers.revokedMany", waivers.length) : t("waivers.revoked", { control: w.control, host: w.asset.name }));
      }}
      onStale={onStale}
      onClose={onClose}
    />
  );
}
