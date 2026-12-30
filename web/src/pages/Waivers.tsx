import { useEffect, useId, useRef, useState } from "react";
import { api } from "../lib/api";
import { ago, controlAddress, controlsAddress, ctitle } from "../lib/format";
import { useAsync, useNow } from "../lib/hooks";
import { hostAddress } from "../lib/hostView";
import { useI18n } from "../lib/i18n";
import { useListAddress } from "../lib/listAddress";
import { REVIEW_STATES, WAIVER_TABS, actorName, daysLeft, parseWaiversView, replacement, toReview, waiverGroups, waiversAddress, waiversSay, type WaiverTab, type WaiversView } from "../lib/serverWaiver";
import { useSession } from "../lib/session";
import type { Waiver, WaiverList } from "../lib/types";
import { addDays, utcDay } from "../lib/waiver";
import { Await, BandSkeleton, Command, Empty, Lines, Loading, NoMatch, PageHeader, Sentences, Severity, StatusLabel, StatusSign, Tag } from "../components/ui";
import { IconChevron } from "../components/icons";
import { Done, Revoke, WaiverForm } from "../components/serverWaiver";
import { DEFAULT_DAYS, WaiverPanel } from "../components/waiver";

const PAGE = 50;
/** The most waivers that the server gives in one answer. */
const MOST = 500;
const TABS = Object.keys(WAIVER_TABS) as WaiverTab[];
/** How many decisions that need another look are listed over those in force at first. */
const REVIEW = 5;

/** The waivers the server keeps (ADR 0023 §5): in force, ending soon, out of date, and those that ended, each decision in a line that opens. Over
 * those in force are the ones that cover nothing any more while the finding is still there. */
export function WaiversPage() {
  const { t, lang } = useI18n();
  const session = useSession();
  const [view, setView] = useState<WaiversView>(() => parseWaiversView(location.hash));
  const [pages, setPages] = useState(1);
  const [allReview, setAllReview] = useState(false);
  const [done, setDone] = useState<{ text: string; n: number } | null>(null);
  useListAddress("waivers", view, setView, parseWaiversView, waiversAddress);
  const filters = [view.tab, view.batch, view.host];
  useEffect(() => {
    setPages(1);
    setAllReview(false);
  }, filters);
  const filtered = view.batch !== "" || view.host > 0;
  const state = useAsync(async (): Promise<WaiverList & { review: Waiver[]; filtered: boolean }> => {
    const ask = (state: string, page: number, limit = PAGE) => api.waivers({ state, batch: view.batch, host: view.host, limit, offset: page * limit });
    // all of them, as most that ended need no one: a page of them could have none of those that do
    const askReview = async () => {
      const first = await ask(REVIEW_STATES, 0, MOST);
      return [first, ...(await Promise.all(Array.from({ length: Math.ceil(first.total / MOST) - 1 }, (_, i) => ask(REVIEW_STATES, i + 1, MOST))))];
    };
    const [review, answers] = await Promise.all([view.tab === "active" ? askReview() : [], Promise.all(Array.from({ length: pages }, (_, i) => ask(WAIVER_TABS[view.tab], i)))]);
    // a waiver made or revoked between two of the answers moves the others: none is listed twice
    const all = (lists: WaiverList[]) => [...new Map(lists.flatMap((l) => l.waivers).map((w) => [w.id, w])).values()];
    return { ...answers[answers.length - 1], waivers: all(answers), review: toReview(all(review)), filtered };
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
  /** The numbers of the whole server: those of one host or batch, which are here until the next answer comes too, say nothing about it. */
  const whole = !filtered && !state.data?.filtered ? counts : undefined;
  const none = whole && whole.active + whole.stale + whole.expired + whole.revoked === 0;
  const hostName = [...(state.data?.waivers ?? []), ...(state.data?.review ?? [])].find((w) => w.asset.id === view.host)?.asset.name ?? `#${view.host}`;

  /** The decisions of a list; complete: the list has every waiver that there is of it. */
  const items = (list: Waiver[], complete: boolean, most = Infinity) => {
    const groups = waiverGroups(list);
    const last = list[list.length - 1];
    return groups
      .slice(0, most)
      .map((g) => (
        <WaiverItem
          key={g.key}
          waivers={g.waivers}
          may={session.canWaive === true}
          partial={!complete && g.waivers[0].batch === last.batch && g.waivers.length < last.batchSize}
          batchShown={view.batch !== ""}
          startOpen={filtered && groups.length === 1}
          onBatch={(batch) => choose({ batch })}
          onDone={finish}
          onStale={state.reload}
        />
      ));
  };
  return (
    <>
      <PageHeader title={t("waivers.title")} />
      {!filtered && <p className="page-lead">{whole && <Sentences list={waiversSay(whole)} />}</p>}
      {done && <Done key={done.n}>{done.text}</Done>}
      <section className="card flush" aria-label={t("waivers.title")}>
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
        <Await state={state} skeleton={<WaiversSkeleton />}>
          {(d) =>
            none ? (
              <Empty>
                {session.canWaive ? (
                  <>
                    <p>{t("waivers.howAdmin")}</p>
                    <a className="go" href={controlsAddress({ q: "", status: "failing", sort: "failing", severity: "", area: "" })}>
                      {t("waivers.toControls")}
                    </a>
                  </>
                ) : (
                  <>
                    <p>{t("waivers.howToken")}</p>
                    <Command text="vmsctl server token create --scope admin --name kim" />
                  </>
                )}
                <p className="small">{t("waivers.fileNote")}</p>
              </Empty>
            ) : (
              <>
                <div className="waivers">
                  {d.review.length > 0 && (
                    <>
                      <ListHead title={t("waivers.review")} count={d.review.length} help={t("waivers.help.review")} />
                      <ul>
                        {items(d.review, true, allReview ? Infinity : REVIEW)}
                        {!allReview && waiverGroups(d.review).length > REVIEW && (
                          <li className="waivers-more">
                            <button className="compact" onClick={() => setAllReview(true)}>
                              {t("hosts.more")}
                            </button>
                          </li>
                        )}
                      </ul>
                    </>
                  )}
                  {/* with none in it too under those to look at again, or "none" would be said of them */}
                  {d.waivers.length + d.review.length > 0 && (
                    <>
                      <ListHead title={t(`waivers.tab.${view.tab}`)} count={d.total} help={t(`waivers.help.${view.tab}`)} />
                      <ul>{items(d.waivers, d.waivers.length === d.total)}</ul>
                    </>
                  )}
                </div>
                {d.waivers.length === 0 ? (
                  filtered ? (
                    <NoMatch text={t("waivers.none")} onClear={() => choose({ batch: "", host: 0 })} />
                  ) : (
                    <Empty>
                      <p>{t("waivers.none")}</p>
                      <p className="small">{t("waivers.fileNote")}</p>
                    </Empty>
                  )
                ) : (
                  <div className="tablefoot">
                    <p className="facts">
                      <span>{t("waivers.showing", { n: d.waivers.length, total: d.total })}</span>
                      <span>{t("waivers.fileNote")}</span>
                    </p>
                    {d.waivers.length < d.total && <button onClick={() => setPages((p) => p + 1)}>{t("hosts.more")}</button>}
                  </div>
                )}
              </>
            )
          }
        </Await>
      </section>
    </>
  );
}

/** Over the lines of a list: what they are, how many, and what to know of them. */
function ListHead({ title, count, help }: { title: string; count: number; help: string }) {
  const { lang } = useI18n();
  return (
    <div className="part-head">
      <h2>{title}</h2>
      <span className="count">{count.toLocaleString(lang)}</span>
      <p className="muted small">{help}</p>
    </div>
  );
}

function WaiversSkeleton() {
  return (
    <Loading>
      <BandSkeleton />
      <Lines n={8} height={41} phone={82} />
    </Loading>
  );
}

/** How many hosts of a decision are listed at first. */
const HOSTS = 10;

type Open = { panel: "replace" | "revoke"; id: number } | { panel: "batch" | "yaml" };

/** One decision: a line with the control, why, for which hosts and until when. It opens on who made it, every host it is for, and what can be
 * done about it. */
function WaiverItem({ waivers, may, partial, batchShown, startOpen, onBatch, onDone, onStale }: {
  waivers: Waiver[];
  may: boolean;
  /** Whether more waivers of this decision may be among those not loaded yet. */
  partial: boolean;
  /** Whether the list shows only the waivers of one batch. */
  batchShown: boolean;
  startOpen: boolean;
  onBatch: (batch: string) => void;
  onDone: (text: string) => void;
  onStale: () => void;
}) {
  const { t, lang } = useI18n();
  const now = useNow();
  const id = useId();
  const [shows, setShows] = useState(startOpen);
  const w = waivers[0];
  const inForce = w.state === "active" || w.state === "stale";
  const known = waivers.find((x) => x.title) ?? w; // the latest result of a host may not have the control
  const left = daysLeft(w.expires, utcDay(new Date(now)));
  const idle = w.state === "active" && waivers.every((x) => !x.applies);
  const rest = waivers.length - 1;
  return (
    <li className={shows ? "open" : ""}>
      <h3>
        <button className="waiver-row" aria-expanded={shows} aria-controls={shows ? id : undefined} onClick={() => setShows(!shows)}>
          {known.severity ? <Severity value={known.severity} bare /> : <span />}
          <span className="id">{w.control}</span>
          <span className="waiver-title">{ctitle(known, lang) || w.control}</span>
          <span className="waiver-why" title={w.reason}>
            {w.reason}
          </span>
          <span className="waiver-for">
            {w.asset.name}
            {rest > 0 ? <span className="muted"> {t(partial ? "waivers.hostsAtLeast" : "waivers.hostsMore", rest)}</span> : partial && w.batchSize > 1 && " …"}
          </span>
          <span className="waiver-end">
            {w.state !== "active" || idle ? <Tag>{t(`waivers.state.${w.state}`)}</Tag> : w.ending && left > 0 && <Tag>{t("waivers.soon")}</Tag>}
            {w.state === "active" && <span className={w.ending ? "ending" : ""}>{left > 0 ? t("waivers.daysLeft", left) : t("waivers.lastDay")}</span>}
            <span className="muted">{w.state === "revoked" && w.revokedAt ? ago(w.revokedAt, now, t) : w.expires}</span>
          </span>
          <IconChevron open={shows} />
        </button>
      </h3>
      {shows && <WaiverDetail id={id} waivers={waivers} known={known} inForce={inForce} may={may} partial={partial} batchShown={batchShown} now={now} onBatch={onBatch} onDone={onDone} onStale={onStale} />}
    </li>
  );
}

/** What a decision's line opens: why, by whom and until when, the hosts and images it is for, and the forms that change it. */
function WaiverDetail({ id, waivers, known, inForce, may, partial, batchShown, now, onBatch, onDone, onStale }: {
  id: string;
  waivers: Waiver[];
  known: Waiver;
  inForce: boolean;
  may: boolean;
  partial: boolean;
  batchShown: boolean;
  now: number;
  onBatch: (batch: string) => void;
  onDone: (text: string) => void;
  onStale: () => void;
}) {
  const { t } = useI18n();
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
        className={"id" in what ? "compact ghost" : ""}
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
  const who = (a: Waiver["createdBy"] | undefined, at: string) => ({ who: actorName(a, t), ago: ago(at, now, t) });
  const shown = all || waivers.length <= HOSTS + 2 ? waivers : waivers.slice(0, HOSTS);
  // why a waiver does not apply: said once where it is the same for every host, else at each host
  const noteOf = (x: Waiver) => {
    if (x.state === "stale") return x.waivable && x.waivable.revision !== x.revision ? t("waivers.staleRevision", { old: x.revision, new: x.waivable.revision }) : t("waivers.staleWhy", { old: x.revision });
    return x.state === "active" && !x.applies ? t("waivers.idle") : "";
  };
  const note = noteOf(w);
  const sameNote = waivers.every((x) => noteOf(x) === note);
  return (
    <div className="waiver-detail" id={id}>
      <p className="waiver-reason">{w.reason}</p>
      <p className="facts">
        {known.severity && <Severity value={known.severity} />}
        <span>{w.profile}</span>
        <span>{t(inForce ? "waivers.until" : "waivers.wasUntil", { expires: w.expires })}</span>
        <span>{t("swaiver.madeBy", who(w.createdBy, w.createdAt))}</span>
        {w.batchSize > 1 && (
          <span>
            {/* those not in this group: of another control, or ended since */}
            {batchShown || waivers.length === w.batchSize ? (
              t("waivers.batch", w.batchSize)
            ) : (
              <button className="linkbutton" onClick={() => onBatch(w.batch)}>
                {t("waivers.batch", w.batchSize)}
              </button>
            )}
          </span>
        )}
      </p>
      {w.revokedAt && !w.replacedBy && <p className="small">{t("waivers.revokedBy", { reason: w.revokeReason ?? "", ...who(w.revokedBy, w.revokedAt) })}</p>}
      {sameNote && note && <p className="small">{note}</p>}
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
      <div className="detail-actions">
        {may && inForce && w.batchInForce > 1 && opens({ panel: "batch" }, t("waivers.revokeBatch", w.batchInForce), w.control)}
        {w.state === "active" && opens({ panel: "yaml" }, t("waivers.export"), w.control)}
        <a className="go" href={controlAddress(w.profile, w.control)}>
          {t("host.allHosts")}
        </a>
      </div>
      {open?.panel === "batch" && <Revoke id={w.id} control={w.control} host={w.asset.name} batch={w.batchInForce} {...forms} />}
      {open?.panel === "yaml" && (
        <WaiverPanel
          profile={w.profile}
          control={w.control}
          hosts={waivers.map((x) => ({ name: x.asset.name, revision: x.revision, digest: x.digest ?? "" }))}
          note={partial && waivers.length < w.batchSize ? t("waivers.exportPart", waivers.length) : undefined}
          reason={w.reason}
          expires={w.expires}
          onClose={close}
        />
      )}
    </div>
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
