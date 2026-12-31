import { type ReactNode, type RefObject, useEffect, useId, useRef, useState } from "react";
import { api, problemText } from "../lib/api";
import { ago } from "../lib/format";
import { useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { MAX_BATCH, MAX_DAYS, actorName, dayProblem, newWaivers, reasonProblem, waiversAddress, writeFailure } from "../lib/serverWaiver";
import { useSession } from "../lib/session";
import type { ControlHost, ControlWaiver, WaivedBy } from "../lib/types";
import { addDays, cleanReason, utcDay } from "../lib/waiver";
import { DateField } from "./fields";
import { StatusLabel, StatusSign, Tag } from "./ui";
import { DEFAULT_DAYS } from "./waiver";

/** Where the waiver of a WAIVED control is, in a word: on the host (its vmsctl.yaml) or on the server. */
export function WaiverSource({ waiver }: { waiver?: ControlWaiver }) {
  const { t } = useI18n();
  return waiver ? <Tag>{t(`swaiver.source.${waiver.source}`)}</Tag> : null;
}

/** The waiver of the server that a control reads WAIVED for: why, until when, who made it, and what the host reported. */
export function ServerWaiverNote({ by, asset }: { by: WaivedBy; asset?: number }) {
  const { t } = useI18n();
  const now = useNow();
  const w = by.waiver;
  if (w?.source !== "server") return null;
  return (
    <div className="notice">
      <p>{t("swaiver.note", { reason: w.reason ?? "" })}</p>
      <p className="muted small">
        {t("waivers.until", { expires: w.expires ?? "" })} · {t("swaiver.madeBy", { who: actorName(w.createdBy, t), ago: ago(w.createdAt ?? "", now, t) })} · {t("swaiver.hostReported")} <StatusLabel status={by.hostStatus ?? ""} />
        {asset ? (
          <>
            {" "}
            · <a href={waiversAddress({ host: asset })}>{t("swaiver.manage")}</a>
          </>
        ) : null}
      </p>
    </div>
  );
}

/** What was done, said once where the form was: read out, and it takes the focus that the form had. */
export function Done({ children }: { children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => ref.current?.focus(), []);
  return (
    <div className="notice done" role="status" tabIndex={-1} ref={ref}>
      {children}
    </div>
  );
}

/** Gives the focus back to the button that opened a form, once the form is closed again and nothing else took it (Done). */
export function useOpener(open: boolean): RefObject<HTMLButtonElement | null> {
  const button = useRef<HTMLButtonElement>(null);
  const was = useRef(open);
  useEffect(() => {
    // Safari gives the focus to what is around a button that is pressed, the others to nothing: the body, which is around it too
    if (was.current && !open && document.activeElement?.contains(button.current)) button.current?.focus();
    was.current = open;
  }, [open]);
  return button;
}

/**
 * A form that writes to the server's waivers: a reason, a last day unless only a reason is asked for, and who acts. It sends once; when the
 * server refuses because something changed since the page was read (409), or did not answer, the page has to be read again first: onStale.
 */
export function WaiverForm({ title, help, reason: first = "", expires: firstDay, day = true, blocked, submit, final = false, onSubmit, onStale, onClose, children }: {
  title: string;
  help: ReactNode;
  reason?: string;
  expires?: string;
  day?: boolean;
  /** Why it cannot be sent, besides the reason and the day. */
  blocked?: string;
  submit: string;
  /** Whether what it does cannot be taken back: the button does not look like the one that goes on. */
  final?: boolean;
  onSubmit: (reason: string, expires: string) => Promise<void>;
  onStale: () => void;
  onClose: () => void;
  children?: ReactNode;
}) {
  const { t } = useI18n();
  const id = useId();
  const session = useSession();
  const today = utcDay(new Date(useNow()));
  const [reason, setReason] = useState(first);
  const [expires, setExpires] = useState(() => firstDay ?? addDays(today, DEFAULT_DAYS));
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<{ kind: "stale" | "unknown" | "refused"; text: string } | null>(null);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => input.current?.focus(), []);
  // each field is described by its own problem alone, and the button by all of them
  const reasonWrong = reasonProblem(reason);
  const dayWrong = day ? dayProblem(expires, today) : null;
  const wrong = reasonWrong !== null || dayWrong !== null || Boolean(blocked);
  const again = failed?.kind === "stale" || failed?.kind === "unknown";
  async function send() {
    if (busy || again || wrong) return;
    setBusy(true);
    setFailed(null);
    try {
      await onSubmit(cleanReason(reason), expires);
    } catch (e) {
      setFailed({ kind: writeFailure(e), text: problemText(e, t) });
      setBusy(false);
    }
  }
  return (
    <form
      className="waiver"
      aria-labelledby={`${id}-title`}
      onSubmit={(e) => {
        e.preventDefault();
        void send();
      }}
    >
      <div className="titlebar">
        <h3 id={`${id}-title`}>{title}</h3>
        <button type="button" className="compact ghost" onClick={onClose}>
          {t("waiver.close")}
        </button>
      </div>
      <div className="muted small">{help}</div>
      {children}
      <div className={day ? "waiver-fields" : "waiver-fields one"}>
        <label>
          <span>{t("waiver.reason")}</span>
          <input ref={input} type="text" aria-required="true" aria-invalid={reasonWrong === "long" || undefined} aria-describedby={reasonWrong ? `${id}-reason` : undefined} value={reason} placeholder={t(day ? "waiver.reasonHint" : "swaiver.revokeHint")} onChange={(e) => setReason(e.target.value)} />
        </label>
        {day && <DateField label={t("waiver.expires")} min={today} max={addDays(today, MAX_DAYS)} value={expires} describedBy={dayWrong ? `${id}-day` : undefined} onChange={setExpires} />}
      </div>
      {failed && (
        <div className="notice error" role="alert">
          <p>{failed.kind === "refused" ? t("swaiver.refused", { error: failed.text }) : t(`swaiver.${failed.kind}`)}</p>
          {failed.kind === "stale" && failed.text && <p className="small">{t("swaiver.serverSays", { error: failed.text })}</p>}
          {again && (
            <button type="button" onClick={onStale}>
              {t("swaiver.reload")}
            </button>
          )}
        </div>
      )}
      <div className="waiver-send">
        <button type="submit" className={final ? "final" : "primary"} disabled={busy || again || wrong} aria-describedby={`${id}-state`}>
          {submit}
        </button>
        <span className="muted small" id={`${id}-state`} role="status">
          {reasonWrong && <span id={`${id}-reason`}>{t(`swaiver.problem.${reasonWrong}`)} </span>}
          {dayWrong && <span id={`${id}-day`}>{t(`swaiver.problem.${dayWrong}`)} </span>}
          {wrong ? blocked : t("swaiver.actingAs", { name: session.name ?? "" })}
        </span>
      </div>
    </form>
  );
}

/** Ends a waiver of the server, or every one in force that was made with it: batch is how many those are, 0 for this one alone. */
export function Revoke({ id, control, host, batch = 0, onDone, onStale, onClose }: { id: number; control: string; host: string; batch?: number; onDone: (text: string) => void; onStale: () => void; onClose: () => void }) {
  const { t } = useI18n();
  return (
    <WaiverForm
      title={batch ? t("waivers.revokeBatchTitle", batch) : t("waivers.revokeTitle", { control, host })}
      help={<p>{t(batch ? "waivers.revokeBatchHelp" : "waivers.revokeHelp")}</p>}
      day={false}
      final
      submit={batch ? t("waivers.revokeBatch", batch) : t("waivers.revoke")}
      onSubmit={async (reason) => {
        const { waivers } = await api.revokeWaiver(id, reason, batch > 0);
        onDone(batch ? t("waivers.revokedMany", waivers.length) : t("waivers.revoked", { control, host }));
      }}
      onStale={onStale}
      onClose={onClose}
    />
  );
}

/**
 * "Waive on the server": accepts a control on one or several hosts (or one image), all of them or none. The hosts, and the profile revision each
 * one's result was shown with, are those of the page when the form was opened: a result that came since makes the server refuse, so that
 * nothing is accepted that nobody has looked at.
 */
export function WaiveOnServer({ profile, control, hosts, pick, image, left = 0, onDone, onStale, onClose }: {
  profile: string;
  control: string;
  hosts: ControlHost[];
  /** Whether the hosts are chosen from a list, rather than given. */
  pick: boolean;
  image?: boolean;
  /** How many hosts with the finding are not offered. */
  left?: number;
  onDone: (hosts: number, expires: string, batch: string) => void;
  onStale: () => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const [offered] = useState(hosts);
  const [chosen, setChosen] = useState<Set<number>>(() => new Set(pick ? [] : hosts.map((h) => h.hostId)));
  const targets = offered.filter((h) => chosen.has(h.hostId));
  const toggle = (id: number) =>
    setChosen((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const revisions = [...new Set((pick ? targets : offered).map((h) => h.waivable?.revision ?? 0))].sort((a, b) => a - b);
  const all = targets.length === offered.length;
  return (
    <WaiverForm
      title={t("swaiver.title")}
      help={
        <>
          <p>{t("swaiver.help")}</p>
          <p>{t(image ? "swaiver.onlyImage" : pick ? "swaiver.onlyThese" : "swaiver.onlyThis")}</p>
          {revisions.length > 0 && <p>{t("swaiver.revision", { profile, revision: revisions.join(", ") })}</p>}
        </>
      }
      blocked={targets.length === 0 ? t("swaiver.pickOne") : targets.length > MAX_BATCH ? t("swaiver.tooMany", MAX_BATCH) : undefined}
      submit={pick ? t("swaiver.submitHosts", targets.length) : t("swaiver.open")}
      onSubmit={async (reason, expires) => {
        const made = await api.addWaivers(newWaivers(profile, control, targets, reason, expires));
        onDone(made.waivers.length, expires, made.batch);
      }}
      onStale={onStale}
      onClose={onClose}
    >
      {pick && (
        <fieldset className="waiver-hosts">
          <legend>{t("swaiver.hosts")}</legend>
          <label className="waiver-host all">
            <input
              type="checkbox"
              checked={all}
              ref={(el) => {
                if (el) el.indeterminate = targets.length > 0 && !all;
              }}
              onChange={() => setChosen(new Set(all ? [] : offered.map((h) => h.hostId)))}
            />
            {t("swaiver.all", offered.length)}
          </label>
          <div className="waiver-hostlist">
            {offered.map((h) => (
              <label key={h.hostId} className="waiver-host">
                <input type="checkbox" checked={chosen.has(h.hostId)} onChange={() => toggle(h.hostId)} />
                <StatusSign status={h.status} />
                <span>{h.host}</span>
                {h.stale && <Tag>{t("stale")}</Tag>}
              </label>
            ))}
          </div>
          {left > 0 && <p className="muted small">{t("swaiver.left", left)}</p>}
        </fieldset>
      )}
    </WaiverForm>
  );
}
