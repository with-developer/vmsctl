import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import { Done, useOpener } from "../components/serverWaiver";
import { Tag } from "../components/ui";
import { api, problemText } from "../lib/api";
import { ago } from "../lib/format";
import { useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { useProfile } from "../lib/profile";
import { writeFailure } from "../lib/serverWaiver";
import { useSession } from "../lib/session";
import type { HostDetail, ProfileResult } from "../lib/types";

/**
 * The profiles that a host has results of, and for an admin the way to delete those of one it is not scanned with any more: list goes among
 * what is seldom looked at, and the form and what was done under it. There is no list for a host with one profile.
 */
export function useHostProfiles(h: HostDetail, reload: () => void): { list: ReactNode; form: ReactNode } {
  const { t } = useI18n();
  const now = useNow();
  const session = useSession();
  const { deleted, setDeleted } = useProfile();
  const [open, setOpen] = useState("");
  const opener = useOpener(open !== "");
  const [last, setLast] = useState(""); // the one opened last: its button takes the focus back
  const [busy, setBusy] = useState(false); // a deletion is on its way: its form stays, to say how it went
  const rows = h.results ?? [];
  const chosen = rows.find((r) => r.profile === open);
  const again = (profile = "") => {
    setOpen("");
    reload();
    setDeleted(profile ? { host: h.id, profile } : null); // the menu lists the profiles with how many hosts have each
  };
  const button = (r: ProfileResult) => (
    <button
      ref={r.profile === last ? opener : undefined}
      className="linkbutton"
      aria-expanded={open === r.profile}
      aria-label={`${t("hostProfile.open")}: ${r.profile}`}
      disabled={busy}
      onClick={() => {
        setLast(r.profile);
        setOpen(open === r.profile ? "" : r.profile);
      }}
    >
      {t("hostProfile.open")}
    </button>
  );
  return {
    list:
      rows.length > 1 ? (
        <ul className="host-profiles">
          {rows.map((r) => (
            <li key={r.profile}>
              <span className="mono">{r.profile}</span> <span>{ago(r.receivedAt, now, t)}</span> {r.scan === h.newestScan ? <Tag>{t("hostProfile.latest")}</Tag> : session.canDelete && button(r)}
            </li>
          ))}
        </ul>
      ) : null,
    form: chosen ? (
      <DeleteForm
        key={open}
        host={h}
        result={chosen}
        busy={busy}
        setBusy={setBusy}
        onDone={() => again(open)}
        onStale={() => again()}
        onClose={() => setOpen("")}
      />
    ) : deleted?.host === h.id ? (
      <Done key={deleted.profile}>
        <p>{t("hostProfile.done", { profile: deleted.profile, host: h.name })}</p>
      </Done>
    ) : null,
  };
}

/** Asks once more before the results are deleted, and says what goes and what stays. */
function DeleteForm({ host, result, busy, setBusy, onDone, onStale, onClose }: {
  host: HostDetail;
  result: ProfileResult;
  busy: boolean;
  setBusy: (busy: boolean) => void;
  onDone: () => void;
  onStale: () => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const id = useId();
  const session = useSession();
  const profile = result.profile;
  const now = useNow();
  const [failed, setFailed] = useState<{ kind: "stale" | "unknown" | "refused"; text: string } | null>(null);
  const close = useRef<HTMLButtonElement>(null);
  useEffect(() => close.current?.focus(), []); // not the button that deletes: Enter pressed twice does not
  const again = failed?.kind === "stale" || failed?.kind === "unknown";
  async function send() {
    if (busy || again) return;
    setBusy(true);
    setFailed(null);
    try {
      await api.deleteProfile(host.id, profile);
      onDone();
    } catch (e) {
      setFailed({ kind: writeFailure(e), text: problemText(e, t) });
    } finally {
      setBusy(false);
    }
  }
  return (
    <form
      className="waiver host-delete"
      aria-labelledby={`${id}-title`}
      aria-describedby={`${id}-help`}
      onSubmit={(e) => {
        e.preventDefault();
        void send();
      }}
    >
      <div className="titlebar">
        <h3 id={`${id}-title`}>{t("hostProfile.title", { profile })}</h3>
        <button type="button" ref={close} className="compact ghost" disabled={busy} onClick={onClose}>
          {t("waiver.close")}
        </button>
      </div>
      <div className="muted small" id={`${id}-help`}>
        <p>{t("hostProfile.help", { profile, host: host.name })}</p>
        <p>{t("hostProfile.kept", { profile })}</p>
      </div>
      {!result.stale && <p className="notice">{t("hostProfile.recent", { profile, host: host.name, ago: ago(result.receivedAt, now, t) })}</p>}
      {failed && (
        <div className="notice error" role="alert">
          <p>{failed.kind === "refused" ? t("hostProfile.refused", { error: failed.text }) : t(`hostProfile.${failed.kind}`)}</p>
          {failed.kind === "stale" && failed.text && <p className="small">{t("swaiver.serverSays", { error: failed.text })}</p>}
          {again && (
            <button type="button" onClick={onStale}>
              {t("swaiver.reload")}
            </button>
          )}
        </div>
      )}
      <div className="waiver-send">
        <button type="submit" className="primary" disabled={busy || again}>
          {t("hostProfile.submit")}
        </button>
        <span className="muted small">{t("swaiver.actingAs", { name: session.name ?? "" })}</span>
      </div>
    </form>
  );
}
