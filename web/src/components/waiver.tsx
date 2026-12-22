import { useId, useMemo, useState } from "react";
import { useNow } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { addDays, utcDay, waiverYaml, type WaiverHost } from "../lib/waiver";

/** How long a new waiver lasts unless the operator picks another day. */
export const DEFAULT_DAYS = 90;

/**
 * A waiver of a failing control for vmsctl.yaml, to copy (docs/configuration.md#waivers). The page only writes text: the operator puts
 * it in the file on the machine that scans, and it applies from the next scan. hosts is null while their results are read; missing
 * names the hosts whose result gives no usable revision of the profile, left out; capped is set when not every failing host is in.
 */
export function WaiverPanel({ profile, control, hosts, missing = [], capped = 0, error, reason: first = "", expires: firstDay, onClose }: {
  profile: string;
  control: string;
  hosts: WaiverHost[] | null;
  missing?: string[];
  capped?: number;
  error?: string;
  /** Those of a waiver the server keeps, to write the same one for the file. */
  reason?: string;
  expires?: string;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const id = useId();
  // the day the engine compares expires with, kept current while the panel is open
  const today = utcDay(new Date(useNow()));
  const [reason, setReason] = useState(first);
  const [expires, setExpires] = useState(() => firstDay ?? addDays(today, DEFAULT_DAYS));
  const result = useMemo(() => (hosts ? waiverYaml({ profile, control, reason, expires, hosts }, today) : null), [hosts, profile, control, reason, expires, today]);
  return (
    <section className="waiver" aria-labelledby={`${id}-title`}>
      <div className="titlebar">
        <h3 id={`${id}-title`}>{t("waiver.title")}</h3>
        <button className="compact ghost" onClick={onClose}>
          {t("waiver.close")}
        </button>
      </div>
      <p className="muted small">{t("waiver.help")}</p>
      <div className="waiver-fields">
        <label>
          <span>{t("waiver.reason")}</span>
          <input type="text" maxLength={500} value={reason} placeholder={t("waiver.reasonHint")} onChange={(e) => setReason(e.target.value)} />
        </label>
        <label>
          <span>{t("waiver.expires")}</span>
          <input type="date" min={today} value={expires} onChange={(e) => setExpires(e.target.value)} />
        </label>
      </div>
      {error ? (
        <p className="notice error">{error}</p>
      ) : !result ? (
        <p className="muted small" role="status">
          {t("waiver.loading")}
        </p>
      ) : result.yaml === null ? (
        <p className={result.problems.some((p) => p === "revision" || p === "digest" || p === "hosts") ? "notice error" : "muted small"} role="status">
          {result.problems.map((p) => t(`waiver.problem.${p}`)).join(" ")}
        </p>
      ) : (
        <>
          <div className="command">
            {/* focusable: a narrow screen scrolls it sideways, and a keyboard has to reach that too */}
            <pre tabIndex={0}>{result.yaml}</pre>
            <div className="waiver-copy">
              <CopyButton text={result.yaml} label={t("copy")} />
              {/* for a file that already has waivers: the entries, to add at the end of that list */}
              <CopyButton text={result.yaml.replace(/^waivers:\n/, "")} label={t("waiver.copyEntries")} />
            </div>
          </div>
          {result.waivers > 1 && <p className="muted small">{t("waiver.revisions")}</p>}
        </>
      )}
      {missing.length > 0 && <p className="muted small">{t("waiver.missing", { hosts: missing.join(", ") })}</p>}
      {capped > 0 && <p className="muted small">{t("waiver.capped", capped)}</p>}
    </section>
  );
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const { t } = useI18n();
  const [done, setDone] = useState(false);
  const copy = () => {
    // The clipboard is not there on plain http or without permission: the text is selectable anyway.
    navigator.clipboard?.writeText(text).then(
      () => {
        setDone(true);
        setTimeout(() => setDone(false), 1500);
      },
      () => {},
    );
  };
  return <button onClick={copy}>{done ? t("copied") : label}</button>;
}
