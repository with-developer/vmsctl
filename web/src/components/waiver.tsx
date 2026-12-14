import { useId, useMemo, useState } from "react";
import { useI18n } from "../lib/i18n";
import { addDays, utcDay, waiverYaml, type WaiverHost } from "../lib/waiver";
import { Command } from "./start";

/** How long a new waiver lasts unless the operator picks another day. */
const DEFAULT_DAYS = 90;

/**
 * A waiver of a failing control for vmsctl.yaml, to copy (docs/configuration.md#waivers). The page only writes text: the operator puts
 * it in the file on the machine that scans, and it applies from the next scan. hosts is null while their results are read; missing
 * names the hosts whose result does not give the profile's revision, left out; capped is set when not every failing host is in.
 */
export function WaiverPanel({ profile, control, hosts, missing = [], capped = 0, error, onClose }: {
  profile: string;
  control: string;
  hosts: WaiverHost[] | null;
  missing?: string[];
  capped?: number;
  error?: string;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const id = useId();
  const [today] = useState(() => utcDay(new Date()));
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState(() => addDays(today, DEFAULT_DAYS));
  const result = useMemo(() => (hosts ? waiverYaml({ profile, control, reason, expires, hosts }, today) : null), [hosts, profile, control, reason, expires, today]);
  const revisions = new Set((hosts ?? []).map((h) => `${h.revision}/${h.digest}`)).size;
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
          <input type="text" maxLength={300} value={reason} placeholder={t("waiver.reasonHint")} onChange={(e) => setReason(e.target.value)} />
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
        <Command text={result.yaml} />
      )}
      {revisions > 1 && <p className="muted small">{t("waiver.revisions")}</p>}
      {missing.length > 0 && <p className="muted small">{t("waiver.missing", { hosts: missing.join(", ") })}</p>}
      {capped > 0 && <p className="muted small">{t("waiver.capped", capped)}</p>}
    </section>
  );
}
