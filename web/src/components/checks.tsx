import { type ReactNode, useState } from "react";
import { api } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { localized } from "../lib/format";
import { STATUSES, type CheckInfo, type ControlHost, type ControlInfo, type ControlRow, type DocCheck, type DocControl, type ScanDoc } from "../lib/types";
import { CopyButton, Inline, StatusSign, plainText } from "./ui";

/** The most lines of evidence a check shows before the rest is asked for: a list of files can have 50. */
const EVIDENCE_LINES = 8;

/**
 * What a stored result says about a control beyond its checks, or "". The reason the engine gives a control with checks only repeats
 * theirs in one line ("check: reason; check: reason"), and that of a waiver is in its note, so neither is said twice.
 */
export function controlReason(dc: DocControl | undefined, checks: Pick<DocCheck, "ref" | "id">[]): string {
  const reason = dc?.reason ?? "";
  if (dc?.waiver || checks.some((c) => reason.startsWith(`${c.id ?? c.ref.split("#")[0]}: `))) return "";
  return reason;
}

/** The checks in the order to read them: those that need something, the worst first, apart from those that do not. A check keeps its
 * place among those of its status. */
export function checkOrder<T extends Pick<DocCheck, "status">>(checks: T[]): { open: T[]; rest: T[] } {
  const open = (c: T) => c.status === "FAIL" || c.status === "ERROR" || c.status === "MANUAL";
  const sorted = [...checks].sort((a, b) => STATUSES.indexOf(a.status) - STATUSES.indexOf(b.status));
  return { open: sorted.filter(open), rest: sorted.filter((c) => !open(c)) };
}

/**
 * The checks of a control and what they observed. All of it is host text: shown as text only. The fix of a built-in check is the
 * server's own (info, from its rules; ADR 0018): a host cannot change it. Only a check the server does not know (a policy pack's)
 * shows the fix the scan reported, labelled so. info is undefined while it loads.
 */
export function ControlDetail({ control, doc, info, builtin, showFix = true }: { control: Pick<ControlRow, "profile" | "id">; doc: ScanDoc; info: ControlInfo | null | undefined; builtin?: Record<string, CheckInfo>; showFix?: boolean }) {
  const { t, lang } = useI18n();
  const dc = doc.controls.find((x) => x.profile === control.profile && x.id === control.id);
  const checks = (dc?.checks ?? []).map((ref) => doc.checks.find((c) => c.ref === ref)).filter((c) => c !== undefined);
  // a control without checks is for a person to decide: how, from the server's rules, which have it in the reader's language
  const manual = checks.length === 0 && dc?.status === "MANUAL" && info?.manual ? localized(lang, info.manual, info.manualKo) : "";
  const reason = manual || controlReason(dc, checks);
  const { open, rest } = checkOrder(checks);
  const show = (ch: DocCheck) => (
    <div key={ch.ref} className="check">
      <h3 className="check-head">
        <StatusSign status={ch.status} />
        <span>
          {localized(lang, ch.title, ch.titleKo)}
          {"\u2002"}
          <span className="id">{ch.ref}</span>
        </span>
      </h3>
      {ch.reason && <p className="prose">{localized(lang, ch.reason, ch.reasonKo)}</p>}
      <Evidence check={ch} />
      {showFix && <Fix check={ch} info={info} builtin={builtin} />}
    </div>
  );
  return (
    <>
      {reason && <p className="prose">{reason}</p>}
      {dc?.waiver && <p className="notice">{t("host.waived", { reason: dc.waiver.reason, expires: dc.waiver.expires })}</p>}
      {checks.length === 0 && !reason && <p className="muted">{t("host.noEvidence")}</p>}
      {/* what a control that needs nothing passes with is what it has to show */}
      {(open.length > 0 ? open : rest).map(show)}
      {open.length > 0 && rest.length > 0 && (
        <details className="more-checks">
          <summary className="muted small">{t("host.otherChecks", rest.length)}</summary>
          {rest.map(show)}
        </details>
      )}
    </>
  );
}

/** What a check observed, a line each. */
function Evidence({ check }: { check: DocCheck }) {
  const { t } = useI18n();
  const [all, setAll] = useState(false);
  const lines = check.evidence ?? [];
  const omitted = check.evidenceOmitted ?? 0;
  if (lines.length === 0) return check.reason ? null : <p className="muted small">{t("host.noEvidence")}</p>;
  const folds = lines.length > EVIDENCE_LINES + 1; // one more line is no longer than the button
  return (
    <div className="evidence">
      <ul aria-label={t("host.evidence")}>
        {(folds && !all ? lines.slice(0, EVIDENCE_LINES) : lines).map((e, i) => (
          <li key={i}>
            {e.text.startsWith(e.key) ? "" : `${e.key} `}
            {e.text}
            {e.source && <span className="muted"> {e.source}</span>}
          </li>
        ))}
      </ul>
      {folds && (
        <button className="linkbutton" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? t("host.evidenceLess") : t("host.evidenceMore", lines.length - EVIDENCE_LINES)}
        </button>
      )}
      {omitted > 0 && (all || !folds) && <p className="muted">{t("host.evidenceOmitted", omitted)}</p>}
    </div>
  );
}

/**
 * How to fix a failed check (ADR 0018): undefined info (loading, or failed) shows nothing. When the server knows the control (info),
 * only its rules speak: a check the rule does not list shows nothing, whatever the scan says. Only for a control the server has no
 * rules for (null: a policy pack's) is the scan's own text shown, marked as such, and only for the pack's own checks (x-).
 */
export function fixFor(ch: DocCheck, info: ControlInfo | null | undefined, lang: string, builtin?: Record<string, CheckInfo>): { text: string; fromScan: boolean } | null {
  if (ch.status !== "FAIL" || info === undefined) return null;
  const id = ch.id ?? ch.ref.split("#")[0];
  // a control the server knows: only its rules; a policy pack's control (null): a built-in check's rule by ID (ADR 0021), and only
  // a pack's own check (x-) shows the scan's guidance
  if (info !== null || !id.startsWith("x-")) {
    const rule = info !== null ? info.checks.find((c) => c.id === id) : builtin?.[id];
    const text = rule ? localized(lang, rule.remediation, rule.remediationKo) : "";
    return text ? { text, fromScan: false } : null;
  }
  const text = ch.remediation ? localized(lang, ch.remediation, ch.remediationKo) : "";
  return text ? { text, fromScan: true } : null;
}

const CHECK_ID = /^[a-z0-9]+(-[a-z0-9]+)*\.[a-z0-9]+(-[a-z0-9]+)*$/; // as internal/engine writes check IDs

/** The built-in checks a policy pack's control lists in a stored result: valid check IDs only, not a pack's (x-), at most 50, for
 * /api/v1/checks. The result is a host's: an ID it made up must not spoil the request for the rest. */
export function packCheckIDs(doc: ScanDoc, profile: string, id: string): string[] {
  const refs = doc.controls.find((x) => x.profile === profile && x.id === id)?.checks ?? [];
  const ids = refs.map((ref) => ref.split("#")[0]).filter((c) => c.length <= 200 && CHECK_ID.test(c) && !c.startsWith("x-"));
  return [...new Set(ids)].slice(0, 50);
}

/** The stored result that the pages of a pack's control take its checks from: the newest of a host that fails it (of any host when none
 * does), a host still reporting before a stale one, which may be on an older version of the pack. */
export function ruleScan(hosts: ControlHost[]): number | undefined {
  const failing = hosts.filter((h) => h.status === "FAIL");
  return [...(failing.length > 0 ? failing : hosts)].sort((a, b) => Number(a.stale) - Number(b.stale) || b.scanId - a.scanId)[0]?.scanId;
}

/** The rules of a control's checks for the pages that show a control without a host's result at hand: the control's own (ADR 0018),
 * or for a policy pack's control (info null), those of the built-in checks it lists in the stored result scanId (ADR 0021). own: the
 * pack's control has checks of the pack's, which the server has no rules for. */
export function useCheckRules(profile: string, id: string, info: ControlInfo | null, scanId: number | undefined): { rules: CheckInfo[]; own: boolean; loading: boolean; failed: boolean; reload: () => void } {
  const state = useAsync(
    async () => {
      if (info !== null || scanId === undefined) return { rules: [], own: false };
      const doc = await api.scan(scanId);
      const ids = packCheckIDs(doc, profile, id);
      const rules = await api.checksInfo(ids);
      const refs = doc.controls.find((x) => x.profile === profile && x.id === id)?.checks ?? [];
      return { rules: ids.flatMap((c) => rules[c] ?? []), own: refs.some((ref) => ref.startsWith("x-")) };
    },
    [info === null, scanId, profile, id],
    false,
  );
  if (info) return { rules: info.checks, own: false, loading: false, failed: false, reload: state.reload };
  return { rules: state.data?.rules ?? [], own: state.data?.own ?? false, loading: state.loading, failed: state.error !== null, reload: state.reload };
}

function Fix({ check, info, builtin }: { check: DocCheck; info: ControlInfo | null | undefined; builtin?: Record<string, CheckInfo> }) {
  const { t, lang } = useI18n();
  const fix = fixFor(check, info, lang, builtin);
  if (!fix) return null;
  const title = localized(lang, check.title, check.titleKo);
  return fix.fromScan ? (
    // the scan's own text gets no button that puts it on the clipboard: a host wrote it
    <FixBox label={t("host.howToFix")} note={t("host.fixFromScan")}>
      {fix.text}
    </FixBox>
  ) : (
    <FixBox label={t("host.howToFix")} action={<CopyButton text={plainText(fix.text)} label={t("copy")} of={title} />}>
      <Inline text={fix.text} />
    </FixBox>
  );
}

/** The text of a fix. Without a label where the heading over it says what it is. */
export function FixBox({ label, note, action, children }: { label?: string; note?: string; action?: ReactNode; children: ReactNode }) {
  return (
    <div className="remedy fix">
      <div>
        {label && <strong className="small">{label}</strong>} {note && <span className="muted small">({note})</span>}
        <p className="prose">{children}</p>
      </div>
      {action}
    </div>
  );
}
