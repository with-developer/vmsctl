// The waivers the server keeps (ADR 0023), for the pages that make, list and revoke them. What a waiver covers is the server's verdict and
// comes with its answers: nothing here decides it. What is typed is checked only to say early what the server would refuse.
import { ApiError } from "./api";
import type { Sentence } from "./conclusion";
import { hashParams } from "./format";
import type { Actor, ControlHost, NewWaiver, Waivable, Waiver, WaiverList } from "./types";
import type { Translate } from "./i18n";
import { addDays, cleanReason, realDay } from "./waiver";

/** The limits of the server (internal/server/waivers.go). */
export const MAX_REASON = 500;
export const MAX_DAYS = 366;
export const MAX_BATCH = 5000;

/** What keeps a waiver from being sent: each has a message (swaiver.problem.<name>). */
export type FormProblem = "reason" | "long" | "expires" | "past" | "far";

/** What is wrong with a reason, counted in characters as the server counts them. */
export function reasonProblem(reason: string): FormProblem | null {
  const text = cleanReason(reason);
  return !text ? "reason" : [...text].length > MAX_REASON ? "long" : null;
}

/** What is wrong with a last day; today is YYYY-MM-DD in UTC. */
export function dayProblem(expires: string, today: string): FormProblem | null {
  if (!realDay(expires)) return "expires";
  return expires < today ? "past" : expires > addDays(today, MAX_DAYS) ? "far" : null;
}

/** The hosts of a control's page that a waiver could be made for: those that fail it or leave it to a person, where the server says so. */
export function waivableHosts(hosts: ControlHost[]): ControlHost[] {
  const rank = (h: ControlHost) => (h.status === "FAIL" ? 0 : 1);
  return hosts.filter((h) => h.waivable && (h.status === "FAIL" || h.status === "MANUAL")).sort((a, b) => rank(a) - rank(b) || (a.host < b.host ? -1 : a.host > b.host ? 1 : 0));
}

/** The profile that was shown, as a request says it: no other field, since the server refuses one it does not know. */
const shown = (w: Waivable): Waivable => ({ revision: w.revision, ...(w.digest ? { digest: w.digest } : {}) });

/** The waivers to ask for: one per host, each with the revision (and a pack's digest) of the result that was shown, so that the server
 * refuses them all when one of the hosts has another one by now. */
export function newWaivers(profile: string, control: string, hosts: Pick<ControlHost, "hostId" | "waivable">[], reason: string, expires: string): NewWaiver[] {
  return hosts.flatMap((h) => (h.waivable ? [{ host: h.hostId, profile, control, ...shown(h.waivable), reason, expires }] : []));
}

/** The waiver to ask for in place of another one, for the revision the list showed. */
export function replacement(w: Pick<Waiver, "id" | "waivable">, reason: string, expires: string): NewWaiver[] {
  return w.waivable ? [{ replaces: w.id, ...shown(w.waivable), reason, expires }] : [];
}

/** What is known after a write that failed: "stale", that the page is not up to date and nothing was saved; "refused", that nothing was saved for
 * another reason, which the server says; or "unknown": no answer, or one that is not the server's own refusal (a proxy's 502 or 504), so that it
 * may have been saved. */
export function writeFailure(e: unknown): "stale" | "refused" | "unknown" {
  const status = e instanceof ApiError ? e.status : 0;
  if (status === 409 || status === 404) return "stale";
  return status >= 400 && status < 500 ? "refused" : "unknown";
}

/** Who made or revoked a waiver, in words. */
export function actorName(a: Actor | undefined, t: Translate): string {
  if (a?.kind === "token") return a.name || `#${a.id ?? "?"}`;
  return t(a?.kind === "server" ? "swaiver.by.server" : "swaiver.by.cli");
}

/** Waivers that are one decision: a control accepted for a reason until a day on several hosts at once, and still in the same state. */
export interface WaiverGroup {
  key: string;
  waivers: Waiver[]; // never empty
}

/** The waivers of a list as the decisions they were made in, in the order of the list. Those made together differ in more than the host
 * when the API made them for several controls, or when some were revoked or replaced since: those are groups of their own. */
export function waiverGroups(list: Waiver[]): WaiverGroup[] {
  const groups = new Map<string, WaiverGroup>();
  for (const w of list) {
    const key = JSON.stringify([w.batch, w.profile, w.control, w.reason, w.expires, w.state, w.revokedAt, w.revokeReason]);
    const group = groups.get(key);
    if (group) group.waivers.push(w);
    else groups.set(key, { key, waivers: [w] });
  }
  return [...groups.values()];
}

/** The states that toReview chooses from. */
export const REVIEW_STATES = "stale,expired";

/** The waivers that cover nothing any more and need a decision: those written for another version of the profile, and those that ended while
 * the host still reports the finding. That is where the server offers another one in their place, but for a finding that the host waives in
 * its own file by now. Of several that ended for one finding it is the last: the first in the order of the server. */
export function toReview(list: Waiver[]): Waiver[] {
  const seen = new Set<string>();
  return list.filter((w) => {
    if (w.state === "stale") return true;
    if (w.state !== "expired" || w.waivable === undefined || w.hostStatus === "WAIVED") return false;
    const finding = JSON.stringify([w.asset.id, w.profile, w.control]);
    return !seen.has(finding) && !!seen.add(finding);
  });
}

/** How the waivers of the server are, in a line: how many are in force, and of those that need someone soon, each a link to its list. */
export function waiversSay({ active, ending, stale, expired, revoked }: WaiverList["counts"]): Sentence[] {
  if (active + stale + expired + revoked === 0) return [{ key: "waivers.noneYet" }];
  const out: Sentence[] = [active > 0 ? { key: "waivers.say.active", vars: { n: active } } : { key: "waivers.say.none" }];
  if (ending > 0) out.push({ key: "waivers.say.ending", vars: { n: ending }, href: waiversAddress({ tab: "ending" }) });
  if (stale > 0) out.push({ key: "waivers.say.stale", vars: { n: stale }, href: waiversAddress({ tab: "stale" }) });
  return out;
}

/** How many days a waiver still covers after today, from its last day and today (both YYYY-MM-DD in UTC): 0 on its last day. */
export function daysLeft(expires: string, today: string): number {
  return Math.round((Date.parse(expires) - Date.parse(today)) / 86_400_000);
}

/** The lists of the Waivers page, with the states of the server each one asks for. */
export const WAIVER_TABS = { active: "active", ending: "ending", stale: "stale", ended: "expired,revoked" } as const;
export type WaiverTab = keyof typeof WAIVER_TABS;

export interface WaiversView {
  tab: WaiverTab;
  batch: string; // "" for every batch
  host: number; // 0 for every host and image
}

/** The filters of the Waivers page as an address says them; what it does not know is the default. */
export function parseWaiversView(hash: string): WaiversView {
  const p = hashParams(hash);
  const tab = p.get("state") ?? "";
  const host = p.get("host") ?? "";
  return {
    tab: Object.hasOwn(WAIVER_TABS, tab) ? (tab as WaiverTab) : "active",
    batch: p.get("batch") ?? "",
    host: /^[1-9]\d{0,14}$/.test(host) ? Number(host) : 0,
  };
}

/** The address of the Waivers page with these filters; the defaults are left out. */
export function waiversAddress(v: Partial<WaiversView>): string {
  const p = new URLSearchParams();
  if (v.tab && v.tab !== "active") p.set("state", v.tab);
  if (v.batch) p.set("batch", v.batch);
  if (v.host) p.set("host", String(v.host));
  const qs = p.toString();
  return "#/waivers" + (qs ? "?" + qs : "");
}
