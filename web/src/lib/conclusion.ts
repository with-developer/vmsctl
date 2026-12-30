import { controlsAddress, hostsAddress, percent, topThree } from "./format";
import type { Overview } from "./types";

// What the overview says first: the conclusion of its numbers in a line, and one more on the hosts behind it. A sentence never says more
// than the results do: with an error or a manual check left nothing reads as if everything had passed.

/** A sentence of the dictionary with what goes into it. The part of its text in [brackets] is the link, where there is an href. */
export interface Sentence {
  key: string;
  vars?: Record<string, string | number>;
  href?: string;
}

type Numbers = Pick<Overview, "hosts" | "hostsFailing" | "hostsStale" | "hostsOther" | "counts" | "score" | "staleAfterDays"> & {
  topFailing: { gain?: number; hosts: number }[];
  silentHosts: { lastScanAt: string }[];
};

/** The pass rate, and what is next: fixing the first three controls, the failures, the errors, the manual checks, or nothing. It is said of
 * one host in the same words (hosts 1, and no first three). */
export function conclusion(o: Pick<Numbers, "hosts" | "counts" | "score" | "topFailing">): Sentence {
  const { FAIL = 0, ERROR = 0, MANUAL = 0, WAIVED = 0 } = o.counts;
  if (o.hosts === 0) return { key: "head.none" };
  if (o.score === null) return { key: "head.undecided" };
  const score = percent(o.score);
  if (FAIL > 0) {
    // the gains are rounded: whether something is left after the three is counted, not summed
    const three = o.topFailing.slice(0, 3);
    const left = ERROR + MANUAL + FAIL - three.reduce((sum, c) => sum + c.hosts, 0);
    const after = left > 0 ? topThree(o) : three.length === 3 ? 1 : null;
    if (after !== null) {
      const then = percent(left > 0 ? Math.min(after, 0.9999) : after);
      if (then !== score) return { key: "head.topThree", vars: { score, after: then } };
    }
    if (ERROR > 0) return { key: "head.failedErrors", vars: { score, n: FAIL, errors: ERROR } };
    return { key: "head.failed", vars: { score, n: FAIL } };
  }
  if (ERROR > 0) return { key: "head.errors", vars: { score, n: ERROR } };
  if (MANUAL > 0) return { key: "head.manual", vars: { score, n: MANUAL } };
  if (WAIVED > 0) return { key: "head.waived", vars: { score, n: WAIVED } };
  return { key: "head.clean", vars: { score } };
}

const failingHosts = hostsAddress({ q: "", filter: "failing", sort: "name", label: "" });
const staleHosts = hostsAddress({ q: "", filter: "stale", sort: "name", label: "" });
export const errorControls = controlsAddress({ q: "", status: "error", sort: "failing", severity: "", area: "" });

/** The line under it: the hosts with failures, or why the rate is not the whole story, and then the hosts that stopped reporting. */
export function standing(o: Numbers, now: number): Sentence[] {
  const { ERROR = 0, MANUAL = 0, WAIVED = 0, NOT_APPLICABLE = 0 } = o.counts;
  const out: Sentence[] = [];
  // The two are one sentence while both are of the same hosts: a silent host may be one that only another profile has results of.
  const joined = o.hostsFailing > 0 && o.hostsStale > 0 && !o.hostsOther;
  if (o.hostsFailing > 0) {
    const key = o.hosts === 1 ? "lead.failingOne" : "lead.failing";
    out.push({ key: joined ? `${key}And` : key, vars: { n: o.hostsFailing, total: o.hosts }, href: failingHosts });
  } else if (ERROR > 0) out.push({ key: MANUAL > 0 ? "lead.errorsManual" : "lead.errors", href: errorControls });
  else if (MANUAL > 0) out.push({ key: "lead.manual", href: "#/controls" });
  else if (o.score === null) {
    if (WAIVED + NOT_APPLICABLE > 0) out.push({ key: "lead.undecided" });
  } else out.push({ key: WAIVED > 0 ? "lead.waived" : "lead.clean" });
  if (o.hostsStale > 0) {
    // how long is known of one that reported before
    const last = o.hostsStale === 1 ? Date.parse(o.silentHosts[0]?.lastScanAt ?? "") : NaN;
    const known = !Number.isNaN(last);
    const vars = { n: o.hostsStale, days: known ? silentDays(last, now) : o.staleAfterDays };
    const form = joined ? (o.hosts === 1 ? "lead.andIt" : "lead.and") : "lead.";
    out.push({ key: `${form}${joined ? (known ? "Silent" : "Stale") : known ? "silent" : "stale"}`, vars, href: staleHosts });
  }
  return out;
}

/** For how many days a host has sent nothing. */
export function silentDays(last: number, now: number): number {
  return Math.max(1, Math.floor((now - last) / 86400000));
}
