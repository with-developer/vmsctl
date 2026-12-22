// Waivers for vmsctl.yaml, written on the dashboard for the operator to copy (docs/configuration.md#waivers, internal/config). The
// dashboard keeps nothing and sends nothing: the operator pastes the text into the file on the machine that scans.
//
// Every value but the revision is text a host sent (its name, the profile and control it reported, the profile's digest) or text the
// operator typed (the reason). None of it may add a key, end the entry or widen a host pattern: each is written as a double-quoted YAML
// string with everything but plain printable characters escaped, and a host name has its glob characters escaped, so that the pattern
// matches that one name (path.Match, as the engine applies hosts).
import type { ScanDoc } from "./types";

/** A host to waive the control on, with the profile its latest result says it scanned with. */
export interface WaiverHost {
  name: string;
  revision: number;
  digest: string;
}

export interface WaiverRequest {
  profile: string;
  control: string;
  reason: string;
  /** The last day the waiver applies, YYYY-MM-DD. */
  expires: string;
  hosts: WaiverHost[];
}

/** What keeps a waiver from being written: each has a message on the page (waiver.problem.<name>). */
export type WaiverProblem = "reason" | "expires" | "past" | "hosts" | "revision" | "digest";

/** The prefix of a policy pack's profiles: their control waivers also name the profile's digest (internal/engine PackPrefix). */
const PACK_PREFIX = "x-";
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;

/** The revision and digest of a profile in a stored result, or null when the result does not say (a result from before they were kept). */
export function profileOf(doc: ScanDoc, profile: string): { revision: number; digest: string } | null {
  const p = doc.profiles?.find((x) => x.id === profile);
  return p ? { revision: p.revision, digest: p.digest ?? "" } : null;
}

/** The reason on one line: line breaks, tabs and other control characters become spaces, and runs of spaces one. */
export function cleanReason(reason: string): string {
  return reason
    .replace(/[\p{Cc}\p{Zl}\p{Zp}]/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/** today as YYYY-MM-DD in UTC, the day the engine compares expires with. */
export function utcDay(d: Date): string {
  return d.toISOString().slice(0, 10);
}

/** The day n days after day (YYYY-MM-DD), in UTC. */
export function addDays(day: string, n: number): string {
  const d = new Date(`${day}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + n);
  return utcDay(d);
}

/** Whether a host's revision (and, for a pack's profile, digest) can go in a waiver: a result can carry anything. */
export function usableProfile(profile: string, revision: number, digest: string): boolean {
  return Number.isSafeInteger(revision) && revision >= 1 && (!profile.startsWith(PACK_PREFIX) || DIGEST.test(digest));
}

export function realDay(s: string): boolean {
  const m = DAY.exec(s);
  if (!m) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && utcDay(d) === s;
}

/** Characters written as \u escapes: control characters, line and paragraph separators (YAML line breaks), format characters (the
 * byte order mark, zero-width characters, and the marks that change the direction of text, which would make the preview read otherwise
 * than the file), and the noncharacters YAML refuses. */
const ESCAPED = /[\p{Cc}\p{Cf}\u2028\u2029\ufffe\uffff]/u;

/** s as a double-quoted YAML string: nothing in it can end the string or the line. An escape is \u and four hex digits, or \U and eight
 * above U+FFFF (YAML reads exactly that many). A lone surrogate (not text) becomes U+FFFD. */
export function quote(s: string): string {
  let out = '"';
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xd800 && cp <= 0xdfff) out += "\ufffd";
    else if (ch === "\\") out += "\\\\";
    else if (ch === '"') out += '\\"';
    else if (ESCAPED.test(ch)) out += cp > 0xffff ? `\\U${cp.toString(16).padStart(8, "0")}` : `\\u${cp.toString(16).padStart(4, "0")}`;
    else out += ch;
  }
  return `${out}"`;
}

/** A host pattern (path.Match) that matches only the name: the characters that path.Match treats specially are escaped with \. */
export function literalHost(name: string): string {
  return name.replace(/[\\*?[\]]/g, "\\$&");
}

/**
 * The waivers to add to vmsctl.yaml: one per profile revision (and digest, for a pack's profile) among the hosts, each limited to its
 * hosts by name, and how many waivers that is. today is YYYY-MM-DD (UTC). Returns the problems instead when there are any.
 */
export function waiverYaml(req: WaiverRequest, today: string): { yaml: string; waivers: number; problems: [] } | { yaml: null; problems: WaiverProblem[] } {
  const problems = new Set<WaiverProblem>();
  const reason = cleanReason(req.reason);
  if (!reason) problems.add("reason");
  if (!realDay(req.expires)) problems.add("expires");
  else if (req.expires < today) problems.add("past");
  const pack = req.profile.startsWith(PACK_PREFIX);
  const groups = new Map<string, { revision: number; digest: string; hosts: Set<string> }>();
  for (const h of req.hosts) {
    if (!h.name) {
      problems.add("hosts");
      continue;
    }
    if (!Number.isSafeInteger(h.revision) || h.revision < 1) problems.add("revision");
    if (pack && !DIGEST.test(h.digest)) problems.add("digest");
    const digest = pack ? h.digest : "";
    const key = `${h.revision}/${digest}`;
    const g = groups.get(key) ?? { revision: h.revision, digest, hosts: new Set<string>() };
    g.hosts.add(h.name);
    groups.set(key, g);
  }
  if (groups.size === 0) problems.add("hosts");
  if (problems.size > 0) return { yaml: null, problems: [...problems] };

  const lines = ["waivers:"];
  const ordered = [...groups.values()].sort((a, b) => a.revision - b.revision || (a.digest < b.digest ? -1 : a.digest > b.digest ? 1 : 0));
  for (const g of ordered) {
    lines.push(`  - control: ${quote(req.control)}`, `    profile: ${quote(req.profile)}`, `    revision: ${g.revision}`);
    if (pack) lines.push(`    digest: ${quote(g.digest)}`);
    lines.push(`    reason: ${quote(reason)}`, `    expires: ${quote(req.expires)}`, "    hosts:");
    for (const name of [...g.hosts].sort()) lines.push(`      - ${quote(literalHost(name))}`);
  }
  return { yaml: `${lines.join("\n")}\n`, waivers: ordered.length, problems: [] };
}
