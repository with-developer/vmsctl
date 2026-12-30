import { STATUSES, type Counts, type FailingControl, type LabelUse, type ProfileFleet, type ProfileList, type ProfileUse, type Status } from "./types";

/** PASS ÷ (PASS + FAIL + ERROR + MANUAL), as the server computes it. */
export function score(c: Counts): number | null {
  const den = (c.PASS ?? 0) + (c.FAIL ?? 0) + (c.ERROR ?? 0) + (c.MANUAL ?? 0);
  return den === 0 ? null : (c.PASS ?? 0) / den;
}

/** A pass rate for display. 100% is only said when everything passed: with one failure left among many it is still 99%. */
export const percent = (v: number | null): string => (v === null ? "–" : `${v < 1 ? Math.min(99, Math.round(v * 100)) : 100}%`);

/** The pass rate the hosts would have with the first three controls of the "fix first" list fixed on every host that fails them; null
 * when there are not three to fix, or when they would not move the number shown. */
export function topThree(o: { score: number | null; topFailing: Pick<FailingControl, "gain">[] }): number | null {
  const gains = o.topFailing.slice(0, 3).map((c) => c.gain ?? 0);
  if (o.score === null || gains.length < 3 || gains.some((g) => g <= 0)) return null;
  const after = Math.min(1, o.score + gains.reduce((a, b) => a + b, 0) / 100);
  return percent(after) === percent(o.score) ? null : after;
}

/** What fixing each control on every host that fails it would add to the pass rate, in percentage points, as the server says it for the
 * overview's first few: each host moves one result from FAIL to PASS, over the same total. controls are all of the profile's. */
export function gains(controls: { counts: Counts }[]): (c: { counts: Counts }) => number {
  const decided = controls.reduce((sum, { counts: c }) => sum + (c.PASS ?? 0) + (c.FAIL ?? 0) + (c.ERROR ?? 0) + (c.MANUAL ?? 0), 0);
  return (c) => (decided > 0 ? (100 * (c.counts.FAIL ?? 0)) / decided : 0);
}

/** Percentage points for display: one decimal, or two for a small gain so that it does not read as zero. */
export function points(g: number): string {
  return g >= 0.1 ? g.toFixed(1) : g >= 0.01 ? g.toFixed(2) : "<0.01";
}

/** The profiles that hosts have results of (not only images), with the numbers on those hosts. */
export function fleetUses(list: ProfileList | null): (ProfileUse & { fleet: ProfileFleet })[] {
  return (list?.profiles ?? []).filter((p): p is ProfileUse & { fleet: ProfileFleet } => !!p.fleet && p.fleet.hosts > 0);
}

/** A day as an axis or a sentence has it: "Dec 9", "12월 9일". */
export function shortDate(iso: string, lang: string): string {
  return new Date(iso).toLocaleDateString(lang === "ko" ? "ko-KR" : "en-US", { month: "short", day: "numeric" });
}

/** Seconds, minutes, hours or days since an RFC 3339 time, for a given "now". */
export function ago(iso: string, now: number, t: (key: string, n?: number) => string): string {
  const then = Date.parse(iso);
  if (!iso || Number.isNaN(then)) return "–";
  const s = Math.max(0, Math.round((now - then) / 1000));
  if (s < 60) return t("ago.now");
  if (s < 3600) return t("ago.minutes", Math.floor(s / 60));
  if (s < 86400) return t("ago.hours", Math.floor(s / 3600));
  return t("ago.days", Math.floor(s / 86400));
}

export function total(c: Counts): number {
  return Object.values(c).reduce((a, b) => a + (b ?? 0), 0);
}

export const SEVERITY_RANK: Record<string, number> = { high: 0, medium: 1, low: 2 };

/** The areas of the built-in profiles' controls, in their order (internal/engine). */
export const AREAS = ["accounts", "files", "services", "patches", "logs"];

/** Controls in the order a reader wants them: failing first, then by severity, then by ID. */
const STATUS_RANK: Record<Status, number> = { FAIL: 0, ERROR: 1, MANUAL: 2, WAIVED: 3, PASS: 4, NOT_APPLICABLE: 5 };
export function compareControls(a: { status: Status; severity: string; id: string }, b: { status: Status; severity: string; id: string }): number {
  return (
    STATUS_RANK[a.status] - STATUS_RANK[b.status] ||
    (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
    a.id.localeCompare(b.id, undefined, { numeric: true })
  );
}

/** The controls whose failures are on the most hosts first, then those with the most errors, then manual checks: an error hides a result, so
 * it comes before what passes. Otherwise by severity and ID. */
export function mostFailing(a: { counts: Counts; severity: string; id: string }, b: { counts: Counts; severity: string; id: string }): number {
  const more = (s: Status) => (b.counts[s] ?? 0) - (a.counts[s] ?? 0);
  return more("FAIL") || more("ERROR") || more("MANUAL") || compareControls({ ...a, status: "PASS" }, { ...b, status: "PASS" });
}

/** The statuses to show at first in a list with a filter for them: what is not simply fine, or, when nothing is of the kind, the first
 * status there is, so that the list is not empty. */
export function firstShown(rows: { status: Status }[]): Set<Status> {
  const work: Status[] = ["FAIL", "ERROR", "MANUAL", "WAIVED"];
  const has = (s: Status) => rows.some((c) => c.status === s);
  const first = STATUSES.find(has);
  return new Set(first && !work.some(has) ? [...work, first] : work);
}

/** The title of a control in the language of the page; the English one when there is no translation. */
export function ctitle(c: { title: string; titleKo?: string }, lang: string): string {
  return lang === "ko" && c.titleKo ? c.titleKo : c.title;
}

/** How many container images have results of a profile: its hosts counts the assets of either kind, its fleet the hosts alone. */
export function imagesOf(p: { hosts: number; fleet?: { hosts: number } }): number {
  return Math.max(0, p.hosts - (p.fleet?.hosts ?? 0));
}

/** What a profile of the header's choice was used on, each kind counted as what it is ("2 hosts, 1 image"): an image is not a
 * host (ADR 0016). The answer's hosts counts the images too; fleet.hosts counts the hosts alone. */
export function profileUse(p: { hosts: number; fleet?: { hosts: number } }, t: (key: string, n?: number) => string): string {
  const hosts = p.fleet?.hosts ?? 0;
  const images = imagesOf(p);
  const parts: string[] = [];
  if (hosts > 0 || images === 0) parts.push(t("profile.hosts", hosts));
  if (images > 0) parts.push(t("profile.images", images));
  return parts.join(", ");
}

/** The address of a control's page; a policy pack's IDs are the pack's own text, so each part is escaped as parseRoute reads it. */
export function controlAddress(profile: string, id: string): string {
  return `#/controls/${encodeURIComponent(profile)}/${encodeURIComponent(id)}`;
}

/** The address of a control in the order to fix them in. */
export function fixAddress(c: { profile: string; id: string }): string {
  return `#/fix/${encodeURIComponent(c.profile)}/${encodeURIComponent(c.id)}`;
}

/** A route of the hash-based router: "#/hosts/3" → ["hosts", "3"]. */
export function parseRoute(hash: string): string[] {
  return hash
    .replace(/^#\/?/, "")
    .split("?")[0]
    .split("/")
    .filter(Boolean)
    .map((part) => {
      try {
        return decodeURIComponent(part);
      } catch {
        return part; // a garbled escape in a link is a path that matches nothing, not a crash
      }
    });
}

const PAGES = ["overview", "hosts", "images", "controls", "fix", "matrix", "waivers"];

/** Whether there is a page at an address; one of a host or an image needs its number. What a page has nothing for it says itself. */
export function pageExists(hash: string): boolean {
  const [page, arg] = parseRoute(hash);
  if (page === undefined) return true; // the overview
  if (!PAGES.includes(page)) return false;
  return !((page === "hosts" || page === "images") && arg !== undefined) || /^[1-9]\d{0,14}$/.test(arg);
}

/** The query of a route: "#/hosts?status=failing" → status=failing. Filters live in the address, so a link or the back button keeps them. */
export function hashParams(hash: string): URLSearchParams {
  const i = hash.indexOf("?");
  return new URLSearchParams(i < 0 ? "" : hash.slice(i + 1));
}

export type HostFilter = "" | "failing" | "stale";
export type HostSort = "name" | "score" | "last";
export interface HostsView {
  q: string;
  filter: HostFilter;
  sort: HostSort;
  label: string;
}
const HOST_FILTERS: readonly string[] = ["", "failing", "stale"];
const HOST_SORTS: readonly string[] = ["name", "score", "last"];

/** The host list's filters as an address says them; an unknown status or sort is the default, not an error. */
export function parseHostsView(hash: string): HostsView {
  const p = hashParams(hash);
  const status = p.get("status") ?? "";
  const sort = p.get("sort") ?? "name";
  return {
    q: p.get("q") ?? "",
    filter: HOST_FILTERS.includes(status) ? (status as HostFilter) : "",
    sort: HOST_SORTS.includes(sort) ? (sort as HostSort) : "name",
    label: p.get("label") ?? "",
  };
}

/** The address of the host list with these filters; the defaults are left out. */
export function hostsAddress(v: HostsView): string {
  const p = new URLSearchParams();
  if (v.q) p.set("q", v.q);
  if (v.filter) p.set("status", v.filter);
  if (v.sort !== "name") p.set("sort", v.sort);
  if (v.label) p.set("label", v.label);
  const qs = p.toString(); // not p.size: older browsers have no such property
  return "#/hosts" + (qs ? "?" + qs : "");
}

/** The labels the host list can be filtered by, in their order; one from the address that no host has now is among them, so that the
 * filter shows what it filters by. */
export function labelChoices(uses: LabelUse[], chosen: string): string[] {
  const all = new Set(uses.map((u) => u.label));
  if (chosen) all.add(chosen);
  return [...all].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
}

/** The tag of an image beside its name: what its reference has after the name, or the whole reference when that is not of the name. */
export function imageTag(name: string, ref = ""): string {
  return ref.startsWith(`${name}:`) ? ref.slice(name.length + 1) : ref;
}

/** An image ID as the container tools shorten it: the first 12 digits. */
export function shortDigest(digest: string): string {
  return digest.replace(/^sha256:/, "").slice(0, 12);
}

/** The list itself ("#/hosts", with or without a query), not a detail page that shows the same component for a bad id. */
export type ListName = "hosts" | "controls" | "images" | "matrix" | "waivers";

export function isList(hash: string, list: ListName): boolean {
  const r = parseRoute(hash);
  return r.length === 1 && r[0] === list;
}

export type ControlStatusFilter = "" | "failing" | "error";
export type ControlSort = "failing" | "id";
export interface ControlsView {
  q: string;
  status: ControlStatusFilter; // "" for every control
  sort: ControlSort;
  severity: string; // "" for every severity
  area: string; // "" for every area
}

/** The severities, most severe first. */
export const SEVERITIES = Object.keys(SEVERITY_RANK);

/** What a list of controls filters by: a search in the ID and the titles, a severity and an area ("" for any). */
export interface ControlFilter {
  q: string;
  severity: string;
  area: string;
}

/** Whether a control passes the filters of a list of controls. */
export function matchesControl(c: { id: string; title: string; titleKo?: string; severity: string; area?: string }, f: ControlFilter): boolean {
  const needle = f.q.trim().toLowerCase();
  return (
    (!f.severity || c.severity === f.severity) &&
    (!f.area || c.area === f.area) &&
    (!needle || c.id.toLowerCase().includes(needle) || c.title.toLowerCase().includes(needle) || (c.titleKo ?? "").toLowerCase().includes(needle))
  );
}

/** The severities and areas that some of these controls have, in their order: what a list offers to filter by. */
export function filterChoices(controls: { severity: string; area?: string }[]): { severities: string[]; areas: string[] } {
  return { severities: SEVERITIES.filter((s) => controls.some((c) => c.severity === s)), areas: AREAS.filter((a) => controls.some((c) => c.area === a)) };
}

/** The control list's filters as an address says them; what it does not know is the default, not an error. */
export function parseControlsView(hash: string): ControlsView {
  const p = hashParams(hash);
  const severity = p.get("severity") ?? "";
  const area = p.get("area") ?? "";
  const status = p.get("status") ?? "";
  return { q: p.get("q") ?? "", status: status === "failing" || status === "error" ? status : "", sort: p.get("sort") === "id" ? "id" : "failing", severity: SEVERITIES.includes(severity) ? severity : "", area: AREAS.includes(area) ? area : "" };
}

/** The address of the control list with these filters; the defaults are left out. */
export function controlsAddress(v: ControlsView): string {
  const p = new URLSearchParams();
  if (v.q) p.set("q", v.q);
  if (v.status) p.set("status", v.status);
  if (v.sort !== "failing") p.set("sort", v.sort);
  if (v.severity) p.set("severity", v.severity);
  if (v.area) p.set("area", v.area);
  const qs = p.toString();
  return "#/controls" + (qs ? "?" + qs : "");
}

export interface MatrixView {
  severity: string; // "" for every severity
  area: string; // "" for every area
}

/** The matrix's column filters as an address says them; an unknown severity or area is every one. */
export function parseMatrixView(hash: string): MatrixView {
  const v = parseControlsView(hash);
  return { severity: v.severity, area: v.area };
}

/** The address of the matrix with these column filters; the defaults are left out. */
export function matrixAddress(v: MatrixView): string {
  return controlsAddress({ q: "", status: "", sort: "failing", ...v }).replace("#/controls", "#/matrix");
}

export interface ImagesView {
  q: string;
}

/** The image list's filter as an address says it. */
export function parseImagesView(hash: string): ImagesView {
  return { q: hashParams(hash).get("q") ?? "" };
}

/** The address of the image list with this filter; the default is left out. */
export function imagesAddress(v: ImagesView): string {
  const qs = v.q ? new URLSearchParams({ q: v.q }).toString() : "";
  return "#/images" + (qs ? "?" + qs : "");
}

/** The text in the language of the page: the Korean one when the page is Korean and there is one. */
export function localized(lang: string, en: string, ko?: string): string {
  return lang === "ko" && ko ? ko : en;
}
