import { DemoError, demoRequest } from "./demoApi";
import type { Translate } from "./i18n";
import type { CheckInfo, AgentInfo, ControlDetail, ControlInfo, ControlSummary, DeletedResults, Diff, HostDetail, HostSummary, LabelUse, Matrix, NewWaiver, Overview, ProfileList, ScanDoc, ScanJob, Session, TrendPoint, Waiver, WaiverList } from "./types";

/** A failed request: the server's status and message, or status 0 when the server could not be reached at all. */
export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

/** What went wrong, in the page's language when the server could not be reached; otherwise the server's own message, which names
 * what it could not find or refused. "" when there is no message at all. */
export function problemText(e: unknown, t: Translate): string {
  if (e instanceof ApiError && e.status === 0) return t("loadFailed");
  return (e as Error)?.message ?? "";
}

let onUnauthorized: () => void = () => {};
/** The app is told when the server stops recognizing the session, so it can show the sign-in form. */
export function setUnauthorizedHandler(fn: () => void): void {
  onUnauthorized = fn;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  if (DEMO) {
    // The static live demo answers from recorded data (demoApi.ts); its errors look like the server's.
    try {
      return await demoRequest<T>(path, init);
    } catch (e) {
      if (e instanceof DemoError) throw new ApiError(e.status, e.message);
      throw e;
    }
  }
  let res: Response;
  try {
    res = await fetch(path, { credentials: "same-origin", ...init });
  } catch (e) {
    throw new ApiError(0, (e as Error).message); // the server stopped, or the network is down: no answer at all
  }
  let text: string;
  try {
    text = await res.text();
  } catch (e) {
    throw new ApiError(0, (e as Error).message); // the connection dropped in the middle of the answer
  }
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    // not JSON: reported below
  }
  if (res.status === 401 && !path.startsWith("/api/v1/login") && !path.startsWith("/api/v1/session")) onUnauthorized();
  if (!res.ok) {
    const message = body && typeof body === "object" && "error" in body ? String((body as { error: unknown }).error) : res.statusText;
    throw new ApiError(res.status, message);
  }
  return body as T;
}

export interface HostsParams {
  q?: string;
  status?: string;
  sort?: string;
  limit?: number;
  offset?: number;
  kind?: "host" | "image";
  label?: string;
  staleDays: number;
}

export function hostsQuery(p: HostsParams): string {
  const q = new URLSearchParams({ staleDays: String(p.staleDays) });
  if (p.q) q.set("q", p.q);
  if (p.status) q.set("status", p.status);
  if (p.sort) q.set("sort", p.sort);
  if (p.limit !== undefined) q.set("limit", String(p.limit));
  if (p.offset !== undefined) q.set("offset", String(p.offset));
  if (p.kind) q.set("kind", p.kind);
  if (p.label) q.set("label", p.label);
  return q.toString();
}

let profile = "";
/** The profile whose numbers the pages show: sent with every call that counts controls. */
export function setProfile(p: string): void {
  profile = p;
}

/** Adds the selected profile to a path of the read API. */
function withProfile(path: string): string {
  if (!profile) return path;
  return path + (path.includes("?") ? "&" : "?") + "profile=" + encodeURIComponent(profile);
}

const json = { "Content-Type": "application/json" };

// The rules of a control do not change while the page is open: asked once per control (ADR 0018).
const infos = new Map<string, Promise<ControlInfo | null>>();

// The rules of built-in checks, by the IDs asked for together (ADR 0019, 0021): for a built-in check that a policy pack's control maps.
const checkRules = new Map<string, Promise<Record<string, CheckInfo>>>();

/** The rules of the built-in checks with these IDs, by ID; an ID the server has no rule for is left out. The IDs must be valid check
 * IDs, at most 50 (the caller filters what a scan named: see packCheckIDs). */
function checksInfo(ids: string[]): Promise<Record<string, CheckInfo>> {
  const want = [...new Set(ids)].sort();
  if (want.length === 0) return Promise.resolve({});
  const key = want.join(",");
  let p = checkRules.get(key);
  if (!p) {
    p = request<{ checks: CheckInfo[] }>(`/api/v1/checks?ids=${encodeURIComponent(key)}`)
      .then((r) => Object.fromEntries(r.checks.map((c) => [c.id, c])))
      .catch((e: unknown) => {
        checkRules.delete(key);
        throw e;
      });
    checkRules.set(key, p);
  }
  return p;
}

/** What a control of a built-in profile checks and how to fix it, from the server's rules; null when the server has no rules for it
 * (404: a policy pack's control). Any other failure is an error, never null: null lets the scan's own fix text be shown. */
function controlInfo(profile: string, id: string): Promise<ControlInfo | null> {
  const key = `${profile}/${id}`;
  let p = infos.get(key);
  if (!p) {
    p = request<ControlInfo>(`/api/v1/controls/${encodeURIComponent(profile)}/${encodeURIComponent(id)}/info`).catch((e: unknown) => {
      if ((e as { status?: number })?.status === 404) return null;
      infos.delete(key); // a failure is asked again next time
      throw e;
    });
    infos.set(key, p);
  }
  return p;
}

// A stored result never changes: the last few asked for are kept, so that a page that lists a pack control's checks from one and then
// shows its evidence asks once.
const scans = new Map<number, Promise<ScanDoc>>();
const keptScans = 4;

function scan(id: number): Promise<ScanDoc> {
  let p = scans.get(id);
  if (p) {
    scans.delete(id);
  } else {
    p = request<ScanDoc>(`/api/v1/scans/${id}`).catch((e: unknown) => {
      scans.delete(id);
      throw e;
    });
  }
  scans.set(id, p);
  if (scans.size > keptScans) scans.delete(scans.keys().next().value as number);
  return p;
}

/** The most hosts the server lists in one answer (maxHostsPage). */
const MOST_HOSTS = 500;

export const api = {
  session: () => request<Session>("/api/v1/session"),
  login: (token: string) => request<{ ok: boolean; name: string }>("/api/v1/login", { method: "POST", headers: json, body: JSON.stringify({ token }) }),
  logout: () => request<{ ok: boolean }>("/api/v1/logout", { method: "POST", headers: json, body: "{}" }),
  profiles: () => request<ProfileList>("/api/v1/profiles"),
  overview: (staleDays: number) => request<Overview>(withProfile(`/api/v1/overview?staleDays=${staleDays}`)),
  hosts: (params: HostsParams) => request<{ hosts: HostSummary[]; total: number }>(withProfile(`/api/v1/hosts?${hostsQuery(params)}`)),
  /** The first n of a list: in one request, or in as many as the most rows of one page need. */
  firstHosts: async (params: HostsParams, n: number) => {
    const starts = Array.from({ length: Math.ceil(n / MOST_HOSTS) }, (_, i) => i * MOST_HOSTS);
    const answers = await Promise.all(starts.map((offset) => api.hosts({ ...params, limit: Math.min(MOST_HOSTS, n - offset), offset })));
    // a result that comes between two of the answers moves the rows: none is listed twice
    const all = new Map(answers.flatMap((a) => a.hosts).map((h) => [h.id, h]));
    return { hosts: [...all.values()], total: answers[answers.length - 1].total };
  },
  /** The labels of the hosts, which their list can be filtered by; at most 200, those of the most hosts. */
  labels: () => request<{ labels: LabelUse[] }>("/api/v1/labels"),
  scanCSV: (id: number) => `/api/v1/scans/${id}?format=csv`,
  hostsCSV: (params: HostsParams) => withProfile(`/api/v1/hosts?${hostsQuery({ ...params, limit: undefined, offset: undefined })}&format=csv`),
  remediationCSV: (lang: string, severity = "", area = "") =>
    withProfile(`/api/v1/remediation?format=csv&lang=${lang}` + (severity ? `&severity=${severity}` : "") + (area ? `&area=${area}` : "")),
  matrixCSV: (staleDays: number, lang: string, severity = "", area = "") =>
    withProfile(`/api/v1/matrix?staleDays=${staleDays}&lang=${lang}&format=csv` + (severity ? `&severity=${severity}` : "") + (area ? `&area=${area}` : "")),
  trend: (days: number) => request<{ points: TrendPoint[] }>(withProfile(`/api/v1/trend?days=${days}`)),
  controls: () => request<{ controls: ControlSummary[] }>(withProfile("/api/v1/controls")),
  control: (profile: string, id: string, staleDays: number) =>
    request<{ control: ControlDetail; info: ControlInfo | null }>(`/api/v1/controls/${encodeURIComponent(profile)}/${encodeURIComponent(id)}?staleDays=${staleDays}`),
  controlInfo,
  checksInfo,
  matrix: (staleDays: number) => request<Matrix>(withProfile(`/api/v1/matrix?staleDays=${staleDays}`)),
  host: (id: number, staleDays: number) => request<HostDetail>(withProfile(`/api/v1/hosts/${id}?staleDays=${staleDays}`)),
  hostAgent: (id: number) => request<AgentInfo>(`/api/v1/hosts/${id}/agent`),
  requestScan: (id: number, profile: string) => request<{ job: ScanJob }>(`/api/v1/hosts/${id}/scan`, { method: "POST", headers: json, body: JSON.stringify({ profile }) }),
  /** Deletes the results of a profile that a host's latest scan was not made with. */
  deleteProfile: (id: number, profile: string) => request<DeletedResults>(`/api/v1/hosts/${id}/profiles/delete`, { method: "POST", headers: json, body: JSON.stringify({ profile }) }),
  scan,
  /** A stored result without the cache: for reading many at once. */
  scanUncached: (id: number) => request<ScanDoc>(`/api/v1/scans/${id}`),
  diff: (oldId: number, newId: number) => request<Diff>(`/api/v1/diff?old=${oldId}&new=${newId}`),
  /** The waivers the server keeps (ADR 0023), of every profile. state is one or more states, with commas; host 0 and batch "" are any. */
  waivers: (p: { state: string; batch: string; host: number; limit: number; offset: number }) => {
    const q = new URLSearchParams({ state: p.state, limit: String(p.limit), offset: String(p.offset) });
    if (p.batch) q.set("batch", p.batch);
    if (p.host) q.set("host", String(p.host));
    return request<WaiverList>(`/api/v1/waivers?${q}`);
  },
  /** Makes waivers on the server, all of them or none. */
  addWaivers: (waivers: NewWaiver[]) => request<{ batch: string; waivers: Waiver[] }>("/api/v1/waivers", { method: "POST", headers: json, body: JSON.stringify({ waivers }) }),
  /** Revokes a waiver, or every waiver in force that was made with it. */
  revokeWaiver: (id: number, reason: string, wholeBatch: boolean) =>
    request<{ waivers: Waiver[] }>(`/api/v1/waivers/${id}/revoke`, { method: "POST", headers: json, body: JSON.stringify({ reason, wholeBatch }) }),
};
