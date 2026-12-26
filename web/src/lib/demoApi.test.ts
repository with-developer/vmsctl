import { describe, expect, it } from "vitest";
import { demoKey, demoRequest, filterHosts, filterWaivers, shiftTimes } from "./demoApi";
import type { HostSummary, WaiverList } from "./types";

const host = (name: string, over: Partial<HostSummary> = {}): HostSummary =>
  ({ id: 1, name, hostId: "", lastScanAt: "2026-11-01T00:00:00Z", stale: false, score: 0.5, counts: {}, labels: {}, ...over }) as unknown as HostSummary;

describe("demo api", () => {
  it("keys a request by its path and sorted query, with the profile and without the stale days", () => {
    expect(demoKey("/api/v1/overview?staleDays=7&profile=kisa-2026")).toBe("/api/v1/overview?profile=kisa-2026");
    expect(demoKey("/api/v1/hosts?limit=500&kind=host&staleDays=7")).toBe("/api/v1/hosts?kind=host&limit=500");
    expect(demoKey("/api/v1/controls/kisa-2026/U-01?staleDays=7")).toBe("/api/v1/controls/kisa-2026/U-01");
  });
  const list = [
    host("web-02", { score: 0.9, lastScanAt: "2026-11-03T00:00:00Z", labels: { env: "prod" } }),
    host("api-01", { score: 0.2, stale: true, counts: { FAIL: 3 }, lastScanAt: "2026-11-01T00:00:00Z", labels: { env: "dev" } }),
    host("web-01", { score: null as unknown as number, counts: { FAIL: 1 }, lastScanAt: "2026-11-02T00:00:00Z", labels: { env: "prod" } }),
  ];
  it("filters, sorts and pages the host list like the server", () => {
    const names = (q: string) => filterHosts(list, new URLSearchParams(q)).hosts.map((h) => h.name);
    expect(names("")).toEqual(["api-01", "web-01", "web-02"]);
    expect(names("q=WEB")).toEqual(["web-01", "web-02"]);
    expect(names("status=failing")).toEqual(["api-01", "web-01"]);
    expect(names("status=stale")).toEqual(["api-01"]);
    expect(names("label=env%3Dprod")).toEqual(["web-01", "web-02"]);
    expect(names("sort=score")).toEqual(["api-01", "web-02", "web-01"]); // an undecided host last
    expect(names("sort=recent")).toEqual(["web-02", "web-01", "api-01"]);
    expect(names("sort=last")).toEqual(["api-01", "web-01", "web-02"]);
    const page = filterHosts(list, new URLSearchParams("limit=1&offset=1"));
    expect(page.total).toBe(3);
    expect(page.hosts.map((h) => h.name)).toEqual(["web-01"]);
    expect(filterHosts(list, new URLSearchParams("limit=-5")).hosts).toHaveLength(3); // a limit that is not above zero is 100, as on the server
  });
  it("moves timestamps forward and leaves everything else alone", () => {
    const day = 24 * 3600 * 1000;
    const out = shiftTimes(
      { at: "2026-11-01T00:00:00Z", receivedAt: "2026-11-01T10:00:00.123456789Z", name: "2026-11-01", n: 3, list: [{ at: "2026-11-02T00:00:00Z" }], flag: true, evidence: { text: "2026-11-01T00:00:00Z" } },
      2 * day,
    );
    expect(out.at).toBe("2026-11-03T00:00:00.000Z");
    expect(out.receivedAt).toBe("2026-11-03T10:00:00.123Z");
    expect(out.name).toBe("2026-11-01");
    expect(out.n).toBe(3);
    expect(out.list[0].at).toBe("2026-11-04T00:00:00.000Z");
    expect(out.flag).toBe(true);
    expect(out.evidence.text).toBe("2026-11-01T00:00:00Z"); // a value a scan observed is not a time of the API
  });
  it("moves a waiver's last day by whole days, so that it is as far away as it was", () => {
    const hour = 3600 * 1000;
    expect(shiftTimes({ expires: "2026-12-31", reason: "2026-12-31" }, 25 * hour)).toEqual({ expires: "2027-01-01", reason: "2026-12-31" });
    expect(shiftTimes({ expires: "2026-12-31" }, 23 * hour)).toEqual({ expires: "2026-12-31" });
  });
  it("filters, counts and pages the waivers like the server", () => {
    const w = (id: number, state: string, batch: string, asset: number, ending = false) => ({ id, state, batch, ending, asset: { id: asset } });
    const all = { waivers: [w(1, "active", "a", 1, true), w(2, "active", "b", 1), w(3, "active", "b", 2), w(4, "stale", "c", 2), w(5, "expired", "d", 3), w(6, "revoked", "d", 1)] } as unknown as WaiverList;
    const ask = (q: string) => filterWaivers(all, new URLSearchParams(q));
    const ids = (q: string) => ask(q).waivers.map((x) => x.id);
    expect(ids("")).toEqual([1, 2, 3, 4, 5, 6]);
    expect(ids("state=ending")).toEqual([1]);
    expect(ids("state=expired,revoked")).toEqual([5, 6]);
    expect(ids("state=active&batch=b&host=2")).toEqual([3]);
    // the counts are of every state, whichever is shown
    expect(ask("state=stale&host=1")).toEqual({ waivers: [], total: 0, counts: { active: 2, ending: 1, stale: 0, expired: 0, revoked: 1 } });
    expect(ask("state=active&limit=1&offset=1")).toMatchObject({ total: 3, waivers: [{ id: 2 }] });
  });
  it("lets nobody write, whatever the page asks", async () => {
    expect(await demoRequest("/api/v1/session")).toMatchObject({ canScan: false, canWaive: false, canDelete: false });
    await expect(demoRequest("/api/v1/waivers", { method: "POST", body: "{}" })).rejects.toMatchObject({ status: 403 });
    await expect(demoRequest("/api/v1/waivers/1/revoke", { method: "POST", body: "{}" })).rejects.toMatchObject({ status: 403 });
    await expect(demoRequest("/api/v1/hosts/1/profiles/delete", { method: "POST", body: "{}" })).rejects.toMatchObject({ status: 403 });
  });
});
