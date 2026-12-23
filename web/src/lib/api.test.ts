import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, problemText } from "./api";
import { translate } from "./i18n";

describe("problemText", () => {
  const ko = (key: string, vars?: number | Record<string, string | number>) => translate("ko", key, vars);
  it("says in the page's language that the server could not be reached", () => {
    expect(problemText(new ApiError(0, "Failed to fetch"), ko)).toBe(translate("ko", "loadFailed"));
  });
  it("keeps the server's own message otherwise: it names what is missing or refused", () => {
    expect(problemText(new ApiError(404, "no scan 12"), ko)).toBe("no scan 12");
    expect(problemText(new ApiError(403, "this token may not ask for scans"), ko)).toBe("this token may not ask for scans");
    expect(problemText(new Error(""), ko)).toBe("");
  });
});

describe("request", () => {
  afterEach(() => vi.unstubAllGlobals());
  it("turns a server that does not answer into status 0, not the browser's own words", async () => {
    vi.stubGlobal("fetch", () => Promise.reject(new TypeError("Failed to fetch")));
    const err = await api.overview(7).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(0);
  });
  it("turns a connection that drops in the middle of the answer into status 0", async () => {
    const broken = new Response("{}", { status: 200 });
    vi.spyOn(broken, "text").mockRejectedValue(new TypeError("network error"));
    vi.stubGlobal("fetch", () => Promise.resolve(broken));
    const err = await api.overview(7).catch((e: unknown) => e);
    expect((err as ApiError).status).toBe(0);
  });
  it("keeps the status of an answer", async () => {
    vi.stubGlobal("fetch", () => Promise.resolve(new Response(JSON.stringify({ error: "no such host" }), { status: 404 })));
    const err = await api.host(99, 7).catch((e: unknown) => e);
    expect((err as ApiError).status).toBe(404);
    expect((err as ApiError).message).toBe("no such host");
  });
  it("asks for a long list of hosts in answers the server gives, and lists none twice", async () => {
    const fleet = Array.from({ length: 1230 }, (_, i) => ({ id: i + 1 }));
    const asked: string[] = [];
    vi.stubGlobal("fetch", (url: string) => {
      const q = new URL(url, "http://localhost").searchParams;
      const [limit, offset] = [Number(q.get("limit")), Number(q.get("offset"))];
      asked.push(`${limit}+${offset}`);
      const from = Math.max(0, offset - (offset ? 1 : 0)); // a result came meanwhile: the later answers begin a row earlier
      return Promise.resolve(new Response(JSON.stringify({ hosts: fleet.slice(from, from + Math.min(limit, 500)), total: fleet.length }), { status: 200 }));
    });
    expect((await api.firstHosts({ kind: "image", staleDays: 7 }, 50)).hosts).toHaveLength(50);
    const { hosts, total } = await api.firstHosts({ kind: "image", staleDays: 7 }, 1050);
    expect(asked).toEqual(["50+0", "500+0", "500+500", "50+1000"]);
    expect(total).toBe(1230);
    expect(hosts.map((h) => h.id)).toEqual(Array.from({ length: 1049 }, (_, i) => i + 1));
  });
  it("writes waivers as JSON, with only what the server knows", async () => {
    const sent: [string, RequestInit][] = [];
    vi.stubGlobal("fetch", (url: string, init: RequestInit) => {
      sent.push([url, init]);
      return Promise.resolve(new Response(JSON.stringify({ batch: "b", waivers: [] }), { status: 201 }));
    });
    await api.addWaivers([{ host: 3, profile: "kisa-2026", control: "U-01", revision: 15, reason: "<b>why</b>", expires: "2027-03-01" }]);
    await api.revokeWaiver(7, "fixed", true);
    expect(sent.map(([url, init]) => [init.method, url, new Headers(init.headers).get("Content-Type"), JSON.parse(String(init.body))])).toEqual([
      ["POST", "/api/v1/waivers", "application/json", { waivers: [{ host: 3, profile: "kisa-2026", control: "U-01", revision: 15, reason: "<b>why</b>", expires: "2027-03-01" }] }],
      ["POST", "/api/v1/waivers/7/revoke", "application/json", { reason: "fixed", wholeBatch: true }],
    ]);
  });
});
