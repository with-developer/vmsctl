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
});
