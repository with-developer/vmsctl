import { describe, expect, it } from "vitest";
import { actorName, dayProblem, daysLeft, waiverGroups, newWaivers, parseWaiversView, reasonProblem, replacement, waivableHosts, waiversAddress, writeFailure } from "./serverWaiver";
import { ApiError } from "./api";
import type { ControlHost, Waiver } from "./types";
import type { Translate } from "./i18n";

const host = (hostId: number, name: string, status: string, waivable?: ControlHost["waivable"]): ControlHost => ({ hostId, host: name, status, stale: false, scanId: hostId * 10, waivable }) as ControlHost;

describe("what is typed for a waiver", () => {
  it("needs a reason of at most 500 characters, counted as the server counts them", () => {
    expect(reasonProblem("")).toBe("reason");
    expect(reasonProblem(" \n\t ")).toBe("reason");
    expect(reasonProblem("Accepted (SEC-1)")).toBeNull();
    expect(reasonProblem("가".repeat(500))).toBeNull();
    expect(reasonProblem("😀".repeat(500))).toBeNull(); // 1000 UTF-16 units, 500 characters
    expect(reasonProblem("가".repeat(501))).toBe("long");
  });
  it("needs a real day from today to 366 days from now", () => {
    expect(dayProblem("", "2026-12-23")).toBe("expires");
    expect(dayProblem("2027-02-30", "2026-12-23")).toBe("expires");
    expect(dayProblem("2026-12-22", "2026-12-23")).toBe("past");
    expect(dayProblem("2026-12-23", "2026-12-23")).toBeNull();
    expect(dayProblem("2027-12-24", "2026-12-23")).toBeNull();
    expect(dayProblem("2027-12-25", "2026-12-23")).toBe("far");
  });
});

describe("the waivers to ask for", () => {
  it("offers the hosts the server says can be waived, those that fail first", () => {
    const hosts = [
      host(1, "web-02", "MANUAL", { revision: 15 }),
      host(2, "web-03", "FAIL", { revision: 15 }),
      host(3, "db-01", "FAIL", { revision: 14 }),
      host(4, "db-02", "FAIL"), // a check is ERROR, or the result does not say which profile it used
      host(5, "db-03", "ERROR"),
      host(6, "db-04", "PASS"),
      host(7, "db-05", "WAIVED", { revision: 15 }), // waived already: replaced on the Waivers page
    ];
    expect(waivableHosts(hosts).map((h) => h.host)).toEqual(["db-01", "web-03", "web-02"]);
  });
  it("sends each host's own revision, and a pack's digest, as they were shown", () => {
    const hosts = [host(3, "db-01", "FAIL", { revision: 14 }), host(2, "web-03", "FAIL", { revision: 15, digest: "sha256:ab" }), host(4, "db-02", "FAIL")];
    expect(newWaivers("acme", "A-1", hosts, "why", "2027-03-01")).toEqual([
      { host: 3, profile: "acme", control: "A-1", revision: 14, reason: "why", expires: "2027-03-01" },
      { host: 2, profile: "acme", control: "A-1", revision: 15, digest: "sha256:ab", reason: "why", expires: "2027-03-01" },
    ]);
  });
  it("replaces a waiver for the revision that was shown, not the one it was written for", () => {
    const w = { id: 7, revision: 14, waivable: { revision: 15 } } as Waiver;
    expect(replacement(w, "why", "2027-03-01")).toEqual([{ replaces: 7, revision: 15, reason: "why", expires: "2027-03-01" }]);
    expect(replacement({ id: 7 }, "why", "2027-03-01")).toEqual([]);
  });
});

describe("a write that failed", () => {
  it("says that nothing was saved only when the server itself refused", () => {
    expect(writeFailure(new ApiError(409, ""))).toBe("stale");
    expect(writeFailure(new ApiError(404, ""))).toBe("stale");
    for (const status of [400, 403, 413, 429]) expect(writeFailure(new ApiError(status, ""))).toBe("refused");
    // no answer, the server's own trouble, a proxy that gave up waiting, an answer that is not the server's
    for (const e of [new ApiError(0, ""), new ApiError(500, ""), new ApiError(504, "Gateway Time-out"), new TypeError("null")]) expect(writeFailure(e)).toBe("unknown");
  });
});

describe("the Waivers page", () => {
  it("keeps its filters in the address", () => {
    for (const v of [
      { tab: "active", batch: "", host: 0 },
      { tab: "ended", batch: "", host: 3 },
      { tab: "stale", batch: "b&=1", host: 0 },
    ] as const)
      expect(parseWaiversView(waiversAddress(v))).toEqual(v);
    expect(waiversAddress({ tab: "active" })).toBe("#/waivers");
  });
  it("takes what it does not know for the default", () => {
    expect(parseWaiversView("#/waivers?state=toString&host=-1")).toEqual({ tab: "active", batch: "", host: 0 });
    expect(parseWaiversView("#/waivers?state=__proto__&host=1e9")).toEqual({ tab: "active", batch: "", host: 0 });
  });
  it("names who acted: the token, or the command line", () => {
    const t = ((key: string) => key) as unknown as Translate;
    expect(actorName({ kind: "token", id: 4, name: "kim" }, t)).toBe("kim");
    expect(actorName({ kind: "token", id: 4 }, t)).toBe("#4");
    expect(actorName({ kind: "cli" }, t)).toBe("swaiver.by.cli");
    expect(actorName({ kind: "server" }, t)).toBe("swaiver.by.server");
  });
});

describe("waivers that are one decision", () => {
  const waiver = (id: number, change: Partial<Waiver> = {}): Waiver =>
    ({ id, batch: "b1", batchSize: 3, profile: "kisa-2026", control: "U-01", reason: "legacy", expires: "2027-01-31", state: "active", asset: { id, name: `web-0${id}`, kind: "host" }, ...change }) as Waiver;
  const ids = (list: Waiver[]) => waiverGroups(list).map((g) => g.waivers.map((w) => w.id));

  it("are shown together, in the order of the list", () => {
    expect(ids([])).toEqual([]);
    expect(ids([waiver(1), waiver(9, { batch: "b2" }), waiver(2), waiver(3)])).toEqual([[1, 2, 3], [9]]);
  });
  it("are apart where the control, the state, or how they ended differ", () => {
    expect(ids([waiver(1), waiver(2, { control: "U-02" }), waiver(3, { state: "stale" })])).toEqual([[1], [2], [3]]);
    const revoked = { state: "revoked", revokedAt: "2026-12-01T00:00:00Z" } as const;
    expect(ids([waiver(1, { ...revoked, revokeReason: "fixed" }), waiver(2, { ...revoked, revokeReason: "fixed" }), waiver(3, { ...revoked, revokeReason: "moved" })])).toEqual([[1, 2], [3]]);
  });
  it("say how many days they have left", () => {
    expect(daysLeft("2026-12-23", "2026-12-23")).toBe(0);
    expect(daysLeft("2027-01-01", "2026-12-23")).toBe(9);
    expect(daysLeft("2026-12-20", "2026-12-23")).toBe(-3);
  });
});
