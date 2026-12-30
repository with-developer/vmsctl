import { describe, expect, it } from "vitest";
import { imageTag, labelChoices, pageExists, shortDigest, gains, mostFailing, points, localized, ago, controlAddress, compareControls, ctitle, filterChoices, fleetUses, matrixAddress, parseMatrixView, hashParams, matchesControl, controlsAddress, hostsAddress, imagesAddress, isList, parseControlsView, parseHostsView, parseImagesView, parseRoute, percent, profileUse, score, shortDate, topThree, total } from "./format";

const t = (key: string, n?: number) => `${key}:${n ?? ""}`;

describe("score", () => {
  it("is PASS over the decided results, counting MANUAL and ERROR against it", () => {
    expect(score({ PASS: 3, FAIL: 1, MANUAL: 1, ERROR: 1, WAIVED: 9, NOT_APPLICABLE: 9 })).toBeCloseTo(0.5);
  });
  it("is null when nothing was decided", () => {
    expect(score({ NOT_APPLICABLE: 4 })).toBeNull();
    expect(percent(null)).toBe("–");
    expect(percent(0.876)).toBe("88%");
  });
  it("reads 100% only when everything passed", () => {
    expect([1, 0.99999, 0.995, 0.994, 0].map(percent)).toEqual(["100%", "99%", "99%", "99%", "0%"]);
  });
});

describe("topThree", () => {
  const o = (score: number | null, ...gains: (number | undefined)[]) => ({ score, topFailing: gains.map((gain) => ({ gain })) });
  it("is the pass rate with the first three fixed", () => {
    expect(topThree(o(0.54, 1.1, 1.1, 0.8, 9))).toBeCloseTo(0.57);
    expect(topThree(o(0.99, 5, 5, 5))).toBe(1);
  });
  it("is null where it says nothing: fewer than three, no gain known, or the same percent", () => {
    expect(topThree(o(0.54, 1.1, 1.1))).toBeNull();
    expect(topThree(o(0.54, 1.1, undefined, 0.8))).toBeNull();
    expect(topThree(o(null, 1, 1, 1))).toBeNull();
    expect(topThree(o(0.541, 0.01, 0.01, 0.01))).toBeNull();
  });
});

describe("fleetUses", () => {
  const fleet = (hosts: number) => ({ hosts, failing: 0, counts: {}, score: null });
  it("leaves out the profiles that only images have", () => {
    const profiles = [{ id: "a", hosts: 2, fleet: fleet(2) }, { id: "b", hosts: 1 }, { id: "c", hosts: 1, fleet: fleet(0) }];
    expect(fleetUses({ default: "a", titles: {}, hosts: 2, images: 2, profiles }).map((p) => p.id)).toEqual(["a"]);
    expect(fleetUses(null)).toEqual([]);
  });
});

describe("shortDate", () => {
  it("is the day in the language of the page", () => {
    expect(shortDate("2026-12-09T12:00:00Z", "en")).toBe("Dec 9");
    expect(shortDate("2026-12-09T12:00:00Z", "ko")).toBe("12월 9일");
  });
});

describe("profileUse", () => {
  it("counts the hosts as hosts and the images as images", () => {
    expect(profileUse({ hosts: 3, fleet: { hosts: 3 } }, t)).toBe("profile.hosts:3");
    expect(profileUse({ hosts: 3, fleet: { hosts: 2 } }, t)).toBe("profile.hosts:2, profile.images:1");
  });
  it("says images, not hosts, for a profile only images use", () => {
    expect(profileUse({ hosts: 1 }, t)).toBe("profile.images:1");
    expect(profileUse({ hosts: 2, fleet: undefined }, t)).toBe("profile.images:2");
  });
  it("never counts a negative number of images", () => {
    expect(profileUse({ hosts: 0 }, t)).toBe("profile.hosts:0");
    expect(profileUse({ hosts: 1, fleet: { hosts: 2 } }, t)).toBe("profile.hosts:2");
  });
});

describe("ago", () => {
  const now = Date.parse("2026-11-06T12:00:00Z");
  it("picks the unit", () => {
    expect(ago("2026-11-06T11:59:30Z", now, t)).toBe("ago.now:");
    expect(ago("2026-11-06T11:15:00Z", now, t)).toBe("ago.minutes:45");
    expect(ago("2026-11-06T07:00:00Z", now, t)).toBe("ago.hours:5");
    expect(ago("2026-11-01T12:00:00Z", now, t)).toBe("ago.days:5");
    expect(ago("", now, t)).toBe("–");
    expect(ago("nonsense", now, t)).toBe("–");
  });
});

describe("compareControls", () => {
  it("puts failures first, then severity, then the number in the ID", () => {
    const rows = [
      { status: "PASS", severity: "high", id: "U-02" },
      { status: "FAIL", severity: "low", id: "U-10" },
      { status: "FAIL", severity: "high", id: "U-09" },
      { status: "FAIL", severity: "high", id: "U-2" },
    ] as const;
    expect([...rows].sort(compareControls).map((r) => r.id)).toEqual(["U-2", "U-09", "U-10", "U-02"]);
  });
});

describe("ctitle", () => {
  it("uses the Korean title for Korean and falls back to English", () => {
    expect(ctitle({ title: "Password policy", titleKo: "비밀번호 정책" }, "ko")).toBe("비밀번호 정책");
    expect(ctitle({ title: "Password policy", titleKo: "비밀번호 정책" }, "en")).toBe("Password policy");
    expect(ctitle({ title: "Password policy" }, "ko")).toBe("Password policy");
  });
});

describe("parseRoute and total", () => {
  it("splits and decodes", () => {
    expect(parseRoute("#/hosts/3")).toEqual(["hosts", "3"]);
    expect(parseRoute("#/hosts?status=failing&q=a/b")).toEqual(["hosts"]);
    expect(parseRoute("#/")).toEqual([]);
    expect(parseRoute("")).toEqual([]);
    expect(parseRoute("#/a%20b")).toEqual(["a b"]);
    expect(total({ PASS: 2, FAIL: 3 })).toBe(5);
  });
  it("does not throw on a garbled escape", () => {
    expect(parseRoute("#/hosts/%E0%A4%A")).toEqual(["hosts", "%E0%A4%A"]);
    expect(parseRoute("#/%")).toEqual(["%"]);
  });
  it("reads the query of a route", () => {
    const p = hashParams("#/hosts?status=failing&label=env%3Dprod&q=web%2001");
    expect(p.get("status")).toBe("failing");
    expect(p.get("label")).toBe("env=prod");
    expect(p.get("q")).toBe("web 01");
    expect(hashParams("#/hosts").get("status")).toBeNull();
    expect(hashParams("").toString()).toBe("");
  });
});

describe("the address of the host list", () => {
  it("leaves the defaults out and round-trips the filters", () => {
    expect(hostsAddress({ q: "", filter: "", sort: "name", label: "" })).toBe("#/hosts");
    const v = { q: "web 01+a", filter: "failing" as const, sort: "score" as const, label: "env=prod" };
    const a = hostsAddress(v);
    expect(a).toBe("#/hosts?q=web+01%2Ba&status=failing&sort=score&label=env%3Dprod");
    expect(parseHostsView(a)).toEqual(v);
  });
  it("takes an unknown status or sort as the default", () => {
    expect(parseHostsView("#/hosts?status=bogus&sort=nope")).toEqual({ q: "", filter: "", sort: "name", label: "" });
    expect(parseHostsView("#/hosts")).toEqual({ q: "", filter: "", sort: "name", label: "" });
  });
  it("tells the list from a host page", () => {
    expect(isList("#/hosts", "hosts")).toBe(true);
    expect(isList("#/hosts?status=stale", "hosts")).toBe(true);
    expect(isList("#/hosts/3", "hosts")).toBe(false);
    expect(isList("#/hosts/abc", "hosts")).toBe(false);
    expect(isList("#/images", "hosts")).toBe(false);
  });
});

describe("the address of the control list", () => {
  it("leaves the defaults out and round-trips the filters", () => {
    const none = { q: "", status: "" as const, sort: "failing" as const, severity: "", area: "" };
    expect(controlsAddress(none)).toBe("#/controls");
    const all = { q: "ssh 22", status: "failing" as const, sort: "id" as const, severity: "high", area: "files" };
    expect(controlsAddress(all)).toBe("#/controls?q=ssh+22&status=failing&sort=id&severity=high&area=files");
    expect(parseControlsView(controlsAddress(all))).toEqual(all);
    expect(parseControlsView("#/controls?status=bogus&sort=nope&severity=critical&area=network")).toEqual(none);
    expect(parseControlsView("#/controls?status=error").status).toBe("error");
  });
  it("tells the list from a control page", () => {
    expect(isList("#/controls?q=a", "controls")).toBe(true);
    expect(isList("#/controls/kisa-2026/U-01", "controls")).toBe(false);
  });
});

describe("the address of the image list", () => {
  it("leaves the default out and round-trips the search", () => {
    expect(imagesAddress({ q: "" })).toBe("#/images");
    expect(imagesAddress({ q: "ghcr.io/acme app" })).toBe("#/images?q=ghcr.io%2Facme+app");
    expect(parseImagesView("#/images?q=ghcr.io%2Facme+app")).toEqual({ q: "ghcr.io/acme app" });
    expect(parseImagesView("#/images")).toEqual({ q: "" });
  });
  it("tells the list from an image page", () => {
    expect(isList("#/images?q=a", "images")).toBe(true);
    expect(isList("#/images/4", "images")).toBe(false);
  });
});

describe("localized", () => {
  it("takes the Korean text only on a Korean page, and only when there is one", () => {
    expect(localized("ko", "fix it", "고치세요")).toBe("고치세요");
    expect(localized("ko", "fix it", "")).toBe("fix it");
    expect(localized("ko", "fix it")).toBe("fix it");
    expect(localized("en", "fix it", "고치세요")).toBe("fix it");
  });
});

describe("filtering a list of controls", () => {
  const u24 = { id: "U-24", title: "Users' startup files", titleKo: "사용자 시작 파일", severity: "high", area: "files" };
  it.each([
    [{ q: "", severity: "", area: "" }, true],
    [{ q: "u-2", severity: "high", area: "files" }, true],
    [{ q: "startup", severity: "", area: "" }, true],
    [{ q: "시작", severity: "", area: "" }, true],
    [{ q: "ssh", severity: "", area: "" }, false],
    [{ q: "", severity: "low", area: "" }, false],
    [{ q: "", severity: "", area: "logs" }, false],
  ])("%o matches: %s", (f, want) => {
    expect(matchesControl(u24, f)).toBe(want);
  });
  it("offers the severities and areas the controls have, in their order", () => {
    expect(filterChoices([{ severity: "low", area: "logs" }, u24, { severity: "high" }])).toEqual({ severities: ["high", "low"], areas: ["files", "logs"] });
  });
});

describe("the address of the matrix", () => {
  it("keeps the column filters, and drops unknown ones", () => {
    expect(matrixAddress({ severity: "", area: "" })).toBe("#/matrix");
    expect(matrixAddress({ severity: "high", area: "logs" })).toBe("#/matrix?severity=high&area=logs");
    expect(parseMatrixView("#/matrix?severity=high&area=logs")).toEqual({ severity: "high", area: "logs" });
    expect(parseMatrixView("#/matrix?severity=critical&area=network")).toEqual({ severity: "", area: "" });
  });
});

describe("controlAddress", () => {
  it("reads back as the profile and the ID, whatever a pack put in them", () => {
    for (const [profile, id] of [["kisa-2026", "U-01"], ["x-acme", "A/1?b#c d"]]) {
      expect(parseRoute(controlAddress(profile, id))).toEqual(["controls", profile, id]);
    }
  });
});

describe("the numbers and the order of the controls", () => {
  const c = (id: string, counts: Record<string, number>, severity = "high") => ({ id, severity, counts });
  it("puts errors before what passes, however few", () => {
    const list = [c("U-01", { PASS: 12 }), c("U-02", { MANUAL: 12 }), c("U-03", { ERROR: 1, PASS: 11 }), c("U-10", { FAIL: 1 }), c("U-9", { FAIL: 1 }), c("U-05", { FAIL: 1, ERROR: 1 }), c("U-04", { FAIL: 7 }, "low")];
    expect(list.sort(mostFailing).map((x) => x.id)).toEqual(["U-04", "U-05", "U-9", "U-10", "U-03", "U-02", "U-01"]);
  });
  it("counts a gain over the decided results, as the server does", () => {
    const all = [c("a", { FAIL: 2, PASS: 1, WAIVED: 5 }), c("b", { ERROR: 1, MANUAL: 1, PASS: 5, NOT_APPLICABLE: 9 })];
    expect(gains(all)(all[0])).toBe(20);
    expect(gains(all)(all[1])).toBe(0);
    expect(gains([])(all[0])).toBe(0);
    expect([12.34, 0.04, 0.004].map(points)).toEqual(["12.3", "0.04", "<0.01"]);
  });
});

describe("pageExists", () => {
  it("knows the pages, and that a host and an image have a number", () => {
    for (const hash of ["", "#/", "#/overview", "#/hosts", "#/hosts?q=web", "#/hosts/12", "#/images/3?tab=history", "#/controls/kisa-2026/U-01", "#/fix/kisa-2026/U-01", "#/matrix", "#/waivers?state=ended"]) expect([hash, pageExists(hash)]).toEqual([hash, true]);
    for (const hash of ["#/host", "#/hosts/web-01", "#/hosts/0", "#/hosts/-1", "#/hosts/1.5", "#/images/x", "#/constructor"]) expect([hash, pageExists(hash)]).toEqual([hash, false]);
  });
});

describe("the labels to filter by", () => {
  it("are in their order, with the one filtered by though no host has it now", () => {
    const uses = [{ label: "env=prod", hosts: 9 }, { label: "rack=10", hosts: 2 }, { label: "rack=2", hosts: 1 }];
    expect(labelChoices(uses, "")).toEqual(["env=prod", "rack=2", "rack=10"]);
    expect(labelChoices(uses, "env=prod")).toEqual(["env=prod", "rack=2", "rack=10"]);
    expect(labelChoices([], "env=old")).toEqual(["env=old"]);
  });
});

describe("what is said of an image beside its name", () => {
  it("is its tag alone, and an ID as the container tools shorten it", () => {
    expect(imageTag("ghcr.io/acme/api", "ghcr.io/acme/api:1.4")).toBe("1.4");
    expect(imageTag("localhost:5000/api", "localhost:5000/api:dev")).toBe("dev");
    expect(imageTag("api", "other:1")).toBe("other:1");
    expect(imageTag("api")).toBe("");
    expect(shortDigest("sha256:0123456789abcdef0123")).toBe("0123456789ab");
  });
});
