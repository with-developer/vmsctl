import { describe, expect, it } from "vitest";
import { byFails, fixOrder, imagesOnly } from "./Fix";
import type { ControlSummary, ProfileList } from "../lib/types";

const c = (id: string, severity: string, fail: number): ControlSummary => ({ profile: "p", id, title: id, severity, counts: { FAIL: fail } });

describe("fixOrder", () => {
  it("puts severity times failing hosts first, then the hosts, then the ID as text (as the overview)", () => {
    const list = [c("U-10", "low", 5), c("U-2", "high", 2), c("U-3", "medium", 3), c("U-1", "medium", 3), c("U-9", "high", 1)];
    // medium on 3 hosts and high on 2 both weigh 6: more hosts first; then low on 5 (5), high on 1 (3)
    expect(list.sort(fixOrder).map((x) => x.id)).toEqual(["U-1", "U-3", "U-2", "U-10", "U-9"]);
  });
});

describe("byFails", () => {
  const checks = [{ id: "a" }, { id: "b" }, { id: "c" }, { id: "d" }];
  it("puts first the checks that fail on the most hosts, and apart those that fail on none", () => {
    const { failing, passing } = byFails(checks, { b: 1, c: 5, d: 1, other: 9 });
    expect(failing.map((c) => c.id)).toEqual(["c", "b", "d"]);
    expect(passing.map((c) => c.id)).toEqual(["a"]);
  });
  it("keeps every check in the first list when the server does not say", () => {
    expect(byFails(checks, undefined)).toEqual({ failing: checks, passing: [] });
  });
});

describe("imagesOnly", () => {
  const fleet = (hosts: number) => ({ hosts, failing: 0, counts: {}, score: null });
  // hosts counts the assets of either kind that scanned the profile; fleet only the hosts (the server's /api/v1/profiles)
  const list: ProfileList = {
    default: "kisa-2026",
    titles: {},
    profiles: [
      { id: "kisa-2026", hosts: 3, fleet: fleet(2) },
      { id: "essentials", hosts: 1 },
      { id: "stig-ubuntu2204", hosts: 2, fleet: fleet(0) },
    ],
  };
  it("is true for a profile that only images scanned", () => {
    expect(imagesOnly(list, "essentials")).toBe(true);
    expect(imagesOnly(list, "stig-ubuntu2204")).toBe(true);
  });
  it("is false for a profile that hosts scanned, with images or without", () => {
    expect(imagesOnly(list, "kisa-2026")).toBe(false);
  });
  it("is false when the profiles or the choice are not known", () => {
    expect(imagesOnly(null, "essentials")).toBe(false);
    expect(imagesOnly(list, "")).toBe(false);
    expect(imagesOnly(list, "x-gone")).toBe(false);
    expect(imagesOnly({ ...list, profiles: [{ id: "empty", hosts: 0 }] }, "empty")).toBe(false);
  });
});
