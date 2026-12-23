import { describe, expect, it } from "vitest";
import { byFails, hostOrder } from "../components/control";
import { fixOrder } from "./Fix";
import type { ControlHost, ControlSummary, Status } from "../lib/types";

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
  it("keeps every check in the first list when the counts name none: something fails, and none of them may be hidden", () => {
    expect(byFails(checks, {})).toEqual({ failing: checks, passing: [] });
    expect(byFails(checks, { other: 3 })).toEqual({ failing: checks, passing: [] });
  });
});

describe("hostOrder", () => {
  it("puts the worst status first, and of those that fail the longest failing", () => {
    const host = (name: string, status: Status, failingSince?: string): ControlHost => ({ hostId: 1, host: name, status, stale: false, scanId: 1, failingSince });
    const list = [host("a", "PASS"), host("b", "FAIL", "2026-12-10T00:00:00Z"), host("e", "FAIL"), host("d", "FAIL", "2026-12-01T00:00:00Z"), host("c", "FAIL", "2026-12-10T00:00:00Z"), host("z", "ERROR")];
    expect(list.sort(hostOrder).map((h) => h.host)).toEqual(["d", "b", "c", "e", "z", "a"]);
  });
});
