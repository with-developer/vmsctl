import { describe, expect, it } from "vitest";
import type { ControlRow, Diff, Status } from "../lib/types";
import { firstShown } from "../lib/format";
import { type Filters, passes, revealing, statusBefore } from "./HostControls";

const control = (id: string, status: Status, more: Partial<ControlRow> = {}): ControlRow => ({ profile: "kisa-2026", id, title: `Title of ${id}`, severity: "high", area: "accounts", status, ...more });
const filters = (more: Partial<Filters> = {}): Filters => ({ q: "", area: "", shown: new Set<Status>(["FAIL"]), ...more });

describe("the statuses shown at first", () => {
  it("are those that need something", () => {
    expect([...firstShown([control("U-01", "FAIL"), control("U-02", "PASS")])]).toEqual(["FAIL", "ERROR", "MANUAL", "WAIVED"]);
  });
  it("are also what a host has when nothing needs anything, so that the list is not empty", () => {
    expect(firstShown([control("U-01", "PASS"), control("U-02", "NOT_APPLICABLE")]).has("PASS")).toBe(true);
    expect(firstShown([control("U-02", "NOT_APPLICABLE")]).has("NOT_APPLICABLE")).toBe(true);
    expect(firstShown([]).has("PASS")).toBe(false);
  });
});

describe("the filters", () => {
  it("let a control through by status, area and text", () => {
    const c = control("U-20", "FAIL");
    expect(passes(c, filters())).toBe(true);
    expect(passes(c, filters({ q: "u-20" }))).toBe(true);
    expect(passes(c, filters({ q: "u-21" }))).toBe(false);
    expect(passes(c, filters({ area: "files" }))).toBe(false);
    expect(passes(control("U-20", "PASS"), filters())).toBe(false);
  });
  it("change as little as shows a control that a link names", () => {
    // hidden by its status only: the search and the area stay
    const passed = revealing(control("U-20", "PASS"), filters({ q: "u-20", area: "accounts" }));
    expect(passed).toEqual({ q: "u-20", area: "accounts", shown: new Set(["FAIL", "PASS"]) });
    // hidden by the search too
    expect(revealing(control("U-20", "FAIL"), filters({ q: "ssh" }))).toEqual(filters());
    for (const f of [filters({ q: "ssh" }), filters({ area: "files" }), filters({ shown: new Set() })]) expect(passes(control("U-20", "FAIL"), revealing(control("U-20", "FAIL"), f))).toBe(true);
  });
});

describe("the status in the scan before", () => {
  const change = (id: string, old: Status | "", now: Status) => ({ profile: "kisa-2026", id, title: "", severity: "high", old, new: now, checks: [] });
  const diff = (more: Partial<Diff>): Diff => ({ regressed: [], fixed: [], changed: [], added: [], removed: [], unchanged: 0, notes: [], ...more }) as Diff;
  it("is the old one of a change, else the same as now", () => {
    expect(statusBefore(control("U-20", "FAIL"), diff({ regressed: [change("U-20", "PASS", "FAIL")] }))).toEqual({ status: "PASS", checksChanged: false });
    expect(statusBefore(control("U-21", "FAIL"), diff({ regressed: [change("U-20", "PASS", "FAIL")] }))).toEqual({ status: "FAIL", checksChanged: false });
  });
  it("says that only the checks changed", () => {
    expect(statusBefore(control("U-02", "FAIL"), diff({ regressed: [change("U-02", "FAIL", "FAIL")] }))).toEqual({ status: "FAIL", checksChanged: true });
  });
  it("is of what the host reported, under a waiver of the server too", () => {
    expect(statusBefore(control("U-02", "WAIVED", { hostStatus: "FAIL" }), diff({}))).toEqual({ status: "FAIL", checksChanged: false });
  });
  it("is none for a control that was not checked then", () => {
    expect(statusBefore(control("U-02", "FAIL"), diff({ added: [change("U-02", "", "FAIL")] })).status).toBe("");
  });
});
