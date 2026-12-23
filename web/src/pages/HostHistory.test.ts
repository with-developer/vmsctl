import { describe, expect, it } from "vitest";
import { ofProfiles } from "./HostHistory";
import type { ControlChange, Diff } from "../lib/types";

describe("ofProfiles", () => {
  it("keeps the changes of the profiles the page shows, in every list", () => {
    const change = (profile: string, id: string): ControlChange => ({ profile, id, title: id, severity: "high", old: "PASS", new: "FAIL", checks: [] });
    const d: Diff = {
      old: { file: "a", scanned: "" }, new: { file: "b", scanned: "" }, notes: ["n"],
      regressed: [change("kisa-2026", "U-01"), change("stig-ubuntu2204", "V-1")], fixed: [change("stig-ubuntu2204", "V-2")],
      changed: [], added: [change("kisa-2026", "U-02")], removed: [change("essentials", "ES-01")], unchanged: 7,
    };
    const mine = ofProfiles(d, [{ profile: "kisa-2026" }], 67);
    expect([mine.regressed, mine.fixed, mine.added, mine.removed].map((l) => l.map((c) => c.id))).toEqual([["U-01"], [], ["U-02"], []]);
    expect(mine.notes).toEqual(["n"]);
    // the 7 are of every profile: of the 67 controls here one got worse and one was added
    expect(mine.unchanged).toBe(65);
  });
});
