import { describe, expect, it } from "vitest";
import { addMonths, calendarMove, clampDay, monthDays, parseDay } from "./calendar";

describe("the calendar", () => {
  it("has whole weeks from Sunday", () => {
    const weeks = monthDays("2027-01");
    expect(weeks[0]).toEqual(["2026-12-27", "2026-12-28", "2026-12-29", "2026-12-30", "2026-12-31", "2027-01-01", "2027-01-02"]);
    expect(weeks.at(-1)?.at(-1)).toBe("2027-02-06");
    expect(monthDays("2026-02")).toHaveLength(4); // begins on a Sunday, ends on a Saturday
  });
  it("keeps the day of the month, or takes the last", () => {
    expect(addMonths("2026-12-31", 2)).toBe("2027-02-28");
    expect(addMonths("2027-01-15", -1)).toBe("2026-12-15");
    expect(addMonths("2028-01-31", 1)).toBe("2028-02-29");
  });
});

describe("parseDay", () => {
  it.each(["2027-03-31", "2027-3-31", " 2027.3.31. ", "2027. 3. 31.", "2027/03/31", "2027 3 31", "20270331", "2027년 3월 31일", "２０２７-０３-３１"])("reads %s", (typed) => {
    expect(parseDay(typed)).toBe("2027-03-31");
  });
  it.each(["", "2027", "2027-03", "2027-03-", "2027-02-29", "2027-13-01", "2027-00-10", "27-03-31", "31/03/2027", "3/31/2027", "2027-03-311", "2027033", "tomorrow"])("does not take %j for a day", (typed) => {
    expect(parseDay(typed)).toBeNull();
  });
});

describe("clampDay", () => {
  it("keeps a day from min to max", () => {
    expect(clampDay("2027-01-01", "2026-12-31", "2027-12-31")).toBe("2027-01-01");
    expect(clampDay("2026-01-01", "2026-12-31", "2027-12-31")).toBe("2026-12-31");
    expect(clampDay("2028-01-01", "2026-12-31", "2027-12-31")).toBe("2027-12-31");
  });
  it("stays at the end of the year 9999", () => {
    const after = calendarMove({ key: "ArrowRight" }, "9999-12-31")!;
    expect(clampDay(after, "2026-12-31", "9999-12-31")).toBe("9999-12-31");
    expect(monthDays("9999-12").flat()).toContain("9999-12-31");
  });
});

describe("calendarMove", () => {
  const from = (key: string, more = {}) => calendarMove({ key, ...more }, "2026-12-31"); // a Thursday
  it("moves by days, weeks, months and years", () => {
    expect([from("ArrowLeft"), from("ArrowRight"), from("ArrowUp"), from("ArrowDown")]).toEqual(["2026-12-30", "2027-01-01", "2026-12-24", "2027-01-07"]);
    expect([from("Home"), from("End")]).toEqual(["2026-12-27", "2027-01-02"]);
    expect([from("PageUp"), from("PageDown")]).toEqual(["2026-11-30", "2027-01-31"]);
    expect([from("PageUp", { shiftKey: true }), from("PageDown", { shiftKey: true })]).toEqual(["2025-12-31", "2027-12-31"]);
  });
  it("leaves the other keys to the browser", () => {
    expect([from("Tab"), from("a"), from("ArrowLeft", { altKey: true }), from("ArrowLeft", { metaKey: true }), from("ArrowLeft", { shiftKey: true })]).toEqual([null, null, null, null, null]);
  });
});
