import { describe, expect, it } from "vitest";
import { segments } from "./charts";

describe("segments", () => {
  const x = (i: number) => i * 10;
  const y = (v: number) => 100 - v * 100;
  it("draws one line over points that all have a value", () => {
    expect(segments([0.5, 0.6, 0.7], x, y)).toEqual(["M0.0 50.0L10.0 40.0L20.0 30.0"]);
  });
  it("breaks the line at a day with nothing decided, instead of dropping to zero", () => {
    const got = segments([null, 0.5, 0.6, null, 0.8], x, y);
    expect(got).toEqual(["M10.0 50.0L20.0 40.0", "M40.0 20.0"]);
  });
  it("is empty when nothing was decided", () => {
    expect(segments([null, null], x, y)).toEqual([]);
    expect(segments([], x, y)).toEqual([]);
  });
});

import { yAxis } from "./charts";

describe("yAxis", () => {
  it("is 0-100 % when there is no data", () => {
    expect(yAxis([null, null])).toEqual({ lo: 0, hi: 1, step: 0.25 });
  });
  it("follows the data on round ticks, with room", () => {
    const a = yAxis([0.52, 0.55, 0.54]);
    expect(a.step).toBe(0.05);
    expect(a.lo).toBeCloseTo(0.45);
    expect(a.hi).toBeCloseTo(0.6);
  });
  it("ticks are whole steps, at least three steps tall, inside 0-100 %", () => {
    for (const data of [[0.5, 0.5], [0.99, 1], [0, 0.01], [0.3], [0.1, 0.9], [0.47, 0.63]]) {
      const { lo, hi, step } = yAxis(data);
      const steps = (hi - lo) / step;
      expect(Math.abs(steps - Math.round(steps))).toBeLessThan(1e-9);
      expect(Math.round(steps)).toBeGreaterThanOrEqual(3);
      expect(lo).toBeGreaterThanOrEqual(0);
      expect(hi).toBeLessThanOrEqual(1 + 1e-9);
      for (const v of data) {
        expect(v).toBeGreaterThanOrEqual(lo - 1e-9);
        expect(v).toBeLessThanOrEqual(hi + 1e-9);
      }
    }
  });
});

import { trendSummary } from "./charts";
import { translate } from "../lib/i18n";

describe("trendSummary", () => {
  const date = (iso: string) => iso.slice(5, 10);
  const en = (key: string, vars?: number | Record<string, string | number>) => translate("en", key, vars);
  const ko = (key: string, vars?: number | Record<string, string | number>) => translate("ko", key, vars);
  const p = (at: string, score: number | null) => ({ at, score, detail: "" });
  it("says the period, and the first and the last value in it", () => {
    const pts = [p("2026-12-01", 0.5), p("2026-12-02", 0.6), p("2026-12-03", 0.75)];
    expect(trendSummary(pts, "Pass rate", date, en)).toBe("Pass rate, 12-01 to 12-03: 50% at the start, 75% at the end");
    expect(trendSummary(pts, "통과율", date, ko)).toBe("통과율, 12-01부터 12-03까지: 처음 50%, 마지막 75%");
  });
  it("takes the first and the last day that has a value, over the whole period", () => {
    const pts = [p("2026-12-01", null), p("2026-12-02", 0.6), p("2026-12-03", 0.7), p("2026-12-04", null)];
    expect(trendSummary(pts, "Pass rate", date, en)).toBe("Pass rate, 12-01 to 12-04: 60% at the start, 70% at the end");
  });
  it("is the label alone when nothing was decided", () => {
    expect(trendSummary([p("2026-12-01", null)], "Pass rate", date, en)).toBe("Pass rate");
    expect(trendSummary([], "Pass rate", date, en)).toBe("Pass rate");
  });
});
