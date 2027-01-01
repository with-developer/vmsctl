import { describe, expect, it } from "vitest";
import { areaStarts, failingFirst, matrixColumns, printBlocks, tipPlace } from "./Matrix";
import type { MatrixControl, MatrixHost } from "../lib/types";

const control = (id: string, severity: string, area: string): MatrixControl => ({ profile: "kisa-2026", id, title: id, severity, area });
const controls = [control("U-01", "high", "accounts"), control("U-20", "high", "files"), control("U-66", "medium", "logs"), control("U-67", "low", "logs")];
const host = (id: number, statuses: string): MatrixHost => ({ id, name: `h${id}`, stale: false, statuses });

describe("matrixColumns", () => {
  it("keeps each column's place in the matrix, where a host's status is", () => {
    const cols = matrixColumns(controls, "", "logs");
    expect(cols.map(({ c, i }) => [c.id, i])).toEqual([["U-66", 2], ["U-67", 3]]);
    expect(cols.map(({ i }) => "PFMP"[i])).toEqual(["M", "P"]);
  });
  it("filters by severity and area together", () => {
    expect(matrixColumns(controls, "high", "files").map(({ c }) => c.id)).toEqual(["U-20"]);
    expect(matrixColumns(controls, "low", "accounts")).toEqual([]);
  });
});

describe("failingFirst", () => {
  it("puts first the hosts that fail most of the columns shown, keeping the matrix's order otherwise", () => {
    const hosts = [host(1, "FFPP"), host(2, "PPFF"), host(3, "PPFP"), host(4, "FPPP")];
    expect(failingFirst(hosts, matrixColumns(controls, "", "logs")).map((h) => h.id)).toEqual([2, 3, 1, 4]);
  });
});

describe("areaStarts", () => {
  it("says where each area begins and how far it goes", () => {
    expect([...areaStarts(matrixColumns(controls, "", ""))]).toEqual([[0, { area: "accounts", length: 1 }], [1, { area: "files", length: 1 }], [2, { area: "logs", length: 2 }]]);
  });
  it("says nothing of one area, or of controls without any", () => {
    expect(areaStarts(matrixColumns(controls, "", "logs")).size).toBe(0);
    expect(areaStarts([{ c: { ...controls[0], area: undefined } }, { c: { ...controls[1], area: undefined } }]).size).toBe(0);
  });
});

describe("printBlocks", () => {
  it("has every column once, in order, in blocks that are about as wide", () => {
    for (const [n, widths] of [[0, []], [1, [1]], [40, [40]], [41, [21, 20]], [67, [34, 33]], [76, [38, 38]], [400, Array(10).fill(40)]] as [number, number[]][]) {
      const columns = Array.from({ length: n }, (_, i) => ({ c: control(`C-${i}`, "high", "files") }));
      const blocks = printBlocks(columns);
      expect(blocks.flat()).toEqual(columns);
      expect(blocks.map((b) => b.length)).toEqual(widths);
    }
  });
  it("ends a block where an area does when that is near and there is room", () => {
    const widths = (...areas: number[]) => printBlocks(areas.flatMap((n, a) => Array.from({ length: n }, () => ({ c: control("C", "high", `area ${a}`) })))).map((b) => b.length);
    expect(widths(13, 20, 30, 4)).toEqual([33, 34]); // the KISA guide: 34 and 33 would leave the first of 30 services with the files
    expect(widths(36, 31)).toEqual([36, 31]);
    expect(widths(37, 30)).toEqual([34, 33]); // too far
    expect(widths(38, 42)).toEqual([40, 40]); // 42 are too many for a sheet
    expect(widths(39, 40, 39)).toEqual([39, 40, 39]);
  });
});

describe("tipPlace", () => {
  const tip = { width: 300, height: 40 };
  const cell = (left: number, top: number) => ({ left, top, width: 14, height: 20 });
  it("is over the middle of the cell, and keeps inside the window", () => {
    expect(tipPlace(cell(500, 300), tip, 1440)).toEqual({ left: 357, top: 252 });
    expect(tipPlace(cell(1420, 300), tip, 1440).left).toBe(1132);
    expect(tipPlace(cell(2, 300), tip, 1440).left).toBe(8);
  });
  it("goes under a cell at the top of the window", () => {
    expect(tipPlace(cell(500, 20), tip, 1440).top).toBe(48);
  });
});
