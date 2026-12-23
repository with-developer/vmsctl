import { describe, expect, it } from "vitest";
import { areaStarts, failingFirst, matrixColumns, tipPlace } from "./Matrix";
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
