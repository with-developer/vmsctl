import { describe, expect, it } from "vitest";
import { failingFirst, matrixColumns } from "./Matrix";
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
