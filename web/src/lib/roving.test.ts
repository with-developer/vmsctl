import { describe, expect, it } from "vitest";
import { clampPlace, rovingMove } from "./roving";

describe("rovingMove", () => {
  const at = { row: 1, col: 1 };
  it.each([
    ["ArrowRight", { row: 1, col: 2 }],
    ["ArrowLeft", { row: 1, col: 0 }],
    ["ArrowDown", { row: 2, col: 1 }],
    ["ArrowUp", { row: 0, col: 1 }],
    ["Home", { row: 1, col: 0 }],
    ["End", { row: 1, col: 3 }],
  ])("moves a grid's focus by %s", (key, want) => {
    expect(rovingMove({ key }, at, 3, 4)).toEqual(want);
  });
  it("goes to the grid's corners with Ctrl+Home and Ctrl+End (Cmd on a Mac)", () => {
    expect(rovingMove({ key: "Home", ctrlKey: true }, at, 3, 4)).toEqual({ row: 0, col: 0 });
    expect(rovingMove({ key: "End", metaKey: true }, at, 3, 4)).toEqual({ row: 2, col: 3 });
  });
  it("stops at a grid's edges", () => {
    expect(rovingMove({ key: "ArrowRight" }, { row: 0, col: 3 }, 3, 4)).toEqual({ row: 0, col: 3 });
    expect(rovingMove({ key: "ArrowLeft" }, { row: 0, col: 0 }, 3, 4)).toEqual({ row: 0, col: 0 });
    expect(rovingMove({ key: "ArrowDown" }, { row: 2, col: 0 }, 3, 4)).toEqual({ row: 2, col: 0 });
    expect(rovingMove({ key: "ArrowUp" }, { row: 0, col: 0 }, 3, 4)).toEqual({ row: 0, col: 0 });
  });
  it("goes round a row of tabs, and leaves up and down to the page", () => {
    expect(rovingMove({ key: "ArrowRight" }, { row: 0, col: 1 }, 1, 2, { wrap: true })).toEqual({ row: 0, col: 0 });
    expect(rovingMove({ key: "ArrowLeft" }, { row: 0, col: 0 }, 1, 2, { wrap: true })).toEqual({ row: 0, col: 1 });
    expect(rovingMove({ key: "ArrowDown" }, { row: 0, col: 0 }, 1, 2, { wrap: true })).toBeNull();
    expect(rovingMove({ key: "ArrowUp" }, { row: 0, col: 0 }, 1, 2, { wrap: true })).toBeNull();
  });
  it("walks a list, a grid of one column, up and down, with Home and End to its ends", () => {
    expect(rovingMove({ key: "ArrowDown" }, { row: 1, col: 0 }, 3, 1)).toEqual({ row: 2, col: 0 });
    expect(rovingMove({ key: "Home" }, { row: 1, col: 0 }, 3, 1)).toEqual({ row: 0, col: 0 });
    expect(rovingMove({ key: "End" }, { row: 1, col: 0 }, 3, 1)).toEqual({ row: 2, col: 0 });
    expect(rovingMove({ key: "ArrowRight" }, { row: 1, col: 0 }, 3, 1)).toBeNull();
    expect(rovingMove({ key: "ArrowLeft" }, { row: 1, col: 0 }, 3, 1)).toBeNull();
  });
  it("leaves an arrow with a modifier to the browser: Alt+Left and Cmd+Left go back", () => {
    expect(rovingMove({ key: "ArrowLeft", altKey: true }, at, 3, 4)).toBeNull();
    expect(rovingMove({ key: "ArrowLeft", metaKey: true }, at, 3, 4)).toBeNull();
    expect(rovingMove({ key: "ArrowRight", ctrlKey: true }, at, 3, 4)).toBeNull();
    expect(rovingMove({ key: "ArrowDown", shiftKey: true }, at, 3, 4)).toBeNull();
    expect(rovingMove({ key: "ArrowRight", altKey: true }, { row: 0, col: 0 }, 1, 2, { wrap: true })).toBeNull();
  });
  it("leaves other keys, and an empty grid, alone", () => {
    expect(rovingMove({ key: "Enter" }, at, 3, 4)).toBeNull();
    expect(rovingMove({ key: "a" }, at, 3, 4)).toBeNull();
    expect(rovingMove({ key: "ArrowRight" }, at, 0, 4)).toBeNull();
  });
});

describe("clampPlace", () => {
  it("keeps a place inside a grid that got smaller", () => {
    expect(clampPlace({ row: 9, col: 9 }, 3, 4)).toEqual({ row: 2, col: 3 });
    expect(clampPlace({ row: 1, col: 1 }, 3, 4)).toEqual({ row: 1, col: 1 });
  });
});
