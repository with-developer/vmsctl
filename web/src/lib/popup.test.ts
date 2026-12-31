import { describe, expect, it } from "vitest";
import { keystrokes, popupPlace, seen, typeahead } from "./popup";

describe("popupPlace", () => {
  const view = { width: 400, height: 600 };
  it("goes under the control", () => {
    expect(popupPlace({ left: 20, top: 100, width: 80, height: 32 }, { width: 160, height: 200 }, view)).toEqual({ left: 20, top: 136, height: 200 });
  });
  it("goes over it where only there is room", () => {
    expect(popupPlace({ left: 20, top: 500, width: 80, height: 32 }, { width: 160, height: 200 }, view)).toEqual({ left: 20, top: 296, height: 200 });
  });
  it("is cut to the larger side when neither has room", () => {
    expect(popupPlace({ left: 20, top: 200, width: 80, height: 32 }, { width: 160, height: 900 }, view)).toEqual({ left: 20, top: 236, height: 356 });
  });
  it("stays inside the sides of the window", () => {
    expect(popupPlace({ left: 350, top: 100, width: 40, height: 32 }, { width: 160, height: 90 }, view).left).toBe(232);
    expect(popupPlace({ left: -30, top: 100, width: 40, height: 32 }, { width: 160, height: 90 }, view).left).toBe(8);
  });
});

describe("typeahead", () => {
  const names = ["All", "env=prod", "env=staging", "role=api", "Role=db"];
  it("goes on to the next with the same letter, and round", () => {
    expect(typeahead(names, 0, "e")).toBe(1);
    expect(typeahead(names, 1, "ee")).toBe(2);
    expect(typeahead(names, 2, "eee")).toBe(1);
  });
  it("stays on the one that a longer word still fits", () => {
    expect(typeahead(names, 3, "ro")).toBe(3);
    expect(typeahead(names, 3, "role=d")).toBe(4);
  });
  it("finds none", () => {
    expect(typeahead(names, 0, "x")).toBe(-1);
    expect(typeahead(names, 0, "")).toBe(-1);
    expect(typeahead([], 0, "a")).toBe(-1);
  });
  it("finds a Korean name by its letters, one key each", () => {
    const areas = ["전체", "계정 관리", "파일·디렉터리 관리", "서비스 관리", "패치 관리", "로그 관리"];
    expect(typeahead(areas, 0, "ㅅ")).toBe(3);
    expect(typeahead(areas, 0, "ㅍㅐ")).toBe(4);
    expect(typeahead(areas, 0, "ㅍㅏㅇ")).toBe(2);
    expect(typeahead(areas, 0, "ㅍㅍ")).toBe(2); // the same letter again: the next of them
    expect(typeahead(areas, 2, "ㅍㅍ")).toBe(4);
    expect(typeahead(areas, 0, "서비")).toBe(3);
    expect(typeahead(areas.map((a) => a.normalize("NFD")), 0, "ㄹㅗ")).toBe(5);
  });
});

describe("keystrokes", () => {
  it("takes syllables apart as they are typed", () => {
    expect(keystrokes("Web 값")).toBe("web ㄱㅏㅂㅅ");
    expect(keystrokes("의과")).toBe("ㅇㅡㅣㄱㅗㅏ");
    expect(keystrokes("힣")).toBe("ㅎㅣㅎ");
  });
});

describe("seen", () => {
  const view = { left: 0, top: 0, width: 400, height: 600 };
  const at = (top: number, left = 20) => ({ left, top, width: 80, height: 32 });
  it("says how much of the control the window shows", () => {
    expect(seen(at(100), [view])).toBe("whole");
    expect(seen(at(568.4), [view])).toBe("whole");
    expect(seen(at(590), [view])).toBe("part");
    expect(seen(at(100, -10), [view])).toBe("part");
    expect(seen(at(600), [view])).toBe("none");
    expect(seen(at(-32), [view])).toBe("none");
    expect(seen({ left: 0, top: 0, width: 0, height: 0 }, [view])).toBe("none"); // display: none
  });
  it("and a part of the page that scrolls by itself", () => {
    const panel = { left: 0, top: 200, width: 400, height: 300 };
    expect(seen(at(210), [panel, view])).toBe("whole");
    expect(seen(at(190), [panel, view])).toBe("part");
    expect(seen(at(150), [panel, view])).toBe("none"); // in the window, and still out of sight
  });
});
