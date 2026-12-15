import { describe, expect, it } from "vitest";
import page from "../index.html?raw";
import script from "../public/theme.js?raw";

// Runs public/theme.js against a page with the given storage and returns the theme it set on <html>.
function run(storage: { getItem(key: string): string | null }): string | undefined {
  const root = { dataset: {} as Record<string, string> };
  new Function("localStorage", "document", script)(storage, { documentElement: root });
  return root.dataset.theme;
}

describe("the saved theme", () => {
  it("is set from the stored choice", () => {
    const keys: string[] = [];
    const stored = (value: string | null) => ({
      getItem: (key: string) => {
        keys.push(key);
        return value;
      },
    });
    expect(run(stored("dark"))).toBe("dark");
    expect(run(stored("light"))).toBe("light");
    expect(keys).toEqual(["hostlint.theme", "hostlint.theme"]); // the old name stays (ADR 0017)
  });
  it("leaves the system theme without a valid choice", () => {
    expect(run({ getItem: () => null })).toBeUndefined();
    expect(run({ getItem: () => "blue" })).toBeUndefined();
  });
  it("leaves the system theme when the storage throws", () => {
    expect(
      run({
        getItem: () => {
          throw new Error("SecurityError");
        },
      }),
    ).toBeUndefined();
  });
  it("is loaded in the head before the first paint, from a file", () => {
    const head = page.slice(0, page.indexOf("</head>"));
    // A plain script tag blocks the parser; a module, defer or async one would run after the first paint.
    expect(head).toMatch(/<script src="\/theme\.js"><\/script>/);
    // The server's Content-Security-Policy (script-src 'self') forbids inline scripts.
    expect(page).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/);
  });
});
