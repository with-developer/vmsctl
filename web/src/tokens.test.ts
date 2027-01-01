import { describe, expect, it } from "vitest";
import sheet from "./styles.css?raw";

// Holds styles.css to web/DESIGN.md: the contrast of its colours in both themes, and nothing outside the scales.
const css = sheet.replace(/\/\*[\s\S]*?\*\//g, "");
const tokens = css.slice(css.indexOf(":root {"), css.indexOf("}"));
const rules = css.slice(css.indexOf("}") + 1);

type Theme = 0 | 1; // light, dark
function color(name: string, theme: Theme): number[] {
  const value = tokens.match(new RegExp(`--${name}: ([^;]+);`))?.[1] ?? "";
  const mix = value.match(/^color-mix\(in srgb, var\(--([\w-]+)\) (\d+)%, var\(--([\w-]+)\)\)$/);
  if (mix) {
    const [a, b] = [color(mix[1], theme), color(mix[3], theme)];
    return a.map((v, i) => (v * Number(mix[2]) + b[i] * (100 - Number(mix[2]))) / 100);
  }
  const hex = value.match(/#[0-9a-f]{6}/g) ?? [];
  const own = hex[theme] ?? hex[0];
  if (!own) throw new Error(`no colour --${name}`);
  return [1, 3, 5].map((i) => parseInt(own.slice(i, i + 2), 16));
}
function luminance(rgb: number[]): number {
  const [r, g, b] = rgb.map((v) => v / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a: string, b: string, theme: Theme): number {
  const [hi, lo] = [luminance(color(a, theme)), luminance(color(b, theme))].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

/** How far apart two colours look (the distance in OKLab). */
function distance(a: string, b: string, theme: Theme): number {
  const lab = (name: string) => {
    const [r, g, b] = color(name, theme).map((v) => v / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
    const [l, m, s] = [0.4122 * r + 0.5363 * g + 0.0514 * b, 0.2119 * r + 0.6807 * g + 0.1074 * b, 0.0883 * r + 0.2817 * g + 0.63 * b].map(Math.cbrt);
    return [0.2105 * l + 0.7936 * m - 0.0041 * s, 1.978 * l - 2.4286 * m + 0.4506 * s, 0.0259 * l + 0.7828 * m - 0.8087 * s];
  };
  const [x, y] = [lab(a), lab(b)];
  return Math.hypot(...x.map((v, i) => v - y[i]));
}

const grounds = ["surface", "bg", "sunk", "field", "band", "accent-soft"];
const text = ["ink", "ink-2", "muted", "accent", "fail-text", "error-text", "manual-text", "waived-text", "pass-text"];
const marks = ["fail", "error", "pass", "rule", "accent"];
// the statuses that need no fix: the colour of their part of a bar, their cell and the ground of their sign
const quiet = ["manual-quiet", "waived-quiet", "pass-quiet", "na-quiet"];

describe.each([["light", 0], ["dark", 1]] as [string, Theme][])("the colours of the %s theme", (_, theme) => {
  it.each(text.flatMap((c) => grounds.map((g) => [c, g])))("%s is readable on %s (4.5:1)", (c, g) => {
    expect(contrast(c, g, theme)).toBeGreaterThanOrEqual(4.5);
  });
  it.each(marks.flatMap((c) => grounds.map((g) => [c, g])))("%s stands out on %s (3:1)", (c, g) => {
    expect(contrast(c, g, theme)).toBeGreaterThanOrEqual(3);
  });
  it.each(["manual", "waived", "pass"])("shows the sign of %s on its ground (3:1)", (s) => {
    expect(contrast(`${s}-text`, `${s}-quiet`, theme)).toBeGreaterThanOrEqual(3);
  });
  it("shows the ring of not applicable on its ground (3:1)", () => {
    expect(contrast("rule", "na-quiet", theme)).toBeGreaterThanOrEqual(3);
  });
  it("tells the statuses of a bar and of the matrix apart", () => {
    const all = ["fail", "error", ...quiet];
    const near = all.flatMap((a, i) => all.slice(i + 1).map((b) => [a, b, distance(a, b, theme)] as const)).filter(([, , d]) => d < 0.08);
    expect(near).toEqual([]);
  });
  it("tells a cell without a result, a line around the ground of the page, from every status, and most of all from not applicable", () => {
    // what is inside its line is no colour of a status, and the line is no edge of the grey of not applicable
    for (const status of ["fail", "error", ...quiet]) expect(distance("surface", status, theme), status).toBeGreaterThan(0.08);
    expect(distance("none", "na-quiet", theme)).toBeGreaterThan(0.15);
    expect(contrast("none", "surface", theme)).toBeGreaterThanOrEqual(3);
  });
  it("has white on a button, at rest and pressed, and the button stands out on its ground", () => {
    for (const fill of ["accent-fill", "accent-strong"]) expect(contrast("on-accent", fill, theme)).toBeGreaterThanOrEqual(4.5);
    for (const ground of ["surface", "bg"]) expect(contrast("accent-fill", ground, theme)).toBeGreaterThanOrEqual(3);
  });
  it.each(["fail", "error", "pass", ...quiet])("has an accent that is not taken for %s", (status) => {
    // the purple of an error is the nearest: about 0.15, where the eye tells two colours apart from about 0.02 on
    for (const accent of ["accent", "accent-fill"]) expect(distance(accent, status, theme)).toBeGreaterThan(0.12);
  });
  it("shows what fails before what is quiet", () => {
    for (const q of [...quiet, "none"]) {
      for (const loud of ["fail", "error"]) expect(contrast(loud, "surface", theme)).toBeGreaterThan(1.5 * contrast(q, "surface", theme));
    }
  });
});

describe("the style sheet", () => {
  // every value of a property, outside the block of tokens
  const values = (property: string) => [...rules.matchAll(new RegExp(`[{;\\s]${property}:\\s*([^;}]+)`, "g"))].map((m) => m[1].trim());

  it("takes its colours from the tokens", () => {
    expect(rules.match(/#[0-9a-f]{3,8}\b|\b(rgb|hsl|oklch)a?\(/gi)).toBeNull();
  });
  it("keeps to the scale of text: sizes and weights", () => {
    expect([...values("font-size"), ...values("font")].filter((v) => v !== "inherit" && !v.includes("var(--text-"))).toEqual([]);
    const weights = [...values("font-weight"), ...values("font").map((v) => v.split(" ")[0])];
    expect(weights.filter((v) => !["400", "500", "600", "650", "inherit"].includes(v))).toEqual([]);
  });
  it("keeps to the scale of spaces and corners", () => {
    const spaces = [...values("(?:row-|column-)?gap"), ...values("(?:padding|margin)(?:-[a-z]+)*")];
    // 0, auto, and hairlines of 1 and 2 px between marks or to cover a border
    expect(spaces.flatMap((v) => v.replace(/calc\([^;]*\)$/, "").split(/\s+/)).filter((v) => v && !/^(0|auto|-?1px|2px|var\(--space-(\d+|gutter)\))$/.test(v))).toEqual([]);
    // the gutter is a step of the scale by another name, in a narrow window too
    expect([...css.matchAll(/--space-gutter: ([^;]+);/g)].map((m) => m[1])).toEqual(["var(--space-24)", "var(--space-16)"]);
    expect(values("border-radius").filter((v) => !/^(0|50%|1px|var\(--radius-[a-z]+\))$/.test(v))).toEqual([]);
  });
  it("has square cells in the matrix, with one gap both ways", () => {
    expect(rules).toMatch(/table\.matrix \{[^}]*border-spacing: var\(--gap\);/);
    expect(rules).toMatch(/table\.matrix \.cell \{ width: var\(--cell\); min-width: var\(--cell\); height: var\(--cell\);/);
  });
  it("gives a cell without a result the line and no ground, and a cell with a status its ground alone", () => {
    const statuses = [...rules.matchAll(/(\.m-[A-Z]) \{ background: var/g)].map((m) => m[1]);
    expect(statuses).toHaveLength(6);
    expect(rules).toContain(`.cell:not(${statuses.join(", ")}) { box-shadow: inset 0 0 0 1px var(--none); }`);
    expect(rules).toMatch(/\n\.cell \{ border-radius: [^;]*; \}/);
  });
  it("prints in the light colours, and of the grounds only the marks that are nothing else", () => {
    const print = rules.match(/@media print \{([\s\S]*?)\n\}/)?.[1] ?? "";
    expect(print).toContain(':root, :root[data-theme="dark"] { color-scheme: light; }');
    expect(print).toContain(':is(.statusbar, .sign, .cell, .area-start, .sev-bars, input[type="checkbox"]) { print-color-adjust: exact; }');
    expect(rules.match(/print-color-adjust/g)).toHaveLength(1); // a panel or the page would waste ink
  });
  it("prints in full what scrolls down on the screen", () => {
    const at = rules.indexOf("@media print {");
    const full = rules.slice(at).match(/:is\(([^)]*)\) \{ max-height: none; overflow: visible; \}/)?.[1].split(", ") ?? [];
    // what has a height of its own; the menu and the lists that open over the page are no part of what is printed
    const boxes = [...rules.slice(0, at).matchAll(/([^{}]+)\{[^{}]*max-height:[^{}]*\}/g)].filter((m) => /overflow(-y)?: auto/.test(m[0])).map((m) => m[1].trim());
    expect(boxes).toEqual([".split-detail", ".matrix-scroll", ".waiver-hostlist", ".queue", ".menu"]);
    expect(boxes.filter((b) => ![".matrix-scroll", ".menu"].includes(b) && !full.includes(b))).toEqual([]);
    expect(rules.slice(at)).toContain(".matrix-print + .matrix-scroll { display: none; }"); // the matrix has its own for paper
  });
  it("prints the page without the menu, and says of which profile it is and what is filtered", () => {
    const print = rules.match(/@media print \{([\s\S]*?)\n\}/)?.[1] ?? "";
    expect(print).toContain(".app { display: block; min-height: 0; }"); // no column for the menu
    const hidden = [...print.matchAll(/^ {2}:is\((.*)\) \{ display: none; \}/gm)].flatMap((m) => m[1].split(/, (?![^(]*\))/));
    expect(hidden).toEqual(expect.arrayContaining([".menu", ".menu-button", ".pagehead-tools", ".hosthead-actions", ".scan-actions > *", ".tablefoot button"]));
    expect(hidden.filter((h) => /^\.(rail|brand|profile-(box|select|name)|toolbar|search|segmented|chip|tabs|tablefoot)$/.test(h))).toEqual([]);
    expect(print).toContain(".toolbar > .search:has(:placeholder-shown), .toolbar:has(> .search:only-child > :placeholder-shown) { display: none; }"); // and not one with a text
  });
  it("tells what is chosen in the colours of the system too", () => {
    const at = rules.lastIndexOf("@media (forced-colors: active)");
    const forced = rules.slice(at);
    // a rule for what is chosen, by its attribute or the class .on; .sev-bars .on are the bars of a severity
    const chosen = [...rules.slice(0, at).matchAll(/([.\w-]+)(?: [a-z]+)?(?:\[aria-(?:current|selected|pressed)(?:="(?:page|true)")?\]| ?\.on\b)|[.\w-]+ :is\(\[aria-[^)]*\)/g)].map((m) => m[0]).filter((c) => !c.startsWith(".sev-bars"));
    expect(chosen).toEqual(expect.arrayContaining([".chip.on", '.tabs :is([aria-current="page"], [aria-selected="true"])']));
    // the chosen option has a tick besides
    expect(chosen.filter((c) => c !== '.option[aria-selected="true"]' && !forced.includes(c))).toEqual([]);
  });
  it("uses every token it has", () => {
    const names = [...tokens.matchAll(/--([\w-]+):/g)].map((m) => m[1]);
    expect(names.filter((n) => !css.includes(`var(--${n})`))).toEqual([]);
  });
});
