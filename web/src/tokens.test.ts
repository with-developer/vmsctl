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

const grounds = ["surface", "bg", "sunk"];
const text = ["ink", "ink-2", "muted", "fail-text", "error-text", "manual-text", "waived-text", "pass-text"];
const marks = ["fail", "error", "manual", "waived", "pass", "rule", "brand"];

describe.each([["light", 0], ["dark", 1]] as [string, Theme][])("the colours of the %s theme", (_, theme) => {
  it.each(text.flatMap((c) => grounds.map((g) => [c, g])))("%s is readable on %s (4.5:1)", (c, g) => {
    expect(contrast(c, g, theme)).toBeGreaterThanOrEqual(4.5);
  });
  it.each(marks.flatMap((c) => grounds.map((g) => [c, g])))("%s stands out on %s (3:1)", (c, g) => {
    expect(contrast(c, g, theme)).toBeGreaterThanOrEqual(3);
  });
  it("shows what fails before what is quiet", () => {
    for (const quiet of ["manual-quiet", "waived-quiet", "pass-quiet", "na-quiet"]) {
      for (const loud of ["fail", "error"]) expect(contrast(loud, "surface", theme)).toBeGreaterThan(1.5 * contrast(quiet, "surface", theme));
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
    expect(spaces.flatMap((v) => v.replace(/calc\([^;]*\)$/, "").split(/\s+/)).filter((v) => v && !/^(0|auto|-?1px|2px|var\(--space-\d+\))$/.test(v))).toEqual([]);
    expect(values("border-radius").filter((v) => !/^(0|50%|1px|var\(--radius-[a-z]+\))$/.test(v))).toEqual([]);
  });
  it("uses every token it has", () => {
    const names = [...tokens.matchAll(/--([\w-]+):/g)].map((m) => m[1]);
    expect(names.filter((n) => !css.includes(`var(--${n})`))).toEqual([]);
  });
});
