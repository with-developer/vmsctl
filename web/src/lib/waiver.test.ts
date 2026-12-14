import { describe, expect, it } from "vitest";
import { addDays, cleanReason, literalHost, quote, usableProfile, waiverYaml, type WaiverRequest } from "./waiver";

const TODAY = "2026-12-14";
const A = `sha256:${"a".repeat(64)}`;
const B = `sha256:${"b".repeat(64)}`;

// Each case's output is kept in testdata/waivers/<name>.yaml, and internal/config's TestDashboardWaivers loads those files with the
// real configuration loader: what the dashboard writes is what vmsctl reads.
const cases: Record<string, WaiverRequest> = {
  single: { profile: "kisa-2026", control: "U-18", reason: "Accepted by the security team (SEC-142)", expires: "2027-03-31", hosts: [{ name: "web-01", revision: 15, digest: A }] },
  several: {
    profile: "kisa-2026",
    control: "U-18",
    reason: "보안팀 승인",
    expires: "2027-03-31",
    hosts: [
      { name: "web-02", revision: 15, digest: A },
      { name: "db-01", revision: 15, digest: A },
      { name: "web-01", revision: 15, digest: A },
      { name: "web-01", revision: 15, digest: A },
    ],
  },
  revisions: {
    profile: "kisa-2026",
    control: "U-18",
    reason: "Legacy hosts until the migration",
    expires: "2027-03-31",
    hosts: [
      { name: "web-01", revision: 15, digest: A },
      { name: "legacy-01", revision: 14, digest: B },
      { name: "web-02", revision: 15, digest: B },
    ],
  },
  pack: {
    profile: "x-acme-baseline",
    control: "ACME-1",
    reason: "Accepted",
    expires: "2027-03-31",
    hosts: [
      { name: "web-01", revision: 3, digest: B },
      { name: "web-02", revision: 3, digest: A },
      { name: "web-03", revision: 3, digest: A },
    ],
  },
  hostile: {
    profile: "kisa-2026",
    control: "U-18",
    reason: 'ok"\n  - control: U-01\r\n\treason: x\u2028expires: 2099-01-01\u0085 # \\ end \u{1f3f4}\u{e0067}\u{e007f}',
    expires: "2027-03-31",
    hosts: ["web-*", "*", 'a"b', "x\n    hosts: [\"*\"]", "db-[0-9]?", "back\\slash", "\u202erev", "name: injected", "# comment", "- '*'", "{x: y}"].map((name) => ({
      name,
      revision: 15,
      digest: "",
    })),
  },
  "hostile-ids": {
    profile: 'kisa"\n    revision: 99',
    control: "U-18\"\n  - check: files.shadow-perms",
    reason: "r",
    expires: "2027-03-31",
    hosts: [{ name: "web-01", revision: 1, digest: "" }],
  },
};

const fixtures = import.meta.glob<string>("./testdata/waivers/*.yaml", { query: "?raw", import: "default", eager: true });

describe("waiverYaml", () => {
  for (const [name, req] of Object.entries(cases)) {
    it(`writes the ${name} waiver as in testdata/waivers/${name}.yaml`, () => {
      const out = waiverYaml(req, TODAY);
      expect(out.problems).toEqual([]);
      expect(out.yaml).toBe(fixtures[`./testdata/waivers/${name}.yaml`]);
    });
  }
  it("keeps every fixture tied to a case", () => {
    expect(Object.keys(fixtures).sort()).toEqual(Object.keys(cases).map((n) => `./testdata/waivers/${n}.yaml`).sort());
  });

  it("writes every value on its own line, so no value adds a key", () => {
    const yaml = waiverYaml(cases.hostile, TODAY).yaml ?? "";
    const keys = yaml.split("\n").filter((l) => /^\s*-?\s*[a-z]+:/.test(l)).map((l) => l.trim().replace(/^- /, "").split(":")[0]);
    expect(keys).toEqual(["waivers", "control", "profile", "revision", "reason", "expires", "hosts"]);
    expect(yaml.split("\n").filter((l) => l.startsWith("      - ")).length).toBe(cases.hostile.hosts.length);
  });

  it("says how many waivers it wrote: a built-in profile's digest does not part them", () => {
    expect(waiverYaml(cases.revisions, TODAY)).toMatchObject({ waivers: 2 });
    expect(waiverYaml({ ...cases.revisions, hosts: cases.revisions.hosts.map((h) => ({ ...h, revision: 15 })) }, TODAY)).toMatchObject({ waivers: 1 });
    expect(waiverYaml(cases.pack, TODAY)).toMatchObject({ waivers: 2 });
  });

  it("names the pack profile's digest, and only for a pack's profile", () => {
    expect(waiverYaml(cases.pack, TODAY).yaml).toContain(`digest: "${A}"`);
    expect(waiverYaml(cases.single, TODAY).yaml).not.toContain("digest");
  });

  it("says what is missing instead of writing a waiver", () => {
    const base = cases.single;
    const problems = (req: Partial<WaiverRequest>) => waiverYaml({ ...base, ...req }, TODAY).problems;
    expect(problems({ reason: " \n\t " })).toEqual(["reason"]);
    expect(problems({ expires: "" })).toEqual(["expires"]);
    expect(problems({ expires: "2027-02-30" })).toEqual(["expires"]);
    expect(problems({ expires: "2026-12-13" })).toEqual(["past"]);
    expect(problems({ expires: TODAY })).toEqual([]);
    expect(problems({ hosts: [] })).toEqual(["hosts"]);
    expect(problems({ hosts: [{ name: "", revision: 1, digest: "" }] })).toEqual(["hosts"]);
    expect(problems({ hosts: [{ name: "web-01", revision: 0, digest: "" }] })).toEqual(["revision"]);
    expect(problems({ hosts: [{ name: "web-01", revision: 1.5, digest: "" }] })).toEqual(["revision"]);
    expect(problems({ profile: "x-acme", hosts: [{ name: "web-01", revision: 1, digest: "" }] })).toEqual(["digest"]);
    expect(problems({ profile: "x-acme", hosts: [{ name: "web-01", revision: 1, digest: "sha256:ABC" }] })).toEqual(["digest"]);
  });
});

describe("quote", () => {
  it("escapes what could end the string or the line", () => {
    expect(quote('a"b\\c')).toBe('"a\\"b\\\\c"');
    expect(quote("a\nb\rc\td\u0085e\u2028f\u2029g\ufeffh\u202ei\u0000")).toBe('"a\\u000ab\\u000dc\\u0009d\\u0085e\\u2028f\\u2029g\\ufeffh\\u202ei\\u0000"');
    expect(quote("a\u200bb\u061cc\ufffed")).toBe('"a\\u200bb\\u061cc\\ufffed"');
    // above U+FFFF: \U and eight digits (a tag character of a flag emoji)
    expect(quote("a\u{e0067}b")).toBe('"a\\U000e0067b"');
    expect(quote("한글 ok")).toBe('"한글 ok"');
    expect(quote("\ud800x")).toBe('"\ufffdx"');
  });
});

describe("usableProfile", () => {
  it("takes a revision of 1 or more, and a pack's profile only with its digest", () => {
    expect(usableProfile("kisa-2026", 15, "")).toBe(true);
    expect(usableProfile("kisa-2026", 0, A)).toBe(false);
    expect(usableProfile("x-acme", 3, A)).toBe(true);
    expect(usableProfile("x-acme", 3, "")).toBe(false);
  });
});

describe("literalHost", () => {
  it("escapes the characters path.Match treats specially", () => {
    expect(literalHost("web-*")).toBe("web-\\*");
    expect(literalHost("a?[b]\\c")).toBe("a\\?\\[b\\]\\\\c");
    expect(literalHost("web-01.example.com")).toBe("web-01.example.com");
  });
});

describe("cleanReason and days", () => {
  it("puts the reason on one line", () => {
    expect(cleanReason("  one\ntwo\r\n\tthree\u2028four  ")).toBe("one two three four");
  });
  it("counts days in UTC", () => {
    expect(addDays("2026-12-14", 90)).toBe("2027-03-14");
    expect(addDays("2028-02-28", 1)).toBe("2028-02-29");
  });
});
