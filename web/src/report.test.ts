import { describe, expect, it } from "vitest";
import golden from "../../internal/output/testdata/report/data.golden.json?raw";
import script from "../../internal/output/report/report.js?raw";

// The page of `vmsctl report`: its script run on the report data that the Go test TestReportData writes, so a field that the Go side
// writes as text and the script reads as an index into `strings` (or the other way round) shows here.

// What the script needs of the DOM. Only text nodes make text: markup set as HTML would not show.
class FakeNode {
  children: FakeNode[] = [];
  className = "";
  style = {};
  constructor(readonly text = "") {}
  get textContent(): string {
    return this.text + this.children.map((c) => c.textContent).join("");
  }
  append(...nodes: FakeNode[]) {
    this.children.push(...nodes);
  }
  replaceChildren(...nodes: (FakeNode | null)[]) {
    this.children = nodes.map((n) => n ?? new FakeNode("null")); // as the DOM does
  }
  setAttribute() {}
  addEventListener() {}
  scrollIntoView() {}
  querySelector() {
    return null;
  }
  all(className: string): FakeNode[] {
    return [...(this.className === className ? [this] : []), ...this.children.flatMap((c) => c.all(className))];
  }
}

interface Data {
  profiles: { controls: { titleKo?: string }[] }[];
  checks: { id: string; remediation?: string; remediationKo?: string }[];
  hosts: { name: string; checks: { c: number; s: string; o?: string }[] }[];
  strings: string[];
}
const parse = () => JSON.parse(golden) as Data;
const data = parse();

// JSON as the script sees it: looking up anything but an index in `strings` throws, where an array would give undefined and the page
// would show nothing.
const strictJSON = {
  stringify: JSON.stringify,
  parse: (text: string) => {
    const parsed = JSON.parse(text) as Data;
    parsed.strings = new Proxy(parsed.strings, {
      get(strings, key) {
        if (!Object.hasOwn(strings, key) || key === "length") throw new Error(`${String(key)} is not an index into strings`);
        return strings[Number(key)];
      },
    });
    return parsed;
  },
};

// The page at the given hash, for a browser in the given language.
function open(hash: string, language: string, shown = data): FakeNode {
  const elements: Record<string, FakeNode> = { "report-data": new FakeNode(JSON.stringify(shown)), app: new FakeNode(), toolbar: new FakeNode(), footer: new FakeNode() };
  const document = {
    activeElement: null,
    getElementById: (id: string) => elements[id] ?? null,
    createElement: () => new FakeNode(),
    createTextNode: (text: string) => new FakeNode(text),
  };
  new Function("document", "navigator", "location", "window", "Node", "JSON", script)(document, { language }, { hash }, { addEventListener() {} }, FakeNode, strictJSON);
  return elements.app;
}

const hostPages = data.hosts.map((_, h) => `#/host/${h}`);
const controlPages = data.profiles.flatMap((p, pi) => p.controls.map((_, ci) => `#/control/${pi}/${ci}`));

describe("the page of vmsctl report", () => {
  it.each(["en", "ko"])("says how to fix each failing check (%s)", (language) => {
    const want = data.hosts.flatMap((h) =>
      h.checks.flatMap(({ c, s }) => {
        const { remediation, remediationKo } = data.checks[c];
        if (s !== "FAIL" || !remediation) return [];
        return language === "ko" && remediationKo ? [`조치 방법: ${remediationKo}`] : [`How to fix: ${remediation}`];
      }),
    );
    const got = hostPages.flatMap((page) => open(page, language).all("remedy").map((e) => e.textContent));
    expect(want).toHaveLength(2); // one with Korean guidance, one without
    expect(got.sort()).toEqual(want.sort());
  });

  // web-01 failed the check, so the report has its fix; db-01 has the status given here.
  it.each([
    ["FAIL", undefined, true],
    ["WAIVED", "FAIL", true],
    ["WAIVED", "ERROR", false],
    ["ERROR", undefined, false],
    ["PASS", undefined, false],
  ])("a check that is %s (was %s) says how to fix it: %s", (s, o, want) => {
    const edited = parse();
    const host = edited.hosts.findIndex((h) => h.name === "db-01");
    const check = edited.hosts[host].checks.find((k) => edited.checks[k.c].id === "ssh.permit-root-login")!;
    Object.assign(check, { s, o });
    expect(open(`#/host/${host}`, "en", edited).textContent.includes("How to fix: Set PermitRootLogin no")).toBe(want);
  });

  it.each([
    ["host", hostPages],
    ["control", controlPages],
  ])("shows every text of the table on the %s pages", (_, pages) => {
    const shown = pages.flatMap((page) => ["en", "ko"].map((language) => open(page, language).textContent)).join("\n");
    expect(data.strings.filter((text) => !shown.includes(text))).toEqual([]);
    expect(shown).not.toContain("undefined");
  });

  // A control of a policy pack may have no Korean title.
  it.each(["en", "ko"])("shows a control without a Korean title (%s)", (language) => {
    const edited = parse();
    for (const p of edited.profiles) for (const c of p.controls) delete c.titleKo;
    for (const page of controlPages) expect(open(page, language, edited).children.map((e) => e.textContent)).not.toContain("null");
  });
});
