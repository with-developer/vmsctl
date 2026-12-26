import { describe, expect, it } from "vitest";
import { dictionaries, initialLang, otherLang, translate } from "./i18n";

describe("i18n", () => {
  it("fills slots and falls back to the key", () => {
    expect(translate("en", "overview.stale", { n: 2, days: 7 })).toBe("2 hosts have had no new result for 7 days");
    expect(translate("ko", "ago.hours", 3)).toBe("3시간 전");
    expect(translate("en", "host.waived", { reason: "legacy", expires: "2027-01-01" })).toBe("Waived on the host (vmsctl.yaml): legacy (until 2027-01-01)");
    expect(translate("en", "no.such.key")).toBe("no.such.key");
  });
  it("groups the digits of a large count, and not those of an ID", () => {
    expect(translate("en", "profile.hosts", 2000)).toBe("2,000 hosts");
    expect(translate("ko", "profile.hosts", 2000)).toBe("호스트 2,000대");
    expect(translate("en", "host.scan", { id: 14000 })).toBe("Scan 14000");
  });
  it("uses the singular for exactly one in English", () => {
    expect(translate("en", "profile.hosts", 1)).toBe("1 host");
    expect(translate("en", "profile.hosts", 12)).toBe("12 hosts");
    expect(translate("en", "overview.stale", { n: 1, days: 7 })).toBe("1 host has had no new result for 7 days");
    expect(translate("ko", "profile.hosts", 1)).toBe("호스트 1대");
  });
  it("tells a first run to create tokens in the server's own database", () => {
    // A token made in another --db (the default file of the current directory) is refused at sign-in.
    for (const lang of ["en", "ko"] as const) {
      for (const key of ["login.make", "waivers.howToken"]) expect(translate(lang, key)).toContain("--db");
      expect(translate(lang, "start.step1Note")).toContain("--db");
      expect(translate(lang, "start.step1Note")).toContain("hostname");
    }
  });
  it("tells a read token how to get the scan button", () => {
    // The button shows only to an operator token: the hint in its place says how to get one.
    for (const lang of ["en", "ko"] as const) expect(translate(lang, "scan.hint")).toContain("--scope operator");
  });
  it("has the same slots in both languages", () => {
    const slots = (text: string) => [...new Set(text.match(/\{\w+\}/g))].sort();
    for (const [key, text] of Object.entries(dictionaries.en)) expect([key, slots(dictionaries.ko[key as keyof typeof dictionaries.en])]).toEqual([key, slots(text)]);
  });
  it("names the other language for the language button", () => {
    expect(otherLang("en")).toBe("ko");
    expect(otherLang("ko")).toBe("en");
  });
  it("picks the language from the stored choice, then the browser", () => {
    expect(initialLang("ko", "en-US")).toBe("ko");
    expect(initialLang(null, "ko-KR")).toBe("ko");
    expect(initialLang("fr", "en-US")).toBe("en");
  });
  it("speaks to a Korean reader in one tone: 합니다, and 하세요 for what to do", () => {
    // a sentence that ends in 요, other than 하세요; 필요 and the like are nouns
    const casual = /(?<!세|필|개|중|주)요(?=[.!?…:)’]|$)/;
    for (const text of ["예외가 없어요.", "취소했어요. 다시 표시됩니다.", "그대로예요"]) expect(text).toMatch(casual);
    for (const text of ["예외가 없습니다.", "호스트를 고르세요.", "다시 확인 필요", "개요"]) expect(text).not.toMatch(casual);
    expect(Object.entries(dictionaries.ko).filter(([, text]) => casual.test(text))).toEqual([]);
  });
});
