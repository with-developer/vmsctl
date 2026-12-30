import { describe, expect, it } from "vitest";
import { conclusion, controlSays, type Sentence, standing } from "./conclusion";
import { type Lang, translate } from "./i18n";
import type { Counts } from "./types";

const NOW = Date.parse("2026-12-30T12:00:00Z");
const daysAgo = (n: number) => ({ lastScanAt: new Date(NOW - n * 86400000 - 3600000).toISOString() });

/** An overview of 12 hosts with these results; each of its first controls fails on so many hosts. */
function overview(counts: Counts, fails: number[] = [], more: Partial<Parameters<typeof standing>[0]> = {}) {
  const { PASS = 0, FAIL = 0, ERROR = 0, MANUAL = 0 } = counts;
  const decided = PASS + FAIL + ERROR + MANUAL;
  return {
    hosts: 12, hostsFailing: FAIL > 0 ? 10 : 0, hostsStale: 0, hostsOther: 0, staleAfterDays: 7, silentHosts: [], counts,
    score: decided ? PASS / decided : null,
    topFailing: fails.map((hosts) => ({ hosts, gain: Math.round((1e5 * hosts) / decided) / 1e3 })), // as the server rounds it
    ...more,
  };
}
const say = (lang: Lang, s: Sentence) => translate(lang, s.key, s.vars);
const head = (o: ReturnType<typeof overview>) => [say("ko", conclusion(o)), say("en", conclusion(o))];
const lead = (o: ReturnType<typeof overview>) => (["ko", "en"] as const).map((lang) => standing(o, NOW).map((s) => say(lang, s).replace(/[[\]]/g, "")).join(" "));

describe("the conclusion of the overview", () => {
  it("is what fixing the first three controls brings", () => {
    const o = overview({ FAIL: 111, ERROR: 21, MANUAL: 150, WAIVED: 5, PASS: 333, NOT_APPLICABLE: 184 }, [7, 7, 5, 4]);
    expect(head(o)).toEqual(["통과율 54%, 상위 3개를 고치면 57%", "Pass rate 54%, 57% with the top 3 fixed"]);
  });
  it("counts the failures where that says nothing: fewer than three controls, or the same percent after rounding", () => {
    expect(head(overview({ FAIL: 9, PASS: 91 }, [6, 3]))).toEqual(["통과율 91%, 실패 9건", "Pass rate 91%, 9 failed results"]);
    expect(head(overview({ FAIL: 1, PASS: 99 }, [1]))).toEqual(["통과율 99%, 실패 1건", "Pass rate 99%, 1 failed result"]);
    expect(head(overview({ FAIL: 400, PASS: 9600 }, [2, 1, 1]))).toEqual(["통과율 96%, 실패 400건", "Pass rate 96%, 400 failed results"]);
  });
  it("says of one host how many controls failed or ended in an error", () => {
    const host = (counts: Counts, score: number | null) => (["ko", "en"] as const).map((lang) => say(lang, conclusion({ hosts: 1, counts, score, topFailing: [] })));
    expect(host({ FAIL: 25, MANUAL: 13, PASS: 13 }, 0.25)).toEqual(["통과율 25%, 실패 25건", "Pass rate 25%, 25 failed results"]);
    expect(host({ FAIL: 8, ERROR: 21, PASS: 11 }, 0.27)).toEqual(["통과율 27%, 실패 8건과 오류 21건", "Pass rate 27%, 8 failed and 21 ended in an error"]);
    expect(host({ ERROR: 5, PASS: 11 }, 0.69)[0]).toBe("통과율 69%, 실패는 없지만 오류 5건");
    expect(host({ MANUAL: 11, PASS: 39 }, 0.78)[0]).toBe("통과율 78%, 수동 확인 11건 남음");
    expect(host({ PASS: 39 }, 1)[0]).toBe("통과율 100%, 고칠 것 없음");
    expect(host({ NOT_APPLICABLE: 3 }, null)[0]).toBe("통과율을 계산할 결과가 없습니다");
  });
  it("says that errors and manual checks are left when nothing fails", () => {
    expect(head(overview({ ERROR: 21, MANUAL: 3, PASS: 376 }))).toEqual(["통과율 94%, 실패는 없지만 오류 21건", "Pass rate 94%, no failures but 21 errors"]);
    expect(head(overview({ ERROR: 1, PASS: 99 }))[1]).toBe("Pass rate 99%, no failures but 1 error");
    expect(head(overview({ MANUAL: 150, PASS: 350 }))).toEqual(["통과율 70%, 수동 확인 150건 남음", "Pass rate 70%, 150 manual checks left"]);
    expect(head(overview({ MANUAL: 1, PASS: 99 }))[1]).toBe("Pass rate 99%, 1 manual check left");
  });
  it("has nothing to fix only when every result that counts passed", () => {
    expect(head(overview({ PASS: 500, NOT_APPLICABLE: 9 }))).toEqual(["통과율 100%, 고칠 것 없음", "Pass rate 100%, nothing to fix"]);
    expect(head(overview({ PASS: 500, WAIVED: 5 }))).toEqual(["통과율 100%, 예외 5건 제외", "Pass rate 100%, with 5 results waived"]);
    expect(head(overview({ PASS: 500, WAIVED: 1 }))[1]).toBe("Pass rate 100%, with 1 result waived");
  });
  it("says so when there is no result, or none that counts", () => {
    expect(head(overview({}, [], { hosts: 0 }))).toEqual(["아직 결과를 보낸 호스트가 없습니다", "No host has sent a result yet"]);
    expect(head(overview({ WAIVED: 1, NOT_APPLICABLE: 60 }))).toEqual(["통과율을 계산할 결과가 없습니다", "No result counts toward a pass rate"]);
  });
  it("does not say 100% while something is left", () => {
    expect(head(overview({ FAIL: 1, PASS: 99999 }, [1]))[0]).toBe("통과율 99%, 실패 1건");
    expect(head(overview({ ERROR: 1, PASS: 99999 }))[0]).toBe("통과율 99%, 실패는 없지만 오류 1건");
    expect(head(overview({ MANUAL: 1, PASS: 99999 }))[0]).toBe("통과율 99%, 수동 확인 1건 남음");
    // the three gains fill the rate up to 100, but for one error, manual check or failure among many
    expect(head(overview({ FAIL: 6000, ERROR: 1, PASS: 194000 }, [2000, 2000, 2000]))[0]).toBe("통과율 97%, 상위 3개를 고치면 99%");
    expect(head(overview({ FAIL: 6000, MANUAL: 1, PASS: 194000 }, [2000, 2000, 2000]))[0]).toBe("통과율 97%, 상위 3개를 고치면 99%");
    expect(head(overview({ FAIL: 6001, PASS: 194000 }, [2000, 2000, 2000, 1]))[0]).toBe("통과율 97%, 상위 3개를 고치면 99%");
    // and with nothing left it is 100, whatever the rounding of the gains lost
    expect(head(overview({ FAIL: 6001, PASS: 194000 }, [2001, 2000, 2000]))[0]).toBe("통과율 97%, 상위 3개를 고치면 100%");
    expect(head(overview({ FAIL: 3, PASS: 897 }, [1, 1, 1]))[0]).toBe("통과율 99%, 상위 3개를 고치면 100%"); // gains of 0.111: 99.9997 in all
  });
});

describe("the line under the conclusion", () => {
  const some = { FAIL: 111, PASS: 333 };
  it("counts the hosts with failures, and the one that stopped reporting with its days", () => {
    const o = overview(some, [], { hostsStale: 1, silentHosts: [daysAgo(11)] });
    expect(lead(o)).toEqual(["호스트 12대 중 10대에 실패 항목이 있고, 1대는 11일째 결과가 오지 않습니다.", "10 of 12 hosts have a failed control, and 1 has sent no result for 11 days."]);
    expect(standing(o, NOW).map((s) => s.href)).toEqual(["#/hosts?status=failing", "#/hosts?status=stale"]);
    expect(lead(overview(some))).toEqual(["호스트 12대 중 10대에 실패 항목이 있습니다.", "10 of 12 hosts have a failed control."]);
    expect(lead(overview(some, [], { hostsFailing: 1 }))[1]).toBe("1 of 12 hosts has a failed control.");
  });
  it("says at least how long for several, and for one that never reported", () => {
    expect(lead(overview(some, [], { hostsStale: 3, silentHosts: [daysAgo(8), daysAgo(11)] }))).toEqual(["호스트 12대 중 10대에 실패 항목이 있고, 3대는 7일 넘게 결과가 오지 않습니다.", "10 of 12 hosts have a failed control, and 3 have sent no result for over 7 days."]);
    expect(lead(overview(some, [], { hostsStale: 1 }))[1]).toBe("10 of 12 hosts have a failed control, and 1 has sent no result for over 7 days.");
  });
  it("speaks of the only host as one", () => {
    const one = { hosts: 1, hostsFailing: 1 };
    expect(lead(overview(some, [], one))).toEqual(["호스트 1대에 실패 항목이 있습니다.", "The only host has failed controls."]);
    expect(lead(overview(some, [], { ...one, hostsStale: 1, silentHosts: [daysAgo(11)] }))).toEqual(["호스트 1대에 실패 항목이 있고, 11일째 결과가 오지 않습니다.", "The only host has failed controls, and has sent no result for 11 days."]);
    expect(lead(overview(some, [], { ...one, hostsStale: 1 }))[0]).toBe("호스트 1대에 실패 항목이 있고, 7일 넘게 결과가 오지 않습니다.");
  });
  it("does not count a silent host among those of the profile when it may be of another one", () => {
    const o = overview(some, [], { hostsOther: 2, hostsStale: 1, silentHosts: [daysAgo(9)] });
    expect(lead(o)).toEqual(["호스트 12대 중 10대에 실패 항목이 있습니다. 호스트 1대는 9일째 결과가 오지 않습니다.", "10 of 12 hosts have a failed control. 1 host has sent no result for 9 days."]);
  });
  it("says what is not known, not that all is well, when nothing fails", () => {
    expect(lead(overview({ ERROR: 21, PASS: 9 }))[0]).toBe("오류가 난 항목은 통과 여부를 확인하지 못했습니다.");
    expect(lead(overview({ ERROR: 21, MANUAL: 2, PASS: 9 }))[0]).toBe("오류가 난 항목은 통과 여부를 확인하지 못했고, 수동 확인 항목은 사람이 확인해야 합니다.");
    expect(lead(overview({ MANUAL: 2, PASS: 9 }))[0]).toBe("실패와 오류는 없고, 남은 항목은 사람이 확인해야 합니다.");
    expect(lead(overview({ PASS: 9 }))[0]).toBe("통과율에 들어가는 결과가 모두 통과했습니다.");
    expect(lead(overview({ PASS: 9 }, [], { hostsStale: 2, silentHosts: [daysAgo(8), daysAgo(9)] }))).toEqual(["통과율에 들어가는 결과가 모두 통과했습니다. 호스트 2대는 7일 넘게 결과가 오지 않습니다.", "Every result that counts passed. 2 hosts have sent no result for over 7 days."]);
    expect(lead(overview({ PASS: 9, WAIVED: 1 }))[1]).toBe("The rest passed; waived results are left out of the pass rate.");
    expect(lead(overview({ NOT_APPLICABLE: 9 }))[0]).toBe("모든 결과가 예외이거나 해당 없음입니다.");
  });
});

describe("what a control is on its hosts", () => {
  const says = (counts: Counts, lang: Lang = "en") => {
    const s = controlSays(counts, Object.values(counts).reduce((sum, n) => sum + n, 0));
    return translate(lang, s.key, s.vars);
  };
  it("says on how many it fails, and the errors that hide more", () => {
    expect(says({ FAIL: 7, PASS: 5 })).toBe("Fails on 7 of 12 hosts");
    expect(says({ FAIL: 7, PASS: 5 }, "ko")).toBe("호스트 12대 중 7대에서 실패");
    expect(says({ FAIL: 4, ERROR: 1, PASS: 7 })).toBe("Fails on 4 of 12 hosts and ended in an error on 1");
  });
  it("does not say that it passed while something is left to decide", () => {
    expect(says({ ERROR: 3, MANUAL: 1, PASS: 8 })).toBe("No failure, but it ended in an error on 3 of 12 hosts");
    expect(says({ MANUAL: 2, PASS: 10 })).toBe("No failure, but a person has to check it on 2 of 12 hosts");
    expect(says({ WAIVED: 5, MANUAL: 1, PASS: 6 })).toBe("No failure left, but a person has to check it on 1 of 12 hosts; waived on 5");
    expect(says({ WAIVED: 5, ERROR: 1, PASS: 6 }, "ko")).toBe("남은 실패는 없고, 호스트 12대 중 1대에서 오류, 5대에서 예외");
    expect(says({ WAIVED: 1, PASS: 11 })).toBe("No failure left: waived on 1 of 12 hosts");
  });
  it("says that it passed only of the hosts it passed on", () => {
    expect(says({ PASS: 12 })).toBe("Passed on 12 of 12 hosts");
    expect(says({ PASS: 8, NOT_APPLICABLE: 4 })).toBe("Passed on 8 of 12 hosts");
    expect(says({ NOT_APPLICABLE: 12 })).toBe("Does not apply to any of its 12 hosts");
    expect(says({})).toBe("No host fails it");
  });
});
