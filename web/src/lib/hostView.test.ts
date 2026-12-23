import { describe, expect, it } from "vitest";
import { hostAddress, parseHostView } from "./hostView";

describe("the address of a host's page", () => {
  const plain = { page: "hosts", tab: "controls", control: "", scan: 0, with: 0 };
  it("is the plain one for the defaults, as the lists link to it", () => {
    expect(hostAddress(9)).toBe("#/hosts/9");
    expect(hostAddress(9, parseHostView("#/hosts/9"))).toBe("#/hosts/9");
    expect(parseHostView("#/hosts/9")).toEqual(plain);
  });
  it.each([
    ["#/hosts/9?control=kisa-2026/U-20", { control: "kisa-2026/U-20" }],
    ["#/hosts/9?tab=changes", { tab: "changes" }],
    ["#/hosts/9?tab=history&scan=128", { tab: "history", scan: 128 }],
    ["#/hosts/9?with=7", { with: 7 }],
    ["#/images/9?tab=history", { page: "images", tab: "history" }],
  ])("reads and writes %s", (hash, want) => {
    expect(parseHostView(hash)).toEqual({ ...plain, ...want });
    expect(hostAddress(9, parseHostView(hash))).toBe(hash);
  });
  it("keeps the ID of a pack's control whatever it has in it", () => {
    const control = "x-acme/A&1?=#%2F ü";
    expect(parseHostView(hostAddress(9, { control })).control).toBe(control);
  });
  it("takes what it does not know as the default", () => {
    expect(parseHostView("#/hosts/9?tab=nope&scan=-1&with=1e3")).toEqual(plain);
  });
});
