import { describe, expect, it } from "vitest";
import { controlAddress, fixAddress } from "./format";
import { rememberListAddress, resetListAddresses } from "./listAddress";
import { addressOfChosen, addressProfile, imageProfiles, imagesOnly } from "./profile";
import type { ProfileList } from "./types";

const fleet = (hosts: number) => ({ hosts, failing: 0, counts: {}, score: null });
// hosts counts the assets of either kind that scanned the profile; fleet only the hosts (the server's /api/v1/profiles)
const list: ProfileList = {
  default: "kisa-2026",
  titles: {},
  hosts: 9,
  images: 2,
  profiles: [
    { id: "kisa-2026", hosts: 3, fleet: fleet(2) },
    { id: "essentials", hosts: 1 },
    { id: "stig-ubuntu2204", hosts: 2, fleet: fleet(0) },
    { id: "cis-hosts", hosts: 4, fleet: fleet(4) },
  ],
};

describe("imagesOnly", () => {
  it("is true for a profile that only images scanned", () => {
    expect(imagesOnly(list, "essentials")).toBe(true);
    expect(imagesOnly(list, "stig-ubuntu2204")).toBe(true);
  });
  it("is false for a profile that hosts scanned, with images or without", () => {
    expect(imagesOnly(list, "kisa-2026")).toBe(false);
    expect(imagesOnly(list, "cis-hosts")).toBe(false);
  });
  it("is false when the profiles or the choice are not known", () => {
    expect(imagesOnly(null, "essentials")).toBe(false);
    expect(imagesOnly(list, "")).toBe(false);
    expect(imagesOnly(list, "x-gone")).toBe(false);
    expect(imagesOnly({ ...list, profiles: [{ id: "empty", hosts: 0 }] }, "empty")).toBe(false);
  });
});

describe("imageProfiles", () => {
  it("lists the other profiles images scanned, with how many images", () => {
    expect(imageProfiles(list, "cis-hosts")).toEqual([
      { id: "kisa-2026", images: 1 },
      { id: "essentials", images: 1 },
      { id: "stig-ubuntu2204", images: 2 },
    ]);
  });
  it("leaves out the selected profile and those only hosts scanned", () => {
    expect(imageProfiles(list, "essentials")).toEqual([
      { id: "kisa-2026", images: 1 },
      { id: "stig-ubuntu2204", images: 2 },
    ]);
  });
  it("is empty when the profiles are not known", () => {
    expect(imageProfiles(null, "kisa-2026")).toEqual([]);
  });
});

describe("addressProfile", () => {
  it("is the profile of a control's page and of a control in the order to fix in", () => {
    expect(addressProfile("#/controls/essentials/SSH-01")).toBe("essentials");
    expect(addressProfile("#/fix/stig-ubuntu2204/UBTU-22-211015")).toBe("stig-ubuntu2204");
  });
  it("is none for the lists, and for the pages that name no profile as theirs", () => {
    for (const hash of ["", "#/", "#/controls", "#/controls?severity=high", "#/fix", "#/matrix", "#/waivers", "#/images", "#/hosts/3?control=essentials/SSH-01", "#/controls/essentials"]) expect(addressProfile(hash)).toBe("");
  });
  it("reads the name of a policy pack's profile as its address has it", () => {
    expect(addressProfile(controlAddress("acme base/1", "A 1"))).toBe("acme base/1");
    expect(addressProfile(fixAddress({ profile: "acme base/1", id: "A 1" }))).toBe("acme base/1");
  });
});

describe("addressOfChosen", () => {
  it("leads to the list from the page of a control of another profile, with the filters it had", () => {
    expect(addressOfChosen("#/controls/essentials/SSH-01", "kisa-2026")).toBe("#/controls");
    rememberListAddress("controls", "#/controls?severity=high");
    expect(addressOfChosen("#/controls/essentials/SSH-01", "kisa-2026")).toBe("#/controls?severity=high");
    resetListAddresses();
    expect(addressOfChosen("#/fix/essentials/SSH-01", "kisa-2026")).toBe("#/fix");
  });
  it("stays on the page that is of the chosen one, and on the pages of no profile", () => {
    for (const hash of ["#/controls/essentials/SSH-01", "#/fix/essentials/SSH-01", "#/", "#/controls", "#/matrix", "#/hosts/3?control=kisa-2026/U-01"]) expect(addressOfChosen(hash, "essentials")).toBe("");
  });
});
