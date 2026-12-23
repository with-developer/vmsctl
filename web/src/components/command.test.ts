import { describe, expect, it } from "vitest";
import { commandParts } from "./ui";

describe("commandParts", () => {
  it("keeps an option and its value together, so that a line never breaks between them", () => {
    expect(commandParts("vmsctl server token create --scope api --name dashboard")).toEqual(["vmsctl", "server", "token", "create", "--scope api", "--name dashboard"]);
    expect(commandParts("sudo VMSCTL_TOKEN=x vmsctl scan --quiet --push https://a:8443 now")).toEqual(["sudo", "VMSCTL_TOKEN=x", "vmsctl", "scan", "--quiet", "--push https://a:8443", "now"]);
  });
  it("loses nothing of the command", () => {
    const text = "vmsctl server token create --name web-01 --host web-01";
    expect(commandParts(text).join(" ")).toBe(text);
  });
});
