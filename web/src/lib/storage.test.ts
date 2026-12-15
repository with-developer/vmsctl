import { afterEach, describe, expect, it, vi } from "vitest";
import { recall, remember } from "./storage";

/** An in-memory Storage, optionally refusing writes (a full or read-only storage). */
function memory(entries: Record<string, string> = {}, refuseWrites = false): Storage & { entries: Map<string, string> } {
  const m = new Map(Object.entries(entries));
  const refuse = () => {
    throw new DOMException("refused", "QuotaExceededError");
  };
  return {
    entries: m,
    get length() {
      return m.size;
    },
    clear: () => m.clear(),
    key: (i: number) => [...m.keys()][i] ?? null,
    getItem: (k: string) => m.get(k) ?? null,
    setItem: (k: string, v: string) => (refuseWrites ? refuse() : void m.set(k, v)),
    removeItem: (k: string) => (refuseWrites ? refuse() : void m.delete(k)),
  };
}

/** A Storage whose every call throws, as some private windows do. */
const broken = new Proxy({} as Storage, {
  get() {
    return () => {
      throw new DOMException("denied", "SecurityError");
    };
  },
});

describe("recall", () => {
  it("reads the new key", () => {
    const s = memory({ "vmsctl.theme": "dark" });
    expect(recall("theme", s)).toBe("dark");
    expect(Object.fromEntries(s.entries)).toEqual({ "vmsctl.theme": "dark" });
  });
  it("moves a value kept under the old name and removes the old key", () => {
    const s = memory({ "hostlint.lang": "ko", "hostlint.profile": "kisa-2026" });
    expect(recall("lang", s)).toBe("ko");
    expect(Object.fromEntries(s.entries)).toEqual({ "vmsctl.lang": "ko", "hostlint.profile": "kisa-2026" });
    expect(recall("lang", s)).toBe("ko");
    expect(recall("profile", s)).toBe("kisa-2026");
    expect(Object.fromEntries(s.entries)).toEqual({ "vmsctl.lang": "ko", "vmsctl.profile": "kisa-2026" });
  });
  it("prefers the new key and removes the old one", () => {
    const s = memory({ "vmsctl.theme": "light", "hostlint.theme": "dark" });
    expect(recall("theme", s)).toBe("light");
    expect(Object.fromEntries(s.entries)).toEqual({ "vmsctl.theme": "light" });
  });
  it("keeps an empty new value over an old one", () => {
    const s = memory({ "vmsctl.profile": "", "hostlint.profile": "kisa-2026" });
    expect(recall("profile", s)).toBe("");
    expect(Object.fromEntries(s.entries)).toEqual({ "vmsctl.profile": "" });
  });
  it("is null when nothing is remembered", () => {
    expect(recall("theme", memory())).toBeNull();
  });
  it("still uses the old value when the storage refuses the move, and keeps it for the next visit", () => {
    const s = memory({ "hostlint.theme": "dark" }, true);
    expect(recall("theme", s)).toBe("dark");
    expect(Object.fromEntries(s.entries)).toEqual({ "hostlint.theme": "dark" });
  });
  it("is null when the storage throws or is missing", () => {
    expect(recall("lang", broken)).toBeNull();
    expect(recall("lang", null)).toBeNull();
  });
});

describe("remember", () => {
  it("writes the new key", () => {
    const s = memory({ "vmsctl.lang": "en" });
    remember("lang", "ko", s);
    expect(Object.fromEntries(s.entries)).toEqual({ "vmsctl.lang": "ko" });
  });
  it("does nothing when the storage throws or is missing", () => {
    expect(() => remember("theme", "dark", broken)).not.toThrow();
    expect(() => remember("theme", "dark", memory({}, true))).not.toThrow();
    expect(() => remember("theme", "dark", null)).not.toThrow();
  });
});

describe("the browser's storage", () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  afterEach(() => {
    vi.unstubAllGlobals();
    if (original) Object.defineProperty(globalThis, "localStorage", original);
    else Reflect.deleteProperty(globalThis, "localStorage");
  });
  it("is used by default", () => {
    vi.stubGlobal("localStorage", memory({ "hostlint.theme": "dark" }));
    expect(recall("theme")).toBe("dark");
    remember("lang", "ko");
    expect(Object.fromEntries((globalThis.localStorage as ReturnType<typeof memory>).entries)).toEqual({ "vmsctl.theme": "dark", "vmsctl.lang": "ko" });
  });
  it("counts as missing when reaching it throws (private windows)", () => {
    Object.defineProperty(globalThis, "localStorage", {
      configurable: true,
      get() {
        throw new DOMException("denied", "SecurityError");
      },
    });
    expect(recall("theme")).toBeNull();
    expect(() => remember("theme", "dark")).not.toThrow();
  });
});
