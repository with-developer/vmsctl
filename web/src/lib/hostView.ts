// The address of a host's (or an image's) page: its tab, the control that is open and the results it is compared with, so that a link
// shares what is shown and the browser's back button returns to it.
import { useEffect, useState } from "react";
import { hashParams, parseRoute } from "./format";
import { useDebounced } from "./hooks";

export const HOST_TABS = ["controls", "changes", "history"] as const;
export type HostTab = (typeof HOST_TABS)[number];

export interface HostView {
  /** The list the page belongs to: an image's page is the host page of its row. */
  page: "hosts" | "images";
  tab: HostTab;
  /** The open control, "profile/ID"; "" when the address names none. */
  control: string;
  /** The scan of the history compared with the one before it, 0 for none. */
  scan: number;
  /** The other host (or image) compared with this one, 0 for none. */
  with: number;
}

const rowId = (v: string | null) => (v && /^[1-9]\d{0,14}$/.test(v) ? Number(v) : 0);

/** What the address of a host's page says to show; what it does not know is the default. */
export function parseHostView(hash: string): HostView {
  const p = hashParams(hash);
  const tab = p.get("tab") as HostTab;
  return {
    page: parseRoute(hash)[0] === "images" ? "images" : "hosts",
    tab: HOST_TABS.includes(tab) ? tab : "controls",
    control: p.get("control") ?? "",
    scan: rowId(p.get("scan")),
    with: rowId(p.get("with")),
  };
}

/** The key of a control in a list and in an address: a host can have results of several profiles. */
export const controlKey = (c: { profile: string; id: string }): string => `${c.profile}/${c.id}`;

/** The address of a host's page; the defaults are left out. */
export function hostAddress(id: number, v: Partial<HostView> = {}): string {
  const p = new URLSearchParams();
  if (v.tab && v.tab !== "controls") p.set("tab", v.tab);
  if (v.control) p.set("control", v.control);
  if (v.scan) p.set("scan", String(v.scan));
  if (v.with) p.set("with", String(v.with));
  const qs = p.toString().replaceAll("%2F", "/"); // a slash needs no escape here: kisa-2026/U-01 stays readable
  return `#/${v.page ?? "hosts"}/${id}${qs ? "?" + qs : ""}`;
}

const isHost = (hash: string, id: number): boolean => {
  const [page, arg, more] = parseRoute(hash);
  return (page === "hosts" || page === "images") && Number(arg) === id && more === undefined;
};

/**
 * The view of a host's page, kept in its address. A change replaces the history entry (choosing one control after another is no
 * trail to walk back), after a pause since browsers limit how often it may change; with push it is a step that the back button undoes.
 */
export function useHostView(id: number): [HostView, (change: Partial<HostView>, push?: boolean) => void] {
  const [view, setView] = useState(() => parseHostView(location.hash));
  const settled = useDebounced(hostAddress(id, view), 250);
  useEffect(() => {
    if (!isHost(location.hash, id) || location.hash === settled) return;
    try {
      history.replaceState(null, "", settled);
    } catch {
      // the address is a convenience: a browser that refuses the change leaves the page working
    }
  }, [id, settled]);
  useEffect(() => {
    const on = () => {
      if (isHost(location.hash, id)) setView(parseHostView(location.hash));
    };
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, [id]);
  const go = (change: Partial<HostView>, push = false) => {
    const next = { ...view, ...change };
    if (push) location.hash = hostAddress(id, next);
    setView(next);
  };
  return [view, go];
}
