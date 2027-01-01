import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, setProfile } from "./api";
import { imagesOf, parseRoute } from "./format";
import { lastListAddress } from "./listAddress";
import type { ProfileList } from "./types";

/**
 * Whether only container images have results of the profile. The fleet's pages (fix, controls, hosts, matrix) count hosts
 * (ADR 0016), so they have nothing of it to show and point to the Images page instead.
 */
export function imagesOnly(list: ProfileList | null, selected: string): boolean {
  const p = list?.profiles.find((u) => u.id === selected);
  return !!p && p.hosts > 0 && (p.fleet?.hosts ?? 0) === 0;
}

/** The profiles other than the selected one that images have results of, with how many: the Images page offers to switch to them. */
export function imageProfiles(list: ProfileList | null, selected: string): { id: string; images: number }[] {
  return (list?.profiles ?? []).filter((p) => p.id !== selected && imagesOf(p) > 0).map((p) => ({ id: p.id, images: imagesOf(p) }));
}

/** The profile that an address names, as that of a control's page and of a control in the order to fix in does; "" for none. */
export function addressProfile(hash: string): string {
  const [page, profile, id] = parseRoute(hash);
  return (page === "controls" || page === "fix") && id ? (profile ?? "") : "";
}

/** Where a profile chosen on the page of an address leads: to the list that the page belongs to when it is of another profile, which need not
 * have the same control; "" to stay. */
export function addressOfChosen(hash: string, id: string): string {
  const of = addressProfile(hash);
  if (!of || of === id) return "";
  return parseRoute(hash)[0] === "fix" ? "#/fix" : lastListAddress("controls");
}

interface ProfileState {
  /** Whether the profiles are known, or that they will not be: a page asks for nothing before. */
  ready: boolean;
  list: ProfileList | null;
  /** The profile whose numbers are shown: the one that the address names, or the one that was chosen. */
  selected: string;
  /** Chooses a profile, for the next visit too (addressOfChosen: where it leads). */
  select: (id: string) => void;
}

const Ctx = createContext<ProfileState>({ ready: false, list: null, selected: "", select: () => {} });

const KEY = "hostlint.profile";

function remembered(): string {
  try {
    return localStorage.getItem(KEY) ?? "";
  } catch {
    return "";
  }
}

/** Knows the profiles that hosts have results of and which one the pages show. An address that names one (addressProfile) shows that one for
 * as long as it is open: a link changes nothing of what was chosen. */
export function ProfileProvider({ hash, children }: { hash: string; children: ReactNode }) {
  const [list, setList] = useState<ProfileList | null>(null);
  const [chosen, setChosen] = useState("");
  const [ready, setReady] = useState(false);
  const asked = addressProfile(hash);
  const named = list?.profiles.some((p) => p.id === asked) ? asked : "";
  const selected = named || chosen;
  setProfile(selected); // before the pages under this render: their links to a CSV and their requests are of it

  const current = useRef("");
  current.current = chosen;
  const reload = useRef(() => {});

  useEffect(() => {
    let alive = true;
    // The profiles change as hosts scan: ask again now and then, and when the tab is shown again.
    const load = () =>
      api.profiles().then(
        (l) => {
          if (!alive) return;
          const want = current.current || remembered();
          const pick = l.profiles.some((p) => p.id === want) ? want : l.default;
          setList(l);
          setChosen(pick); // the chosen profile is gone from the scans: the default takes its place
          setReady(true);
        },
        () => {
          // The pages show the server's default when they are not told.
          if (alive) setReady(true);
        },
      );
    reload.current = () => void load();
    void load();
    const timer = setInterval(() => void load(), 5 * 60_000);
    const visible = () => document.visibilityState === "visible" && void load();
    document.addEventListener("visibilitychange", visible);
    return () => {
      alive = false;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", visible);
      setProfile(""); // signed out: nothing of this session is sent in the next one
    };
  }, []);

  // A profile that is not known here can be one that a host has just reported for the first time: ask once more.
  const unknown = ready && !named ? asked : "";
  useEffect(() => {
    if (unknown) reload.current();
  }, [unknown]);

  const value = useMemo<ProfileState>(
    () => ({
      ready,
      list,
      selected,
      select: (id) => {
        setChosen(id);
        const to = addressOfChosen(hash, id);
        if (to) location.hash = to;
        try {
          localStorage.setItem(KEY, id);
        } catch {
          // not remembered
        }
      },
    }),
    [ready, list, selected, hash],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useProfile(): ProfileState {
  return useContext(Ctx);
}
