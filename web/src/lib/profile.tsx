import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, setProfile } from "./api";
import { imagesOf } from "./format";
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

interface ProfileState {
  /** Whether the profiles are known, or that they will not be: a page asks for nothing before. */
  ready: boolean;
  list: ProfileList | null;
  selected: string;
  select: (id: string) => void;
  /** The results that were just deleted, until the address changes. It is known here, as the page is made anew when the profile it shows is gone. */
  deleted: DeletedProfile | null;
  /** Says that the results of a profile of a host were deleted (or may have been: null), and asks for the profiles again. */
  setDeleted: (deleted: DeletedProfile | null) => void;
}

interface DeletedProfile {
  host: number;
  profile: string;
}

const Ctx = createContext<ProfileState>({ ready: false, list: null, selected: "", select: () => {}, deleted: null, setDeleted: () => {} });

const KEY = "hostlint.profile";

function remembered(): string {
  try {
    return localStorage.getItem(KEY) ?? "";
  } catch {
    return "";
  }
}

/** Knows the profiles that hosts have results of and which one the pages show. */
export function ProfileProvider({ children }: { children: ReactNode }) {
  const [list, setList] = useState<ProfileList | null>(null);
  const [selected, setSelected] = useState("");
  const [ready, setReady] = useState(false);
  const [deleted, setDeleted] = useState<DeletedProfile | null>(null);

  const current = useRef("");
  current.current = selected;
  const reload = useRef<() => void>(() => {});

  useEffect(() => {
    let alive = true;
    // The profiles change as hosts scan: ask again now and then, and when the tab is shown again.
    const load = () =>
      api.profiles().then(
        (l) => {
          if (!alive) return;
          const want = current.current || remembered();
          const pick = l.profiles.some((p) => p.id === want) ? want : l.default;
          setProfile(pick);
          setList(l);
          setSelected(pick); // the chosen profile is gone from the scans: the default takes its place
          setReady(true);
        },
        () => {
          // The pages show the server's default when they are not told.
          if (alive) setReady(true);
        },
      );
    void load();
    reload.current = () => void load();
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

  useEffect(() => {
    const on = () => setDeleted(null);
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, []);

  const value = useMemo<ProfileState>(
    () => ({
      ready,
      list,
      selected,
      select: (id) => {
        setProfile(id);
        setSelected(id);
        try {
          localStorage.setItem(KEY, id);
        } catch {
          // not remembered
        }
      },
      deleted,
      setDeleted: (d) => {
        setDeleted(d);
        reload.current();
      },
    }),
    [ready, list, selected, deleted],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useProfile(): ProfileState {
  return useContext(Ctx);
}
