import { type FocusEvent, type MouseEvent, useCallback, useEffect, useRef, useState } from "react";
import { api, setUnauthorizedHandler } from "./lib/api";
import { useAsync, useHash } from "./lib/hooks";
import { ProfileProvider, useProfile } from "./lib/profile";
import { otherLang, useI18n } from "./lib/i18n";
import { SessionContext } from "./lib/session";
import type { Session } from "./lib/types";
import { parseRoute, profileUse } from "./lib/format";
import { isDark, watchSystemTheme } from "./lib/theme";
import { Login } from "./pages/Login";
import { OverviewPage } from "./pages/Overview";
import { HostsPage } from "./pages/Hosts";
import { HostPage } from "./pages/Host";
import { MatrixPage } from "./pages/Matrix";
import { ImagesPage } from "./pages/Images";
import { ControlPage, ControlsPage } from "./pages/Controls";
import { FixPage } from "./pages/Fix";
import { WaiversPage } from "./pages/Waivers";
import { IconExpand, IconMenu, Logo } from "./components/icons";

type Auth = "checking" | "in" | "out" | "failed";

export function App() {
  const { t, lang } = useI18n();
  const hash = useHash();
  const [auth, setAuth] = useState<Auth>("checking");
  const [expired, setExpired] = useState(false);
  const [session, setSession] = useState<Session>({ authenticated: false });
  const [dark, setDark] = useState(isDark);

  useEffect(() => watchSystemTheme(setDark), []);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const check = useCallback((signedIn = false) => {
    setAuth("checking");
    api.session().then(
      (s) => {
        setSession(s); // which token acts, and what it may do
        setAuth("in");
      },
      (e: { status?: number }) => {
        if (signedIn && e.status === 401) setExpired(true); // the browser did not keep the session it was just given: say something
        setAuth(e.status === 401 ? "out" : "failed");
      },
    );
  }, []);

  useEffect(() => {
    // A request the server answers with 401 means the session ended: show the sign-in form.
    setUnauthorizedHandler(() => {
      setExpired(true);
      setAuth("out");
    });
    check();
  }, [check]);

  function toggleTheme() {
    const next = isDark() ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    setDark(next === "dark");
    try {
      localStorage.setItem("hostlint.theme", next);
    } catch {
      // not remembered
    }
  }

  async function logout() {
    try {
      await api.logout();
    } finally {
      setExpired(false);
      setAuth("out");
    }
  }

  if (auth === "checking") return <p className="muted center">{t("loading")}</p>;
  if (auth === "failed")
    return (
      <div className="center">
        <p className="error-text">{t("loadFailed")}</p>
        <button onClick={() => check()}>{t("retry")}</button>
      </div>
    );
  if (auth === "out")
    return (
      <Login
        notice={expired ? t("sessionExpired") : undefined}
        onLogin={() => {
          setExpired(false);
          check(true);
        }}
      />
    );

  return (
    <SessionContext value={session}>
      <ProfileProvider>
        <Shell hash={hash} dark={dark} toggleTheme={toggleTheme} logout={logout} />
      </ProfileProvider>
    </SessionContext>
  );
}

/** Puts the focus on the page itself, where the next Tab goes on from. */
function focusMain() {
  document.getElementById("main")?.focus({ preventScroll: true });
}

/** The skip link moves the focus to the page without changing the address: the router reads the hash. */
function skipToMain(e: MouseEvent<HTMLAnchorElement>) {
  e.preventDefault();
  focusMain();
  document.getElementById("main")?.scrollIntoView();
}

/** The menu beside the page (a bar over it in a narrow window) and the page, once the person is signed in and the profiles are known. */
function Shell({ hash, dark, toggleTheme, logout }: { hash: string; dark: boolean; toggleTheme: () => void; logout: () => void }) {
  const { t, lang, toggle } = useI18n();
  const { list, selected } = useProfile();
  const images = useAsync(() => api.hosts({ kind: "image", limit: 1, staleDays: 7 }), []);
  const [page, arg, arg2] = parseRoute(hash);
  const hostId = Number(arg);
  let view;
  // an image's page is the host page of its row, under Images in the menu
  if ((page === "hosts" || page === "images") && arg && Number.isInteger(hostId) && hostId > 0) view = <HostPage key={hostId} id={hostId} />;
  else if (page === "hosts") view = <HostsPage />;
  else if (page === "matrix") view = <MatrixPage />;
  else if (page === "images") view = <ImagesPage />;
  else if (page === "controls" && arg && arg2) view = <ControlPage key={`${arg}/${arg2}`} profile={arg} id={arg2} />;
  else if (page === "controls") view = <ControlsPage />;
  else if (page === "waivers") view = <WaiversPage />;
  else if (page === "fix") view = <FixPage profile={arg} id={arg2} />;
  else view = <OverviewPage />;
  // the order to fix in and the matrix are views of the controls
  const current = page === "fix" || page === "matrix" ? "controls" : page === "hosts" || page === "controls" || page === "images" || page === "waivers" ? page : "overview";

  // A number beside an entry is what its page lists, and only where that is known already. The host list has the hosts of every profile:
  // how many those are is known when there is one. The controls are of the profile chosen above, which the waivers' page hides.
  const used = list?.profiles.find((p) => p.id === selected);
  const nav: [name: string, href: string, count?: number][] = [
    ["overview", "#/"],
    ["hosts", "#/hosts", list?.profiles.length === 1 ? used?.fleet?.hosts : undefined],
    ["controls", "#/controls", current === "waivers" ? undefined : used?.controls],
    ["waivers", "#/waivers"],
  ];
  // Images show up once CI has pushed one.
  if ((images.data?.total ?? 0) > 0) nav.splice(2, 0, ["images", "#/images", images.data?.total]);

  const menu = useMenu();
  const go = (e: MouseEvent) => {
    if (e.ctrlKey || e.metaKey || e.shiftKey) return; // to another tab: this page stays as it is
    if (menu.open) focusMain(); // the menu goes away with the link in it
    menu.close();
    scrollTo(0, 0);
  };
  return (
    <div className="app">
      {/* the first stop of the keyboard: past the menu, to the page */}
      <a className="skip" href="#main" onClick={skipToMain}>
        {t("skip")}
      </a>
      <header className="rail" ref={menu.header} onBlur={menu.onBlur}>
        <a className="brand" href="#/" onClick={go}>
          <Logo />
          <span>{t("app.name")}</span>
        </a>
        <ProfileSelect everyProfile={current === "waivers"} />
        <button className="menu-button" ref={menu.button} aria-expanded={menu.open} aria-controls="menu" onClick={menu.toggle}>
          <IconMenu /> {t("nav.menu")}
        </button>
        <div id="menu" className={`menu${menu.open ? " open" : ""}`}>
          <nav aria-label={t("nav.main")}>
            {nav.map(([name, href, count]) => (
              <a key={name} href={href} aria-current={current === name ? "page" : undefined} onClick={go}>
                {t(`nav.${name}`)} {count ? <span className="count">{count}</span> : null}
              </a>
            ))}
          </nav>
          <div className="menu-settings">
            {/* the name of the other language, in that language: read out as such */}
            <button onClick={toggle} lang={otherLang(lang)}>
              {t("lang.switch")}
            </button>
            <button onClick={toggleTheme}>{dark ? t("theme.light") : t("theme.dark")}</button>
            {!DEMO && <button onClick={logout}>{t("nav.logout")}</button>}
          </div>
        </div>
      </header>
      <main key={selected} id="main" tabIndex={-1}>
        {DEMO && (
          <p className="demo-banner" role="note">
            {t("demo.banner")}{" "}
            <a href="https://github.com/with-developer/vmsctl#quick-start">{t("demo.install")}</a> · <a href="https://github.com/with-developer/vmsctl">{t("demo.source")}</a>
          </p>
        )}
        {view}
      </main>
    </div>
  );
}

/** The menu that a narrow window folds behind a button (a wide one always shows it, by the style sheet alone). It is open until Escape,
 * which gives the focus back to the button, a click outside, or the focus going on to the page that it covers. */
function useMenu() {
  const [open, setOpen] = useState(false);
  const header = useRef<HTMLElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const close = useCallback(() => setOpen(false), []);
  useEffect(() => {
    if (!open) return;
    const key = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      close();
      button.current?.focus();
    };
    const press = (e: PointerEvent) => {
      if (!header.current?.contains(e.target as Node)) close();
    };
    document.addEventListener("keydown", key);
    document.addEventListener("pointerdown", press);
    return () => {
      document.removeEventListener("keydown", key);
      document.removeEventListener("pointerdown", press);
    };
  }, [open, close]);
  const onBlur = (e: FocusEvent) => {
    if (e.relatedTarget && !header.current?.contains(e.relatedTarget)) close();
  };
  return { open, close, toggle: () => setOpen((v) => !v), header, button, onBlur };
}

/** The profile whose numbers the pages show. The box is drawn here, with what the profile was used on under its name; the select over
 * it is the browser's own, unseen. A page that is of every profile says so in its place. */
function ProfileSelect({ everyProfile }: { everyProfile: boolean }) {
  const { t } = useI18n();
  const { list, selected, select } = useProfile();
  const used = list?.profiles.find((p) => p.id === selected);
  if (!list || !used) return null; // nothing has reported yet
  if (everyProfile)
    return (
      <div className="profile-box">
        <span className="profile-name">{t("profile.every")}</span>
        <span className="profile-use">{t("profile.everyHelp")}</span>
      </div>
    );
  const several = list.profiles.length > 1;
  return (
    <div className={`profile-box${several ? " profile-select" : ""}`}>
      <span className="profile-name" aria-hidden={several}>
        {used.id}
      </span>
      <span className="profile-use" aria-hidden={several}>
        {profileUse(used, t)}
      </span>
      {several && (
        <>
          <IconExpand />
          <select value={selected} onChange={(e) => select(e.target.value)} aria-label={t("profile.label")}>
            {list.profiles.map((p) => (
              <option key={p.id} value={p.id}>
                {p.id} ({profileUse(p, t)})
              </option>
            ))}
          </select>
        </>
      )}
    </div>
  );
}
