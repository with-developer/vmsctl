import { type FocusEvent, type MouseEvent, useCallback, useEffect, useRef, useState } from "react";
import { api, problemText, setUnauthorizedHandler } from "./lib/api";
import { useHash } from "./lib/hooks";
import { ProfileProvider, useProfile } from "./lib/profile";
import { otherLang, useI18n } from "./lib/i18n";
import { SessionContext } from "./lib/session";
import type { Session } from "./lib/types";
import { pageExists, parseRoute, profileUse } from "./lib/format";
import { isDark, watchSystemTheme } from "./lib/theme";
import { Gate, Login } from "./pages/Login";
import { OverviewPage } from "./pages/Overview";
import { HostsPage } from "./pages/Hosts";
import { HostPage } from "./pages/Host";
import { MatrixPage } from "./pages/Matrix";
import { ImagesPage } from "./pages/Images";
import { ControlPage, ControlsPage } from "./pages/Controls";
import { FixPage } from "./pages/Fix";
import { WaiversPage } from "./pages/Waivers";
import { Select } from "./components/fields";
import { Empty, Loading, PageHeader, Skeleton } from "./components/ui";
import { IconExpand, IconMenu, Logo } from "./components/icons";

type Auth = "checking" | "in" | "out" | "failed";

export function App() {
  const { t, lang } = useI18n();
  const hash = useHash();
  const [auth, setAuth] = useState<Auth>("checking");
  const [notice, setNotice] = useState<"" | "sessionExpired" | "login.noCookie">(""); // why the sign-in form is back
  const [failure, setFailure] = useState<unknown>(null);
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
        if (signedIn && e.status === 401) setNotice("login.noCookie"); // the browser did not keep the session it was just given
        setFailure(e);
        setAuth(e.status === 401 ? "out" : "failed");
      },
    );
  }, []);

  useEffect(() => {
    // A request the server answers with 401 means the session ended: show the sign-in form.
    setUnauthorizedHandler(() => {
      setNotice("sessionExpired");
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
      setNotice("");
      setAuth("out");
    }
  }

  if (auth === "checking") return <p className="muted center waiting">{t("loading")}</p>;
  if (auth === "failed")
    return (
      <Gate>
        <h1>{t("gate.failed")}</h1>
        <p className="muted" role="alert">{problemText(failure, t) || t("error")}</p>
        <button className="primary wide" onClick={() => check()}>
          {t("retry")}
        </button>
      </Gate>
    );
  if (auth === "out")
    return (
      <Login
        notice={notice && t(notice)}
        onLogin={() => {
          setNotice("");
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

/** The menu beside the page (a bar over it in a narrow window) and the page, once the person is signed in. The frame is there at once; the
 * page asks for its answers when the profile to ask about is known. */
function Shell({ hash, dark, toggleTheme, logout }: { hash: string; dark: boolean; toggleTheme: () => void; logout: () => void }) {
  const { t, lang, toggle } = useI18n();
  const { ready, list, selected } = useProfile();
  const [page, arg, arg2] = parseRoute(hash);
  const hostId = Number(arg);
  // the order to fix in and the matrix are views of the controls
  const current = !pageExists(hash) ? "" : page === "fix" || page === "matrix" ? "controls" : (page ?? "overview");
  let view;
  if (!current) view = <NotFoundPage />;
  else if (!ready)
    view = (
      <Loading>
        <PageHeader title={t(`nav.${current}`)} find={false} />
      </Loading>
    );
  // an image's page is the host page of its row, under Images in the menu
  else if ((page === "hosts" || page === "images") && arg) view = <HostPage key={hostId} id={hostId} />;
  else if (page === "hosts") view = <HostsPage />;
  else if (page === "matrix") view = <MatrixPage />;
  else if (page === "images") view = <ImagesPage />;
  else if (page === "controls" && arg && arg2) view = <ControlPage key={`${arg}/${arg2}`} profile={arg} id={arg2} />;
  else if (page === "controls") view = <ControlsPage />;
  else if (page === "waivers") view = <WaiversPage />;
  else if (page === "fix") view = <FixPage profile={arg} id={arg2} />;
  else view = <OverviewPage />;

  // A number beside an entry is what its page lists. The host list has the hosts of every profile; the controls are of the profile
  // chosen above, which the waivers' page hides.
  const used = list?.profiles.find((p) => p.id === selected);
  const nav: [name: string, href: string, count?: number][] = [
    ["overview", "#/"],
    ["hosts", "#/hosts", list?.hosts],
    ["controls", "#/controls", current === "waivers" ? undefined : used?.controls],
    ["waivers", "#/waivers"],
  ];
  // Images show up once CI has pushed one.
  if (list?.images) nav.splice(2, 0, ["images", "#/images", list.images]);

  // the page of a control can be of another profile than the chosen one (a link from a waiver): it says its own, and print leaves this one out
  const otherProfile = page === "controls" && !!arg2 && arg !== selected;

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
      <header className={`rail${otherProfile ? " other-profile" : ""}`} ref={menu.header} onBlur={menu.onBlur}>
        <a className="brand" href="#/" onClick={go}>
          <Logo />
          <span>{t("app.name")}</span>
        </a>
        <ProfileSelect everyProfile={current === "waivers"} />
        <button className="menu-button" ref={menu.button} aria-expanded={menu.open} aria-controls="menu" onClick={menu.toggle}>
          <IconMenu /> {t("nav.menu")}
        </button>
        <div id="menu" className={`menu${menu.open ? " open" : ""}`}>
          {/* the entries wait a moment for the profiles, which say whether there are images: none moves when they come */}
          <nav aria-label={t("nav.main")} className={ready ? undefined : "waiting"}>
            {nav.map(([name, href, count]) => (
              <a key={name} href={href} aria-current={current === name ? "page" : undefined} onClick={go}>
                {t(`nav.${name}`)} {count ? <span className="count">{count.toLocaleString(lang)}</span> : null}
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
            <a href="https://github.com/with-developer/vmsctl#try-it-in-30-seconds">{t("demo.install")}</a> · <a href="https://github.com/with-developer/vmsctl">{t("demo.source")}</a>
          </p>
        )}
        {view}
      </main>
    </div>
  );
}

/** An address that no page has, as a mistyped or cut-off link does. */
function NotFoundPage() {
  const { t } = useI18n();
  return (
    <>
      <PageHeader title={t("page.notFound")} />
      <Empty>
        <p>{t("page.notFoundHelp")}</p>
        <a className="go" href="#/">
          {t("page.toOverview")}
        </a>
      </Empty>
    </>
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

/** The profile whose numbers the pages show, with what it was used on under its name. A page that is of every profile says so in its place. */
function ProfileSelect({ everyProfile }: { everyProfile: boolean }) {
  const { t } = useI18n();
  const { ready, list, selected, select } = useProfile();
  const used = list?.profiles.find((p) => p.id === selected);
  if (!ready)
    return (
      <div className="profile-box">
        <Loading>
          <Skeleton box={19} />
        </Loading>
      </div>
    );
  if (!list || !used) return null; // nothing has reported yet
  if (everyProfile)
    return (
      <div className="profile-box">
        <span className="profile-name">{t("profile.every")}</span>
        <span className="profile-use">{t("profile.everyHelp")}</span>
      </div>
    );
  const several = list.profiles.length > 1;
  const box = (
    <>
      <span className="profile-name">{used.id}</span>
      <span className="profile-use">{profileUse(used, t)}</span>
    </>
  );
  if (!several) return <div className="profile-box">{box}</div>;
  return (
    <Select className="profile-select" label={t("profile.label")} value={selected} options={list.profiles.map((p) => [p.id, p.id, profileUse(p, t)])} onChange={select}>
      <span className="profile-box">{box}</span>
      <IconExpand />
    </Select>
  );
}
