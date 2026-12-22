import { type MouseEvent, type ReactElement, useCallback, useEffect, useState } from "react";
import { api, setUnauthorizedHandler } from "./lib/api";
import { useAsync, useHash } from "./lib/hooks";
import { ProfileProvider, useProfile } from "./lib/profile";
import { otherLang, useI18n } from "./lib/i18n";
import { SessionContext } from "./lib/session";
import type { Session } from "./lib/types";
import { hostsAddress, imagesAddress, parseHostsView, parseImagesView, parseRoute, profileUse } from "./lib/format";
import { lastListAddress } from "./lib/listAddress";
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
import { IconBox, IconGlobe, IconGrid, IconList, IconLogout, IconMoon, IconOverview, IconSearch, IconServer, IconShield, IconSun, IconWaiver, IconWrench } from "./components/icons";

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

/** The skip link moves the focus to the page without changing the address: the router reads the hash. */
function skipToMain(e: MouseEvent<HTMLAnchorElement>) {
  e.preventDefault();
  const main = document.getElementById("main");
  main?.focus();
  main?.scrollIntoView();
}

/** The top bar and the page, once the person is signed in and the profiles are known. */
function Shell({ hash, dark, toggleTheme, logout }: { hash: string; dark: boolean; toggleTheme: () => void; logout: () => void }) {
  const { t, lang, toggle } = useI18n();
  const { list, selected, select } = useProfile();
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
  const current = page === "hosts" || page === "matrix" || page === "controls" || page === "images" || page === "fix" || page === "waivers" ? page : "overview";
  const searchImages = current === "images"; // on the images, the top search looks for images

  const nav: [string, string, string, ReactElement][] = [
    ["overview", "#/", t("nav.overview"), <IconOverview key="o" />],
    ["fix", "#/fix", t("nav.fix"), <IconWrench key="f" />],
    ["hosts", "#/hosts", t("nav.hosts"), <IconServer key="h" />],
    ["controls", "#/controls", t("nav.controls"), <IconList key="c" />],
    ["matrix", "#/matrix", t("nav.matrix"), <IconGrid key="m" />],
    ["waivers", "#/waivers", t("nav.waivers"), <IconWaiver key="w" />],
  ];
  // Images show up once CI has pushed one.
  if ((images.data?.total ?? 0) > 0) nav.splice(3, 0, ["images", "#/images", t("nav.images"), <IconBox key="i" />]);

  return (
    <div className="app">
      {/* the first stop of the keyboard: past the dozen of the top bar, to the page */}
      <a className="skip" href="#main" onClick={skipToMain}>
        {t("skip")}
      </a>
      <header className="topbar">
        <div className="topbar-in">
          <a className="brand" href="#/">
            <IconShield size={22} />
            <span>{t("app.name")}</span>
          </a>
          <nav className="topnav" aria-label={t("nav.section")}>
            {nav.map(([key, href, label, icon]) => (
              <a key={key} href={href} aria-current={current === key ? "page" : undefined}>
                {icon}
                <span>{label}</span>
              </a>
            ))}
          </nav>
          <div className="topbar-tools">
            {list && list.profiles.length > 1 && (
              <div className="profile-select">
                <label htmlFor="profile" className="sr-only">
                  {t("profile.label")}
                </label>
                <select id="profile" value={selected} onChange={(e) => select(e.target.value)} title={t("profile.label")}>
                  {list.profiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.id} ({profileUse(p, t)})
                    </option>
                  ))}
                </select>
              </div>
            )}
            <form
              className="topsearch search"
              role="search"
              onSubmit={(e) => {
                e.preventDefault();
                const q = String(new FormData(e.currentTarget).get("q") ?? "").trim();
                // the list's own filters stay; the list's search box takes the text from here, so this one empties
                location.hash = searchImages
                  ? imagesAddress({ ...parseImagesView(lastListAddress("images")), q })
                  : hostsAddress({ ...parseHostsView(lastListAddress("hosts")), q });
                e.currentTarget.reset();
              }}
            >
              <IconSearch />
              <input type="search" name="q" placeholder={t(searchImages ? "top.searchImages" : "top.search")} aria-label={t(searchImages ? "top.searchImages" : "top.search")} />
            </form>
            <button className="ghost icon-only" onClick={toggleTheme} aria-label={dark ? t("theme.light") : t("theme.dark")} title={dark ? t("theme.light") : t("theme.dark")}>
              {dark ? <IconSun /> : <IconMoon />}
            </button>
            {/* the name of the other language, in that language: read out as such */}
            <button className="ghost lang-switch" onClick={toggle} aria-label={t("lang.switch")} title={t("lang.switch")} lang={otherLang(lang)}>
              <IconGlobe />
              <span>{t("lang.switch")}</span>
            </button>
            {!DEMO && (
              <button className="ghost icon-only" onClick={logout} aria-label={t("nav.logout")} title={t("nav.logout")}>
                <IconLogout />
              </button>
            )}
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
