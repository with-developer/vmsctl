import { useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError, problemText } from "../lib/api";
import { useI18n } from "../lib/i18n";
import { Logo } from "../components/icons";
import { otherLang } from "../lib/i18n";
import { Command } from "../components/ui";

/** What is there before the dashboard is: the sign-in, or that the server could not say who is asking. */
export function Gate({ children }: { children: ReactNode }) {
  const { t, lang, toggle } = useI18n();
  return (
    <main className="login">
      <button className="lang ghost" onClick={toggle} lang={otherLang(lang)}>
        {t("lang.switch")}
      </button>
      <div className="login-box">
        <p className="brand">
          <Logo />
          {t("app.name")}
        </p>
        {children}
      </div>
    </main>
  );
}

/** The scopes of the tokens that open the dashboard, each allowing what the one before does and more; one for sending results does not. */
const SCOPES = ["api", "operator", "admin"] as const;

export function Login({ onLogin, notice }: { onLogin: () => void; notice?: string }) {
  const { t } = useI18n();
  const [token, setToken] = useState("");
  const [error, setError] = useState<{ text: string; help?: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [scope, setScope] = useState<(typeof SCOPES)[number]>("api");
  const input = useRef<HTMLInputElement>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.login(token.trim());
      setToken("");
      onLogin();
    } catch (err) {
      const status = err instanceof ApiError ? err.status : -1;
      setError(status === 401 ? { text: t("login.failed"), help: t("login.failedHelp") } : { text: status === 429 ? t("login.tooMany") : problemText(err, t) || t("error") });
      input.current?.focus();
    } finally {
      setBusy(false);
    }
  }

  return (
    <Gate>
      <form className="login-form" onSubmit={submit}>
        <h1>{t("login.title")}</h1>
        {notice && !error && (
          <p className="notice small" role="status">
            {notice}
          </p>
        )}
        <label htmlFor="token">{t("login.token")}</label>
        <input
          ref={input}
          id="token"
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={token}
          onChange={(e) => setToken(e.target.value)}
          placeholder="hlt_…"
          autoFocus
          required
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? "login-error" : undefined}
        />
        {error && (
          <div className="notice error small" role="alert" id="login-error">
            <p>{error.text}</p>
            {error.help && <p className="muted">{error.help}</p>}
          </div>
        )}
        <button type="submit" className="primary wide" disabled={busy || token.trim() === ""}>
          {t("login.submit")}
        </button>
      </form>
      <section className="login-help" aria-labelledby="login-help">
        <h2 id="login-help">{t("login.noToken")}</h2>
        <p className="muted small">{t("login.make")}</p>
        <div className="segmented" role="group" aria-label={t("login.scope")}>
          {SCOPES.map((s) => (
            <button key={s} aria-pressed={scope === s} onClick={() => setScope(s)}>
              {t(`login.scope.${s}`)}
            </button>
          ))}
        </div>
        <Command text={`vmsctl server token create --scope ${scope} --name dashboard`} />
        <p className="muted small">{t(`login.may.${scope}`)}</p>
      </section>
    </Gate>
  );
}
