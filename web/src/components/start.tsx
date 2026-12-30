import { useI18n } from "../lib/i18n";
import { Command, Inline } from "./ui";

/** The first run: no host has reported yet, so the page says how to send a result, with this server's own address filled in. */
export function GettingStarted() {
  const { t } = useI18n();
  const server = location.origin;
  return (
    <section className="start">
      <div>
        <h2 className="headline">{t("head.none")}</h2>
        <p className="lead">{t("start.lead")}</p>
      </div>
      <ol>
        <li>
          <h3>{t("start.step1")}</h3>
          <Command text="vmsctl server token create --name web-01 --host web-01" />
          <p className="muted small"><Inline text={t("start.step1Note")} /></p>
        </li>
        <li>
          <h3>{t("start.step2")}</h3>
          <Command text={`sudo VMSCTL_TOKEN=hlt_ing_… vmsctl scan --push ${server}`} />
          <p className="muted small">
            <Inline text={`${t("start.step2Note")}${server.startsWith("https:") ? ` ${t("start.pinNote")}` : ""}`} />
          </p>
        </li>
        <li>
          <h3>{t("start.step3")}</h3>
          <button onClick={() => location.reload()}>{t("start.reload")}</button>
        </li>
      </ol>
      <div className="start-demo">
        <h3>{t("start.demo")}</h3>
        <Command text="vmsctl server demo" />
      </div>
    </section>
  );
}
