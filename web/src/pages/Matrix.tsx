import { useMemo, useState } from "react";
import { api } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { Await, ControlFilters, Empty, PageHeader, Skeleton } from "../components/ui";
import { IconDownload, IconSearch } from "../components/icons";
import { ctitle, filterChoices, matchesControl } from "../lib/format";
import { STATUSES, type Matrix, type Status } from "../lib/types";
import { STALE_DAYS } from "./Overview";

const LETTER: Record<string, Status | "-"> = { F: "FAIL", E: "ERROR", M: "MANUAL", W: "WAIVED", P: "PASS", N: "NOT_APPLICABLE", "-": "-" };
const ROWS = 60;

export function MatrixPage() {
  const { t, lang } = useI18n();
  const state = useAsync(() => api.matrix(STALE_DAYS), []);
  return (
    <>
      <PageHeader
        title={t("matrix.title")}
        subtitle={t("matrix.subtitle")}
        actions={
          DEMO ? undefined : (
            <a className="button" href={api.matrixCSV(STALE_DAYS, lang)} download>
              <IconDownload /> {t("hosts.export")}
            </a>
          )
        }
      />
      <Await state={state} skeleton={<div className="card"><Skeleton height={300} /></div>}>
        {(m) =>
          m.hosts.length === 0 ? (
            <>
              {m.other ? <p className="muted small">{t("profile.other", { n: m.other })}</p> : null}
              <Empty>{t("overview.empty")}</Empty>
            </>
          ) : (
            <>
              {m.other ? <p className="muted small">{t("profile.other", { n: m.other })}</p> : null}
              <Heatmap matrix={m} />
            </>
          )
        }
      </Await>
    </>
  );
}

function Heatmap({ matrix }: { matrix: Matrix }) {
  const { t, lang } = useI18n();
  const [rows, setRows] = useState(ROWS);
  const [q, setQ] = useState("");
  const [tip, setTip] = useState<{ x: number; y: number; text: string } | null>(null);
  // The hosts that match the filter, in the matrix's order: a cell's row number is its place in this list.
  const matching = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return needle ? matrix.hosts.filter((h) => h.name.toLowerCase().includes(needle)) : matrix.hosts;
  }, [matrix.hosts, q]);
  const hosts = useMemo(() => matching.slice(0, rows), [matching, rows]);
  const choices = useMemo(() => filterChoices(matrix.controls), [matrix.controls]);
  const [severity, setSeverity] = useState("");
  const [area, setArea] = useState("");
  // The columns shown, each with its place in the matrix: a host's statuses are in the matrix's order.
  const columns = useMemo(
    () => matrix.controls.map((c, i) => ({ c, i })).filter(({ c }) => matchesControl(c, { q: "", severity, area })),
    [matrix.controls, severity, area],
  );

  function over(e: React.MouseEvent<HTMLTableElement>) {
    const cell = (e.target as HTMLElement).closest<HTMLElement>("td[data-r]");
    if (!cell) return setTip(null);
    const h = hosts[Number(cell.dataset.r)];
    const c = matrix.controls[Number(cell.dataset.c)];
    const status = LETTER[h.statuses[Number(cell.dataset.c)]];
    const rect = cell.getBoundingClientRect();
    setTip({ x: rect.left + rect.width / 2, y: rect.top, text: `${h.name} · ${c.id} ${ctitle(c, lang)} · ${status === "-" ? "–" : t(`status.${status}`)}` });
  }
  function click(e: React.MouseEvent<HTMLTableElement>) {
    const cell = (e.target as HTMLElement).closest<HTMLElement>("td[data-r]");
    if (cell) location.hash = `#/hosts/${hosts[Number(cell.dataset.r)].id}`;
  }

  return (
    <section className="card flush">
      <div className="toolbar pad">
        <label className="search">
          <IconSearch />
          <input
            type="search"
            placeholder={t("matrix.search")}
            aria-label={t("matrix.search")}
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setRows(ROWS);
            }}
          />
        </label>
        <ControlFilters className="toolbar-selects" {...choices} severity={severity} area={area} onSeverity={setSeverity} onArea={setArea} />
      </div>
      <div className="matrix-legend">
        {STATUSES.map((s) => (
          <span key={s}>
            <span className={`dot s-${s}`} /> {t(`status.${s}`)}
          </span>
        ))}
        <span className="muted small push">{t("matrix.legend")}</span>
      </div>
      <div className="matrix-scroll">
        <table className="matrix" onMouseOver={over} onMouseLeave={() => setTip(null)} onClick={click}>
          <thead>
            <tr>
              <th className="corner">
                <span className="sr-only">{t("matrix.title")}</span>
              </th>
              {columns.map(({ c }) => (
                <th key={`${c.profile}/${c.id}`} className="col">
                  <a href={`#/controls/${c.profile}/${c.id}`} title={ctitle(c, lang)}>
                    <span>{c.id}</span>
                  </a>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {hosts.map((h, r) => (
              <tr key={h.id}>
                <th className="rowhead">
                  <a href={`#/hosts/${h.id}`} onClick={(e) => e.stopPropagation()}>
                    {h.name}
                  </a>
                </th>
                {columns.map(({ i }) => (
                  <td key={i} data-r={r} data-c={i} className={`cell m-${h.statuses[i]}`} />
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {matching.length === 0 && <p className="muted small tablefoot">{t("hosts.none")}</p>}
      {columns.length === 0 && <p className="muted small tablefoot">{t("controls.noMatch")}</p>}
      {rows < matching.length && (
        <div className="tablefoot">
          <span className="muted small">{t("hosts.showing", { n: hosts.length, total: matching.length })}</span>
          <button onClick={() => setRows((n) => n + ROWS)}>{t("matrix.moreHosts")}</button>
        </div>
      )}
      {tip && (
        <div className="tooltip" style={{ left: tip.x, top: tip.y }} role="tooltip">
          {tip.text}
        </div>
      )}
    </section>
  );
}
