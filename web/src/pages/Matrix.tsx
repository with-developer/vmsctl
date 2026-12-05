import { useMemo, useState } from "react";
import { api } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { useI18n } from "../lib/i18n";
import { Await, ControlFilters, Empty, PageHeader, Skeleton } from "../components/ui";
import { IconDownload, IconSearch } from "../components/icons";
import { ctitle, filterChoices, matchesControl, matrixAddress, parseMatrixView } from "../lib/format";
import { useListAddress } from "../lib/listAddress";
import { STATUSES, type Matrix, type MatrixControl, type MatrixHost, type Status } from "../lib/types";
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

/** The columns of the matrix that pass the filters, each with its place in the matrix: a host's statuses are in the matrix's order. */
export function matrixColumns(controls: MatrixControl[], severity: string, area: string): { c: MatrixControl; i: number }[] {
  return controls.map((c, i) => ({ c, i })).filter(({ c }) => matchesControl(c, { q: "", severity, area }));
}

/** The hosts, those with the most FAIL in these columns first; otherwise in the matrix's order (most FAIL over every control first). */
export function failingFirst(hosts: MatrixHost[], columns: { i: number }[]): MatrixHost[] {
  const fails = new Map(hosts.map((h) => [h.id, columns.filter(({ i }) => h.statuses[i] === "F").length]));
  return [...hosts].sort((a, b) => (fails.get(b.id) ?? 0) - (fails.get(a.id) ?? 0));
}

function Heatmap({ matrix }: { matrix: Matrix }) {
  const { t, lang } = useI18n();
  const [rows, setRows] = useState(ROWS);
  const [q, setQ] = useState("");
  const [tip, setTip] = useState<{ x: number; y: number; text: string } | null>(null);
  // The hosts that match the filter, in the matrix's order: a cell's row number is its place in this list.
  const choices = useMemo(() => filterChoices(matrix.controls), [matrix.controls]);
  const [initial] = useState(() => parseMatrixView(location.hash));
  const [severity, setSeverity] = useState(initial.severity);
  const [area, setArea] = useState(initial.area);
  // The column filters are in the address: back from a host opened from a cell, the matrix is filtered as it was.
  useListAddress(
    "matrix",
    { severity, area },
    (v) => {
      setSeverity(v.severity);
      setArea(v.area);
    },
    parseMatrixView,
    matrixAddress,
  );
  const shownSeverity = choices.severities.includes(severity) ? severity : "";
  const shownArea = choices.areas.includes(area) ? area : "";
  const columns = useMemo(() => matrixColumns(matrix.controls, shownSeverity, shownArea), [matrix.controls, shownSeverity, shownArea]);
  // The hosts that match the search, those that fail most of the columns shown first: a cell's row number is its place in this list.
  const matching = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const found = needle ? matrix.hosts.filter((h) => h.name.toLowerCase().includes(needle)) : matrix.hosts;
    return columns.length === matrix.controls.length ? found : failingFirst(found, columns);
  }, [matrix.hosts, matrix.controls.length, q, columns]);
  const hosts = useMemo(() => matching.slice(0, rows), [matching, rows]);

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
      {columns.length > 0 && (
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
      )}
      {columns.length === 0 ? (
        <p className="muted small tablefoot">{t("controls.noMatch")}</p>
      ) : (
        matching.length === 0 && <p className="muted small tablefoot">{t("hosts.none")}</p>
      )}
      {columns.length > 0 && rows < matching.length && (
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
