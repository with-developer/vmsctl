import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";
import { useAsync } from "../lib/hooks";
import { type Translate, useI18n } from "../lib/i18n";
import { Await, ControlFilters, Empty, ExportLink, ImagesOnly, NoResults, PageHeader, Skeleton, useNoResults } from "../components/ui";
import { IconSearch } from "../components/icons";
import { imagesOnly, useProfile } from "../lib/profile";
import { controlAddress, ctitle, filterChoices, matchesControl, matrixAddress, parseMatrixView } from "../lib/format";
import { useListAddress } from "../lib/listAddress";
import { clampPlace, rovingMove, type Place } from "../lib/roving";
import { STATUSES, type Matrix, type MatrixControl, type MatrixHost, type Status } from "../lib/types";
import { STALE_DAYS } from "./Overview";

const LETTER: Record<string, Status | "-"> = { F: "FAIL", E: "ERROR", M: "MANUAL", W: "WAIVED", P: "PASS", N: "NOT_APPLICABLE", "-": "-" };
const ROWS = 60;

export function MatrixPage() {
  const { t, lang } = useI18n();
  const state = useAsync(() => api.matrix(STALE_DAYS), []);
  const nothing = useNoResults();
  const { list, selected } = useProfile();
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
  const choices = useMemo(() => filterChoices(state.data?.controls ?? []), [state.data]);
  // a severity or area the controls do not have filters nothing: the select could not clear it (until they are known, the address's)
  const known = state.data !== null;
  const filters = {
    ...choices,
    severity: !known || choices.severities.includes(severity) ? severity : "",
    area: !known || choices.areas.includes(area) ? area : "",
    onSeverity: setSeverity,
    onArea: setArea,
  };
  return (
    <>
      <PageHeader
        title={t("matrix.title")}
        subtitle={t("matrix.subtitle")}
        actions={
          DEMO ? undefined : (
            // the export has a row for each host of the matrix: none, only its header row (not known while it reloads)
            <ExportLink href={api.matrixCSV(STALE_DAYS, lang, filters.severity, filters.area)} empty={!state.loading && state.data?.hosts.length === 0} />
          )
        }
      />
      <Await state={state} skeleton={<div className="card"><Skeleton height={300} /></div>}>
        {(m) =>
          m.hosts.length === 0 ? (
            <>
              {imagesOnly(list, selected) ? (
                <Empty>
                  <ImagesOnly text={t("matrix.imagesOnly")} />
                  {m.other ? <p className="small">{t("profile.other", { n: m.other })}</p> : null}
                </Empty>
              ) : m.other ? (
                <Empty>{t("profile.other", { n: m.other })}</Empty>
              ) : nothing ? (
                <NoResults />
              ) : (
                <Empty>{t("hosts.none")}</Empty>
              )}
            </>
          ) : (
            <>
              {m.other ? <p className="muted small">{t("profile.other", { n: m.other })}</p> : null}
              <Heatmap matrix={m} filters={filters} />
            </>
          )
        }
      </Await>
    </>
  );
}

/** A status letter of the matrix in words, as the legend says it (no result: a dash on screen). */
function statusText(letter: string, t: Translate): string {
  const status = LETTER[letter];
  return status === "-" || status === undefined ? t("matrix.noResult") : t(`status.${status}`);
}

/** The place in the grid of a cell of the matrix's table, or of the link in it: the header row and the host column count. */
function placeOf(el: HTMLElement): Place | null {
  const cell = el.closest<HTMLTableCellElement>("td, th");
  const row = cell?.parentElement;
  return cell && row instanceof HTMLTableRowElement ? { row: row.rowIndex, col: cell.cellIndex } : null;
}

/** What takes the focus at a place: a header's link, or the cell itself. */
function focusable(table: HTMLTableElement | null, at: Place): HTMLElement | null {
  const cell = table?.rows[at.row]?.cells[at.col];
  return cell?.querySelector("a") ?? cell ?? null;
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

type Filters = { severities: string[]; areas: string[]; severity: string; area: string; onSeverity: (s: string) => void; onArea: (a: string) => void };

function Heatmap({ matrix, filters }: { matrix: Matrix; filters: Filters }) {
  const { t, lang } = useI18n();
  const [rows, setRows] = useState(ROWS);
  const [q, setQ] = useState("");
  const [tip, setTip] = useState<{ x: number; y: number; text: string } | null>(null);
  const columns = useMemo(() => matrixColumns(matrix.controls, filters.severity, filters.area), [matrix.controls, filters.severity, filters.area]);
  // The hosts that match the search, those that fail most of the columns shown first: a cell's row number is its place in this list.
  const matching = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const found = needle ? matrix.hosts.filter((h) => h.name.toLowerCase().includes(needle)) : matrix.hosts;
    return columns.length === matrix.controls.length ? found : failingFirst(found, columns);
  }, [matrix.hosts, matrix.controls.length, q, columns]);
  const hosts = useMemo(() => matching.slice(0, rows), [matching, rows]);

  // The grid is one tab stop: the arrows move the focus from cell to cell, over the headers too (row 0 the controls, column 0
  // the hosts), and the one place that can take the focus by Tab is the last one focused (the WAI-ARIA grid pattern).
  const table = useRef<HTMLTableElement>(null);
  const [active, setActive] = useState<Place>({ row: 1, col: 1 });
  const at = clampPlace(active, hosts.length + 1, columns.length + 1);
  const stop = (row: number, col: number) => (at.row === row && at.col === col ? 0 : -1);

  // each status letter in words once, not once a cell
  const words = useMemo(() => Object.fromEntries(Object.keys(LETTER).map((l) => [l, statusText(l, t)])), [t]);
  // a WAIVED cell says where its waiver is
  const waived = useMemo(() => ({ host: `${words.W} (${t("swaiver.source.host")})`, server: `${words.W} (${t("swaiver.source.server")})` }), [words, t]);
  const cellText = (h: MatrixHost, i: number) => (h.statuses[i] === "W" ? waived[h.waivedOnServer?.includes(i) ? "server" : "host"] : (words[h.statuses[i]] ?? words["-"]));

  // the explanation of a cell, under the pointer or the focus
  function showTip(target: EventTarget | null) {
    const cell = (target as HTMLElement | null)?.closest<HTMLElement>("td[data-r]");
    if (!cell) return setTip(null);
    const h = hosts[Number(cell.dataset.r)];
    const c = matrix.controls[Number(cell.dataset.c)];
    const rect = cell.getBoundingClientRect();
    setTip({ x: rect.left + rect.width / 2, y: rect.top, text: `${h.name} · ${c.id} ${ctitle(c, lang)} · ${cellText(h, Number(cell.dataset.c))}` });
  }
  // The tip is fixed on the screen: a scroll (of the matrix, by the keyboard's moves too, or of the page) takes it back to the
  // focused cell, or away when the pointer put it there.
  const tipShown = tip !== null;
  useEffect(() => {
    if (!tipShown) return;
    const follow = () => {
      const focusedCell = table.current?.contains(document.activeElement) ? document.activeElement : null;
      showTip(focusedCell);
    };
    addEventListener("scroll", follow, true);
    return () => removeEventListener("scroll", follow, true);
  });
  function open(target: EventTarget): boolean {
    const cell = (target as HTMLElement).closest<HTMLElement>("td[data-r]");
    if (cell) location.hash = `#/hosts/${hosts[Number(cell.dataset.r)].id}`;
    return cell !== null;
  }
  function keyDown(e: React.KeyboardEvent<HTMLTableElement>) {
    const from = placeOf(e.target as HTMLElement);
    if (!from) return;
    // a cell opens its host as a click does; a header's link follows itself
    if (e.key === "Enter" && open(e.target)) return e.preventDefault();
    const to = rovingMove(e, from, hosts.length + 1, columns.length + 1);
    if (!to) return;
    e.preventDefault();
    setActive(to);
    const el = focusable(table.current, to);
    el?.focus();
    if (el) clearOfHosts(el);
  }
  // The column of hosts sticks to the left, as wide as their longest name: a cell the keyboard moves to scrolls out from under it.
  function clearOfHosts(el: HTMLElement) {
    const box = el.closest<HTMLElement>(".matrix-scroll");
    const hostsColumn = table.current?.rows[0]?.cells[0];
    if (!box || !hostsColumn || el.closest("th.rowhead, th.corner")) return;
    const under = hostsColumn.getBoundingClientRect().right - el.getBoundingClientRect().left;
    if (under > 0) box.scrollLeft -= under + 4;
  }
  function focused(e: React.FocusEvent<HTMLTableElement>) {
    const place = placeOf(e.target as HTMLElement);
    if (place) setActive(place);
    showTip(e.target);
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
        <ControlFilters className="toolbar-selects" {...filters} />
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
          <div className="matrix-wide">
            <table
              ref={table}
              className="matrix"
              role="grid"
              aria-label={t("matrix.title")}
              onMouseOver={(e) => showTip(e.target)}
              onMouseLeave={() => setTip(null)}
              onClick={(e) => open(e.target)}
              onKeyDown={keyDown}
              onFocus={focused}
              onBlur={(e) => !e.currentTarget.contains(e.relatedTarget) && setTip(null)}
            >
              <thead>
                <tr role="row">
                  <th className="corner" role="columnheader" tabIndex={stop(0, 0)}>
                    <span className="sr-only">{t("hosts.name")}</span>
                  </th>
                  {columns.map(({ c }, k) => (
                    <th key={`${c.profile}/${c.id}`} className="col" role="columnheader">
                      <a href={controlAddress(c.profile, c.id)} title={ctitle(c, lang)} tabIndex={stop(0, k + 1)}>
                        <span>{c.id}</span>
                      </a>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {hosts.map((h, r) => (
                  <tr key={h.id} role="row">
                    <th className="rowhead" role="rowheader">
                      <a href={`#/hosts/${h.id}`} onClick={(e) => e.stopPropagation()} tabIndex={stop(r + 1, 0)}>
                        {h.name}
                      </a>
                    </th>
                    {columns.map(({ c, i }, k) => (
                      <td
                        key={i}
                        data-r={r}
                        data-c={i}
                        className={`cell m-${h.statuses[i]}`}
                        role="gridcell"
                        tabIndex={stop(r + 1, k + 1)}
                        aria-label={`${h.name}, ${c.id}, ${cellText(h, i)}`}
                      />
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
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
