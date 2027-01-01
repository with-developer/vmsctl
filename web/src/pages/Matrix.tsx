import { type ReactNode, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";
import { useAsync, usePrinting } from "../lib/hooks";
import { type Translate, useI18n } from "../lib/i18n";
import { Await, ControlFilters, ControlsHeader, ExportLink, Lines, Loading, NoHosts, NoMatch, NoResults, Skeleton, ToolsSkeleton, SearchBox, Sign, useNoResults } from "../components/ui";
import { useProfile } from "../lib/profile";
import { controlAddress, ctitle, filterChoices, matchesControl, matrixAddress, parseMatrixView } from "../lib/format";
import { controlKey, hostAddress } from "../lib/hostView";
import { useListAddress } from "../lib/listAddress";
import { clampPlace, rovingMove, type Place } from "../lib/roving";
import { STATUSES, type Matrix, type MatrixControl, type MatrixHost, type Status } from "../lib/types";
import { STALE_DAYS } from "./Overview";

const LETTER: Record<string, Status | "-"> = { F: "FAIL", E: "ERROR", M: "MANUAL", W: "WAIVED", P: "PASS", N: "NOT_APPLICABLE", "-": "-" };
const ROWS = 60;
/** How much of the end of a host's name stays when it is too long for its column. */
const NAME_END = 6;
/** How many columns of the matrix a sheet of A4 or Letter has room for beside the hosts, upright too: styles.css has the sizes. */
const PRINT_COLUMNS = 40;

export function MatrixPage() {
  const { t, lang } = useI18n();
  const state = useAsync(() => api.matrix(STALE_DAYS), []);
  const nothing = useNoResults();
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
      <ControlsHeader view="matrix" />
      <Await state={state} skeleton={
          <Loading>
            <ToolsSkeleton />
            <Skeleton width={0} box={108} />
            <Lines n={12} height={22} />
          </Loading>
        }>
        {(m) =>
          m.hosts.length === 0 ? (
            <section className="card flush">{nothing ? <NoResults /> : <NoHosts />}</section>
          ) : (
            <>
              {m.other ? <p className="muted small page-note">{t("profile.other", { n: m.other })}</p> : null}
              <Heatmap
                matrix={m}
                filters={filters}
                exportCSV={!DEMO && <ExportLink href={api.matrixCSV(STALE_DAYS, lang, filters.severity, filters.area)} empty={false} />}
              />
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

/** The columns in which another area begins than in the one before, by their place, each with its area and how many columns it goes on
 * for. None when the controls have no areas (a policy pack), or all have the same one (a filter). */
export function areaStarts(columns: { c: MatrixControl }[]): Map<number, AreaStart> {
  const starts = areaRuns(columns);
  return starts.size > 1 ? starts : new Map();
}

type AreaStart = { area: string; length: number };
function areaRuns(columns: { c: MatrixControl }[]): Map<number, AreaStart> {
  const starts = new Map<number, AreaStart>();
  let last: AreaStart | undefined;
  columns.forEach(({ c }, k) => {
    const area = c.area ?? "";
    if (last?.area === area) last.length++;
    else starts.set(k, (last = { area, length: 1 }));
  });
  return starts;
}

/** The columns in blocks that a sheet of paper has room for, about as wide as each other. A block ends where an area does when that is a
 * column or two away: an area of one or two columns has no room for its name. */
export function printBlocks<T extends { c: MatrixControl }>(columns: T[], most = PRINT_COLUMNS): T[][] {
  const blocks = Math.ceil(columns.length / most);
  const even = (b: number) => Math.ceil((b * columns.length) / blocks);
  const starts = areaRuns(columns);
  const cuts = [0];
  for (let b = 1; b < blocks; b++) {
    const fits = (k: number) => k - cuts[b - 1] <= most && even(b + 1) - k <= most;
    cuts.push([0, -1, 1, -2, 2].map((d) => even(b) + d).find((k) => starts.has(k) && fits(k)) ?? even(b));
  }
  return cuts.map((from, b) => columns.slice(from, cuts[b + 1])).filter((block) => block.length > 0);
}

/** Where a tip of this size goes for a cell: over its middle, or under it at the top of the window, and never past the sides. */
export function tipPlace(cell: { left: number; top: number; width: number; height: number }, tip: { width: number; height: number }, windowWidth: number): { left: number; top: number } {
  const gap = 8;
  const left = Math.max(gap, Math.min(cell.left + cell.width / 2 - tip.width / 2, windowWidth - tip.width - gap));
  const over = cell.top - tip.height - gap;
  return { left, top: over >= 0 ? over : cell.top + cell.height + gap };
}

/** What the matrix was scrolled to and showed when it was left by a link or a cell, kept in its entry of the browser's history: back from
 * a host it is as it was, and opened anew, or with another profile, it starts at the beginning. */
interface Left {
  profile: string;
  q: string;
  rows: number;
  active: Place;
  x: number;
  y: number;
  page: number;
  /** it was left by the keyboard, which goes on from the same cell */
  keyboard: boolean;
}
function left(profile: string): Partial<Left> {
  const was = (history.state as { matrix?: Left } | null)?.matrix;
  return was?.profile === profile ? was : {};
}

type Filters = { severities: string[]; areas: string[]; severity: string; area: string; onSeverity: (s: string) => void; onArea: (a: string) => void };

function Heatmap({ matrix, filters, exportCSV }: { matrix: Matrix; filters: Filters; exportCSV: ReactNode }) {
  const { t, lang } = useI18n();
  const { selected: profile } = useProfile();
  const [was] = useState(() => left(profile));
  const [rows, setRows] = useState(was.rows ?? ROWS);
  const [q, setQ] = useState(was.q ?? "");
  const [tip, setTip] = useState<{ cell: DOMRect; text: string } | null>(null);
  const columns = useMemo(() => matrixColumns(matrix.controls, filters.severity, filters.area), [matrix.controls, filters.severity, filters.area]);
  // The hosts that match the search, those that fail most of the columns shown first: a cell's row number is its place in this list.
  const matching = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const found = needle ? matrix.hosts.filter((h) => h.name.toLowerCase().includes(needle)) : matrix.hosts;
    return columns.length === matrix.controls.length ? found : failingFirst(found, columns);
  }, [matrix.hosts, matrix.controls.length, q, columns]);
  const areas = useMemo(() => areaStarts(columns), [columns]);
  const hosts = useMemo(() => matching.slice(0, rows), [matching, rows]);
  const printing = usePrinting();

  // The grid is one tab stop: the arrows move the focus from cell to cell, over the headers too (row 0 the controls, column 0
  // the hosts), and the one place that can take the focus by Tab is the last one focused (the WAI-ARIA grid pattern).
  const table = useRef<HTMLTableElement>(null);
  const [active, setActive] = useState<Place>(was.active ?? { row: 1, col: 1 });
  const at = clampPlace(active, hosts.length + 1, columns.length + 1);
  const stop = (row: number, col: number) => (at.row === row && at.col === col ? 0 : -1);

  // each status letter in words once, not once a cell
  const words = useMemo(() => Object.fromEntries(Object.keys(LETTER).map((l) => [l, statusText(l, t)])), [t]);
  // a cell without a result is in the legend only where one is shown
  const gaps = useMemo(() => hosts.some((h) => columns.some(({ i }) => (LETTER[h.statuses[i]] ?? "-") === "-")), [hosts, columns]);
  // a WAIVED cell says where its waiver is
  const waived = useMemo(() => ({ host: `${words.W} (${t("swaiver.source.host")})`, server: `${words.W} (${t("swaiver.source.server")})` }), [words, t]);
  const cellText = (h: MatrixHost, i: number) => (h.statuses[i] === "W" ? waived[h.waivedOnServer?.includes(i) ? "server" : "host"] : (words[h.statuses[i]] ?? words["-"]));

  // the explanation of a cell, under the pointer or the focus
  function showTip(target: EventTarget | null) {
    const cell = (target as HTMLElement | null)?.closest<HTMLElement>("td[data-r]");
    if (!cell) return setTip(null);
    const h = hosts[Number(cell.dataset.r)];
    const c = matrix.controls[Number(cell.dataset.c)];
    setTip({ cell: cell.getBoundingClientRect(), text: `${h.name} · ${c.id} ${ctitle(c, lang)} · ${cellText(h, Number(cell.dataset.c))}` });
  }
  const tipBox = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (!tip || !tipBox.current) return;
    const at = tipPlace(tip.cell, tipBox.current.getBoundingClientRect(), document.documentElement.clientWidth);
    tipBox.current.style.left = `${at.left}px`;
    tipBox.current.style.top = `${at.top}px`;
  }, [tip]);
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
  const scroll = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    scroll.current?.scrollTo(was.x ?? 0, was.y ?? 0);
    if (was.page) scrollTo(0, was.page);
    if (was.keyboard && was.active) focusable(table.current, was.active)?.focus({ preventScroll: true });
  }, [was]);
  // Said to the history before the page is left, by whatever link: while the address is still the matrix's.
  const leave = useRef((_keyboard: boolean) => {});
  leave.current = (keyboard) => {
    const matrix: Left = { profile, q, rows, active, x: scroll.current?.scrollLeft ?? 0, y: scroll.current?.scrollTop ?? 0, page: scrollY, keyboard };
    try {
      history.replaceState({ matrix }, "");
    } catch {
      // a convenience: a browser that refuses it starts the matrix anew
    }
  };
  useEffect(() => {
    // a link that the keyboard follows is a click without a button of the mouse, and one outside the grid leaves the focus there
    const on = (e: MouseEvent) => (e.target as Element).closest("a") && leave.current(e.detail === 0 && (table.current?.contains(e.target as Element) ?? false));
    addEventListener("click", on, true);
    return () => removeEventListener("click", on, true);
  }, []);
  function open(target: EventTarget, keyboard = false): boolean {
    const cell = (target as HTMLElement).closest<HTMLElement>("td[data-r]");
    if (cell) {
      const h = hosts[Number(cell.dataset.r)], i = Number(cell.dataset.c);
      leave.current(keyboard);
      location.hash = hostAddress(h.id, { control: h.statuses[i] === "-" ? "" : controlKey(matrix.controls[i]) }); // a host can have no result of it
    }
    return cell !== null;
  }
  function keyDown(e: React.KeyboardEvent<HTMLTableElement>) {
    const from = placeOf(e.target as HTMLElement);
    if (!from) return;
    // a cell opens its host as a click does; a header's link follows itself
    if (e.key === "Enter" && open(e.target, true)) return e.preventDefault();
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
      <div className="toolbar">
        <SearchBox
          label={t("matrix.search")}
          value={q}
          onChange={(v) => {
            setQ(v);
            setRows(ROWS);
          }}
        />
        <ControlFilters {...filters} />
        {exportCSV}
      </div>
      <div className="matrix-legend">
        {STATUSES.map((s) => (
          <span key={s} title={s}>
            <Sign status={s} cell /> {t(`status.${s}`)}
          </span>
        ))}
        {gaps && (
          <span>
            <span className="sign in-cell cell" aria-hidden="true" /> {words["-"]}
          </span>
        )}
        <span className="push">{t("matrix.legend")}</span>
      </div>
      {printing && <PrintedMatrix columns={columns} hosts={hosts} byArea={areas.size > 0} cellText={cellText} />}
      {columns.length > 0 && (
        <div className="matrix-scroll" ref={scroll}>
          <div className="matrix-wide">
            <table
              ref={table}
              className={`matrix${areas.size > 0 ? " by-area" : ""}${columns.length > 70 ? " many" : ""}`} // many: narrower cells, where the widths of 67 have no room for more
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
                    <th key={`${c.profile}/${c.id}`} className={`col${areas.has(k) ? " area-start" : ""}`} role="columnheader">
                      <AreaName start={areas.get(k)} />
                      <ControlLink control={c} tabIndex={stop(0, k + 1)} />
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {hosts.map((h, r) => (
                  <tr key={h.id} role="row">
                    <th className="rowhead" role="rowheader">
                      <HostLink host={h} tabIndex={stop(r + 1, 0)} />
                    </th>
                    {columns.map(({ c, i }, k) => (
                      <td
                        key={i}
                        data-r={r}
                        data-c={i}
                        className={`cell m-${h.statuses[i]}${areas.has(k) ? " area-start" : ""}`}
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
        <NoMatch
          text={t("controls.noMatch")}
          onClear={() => {
            filters.onSeverity("");
            filters.onArea("");
          }}
        />
      ) : (
        matching.length === 0 && <NoMatch text={t("hosts.none")} onClear={() => setQ("")} />
      )}
      {columns.length > 0 && rows < matching.length && (
        <div className="tablefoot">
          <span>{t("hosts.showing", { n: hosts.length, total: matching.length })}</span>
          <button onClick={() => setRows((n) => n + ROWS)}>{t("matrix.moreHosts")}</button>
        </div>
      )}
      {tip && (
        <div className="tooltip" ref={tipBox} role="tooltip">
          {tip.text}
        </div>
      )}
    </section>
  );
}

/** The matrix on paper, where nothing scrolls: the same hosts once for each block of columns, under each other. It takes the place of the
 * other one while the page is printed (styles.css). */
function PrintedMatrix({ columns, hosts, byArea, cellText }: { columns: { c: MatrixControl; i: number }[]; hosts: MatrixHost[]; byArea: boolean; cellText: (h: MatrixHost, i: number) => string }) {
  return (
    <div className="matrix-print">
      {printBlocks(columns).map((block) => {
        const areas = byArea ? areaRuns(block) : new Map<number, AreaStart>(); // a block of one area has its name too
        return (
          <table key={block[0].i} className={`matrix${byArea ? " by-area" : ""}`}>
            <thead>
              <tr>
                <td className="corner" />
                {block.map(({ c, i }, k) => (
                  <th key={i} className={`col${areas.has(k) ? " area-start" : ""}`} scope="col">
                    <AreaName start={areas.get(k)} />
                    <ControlLink control={c} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {hosts.map((h) => (
                <tr key={h.id}>
                  <th className="rowhead" scope="row">
                    <HostLink host={h} />
                  </th>
                  {block.map(({ i }, k) => (
                    <td key={i} className={`cell m-${h.statuses[i]}${areas.has(k) ? " area-start" : ""}`} aria-label={cellText(h, i)} />
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        );
      })}
    </div>
  );
}

/** What is over a column: the ID of its control, upright. */
function ControlLink({ control: c, tabIndex }: { control: MatrixControl; tabIndex?: number }) {
  const { t, lang } = useI18n();
  return (
    <a href={controlAddress(c.profile, c.id)} title={c.area ? `${ctitle(c, lang)} (${t(`area.${c.area}`)})` : ctitle(c, lang)} tabIndex={tabIndex}>
      <span>{c.id}</span>
    </a>
  );
}

/** The name of a host beside its row, in two parts: where it is too long, the first one is cut. */
function HostLink({ host: h, tabIndex }: { host: MatrixHost; tabIndex?: number }) {
  return (
    <a href={`#/hosts/${h.id}`} title={h.name} aria-label={h.name} onClick={(e) => e.stopPropagation()} tabIndex={tabIndex}>
      <span className="name-start">{h.name.slice(0, -NAME_END)}</span>
      <span>{h.name.slice(-NAME_END)}</span>
    </a>
  );
}

/** The name of an area over its first column, where its columns have room for a word: for the eyes, as each ID's title has it too. */
function AreaName({ start }: { start?: AreaStart }) {
  const { t } = useI18n();
  if (!start || start.length < 3) return null;
  return (
    <span className="area-name" aria-hidden="true" style={{ width: `calc(${start.length} * (var(--cell) + var(--gap)) - 4px)` }}>
      {t(`areaShort.${start.area || "other"}`)}
    </span>
  );
}
