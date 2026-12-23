/** A place in a grid of focusable things: a row and a column, from 0. A row of tabs is a grid of one row. */
export interface Place {
  row: number;
  col: number;
}

/** The keys of a key press that rovingMove reads: a React or DOM keyboard event has them. */
export interface KeyPress {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
}

/**
 * Where a key moves the focus in a grid of rows × cols that keeps one tab stop (a roving tabindex, as the WAI-ARIA grid and tabs
 * patterns do): the arrows one step, Home and End to the ends of the row (of the column in a grid of one: a list), with Ctrl (Cmd) to
 * the first and the last place of the grid. wrap makes the arrows go round at the ends (tabs), otherwise they stop there (a grid). null: the key is not a move, the
 * browser keeps it, as it does an arrow with a modifier (Alt+Left and Cmd+Left are the browser's back).
 */
export function rovingMove(press: KeyPress, at: Place, rows: number, cols: number, opts: { wrap?: boolean } = {}): Place | null {
  if (rows <= 0 || cols <= 0 || press.altKey || press.shiftKey) return null;
  const ctrl = !!(press.ctrlKey || press.metaKey);
  const list = cols === 1 && rows > 1;
  const key = press.key;
  if (ctrl && key.startsWith("Arrow")) return null;
  const step = (v: number, by: number, n: number) => (opts.wrap ? (v + by + n) % n : Math.min(n - 1, Math.max(0, v + by)));
  switch (key) {
    // and a single column (a list) has no left and right
    case "ArrowRight":
      return list ? null : { row: at.row, col: step(at.col, 1, cols) };
    case "ArrowLeft":
      return list ? null : { row: at.row, col: step(at.col, -1, cols) };
    // a single row (tabs) has no up and down: the page keeps them to scroll
    case "ArrowDown":
      return rows > 1 ? { row: step(at.row, 1, rows), col: at.col } : null;
    case "ArrowUp":
      return rows > 1 ? { row: step(at.row, -1, rows), col: at.col } : null;
    case "Home":
      return ctrl || list ? { row: 0, col: 0 } : { row: at.row, col: 0 };
    case "End":
      return ctrl || list ? { row: rows - 1, col: cols - 1 } : { row: at.row, col: cols - 1 };
    default:
      return null;
  }
}

/** A place kept inside a grid that has changed size (a filter took rows or columns away). */
export function clampPlace(at: Place, rows: number, cols: number): Place {
  return { row: Math.max(0, Math.min(at.row, rows - 1)), col: Math.max(0, Math.min(at.col, cols - 1)) };
}
