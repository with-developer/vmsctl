# Design of the dashboard

The rules the pages of the dashboard follow. The values are the tokens at the top of [`src/styles.css`](src/styles.css);
[`src/tokens.test.ts`](src/tokens.test.ts) fails when a colour loses its contrast or a rule leaves the scales.

## Principles

1. **Colour means a status.** Everything else is neutral: a severity is three bars and a word, a pass rate is a number without a
   colour, what is selected or pressed is in the colour of the text, a link is underlined. The blue of the logo is for the logo and
   the focus of the keyboard.
2. **A status is a colour, a sign and a name.** Never the colour alone: a sign without its name on the screen still says it to a
   screen reader. In a list the sign comes first, beside the title. No row carries a filled badge.
3. **What needs work stands out.** Where a chart shows many results (the bars of a list, the matrix), failed and error are in full
   colour and the rest is quiet.
4. **One scale.** Text is 12, 13, 14, 16, 20, 24 or 36 px, in weight 400, 500 or 600 (650 for headings); body text is 14, and
   nothing is smaller than 12. Spaces are 4, 8, 12, 16, 24 or 32 px. Corners are 6 px on a control and 8 on a panel (4 on a mark or
   a bar). Only what floats over the page has a shadow.
5. **Use the width, up to 1560 px**, and keep a status next to what it is the status of.
6. **Every page works** from 360 px to a wide screen, in English and Korean, in the light and the dark theme, and by the keyboard
   alone. Text has a contrast of 4.5:1, marks 3:1.
7. **Nothing from outside.** No font, script or image of another server, and no inline script or style sheet: the server's
   content security policy refuses them.

## Statuses

| Value | English | Korean | Sign | Tokens |
|---|---|---|---|---|
| `FAIL` | Failed | 실패 | × | `--fail`, `--fail-text` |
| `ERROR` | Error | 오류 | ! | `--error`, `--error-text` |
| `MANUAL` | Manual check | 수동 확인 | ? | `--manual`, `--manual-text`, `--manual-quiet` |
| `WAIVED` | Waived | 예외 | − | `--waived`, `--waived-text`, `--waived-quiet` |
| `PASS` | Passed | 통과 | ✓ | `--pass`, `--pass-text`, `--pass-quiet` |
| `NOT_APPLICABLE` | Not applicable | 해당 없음 | empty | `--na`, `--muted`, `--na-quiet` |

The pages say the names; the values stay in JSON, CSV, the API and addresses. The `title` of a sign or a name is the value, to
match it with the output of the command line. Text in a status colour uses the `-text` token, the mark the plain one.

## Tokens

- **Surfaces:** `--bg` (the page), `--surface` (a panel), `--sunk` (a hover, a selected row, a code block).
- **Lines:** `--line` (between things), `--line-strong` (around a control), `--rule` (a line that carries meaning, at 3:1).
- **Text:** `--ink`, `--ink-2` (secondary), `--muted` (what explains).
- **Scales:** `--text-*`, `--space-*`, `--radius-*`.

A colour is `light-dark(light, dark)`: one token, both themes. A rule never names a colour, and no rule is written per theme.

## Components

They are in [`src/components/ui.tsx`](src/components/ui.tsx). Use one before writing markup or a class for a page.

| For | Use |
|---|---|
| A status | `StatusSign` where the row has its own title, `StatusLabel` where the name is to be read |
| Counts of statuses | `StatusBar` (`thin` in a list, `legend` in a heading), `StatusLegend` for the counts alone, `Findings` for what is left to do, `StatusChips` to filter |
| A trend | `Spark` for the line alone, beside text that says its first and last value; `TrendChart` for the chart with axes, which a button opens |
| A severity, a pass rate | `Severity`, `Score` |
| A word about a host or a waiver | `Tag` |
| The tools of a list | `.toolbar` at the top of its panel: `SearchBox`, the filters with their names (`SelectField`, `ControlFilters`, `.segmented`), the order, and `ExportLink` at the right end |
| The heading of a page | `PageHeader`; `ControlsHeader` for the three views of the controls |
| Loading, an error, nothing to show | `Await`, `Empty`, `NoResults` |

A table whose rows do not fit a phone becomes a list there: each row two or three lines, its title and its number on the first,
and no header; a number that needed the header gets a `.phone-label`. A host's name breaks only where it is wider than its place.

A filter with a count of 0 is faint, and can still be pressed. A button is outlined; `primary` is for the one action of a form.

## The overview

It answers, from the top, how the hosts are, what to fix first and what changed, and which hosts need it most. The first two fit
a screen of 1440 × 900. It shows the first of each and links to the page that has all of them. One request brings
everything but the trend, which takes the server longer and is asked for after it; a new number goes into that answer.

## The frame

The menu is beside the page from 1000 px, and folds behind a button in a bar over the page below that. It holds the profile, the
pages and the settings. The profile applies to every page but the waivers, where the menu says so instead of offering a choice. The
order to fix in and the matrix are views (tabs) of the controls with addresses of their own; an address that worked goes on working.
