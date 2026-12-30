# Design of the dashboard

The rules the pages of the dashboard follow. The values are the tokens at the top of [`src/styles.css`](src/styles.css);
[`src/tokens.test.ts`](src/tokens.test.ts) fails when a colour loses its contrast or a rule leaves the scales.

## Principles

1. **Colour means a status, and one accent means "here" or "go".** The accent is for the button of the page, what is chosen or
   pointed at, a link to another page, the line of a pass rate, the focus of the keyboard and the logo. It is kept apart from every
   status, and never says that something is good or bad. Everything else is neutral: a severity is three bars and a word, a pass
   rate a number without a colour. Only what a fix adds to a pass rate is in the colour of *passed*, which it adds.
2. **A status is a colour, a sign and a name.** Never the colour alone: a sign without its name on the screen still says it to a
   screen reader. In a list the sign comes first, beside the title, and in a legend beside its number. No row carries a filled badge.
3. **What needs work stands out.** Where a chart shows many results (the bars of a list, the matrix), failed and error are in full
   colour and the rest is quiet.
4. **One scale.** Text is 12, 13, 14, 16, 20 or 24 px, in weight 400, 500 or 600 (650 for headings); body text is 14, and
   nothing is smaller than 12. Spaces are 4, 8, 12, 16, 24 or 32 px. Corners are 6 px on a control and 10 on the panel (4 on a mark
   or a bar). Only what floats over the page has a shadow.
5. **One panel, and no box in it.** A page is one panel on the ground of the window. Its parts are as wide as the panel, with a thin
   line or a space between them: a border is for a control, a tag and a message, never for a part of a page.
6. **Use the width, up to 1760 px**, and keep a status next to what it is the status of.
7. **Every page works** from 360 px to a wide screen, in English and Korean, in the light and the dark theme, and by the keyboard
   alone. Text has a contrast of 4.5:1, marks 3:1.
8. **Nothing from outside.** No font, script or image of another server, and no inline script or style sheet: the server's
   content security policy refuses them.

## Statuses

| Value | English | Korean | Sign | Tokens |
|---|---|---|---|---|
| `FAIL` | Failed | 실패 | × | `--fail`, `--fail-text` |
| `ERROR` | Error | 오류 | ! | `--error`, `--error-text` |
| `MANUAL` | Manual check | 수동 확인 | ? | `--manual`, `--manual-text`, `--manual-quiet` |
| `WAIVED` | Waived | 예외 | − | `--waived`, `--waived-text`, `--waived-quiet` |
| `PASS` | Passed | 통과 | ✓ | `--pass`, `--pass-text`, `--pass-quiet` |
| `NOT_APPLICABLE` | Not applicable | 해당 없음 | none | `--na`, `--muted`, `--na-quiet` |

A sign is a disc in the colour of the status with the sign cut out of it; *not applicable* is an empty ring. The pages say the
names; the values stay in JSON, CSV, the API and addresses. The `title` of a sign or a name is the value, to
match it with the output of the command line. Text in a status colour uses the `-text` token, the mark the plain one.

## Tokens

- **Surfaces:** `--bg` (the window and the menu), `--surface` (the panel), `--band` (the heading of a part, a code block, a hover),
  `--sunk` (the page chosen in the menu, a pressed button).
- **Accent:** `--accent` (a link, a line, the focus), `--accent-soft` (the ground of the chosen row), `--accent-fill` with `--on-accent`
  (the button of the page), `--accent-strong` (the same button pointed at or pressed).
- **Lines:** `--line` (between things), `--line-strong` (around a control), `--rule` (a line that carries meaning, at 3:1).
- **Text:** `--ink`, `--ink-2` (secondary), `--muted` (what explains).
- **Scales:** `--text-*`, `--space-*`, `--radius-*`. `--space-gutter` is the space from the edge of the panel to what is in it: 24 px, and
  16 under 1000 px.

A colour is `light-dark(light, dark)`: one token, both themes. A rule never names a colour, and no rule is written per theme.

## Components

They are in [`src/components/ui.tsx`](src/components/ui.tsx). Use one before writing markup or a class for a page.

| For | Use |
|---|---|
| A status | `StatusSign` where the row has its own title, `StatusLabel` where the name is to be read |
| Counts of statuses | `StatusBar` (`thin` in a list, `legend` in a heading), `StatusLegend` for the counts alone, `StatusChips` to filter |
| A trend | `Spark` for the line alone, beside text that says its first and last value; `TrendChart` for the chart with axes, which a button opens |
| A severity, a pass rate | `Severity`, `Score` |
| A word about a host or a waiver | `Tag` |
| Hosts or images in a list | `ResultHeads` and `ResultCells` for what the latest result says; `LastResult` for when it came, in bold with a tag when the host stopped reporting |
| A list and the details of one | `.split`: `.split-list` and `.split-detail`, see [below](#the-page-of-a-host) |
| A control over its hosts and how to fix it | `ControlHead`, `ControlParts` ([`control.tsx`](src/components/control.tsx)), the same on its page and in the order to fix in |
| What the checks of a control observed, and the fix | `ControlDetail` ([`checks.tsx`](src/components/checks.tsx)); a fix that a scan reported is marked so and has no copy button |
| A text to copy | `CopyButton`; `Inline` shows the commands in a rule's text, `plainText` is what is copied |
| A command to run | `Command`: it goes on in the next line between two options, never inside one, so nothing of it is out of view and nothing scrolls |
| The tools of a list | `.toolbar` at the top of its panel: `SearchBox`, the filters with their names (`SelectField`, `ControlFilters`, `.segmented`), the order, and `ExportLink` at the right end |
| The heading of a page | `PageHeader`: the line at the top of the panel, which stays in view; `ControlsHeader` for the three views of the controls |
| The heading of a part of a page | `.part-head`: a band over its rows, with what the order is and a link to all of them |
| A row that leads somewhere | `.row-link`: the whole row is one link |
| Loading, an error, nothing to show | `Await` with `RowsSkeleton` or `PanelSkeleton`; `Empty`, `EmptyPanel`, `NoResults`, `NoHosts`, `NoMatch`: see [below](#waiting-errors-and-nothing-to-show) |

A table whose rows do not fit a phone becomes a list there: each row two or three lines, its title and its number on the first,
and no header; a number that needed the header gets a `.phone-label`. A host's name breaks only where it is wider than its place.

A filter with a count of 0 is faint, and can still be pressed.

**Buttons** come in three kinds. `primary` is filled with the accent: the one thing to do on a page or in a form, so there is one on a
screen at most. A button without a class is outlined. `ghost` is text alone, for what repeats in every row. Each has a look for the
pointer over it, for being pressed and for being disabled.

**A chosen row** has the accent as a line at its left and `--accent-soft` as its ground, and a `.row-link` that is pointed at or in
focus looks the same. A chosen tab has the line under it, a chosen filter of a status the line around it.

## The overview

It answers, from the top, how the hosts are, what to fix first and what changed, and which hosts need it most. The first two fit
a screen of 1440 × 900. It shows the first of each and links to the page that has all of them. One request brings
everything but the trend, which takes the server longer and is asked for after it; a new number goes into that answer.

- **It begins with a conclusion**, one sentence made of numbers the server gives ([`conclusion.ts`](src/lib/conclusion.ts)): the pass
  rate and what fixing the first three controls makes of it. The line under it says how many hosts have a failed control and which stopped
  reporting. What a sentence speaks of is a link to it.
- **The sentence never says more than the results do.** It says that all passed only when nothing failed, ended in an error or waits
  for a person; otherwise it says what is left. It leaves out a gain that rounding hides, and 100% is written only when it is all.
- **Then the bar** of all results by status with its legend, and beside the two the trend, which opens into the chart in a row of its own.
- **What to fix first** is a line for a control: its severity, ID and title, how many hosts, and what fixing it everywhere adds. The button
  of the page opens the first of them. Where nothing fails, the part says so, and leads to the errors or the manual checks that are left.
- **What changed** is beside it: a host and a control that got worse or was solved, or a host that stopped reporting.
- Under 1200 px the parts are under each other, in the same order.

## The page of a host

It answers how the host is, what is wrong with it and how to fix that. An image has the same page.

- **The head** is the name with the pass rate and the one before, then what the latest result says of the host in one line, and the
  actions at the right. What is seldom looked at (IDs, keys, versions, digests) is folded.
- **Three tabs:** the controls, what changed since the previous scan, and the history. The comparison with another host takes their
  place while it is open. The tab, the open control and what is compared are in the address. A tab and a comparison are steps
  for the back button; going through the controls is not.
- **The controls** are a list beside the details of one, the first to begin with. The details stay in view as the list scrolls, and
  scroll by themselves when they are longer than the window. Up to 760 px the details open under their row, and none is open at first.
- **The list is by status, then severity:** what to fix is together at the top. By area, the failures were spread over the whole list
  (on a host of the demo the 13th and last came in row 23 rather than 13), so the area is a filter.
- **By the keyboard** the list is one stop: the arrows, Home and End go through it, Tab goes on to the details.
- Evidence of more than nine lines shows eight, and the checks that need nothing are folded below those that do.

## The controls

Three views of the same controls: the list, the order to fix in and the matrix.

- **The list** has a control in one line, 22 of them on a screen of 1440 × 900. Those that failed on the most hosts come first, then
  those that ended in an error, so that a control nobody could check is not under the ones that passed. The order and the filters
  are in the address.
- **A control** is its hosts beside how to fix it, and both begin on the first screen; under 680 px of its own width (not the
  window's) the hosts are over the fix. Ten hosts are listed at first. The checks that fail come first, each with its fix open and what
  it checks folded; the checks that fail nowhere are one line each. A host says which checks fail there by their titles, not IDs.
- **The order to fix in** is a queue beside the chosen control. Next and Previous stay in view and are steps for the back button; the
  arrows in the queue are not. Under 1200 px the queue is over the control, a few rows high.
- **Fixes and titles of built-in checks are the server's own.** What a scan reported is shown only in the evidence of its host, marked
  as the scan's (ADR 0018, 0019, 0021, 0022).
- **The matrix** shows the 67 controls of the KISA guide without scrolling from 1280 px, and a longer standard (76) from 1440. A line
  and a name mark where an area begins; an area of one or two columns has only the line, and the title of its columns says the name.
  The way back from a host finds the matrix as it was left, scrolled and searched; by the keyboard, with the same cell in focus.

## The hosts and the images

A host is a line: what it is, its pass rate with the scans before, its controls as a bar, how many failed or ended in an error, and its
last result. 22 of them fit a screen of 1440 × 900. The images are the same list with their tag and ID. The trend goes under 1200 px;
on a phone the bar goes too: the numbers get their signs, and the manual checks a number of their own.

## The waivers

An entry is a decision: a control accepted for a reason until a day, by someone, and beside it the hosts it is for. Waivers made
together are one entry while they are of the same control and in the same state; one that was replaced or revoked since is an entry of
its own that links to the others. What changes one host is on the line of the host and opens under it; what changes all is under the
decision, and says how many. Why a waiver does not
apply is said once under the decision, or on the line of each host where the reasons differ. The days left are bold with a tag in the last two weeks; an entry that ended says how, and its title is lighter.

## Signing in

One column: the token, then how to make one. The field says *Token*, not which: an `api`, an `operator` and an `admin` token all sign in, and the
command below changes with what the token is to do. A token never gets into the address, the storage of the browser or a message
([ADR 0015](../docs/adr/0015-dashboard-sign-in.md)). A refusal says what to do about it: another token, a minute's wait, cookies.

## Waiting, errors and nothing to show

- **Every state has the heading of its page**, one `h1`: while it loads, when it failed, and for an address that is no page.
- **Waiting** shows nothing for a fifth of a second, as most answers are there by then, and after it grey lines where the answer will be.
  Tools that need no answer are there at once, and nothing moves when it comes. An answer that is asked for again leaves the old one, faint.
- **An error** says what happened and has *Try again*, in the panel that has no answer. One that asking again cannot help has none.
- **Nothing to show** is said in a panel, never on the bare page, and with the way on: `NoResults` (nothing was ever sent: how to send the
  first), `NoHosts` (only another profile, or images, have results: go there), `NoMatch` (the filters: clear them).

## The frame

The menu lies on the ground of the window, without a line, and the page is a panel with round corners beside it. The window scrolls,
not the panel, so that a page is found again where it was left; the edge of the panel stays. Under 1000 px the panel is the whole
window, and the menu folds behind a button in a bar over it.

The line at the top of the panel stays in view. It has the title at the left (on the page of a host or a control the way back), and at
the right the search for a host and the button of the page. The page of the hosts has a search of its own instead, and a phone has the
search on the overview only.

The menu holds the profile, the pages and the settings. The profile applies to every page but the waivers, where the menu says so instead of offering a choice. The
order to fix in and the matrix are views (tabs) of the controls with addresses of their own; an address that worked goes on working.
