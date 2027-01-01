# Design of the dashboard

The rules the pages of the dashboard follow. The values are the tokens at the top of [`src/styles.css`](src/styles.css);
[`src/tokens.test.ts`](src/tokens.test.ts) fails when a colour loses its contrast or a rule leaves the scales.

## Principles

1. **Colour means a status, and one accent means "here" or "go".** The accent is for the button of the page, what is chosen or
   pointed at, a link to another page, the line of a pass rate, the focus of the keyboard and the logo. It is kept apart from every
   status, and never says that something is good or bad. Everything else is neutral: a severity is three bars and a word, a pass
   rate a number without a colour. Only what a fix adds to a pass rate is in the colour of *passed*, which it adds. A link that stands
   alone or in a sentence is in the accent; a name that a whole row leads to is not.
2. **A status is a colour, a sign and a name.** Never the colour alone: a sign without its name on the screen still says it to a
   screen reader. In a list the sign comes first, beside the title, and in a legend beside its number. No row carries a filled badge.
3. **What needs work stands out.** Failed and error are in full colour and the rest is quiet, wherever a status is shown: in a bar, a cell
   of the matrix and a sign. In a list the number of failures or errors has the
   colour of its status, and a 0 is grey. A trend that
   did not move is a grey line.
4. **One scale.** Text is 12, 13, 14, 16, 20 or 24 px, in weight 400, 500 or 600 (650 for headings); body text is 14, and
   nothing is smaller than 12. Spaces are 4, 8, 12, 16, 24 or 32 px. Corners are 6 px on a control and 10 on the panel (4 on a mark
   or the two ends of a bar, 2 on a cell of the matrix). Only what floats over the page has a shadow.
5. **One panel, and no box in it.** A page is one panel on the ground of the window. Its parts are as wide as the panel, with a thin
   line or a space between them. A border is for a button, the chosen part of a switch and a message; a field, a filter, a tag, a code
   and a fix have a quiet ground instead, and a label is text.
6. **Use the width, up to 1760 px**, and keep a status next to what it is the status of.
7. **Every page works** from 360 px to a wide screen, in English and Korean, in the light and the dark theme, and by the keyboard
   alone. Text has a contrast of 4.5:1, marks 3:1.
8. **Nothing from outside.** No font, script or image of another server, and no inline script or style sheet: the server's
   content security policy refuses them.

## Statuses

| Value | English | Korean | Sign | Tokens |
|---|---|---|---|---|
| `FAIL` | Failed | 실패 | × | `--fail` (red), `--fail-text` |
| `ERROR` | Error | 오류 | ! | `--error` (purple), `--error-text` |
| `MANUAL` | Manual check | 수동 확인 | ? | `--manual-quiet` (yellow), `--manual-text` |
| `WAIVED` | Waived | 예외 | − | `--waived-quiet` (grey blue), `--waived-text` |
| `PASS` | Passed | 통과 | ✓ | `--pass-quiet` (light green), `--pass-text` |
| `NOT_APPLICABLE` | Not applicable | 해당 없음 | none | `--na-quiet` (grey), `--muted` (text), `--rule` (the ring) |

A status has one colour, the same in a bar, in a cell of the matrix and under its sign, so that a legend, a filter and a row show the same
thing. A sign is a disc of that colour: with the sign cut out of it for failed and error, and for the others the sign in the `-text` colour, at 3:1
on the disc. *Not applicable* is a ring without a sign. Any two of the six colours are told apart without reading: a waiver is not the grey
of what does not apply. The pages say the
names; the values stay in JSON, CSV, the API and addresses. The `title` of a sign or a name is the value, to
match it with the output of the command line. Text in a status colour uses the `-text` token. `--pass` in full is only the mark of a fix on the trend.

## Tokens

- **Surfaces:** `--bg` (the window and the menu), `--surface` (the panel), `--band` (the heading of a part, a code block, a hover),
  `--sunk` (the page chosen in the menu, a pressed button, a tag), `--field` (a field, a select, the ground of a switch).
- **Accent:** `--accent` (a link, a line, the focus), `--accent-soft` (the ground of the chosen row), `--accent-line` (the line around a chosen filter
  with nothing in it), `--accent-fill` with `--on-accent`
  (the button of the page), `--accent-strong` (the same button pointed at or pressed).
- **Lines:** `--line` (between things), `--line-strong` (around a control), `--rule` (a line that carries meaning, at 3:1).
- **Text:** `--ink`, `--ink-2` (secondary), `--muted` (what explains).
- **Scales:** `--text-*`, `--space-*`, `--radius-*`. `--space-gutter` is the space from the edge of the panel to what is in it: 24 px, and
  16 under 1000 px.

A colour is `light-dark(light, dark)`: one token, both themes. A rule never names a colour, and no rule is written per theme.
There are two exceptions. One is print, below. The other is `@media (forced-colors: active)`, at the end of `styles.css`, where the reader's
system has the colours and takes ours away, grounds and shadows too. So what is chosen is told there by `Highlight`: a word or a button (the
page in the menu, a filter, a switch, a day) has it as its ground, a tab as the line under it, and a row with signs in it as a bar at its
left. The focus is a ring. In the list of a select the ground is of the option the keyboard is on, and the chosen one has its tick. A new
thing that can be chosen gets its place in that list. A checkbox is the browser's own again.
The colours of the statuses stay there, as a bar and the matrix say nothing without them.

A page is printed without the menu, as wide as the sheet, upright and landscape alike: over it are the name of the product and the profile its
numbers are of. What only a screen can do is left out where it has a place of its own: the search for a host, the export, the button for
more rows. What says which rows are listed stays: the filters, the view that is open, and a search with a text in it.
In print the colours are the light ones in both themes, as paper is white. A browser leaves every ground out there, which is right for the
page and its panels. The marks that are a ground alone keep theirs: a status in a bar, in a cell of the matrix and under its sign, the
bars of a severity, the line where an area begins, and a checkbox.
Nothing scrolls on paper, so what has a height of its own on the screen is there in full. The matrix is another table there: blocks of at most
40 columns under each other, as many as an upright sheet of A4 has room for, whatever the text size of the browser. A block ends where an area
does when that is near. Each has the names of the hosts, whole, and every sheet the IDs over them. The matrix has the hosts that the page
shows; where there are more, the line under it says so.

## Components

They are in [`src/components/ui.tsx`](src/components/ui.tsx). Use one before writing markup or a class for a page.

| For | Use |
|---|---|
| A status | `StatusSign` where the row has its own title, `StatusLabel` where the name is to be read |
| Counts of statuses | `StatusBar`: one continuous bar, round at its two ends, with a thin gap between the statuses; 8 px high in a row of a list, 12 on the overview. `legend` puts the signs, numbers and names under it. `StatusChips` to filter |
| A trend | `Spark` for the line alone, beside text that says its first and last value; `TrendChart` for the chart with axes, which a button opens |
| A severity, a pass rate | `Severity`, `Score`. In a row of a list the severity is its bars alone (`bare`), with the word in its title and for a screen reader; a phone shows the word where the row has a second line. A line of facts has the word |
| A word about a host or a waiver | `Tag` |
| What a host is | `HostMeta`: its system and labels as text, on one line in a list (two labels, and how many more). A label there is a `.label`, which filters the list |
| Hosts or images in a list | `ResultHeads` and `ResultCells` for what the latest result says; `LastResult` for when it came, in bold with a tag when the host stopped reporting |
| A list and the details of one | `.split`: `.split-list` and `.split-detail`, see [below](#the-page-of-a-host) |
| A control over its hosts and how to fix it | `ControlHead`, `ControlParts` ([`control.tsx`](src/components/control.tsx)), the same on its page and in the order to fix in |
| What the checks of a control observed, and the fix | `ControlDetail` ([`checks.tsx`](src/components/checks.tsx)); a fix that a scan reported is marked so and has no copy button |
| A text to copy | `CopyButton`; `Inline` shows the commands in a rule's text, `plainText` is what is copied |
| A command to run | `Command`: it goes on in the next line between two options, never inside one, so nothing of it is out of view and nothing scrolls |
| The tools of a list | `.toolbar` at the top of its panel: `SearchBox`, the filters with their names (`SelectField`, `ControlFilters`, `.segmented`), the order, and `ExportLink` at the right end |
| A choice of many | `Select` ([`fields.tsx`](src/components/fields.tsx)): a button that opens the list; `SelectField` with its name before it |
| A day | `DateField`: a field to type it in, with a button that opens the calendar. What is wrong with it is said beside the button of the form, which describes the field |
| What to search for | `SearchInput`, inside `SearchBox` in a toolbar: with its own button to clear it |
| Yes or no, for each of many | `input[type="checkbox"]`, drawn by the styles: a tick, or a line where some of them are chosen |
| What opens from a control | `usePopup` in `fields.tsx`, placed by [`popup.ts`](src/lib/popup.ts): under the control or over it, inside the window, above everything |
| The heading of a page | `PageHeader`: the line at the top of the panel, which stays in view; `ControlsHeader` for the three views of the controls |
| How the hosts are, in a line | `Standing`: the sentences of the overview, from the same function; `Sentences` for others, whose part in brackets is a link |
| The heading of a part of a page | `.part-head`: a band over its rows, with how many there are, what they or their order are, and a link to all of them |
| A row that leads somewhere | `.row-link`: the whole row is one link. In a table `tr.clickable`, whose name is the link, looks the same when pointed at or in focus |
| What differs between two results | `.difflist` of `.diff-row`: the sign it has now, the ID and title, the status before and after, and the checks that make the difference |
| A form that writes a waiver to the server | `WaiverForm` ([`serverWaiver.tsx`](src/components/serverWaiver.tsx)); `WaiverPanel` for the entry of vmsctl.yaml |
| Loading, an error, nothing to show | `Await` with `RowsSkeleton`, `PageSkeleton` or a page's own made of `Skeleton` and `Lines`; `Empty`, `EmptyPanel`, `NoResults`, `NoHosts`, `NoMatch`: see [below](#waiting-errors-and-nothing-to-show) |

A table whose rows do not fit a phone becomes a list there: each row two or three lines, its title and its number on the first,
and no header; a number that needed the header gets a `.phone-label`. A host's name breaks only where it is wider than its place.

A filter with a count of 0 is faint, and can still be pressed.

**Buttons** come in four kinds. `primary` is filled with the accent: the one thing to do on a page or in a form, so there is one on a
screen at most. `final` is filled with the ink, in its place where what it does cannot be taken back: no button asks twice, and none looks like
going on when it ends something. A button without a class is outlined. `ghost` is text alone, for what repeats in every row, for closing a
form and for copying what is on a ground of its own. Each has a look for the
pointer over it, for being pressed and for being disabled. What only leads to another page is a link (`.go`), not a
button; the `primary` one is the exception, which goes on to the next thing to do (the first fix on the overview, *Next* in the order to fix in).

**The tools of a list** have one shape: as high as a button, on `--field`, without a border.

**Lists, the calendar and checkboxes are our own**, so that they look the same in every browser and in both themes; no control of a page
opens a list or a calendar of the browser. They owe the reader what the browser's gave:

- *A list* keeps the focus on its button. The arrows, Page Up and Page Down, Home, End and typing go through it (Korean too, letter by
  letter), Enter, Space and Tab choose, and Escape leaves the choice as it was. A pointer that rests chooses nothing.
- *A day* can always be typed. In the calendar the arrows go by days and weeks, Page Up and Page Down by months, with Shift by years.
  It is six weeks high in every month, so that the buttons stay under the pointer that turns its pages.
- *Escape* closes one thing at a time, and the focus goes back to where it came from.
- An option is higher where the pointer is a finger.

They use the `popover` attribute to be above everything. A browser without it draws the same box by its `z-index`.

**A chosen row** has the accent as a line at its left and `--accent-soft` as its ground, and a `.row-link` that is pointed at or in
focus looks the same. A chosen tab has the line under it, a chosen filter of a status that ground and a
line of the accent around it (a faint one, `--accent-line`, where its count is 0).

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

- **The head** is the name and under it a conclusion, by the function of the overview: the pass rate and how many controls failed (or
  ended in an error, or wait for a person), with the rate before beside it. Then one quiet line has the system, the labels, when it was
  scanned and who signed it; only a scan that is too old stands out in it. What is seldom looked at (IDs, keys, versions, digests) is folded.
- **Three tabs:** the controls, what changed since the previous scan, and the history. The comparison with another host takes their
  place while it is open. The tab, the open control and what is compared are in the address. A tab and a comparison are steps
  for the back button; going through the controls is not.
- **The controls** are a list beside the details of one, the first to begin with. The details stay in view as the list scrolls, and
  scroll by themselves when they are longer than the window. Up to 760 px the details open under their row, and none is open at first. When the
  window crosses that width, the details that are open move along, with a half-written form and the focus in them.
- **The list is by status, then severity:** what to fix is together at the top. By area, the failures were spread over the whole list
  (on a host of the demo the 13th and last came in row 23 rather than 13), so the area is a filter.
- **By the keyboard** the list is one stop: the arrows, Home and End go through it, Tab goes on to the details.
- **The details** begin with the title, then one line of facts: the status, severity, ID, area and what the scan before said. What was
  observed and the fix come next, the fix on a quiet ground with *Copy* as text. The way to the same control on every host is a link at
  the end, beside the button that makes a waiver.
- Evidence of more than nine lines shows eight, and the checks that need nothing are folded below those that do.
- **What changed, the history and a comparison** use the same rows: what got worse first, under a band with how many. A scan that is open in
  the history is marked as a chosen row is.

## The controls

Three views of the same controls: the list, the order to fix in and the matrix.

- **They begin with their tabs**, at the same place in all three. No line says again what the title and the tab do: how many failed or ended in
  an error is on the filters of the list, and what the order is stands over the rows it is of.
- **The list** has a control in one line, 22 of them on a screen of 1440 × 900. Those that failed on the most hosts come first, then
  those that ended in an error, so that a control nobody could check is not under the ones that passed. The order and the filters
  are in the address.
- **A control begins with a conclusion** too (`controlSays`, beside the sentences of the overview): on how many of its hosts it fails, and on how many it ended in an error.
  Without a failure it says what is left, and that it passed only of the hosts it passed on. Then one quiet line: severity, ID, area, profile.
- **A control** is its hosts beside how to fix it, and both begin on the first screen; under 680 px of its own width (not the
  window's) the hosts are over the fix. Ten hosts are listed at first. The checks that fail come first, each with its fix open and what
  it checks folded; the checks that fail nowhere are one line each. A host names one check that fails there, by its title and not its ID, and how many
  more; all of them are in its title, for a screen reader, and in the evidence that opens under it.
- **The order to fix in** is a queue beside the chosen control: a line for each with its severity, title and what fixing it adds. A long title
  goes on in a second line and is never cut. Next (the button of the page) and Previous stay in view and are steps for the back button;
  the arrows in the queue are not. Under 1200 px the queue is over the control, a few rows high, and has room for the ID and the hosts. Where nothing
  fails, the page leads to the errors or the manual checks that are left, as the overview does.
- **Fixes and titles of built-in checks are the server's own.** What a scan reported is shown only in the evidence of its host, marked
  as the scan's (ADR 0018, 0019, 0021, 0022).
- **The matrix** is made of squares, with the same gap of 3 px both ways at every width. A cell is 10 px from 1000 px, 12 from 1430 and 16 from 1700, and 16
  where a finger points; over 70 columns it is 10 and then 14. So the 67 controls of the KISA guide show without scrolling from
  1280 px, and a longer standard (76) from 1440. The name of a host is on one line of 12 px, as high as its cells; a long one is cut before its
  last characters, so that a phone has room for the cells. In a browser with larger text the cells grow with the names.
- **A line and a name mark where an area begins** in the matrix. The line is `--rule` between the IDs, where an area of one or two columns has no room for a name and the
  title of its columns says it, and fainter (`--line-strong`) between the cells, which it must not outshine.
  The legend has the colour of the cells, with the sign that the status has on the other pages. The cell that is pointed at or
  in focus has a line of the accent around it.
  The way back from a host finds the matrix as it was left, scrolled and searched; by the keyboard, with the same cell in focus.
- **A cell without a result is a line without a ground** (`--none`), so that it is not taken for not applicable, a ground without a line. The
  line is a little fainter than `--rule`, still at 3:1: whole rows of it must not outshine what fails. The legend has it only where such a
  cell is shown.

## The hosts and the images

A host is a line: what it is, its pass rate with the scans before, its controls as a bar, how many failed or ended in an error, and its
last result. 22 of them fit a screen of 1440 × 900. The images are the same list with their tag and ID. The trend goes under 1200 px;
on a phone the bar goes too: the numbers get their signs, the manual checks a number of their own, and a 0 is left out.

- **The list of the hosts begins with the line of the overview** that says how many have a failed control and which stopped reporting. It is
  of every host, whatever the filters are, and is asked for after the list: a big server takes longer to count all its hosts than to list the
  first ones. The images have no such line, as the server does not count them.
- **What stands out in a row** is the name, the pass rate, what failed or ended in an error, a trend that moved and a result that is too old.
  The system, the labels and the other times are quiet. A key after the name says that the result is signed.
- The whole row opens the host; a label in it filters the list.

## The waivers

- **The page begins with a line** made of the counts of the server (`waiversSay`): how many waivers are in force, how many of them end within 14
  days and how many cover nothing any more, the last two as links. The counts are those of the filters, so a list of one host or batch has no such line.
- **What needs another look comes first**, over the waivers in force: those written for another version of the profile, and those that ended
  while the host still reports the finding, unless its own vmsctl.yaml waives it by now; of several that ended for one finding, the last. Those in
  force follow, the one that ends first at the top; one that ends within two weeks has a tag and its days in bold. With none in force the
  heading stays and says 0, so that *none* is not read of the list above it.
- **A line is a decision**: a control accepted for a reason until a day, on one or more hosts. Waivers made together are one line while they are of
  the same control and in the same state. A line of a list that is not all loaded says *or more* rather than a number of hosts that may be wrong.
  The columns are the same in both lists; under 1200 px the reason and the hosts are a second line, and on a phone the reason is in the details alone.
- **It opens under itself**, on the reason in full, who made it, and each host. A single line that a link leads to is open at once.
  What changes one host is on the line of the host, and what changes all is under them and says how many. Why a waiver does not apply is
  said once, or on the line of each host where the reasons differ.
- **A form is not a box**: it stands where its button is, at most 760 px wide, with what it does under its title. Beside its button is what keeps it from being
  sent, or in whose name it is. The one that revokes has the `final` button and says that it cannot be taken back.
- The waivers in the vmsctl.yaml of a host are not on this page, and it says so. A control waived by one or the other says which.

## Signing in

One panel: the token and the button of the page, and under a line how to make a token. The field says *Token*, not which: an `api`, an `operator` and an `admin` token all sign in, and the
command below changes with what the token is to do. A token never gets into the address, the storage of the browser or a message
([ADR 0015](../docs/adr/0015-dashboard-sign-in.md)). A refusal says under the field what to do about it: another token, a minute's wait, cookies. That
the server could not be reached at all is said in the same panel.

## Waiting, errors and nothing to show

- **Every state has the heading of its page**, one `h1`: while it loads, when it failed, and for an address that is no page.
- **Waiting** shows nothing for a fifth of a second, as most answers are there by then, and after it grey shapes where the answer will be: the
  sentence, the bands, and rows as high as the rows of that list are (with a height of their own for a phone).
  Tools that need no answer are there at once, and nothing moves when it comes. An answer that is asked for again leaves the old one, faint.
- **An error** stands where the answer would, in the shape of the next: what happened in bold, what the server said of it, and *Try again*. One that asking
  again cannot help has no button.
- **Nothing to show** is said in the middle of the panel with the way on, which is a link where it is another page: `NoResults` (nothing was ever sent: how to send the
  first), `NoHosts` (only another profile, or images, have results: go there), `NoMatch` (the filters: clear them).
- **The first run** is the overview without a result: the conclusion says so, and under it are three numbered steps, each with its command, this server's
  address in it and *Copy*. The demo is apart from them, under a line.

## The frame

The menu lies on the ground of the window, without a line, and the page is a panel with round corners beside it. The window scrolls,
not the panel, so that a page is found again where it was left; the edge of the panel stays. Under 1000 px the panel is the whole
window, and the menu folds behind a button in a bar over it.

The line at the top of the panel stays in view. It has the title at the left (on the page of a host or a control the way back), and at
the right the search for a host and the button of the page. The page of the hosts has a search of its own instead, and a phone has the
search on the overview only.

The menu holds the profile, the pages and the settings. The profile applies to every page but the waivers, where the menu says so instead of offering
a choice. An address that names a profile, as that of a control does, shows that one for as long as it is open: the menu and its counts are of it, and
the way back leads to the chosen one, which a link never changes. Choosing another one there leads to the list, as it need not have the same control;
choosing the one that is shown keeps it from then on. The order to fix in and the matrix are views (tabs) of the controls with addresses of their own; an address that worked goes on working.
