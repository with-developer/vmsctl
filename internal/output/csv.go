package output

import (
	"encoding/csv"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/with-developer/vmsctl/internal/engine"
)

// The CSV report is for a spreadsheet: one row per control, the columns an auditor files (what was checked, the verdict, the
// evidence, how to fix it). It starts with a byte order mark, which is what makes Excel read the Korean titles as UTF-8.
const (
	csvBOM = "\xef\xbb\xbf"
	// maxCSVCell is the longest text of one cell; the rest is cut. A spreadsheet cell holds 32,767 characters, and a page of
	// evidence is not what a row is for (the JSON has all of it).
	maxCSVCell = 2000
	// maxCSVEvidence is how many evidence lines of a check are kept, and maxCSVChecks how many undecided or failed checks of
	// a control give evidence.
	maxCSVEvidence = 3
	maxCSVChecks   = 5
)

var csvHeader = []string{"host", "profile", "control", "title", "title_ko", "severity", "status", "checks_to_look_at", "evidence", "how_to_fix", "waiver", "how_to_fix_ko"}

// csvCell makes text safe for a spreadsheet. What a scan prints comes from the scanned host (a file name, a value in a
// configuration) or from a pack, and a spreadsheet takes a cell that starts with = + - @ (or a tab or a carriage return) for a
// formula: a value such as =HYPERLINK(...) would then run when the report is opened. Such a cell starts with an apostrophe, which
// stops the formula. A spreadsheet that opens a CSV file shows that apostrophe (it hides one only when it is typed into a cell), so
// a value such as -rw-r--r-- appears with it: a visible mark is the price of a report that cannot run anything. Line breaks and control characters are escaped, as in the table.
func csvCell(s string) string {
	s = clipTo(oneLine(s), maxCSVCell)
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// showKey is the key of a line that a MANUAL check shows: its place in the list, which tells nothing.
var showKey = regexp.MustCompile(`^show(\[\d+\])?$`)

// evidenceText is a line of evidence with its key and its source, unless the text starts with them, as most texts do.
func evidenceText(e engine.Evidence) string {
	text := e.Text
	if !startsWith(text, e.Key) && !showKey.MatchString(e.Key) {
		text = e.Key + " " + text
	}
	if !startsWith(text, e.Source) {
		text += " (" + e.Source + ")"
	}
	return text
}

// startsWith reports whether a text starts with a name or a path, and not with a longer one ("al" and "alice").
func startsWith(text, name string) bool {
	rest, ok := strings.CutPrefix(text, name)
	next, _ := utf8.DecodeRuneInString(rest)
	return ok && (name == "" || rest == "" || !unicode.IsLetter(next) && !unicode.IsDigit(next) && !strings.ContainsRune("/._-", next))
}

func writeCSV(w io.Writer, res *engine.Result) error {
	if _, err := io.WriteString(w, csvBOM); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	byRef := map[string]*engine.CheckResult{}
	for i := range res.Checks {
		byRef[res.Checks[i].Ref] = &res.Checks[i]
	}
	for _, c := range res.Controls {
		var look, evidence []string
		var fix, fixKo string
		undecided := 0
		for _, ref := range c.Checks {
			ck := byRef[ref]
			if ck == nil {
				// A result that lacks the check a control names (a partial or filtered one): say so, never an empty row.
				look = append(look, ref)
				evidence = append(evidence, ref+": the result has no detail of this check")
				continue
			}
			if ck.Status == engine.StatusPass || ck.Status == engine.StatusNotApplicable {
				continue
			}
			// The fix comes from the first failed check before any cap, so a long list never hides it; a waived control has
			// been accepted: its evidence says what was, and there is nothing left to fix.
			if fix == "" && ck.Status == engine.StatusFail && c.Waiver == nil {
				fix, fixKo = ck.Remediation, ck.RemediationKo
			}
			if len(look) >= maxCSVChecks {
				undecided++
				continue
			}
			look = append(look, ck.ID)
			for i, e := range ck.DecisiveFirst() {
				if i >= maxCSVEvidence {
					evidence = append(evidence, ck.ID+": ... "+strconv.Itoa(len(ck.Evidence)-maxCSVEvidence)+" more in the JSON result")
					break
				}
				evidence = append(evidence, ck.ID+": "+oneLine(evidenceText(e)))
			}
		}
		if undecided > 0 {
			look = append(look, "... "+strconv.Itoa(undecided)+" more")
		}
		waiver := ""
		if c.Waiver != nil {
			waiver = c.Waiver.Reason + " (until " + c.Waiver.Expires + ")"
		}
		row := []string{
			csvCell(res.Host.Hostname), csvCell(c.Profile), csvCell(c.ID), csvCell(c.Title), csvCell(c.TitleKo),
			csvCell(string(c.Severity)), csvCell(string(c.Status)),
			csvCell(strings.Join(look, "; ")), csvCell(strings.Join(evidence, " | ")), csvCell(fix), csvCell(waiver), csvCell(fixKo),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
