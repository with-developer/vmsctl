package cli

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/output"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

func newExplainCommand() *cobra.Command {
	var packs []string
	var langFlag string
	var list bool
	cmd := &cobra.Command{
		Use:   "explain ID... | --list",
		Short: "Explain a control or a check: what it looks at, why, and how to fix it",
		Long: `Explain prints what a control or a check is for: its severity, what it looks at, why it matters, and how
to fix a failure. A scan lists what failed; this tells what to do about it. ID is a control of a profile
(U-02, ES-07: every profile that has it is shown) or a check (ssh.permit-root-login). --list prints every
control and check with its title, to find the ID.`,
		Example: `  vmsctl explain --list
  vmsctl explain U-02
  vmsctl explain ssh.permit-root-login accounts.lockout-threshold
  vmsctl explain U-02 --lang ko`,
		Args: func(cmd *cobra.Command, args []string) error {
			if list && len(args) > 0 {
				return fmt.Errorf("--list takes no ID")
			}
			if !list {
				return cobra.MinimumNArgs(1)(cmd, args)
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			content, err := engine.Load(rules.FS, profiles.FS)
			if err != nil {
				return fmt.Errorf("built-in content: %w", err)
			}
			dirs, err := packDirsFrom(packs)
			if err != nil {
				return err
			}
			if _, err := addPacks(cmd, content, dirs); err != nil {
				return err
			}
			lang, err := resolveLang(langFlag)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if list {
				listContent(out, content, lang)
				return nil
			}
			missing := 0
			for i, id := range args {
				if i > 0 {
					fmt.Fprintln(out)
				}
				found := explain(out, content, id, lang)
				if !found && strings.ToUpper(id) != id {
					found = explain(out, content, strings.ToUpper(id), lang) // control IDs are upper case: u-02
				}
				if !found {
					hint := "vmsctl explain --list shows every ID"
					if near := nearIDs(content, id); len(near) > 0 {
						hint = "did you mean " + strings.Join(near, " or ") + "? " + hint
					}
					fmt.Fprintf(cmd.ErrOrStderr(), "vmsctl: nothing is called %s: it is neither a check nor a control of a profile (profiles: %s); %s\n", oneLineText(id), strings.Join(sortedProfileIDs(content), ", "), hint)
					missing++
				}
			}
			if missing > 0 {
				return fmt.Errorf("%d of %d not found", missing, len(args))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&langFlag, "lang", "", "language of the text: "+strings.Join(output.Languages, " or ")+", where a rule has Korean text (default: VMSCTL_LANG, else en)")
	cmd.Flags().BoolVar(&list, "list", false, "list every control of every profile and every check with its title, to find the ID to explain")
	cmd.Flags().StringArrayVar(&packs, "pack", nil, "also know the checks and profiles of this policy pack (docs/packs.md)")
	return cmd
}

// nearIDs are the IDs of checks and controls that id may have meant: the same letters and digits, or containing them
// ("ssh.permitrootlogin", "permit-root-login"), at most three. Short input matches only exactly: "u" is no guess.
func nearIDs(c *engine.Content, id string) []string {
	norm := func(s string) string {
		return strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
				return r
			case r >= 'A' && r <= 'Z':
				return r + 'a' - 'A'
			}
			return -1
		}, s)
	}
	want := norm(id)
	if want == "" {
		return nil
	}
	ids := slices.Collect(maps.Keys(c.Checks))
	for _, p := range c.Profiles {
		for _, ctl := range p.Controls {
			ids = append(ids, ctl.ID)
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	var same, within []string
	for _, cand := range ids {
		switch n := norm(cand); {
		case n == want:
			same = append(same, oneLineText(cand))
		case len(want) >= 6 && strings.Contains(n, want):
			within = append(within, oneLineText(cand))
		}
	}
	same = append(same, within...)
	return same[:min(len(same), 3)]
}

// listContent prints the controls of every profile and every check, one line each: the IDs that explain takes.
func listContent(w io.Writer, c *engine.Content, lang string) {
	fmt.Fprintf(w, "%s\n", label(lang, "Controls and checks: vmsctl explain ID", "점검 항목과 점검: vmsctl explain ID"))
	for _, pid := range sortedProfileIDs(c) {
		p := c.Profiles[pid]
		fmt.Fprintf(w, "\n%s (%s %d): %s\n", oneLineText(pid), label(lang, "revision", "리비전"), p.Revision, oneLineText(pick(lang, p.Title, p.TitleKo)))
		for _, ctl := range p.Controls {
			fmt.Fprintf(w, "  %-6s [%s]  %s\n", oneLineText(ctl.ID), ctl.Severity, oneLineText(pick(lang, ctl.Title, ctl.TitleKo)))
		}
	}
	fmt.Fprintf(w, "\n%s\n", label(lang, "Checks", "점검"))
	for _, id := range slices.Sorted(maps.Keys(c.Checks)) {
		ch := c.Checks[id]
		fmt.Fprintf(w, "  %-44s %s\n", oneLineText(id), oneLineText(pick(lang, ch.Title, ch.TitleKo)))
	}
}

func sortedProfileIDs(c *engine.Content) []string { return slices.Sorted(maps.Keys(c.Profiles)) }

// explain prints a check, or the controls with this ID; it reports whether there was anything.
func explain(w io.Writer, c *engine.Content, id string, lang string) bool {
	found := false
	if ch := c.Checks[id]; ch != nil {
		explainCheck(w, ch, "", lang)
		found = true
	}
	for _, pid := range sortedProfileIDs(c) {
		for _, ctl := range c.Profiles[pid].Controls {
			if ctl.ID != id {
				continue
			}
			if found {
				fmt.Fprintln(w)
			}
			found = true
			fmt.Fprintf(w, "%s  %s  [%s]\nprofile %s, %s\n", oneLineText(ctl.ID), oneLineText(pick(lang, ctl.Title, ctl.TitleKo)), ctl.Severity, oneLineText(pid), oneLineText(c.Profiles[pid].Title))
			if ctl.Manual != "" {
				fmt.Fprintf(w, "\n%s\n%s\n", label(lang, "A person decides this one:", "사람이 판단하는 항목입니다:"), wrap(pick(lang, ctl.Manual, ctl.ManualKo), "  "))
			}
			for _, ref := range ctl.Checks {
				if ch := c.Checks[ref]; ch != nil {
					fmt.Fprintln(w)
					explainCheckWith(w, ch, "  ", ctl.Params[ref], lang)
				}
			}
		}
	}
	return found
}

func explainCheck(w io.Writer, c *engine.Check, indent, lang string) {
	explainCheckWith(w, c, indent, nil, lang)
}

// pick is the text in the language asked for: the Korean one where it is asked for and there is one.
func pick(lang, text, ko string) string {
	if lang == "ko" && strings.TrimSpace(ko) != "" {
		return ko
	}
	return text
}

// label is a heading in the language asked for.
func label(lang, en, ko string) string {
	if lang == "ko" {
		return ko
	}
	return en
}

// explainCheckWith is explainCheck for a check as a control maps it: set are the parameters the control gives it.
func explainCheckWith(w io.Writer, c *engine.Check, indent string, set map[string]any, lang string) {
	fmt.Fprintf(w, "%s%s  %s  [%s]\n", indent, oneLineText(c.ID), oneLineText(pick(lang, c.Title, c.TitleKo)), c.Severity)
	section := func(name, text string) {
		if strings.TrimSpace(text) != "" {
			fmt.Fprintf(w, "%s%s:\n%s\n", indent, name, wrap(text, indent+"  "))
		}
	}
	section(label(lang, "What it looks at", "무엇을 점검하나"), pick(lang, c.Description, c.DescriptionKo))
	section(label(lang, "Why it matters", "왜 중요한가"), pick(lang, c.Rationale, c.RationaleKo))
	section(label(lang, "How to fix it", "조치 방법"), pick(lang, c.Remediation, c.RemediationKo))
	if c.Manual != nil {
		section(label(lang, "A person decides", "사람이 판단합니다"), pick(lang, c.Manual.Guidance, c.Manual.GuidanceKo))
	}
	if len(c.Platforms) > 0 {
		fmt.Fprintf(w, "%s%s %s\n", indent, label(lang, "Applies to:", "적용 대상:"), oneLineText(strings.Join(c.Platforms, ", ")))
	}
	if c.Applies != "" {
		fmt.Fprintf(w, "%s%s %s\n", indent, label(lang, "Applies when:", "적용 조건:"), oneLineText(c.Applies))
	}
	for _, name := range slices.Sorted(maps.Keys(c.Params)) {
		p := c.Params[name]
		dir := ""
		if p.Stricter != "" {
			dir = ", stricter is " + p.Stricter
			if lang == "ko" {
				dir = ", 더 엄격한 쪽은 " + map[string]string{"lower": "낮은 값", "higher": "높은 값"}[p.Stricter]
			}
		}
		value := fmt.Sprintf(label(lang, "default %v%s", "기본값 %v%s"), oneLineText(fmt.Sprint(p.Default)), dir)
		if how := p.ProfileText(lang == "ko"); how != "" {
			if v, ok := set[name]; ok {
				value = fmt.Sprintf(label(lang, "this control requires %q", "이 점검 항목의 값은 %q"), oneLineText(fmt.Sprint(v)))
			} else {
				value = oneLineText(how)
			}
		} else if v, ok := set[name]; ok {
			value = fmt.Sprintf(label(lang, "this control requires %v; the check's default is %v%s", "이 점검 항목은 %v을(를) 요구합니다. 점검의 기본값은 %v%s"), oneLineText(fmt.Sprint(v)), oneLineText(fmt.Sprint(p.Default)), dir)
		}
		fmt.Fprintf(w, "%s%s %s (%s): %s\n", indent, label(lang, "Parameter", "매개변수"), oneLineText(name), value, oneLineText(p.Description))
		if len(set) > 0 {
			continue // what this control can no longer choose
		}
		switch {
		case p.Matches != "":
			fmt.Fprintf(w, "%s  %s %s\n", indent, label(lang, "Must match:", "형식:"), oneLineText(p.Matches))
		case len(p.OneOf) > 0:
			fmt.Fprintf(w, "%s  %s\n%s\n", indent, label(lang, "One of:", "쓸 수 있는 값:"), wrap(strings.Join(p.OneOf, ", "), indent+"    "))
		}
	}
}

// wrap makes text one paragraph, cut into lines of about 100 characters, each starting with indent. The text
// may come from a pack, so control characters do not reach the terminal.
// displayWidth is how many terminal columns a text takes: a Korean (or other East Asian) letter takes two.
func displayWidth(s string) int {
	n := 0
	for _, r := range s {
		switch {
		case r >= 0x1100 && r <= 0x115F, r >= 0x2E80 && r <= 0xA4CF, r >= 0xAC00 && r <= 0xD7A3, r >= 0xF900 && r <= 0xFAFF, r >= 0xFF00 && r <= 0xFF60:
			n += 2
		default:
			n++
		}
	}
	return n
}

func wrap(text, indent string) string {
	words := strings.Fields(oneLineText(text)) // one paragraph, and what a pack wrote does not reach the terminal raw
	var lines []string
	line := indent
	for _, w := range words {
		if displayWidth(line)+displayWidth(w)+1 > 100 && strings.TrimSpace(line) != "" {
			lines = append(lines, line)
			line = indent
		}
		if strings.TrimSpace(line) != "" {
			line += " "
		}
		line += w
	}
	if strings.TrimSpace(line) != "" {
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}
