package collect

import (
	"path"
	"slices"
	"strings"
)

// ownDaemonConfig says why a daemon may not read its usual configuration file: "" when no option of the command line in its unit has to do with that. alone
// are the options that the check does not care about and that stand alone, valued those with a value. A word that is no option
// counts as a problem, as chronyd takes such words in place of its file, and so does another program, which may start the daemon in its own way. No error has
// a word of the command line.
func (u *unitFiles) ownDaemonConfig(unit, program, conf, alone, valued string) string {
	s := u.load(unit)
	for _, line := range s.ownTree {
		return unit + " can give " + program + " another " + conf + " than that of the host (" + line + ")"
	}
	for _, exec := range s.exec {
		c := u.startCommand(s, unit, exec)
		problem := program + " is started by " + unit + " in a way that vmsctl cannot follow, and may read other settings than those of " + conf + " (" + c.source + ")"
		if path.Base(c.program) != program || c.problem != "" || slices.ContainsFunc(c.args, func(a commandArg) bool { return a.open >= 0 }) {
			return problem
		}
		for i := 0; i < len(c.args); i++ {
			options, dash := strings.CutPrefix(c.args[i].text, "-")
			if !dash || options == "" {
				return problem
			}
			for options != "" {
				name := options[:1]
				options = options[1:]
				if strings.Contains(alone, name) {
					continue
				}
				if options == "" && i+1 < len(c.args) {
					i++
					options = c.args[i].text
				}
				if !strings.Contains(valued, name) && (name != "f" || options != conf) {
					return problem
				}
				options = ""
			}
		}
	}
	if len(s.problems) > 0 {
		return "the unit " + unit + " cannot be read completely: " + s.problems[0]
	}
	return ""
}

// onlyOptions says why a daemon may not read its usual configuration file, as ownDaemonConfig does, for a program with long options: any other argument than the options that
// are given counts as a problem. An option that ends with "=" is one with a number after it.
func (u *unitFiles) onlyOptions(unit, program, conf string, options ...string) string {
	s := u.load(unit)
	for _, line := range s.ownTree {
		return unit + " can give " + program + " another " + conf + " than that of the host (" + line + ")"
	}
	other := func(a commandArg) bool {
		text := a.text
		if strings.Contains(text, "=") {
			text = strings.TrimRight(text, "0123456789")
		}
		return a.open >= 0 || !slices.Contains(options, text)
	}
	for _, exec := range s.exec {
		c := u.startCommand(s, unit, exec)
		if path.Base(c.program) != program || c.problem != "" || slices.ContainsFunc(c.args, other) {
			return program + " is started by " + unit + " in a way that vmsctl cannot follow, and may read other settings than those of " + conf + " (" + c.source + ")"
		}
	}
	if len(s.problems) > 0 {
		return "the unit " + unit + " cannot be read completely: " + s.problems[0]
	}
	return ""
}
