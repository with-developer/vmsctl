package collect

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// commandPlace is a file and a line at the beginning of a message: "/etc/ssh/sshd_config line 3: ", "/etc/ssh/sshd_config: line 3: " or
// "/etc/ssh/sshd_config: ". Another path without a line can be one that a file names.
var commandPlace = regexp.MustCompile(`^(?:(/[^\s:"']+):? line ([0-9]{1,9})|/etc/ssh/sshd_config): `)

// commandReasons are words of messages and what vmsctl says for them. The first that a line has counts.
var commandReasons = []struct{ words, says string }{
	// Of sshd.
	{"no argument after keyword", "no argument after a keyword"},
	{"bad configuration option", "bad configuration option"},
	{"extra arguments at end of line", "extra arguments at the end of the line"},
	{"is not allowed within a match block", "a keyword that is not allowed within a Match block"},
	{"invalid quotes", "invalid quotes"},
	{`unsupported option "`, "unsupported option"},
	{"bad match condition", "bad Match condition"},
	{"bad ssh2 ", "bad list of algorithms"},
	{"bad key types", "bad list of algorithms"},
	{"bad yes/", "bad argument"},
	{"badly formatted port number", "badly formatted port number"},
	{"invalid time value", "invalid time value"},
	{"bad addr or host", "bad address or host"},
	{"too many recursive configuration includes", "too many recursive includes"},
	{"missing argument", "missing argument"},
	{"must be owned by root and not group or world-writable", "its directory for privilege separation must belong to root and not be writable by others"},
	{sshdConfig + ": no such file or directory", "no such file or directory"},
	{sshdConfig + ": permission denied", "permission denied"},
	// Of systemctl.
	{"system has not been booted with systemd", "the system has not been booted with systemd"},
	{"failed to connect to bus", "failed to connect to the bus"},
	{"failed to connect to system scope bus", "failed to connect to the bus"},
	{"failed to list units", "failed to list units"},
}

// commandWarnings begin what sshd says after the place of a line that it goes on without.
var commandWarnings = []string{"Deprecated option ", "Unsupported option "}

// commandError is the error for a command that failed. Its message can quote the files that the command reads, and one of them can be a link to a file with
// a secret. So nothing of the message is in the error but the place, and the reason in words of vmsctl.
func commandError(c hostfs.Command, out hostfs.Output) error {
	said := "its message is left out, as it may quote a file: run the command to see it"
	for line := range strings.Lines(string(out.Stderr)) {
		place := commandPlace.FindStringSubmatch(line)
		if place != nil && slices.ContainsFunc(commandWarnings, func(w string) bool { return strings.HasPrefix(line[len(place[0]):], w) }) {
			continue
		}
		lower := strings.ToLower(line)
		i := slices.IndexFunc(commandReasons, func(r struct{ words, says string }) bool { return strings.Contains(lower, r.words) })
		if place == nil && i < 0 {
			continue
		}
		if i >= 0 {
			said = commandReasons[i].says
		}
		if place != nil && place[1] != "" {
			said = place[1] + " line " + place[2] + ": " + said
		} else if place != nil {
			said = sshdConfig + ": " + said
		}
		break
	}
	return fmt.Errorf("%s exited with %d: %s", c, out.ExitCode, said)
}
