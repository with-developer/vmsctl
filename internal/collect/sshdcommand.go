package collect

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// maxImageCommandWork bounds the work on the command of an image, in bytes read. It runs no scripts that are followed, so it
// needs much less than maxCommandWork.
const maxImageCommandWork = 1 << 20

// sshdOfCommand looks for options of sshd in the command that a container of
// an image runs: ENTRYPOINT and CMD, with the text of "sh -c" as a shell reads
// it. Scripts that it runs are not read. problem says that the configuration
// is not known because of them, and keys are the keywords that only tell one
// server from another (sshdPerServer) and are not known. A command that names
// the configuration for something else than sshd -f may change it before the
// server starts, which is a problem too. variant is true when
// it starts another build of the distribution, such as sshd.pam of Alpine
// Linux, which has defaults of its own. Nothing has any text of the command,
// which can hold a secret.
func sshdOfCommand(ctx context.Context, fsys hostfs.FS, command []string) (keys []string, variant bool, problem string) {
	const what = "the command of the image"
	sshd := func(w string) bool { return strings.Contains(strings.ToLower(w), "sshd") } // also $SSHD
	if text := sshdOwnFiles.ReplaceAllString(strings.Join(command, " "), " "); sshdFiles.MatchString(text) {
		problem = what + " may change the configuration of sshd, which is read as it is in the image"
	}
	if !slices.ContainsFunc(command, sshd) {
		return nil, false, problem
	}
	started, open := false, false // an sshd, and a program that is not known
	r := &commandReader{units: newUnitFiles(ctx, fsys, false), vars: map[string]string{}, lost: map[string]bool{}, work: maxImageCommandWork}
	r.env = func(string) (string, varState) { return "", varUnknown }
	depth := 0
	r.depends = func(words []string, _ bool) {
		if slices.Contains(bystanders, words[0]) {
			return
		}
		program := programOf(words)
		open = open || program >= 0 && strings.Contains(words[program], notKnown)
		for i, w := range words {
			args := words[i+1:]
			switch {
			case !sshd(w):
				continue
			case strings.ContainsAny(w, " \t\r\n;&|$"): // the text of sh -c, with $0, $1 and so on
				depth++
				r.shell(w, args, depth)
				depth--
				continue
			case !sshdProgram.MatchString(path.Base(w)) || path.IsAbs(w) && !looksRunnable(fsys, w):
				continue
			case len(args) > 0 && !strings.HasPrefix(args[0], "-") && !strings.Contains(args[0], notKnown):
				continue // sshd does not start with such an argument
			case strings.Contains(w, "/") && !systemProgram(w):
				problem = what + " starts another sshd than the distribution's"
				continue
			}
			if !r.spend(len(args), depth) {
				return
			}
			var given []commandArg
			for _, a := range args {
				given = append(given, commandArg{text: a, open: strings.Index(a, notKnown), source: what})
			}
			o, server, trouble := parseSSHDOptions(given)
			if !server {
				continue
			}
			started, variant = started || i == program, variant || path.Base(w) != "sshd"
			if trouble != "" || len(o.unknown) > 0 || o.file != "" && o.file != sshdConfig {
				problem = what + " starts sshd with options that are not read"
			}
			for key := range o.set {
				if !sshdPerServer[key] {
					problem = what + " starts sshd with options that are not read"
				} else if !slices.Contains(keys, key) {
					keys = append(keys, key)
				}
			}
		}
	}
	r.depends(command, false)
	if (r.unknown || r.unread || open && !started || slices.ContainsFunc(command, unfollowed.MatchString)) && problem == "" {
		problem = what + " names sshd in a way that is not followed"
	}
	slices.Sort(keys)
	return keys, variant, problem
}

var (
	// sshdProgram are the names of the server in the packages of the distributions.
	sshdProgram = regexp.MustCompile(`^sshd(\.\w+)?$`)
	// sshdFiles are the configuration of the server, and its directory as a whole or with a pattern, in a command line.
	sshdFiles = regexp.MustCompile(`sshd_config|/etc/ssh(/+\.?)*($|[\s"'` + "`" + `;&|<>()]|[^\s"';&|]*[*?\[{$])`)
	// sshdOwnFiles are what a command line may name there: the file that sshd reads or tests, behind its options and -f, and the host keys.
	sshdOwnFiles = regexp.MustCompile(`(^|[\s;&|("'])(/usr)?/s?bin/sshd(\.\w+)?["']?(\s+-\w+(\s+[^-\s;&|<>()][^\s;&|<>()]*)?)*\s+-\w*f\s*["']?/etc/ssh/sshd_config\b|` +
		`/etc/ssh/ssh_host_[\w.*?-]*`)
	// unfollowed are expansions of a shell that commandReader takes for nothing, or for one word.
	unfollowed = regexp.MustCompile(`\$\{(\w+:?\+|@)`)
)

// programOf returns the place of the program that a command runs, also behind
// one that runs another (runners), or -1.
func programOf(words []string) int {
	skip := 0
	for i, w := range words {
		if of, ok := runners[path.Base(w)]; ok {
			skip = of.skip
			continue
		}
		if strings.HasPrefix(w, "-") {
			continue
		}
		if skip--; skip < 0 {
			return i
		}
	}
	return -1
}
