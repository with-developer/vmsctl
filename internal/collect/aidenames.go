package collect

import (
	"bytes"
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

var (
	// commandPartRe are the names of variables that are set, the words of a command without their quotes, and the places where another command starts.
	commandPartRe = regexp.MustCompile("[A-Za-z_][A-Za-z0-9_]*\\+?=|[^ \t\r\"'`;&|(){}<>=:,]+|[`;&|()]|\\{(?:[ \t]|$)")
	// outputRe is where the output goes, arithmeticRe what is only a number, and testRe and listRe what has signs of the shell in it that start no command.
	outputRe     = regexp.MustCompile(`(?:[0-9]*|&)>[>&|]?[ \t]*("[^"]*"|[^ \t;&|()]*)`)
	arithmeticRe = regexp.MustCompile(`\$?\(\([^()]*\)\)`)
	testRe       = regexp.MustCompile(`\[\[ [^()` + "`" + `]* \]\]`)
	listRe       = regexp.MustCompile(`=\([^()` + "`" + `]*\)|=\(`)
	setRe        = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\+?=|\b(?:read|for)[ \t]+(?:-\S+[ \t]+)*([A-Za-z_][A-Za-z0-9_]*)`)
	sudoRe       = regexp.MustCompile(`\b(sudo|doas|pkexec)\b`)
	// beforeCommandRe are words that come before a command, and startsCommandRe the programs that start one after their options and their own words.
	beforeCommandRe = regexp.MustCompile(`^(if|then|else|elif|do|while|until|!|[0-9]+)$`)
	startsCommandRe = regexp.MustCompile(`^(exec|eval|command|time|nohup|setsid|env|sudo|doas|nice|ionice|timeout|flock|su|runuser|chrt|taskset|stdbuf|chroot|systemd-run|xargs)$`)
	// readerRe are the programs that run a file, which needs no mode for that, and inlineRe are their options with the code itself.
	readerRe = regexp.MustCompile(`^(\.|source|sh|bash|python[0-9.]*|perl|ruby|php|node)$`)
	inlineRe = regexp.MustCompile(`^(?:(?:sh|bash|python[0-9.]*) -[a-z]*c|perl -[a-zA-Z]*[eE]|(?:ruby|node) -[a-zA-Z]*e|php -r)$`)
	// codeRe is before the code that a shell gets as a word.
	codeRe = regexp.MustCompile(`(sh|su|runuser|flock)[ \t]([^'"]*[ \t])?-[a-zA-Z]*c[ \t]*$`)
	// shellWordRe are the words that a shell itself knows.
	shellWordRe = regexp.MustCompile(`^(\[|\[\[|\]|\]\]|test|echo|printf|read|export|local|set|unset|shift|return|exit|trap|ulimit|umask|wait|declare|typeset|readonly|for|case|select|function|done|fi|esac|break|continue|let|true|false|type|hash|cd|pushd|popd|kill|getopts|:)$`)
	// systemFileRe are the files of the system itself.
	systemFileRe = regexp.MustCompile(`^(/usr/([^l]|l[^o]).*|/etc/(profile|bashrc|rc\.d/init\.d/functions)|/root/\.bash(rc|_profile))$`)
)

// names looks at the scripts that a command names: also those with a relative path, those in PATH, and those that a shell or another interpreter reads. When a job of root starts something that vmsctl does not find, no check passes next to it, as that may be anything. What has an absolute path and is not there does not run, and where PATH is known, a name alone that is nowhere does not either.
func (j *aideJobs) names(text, source string, job *aideJob) {
	text = withoutQuoted(arithmeticRe.ReplaceAllString(text, " "))
	text = testRe.ReplaceAllString(text, " [ ")
	text = listRe.ReplaceAllStringFunc(text, strings.NewReplacer("$", " ", "(", " ", ")", " ").Replace)
	text = shellVarRe.ReplaceAllStringFunc(outputRe.ReplaceAllString(text, " "), func(v string) string {
		if value := job.env[strings.Trim(v, "${}")]; value != "" && value != aideHost {
			return value
		}
		return "$"
	})
	lost := func(is bool) {
		if is && (!job.easy || sudoRe.MatchString(text)) && !job.told {
			j.remade = source
		}
	}
	// starts: the next word is a command. wrapped: another program starts it. reader: what reads the next file, sure: and is a command itself, has: and got a file.
	starts, wrapped, reader, sure, has, last, before := true, false, "", false, false, "", ""
	for _, w := range append(commandPartRe.FindAllString(text, -1), ";") {
		last, before = before, w
		shell := reader == "." || reader == "source" || strings.HasSuffix(reader, "sh")
		name := path.Base(w)
		switch {
		case strings.ContainsAny(w[:1], "`;&|(){"):
			lost(reader != "" && sure && !has)
			starts, wrapped, reader = true, false, ""
			continue
		case reader != "" && inlineRe.MatchString(reader+" "+w):
			starts, reader = shell, ""
			continue
		case starts && startsCommandRe.MatchString(name):
			wrapped = true
			continue
		case w[0] == '-', strings.HasSuffix(w, "="), starts && beforeCommandRe.MatchString(w), shell && strings.HasPrefix(last, "-") && strings.HasSuffix(strings.ToLower(last), "o"): // bash -o pipefail
			continue
		}
		open := strings.Contains(w, "$") || strings.Contains(w, "/") && strings.ContainsAny(w, "*?")
		relative := !open && !path.IsAbs(w)
		files := j.find(w, reader != "" || last == "cd", job)
		runs := false
		for _, file := range files {
			runs = j.start(file, w, reader, source, text, *job) || runs
		}
		switch {
		case last == "cd":
			for _, dir := range files {
				job.enter(j.fsys, dir)
			}
			job.away = job.away || len(files) == 0 && !strings.Contains(text, "dirname") // the directory of the script is one of dirs
		case strings.HasSuffix(last, "="):
			continue // the value of a variable
		case shell:
			lost(sure && (open || relative && (job.away || len(files) == 0)))
			for _, file := range files {
				if reader != "." && reader != "source" {
					continue
				}
				if _, seen := j.sets[file]; !seen {
					data, _ := j.fsys.ReadFile(file)
					j.sets[file] = setBy(string(data))
				}
				job.forget(j.sets[file])
			}
			reader = ""
		case reader != "":
			lost(sure && (open || relative && job.away && len(files) > 0))
			has = has || len(files) > 0 || !relative
			continue
		case starts && len(files) == 0 && relative && !strings.Contains(w, "/"):
			lost(job.env["PATH"] == aideHost && !shellWordRe.MatchString(w) && !strings.Contains(job.code, w+"()"))
		case starts:
			lost(open || relative && strings.Contains(w, "/") && (job.away || len(files) == 0))
		}
		if readerRe.MatchString(name) && last != "cd" && (starts || name != "." && name != "source") {
			reader, sure, has = name, starts, false
		}
		starts = starts && wrapped && !runs
	}
}

// setBy gives the names of the variables that a text sets.
func setBy(text string) (names []string) {
	for _, m := range setRe.FindAllStringSubmatch(text, -1) {
		names = append(names, m[1]+m[2])
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// forget notes that the values of these variables are not known.
func (job *aideJob) forget(names []string) {
	for _, name := range names {
		if job.env[name] != "" {
			job.env[name] = aideHost
		}
	}
}

// withoutQuoted takes the signs of the shell out of texts in quotes, unless they are commands for a shell, and the end of each pair of parentheses: what is left of them ends a pattern of case.
func withoutQuoted(text string) string {
	out, quote, code, depth := []byte(text), byte(0), false, 0
	for i := 0; i < len(out); i++ {
		switch c := out[i]; {
		case c == '\\' && quote != '\'':
			i++
		case quote == 0 && (c == '"' || c == '\''):
			quote, code = c, codeRe.MatchString(text[max(0, i-200):i])
		case c == quote:
			quote = 0
		case c == '(' && (quote == 0 || code || quote == '"' && text[i-1] == '$'):
			depth++
		case c == ')' && depth > 0:
			depth--
			out[i] = ' '
		case code || quote == 0:
		case strings.IndexByte(";&|{()", c) >= 0, quote == '\'' && (c == '$' || c == '`'):
			out[i] = ' '
		}
	}
	return string(out)
}

// enter notes a directory where a relative path of the job may start.
func (job *aideJob) enter(fsys hostfs.FS, dir string) {
	if fi, err := fsys.Stat(dir); err == nil && fi.IsDir() && len(job.dirs) < aideMaxDirs && !slices.Contains(job.dirs, dir) {
		job.dirs = append(slices.Clone(job.dirs), dir)
	}
}

// find gives the files that a word may stand for: all of them, as the directory where the command runs is not followed. data is true when one that cannot be run counts too.
func (j *aideJobs) find(w string, data bool, job *aideJob) (files []string) {
	if path.IsAbs(w) {
		if _, err := j.fsys.Stat(w); err != nil {
			return nil
		}
		return []string{w}
	}
	w = strings.TrimPrefix(w, "~/")
	dirs := job.dirs
	if !strings.Contains(w, "/") {
		dirs = slices.Concat(strings.Split(job.env["PATH"], ":"), []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"}, dirs)
	}
	for _, dir := range dirs {
		if !path.IsAbs(dir) || strings.Contains(w, "$") {
			continue
		}
		name := path.Join(dir, w)
		fi, err := j.fsys.Stat(name)
		if err != nil || !data && (!fi.IsRegular() || fi.Perm()&0o111 == 0) {
			continue
		}
		if name = hostfs.RealPath(j.fsys, name, nil); !slices.Contains(files, name) {
			files = append(files, name)
		}
	}
	return files
}

// start follows a file that a command names as w. reader is the shell or the interpreter that reads it, if any. runs is true for a file that can be run.
func (j *aideJobs) start(name, w, reader, source, text string, job aideJob) (runs bool) {
	fi, err := j.fsys.Stat(name)
	if err != nil {
		return false
	}
	at := hostfs.RealPath(j.fsys, name, nil)
	shell := reader == "." || reader == "source" || strings.HasSuffix(reader, "sh")
	switch {
	case at == anacronProgram:
		j.anacron(job)
	case fi.IsDir() && strings.Contains(text, "run-parts"):
		j.runParts(path.Clean(name), source, job)
	case !fi.IsRegular() || reader == "" && fi.Perm()&0o111 == 0 && !strings.HasSuffix(name, "sh"): // no data
	case reader != "" && !shell, systemFileRe.MatchString(at) && (reader != "" || !path.IsAbs(w)):
		// Only whether it has to do with AIDE.
		mentions, seen := j.looked[at]
		if !seen {
			data, err := j.fsys.ReadFile(name)
			mentions = err != nil && !errors.Is(err, hostfs.ErrTooLarge) || !bytes.HasPrefix(data, []byte("\x7fELF")) && j.mentions(string(data))
			j.looked[at] = mentions
		}
		if mentions {
			if j.add("review", source, "a script that it starts has to do with AIDE, or cannot be read"); !job.told {
				j.remade = source
			}
		}
	default:
		j.follow(name, source, job)
	}
	return fi.IsRegular() && fi.Perm()&0o111 != 0
}
