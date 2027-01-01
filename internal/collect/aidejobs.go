package collect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

const (
	aideProgram     = "/usr/sbin/aide"
	anacronProgram  = "/usr/sbin/anacron"
	anacrontabFile  = "/etc/anacrontab"
	sendmailProgram = "/usr/sbin/sendmail"
	crondSettings   = "/etc/sysconfig/crond"
	// aideWeek is how many days may be between two checks: the STIG asks for one a week or more.
	aideWeek = 7
	// Limits of what cron runs that vmsctl follows.
	aideMaxScripts    = 2000
	aideMaxScriptSize = 1 << 20
	aideMaxJobDepth   = 5
	aideMaxJoined     = 16 << 10 // of lines that end in a backslash
	// anacronJob is the checksum of /etc/cron.hourly/0anacron of cronie in Enterprise Linux 9, which runs "anacron -s" unless the jobs ran today or the host has only its battery.
	anacronJob = "21f8f224c065850ce87483bd785b036846060b6547497d4a687aa8462b25dc96"
)

// aideRun is a place that runs AIDE, or seems to. Its texts never have the text of the command, which can hold a password.
type aideRun struct {
	verdict string // "yes" for a check whose result somebody gets by mail; "no" for one that does not work or that nobody hears of; "review" when a person has to look
	why     string
	source  string
}

// aideJob is how a command is started.
type aideJob struct {
	env    map[string]string // the variables that are set; aideHost for a value that is not known
	local  []string          // those of them that a program does not get
	period int               // the most days between two runs
	mailed string            // "yes" when what the command prints is mailed, "no" when it is lost, or else "review"
	doubt  bool              // the command may not run, or run in another way
	strict bool              // a command that fails ends the script (set -e)
	told   bool              // it has compared the files already
	naming string            // the place where a variable got the name of a database
	open   []string          // the scripts that are being read
	depth  int
}

// aideJobs looks for what runs AIDE.
type aideJobs struct {
	ctx      context.Context
	fsys     hostfs.FS
	config   *aideConfig
	runs     []aideRun
	problems []string
	scripts  int
	mailer   bool // there is a sendmail
	crond    bool // crond runs in the way of its package
	// broken is why no run of AIDE checks anything, with where that is.
	broken, brokenAt string
	prints           bool // a report goes to the standard output
	elsewhere        bool // a report goes neither there nor into a file
	// remade is the place of a job that makes a new database, which the next check may compare the files with.
	remade string
}

// findAIDEJobs follows the jobs that cron and anacron start as root, and the timers of systemd.
func findAIDEJobs(ctx context.Context, h *hostfs.Host, config *aideConfig) *aideJobs {
	j := &aideJobs{ctx: ctx, fsys: h.FS, config: config}
	j.settings()
	j.mailer, j.crond = j.program(sendmailProgram), j.stockCrond()
	j.crontab("/etc/crontab", true)
	entries, err := h.FS.ReadDir("/etc/cron.d")
	if err != nil && !hostfs.IsMissing(err) {
		j.problem(err.Error())
	}
	for _, e := range entries {
		if n := e.Name(); n[0] != '.' && n[0] != '#' && !strings.HasSuffix(n, "~") && !slices.Contains([]string{".rpmsave", ".rpmorig", ".rpmnew"}, path.Ext(n)) {
			j.crontab(e.Path, true)
		}
	}
	j.crontab("/var/spool/cron/root", false)
	j.timers(h)
	return j
}

// result is the verdict for the host: the best of what was found.
func (j *aideJobs) result() (run aideRun, known bool) {
	best := func(verdict string) int {
		return slices.IndexFunc(j.runs, func(r aideRun) bool { return r.verdict == verdict })
	}
	if i := best("yes"); i >= 0 {
		if j.remade != "" {
			return aideRun{verdict: "review", source: j.remade, why: "a job may put a new database in place before the check"}, true
		}
		return j.runs[i], true
	}
	if len(j.problems) > 0 {
		return aideRun{}, false
	}
	if i := best("review"); i >= 0 {
		return j.runs[i], true
	}
	if i := best("no"); i >= 0 {
		return j.runs[i], true
	}
	return aideRun{verdict: "no", why: "no cron job of root and no timer of systemd runs AIDE"}, true
}

// problem notes why it is not known what cron runs, once.
func (j *aideJobs) problem(text string) {
	if !slices.Contains(j.problems, text) {
		j.problems = append(j.problems, text)
	}
}

func (j *aideJobs) add(verdict, source, why string) {
	j.runs = append(j.runs, aideRun{verdict: verdict, source: source, why: why})
}

// settings looks at what every check needs: a database to compare with, and places for the reports.
func (j *aideJobs) settings() {
	c := j.config
	switch fi, err := j.fsys.Stat(c.database); {
	case c.database == "":
		j.broken, j.brokenAt = "review", c.databaseAt
	case err == nil && fi.IsRegular() && fi.Size > 0:
	case err == nil || hostfs.IsMissing(err):
		j.broken, j.brokenAt = "the database that AIDE compares the files with is not there, or is empty (aide --init makes one)", c.databaseAt
	default:
		j.problem("whether AIDE has a database is not known: " + c.databaseAt)
	}
	for _, r := range c.reports {
		switch r.kind {
		case "stdout":
			j.prints = true
		case "file":
			if r.file == "" {
				j.elsewhere = true
			} else if fi, err := j.fsys.Stat(path.Dir(r.file)); hostfs.IsMissing(err) || err == nil && !fi.IsDir() {
				j.broken, j.brokenAt = "AIDE ends at once: the directory of a report is not there", r.source
			}
		default:
			j.elsewhere = true
		}
	}
}

// program reports whether there is a program at this path.
func (j *aideJobs) program(name string) bool {
	fi, err := j.fsys.Stat(name)
	return err == nil && fi.IsRegular() && fi.Perm()&0o111 != 0
}

var crondArgsRe = regexp.MustCompile(`^[ \t]*CRONDARGS[ \t]*=[ \t]*(""|'')?[ \t]*$`)

// stockCrond reports whether crond runs without options and with the unit of its package: with -s and -m it mails nothing.
func (j *aideJobs) stockCrond() bool {
	for _, name := range []string{"/etc/systemd/system/crond.service", "/etc/systemd/system/crond.service.d", "/run/systemd/system/crond.service.d", "/usr/lib/systemd/system/crond.service.d"} {
		if _, err := j.fsys.Lstat(name); !hostfs.IsMissing(err) {
			return false
		}
	}
	data, err := j.fsys.ReadFile(crondSettings)
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' && !crondArgsRe.MatchString(line) {
			return false
		}
	}
	return true
}

var (
	cronVariableRe = regexp.MustCompile(`^(?:"([^"]*)"|'([^']*)'|([^ \t="'#]+))[ \t]*=[ \t]*(.*)$`)
	cronEntryRe    = regexp.MustCompile(`^-?((?:[^ \t@]\S*[ \t]+){5}|@\S+[ \t]+)(.*)$`)
	// aideMentionRe finds the name of AIDE in a command: also in a path, and in the name of a variable or a file.
	aideMentionRe = regexp.MustCompile(`(^|[^A-Za-z0-9])aide([^A-Za-z]|$)`)
)

// crontab reads the jobs of a crontab; in one of the system, the name of the user comes before the command.
func (j *aideJobs) crontab(name string, system bool) {
	data, err := j.fsys.ReadFile(name)
	fi, err2 := j.fsys.Stat(name)
	if err != nil || err2 != nil {
		if !hostfs.IsMissing(err) {
			j.problem("the crontab " + name + " cannot be read")
		}
		return
	}
	// crond takes no crontab that others can write or that somebody else owns (misc.c and database.c of cronie).
	refused := fi.UID != 0 || fi.Perm()&0o7533 != 0o400 || fi.Nlink > 1
	env := map[string]string{"PATH": "/usr/bin:/bin"}
	lines := strings.SplitAfter(string(data), "\n")
	for i, line := range lines {
		source := name + ":" + strconv.Itoa(i+1)
		line = strings.TrimLeft(line, " \t")
		if line == "" || line[0] == '#' || line[0] == '\n' {
			continue
		}
		whole := strings.HasSuffix(line, "\n") // crond skips a last line without an end
		line = strings.TrimRight(line, " \t\n")
		if cronVariable(env, line) {
			continue
		}
		m := cronEntryRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		command, user := m[2], "root"
		if system {
			user, command = cutWord(command)
		}
		if user != "root" {
			if aideMentionRe.MatchString(command) {
				j.add("review", source, "another user than root runs it")
			}
			continue
		}
		period, known := cronPeriod(strings.Fields(m[1]))
		if home, set := env["HOME"]; set { // crond runs nothing when it cannot go there
			fi, err := j.fsys.Stat(home)
			known = known && path.IsAbs(home) && err == nil && fi.IsDir()
		}
		known = known && !slices.ContainsFunc(slices.Collect(maps.Keys(env)), strangeVariableRe.MatchString)
		job := aideJob{env: maps.Clone(env), period: period, mailed: j.mails(env), doubt: !known || refused || !whole}
		if !j.crond && job.mailed != "no" {
			job.mailed = "review"
		}
		if refused && aideMentionRe.MatchString(command) {
			j.add("no", source, "cron refuses the crontab: others can write it, it can be run, or root does not own it")
			continue
		}
		text, input := cronInput(command)
		job.doubt = job.doubt || input
		j.shell(text, func(int) string { return source }, job, false)
	}
}

// cronVariable sets a variable of a crontab or an anacrontab. It reports whether the line is for one.
func cronVariable(env map[string]string, line string) bool {
	m := cronVariableRe.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	value := strings.TrimRight(m[4], " \t")
	if n := len(value); n > 1 && (value[0] == '"' || value[0] == '\'') && value[n-1] == value[0] {
		value = value[1 : n-1]
	}
	env[m[1]+m[2]+m[3]] = value
	return true
}

func cutWord(text string) (word, rest string) {
	text = strings.TrimLeft(text, " \t")
	if i := strings.IndexAny(text, " \t"); i >= 0 {
		return text[:i], strings.TrimLeft(text[i:], " \t")
	}
	return text, ""
}

// cronInput takes off a command what comes after a %, which cron gives to it as its input.
func cronInput(command string) (text string, input bool) {
	var b strings.Builder
	for i := 0; i < len(command); i++ {
		switch {
		case command[i] == '\\' && i+1 < len(command) && command[i+1] == '%':
			b.WriteByte('%')
			i++
		case command[i] == '%':
			return b.String(), true
		default:
			b.WriteByte(command[i])
		}
	}
	return b.String(), false
}

// mails says whether cron and anacron mail what a job prints.
func (j *aideJobs) mails(env map[string]string) string {
	to, set := env["MAILTO"]
	switch {
	case set && to == "":
		return "no"
	case !j.mailer || set && !mailRecipientRe.MatchString(to):
		return "review"
	}
	return "yes"
}

var mailRecipientRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*(@[A-Za-z0-9.-]+)?(,[A-Za-z0-9][A-Za-z0-9._+-]*(@[A-Za-z0-9.-]+)?)*$`)

var (
	cronMonths = strings.Fields("jan feb mar apr may jun jul aug sep oct nov dec")
	cronDays   = strings.Fields("sun mon tue wed thu fri sat")
)

// cronPeriod is the largest number of days between two runs of a job. known is false for a time that crond may refuse, or that never comes.
func cronPeriod(fields []string) (days int, known bool) {
	if len(fields) == 1 {
		switch fields[0] {
		case "@hourly", "@daily", "@midnight":
			return 1, true
		case "@weekly":
			return aideWeek, true
		case "@monthly":
			return 31, true
		case "@yearly", "@annually":
			return 366, true
		}
		return 0, false
	}
	var sets [5]uint64
	limits := [5][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for i, field := range fields {
		var names []string
		switch i {
		case 3:
			names = cronMonths
		case 4:
			names = cronDays
		}
		set, ok := cronField(field, limits[i][0], limits[i][1], names)
		if !ok {
			return 0, false
		}
		sets[i] = set
	}
	sets[4] |= sets[4] >> 7 & 1 // 7 is sunday too
	both := fields[2][0] == '*' || fields[4][0] == '*'
	last, most := -1, 0
	start := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	for d := range 9 * 366 { // with a leap year, and every day of the week for the 29th of February
		day := start.AddDate(0, 0, d)
		in := func(set uint64, n int) bool { return set&(1<<n) != 0 }
		ofMonth, ofWeek := in(sets[2], day.Day()), in(sets[4], int(day.Weekday()))
		due := ofMonth || ofWeek
		if both {
			due = ofMonth && ofWeek
		}
		if !due || !in(sets[3], int(day.Month())) {
			continue
		}
		if last >= 0 {
			most = max(most, d-last)
		}
		last = d
	}
	return most, most > 0
}

// cronField is the set of values of one field: 1,5-20/3 or *.
func cronField(text string, low, high int, names []string) (set uint64, ok bool) {
	value := func(s string) (int, bool) {
		if i := slices.Index(names, strings.ToLower(s)); i >= 0 {
			return i + low, true
		}
		n, err := strconv.Atoi(s)
		return n, err == nil && len(s) < 3 && s[0] != '-' && s[0] != '+' && n >= low && n <= high
	}
	for part := range strings.SplitSeq(text, ",") {
		span, every, stepped := strings.Cut(part, "/")
		from, to, ranged := strings.Cut(span, "-")
		a, b, step := low, high, 1
		if span != "*" {
			if a, ok = value(from); !ok {
				return 0, false
			}
			if b = a; ranged {
				if b, ok = value(to); !ok || b < a {
					return 0, false
				}
			}
		}
		if stepped {
			n, err := strconv.Atoi(every)
			if err != nil || n < 1 || n > 99 || span != "*" && !ranged {
				return 0, false
			}
			step = n
		}
		for ; a <= b; a += step {
			set |= 1 << a
		}
	}
	return set, true
}

// aideStage is one command of a pipeline.
type aideStage struct {
	words   []shellWord
	out     string // where its standard output goes: "" for the next stage, "null", or "file"
	err     string // and its errors: "" for where they went anyway, "out", "null" or "file"
	assigns []shellWord
}

// readPipeline reads a line that is one pipeline of plain commands. ok is false for anything else: lists, conditions, here-documents, input from a file.
func readPipeline(line string) (stages []aideStage, ok bool) {
	comment, open, heredocs, _ := shellText(line)
	if open || len(heredocs) > 0 {
		return nil, false
	}
	line = line[:comment]
	stage := aideStage{}
	for {
		if line = strings.TrimLeft(line, " \t"); line == "" {
			break
		}
		switch line[0] {
		case ';':
			if strings.Trim(line, "; \t") != "" || strings.HasPrefix(line, ";;") {
				return nil, false
			}
			line = ""
			continue
		case '|':
			if len(stage.words) == 0 || strings.HasPrefix(line, "||") || strings.HasPrefix(line, "|&") {
				return nil, false
			}
			stages, stage, line = append(stages, stage), aideStage{}, line[1:]
			continue
		}
		if m := redirectRe.FindString(line); m != "" {
			line = line[len(m):]
			descriptor, both := strings.TrimRight(m, "> \t"), false
			if both = strings.HasPrefix(descriptor, "&"); !both && strings.HasPrefix(line, "&") {
				if descriptor != "2" || !strings.HasPrefix(line, "&1") || len(line) > 2 && strings.IndexByte(" \t|;", line[2]) < 0 {
					return nil, false
				}
				stage.err, line = cmp.Or(stage.out, "out"), line[2:]
				continue
			}
			if line == "" {
				return nil, false
			}
			w, n := readShellWord(line, commandStop)
			if line = line[n:]; w.raw == "" || strings.Contains(commandStop, w.raw[:1]) || strings.ContainsAny(w.raw, "`") || w.text != w.own {
				return nil, false
			}
			to := "file"
			if w.raw == "/dev/null" {
				to = "null"
			}
			if both || descriptor != "2" {
				stage.out = to
			}
			if both || descriptor == "2" {
				stage.err = to
			}
			continue
		}
		if strings.IndexByte(commandStop, line[0]) >= 0 {
			return nil, false
		}
		w, n := readShellWord(line, commandStop)
		line = line[n:]
		if len(stage.words) == 0 && assignmentRe.MatchString(w.raw) {
			stage.assigns = append(stage.assigns, w)
			continue
		}
		stage.words = append(stage.words, w)
	}
	if len(stage.words) == 0 && len(stages) > 0 {
		return nil, false
	}
	return append(stages, stage), true
}

var (
	redirectRe   = regexp.MustCompile(`^(?:&|[12]?)>>?[ \t]*`)
	assignmentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	shellVarRe   = regexp.MustCompile(`\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})`)
	plainWordRe  = regexp.MustCompile(`^[A-Za-z0-9_@.,:/+=%-]+$`)
)

// plain is the text of a word, with the variables that are known. ok is false when the shell may make something else of it.
func plain(w shellWord, env map[string]string) (text string, ok bool) {
	if !strings.ContainsAny(w.raw, "$`\\'\"") {
		return w.raw, plainWordRe.MatchString(w.raw)
	}
	if strings.ContainsAny(w.raw, "`\\") || strings.Contains(w.raw, "'") && strings.Contains(w.raw, "$") {
		return "", false
	}
	known := true
	text = shellVarRe.ReplaceAllStringFunc(w.text, func(v string) string {
		value, set := env[strings.Trim(v, "${}")]
		known = known && set && plainWordRe.MatchString(value)
		return value
	})
	return text, known && plainWordRe.MatchString(text)
}

// harmlessCommands are those that cannot keep a check after them from running, or from finding changes.
var harmlessCommands = strings.Fields("echo printf sleep umask true : cd date hostname logger")

var (
	// strangeVariableRe are variables that change what a shell does, or that it does not let a script set.
	strangeVariableRe = regexp.MustCompile(`^(BASH.*|ENV|LD_.*|SHELLOPTS|IFS|UID|EUID|PPID|POSIXLY_CORRECT|MAILRC)$`)
	shortSleepRe      = regexp.MustCompile(`^[0-9]{1,5}$`)
	// expansionRe are variables in braces that stay what they are: others, such as ${A:?}, can end the script.
	expansionRe = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*\}`)
	remakeRe    = regexp.MustCompile(`(^|[ \t])(--init|--update|-[iu])([^A-Za-z]|$)`)
)

// shell looks for AIDE in commands of a shell. at is the place of a line; in a script more commands can come after one.
func (j *aideJobs) shell(code string, at func(line int) string, job aideJob, script bool) {
	if shell, set := job.env["SHELL"]; set && !isShell(shell) {
		job.doubt = true
	}
	lines := strings.Split(code, "\n")
	end := len(lines)
	for end > 0 && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	for i := 0; i < len(lines); i++ {
		if j.ctx.Err() != nil {
			j.problem("there was no time to follow what cron runs")
			return
		}
		source := at(i + 1)
		line := lines[i]
		for len(line) < aideMaxJoined && takesNextLine(line) && i+1 < len(lines) {
			i++
			line = line[:len(line)-1] + lines[i]
		}
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		if m := exportRe.FindStringSubmatch(line); m != nil && m[1] == m[3] { // PATH=/x; export PATH
			line = "export " + m[1] + "=" + m[2]
		}
		last := !script || i+1 >= end
		if stages, ok := readPipeline(line); ok && len(line) < aideMaxJoined && j.pipeline(stages, source, &job, last) {
			continue
		}
		// Something that vmsctl does not follow.
		if text := stripShellComment(line); aideMentionRe.MatchString(text) {
			j.add("review", source, "the command is not one that vmsctl follows")
			if j.remaking(text) {
				j.remakes(source, &job)
			}
		}
		job.doubt = true
		j.mentioned(line, source, job)
	}
}

// takesNextLine reports whether the shell takes the next line as a part of this one: not when it ends in a comment.
func takesNextLine(line string) bool {
	if !continues(line) {
		return false
	}
	comment, _, _, _ := shellText(line)
	return comment == len(line)
}

// remaking reports whether a command may make a new database, or put one in place of the other.
func (j *aideJobs) remaking(text string) bool {
	return remakeRe.MatchString(text) || strings.Contains(text, "aide.db") || j.config.database != "" && strings.Contains(text, j.config.database)
}

// remakes notes a job that makes a new database. One after the check of the same job is for the next time.
func (j *aideJobs) remakes(source string, job *aideJob) {
	if !job.told {
		j.remade = source
	}
	job.doubt = true
}

// mentioned follows the programs that a line names which vmsctl does not understand.
func (j *aideJobs) mentioned(line, source string, job aideJob) {
	for line != "" {
		if strings.IndexByte(" \t\r"+commandStop, line[0]) >= 0 {
			line = line[1:]
			continue
		}
		w, n := readShellWord(line, commandStop)
		line = line[n:]
		switch name, ok := plain(w, job.env); {
		case !ok || !path.IsAbs(name):
		case hostfs.RealPath(j.fsys, name, nil) == anacronProgram:
			j.anacron(job)
		default:
			if fi, err := j.fsys.Stat(name); err == nil && fi.IsRegular() && (fi.Perm()&0o111 != 0 || strings.HasSuffix(name, "sh")) { // no data
				j.follow(name, source, job, strings.HasSuffix(name, "sh") && !isShell(name))
			}
		}
	}
}

// pipeline looks at one pipeline. It reports whether vmsctl knows what it does, as far as it matters here; the lines after it run then.
func (j *aideJobs) pipeline(stages []aideStage, source string, job *aideJob, last bool) bool {
	first := stages[0]
	redirected := first.out != "" || first.err != ""
	for _, s := range stages {
		for _, w := range slices.Concat(s.assigns, s.words) {
			if raw := expansionRe.ReplaceAllString(w.raw, ""); strings.Contains(raw, "${") || strings.Contains(raw, "$((") || strings.Contains(raw, "$[") {
				return false
			}
		}
	}
	if len(first.words) == 0 { // only assignments
		if redirected {
			return false
		}
		for _, w := range first.assigns {
			name, _, _ := strings.Cut(w.raw, "=")
			if strangeVariableRe.MatchString(name) || job.strict && strings.ContainsAny(w.raw, "$`") {
				return false
			}
			value := shellWord{raw: w.raw[len(name)+1:], text: strings.TrimPrefix(w.text, name+"=")}
			text, ok := plain(value, job.env)
			if value.raw == "" {
				text, ok = "", true
			}
			if !ok {
				text = aideHost
			}
			if _, set := job.env[name]; !set {
				job.local = append(job.local, name)
			}
			if job.env[name] = text; aideMentionRe.MatchString(w.raw) {
				j.add("review", source, "a variable has the name of AIDE")
				if j.remaking(w.raw) {
					job.naming = source
				}
			}
		}
		return true
	}
	words := first.words
	command := func() (name, found string, state truth) {
		text, ok := plain(words[0], job.env)
		if !ok {
			return "", "", unsure
		}
		found, state = j.lookUp(text, job.env)
		return path.Base(text), found, state
	}
	name, found, state := command()
	for n := 0; (name == "nice" || name == "ionice") && n < 3; n++ {
		if words = withoutPriority(words[1:]); len(words) == 0 {
			return false
		}
		name, found, state = command()
	}
	if name == "" || state == unsure {
		return false
	}
	alone := len(stages) == 1 && len(first.assigns) == 0
	switch {
	case found == aideProgram || name == "aide":
		if state == fails && !job.doubt && len(first.assigns) == 0 {
			j.add("no", source, "there is no aide where the command looks for it: PATH of a job of cron has only /usr/bin and /bin, unless the crontab or the script sets it")
			return true
		}
		if found != aideProgram || len(first.assigns) > 0 {
			return false
		}
		return j.check(stages, words[1:], source, job, last)
	case found == anacronProgram && alone:
		doubtful := *job
		if len(words) != 2 || words[1].raw != "-s" {
			doubtful.doubt = true
		}
		j.anacron(doubtful)
		return true
	case name == "run-parts" && state == holds:
		inner := *job
		dir, ok := "", false
		if len(words) == 2 {
			dir, ok = plain(words[1], job.env)
		}
		if !ok || !path.IsAbs(dir) {
			return false
		}
		if len(stages) > 1 || first.out != "" || len(first.assigns) > 0 {
			inner.doubt = true
		}
		j.runParts(path.Clean(dir), source, inner)
		return true
	case slices.Contains(harmlessCommands, name):
		if job.strict && (redirected || !slices.Contains([]string{"echo", "true", ":"}, name)) || name == ":" && redirected || name == "sleep" && (len(words) != 2 || !shortSleepRe.MatchString(words[1].raw)) {
			return false
		}
		return len(stages) == 1 && !slices.ContainsFunc(words, func(w shellWord) bool { return strings.ContainsAny(w.raw, "$`") && aideMentionRe.MatchString(w.raw) })
	case name == "export" && !redirected && len(words) == 2 && aideNameRe.MatchString(words[1].raw):
		job.local = slices.DeleteFunc(slices.Clone(job.local), func(l string) bool { return l == words[1].raw })
		return true
	case name == "export" && !redirected && len(words) == 2 && assignmentRe.MatchString(words[1].raw):
		name, _, _ := strings.Cut(words[1].raw, "=")
		known := j.pipeline([]aideStage{{assigns: words[1:]}}, source, job, last)
		job.local = slices.DeleteFunc(slices.Clone(job.local), func(l string) bool { return l == name })
		return known
	case name == "set" && !redirected && len(words) == 2 && (words[1].raw == "-e" || words[1].raw == "+e"):
		job.strict = words[1].raw == "-e"
		return true
	}
	if found == "" || !path.IsAbs(found) || !alone || slices.ContainsFunc(words[1:], func(w shellWord) bool { return aideMentionRe.MatchString(w.raw) }) {
		return false
	}
	inner := *job
	if first.out != "" {
		inner.doubt = true
	}
	if len(words) == 2 && isShell(found) { // sh /opt/check
		if script, ok := plain(words[1], job.env); ok && path.IsAbs(script) {
			j.follow(script, source, inner, true)
			job.doubt = true
			return true
		}
	}
	j.follow(found, source, inner, false)
	inner.doubt = true
	for _, w := range words[1:] { // flock /run/x /opt/check
		j.mentioned(w.raw, source, inner)
	}
	if job.naming != "" && slices.ContainsFunc(words[1:], func(w shellWord) bool { return strings.Contains(w.raw, "$") }) {
		j.remakes(job.naming, job)
	}
	job.doubt = true // it may end the script, or put another database in place
	return true
}

// withoutPriority takes the options of nice and ionice off their command.
func withoutPriority(words []shellWord) []shellWord {
	for len(words) > 0 {
		switch w := words[0].raw; {
		case w == "-n" || w == "-c":
			words = words[min(2, len(words)):]
		case priorityRe.MatchString(w):
			words = words[1:]
		default:
			return words
		}
	}
	return nil
}

var priorityRe = regexp.MustCompile(`^-(-?[0-9]+|[nc]-?[0-9]|t|n-?[0-9]+)$`)

// lookUp finds a program as the shell does. state is unsure when PATH is not known, and fails when there is none.
func (j *aideJobs) lookUp(name string, env map[string]string) (found string, state truth) {
	if strings.Contains(name, "/") {
		if !path.IsAbs(name) {
			return "", unsure
		}
		if !j.program(name) {
			return "", fails
		}
		return hostfs.RealPath(j.fsys, name, nil), holds
	}
	dirs, set := env["PATH"]
	if !set || strings.Contains(dirs, aideHost) || strings.Contains(dirs, "$") {
		return "", unsure
	}
	for dir := range strings.SplitSeq(dirs, ":") {
		if !path.IsAbs(dir) {
			return "", unsure
		}
		if j.program(path.Join(dir, name)) {
			return hostfs.RealPath(j.fsys, path.Join(dir, name), nil), holds
		}
	}
	return "", fails
}

func isShell(name string) bool {
	return slices.Contains([]string{"/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash"}, name)
}

// follow reads a script that a job runs; shell says that a shell reads it, whatever its first line is.
func (j *aideJobs) follow(name, source string, job aideJob, shell bool) {
	at := hostfs.RealPath(j.fsys, name, nil)
	if fi, err := j.fsys.Stat(name); err != nil || !fi.IsRegular() || fi.Size > aideMaxScriptSize || at == aideProgram || slices.Contains(job.open, at) {
		return
	}
	data, err := j.fsys.ReadFile(name)
	if err != nil {
		j.problem("the script that " + source + " runs cannot be read")
		return
	}
	code := string(data)
	start, _, _ := strings.Cut(code, "\n")
	if !strings.HasPrefix(start, "#!") {
		if start = ""; !shell {
			return // a program
		}
	}
	if job.depth++; job.depth > aideMaxJobDepth || j.scripts >= aideMaxScripts || j.ctx.Err() != nil {
		j.problem("cron runs more scripts than vmsctl follows")
		return
	}
	j.scripts++
	job.open = append(slices.Clone(job.open), at)
	sum := sha256.Sum256(data)
	m := shellStartRe.FindStringSubmatch(start)
	switch {
	case hex.EncodeToString(sum[:]) == anacronJob:
		j.anacron(job)
	case m != nil || shell:
		if m != nil && !shell {
			job.strict = m[3] == "-e"
			job.doubt = job.doubt || m[3] != "" && !job.strict
		}
		job.env = maps.Clone(job.env)
		for _, name := range append(job.local, "SHELL") {
			delete(job.env, name)
		}
		job.local = nil
		j.shell(code, func(line int) string { return name + ":" + strconv.Itoa(line) }, job, true)
	case aideMentionRe.MatchString(code):
		j.add("review", name, "the script is not one of a shell")
		if j.remaking(code) {
			j.remakes(name, &job)
		}
	}
}

var shellStartRe = regexp.MustCompile(`^#![ \t]*(/usr)?/bin/(ba)?sh[ \t]*(-[a-z]+)?[ \t]*$`)

// exportRe is a variable that is set and then exported in one line.
var exportRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=([^ \t;&|<>()#]+)[ \t]*;[ \t]*export[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*$`)

// runParts runs every program of a directory, as the run-parts of the package crontabs does.
func (j *aideJobs) runParts(dir, source string, job aideJob) {
	entries, err := j.fsys.ReadDir(dir)
	if err != nil {
		if !hostfs.IsMissing(err) {
			j.problem("the directory whose programs " + source + " runs cannot be read")
		}
		return
	}
	for _, e := range entries {
		if slices.Contains([]string{"jobs.deny", "jobs.allow", "whitelist"}, e.Name()) {
			job.doubt = true
		}
	}
	for _, e := range entries {
		n := e.Name()
		if n[0] == '.' || strings.HasSuffix(n, "~") || strings.HasSuffix(n, ",") || strings.HasSuffix(n, ",v") || slices.Contains([]string{".cfsaved", ".rpmsave", ".rpmorig", ".rpmnew", ".swp"}, path.Ext(n)) || !j.program(e.Path) {
			continue
		}
		inner := job
		if !plainWordRe.MatchString(n) {
			inner.doubt = true
		}
		if inner.env = maps.Clone(job.env); !strings.HasPrefix(j.start(e.Path), "#!") && aideMentionRe.MatchString(j.start(e.Path)) {
			j.add("review", e.Path, "the script does not say which shell it is for")
			continue
		}
		j.follow(e.Path, e.Path, inner, false)
	}
}

// start is the text of a small script, "" for another file.
func (j *aideJobs) start(name string) string {
	if fi, err := j.fsys.Stat(name); err != nil || fi.Size > aideMaxScriptSize {
		return ""
	}
	data, _ := j.fsys.ReadFile(name)
	return string(data)
}

var anacrontabLineRe = regexp.MustCompile(`^(@?[a-z0-9]+)[ \t]+[0-9]+[ \t]+[^ \t/]+[ \t]+(.+)$`)

// anacron reads the jobs of anacron, that the job runs.
func (j *aideJobs) anacron(job aideJob) {
	if job.depth++; job.depth > aideMaxJobDepth {
		return
	}
	data, err := j.fsys.ReadFile(anacrontabFile)
	if err != nil {
		if !hostfs.IsMissing(err) {
			j.problem(err.Error())
		}
		return
	}
	if !j.program(anacronProgram) {
		return
	}
	if fi, err := j.fsys.Stat("/var/spool/anacron"); err != nil || !fi.IsDir() {
		job.doubt = true
	}
	env := maps.Clone(job.env)
	for i, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' || cronVariable(env, line) {
			continue
		}
		m := anacrontabLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		inner := job
		inner.env, inner.mailed = maps.Clone(env), j.mails(env)
		switch n, err := strconv.Atoi(m[1]); {
		case err == nil && n > 0:
			inner.period = max(job.period, n)
		case m[1] == "@daily":
		case m[1] == "@weekly":
			inner.period = max(job.period, aideWeek)
		case m[1] == "@monthly":
			inner.period = 31
		default:
			inner.doubt = true
		}
		source := anacrontabFile + ":" + strconv.Itoa(i+1)
		j.shell(m[2], func(int) string { return source }, inner, false)
	}
}

// check judges a pipeline that starts with AIDE. It reports whether vmsctl knows it.
func (j *aideJobs) check(stages []aideStage, args []shellWord, source string, job *aideJob, last bool) bool {
	checks, known := j.arguments(args, job.env)
	switch {
	case !known || job.doubt && checks:
		return false
	case !checks:
		if slices.ContainsFunc(args, func(w shellWord) bool { return w.raw == "--init" || w.raw == "-i" }) {
			j.remakes(source, job)
		}
		return true
	case j.broken == "review":
		j.add("review", source, "whether there is a database at the address of "+j.brokenAt+" is not known")
		return true
	case j.broken != "":
		j.add("no", source, j.broken+": "+j.brokenAt)
		return true
	case job.period > aideWeek:
		j.add("no", source, "it runs less than once a week")
		return true
	}
	told := job.mailed
	for i, s := range stages {
		name, state := "aide", holds
		if i > 0 {
			text, ok := plain(s.words[0], job.env)
			if !ok || len(s.assigns) > 0 {
				return false
			}
			name = path.Base(text)
			_, state = j.lookUp(text, job.env)
		}
		switch {
		case name == "aide" && i == 0, name == "tee" && state == holds && s.out == "":
			switch {
			case s.out == "null" && len(stages) == 1:
				told = "no"
			case s.out != "":
				return false
			}
			if name == "tee" && slices.ContainsFunc(s.words[1:], func(w shellWord) bool { _, ok := plain(w, job.env); return !ok }) {
				return false
			}
		case slices.Contains([]string{"mail", "mailx", "s-nail", "sendmail"}, name) && i == len(stages)-1:
			switch {
			case state == unsure:
				return false
			case state == fails:
				j.add("no", source, "there is no program "+name+" to mail the result with")
				return true
			case s.out == "file" || !mailRecipient(s.words[1:], name, job.env):
				return false
			}
			if told = "yes"; !j.mailer {
				told = "review"
			}
		default:
			return false
		}
	}
	switch {
	case told == "no" && !j.elsewhere && last:
		j.add("no", source, "nobody is told of the result: no mail is sent")
	case told == "yes" && j.prints:
		job.told = true
		j.add("yes", source, "")
	default:
		j.add("review", source, "whether somebody hears of the result is not known")
	}
	return true
}

var aideShortOptions = map[string]string{"-C": "--check", "-i": "--init", "-D": "--config-check", "-v": "--version", "-h": "--help", "-c": "--config", "-L": "--log-level", "-W": "--workers", "-V": "--verbose"}

// arguments reads the options of AIDE. checks is false when it does something else than a check, and known for options that change nothing that matters here.
func (j *aideJobs) arguments(words []shellWord, env map[string]string) (checks, known bool) {
	checks = true
	seen := map[string]bool{}
	for i := 0; i < len(words); i++ {
		arg, ok := plain(words[i], env)
		if !ok {
			return true, false
		}
		name, value, joined := strings.Cut(arg, "=")
		joined = joined && strings.HasPrefix(arg, "--") // after one dash, = is part of the value
		if slices.Contains([]string{"-c", "--config", "-L", "--log-level", "-W", "--workers"}, arg) {
			if i++; i == len(words) {
				return true, false
			}
			if value, ok = plain(words[i], env); !ok {
				return true, false
			}
			joined = true
		}
		key := name
		if long, short := aideShortOptions[name]; short {
			key = long
		}
		if slices.Contains([]string{"--check", "--init", "--config-check", "--version", "--help"}, key) {
			key = "a command" // AIDE takes only one
		}
		if seen[key] {
			return true, false
		}
		seen[key] = true
		level, err := strconv.Atoi(strings.TrimPrefix(strings.TrimPrefix(arg, "--verbose="), "-V"))
		switch {
		case slices.Contains([]string{"--check", "-C"}, arg):
		case slices.Contains([]string{"--init", "-i", "--config-check", "-D", "--version", "-v", "--help", "-h"}, arg):
			checks = false
		case (name == "--config" || name == "-c") && joined && value == aideConfFile:
		case j.config.old && (arg == "-V" || arg == "--verbose" || err == nil && level >= 5 && arg[0] == '-' && !isDigit(arg[1])):
		case !j.config.old && (name == "--log-level" || name == "-L") && joined && slices.Contains(aideLogLevels, value):
		case !j.config.old && (name == "--workers" || name == "-W") && joined && aideWorkersRe.MatchString(value):
		case !j.config.old && (arg == "--no-progress" || arg == "--no-color"):
		default:
			return true, false
		}
	}
	return checks, true
}

// oneWordRe is for a word in quotes, which stays one whatever the shell puts into it.
var oneWordRe = regexp.MustCompile(`^("[^"]*"|'[^']*')$`)

// mailRecipient reports whether the options of a mail program have somebody to send to, and nothing that vmsctl does not know.
func mailRecipient(words []shellWord, program string, env map[string]string) bool {
	to := 0
	for i := 0; i < len(words); i++ {
		raw := words[i].raw
		if program != "sendmail" && len(raw) > 1 && raw[0] == '-' && strings.IndexByte("srcb", raw[1]) >= 0 {
			// What the option has in double quotes stays one word, whatever a variable in it holds.
			value := raw[2:]
			if value == "" {
				if i++; i == len(words) {
					return false
				}
				value = words[i].raw
			}
			if strings.ContainsAny(value, "$`*?[") && !oneWordRe.MatchString(value) {
				return false
			}
			continue
		}
		address, ok := plain(words[i], env)
		if !ok || !mailRecipientRe.MatchString(address) {
			return false
		}
		to++
	}
	return to > 0
}

// timers looks for timers of systemd that start AIDE. What a service prints goes to the journal: who hears of it is for a person to say.
func (j *aideJobs) timers(h *hostfs.Host) {
	r := newServiceReader(j.ctx, h)
	units := r.units()
	for _, name := range slices.Sorted(mapsKeys(units)) {
		if u := units[name]; !strings.HasSuffix(name, ".timer") || !u.Enabled || u.Masked {
			continue
		}
		for _, c := range r.unitFiles.commands(r.unitFiles.service(name)) {
			at := units[name].File
			text := c.program
			for _, a := range c.args {
				text += " " + a.text
			}
			job := aideJob{env: map[string]string{}, mailed: "review", doubt: true}
			switch {
			case c.program == aideProgram && j.broken != "" && j.broken != "review":
				j.add("no", at, j.broken+": "+j.brokenAt)
			case c.program == aideProgram || aideMentionRe.MatchString(text):
				j.add("review", at, "a timer of systemd runs AIDE, and its result goes to the journal")
			}
			if j.remaking(text) && aideMentionRe.MatchString(text) {
				j.remakes(at, &job)
			}
			j.mentioned(text, at, job)
		}
	}
	if len(r.skipped) > 0 {
		j.problems = append(j.problems, r.skipped...)
	}
}
