package collect

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// A job counts as a check that somebody hears of only in the few shapes that vmsctl knows to work: everything else that has to do with AIDE is for a person to look at.

const (
	aideProgram     = "/usr/sbin/aide"
	anacronProgram  = "/usr/sbin/anacron"
	anacrontabFile  = "/etc/anacrontab"
	sendmailProgram = "/usr/sbin/sendmail"
	crondSettings   = "/etc/sysconfig/crond"
	cronSpool       = "/var/spool/cron"
	// aideWeek is how many days may be between two checks: the STIG asks for one a week or more.
	aideWeek = 7
	// Limits of what cron runs that vmsctl follows.
	aideMaxScripts    = 2000
	aideMaxScriptSize = 1 << 20
	aideMaxJobDepth   = 5
	aideMaxDirs       = 32
	aideMaxCommand    = 16 << 10
	aideMaxDatabase   = 1 << 30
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
	period int               // the most days between two runs
	hourly bool              // cron starts it in every hour
	mailed string            // "yes" when what the command prints is mailed, "no" when it is lost, or else "review"
	doubt  bool              // the command may not run, or run in another way
	script bool              // it is a line of a script
	last   bool              // and nothing comes after it
	told   bool              // the script has compared the files already
	named  bool              // a variable has the name of AIDE, or of a file of it
	easy   bool              // it is of the system or of another user: what it starts and vmsctl does not find counts for nothing
	dirs   []string          // the directories that it names, where a relative path may start
	open   []string          // the scripts that are being read
	depth  int
}

// aideJobs looks for what runs AIDE.
type aideJobs struct {
	ctx       context.Context
	fsys      hostfs.FS
	config    *aideConfig
	runs      []aideRun
	problems  []string
	scripts   int
	programs  map[string]bool // the files that are no scripts
	looked    map[string]bool // the files that were only read, and whether they have to do with AIDE
	mailer    bool            // there is a sendmail
	crond     bool            // crond runs in the way of its package
	broken    aideRun         // why no run of AIDE checks anything, or why that is not known
	prints    bool            // a report with every change goes to the standard output
	elsewhere bool            // a report goes neither there nor into a file
	// remade is the place of a job that may make a new database, which the next check would compare the files with.
	remade string
}

// findAIDEJobs follows the jobs that cron and anacron start, and the timers of systemd.
func findAIDEJobs(ctx context.Context, h *hostfs.Host, config *aideConfig, now time.Time) *aideJobs {
	j := &aideJobs{ctx: ctx, fsys: h.FS, config: config, programs: map[string]bool{}, looked: map[string]bool{}}
	j.settings()
	j.mailer, j.crond = j.program(sendmailProgram), j.stockCrond()
	j.crontab("/etc/crontab", "", "", true)
	for _, e := range j.entries("/etc/cron.d") {
		if n := e.Name(); n[0] != '.' && n[0] != '#' && !strings.HasSuffix(n, "~") && !slices.Contains([]string{".rpmsave", ".rpmorig", ".rpmnew"}, path.Ext(n)) {
			j.crontab(e.Path, "", "", true)
		}
	}
	lost, sure := cronRoot(ctx, h, now)
	for _, e := range j.entries(cronSpool) {
		if user := e.Name(); user == "root" {
			j.crontab(e.Path, user, lost, sure)
		} else {
			j.crontab(e.Path, user, "", true)
		}
	}
	j.timers(h)
	return j
}

// entries are the files of a directory of cron.
func (j *aideJobs) entries(dir string) []hostfs.FileInfo {
	entries, err := j.fsys.ReadDir(dir)
	if err != nil && !hostfs.IsMissing(err) {
		j.problem(err.Error())
	}
	return entries
}

// result is the verdict for the host: the best of what was found.
func (j *aideJobs) result() (run aideRun, known bool) {
	best := func(verdict string) int {
		return slices.IndexFunc(j.runs, func(r aideRun) bool { return r.verdict == verdict })
	}
	if len(j.problems) > 0 {
		return aideRun{}, false
	}
	if i := best("yes"); i >= 0 {
		if j.remade != "" {
			return aideRun{verdict: "review", source: j.remade, why: "a job may put a new database in place before the check"}, true
		}
		return j.runs[i], true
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
		j.broken = aideRun{"review", "whether there is a database at this address is not known", c.databaseAt}
	case err == nil && fi.Size == 0 || err != nil && hostfs.IsMissing(err):
		j.broken = aideRun{"no", "the database that AIDE compares the files with is not there, or is empty (aide --init makes one)", c.databaseAt}
	case err != nil || !fi.IsRegular() || !j.databaseEnds(c.database):
		j.broken = aideRun{"review", "the database is not complete, or vmsctl cannot read it", c.databaseAt}
	}
	if j.broken.verdict == "no" {
		return
	}
	for _, r := range c.reports {
		switch {
		case r.kind == "stdout":
			j.prints = j.prints || r.ignored == 0
		case r.kind != "file":
			j.elsewhere = true
		default:
			dir, err := j.fsys.Stat(path.Dir(r.file))
			file, err2 := j.fsys.Lstat(r.file)
			switch {
			case !strings.HasPrefix(r.file, "/var/"):
				j.broken = aideRun{"review", "AIDE may end at once: whether it can write a report is not known", r.source}
			case hostfs.IsMissing(err) || err == nil && !dir.IsDir():
				j.broken = aideRun{"no", "AIDE ends at once: the directory of a report is not there", r.source}
			case err != nil || !hostfs.IsMissing(err2) && !file.IsRegular():
				j.broken = aideRun{"review", "AIDE may end at once: whether it can write a report is not known", r.source}
			}
		}
	}
}

// databaseEnds reports whether a database has its last line, without which AIDE refuses it.
func (j *aideJobs) databaseEnds(name string) bool {
	data, err := readBig(j.fsys, name)
	if err != nil {
		return false
	}
	if !bytes.HasPrefix(data, []byte("\x1f\x8b")) {
		return bytes.HasSuffix(data, []byte("\n@@end_db\n"))
	}
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return false
	}
	var end []byte
	buf := make([]byte, 64<<10)
	for size := 0; size < aideMaxDatabase && j.ctx.Err() == nil; {
		n, err := z.Read(buf)
		end = append(end, buf[:n]...)
		end = slices.Clone(end[max(0, len(end)-16):])
		if size += n; err != nil {
			return errors.Is(err, io.EOF) && bytes.HasSuffix(end, []byte("\n@@end_db\n"))
		}
	}
	return false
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

// cronPAMRe are the lines of /etc/pam.d/crond in the package cronie.
var cronPAMRe = regexp.MustCompile(`^(#.*|(auth|account|session)[ \t]+include[ \t]+(system|password)-auth|account[ \t]+required[ \t]+pam_access\.so|session[ \t]+required[ \t]+pam_loginuid\.so)?[ \t]*$`)

// usualLimitRe are the lines of limits.conf without a number of files that may be above the one of the kernel: pam_limits lets no job of root run then.
var usualLimitRe = regexp.MustCompile(`^(#.*|([^ \t#]+[ \t]+){2}([a-mo-z]\S*|n([a-np-z]\S*|ofile[ \t]+[0-9]{1,6}))([ \t].*)?)?$`)

// cronModules are the modules of authselect with what they gave for a job of root in a container without SSSD and systemd; on another host they give the same, or a success. Another module, or another option, may keep the jobs from running.
var cronModules = map[string]string{
	"account": `pam_sss\.so = user_unknown
		pam_(unix|localuser|permit|faillock)\.so.* = success
		pam_access\.so = success
		pam_usertype\.so issystem = success`,
	"auth": `pam_(unix|localuser|permit|faillock)\.so.* = success
		pam_env\.so = success
		pam_sss\.so.* = user_unknown
		pam_(usertype|succeed_if|faildelay|sss_gss)\.so.* = ignore
		pam_(deny|fprintd)\.so = cred_err`,
	"session": `pam_(loginuid|limits|permit)\.so = success
		pam_(unix|umask|lastlog)\.so.* = success
		pam_succeed_if\.so service in crond quiet use_uid = success
		pam_(keyinit|systemd|winbind|oddjob_mkhomedir)\.so.* = session_err
		pam_sss\.so = user_unknown`,
}

// cronRoot says whether cron runs what the crontab of root itself has: for that, and for no other job of root, it asks PAM about the account. lost is why it does not, and sure is false when vmsctl does not know.
func cronRoot(ctx context.Context, h *hostfs.Host, now time.Time) (lost string, sure bool) {
	entries, err := hostfs.ReadShadow(h.FS)
	i := slices.IndexFunc(entries, func(e hostfs.ShadowEntry) bool { return e.Name == "root" })
	if err != nil || i < 0 || entries[i].Expire == 0 {
		return "", false
	}
	today, e := now.Unix()/(24*60*60), entries[i]
	if e.Expire > 0 && e.Expire <= today || e.LastChange == 0 || e.LastChange > 0 && e.MaxDays >= 0 && e.LastChange+e.MaxDays <= today {
		return "cron runs nothing of the crontab of root: the account or its password has expired", true
	}
	r := newPAMReader(ctx, h)
	for typ, known := range cronModules {
		strange := false
		rules, err := r.stack("crond", typ)
		allowed, _ := evaluate(rules, typ, func(i int) string {
			result := ""
			for line := range strings.SplitSeq(known, "\n") {
				if re, gives, _ := strings.Cut(strings.TrimSpace(line), " = "); re != "" && regexp.MustCompile("^(?:"+re+")$").MatchString(strings.Join(append([]string{rules[i].Module}, rules[i].Args...), " ")) {
					result = gives
				}
			}
			strange = strange || result == "" || rules[i].foreign || rules[i].gone
			return result
		})
		if err != nil || !allowed || strange {
			return "", false
		}
	}
	if len(r.skipped)+len(r.unknown)+len(r.notes) > 0 {
		return "", false
	}
	if more, err := h.FS.ReadDir("/etc/security/access.d"); len(more) > 0 || err != nil && !hostfs.IsMissing(err) {
		return "", false
	}
	files := map[string]*regexp.Regexp{"/etc/pam.d/crond": cronPAMRe, "/etc/security/access.conf": regexp.MustCompile(`^(#.*)?$`)}
	limits, problems, err := hostfs.Glob(h.FS, "/etc/security/limits.d/*.conf")
	if err != nil || len(problems) > 0 {
		return "", false
	}
	for _, name := range append(limits, "/etc/security/limits.conf") {
		files[name] = usualLimitRe
	}
	for name, known := range files {
		data, err := h.FS.ReadFile(name)
		if err != nil || slices.ContainsFunc(strings.Split(string(data), "\n"), func(line string) bool { return !known.MatchString(line) }) {
			return "", false
		}
	}
	return "", true
}

var (
	cronVariableRe = regexp.MustCompile(`^(?:"([^"]*)"|'([^']*)'|([^ \t="'#]+))[ \t]*=[ \t]*(.*)$`)
	cronEntryRe    = regexp.MustCompile(`^-?((?:[^ \t@]\S*[ \t]+){5}|@\S+[ \t]+)(.*)$`)
	// aideMentionRe finds the name of AIDE in a command: also in a path, and in the name of a variable or a file.
	aideMentionRe = regexp.MustCompile(`(^|[^A-Za-z0-9])aide([^A-Za-z]|$)`)
)

// crontab reads the jobs of a crontab: that of a user, or one of the system, where the name of the user comes before the command. lost is why cron runs nothing of it, and sure is false when that is not known.
func (j *aideJobs) crontab(name, owner, lost string, sure bool) {
	fi, err := j.fsys.Stat(name)
	if err == nil && !fi.IsRegular() {
		return // crond skips it
	}
	data, err2 := j.fsys.ReadFile(name)
	if err != nil || err2 != nil {
		if !hostfs.IsMissing(err) {
			j.problem("the crontab " + name + " cannot be read")
		}
		return
	}
	// crond takes no crontab that others can write or that somebody else owns (misc.c and database.c of cronie).
	if (owner == "" || owner == "root") && (fi.UID != 0 || fi.Perm()&0o7533 != 0o400 || fi.Nlink > 1) {
		lost = "cron refuses the crontab: others can write it, it can be run, or root does not own it"
	}
	env := map[string]string{"PATH": "/usr/bin:/bin"}
	for i, line := range strings.SplitAfter(string(data), "\n") {
		source := name + ":" + strconv.Itoa(i+1)
		line = strings.TrimLeft(line, " \t")
		if line == "" || line[0] == '#' || line[0] == '\n' {
			continue
		}
		whole := strings.HasSuffix(line, "\n") // crond skips a last line without an end
		line = strings.TrimRight(line, " \t\n")
		if m := cronVariableRe.FindStringSubmatch(line); m != nil {
			value := m[4]
			if n := len(value); n > 1 && (value[0] == '"' || value[0] == '\'') && value[n-1] == value[0] {
				value = value[1 : n-1]
			}
			variable := m[1] + m[2] + m[3]
			env[variable] = value
			switch variable {
			case "PATH", "MAILTO", "LANG", "LC_ALL":
			case "SHELL":
				sure = sure && slices.Contains([]string{"/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash"}, value)
			case "HOME": // crond runs nothing when it cannot go there
				fi, err := j.fsys.Stat(value)
				sure = sure && path.IsAbs(value) && err == nil && fi.IsDir()
			default:
				sure = false
			}
			continue
		}
		m := cronEntryRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		command, user := m[2], owner
		if owner == "" {
			user, command = cutWord(command)
		}
		if lost != "" {
			if aideMentionRe.MatchString(command) {
				j.add("no", source, lost)
			}
			continue
		}
		fields := strings.Fields(m[1])
		period, known := cronPeriod(fields)
		text, input := cronInput(command)
		job := aideJob{env: maps.Clone(env), period: period, mailed: j.mails(env), doubt: !known || !sure || !whole || !j.crond || input}
		job.easy = user != "root" && !strings.Contains(text, "sudo")
		job.enter(j.fsys, cmp.Or(env["HOME"], "/root"))
		job.hourly = known && (fields[0] == "@hourly" || len(fields) == 5 && slices.Equal(fields[1:], []string{"*", "*", "*", "*"}))
		if user != "root" {
			j.unknown(text, source, "another user than root runs it", &job)
			continue
		}
		j.shell(text, func(int) string { return source }, job)
	}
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
	words []shellWord
	null  bool // its output is thrown away
}

// text is the command as it is written, with one blank between the words.
func (s aideStage) text() string {
	var out []string
	for _, w := range s.words {
		out = append(out, w.raw)
	}
	return strings.Join(out, " ")
}

var (
	// aideRedirectRe are the redirections that cannot fail.
	aideRedirectRe = regexp.MustCompile(`^(2>&1|[12]?>>?[ \t]*/dev/null)(?:[ \t]|$)`)
	// aideExpansionRe are the expansions that cannot fail, and that change nothing.
	aideExpansionRe = regexp.MustCompile(`\$(\{[A-Za-z_][A-Za-z0-9_]*\}|\((hostname( -[fs])?|uname -n|date( ["']?\+[A-Za-z0-9%:/_.-]+["']?)?)\))`)
	assignmentRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	shellVarRe      = regexp.MustCompile(`\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})`)
	plainWordRe     = regexp.MustCompile(`^[A-Za-z0-9_@.,:/+=%-]+$`)
	// strangeVariableRe are variables that change what a shell or a program does, or that a shell does not let a script set.
	strangeVariableRe = regexp.MustCompile(`^(BASH.*|ENV|EXECIGNORE|LD_.*|SHELLOPTS|IFS|UID|EUID|PPID|POSIXLY_CORRECT|MAILRC|HOME)$`)
	aideExportRe      = regexp.MustCompile(`^(PATH|LANG|LC_ALL)(=|$)`)
	// harmlessRe are commands that cannot keep a check after them from running, or from finding changes.
	harmlessRe = regexp.MustCompile(`^(echo( .*)?|logger .*|date( ["']?\+.*)?|hostname|sleep [0-9]{1,4}|umask [0-7]{3,4}|cd( /\S*)?|true)$`)
	// aidePriorityRe are the ways to start a command with nice or ionice.
	aidePriorityRe = regexp.MustCompile(`^(?:\S*/)?(nice(?: -n ?1?[0-9]| -1?[0-9])?|ionice -c ?(?:3|2(?: -n ?[0-7])?)) `)
	// aideArgumentsRe are the options of AIDE for a check of all files with its usual configuration.
	aideArgumentsRe = regexp.MustCompile(`^((--config[= ]|-c )/etc/aide\.conf )?(--check|-C)( (--config[= ]|-c )/etc/aide\.conf)?$`)
	aideTeeRe       = regexp.MustCompile(`^\S+( -a)? \S+$`)
	// oneWordRe is for a word in quotes, which stays one whatever the shell puts into it.
	oneWordRe    = regexp.MustCompile(`^("[^"]*"|'[^']*')$`)
	shellStartRe = regexp.MustCompile(`^#![ \t]*(/usr)?/bin/(ba)?sh[ \t]*$`)
)

// readPipeline reads a line that is one pipeline of plain commands. ok is false for anything else: lists, conditions, files for the input or the output, words that the shell has to work out.
func readPipeline(line string) (stages []aideStage, ok bool) {
	comment, open, heredocs, _ := shellText(line)
	if open || len(heredocs) > 0 || len(line) > aideMaxCommand || strings.HasSuffix(line, "\\") || strings.ContainsFunc(line, func(c rune) bool { return c < ' ' && c != '\t' }) {
		return nil, false
	}
	stage := aideStage{}
	for line = strings.Trim(line[:comment], " \t"); line != ""; line = strings.TrimLeft(line, " \t") {
		if m := aideRedirectRe.FindStringSubmatch(line); m != nil {
			stage.null = stage.null || m[1][0] != '2'
			line = line[len(m[1]):]
			continue
		}
		if line[0] == '|' && len(stage.words) > 0 {
			stages, stage, line = append(stages, stage), aideStage{}, line[1:]
			continue
		}
		if strings.IndexByte(commandStop, line[0]) >= 0 {
			return nil, false
		}
		w, n := readShellWord(line, commandStop)
		line = line[n:]
		if left := aideExpansionRe.ReplaceAllString(w.raw, ""); strings.Contains(left, "`") || strings.Contains(left, "$(") || strings.Contains(left, "${") || strings.Contains(left, "$[") || strings.Contains(left, "$'") {
			return nil, false
		}
		stage.words = append(stage.words, w)
	}
	return append(stages, stage), len(stage.words) > 0
}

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

// shell looks for AIDE in commands of a shell. at is the place of a line.
func (j *aideJobs) shell(code string, at func(line int) string, job aideJob) {
	lines := strings.Split(strings.TrimRight(code, " \t\n"), "\n")
	for i, line := range lines {
		if j.ctx.Err() != nil {
			j.problem("there was no time to follow what cron runs")
			return
		}
		if line = strings.Trim(line, " \t"); line == "" || line[0] == '#' {
			continue
		}
		job.last = i == len(lines)-1
		for _, w := range commandPartRe.FindAllString(line, -1) {
			if path.IsAbs(w) {
				job.enter(j.fsys, w)
			}
		}
		if !j.command(line, at(i+1), &job) {
			j.unknown(line, at(i+1), "the command is not one that vmsctl follows", &job)
		}
	}
}

// mentions reports whether a text has the name of AIDE or of its database in it.
func (j *aideJobs) mentions(text string) bool {
	return aideMentionRe.MatchString(text) || j.config.database != "" && strings.Contains(text, path.Base(j.config.database))
}

// unknown notes a command that vmsctl does not follow. With the name of AIDE in it, it may make a new database; one that a script makes after its check is for the next time.
func (j *aideJobs) unknown(text, source, why string, job *aideJob) {
	if text = stripShellComment(text); j.mentions(text) || job.named && strings.ContainsAny(text, "$`") {
		if j.add("review", source, why); !job.told {
			j.remade = source
		}
	}
	job.doubt = true
	j.names(text, source, job)
}

var (
	// commandPartRe are the words of a command without their quotes, and the places where another command starts.
	commandPartRe = regexp.MustCompile("[^ \t\r\"'`;&|(){}<>=:,]+|[`;&|(]|\\{(?:[ \t]|$)")
	// outputRe is where the output goes.
	outputRe = regexp.MustCompile(`(?:[0-9]*|&)>[>&|]?[ \t]*("[^"]*"|[^ \t;&|()]*)`)
	// beforeCommandRe are words that come before a command.
	beforeCommandRe = regexp.MustCompile(`^(if|then|else|elif|do|while|until|!|exec|eval|command|time|nohup|setsid|env|sudo|nice|ionice|[0-9]+)$`)
	// readerRe are the programs that run a file, which needs no mode for that, and inlineRe are their options with the code itself.
	readerRe = regexp.MustCompile(`^(\.|source|sh|bash|python[0-9.]*|perl|ruby|php|node)$`)
	inlineRe = regexp.MustCompile(`^(?:(?:sh|bash|python[0-9.]*) -[a-z]*c|(?:perl|ruby|php|node) -[a-zA-Z]*[eEr])$`)
	// systemFileRe are the files of the system itself.
	systemFileRe = regexp.MustCompile(`^(/usr/([^l]|l[^o]).*|/etc/(profile|bashrc|rc\.d/init\.d/functions)|/root/\.bash(rc|_profile))$`)
)

// names looks at the scripts that a command names: also those with a relative path, those in PATH, and those that a shell or another interpreter reads. When a job of root starts something that vmsctl does not find, no check passes next to it, as that may be anything. What has an absolute path and is not there does not run, and a name alone that is nowhere is a function or a word of the shell.
func (j *aideJobs) names(text, source string, job *aideJob) {
	text = shellVarRe.ReplaceAllStringFunc(outputRe.ReplaceAllString(withoutQuoted(text), " "), func(v string) string {
		if value := job.env[strings.Trim(v, "${}")]; value != "" && value != aideHost {
			return value
		}
		return "$"
	})
	lost := func(is bool) {
		if is && !job.easy && !job.told {
			j.remade = source
		}
	}
	starts, reader, sure, before := true, "", false, "" // sure: the reader is a command, and not only a word
	for _, w := range append(commandPartRe.FindAllString(text, -1), ";") {
		last := before
		before = w
		switch {
		case strings.ContainsAny(w[:1], "`;&|({"):
			lost(reader != "" && sure)
			starts, reader = true, ""
			continue
		case reader != "" && inlineRe.MatchString(reader+" "+w):
			starts, reader = true, ""
			continue
		case w[0] == '-', starts && beforeCommandRe.MatchString(w):
			continue
		}
		open := strings.Contains(w, "$") || strings.Contains(w, "/") && strings.ContainsAny(w, "*?")
		files := j.find(w, reader != "" || last == "cd", job)
		switch {
		case last == "cd":
			for _, name := range files {
				job.enter(j.fsys, name)
			}
		case reader == "":
			lost(starts && len(files) == 0 && (open || strings.Contains(w, "/") && !path.IsAbs(w)))
		case len(files) == 0 && !open && !path.IsAbs(w) && len(reader) > 1 && !strings.HasSuffix(reader, "sh") && reader != "source":
			continue // the value of an option
		default:
			lost(sure && len(files) == 0 && (open || !path.IsAbs(w)))
		}
		for _, name := range files {
			j.start(name, w, reader, source, text, *job)
		}
		if name := path.Base(w); reader == "" && readerRe.MatchString(name) && (starts || name != "." && name != "source") {
			reader, sure = name, starts
		} else {
			reader = ""
		}
		starts = false
	}
}

// withoutQuoted takes the signs of the shell out of texts in quotes, which are no commands unless they come after -c.
func withoutQuoted(text string) string {
	out, quote, code := []byte(text), byte(0), false
	for i := 0; i < len(out); i++ {
		switch c := out[i]; {
		case c == '\\' && quote != '\'':
			i++
		case quote == 0 && (c == '"' || c == '\''):
			quote, code = c, strings.HasSuffix(strings.TrimRight(text[:i], " \t"), "c")
		case c == quote:
			quote = 0
		case code || quote == 0:
		case strings.IndexByte(";&|{", c) >= 0, c == '(' && (quote == '\'' || text[i-1] != '$'), quote == '\'' && (c == '$' || c == '`'):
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
		dirs = slices.Concat(strings.Split(job.env["PATH"], ":"), []string{"/usr/bin", "/usr/sbin"}, dirs)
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

// start follows a file that a command names as w. reader is the shell or the interpreter that reads it, if any.
func (j *aideJobs) start(name, w, reader, source, text string, job aideJob) {
	fi, err := j.fsys.Stat(name)
	if err != nil {
		return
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
}

// command looks at one line. It reports whether vmsctl knows what it does, as far as it matters here; the lines after it run then.
func (j *aideJobs) command(line, source string, job *aideJob) bool {
	stages, ok := readPipeline(line)
	if !ok {
		return false
	}
	first, alone := stages[0], len(stages) == 1
	words, text := first.words, first.text()
	if alone && harmlessRe.MatchString(text) {
		return true
	}
	if alone && len(words) == 2 && words[0].raw == "export" && aideExportRe.MatchString(words[1].raw) {
		if words = words[1:]; !strings.Contains(words[0].raw, "=") {
			return true
		}
	}
	if name := assignmentRe.FindString(words[0].raw); alone && name != "" && len(words) == 1 {
		return j.assign(strings.TrimSuffix(name, "="), words[0], source, job)
	}
	for range 2 {
		if m := aidePriorityRe.FindStringSubmatch(text); m != nil {
			if _, found, _ := j.lookUp(words[0], job.env); found != "/usr/bin/"+strings.Fields(m[1])[0] {
				return false
			}
			words = words[len(strings.Fields(m[0])):]
			text = text[len(m[0]):]
		}
	}
	name, found, state := j.lookUp(words[0], job.env)
	switch {
	case name == "aide" && state == fails && !job.doubt:
		j.add("no", source, "there is no aide where the command looks for it: PATH of a job of cron has only /usr/bin and /bin, unless the crontab or the script sets it")
		return true
	case found == aideProgram:
		stages[0].words = words
		return j.check(stages, source, job)
	case job.script || !alone || first.null || !path.IsAbs(found) || found == anacronProgram:
		return false
	case found == "/usr/bin/run-parts" && len(words) == 2:
		dir, ok := plain(words[1], job.env)
		if !ok || !path.IsAbs(dir) {
			return false
		}
		j.runParts(path.Clean(dir), source, *job)
		return true
	case len(words) == 1:
		j.follow(found, source, *job)
		return true
	}
	return false
}

// assign sets a variable of a script.
func (j *aideJobs) assign(name string, w shellWord, source string, job *aideJob) bool {
	if strangeVariableRe.MatchString(name) {
		return false
	}
	value, ok := plain(shellWord{raw: w.raw[len(name)+1:], text: strings.TrimPrefix(w.text, name+"=")}, job.env)
	if !ok {
		value = aideHost
	}
	job.env[name] = value
	if j.mentions(w.raw) {
		j.add("review", source, "a variable has the name of AIDE")
		job.named = true
	}
	return true
}

// lookUp finds the program of a command as the shell does. state is unsure when PATH is not known, and fails when there is none.
func (j *aideJobs) lookUp(w shellWord, env map[string]string) (name, found string, state truth) {
	text, ok := plain(w, env)
	if !ok || strings.Contains(text, "/") && (!path.IsAbs(text) || text != path.Clean(text)) {
		return "", "", unsure
	}
	name = path.Base(text)
	places := []string{text}
	if !path.IsAbs(text) {
		places = strings.Split(env["PATH"], ":")
		for i, dir := range places {
			if !path.IsAbs(dir) || strings.ContainsAny(dir, aideHost+"$") {
				return name, "", unsure
			}
			places[i] = path.Join(dir, name)
		}
	}
	for _, place := range places {
		if j.program(place) {
			return name, hostfs.RealPath(j.fsys, place, nil), holds
		}
	}
	return name, "", fails
}

// follow reads a script that a job runs.
func (j *aideJobs) follow(name, source string, job aideJob) {
	at := hostfs.RealPath(j.fsys, name, nil)
	if fi, err := j.fsys.Stat(name); err != nil || !fi.IsRegular() || at == aideProgram || slices.Contains(job.open, at) {
		return
	}
	var data []byte
	if !j.programs[at] {
		var err error
		data, err = j.fsys.ReadFile(name)
		if j.programs[at] = errors.Is(err, hostfs.ErrTooLarge) || bytes.HasPrefix(data, []byte("\x7fELF")); !j.programs[at] && (err != nil || len(data) > aideMaxScriptSize) {
			j.problem("the script that " + source + " runs cannot be read, or is too long")
			return
		}
	}
	if j.programs[at] {
		if j.mentions(name) { // what it does, only a person can say
			j.add("review", source, "the program is not a script")
			j.remade = source
		}
		return
	}
	code := string(data)
	if job.depth++; job.depth > aideMaxJobDepth || j.scripts >= aideMaxScripts || j.ctx.Err() != nil {
		j.problem("cron runs more scripts than vmsctl follows")
		return
	}
	j.scripts++
	job.open, job.env = append(slices.Clone(job.open), at), maps.Clone(job.env)
	job.easy = job.easy || systemFileRe.MatchString(at)
	job.enter(j.fsys, path.Dir(at))
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) == anacronJob {
		job.doubt = job.doubt || !job.hourly
		j.anacron(job)
		return
	}
	start, _, _ := strings.Cut(code, "\n")
	job.doubt = job.doubt || job.script || !shellStartRe.MatchString(start)
	job.script = true
	if strings.HasPrefix(start, "#!") && !strings.Contains(start, "sh") {
		if j.mentions(code) {
			j.add("review", name, "the script is not one of a shell")
			j.remade = name
		}
		return
	}
	j.shell(code, func(line int) string { return name + ":" + strconv.Itoa(line) }, job)
}

var runPartsRe = regexp.MustCompile(`^((#.*|RANDOM(IZE|TIME)=[a-z0-9]*)?(\n|$))*$`)

// runParts runs every program of a directory, as the run-parts of the package crontabs does.
func (j *aideJobs) runParts(dir, source string, job aideJob) {
	entries, err := j.fsys.ReadDir(dir)
	if err != nil {
		if !hostfs.IsMissing(err) {
			j.problem("the directory whose programs " + source + " runs cannot be read")
		}
		return
	}
	settings, err := j.fsys.ReadFile("/etc/sysconfig/run-parts") // a script that run-parts reads
	job.doubt = job.doubt || err != nil && !hostfs.IsMissing(err) || !runPartsRe.Match(settings)
	// It pipes what the programs print through sed, which it looks for in PATH.
	_, sed, _ := j.lookUp(shellWord{raw: "sed", text: "sed"}, job.env)
	job.doubt = job.doubt || sed != "/usr/bin/sed" || slices.ContainsFunc(entries, func(e hostfs.FileInfo) bool {
		return slices.Contains([]string{"jobs.deny", "jobs.allow", "whitelist"}, e.Name())
	})
	for _, e := range entries {
		n := e.Name()
		if n[0] == '.' || strings.HasSuffix(n, "~") || strings.HasSuffix(n, ",") || strings.HasSuffix(n, ",v") || slices.Contains([]string{".cfsaved", ".rpmsave", ".rpmorig", ".rpmnew", ".swp"}, path.Ext(n)) || !j.program(e.Path) {
			continue
		}
		inner := job
		inner.doubt = job.doubt || !plainWordRe.MatchString(n)
		j.follow(e.Path, e.Path, inner)
	}
}

var (
	anacronVariableRe = regexp.MustCompile(`^(?:(SHELL)=(/bin/sh|/bin/bash)|(PATH)=([A-Za-z0-9/:._-]+)|(MAILTO)=([A-Za-z0-9@,._+-]*)|RANDOM_DELAY=[0-9]{1,2}|START_HOURS_RANGE=([0-9]{1,2})-([0-9]{1,2}))$`)
	anacronEntryRe    = regexp.MustCompile(`^([1-9][0-9]{0,2}|@daily|@weekly|@monthly)[ \t]+[0-9]{1,3}[ \t]+([A-Za-z0-9._-]+)[ \t]+(.+)$`)
)

// anacron reads the jobs of anacron, that the job runs. They count when cron starts it in every hour and its table has only lines that vmsctl knows.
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
	job.env, job.script = maps.Clone(job.env), false
	names := map[string]bool{}
	type entry struct {
		source, command string
		job             aideJob
	}
	var entries []entry
	for i, line := range strings.Split(string(data), "\n") {
		if line = strings.Trim(line, " \t"); line == "" || line[0] == '#' {
			continue
		}
		if m := anacronVariableRe.FindStringSubmatch(line); m != nil {
			from, _ := strconv.Atoi(m[7])
			to, _ := strconv.Atoi(m[8])
			job.doubt = job.doubt || m[7] != "" && (from >= to || to > 24)
			for k := 1; k < 7; k += 2 {
				if m[k] != "" {
					job.env[m[k]] = m[k+1]
				}
			}
			continue
		}
		m, days := anacronEntryRe.FindStringSubmatch(line), 0
		if m == nil {
			m = []string{line, "0", line, line}
		}
		if days = map[string]int{"@daily": 1, "@weekly": aideWeek, "@monthly": 31}[m[1]]; days == 0 {
			days, _ = strconv.Atoi(m[1])
		}
		job.doubt = job.doubt || days == 0 || names[m[2]]
		names[m[2]] = true
		inner := job
		inner.env, inner.mailed, inner.period = maps.Clone(job.env), j.mails(job.env), max(job.period, days)
		entries = append(entries, entry{anacrontabFile + ":" + strconv.Itoa(i+1), m[3], inner})
	}
	for _, e := range entries {
		e.job.doubt = job.doubt // for a line anywhere in the file
		j.shell(e.command, func(int) string { return e.source }, e.job)
	}
}

// check judges a pipeline that starts with AIDE. It reports whether vmsctl knows it.
func (j *aideJobs) check(stages []aideStage, source string, job *aideJob) bool {
	arguments := ""
	for _, w := range stages[0].words[1:] {
		text, ok := plain(w, job.env)
		if !ok {
			return false
		}
		arguments += " " + text
	}
	if !aideArgumentsRe.MatchString(strings.TrimPrefix(arguments, " ")) {
		return false
	}
	told, missing := job.mailed, ""
	for i, s := range stages {
		if i == 0 {
			if s.null && len(stages) > 1 {
				return false
			}
			continue
		}
		name, found, state := j.lookUp(s.words[0], job.env)
		switch {
		case found == "/usr/bin/tee" && !s.null:
			file, ok := plain(s.words[len(s.words)-1], job.env)
			if !ok || !aideTeeRe.MatchString(s.text()) || !path.IsAbs(file) || strings.Contains(file, "aide.db") || file == j.config.database {
				return false
			}
		case slices.Contains([]string{"mail", "mailx", "s-nail"}, name) && i == len(stages)-1 && state != unsure:
			if !aideMailRecipient(s.words[1:], job.env) {
				return false
			}
			if state == fails {
				missing = name
			}
			if told = "yes"; !j.mailer {
				told = "review"
			}
		default:
			return false
		}
	}
	if len(stages) == 1 && stages[0].null {
		told = "no"
	}
	switch {
	case job.doubt:
		j.add("review", source, "whether the job runs, and in which way, is not known")
	case missing != "":
		j.add("no", source, "there is no program "+missing+" to mail the result with")
	case j.broken.verdict != "":
		j.add(j.broken.verdict, source, j.broken.why+": "+j.broken.source)
	case job.period > aideWeek:
		j.add("no", source, "it runs less than once a week")
	case told == "no" && !j.elsewhere && job.last:
		j.add("no", source, "nobody is told of the result: no mail is sent")
	case told == "yes" && j.prints:
		job.told = true
		j.add("yes", source, "")
	default:
		j.add("review", source, "whether somebody hears of every change is not known")
	}
	return true
}

// aideMailRecipient reports whether the words after the name of a mail program are a subject, or none, and somebody to send to.
func aideMailRecipient(words []shellWord, env map[string]string) bool {
	if len(words) > 1 && words[0].raw == "-s" {
		if _, ok := plain(words[1], env); !ok && !oneWordRe.MatchString(words[1].raw) {
			return false
		}
		words = words[2:]
	}
	return len(words) > 0 && !slices.ContainsFunc(words, func(w shellWord) bool {
		address, ok := plain(w, env)
		return !ok || !mailRecipientRe.MatchString(address)
	})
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
			job := aideJob{env: map[string]string{}, mailed: "review", doubt: true, easy: systemFileRe.MatchString(at)}
			if c.program == aideProgram && aideArgumentsRe.MatchString(strings.TrimPrefix(text, aideProgram+" ")) {
				if j.broken.verdict == "no" {
					j.add("no", at, j.broken.why+": "+j.broken.source)
				} else {
					j.add("review", at, "a timer of systemd runs AIDE, and its result goes to the journal")
				}
				continue
			}
			j.unknown(text, at, "a timer of systemd runs AIDE in a way that vmsctl does not follow", &job)
		}
	}
	if len(r.skipped) > 0 {
		j.problems = append(j.problems, r.skipped...)
	}
}
