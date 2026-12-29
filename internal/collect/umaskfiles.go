package collect

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// UmaskFiles are the `umask_files` facts: the umask that the startup files which every user of a shell gets set.
type UmaskFiles struct {
	// Settings are for /etc/bashrc, /etc/profile and /etc/csh.cshrc, by the name of the file. The value is "077" when every umask command in the file sets that and
	// there is one at least, and the source is where they are. Otherwise it is the first other value, in octal with three digits or more ("022"), or "symbolic" for a
	// symbolic mode that lets the group or others in, and the source has all of them; it is "", with explicit false, when sessions get no umask from the file, and the source says why.
	// The files of the system that the file reads count too, in /etc/profile.d, but 077 there alone does not. For /etc/profile the commands of /etc/bashrc are left out,
	// which has a value of its own, and for /etc/csh.cshrc those of /etc/csh.login count, which a login shell reads after it. A command in an if or after && counts, whether a session gets to it or not,
	// and one in a child of the shell, such as (umask 022), does not. A setting is unknown when there may be another command, or one whose value cannot be told, unless one that is known is wrong.
	Settings map[string]facts.Setting `json:"settings"`
}

const (
	cshrc      = "/etc/csh.cshrc"
	wantedMask = "077"
)

type umaskFilesCollector struct{}

func (umaskFilesCollector) Name() string          { return "umask_files" }
func (umaskFilesCollector) Version() int          { return 1 }
func (umaskFilesCollector) Access() engine.Access { return engine.AccessFilesystem }
func (umaskFilesCollector) Type() reflect.Type    { return reflect.TypeFor[UmaskFiles]() }

func (umaskFilesCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	out := &UmaskFiles{Settings: map[string]facts.Setting{}}
	f := engine.Facts{Value: out, Complete: true}
	for _, name := range []string{"/etc/bashrc", "/etc/profile", cshrc} {
		u := &umaskFile{name: name, ctx: ctx, fsys: h.FS, scanner: newShellScanner(ctx, h.FS)}
		u.read()
		if set, known := u.setting(); known {
			out.Settings[name] = set
			continue
		}
		f.Unknown = append(f.Unknown, "settings."+name)
		for _, m := range u.missed {
			if !slices.Contains(f.Skipped, m) {
				f.Skipped = append(f.Skipped, m)
			}
		}
	}
	return f, ctx.Err()
}

// umaskFile finds the commands of one of the files.
type umaskFile struct {
	name         string
	ctx          context.Context
	fsys         hostfs.FS
	scanner      *shellScanner
	right, wrong []string // where 077 is set in the file itself, and where another value is, there or in a file that it reads
	value        string   // the first of the other values
	none         string   // why sessions get no umask from the file
	missed       []string // why there may be more
	own          bool     // the file itself has a command, or may have one
}

// setting is the value for the facts; known is false when it cannot be told.
func (u *umaskFile) setting() (s facts.Setting, known bool) {
	switch {
	case len(u.wrong) > 0:
		return facts.Setting{Value: u.value, Explicit: true, Source: someOf(u.wrong)}, true
	case u.none != "":
		return facts.Setting{Source: u.name + ": " + u.none}, true
	case len(u.missed) > 0:
		return facts.Setting{}, false
	}
	return facts.Setting{Value: wantedMask, Explicit: true, Source: someOf(u.right)}, true
}

// someOf names the first places of a list.
func someOf(places []string) string {
	const most = 3
	if n := len(places) - most; n > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(places[:most], ", "), n)
	}
	return strings.Join(places, ", ")
}

func (u *umaskFile) read() {
	switch _, err := u.fsys.ReadFile(u.name); {
	case hostfs.IsMissing(err):
		u.none = "there is no such file"
		return
	case err != nil:
		u.missed = append(u.missed, err.Error())
		return
	}
	if u.name == cshrc {
		u.csh()
	} else {
		u.bash()
	}
	if !u.own && len(u.missed) == 0 {
		u.none = "the file sets no umask"
	}
	switch u.scanner.readByAll(u.name) {
	case holds:
	case fails:
		u.none = "not every user can read the file, and their sessions do not get its umask"
	case unsure:
		u.missed = append(u.missed, u.name+": vmsctl cannot tell whether every user can read it")
	}
}

// unread notes a command whose value, or whose effect, cannot be told.
func (u *umaskFile) unread(source string) {
	u.own = u.own || source == u.name || strings.HasPrefix(source, u.name+":")
	if note := source + unreadNote("umask"); !slices.Contains(u.missed, note) {
		u.missed = append(u.missed, note)
	}
}

// add notes a command. idle is one that the sessions may not get to for another reason than a condition: it is no umask of theirs, but one with
// another value than 077 is as wrong there.
func (u *umaskFile) add(value, source string, idle bool) {
	line, ok := strings.CutPrefix(source, u.name+":")
	_, err := strconv.Atoi(line) // otherwise it is a file that a line there reads
	own := ok && err == nil
	switch {
	case value == "", idle && own && value == wantedMask:
		u.unread(source)
	case value != wantedMask:
		u.own, u.value, u.wrong = u.own || own, cmp.Or(u.value, value), append(u.wrong, source)
	case own:
		u.own, u.right = true, append(u.right, source)
	}
}

func (u *umaskFile) bash() {
	s := u.scanner
	s.umasks, s.noLogin = true, u.name == "/etc/bashrc"
	s.file(envFile, false, "", 0)
	s.file(u.name, false, "", 0)
	other := func(source string) bool { // a file of root, or one with a list of its own
		return strings.HasPrefix(source, "/root/") || u.name != "/etc/bashrc" && strings.HasPrefix(source, "/etc/bashrc:")
	}
	// This finds the files that are sourced by a name in a variable.
	w := &pathWalk{ctx: u.ctx, scanner: s, noLogin: s.noLogin, unnamed: func(at string) {
		if !other(at) {
			u.unread(at)
		}
	}}
	w.file(u.name, w.environment(&shellState{vars: map[string]shellTexts{"PATH": {systemDirs}}}))
	if w.gaveUp || s.nodes < 0 {
		u.unread(u.name)
	}
	u.missed = append(u.missed, s.skipped...)
	for _, note := range s.notes {
		if source, ok := strings.CutSuffix(note, unreadNote("umask")); ok && !other(source+":") {
			u.unread(source)
		}
	}
	if slices.Contains(s.partial, "umask") && len(s.notes) > maxShellNotes {
		u.unread(u.name)
	}
	for _, v := range s.env.Umask {
		if !other(v.Source) {
			u.add(v.mask, v.Source, v.idle)
		}
	}
}

// csh reads the files that csh and tcsh read, in the order of a login shell.
func (u *umaskFile) csh() {
	queue := []string{u.name, "/etc/csh.login"}
	add := func(name string) {
		if name = path.Clean(name); !slices.Contains(queue, name) {
			queue = append(queue, name)
		}
	}
	glob := func(pattern string) {
		matches, problems, err := hostfs.Glob(u.fsys, pattern)
		if err != nil {
			problems = append(problems, err.Error())
		}
		u.missed = append(u.missed, problems...)
		for _, name := range matches {
			add(name)
		}
	}
	glob("/etc/profile.d/*.csh")
	add("/etc/profile.d/csh.local")
	for k := 0; k < len(queue) && u.ctx.Err() == nil; k++ {
		name := queue[k]
		if k == maxShellFiles {
			u.missed = append(u.missed, u.name+": it reads more files than vmsctl does")
			return
		}
		data, err := u.fsys.ReadFile(name)
		if hostfs.IsMissing(err) {
			continue
		}
		if err != nil {
			u.missed = append(u.missed, err.Error())
			continue
		}
		script := readCshScript(name, "/", nil, data)
		for _, s := range script.statements {
			if s.what == "umask" && s.certainty == unread {
				u.unread(fmt.Sprintf("%s:%d", name, s.line))
			}
		}
		for _, m := range script.masks {
			value := ""
			if n, err := strconv.ParseUint(m.value, 8, 32); err == nil && n <= 0o777 { // csh knows no other
				value = maskOf([]shellWord{{text: m.value}})
			}
			u.add(value, fmt.Sprintf("%s:%d", name, m.line), !m.runs)
		}
		for _, line := range script.unnamed {
			u.unread(fmt.Sprintf("%s:%d", name, line))
		}
		for _, to := range script.absolute {
			if strings.ContainsAny(to, "*?") {
				glob(to)
			} else {
				add(to)
			}
		}
	}
}
