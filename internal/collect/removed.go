package collect

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file tells what a removed package leaves behind from what still starts.
// "apt remove" keeps the links that enable a unit, the init script and its
// start links; only "apt purge" deletes them. We compared it with systemd 249,
// 252, 257 and 259, and with sysvinit.
//
// Something that cannot be told counts as started, as before: a directory that
// cannot be read, or a file system that is not mounted under --root.

// unitGone reports whether systemd has nothing to start for an enabled unit,
// because no unit directory has its file. link is what enables it, and units
// are those that the unit directories have.
func (r *serviceReader) unitGone(units map[string]Unit, name, link string) bool {
	switch path.Ext(name) {
	case ".service", ".socket", ".timer", ".path", ".target":
	default:
		return false // a mount or a slice needs no file
	}
	unit := r.unitFiles.canonical(name)
	alias, known := units[name]
	if r.unitDirUnread || alias.Masked {
		return false
	}
	if units[unit].Masked {
		return known // an alias of a unit that cannot start
	}
	if file := r.unitFiles.file(unit); file != "" {
		if _, err := r.fsys.Stat(file); !hostfs.IsMissing(err) {
			return false
		}
	}
	// Where the link goes does not matter when a unit directory has the name.
	// CentOS 7 takes the file that it goes to when none has.
	places := []string{link}
	if known {
		places[0] = alias.Source
	}
	if u, ok := units[unit]; ok {
		places = append(places, u.Source)
	}
	if prefix, instance, suffix, _ := unitNameParts(unit); instance != "" {
		if u, ok := units[prefix+"@"+suffix]; ok {
			places = append(places, u.Source)
		}
	}
	return !slices.ContainsFunc(places, func(p string) bool { return !r.leadsNowhere(p) })
}

// leadsNowhere reports whether a link of a unit directory is known to lead to
// no unit file. Under --root a link to another place than the unit directories
// may lead to a file system that is not mounted.
func (r *serviceReader) leadsNowhere(link string) bool {
	return r.nothingAt(link, func(p string) bool { return p == link || slices.Contains(unitDirs, path.Dir(p)) }) &&
		(r.unitFiles.live || r.hasEntries("/usr/lib/systemd/system") || r.hasEntries("/lib/systemd/system"))
}

// nothingAt reports whether it is known that a file is not there. Under --root
// that takes a directory with other files, at each step of the links that lead
// there: a file system that is not mounted has none. known says of a path
// that it is not one of another file system.
func (r *serviceReader) nothingAt(name string, known func(string) bool) bool {
	if _, err := r.fsys.Stat(name); !hostfs.IsMissing(err) {
		return false
	}
	if r.unitFiles.live {
		return true
	}
	for range 8 { // links to links
		if !known(name) || !r.hasEntries(path.Dir(name)) {
			return false
		}
		target, err := r.fsys.ReadLink(name)
		if err != nil {
			_, err = r.fsys.Lstat(name)
			return hostfs.IsMissing(err)
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(name), target)
		}
		name = path.Clean(target)
	}
	return false
}

func (r *serviceReader) hasEntries(dir string) bool {
	entries, err := r.fsys.ReadDir(dir)
	return err == nil && len(entries) > 0
}

// scriptUnit returns the init script that is all a unit runs, as in a unit that
// systemd-sysv-generator writes, "" for any other unit.
func (r *serviceReader) scriptUnit(name string) string {
	s := r.unitFiles.load(r.unitFiles.service(name))
	if len(s.pre)+len(s.post)+len(s.ownTree) > 0 || len(s.exec) != 1 || s.exec[0].invalid {
		return ""
	}
	dir, script := path.Split(s.exec[0].program)
	if dir != "/etc/init.d/" && dir != "/etc/rc.d/init.d/" {
		return ""
	}
	return script
}

// scriptsOf returns the init scripts from which systemd makes a unit of this
// name: by their name, with or without .sh, or by what their header says that
// they provide. One that cannot be read may provide anything.
func (r *serviceReader) scriptsOf(service string) []string {
	var scripts []string
	for _, dir := range []string{"/etc/init.d", "/etc/rc.d/init.d"} {
		entries, _ := r.fsys.ReadDir(dir) // sysv reports one that cannot be read
		for _, e := range entries {
			name := path.Base(e.Path)
			if e.IsDir() || slices.Contains(scripts, name) {
				continue
			}
			text, err := r.fsys.ReadFile(e.Path)
			if strings.TrimSuffix(name, ".sh") == service || err != nil && !hostfs.IsMissing(err) || provides(string(text), service) {
				scripts = append(scripts, name)
			}
		}
	}
	return scripts
}

// provides reports whether the header of an init script has a name in its
// Provides line.
func provides(script, name string) bool {
	for line := range strings.Lines(script) {
		if rest, ok := strings.CutPrefix(strings.TrimLeft(line, "# \t"), "Provides:"); ok && line[0] == '#' && slices.Contains(strings.Fields(rest), name) {
			return true
		}
	}
	return false
}

// isProgramPath reports whether a path is one where programs are. Files of
// /run, /proc or /etc can be made when the system starts.
func isProgramPath(name string) bool {
	return slices.ContainsFunc([]string{"/usr/", "/bin/", "/sbin/", "/lib/", "/opt/"}, func(dir string) bool { return strings.HasPrefix(name, dir) })
}

// scriptRuns reports whether an init script does something when it is run.
// dpkg takes the right to run from the script of a removed package, which init
// and systemd then pass over. The packages of Ubuntu 22.04 do not; their
// scripts end when their program is not there.
func (r *serviceReader) scriptRuns(name string) bool {
	script := initScript(r.fsys, name)
	if r.nothingAt(script, func(p string) bool { return strings.HasPrefix(p, "/etc/") || isProgramPath(p) }) {
		return false
	}
	if fi, err := r.fsys.Stat(script); err == nil && fi.Mode&0o111 == 0 {
		return false
	}
	text, err := r.fsys.ReadFile(script)
	return err != nil || !r.endsWithoutProgram(string(text))
}

var (
	shellScript = regexp.MustCompile(`^#!\s*(?:/usr)?/bin/(?:sh|bash|dash)(?:\s+-e)?\s*$`)
	// scriptSets is a line that only sets a variable.
	scriptSets  = regexp.MustCompile("^(?:export\\s+)?([A-Za-z_]\\w*)=(?:\"([^\"\\\\`]*)\"|'([^']*)'|([^\\s\"'\\\\`;&|<>()#~]*))(?:\\s+#.*)?$")
	scriptUnset = regexp.MustCompile(`^(?:unset\s+([A-Za-z_]\w*)|set\s+-e)$`)
	// scriptGuard is a line that ends the script when a file is not there.
	scriptGuard = regexp.MustCompile(`^(?:test\s+-[efx]\s+("?)([^\s"'\\;&|<>()*?~]+)("?)|\[\s+-[efx]\s+("?)([^\s"'\\;&|<>()*?~]+)("?)\s+\])\s*\|\|\s*exit(?:\s+\d+)?(?:\s+#.*)?$`)
	variableUse = regexp.MustCompile(`\$(?:(\w+)|\{(\w+)\})`)
)

// endsWithoutProgram reports whether a script is known to end before it does
// anything, because the program that it starts is not there:
//
//	DAEMON=/usr/sbin/in.tftpd
//	test -x "$DAEMON" || exit 0
//
// Before that line it may only set variables. Any other line can do or change
// anything, so what follows it is not known.
func (r *serviceReader) endsWithoutProgram(text string) bool {
	vars := map[string]string{}
	expand := func(s string) (string, bool) {
		known := true
		s = variableUse.ReplaceAllStringFunc(s, func(use string) string {
			v, ok := vars[strings.Trim(use, "${}")]
			known = known && ok
			return v
		})
		return s, known && !strings.Contains(s, "$")
	}
	first := true
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if first {
			if first = false; !shellScript.MatchString(line) {
				return false
			}
			continue
		}
		if line == "" || line[0] == '#' {
			continue
		}
		if m := scriptSets.FindStringSubmatch(line); m != nil && !strings.Contains(m[2], "$(") {
			value, known := expand(m[2] + m[4])
			if delete(vars, m[1]); known {
				vars[m[1]] = value + m[3]
			}
			continue
		}
		if m := scriptUnset.FindStringSubmatch(line); m != nil {
			delete(vars, m[1])
			continue
		}
		m := scriptGuard.FindStringSubmatch(line)
		if m == nil || m[1] != m[3] || m[4] != m[6] {
			return false
		}
		if program, known := expand(m[2] + m[5]); known && isProgramPath(program) && !strings.ContainsAny(program, " \t*?[") && r.nothingAt(program, isProgramPath) {
			return true
		}
	}
	return false
}
