package collect

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file tells what a removed package leaves behind from what still starts.
// "apt remove" keeps the links that enable a unit, the init script and its
// start links; only "apt purge" deletes them. We compared it with systemd 219,
// 239, 249, 252, 257 and 259, and with sysvinit.
//
// This only takes away from what is enabled, and only what is known not to
// start. A unit that may start, because a directory cannot be read, a file
// system is not mounted under --root or versions of systemd differ, stays
// enabled as the link says. Nothing else is enabled for want of knowing: that
// would let a check pass that wants a service on.

// unitGone reports whether systemd has nothing to start for an enabled unit,
// because no unit directory has its file. link is what enables it, and units
// are those that the unit directories have.
func (r *serviceReader) unitGone(units map[string]Unit, name, link string) bool {
	if !needsFile(name) {
		return false
	}
	unit := r.unitFiles.canonical(name)
	alias, known := units[name]
	if r.unitDirUnread || alias.Masked || r.hasUnitFile(name) || r.hasUnitFile(unit) {
		return false
	}
	// Where the link goes does not matter when a unit directory has the name.
	// CentOS 7 takes the file that it goes to when none has.
	return known || r.leadsNowhere(link)
}

// needsFile reports whether a unit is of a type that does not start without a file, as a mount or a slice can.
func needsFile(name string) bool {
	return slices.Contains([]string{".service", ".socket", ".timer", ".path", ".target"}, path.Ext(name))
}

// wantsNothing reports whether a link of a .wants directory starts nothing because no unit directory has its name. systemd 249 and later
// uses only the name of the link then, and not the file that it leads to, as 219 and 239 do. When it leads to a unit of its name in a
// unit directory, that one may be on a file system that is not mounted (unitGone).
func (r *serviceReader) wantsNothing(name, link string) bool {
	if !r.wantsByName || !needsFile(name) || r.unitDirUnread || r.hasUnitFile(name) || !r.hasUnits() {
		return false
	}
	target, err := r.fsys.ReadLink(link)
	if err != nil || target == "/dev/null" { // which masks it
		return false
	}
	if !path.IsAbs(target) {
		target = path.Join(path.Dir(link), target)
	}
	dir, base := path.Dir(path.Clean(target)), path.Base(target)
	return !slices.Contains(unitDirs, dir) || base != name && !isInstanceOf(name, base)
}

// hasUnits reports whether the units of the distribution are there to be read.
func (r *serviceReader) hasUnits() bool {
	return r.unitFiles.live || r.hasEntries("/usr/lib/systemd/system") || r.hasEntries("/lib/systemd/system")
}

// hasUnitFile reports whether any unit directory has a file for a unit, its
// own or its template's, or may have one. It need not be the directory that
// counts: when that one has a link to nothing, or for an alias of a masked
// unit, systemd 219 and 239 take the file of another one. systemd 249 and later
// do not, but which version starts the target is not known here.
func (r *serviceReader) hasUnitFile(unit string) bool {
	names := []string{unit}
	if prefix, instance, suffix, _ := unitNameParts(unit); instance != "" {
		template := prefix + "@" + suffix
		names = append(names, template, r.unitFiles.canonical(template))
	}
	return slices.ContainsFunc(unitDirs, func(dir string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return r.mayBeUnitFile(path.Join(dir, name)) })
	})
}

// mayBeUnitFile reports whether there is a file at a path of a unit directory
// that does not mask the unit, or it is not known where its link leads.
func (r *serviceReader) mayBeUnitFile(file string) bool {
	if _, err := r.fsys.Lstat(file); hostfs.IsMissing(err) {
		return false
	}
	name := file
	for range 8 { // links to links
		fi, err := r.fsys.Lstat(name)
		if err != nil {
			return !r.leadsNowhere(file)
		}
		if !fi.IsSymlink() {
			return fi.Size > 0 && !fi.IsDir()
		}
		target, err := r.fsys.ReadLink(name)
		if err != nil {
			return true
		}
		if target == "/dev/null" {
			return false
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(name), target)
		}
		name = path.Clean(target)
	}
	return true
}

// leadsNowhere reports whether a link of a unit directory is known to lead to
// no unit file. Under --root a link to another place than the unit directories
// may lead to a file system that is not mounted.
func (r *serviceReader) leadsNowhere(link string) bool {
	return r.nothingAt(link, func(p string) bool { return p == link || slices.Contains(unitDirs, path.Dir(p)) }) && r.hasUnits()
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
	service := r.unitFiles.service(name)
	s := r.unitFiles.load(service)
	if len(s.exec) != 1 || s.exec[0].invalid || s.runsMore() {
		return ""
	}
	program, known := expandSpecifiers(s.exec[0].program, service)
	dir, script := path.Split(program)
	if !known || dir != "/etc/init.d/" && dir != "/etc/rc.d/init.d/" {
		return ""
	}
	return script
}

// runsMore reports whether a unit can do something when its main command does
// nothing on the target: it has other commands, or files of its own, among
// which the program of an init script can be.
func (s *unitSettings) runsMore() bool {
	return len(s.pre)+len(s.post) > 0 || slices.Contains(slices.Collect(maps.Values(s.ownFiles)), true)
}

// madeOfScript reports whether systemd makes the unit that a link enables from
// an init script, because no unit directory has its file. The scripts are kept
// in wantedScripts. One that cannot be read may provide any unit; that is kept
// in unsureUnits.
func (r *serviceReader) madeOfScript(units map[string]Unit, name, link string) bool {
	service, ok := strings.CutSuffix(name, ".service")
	if !ok || !r.bySystemd {
		return false
	}
	delete(r.unitFiles.files, name) // the link leads to none
	// systemd 252 starts the unit of a script by an alias, 239 does not.
	names := []string{service, strings.TrimSuffix(r.unitFiles.canonical(name), ".service")}
	var scripts, unread []string
	seen := map[string]bool{} // one directory is most often a link to the other
	for _, dir := range []string{"/etc/init.d", "/etc/rc.d/init.d"} {
		entries, _ := r.fsys.ReadDir(dir) // sysv reports one that cannot be read
		for _, e := range entries {
			script := path.Base(e.Path)
			own := strings.TrimSuffix(script, ".sh")
			if e.IsDir() || strings.HasPrefix(script, ".") || seen[script] {
				continue
			}
			seen[script] = true
			text, err := r.fsys.ReadFile(e.Path)
			named := slices.Contains(names, own) || slices.ContainsFunc(names, func(n string) bool { return provides(string(text), n) })
			switch {
			case !named && (err == nil || hostfs.IsMissing(err)) || !r.madeUnitRuns(script):
			case units[own+".service"].Masked || r.hasUnitFile(own+".service"):
				// systemd passes over the script of a unit that is there.
			case named:
				scripts = append(scripts, script)
			default:
				unread = append(unread, e.Path)
			}
		}
	}
	r.madeUnits[name] = len(scripts) > 0
	for _, script := range scripts {
		if r.wantedScripts[script] == "" {
			r.wantedScripts[script] = link
		}
	}
	if len(scripts) == 0 && len(unread) > 0 {
		r.unsureUnits[name] = link + ": whether " + name + " is the unit of an init script is not known, because " + strings.Join(unread, ", ") + " cannot be read"
	}
	return len(scripts) > 0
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
	return r.mayRunScript(name) && !r.scriptEnds(name)
}

// madeUnitRuns is scriptRuns for a script that systemd-sysv-generator makes a
// unit of, when that unit is not among the files: its drop-ins can make it run
// something else.
func (r *serviceReader) madeUnitRuns(name string) bool {
	if !r.mayRunScript(name) {
		return false
	}
	if !r.scriptEnds(name) {
		return true
	}
	s := r.madeUnit(name)
	// Not all aliases, whose drop-ins count too, are known yet.
	defer clear(r.unitFiles.loaded)
	return len(s.exec) > 0 || len(s.problems) > 0 || s.runsMore()
}

// madeUnit returns the drop-ins of the unit that systemd makes of an init
// script and that has no file; none with another init.
func (r *serviceReader) madeUnit(script string) *unitSettings {
	name := strings.TrimSuffix(script, ".sh") + ".service"
	if !r.bySystemd || r.unitFiles.file(name) != "" {
		return &unitSettings{}
	}
	return r.unitFiles.load(name)
}

// mayRunScript reports whether an init script is there and executable.
func (r *serviceReader) mayRunScript(name string) bool {
	script := initScript(r.fsys, name)
	if r.nothingAt(script, func(p string) bool { return strings.HasPrefix(p, "/etc/") || isProgramPath(p) }) {
		return false
	}
	fi, err := r.fsys.Stat(script)
	return err != nil || fi.Mode&0o111 != 0
}

func (r *serviceReader) scriptEnds(name string) bool {
	text, err := r.fsys.ReadFile(initScript(r.fsys, name))
	return err == nil && r.endsWithoutProgram(string(text))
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
