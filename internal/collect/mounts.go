package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Mounts are the `mounts` facts: which directories have a file system of their own, and the options nodev, nosuid and noexec of mounts. On a
// running host they are what the kernel has mounted, unless /etc/fstab or a mount unit has the mount point and says otherwise, so that the
// next boot changes it; in a mounted root they are what a boot mounts. What else is in an option (the password of a share) is in no fact.
type Mounts struct {
	// Separate says for each directory in the list below whether it has a file system of its own ("yes" or "no"): /boot, /boot/efi, /dev/shm,
	// /home, /tmp, /var, /var/log, /var/log/audit, /var/tmp, and "auditd" for the directory of auditd's log_file. Symbolic links are followed.
	// The source says why.
	Separate map[string]facts.Setting `json:"separate"`
	// Options says for the same directories whether something is mounted there with an option ("yes" or "no"). The key is the directory, a blank
	// and nodev, nosuid or noexec.
	Options map[string]facts.Setting `json:"options"`
	// Types are the file system types of the same directories, "" where nothing is mounted.
	Types map[string]string `json:"types"`
	// Entries are the mounts of disks and of NFS: those of /etc/fstab and of enabled mount units, and on a running host the ones that are mounted.
	Entries []MountEntry `json:"entries"`
}

// MountEntry is one mount, or one line that sets one up.
type MountEntry struct {
	Path string `json:"path"`
	Type string `json:"type"` // "" when it is not known
	// Kinds has "nfs" for a share of an NFS server, "partition" for a local disk, and "removable" for a line of /etc/fstab (or a unit) about
	// removable media, or "maybe-removable" when that cannot be told.
	Kinds []string `json:"kinds"`
	// Options are those of nodev, nosuid and noexec that it has.
	Options []string `json:"options"`
	// Source is "mounted", or the file and line.
	Source string `json:"source"`
}

// mountPaths are the directories that the facts have an answer for; auditdLog stands for one that auditd.conf names.
var mountPaths = []string{"/boot", "/boot/efi", "/dev/shm", "/home", "/tmp", "/var", "/var/log", "/var/log/audit", "/var/tmp"}

const (
	auditdLog = "auditd"
	separate  = "separate"
)

// mountFlags are the options of a mount that the facts have.
var mountFlags = []string{"nodev", "nosuid", "noexec"}

func hasFlag(o hostfs.MountOptions, flag string) bool {
	return flag == "nodev" && o.Nodev || flag == "nosuid" && o.Nosuid || flag == "noexec" && o.Noexec
}

type mountsCollector struct{}

func (mountsCollector) Name() string          { return "mounts" }
func (mountsCollector) Version() int          { return 1 }
func (mountsCollector) Access() engine.Access { return engine.AccessFilesystem }
func (mountsCollector) Type() reflect.Type    { return reflect.TypeFor[Mounts]() }

func (mountsCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	out := &Mounts{
		Separate: map[string]facts.Setting{}, Options: map[string]facts.Setting{}, Types: map[string]string{}, Entries: []MountEntry{},
	}
	f := engine.Facts{Value: out, Complete: true}
	if h.Image { // what is mounted is up to whoever runs it
		return f, nil
	}
	r := &mountReader{fsys: h.FS, live: h.Live}
	if h.Live {
		mounts, err := liveMounts(h.FS)
		if err != nil {
			return engine.Facts{}, err
		}
		r.table = hostfs.NewMountTable(mounts)
		seen := map[string]bool{}
		for _, m := range mounts {
			// Also one that another mount hides: a user can mount a FUSE file system on a directory of their own.
			e := liveEntry(m)
			if key := fmt.Sprintf("%q", e); len(e.Kinds) > 0 && !seen[key] {
				seen[key] = true
				out.Entries = append(out.Entries, e)
			}
		}
	}
	r.readBoot()
	for _, b := range r.boot {
		if e := r.bootEntry(b); len(e.Kinds) > 0 && b.problem == "" {
			out.Entries = append(out.Entries, e)
		}
	}
	slices.SortStableFunc(out.Entries, func(a, b MountEntry) int { // the table is in the order of mounting, which changes from boot to boot
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Source, b.Source))
	})
	if err := cmp.Or(r.unread, r.unreadUnit); err != nil {
		f.Partial, f.Skipped = append(f.Partial, "entries"), append(f.Skipped, bootUnknown+err.Error())
	}

	set := func(name, dir string, err error) {
		var at mountPoint
		if err == nil {
			at, err = r.point(dir)
		}
		if err != nil {
			f.Skipped = append(f.Skipped, fmt.Sprintf("where %s is cannot be told: %v", cmp.Or(dir, name), err))
		}
		for _, what := range append([]string{separate}, mountFlags...) {
			field, key, values := "options", name+" "+what, out.Options
			if what == separate {
				field, key, values = separate, name, out.Separate
			}
			v := mountVerdict{}
			switch {
			case err != nil:
			case name == auditdLog && what == separate:
				v = at.hasForAudit()
			default:
				v = at.has(what)
			}
			if v.value == "" {
				f.Unknown = append(f.Unknown, field+"."+key)
				if v.why != "" && !slices.Contains(f.Skipped, v.why) {
					f.Skipped = append(f.Skipped, v.why)
				}
				continue
			}
			values[key] = facts.Setting{Value: v.value, Explicit: true, Source: v.why}
		}
		if err == nil {
			if typ, known := at.fsType(); known {
				out.Types[name] = typ
				return
			}
		}
		f.Unknown = append(f.Unknown, "types."+name)
	}
	for _, p := range mountPaths {
		set(p, p, nil)
	}
	dir, err := auditdLogDir(h.FS)
	set(auditdLog, dir, err)
	slices.Sort(f.Unknown)
	slices.Sort(f.Skipped)
	return f, nil
}

// liveMounts returns the mounts of the running system. vmsctl may have a mount table of its own, with another /tmp: a unit with PrivateTmp=yes
// or ProtectSystem= does. So that of the first process is used when it has the same root, as in every case but a container that sees the
// processes of the host. Where /proc hides the processes of others (hidepid), only root can read it.
func liveMounts(fsys hostfs.FS) ([]hostfs.Mount, error) {
	read := func(file string) ([]hostfs.Mount, error) {
		data, err := fsys.ReadFile(file)
		if err != nil {
			return nil, err
		}
		return hostfs.ParseMountinfo(data, "/")
	}
	own, err := read("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("the mount table: %w", err)
	}
	first, err := read("/proc/1/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("the mounts of the first process, which vmsctl may not share (run it as root): %w", err)
	}
	a, ok1 := hostfs.NewMountTable(own).Of("/")
	b, ok2 := hostfs.NewMountTable(first).Of("/")
	if ok1 && ok2 && a.Device == b.Device && a.Root == b.Root {
		return first, nil
	}
	return own, nil
}

func liveEntry(m hostfs.Mount) MountEntry {
	e := MountEntry{Path: m.Path, Type: m.Type, Kinds: []string{}, Options: []string{}, Source: "mounted"}
	if hostfs.IsNFS(m.Type, "") {
		e.Kinds = append(e.Kinds, "nfs")
	}
	if strings.HasPrefix(m.Source, "/dev/") {
		e.Kinds = append(e.Kinds, "partition")
	}
	for _, o := range mountFlags {
		if slices.Contains(m.Options, o) {
			e.Options = append(e.Options, o)
		}
	}
	return e
}

// bootMount is what sets up one mount: a line of /etc/fstab or a mount unit, with its drop-ins.
type bootMount struct {
	hostfs.FstabEntry
	optionsFrom string // where the options are
	problem     string // why it is not mounted
	unsure      string // why that is not known
}

type mountReader struct {
	fsys   hostfs.FS
	live   bool
	table  *hostfs.MountTable // of a running host
	boot   []bootMount
	unread error // why boot may lack some
	// unreadUnit is why the options of some may not be the right ones
	unreadUnit error
}

// readBoot finds what a boot mounts. systemd makes a unit of each line of /etc/fstab. A unit of the same name in /etc comes before it (also one
// that is masked), one of a package after it, and drop-ins count for all of them.
func (r *mountReader) readBoot() {
	lines, err := hostfs.ReadFstab(r.fsys)
	r.unread = err
	names := map[string][]hostfs.FstabEntry{}
	for _, l := range lines {
		name := mountUnitName(l.Path)
		names[name] = append(names[name], l)
	}
	enabled := r.enabledUnits()
	for name := range enabled {
		if _, ok := names[name]; !ok {
			names[name] = nil
		}
	}
	units := updateUnitReader{r.fsys}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		where := path.Clean("/" + unescapeUnitName(strings.TrimSuffix(name, ".mount")))
		if where == "/" && name != "-.mount" {
			continue
		}
		entries := names[name]
		unit, err := units.find(name)
		if err != nil {
			err = unitError(name, entries, err)
			r.unreadUnit = cmp.Or(r.unreadUnit, err)
			if len(entries) == 0 {
				entries = []hostfs.FstabEntry{{Path: where}}
			}
			for _, e := range entries {
				r.boot = append(r.boot, bootMount{FstabEntry: e, unsure: err.Error()})
			}
			continue
		}
		made := strings.HasPrefix(unit.file, "/run/systemd/generator") // of a line that /etc/fstab may no longer have
		ofPackage := strings.HasPrefix(unit.file, "/usr/") || strings.HasPrefix(unit.file, "/lib/")
		if made && len(entries) == 0 {
			continue
		}
		if unit.masked && len(entries) == 0 {
			entries = []hostfs.FstabEntry{{Path: where}}
		}
		var own, dropins []updateUnitLine
		settings, err := units.settings(unit)
		if err != nil {
			err = unitError(name, entries, err)
		}
		r.unreadUnit = cmp.Or(r.unreadUnit, err)
		for _, s := range settings {
			if strings.HasPrefix(s.source, unit.file+":") {
				own = append(own, s)
			} else {
				dropins = append(dropins, s)
			}
		}
		if !unit.masked && unit.file != "" && !made && (!ofPackage || len(entries) == 0) {
			entries = []hostfs.FstabEntry{unitEntry(where, unit.file, own)}
			dropins = append(own, dropins...) // for its conditions
		}
		for _, e := range entries {
			b := bootMount{FstabEntry: e, optionsFrom: e.Source}
			if !r.live && !strings.HasPrefix(e.Source, hostfs.Fstab+":") {
				b.unsure = enabled[name]
			}
			if unit.masked {
				b.problem = name + " is masked"
			}
			if err != nil {
				b.unsure = err.Error()
			}
			for _, s := range dropins {
				switch {
				case s.key == "Mount.Options":
					noAuto, automount := b.Options.NoAuto, b.Options.Automount
					b.Options, b.optionsFrom = hostfs.ParseMountOptions(s.value), s.source
					b.Options.NoAuto, b.Options.Automount = noAuto, automount // only /etc/fstab has these
				case r.live, s.value == "", !strings.HasPrefix(s.key, "Unit."):
				case s.key == "Unit.ConditionPathIsSymbolicLink" && s.value == "!"+where && !r.isLink(where): // of tmp.mount
				default:
					b.unsure = s.source + ": whether the condition of the unit is met is not known"
				}
			}
			r.boot = append(r.boot, b)
		}
	}
}

// unitError says that a unit could not be read. The name of one that is made of a line is not shown, as it is a field of /etc/fstab, which in a
// line with a mistake is something else.
func unitError(name string, lines []hostfs.FstabEntry, err error) error {
	if len(lines) == 0 {
		return fmt.Errorf("the unit %s cannot be read: %w", name, err)
	}
	why := errors.New("it is not one that vmsctl reads")
	if pe := (*fs.PathError)(nil); errors.As(err, &pe) {
		why = pe.Err
	}
	return fmt.Errorf("the unit of %s cannot be read: %w", lines[0].Source, why)
}

func (r *mountReader) isLink(p string) bool {
	fi, err := r.fsys.Lstat(p)
	return err != nil && !hostfs.IsMissing(err) || err == nil && fi.IsSymlink()
}

func unitEntry(where, file string, settings []updateUnitLine) hostfs.FstabEntry {
	e := hostfs.FstabEntry{Path: where, Source: file}
	what, typ := "", ""
	for _, s := range settings {
		switch s.key {
		case "Mount.What":
			what = s.value
		case "Mount.Type":
			typ = s.value
		case "Mount.Options":
			e.Options, e.Source = hostfs.ParseMountOptions(s.value), s.source
		}
	}
	e.Options.NoAuto, e.Options.Automount = false, false
	e.BindFrom = hostfs.BindFrom(what, e.Options)
	e.Type, e.Device, e.NFS = hostfs.FSType(typ), hostfs.DeviceName(what), hostfs.IsNFS(typ, what)
	return e
}

// bootUnits are units that a boot starts, so that it starts what they want.
var bootUnits = strings.Fields("local-fs.target local-fs-pre.target remote-fs.target remote-fs-pre.target sysinit.target basic.target multi-user.target default.target")

// enabledUnits are the mount units that another unit, such as local-fs.target, wants, and those that an automount unit mounts, each with why a boot
// may not start it, "" when it does. What systemd made of /etc/fstab is not among them.
func (r *mountReader) enabledUnits() map[string]string {
	names := map[string]string{}
	seen := map[string]bool{} // a link in /etc comes before the one of a package, also when it leads to /dev/null
	for _, dir := range unitDirs {
		if strings.HasPrefix(dir, "/run/systemd/generator") || dir == "/run/systemd/transient" {
			continue
		}
		entries, err := r.fsys.ReadDir(dir)
		for _, e := range entries {
			if !slices.Contains([]string{".wants", ".requires", ".upholds"}, path.Ext(e.Name())) {
				continue
			}
			by := strings.TrimSuffix(e.Name(), path.Ext(e.Name()))
			links, lerr := r.fsys.ReadDir(e.Path)
			err = cmp.Or(err, lerr)
			for _, l := range links {
				link := e.Name() + "/" + l.Name()
				if seen[link] {
					continue
				}
				seen[link] = true
				if target, lerr := r.fsys.ReadLink(l.Path); lerr == nil && target == "/dev/null" {
					continue
				}
				name := l.Name()
				if base, ok := strings.CutSuffix(name, ".automount"); ok {
					name = base + ".mount"
				}
				if path.Ext(name) != ".mount" {
					continue
				}
				if slices.Contains(bootUnits, by) {
					names[name] = ""
				} else if _, ok := names[name]; !ok {
					names[name] = l.Path + ": whether a boot starts " + by + " is not known"
				}
			}
		}
		if err != nil && !hostfs.IsMissing(err) {
			r.unread = cmp.Or(r.unread, err)
		}
	}
	return names
}

// mountUnitName is the name that systemd-escape gives the unit of a mount point.
func mountUnitName(p string) string {
	p = strings.Trim(p, "/")
	if p == "" {
		return "-.mount"
	}
	var b strings.Builder
	for i := range len(p) {
		switch c := p[i]; {
		case c == '/':
			b.WriteByte('-')
		case isLetter(c) || isDigit(c) || c == ':' || c == '_' || c == '.' && i > 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return b.String() + ".mount"
}

// mountPoint is a directory with what is mounted there now, on a running host, and what sets up a mount there.
type mountPoint struct {
	r       *mountReader
	dir     string         // where it is, with the links followed
	now     *hostfs.Mount  // nil for nothing
	above   []hostfs.Mount // what the directories above are on
	boot    []bootMount
	systemd bool // for /dev/shm of a mounted root: systemd mounts it itself
}

// point looks at a directory, which may not exist.
func (r *mountReader) point(dir string) (mountPoint, error) {
	at := mountPoint{r: r}
	var err error
	if at.dir, err = r.follow(dir); err != nil {
		return at, err
	}
	for _, b := range r.boot {
		if b.Path == dir || b.Path == at.dir {
			at.boot = append(at.boot, b)
		}
	}
	if dir == "/dev/shm" && !r.live {
		_, err := r.fsys.Stat("/usr/lib/systemd/systemd")
		at.systemd = err == nil
	}
	if r.live {
		if m, ok := r.table.Of(at.dir); ok && m.Path == at.dir {
			at.now = &m
		}
		for d := at.dir; d != "/"; {
			d = path.Dir(d)
			m, _ := r.table.Of(d)
			at.above = append(at.above, m)
		}
	}
	return at, nil
}

// follow returns where a path leads, with the symbolic links on the way followed. What is not there stays as it is: in a mounted root the file
// system that has the rest may not be mounted (/home that leads to /var/home).
func (r *mountReader) follow(p string) (string, error) {
	at, parts := "/", strings.Split(strings.Trim(p, "/"), "/")
	for links := 0; len(parts) > 0; {
		next := path.Join(at, parts[0])
		parts = parts[1:]
		if r.live {
			m, _ := r.table.Of(next)
			if m.Path == next { // a mount point is no link, and looking at one waits for a server that does not answer
				at = next
				continue
			}
			// Looking for a name below an automount point would mount it, on a host that vmsctl only watches.
			if m.Type == "autofs" {
				return "", fmt.Errorf("%s is an automount point", m.Path)
			}
		}
		fi, err := r.fsys.Lstat(next)
		if hostfs.IsMissing(err) || err == nil && !fi.IsSymlink() {
			at = next
			continue
		}
		target := ""
		if err == nil {
			target, err = r.fsys.ReadLink(next)
		}
		if links++; err != nil || target == "" || links > 40 {
			return "", cmp.Or(err, fmt.Errorf("the symbolic link %s cannot be followed", next))
		}
		if path.IsAbs(target) {
			at = "/"
		}
		parts = append(strings.Split(strings.Trim(target, "/"), "/"), parts...)
	}
	return at, nil
}

// waits reports whether what is mounted is the trigger of an automount, which vmsctl does not set off.
func (at mountPoint) waits() bool { return at.now != nil && at.now.Type == "autofs" }

// fsType is the type of what is mounted, or would be, "" for nothing.
func (at mountPoint) fsType() (typ string, known bool) {
	switch {
	case at.r.live && at.now != nil && !at.waits():
		return at.now.Type, true
	case at.r.live && at.now == nil:
		return "", true
	}
	if len(at.boot) == 0 && at.systemd {
		typ = "tmpfs"
	}
	for _, b := range at.boot {
		if b.problem != "" {
			continue
		}
		if b.unsure != "" || b.Type == "" || b.Type == "auto" || b.Options.Bind {
			return "", false
		}
		typ = b.Type
	}
	return typ, at.r.unread == nil && (typ != "" || !at.waits())
}

// mountVerdict is "yes" or "no", or "" for not known, and why. With quiet, that it is not known is no reason to doubt what is mounted now.
type mountVerdict struct {
	value, why string
	quiet      bool
}

// has says whether the directory has a file system of its own (separate), or a mount with an option.
func (at mountPoint) has(what string) mountVerdict {
	if what == separate && at.dir == "/" {
		return mountVerdict{value: "no", why: "it is the root file system"}
	}
	boot := at.hasAtBoot(what)
	if !at.r.live {
		return boot.orElse("no", "nothing sets up a file system for "+at.dir+" (/etc/fstab, or an enabled mount unit)")
	}
	if at.waits() {
		return boot.orElse("", at.dir+" is an automount point, and what is mounted there on its first use is not known")
	}
	now := at.hasNow(what)
	switch {
	case now.value == "no":
		return now
	case boot.value == "no":
		return mountVerdict{value: "no", why: now.why + ", but not after the next mount: " + boot.why}
	case boot.value == "" && boot.why != "" && !boot.quiet:
		return boot
	case boot.value == "yes":
		return mountVerdict{value: "yes", why: now.why + "; " + boot.why}
	}
	return now
}

// hasForAudit says whether the audit log has a file system of its own, which can have it in a directory: auditd.conf may name any.
func (at mountPoint) hasForAudit() mountVerdict {
	if at.dir != "/var/log/audit" && fixedDirs.MatchString(at.dir) {
		return mountVerdict{value: "no", why: "the audit log is in " + at.dir + ", with other files"}
	}
	v := at.has(separate)
	on := "/"
	switch {
	case at.r.live && at.now == nil:
		on = at.above[0].Path
	case !at.r.live && len(at.boot) == 0:
		if b := at.r.bootOf(at.dir); b != nil {
			on = b.Path
		}
	}
	if v.value == "no" && !fixedDirs.MatchString(on) {
		return mountVerdict{why: "the audit log is in " + at.dir + " on the file system of " + on + ", and whether that has other files is not known"}
	}
	return v
}

// orElse is v, or value where nothing sets up a mount.
func (v mountVerdict) orElse(value, why string) mountVerdict {
	if v == (mountVerdict{}) {
		return mountVerdict{value: value, why: why}
	}
	return v
}

func (at mountPoint) hasNow(what string) mountVerdict {
	if at.now != nil && what == separate {
		for _, m := range at.above {
			if m.Device == at.now.Device {
				return mountVerdict{value: "no", why: fmt.Sprintf("what is mounted at %s now is a part of the file system of %s", at.dir, m.Path)}
			}
		}
	}
	switch {
	case at.now == nil:
		return mountVerdict{value: "no", why: "nothing is mounted at " + at.dir + " now"}
	case what == separate:
		return mountVerdict{value: "yes", why: at.now.Type + " is mounted at " + at.dir + " now"}
	case !slices.Contains(at.now.Options, what):
		return mountVerdict{value: "no", why: fmt.Sprintf("%s is mounted at %s now without %s", at.now.Type, at.dir, what)}
	}
	return mountVerdict{value: "yes", why: fmt.Sprintf("%s is mounted at %s now with %s", at.now.Type, at.dir, what)}
}

const (
	bootUnknown = "what a boot mounts is not known: "
)

// hasAtBoot is what the configuration says. All lines for the directory have to agree: systemd takes the first, and mount -a all of them.
// The zero value is for none, and one without a value for what is not known.
func (at mountPoint) hasAtBoot(what string) mountVerdict {
	var yes, unknown mountVerdict
	doubt := func(v mountVerdict) {
		if unknown.why == "" || unknown.quiet {
			unknown = v
		}
	}
	if at.r.unread != nil {
		doubt(mountVerdict{why: bootUnknown + at.r.unread.Error()})
	}
	if len(at.boot) == 0 && at.systemd && unknown.why == "" { // mount-setup.c
		if what == "noexec" {
			return mountVerdict{value: "no", why: "systemd mounts /dev/shm without noexec, and no line of /etc/fstab changes that"}
		}
		return mountVerdict{value: "yes", why: "systemd mounts /dev/shm with nodev and nosuid"}
	}
	for _, b := range at.boot {
		var v mountVerdict
		switch {
		case b.problem != "":
			v = mountVerdict{value: "no", why: b.problem + ", so " + cmp.Or(b.Source, "it") + " mounts nothing"}
		case b.unsure != "":
			v = mountVerdict{why: b.unsure}
		case !at.r.live && b.Options.NoAuto && !b.Options.Automount:
			v = mountVerdict{value: "no", why: b.Source + " has noauto, so a boot does not mount it"}
		case what == separate:
			v = at.r.separateAtBoot(b, at.dir)
		default:
			v = at.r.optionAtBoot(b, what, 0)
		}
		switch v.value {
		case "no":
			return v
		case "yes":
			yes = v
		default:
			doubt(v)
		}
	}
	if unknown.why != "" {
		return unknown
	}
	return yes
}

// bootOf is what a boot mounts that has the directory p, nil when that is not known.
func (r *mountReader) bootOf(p string) *bootMount {
	var on *bootMount
	for i, b := range r.boot {
		if b.problem == "" && (b.Path == "/" || p == b.Path || strings.HasPrefix(p, b.Path+"/")) && (on == nil || len(b.Path) >= len(on.Path)) {
			on = &r.boot[i]
		}
	}
	return on
}

// shown is what a boot mounts that a bind mount shows a directory of, nil when that is not known.
func (r *mountReader) shown(b bootMount) *bootMount {
	if b.BindFrom == "" {
		return nil
	}
	dir, err := r.follow(b.BindFrom)
	if err != nil {
		return nil
	}
	on := r.bootOf(dir)
	if r.live && on != nil {
		if m, _ := r.table.Of(dir); m.Path != on.Path { // something else mounts it
			return nil
		}
	}
	return on
}

func (r *mountReader) optionAtBoot(b bootMount, option string, depth int) mountVerdict {
	switch {
	case hasFlag(b.Options, option):
		return mountVerdict{value: "yes", why: b.optionsFrom + " has " + option}
	case !b.Options.Bind:
		return mountVerdict{value: "no", why: b.optionsFrom + " mounts it without " + option}
	}
	from := r.shown(b)
	if from == nil || from.unsure != "" || depth > 8 {
		return mountVerdict{why: b.Source + " is a bind mount, and the options of what it shows are not known", quiet: true}
	}
	v := r.optionAtBoot(*from, option, depth+1)
	switch {
	case v.value == "yes" && b.Options.Replaces:
		return mountVerdict{why: b.optionsFrom + " has other options and not " + option + ", and whether the bind mount keeps that of what it shows depends on the version of mount"}
	case v.value != "":
		v.why = b.Source + " is a bind mount of what " + strings.Replace(v.why, " mounts it ", " mounts ", 1)
	}
	return v
}

func (r *mountReader) separateAtBoot(b bootMount, dir string) mountVerdict {
	of := &b
	if b.Options.Bind {
		if of = r.shown(b); of == nil || of.unsure != "" || of.Options.Bind || r.bootOf(path.Dir(dir)) == nil {
			return mountVerdict{why: b.Source + " is a bind mount, and what it shows is not known", quiet: true}
		}
	}
	unsure := false
	for _, o := range r.boot {
		if o.problem != "" || o.Path == dir || o.Path != "/" && !strings.HasPrefix(dir, o.Path+"/") {
			continue
		}
		if o.Source == of.Source || o.Device != "" && o.Device == of.Device {
			return mountVerdict{value: "no", why: b.Source + " mounts a part of the file system that a directory above it is on"}
		}
		// A subvolume of Btrfs can be on the same disk by another name.
		unsure = unsure || of.Type == "btrfs" && o.Type == "btrfs" && deviceKind(o.Device) != deviceKind(of.Device)
	}
	if unsure {
		return mountVerdict{why: b.Source + " may be a subvolume of the disk that a directory above it is on", quiet: true}
	}
	return mountVerdict{value: "yes", why: b.Source + " mounts a file system there"}
}

// deviceKind is how a device is named, by a tag or a kind of path: two of one kind with other names are two disks.
func deviceKind(device string) string {
	if tag, _, ok := strings.Cut(device, "="); ok && !strings.HasPrefix(device, "/") {
		return tag
	}
	return path.Dir(device)
}

// fixedDirs are directories of the system itself, whose file systems are not removable media, also on a memory card.
var fixedDirs = regexp.MustCompile(`^/(boot(/efi)?|efi|usr(/local)?|var(/log(/audit)?|/tmp|/lib)?|home|tmp|opt|srv|root|dev/shm)?$`)

var (
	mediaDirs    = regexp.MustCompile(`^/(run/)?media(/|$)`)
	mediaDevices = regexp.MustCompile(`^/dev/(cdrom|cdrw|dvd|dvdrw|sr\d|scd\d|fd\d|floppy)`)
	diskDevices  = regexp.MustCompile(`^/dev/(mapper/|md|vd[a-z]|xvd[a-z]|nvme|dasd|[^/]+/[^/]+$)`)
	idDevices    = map[string]string{"UUID": "by-uuid", "LABEL": "by-label", "PARTUUID": "by-partuuid", "PARTLABEL": "by-partlabel", "ID": "by-id"}
)

func (r *mountReader) bootEntry(b bootMount) MountEntry {
	e := MountEntry{Path: b.Path, Type: b.Type, Kinds: []string{}, Options: []string{}, Source: cmp.Or(b.optionsFrom, b.Source)}
	if b.NFS {
		e.Kinds = append(e.Kinds, "nfs")
	}
	if b.Device != "" && !b.Options.Bind { // what a bind mount of /dev/pts or /dev/shm shows is no disk
		e.Kinds = append(e.Kinds, "partition")
		if kind := r.removable(b); kind != "" {
			e.Kinds = append(e.Kinds, kind)
		}
	}
	for _, o := range mountFlags {
		if hasFlag(b.Options, o) {
			e.Options = append(e.Options, o)
		}
	}
	return e
}

// removable returns the kind of a line for removable media, "" when it is for something else.
func (r *mountReader) removable(b bootMount) string {
	switch {
	case mediaDirs.MatchString(b.Path), mediaDevices.MatchString(b.Device), b.Type == "iso9660", b.Type == "udf":
		return "removable"
	case fixedDirs.MatchString(b.Path) && b.Path != "/srv" && b.Path != "/opt": // a USB disk can be there
		return ""
	}
	if r.live { // the running kernel knows, when the device is there
		dev := b.Device
		if tag, value, ok := strings.Cut(dev, "="); ok {
			dev = "/dev/disk/" + idDevices[tag] + "/" + udevName(value)
		}
		if node := hostfs.RealPath(r.fsys, path.Clean(dev), nil); strings.HasPrefix(node, "/dev/") {
			if yes, known := r.removableDisk(path.Base(node), 0); known {
				if yes {
					return "removable"
				}
				return ""
			}
		}
	}
	if !r.live && diskDevices.MatchString(b.Device) && !strings.Contains(b.Device, "luks") {
		return ""
	}
	return "maybe-removable"
}

// udevName is how udev writes a label in the name of a link.
func udevName(s string) string {
	var b strings.Builder
	for i := range len(s) {
		if c := s[i]; isLetter(c) || isDigit(c) || strings.IndexByte("#+-.:=@_", c) >= 0 || c >= 0x80 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return b.String()
}

// auditdLogDir is the directory of the audit log.
func auditdLogDir(fsys hostfs.FS) (string, error) {
	dir := "/var/log/audit"
	data, err := fsys.ReadFile(auditdConf)
	if err != nil && !hostfs.IsMissing(err) {
		return "", err
	}
	for line := range strings.Lines(string(data)) {
		if name, value, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(name), "log_file") {
			if value = strings.TrimSpace(value); !path.IsAbs(value) {
				return "", fmt.Errorf("log_file of %s is not a path", auditdConf)
			}
			dir = path.Dir(path.Clean(value))
		}
	}
	return dir, nil
}

// removableDisk asks sysfs about a block device: a disk that says so, one on USB, and what is made of one (LUKS, LVM).
func (r *mountReader) removableDisk(name string, depth int) (yes, known bool) {
	dir := hostfs.RealPath(r.fsys, "/sys/class/block/"+name, nil)
	if dir == "" || depth > 8 {
		return false, false
	}
	if strings.Contains(dir, "/usb") {
		return true, true
	}
	for _, d := range []string{dir, path.Dir(dir)} { // a partition is in the directory of its disk
		if data, err := r.fsys.ReadFile(d + "/device/type"); err == nil && strings.TrimSpace(string(data)) == "SD" { // removable is 0 for a memory card
			return true, true
		}
		if data, err := r.fsys.ReadFile(d + "/removable"); err == nil {
			yes, known = strings.TrimSpace(string(data)) == "1", true
			break
		}
	}
	slaves, err := r.fsys.ReadDir(dir + "/slaves")
	if err != nil && !hostfs.IsMissing(err) {
		return yes, false
	}
	for _, s := range slaves {
		under, ok := r.removableDisk(s.Name(), depth+1)
		yes, known = yes || under, known && ok
	}
	return yes, known
}
