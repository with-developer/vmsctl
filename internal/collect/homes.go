package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Homes are the `homes` facts: the home directory of every account in
// /etc/passwd and the shell startup files in it. Only metadata is read.
type Homes struct {
	// Accounts are the homes of the accounts in /etc/passwd. When a line for NIS ("+") takes in accounts of a directory, which are not
	// looked at, these are not all.
	Accounts []Home `json:"accounts"`
	// GroupsKnown is not determined when who is in a group that can write one of these files is not known: the account has
	// WritersUnsure then.
	GroupsKnown bool `json:"groups_known"`
	// Directories are the homes of the same accounts without what is in them. They are complete also when a startup file, or who can
	// write something, could not be looked at, which leaves Accounts partial.
	Directories []HomeDirectory `json:"directories"`
	// Mounted is not determined when the file system with the home of an account may not be mounted below a mounted root: the account
	// has Unmounted then.
	Mounted bool `json:"mounted"`
}

// HomeDirectory is the home directory of one account, as `stat -L` has it.
type HomeDirectory struct {
	User string `json:"user"`
	UID  int64  `json:"uid"`
	// LoginShell is the account's accounts.login_shell, and Interactive its accounts.interactive.
	LoginShell  bool `json:"login_shell"`
	Interactive bool `json:"interactive"`
	// GID is the primary group of the account, -1 when that is no number: the C library does not know the account then.
	GID  int64  `json:"gid"`
	Path string `json:"path"`
	// Exists and ExistsUnsure are those of homes.accounts.
	Exists       bool `json:"exists"`
	ExistsUnsure bool `json:"exists_unsure"`
	// Unmounted is true in a mounted root when Path is an empty directory, or is not there and the directory above it is empty, as the
	// mount point of a file system that is not mounted is. Only homes of accounts with Interactive have it.
	Unmounted bool `json:"unmounted"`
	// OwnerGID and Mode describe Path when it exists.
	OwnerGID int64  `json:"owner_gid"`
	Mode     string `json:"mode"` // octal, e.g. "0750"
}

// Home is one account's home directory.
type Home struct {
	User string `json:"user"`
	UID  int64  `json:"uid"`
	// LoginShell is the account's accounts.login_shell.
	LoginShell bool   `json:"login_shell"`
	Path       string `json:"path"`
	// Exists is false when nothing is at Path (or Path is empty).
	Exists bool `json:"exists"`
	// ExistsUnsure is true when that is not known, as Path could not be looked at: a symbolic link on the way belongs to another account
	// than root, an error, or a ".." in it. Exists is false then, and the facts are not complete.
	ExistsUnsure bool `json:"exists_unsure"`
	// OwnerUID and Mode describe Path (following a symbolic link) when it exists.
	OwnerUID int64  `json:"owner_uid"`
	Mode     string `json:"mode"` // octal, e.g. "0750"
	// Writers are the accounts, other than root, that the group of the directory or its access ACL lets write it, once for
	// each UID; more than 10 end with "others". The account itself can be one of them. Everyone that the bits of others
	// let is in Mode.
	Writers []Writer `json:"writers"`
	// WritersUnsure is true when a directory (SSSD, LDAP, NIS) can have put others in that group, when the group has a password, or
	// when /etc/passwd, /etc/group or /etc/gshadow cannot be read.
	WritersUnsure bool `json:"writers_unsure"`
	// Above are the directories on the way to Path, through symbolic links too, in which others than root and the account can put
	// something else in its place: 10 at most.
	Above []HomeParent `json:"above"`
	// StartupFiles are the shell startup files present in the directory, those
	// that the stock ones read in turn (.bash_aliases on Debian and Ubuntu,
	// .bashrc.d/* on RHEL 9 and later), and the directory .bashrc.d itself.
	StartupFiles []HomeFile `json:"startup_files"`
}

// HomeParent is a directory on the way to a home in which others can replace what comes next.
type HomeParent struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	// Writers are the accounts that can, other than root and that of the home: the owner of the directory, and those that its group
	// or its access ACL lets write it. In one that is sticky, those can replace only what is theirs.
	Writers []Writer `json:"writers"`
	// Anyone is true when the bits of others let everyone.
	Anyone bool `json:"anyone"`
	// WritersUnsure is as that of the home directory.
	WritersUnsure bool `json:"writers_unsure"`
}

// HomeFile is one file in a home directory. A symbolic link is described by
// its target.
type HomeFile struct {
	Path string `json:"path"`
	UID  int64  `json:"uid"`
	Mode string `json:"mode"`
	// Writers and WritersUnsure are as those of the home directory.
	Writers       []Writer `json:"writers"`
	WritersUnsure bool     `json:"writers_unsure"`
	// Dangling is true for a symbolic link whose target does not exist:
	// whoever creates the target controls the file.
	Dangling bool `json:"dangling"`
}

// startupFiles are the per-user shell and session startup files, with the one
// that the .bashrc of Debian and Ubuntu reads.
var startupFiles = []string{
	".bash_aliases",
	".profile", ".bash_profile", ".bash_login", ".bashrc", ".bash_logout",
	".cshrc", ".login", ".logout", ".kshrc", ".zshenv", ".zprofile", ".zshrc", ".zlogin",
	".exrc", ".xinitrc", ".xsession", ".zlogout", ".xprofile", ".tcshrc", ".pam_environment", ".ssh/rc",
}

// startupDir is the directory whose files the .bashrc of RHEL 9 and later reads
// (~/.bashrc.d/*).
const startupDir = ".bashrc.d"

// Any user can fill a directory, and /etc/passwd of an image can have a line for
// each of many names of one home, so what is looked at is bounded. More makes the
// facts incomplete.
const (
	maxStartupDir   = 1000    // entries of one .bashrc.d
	maxStartupFiles = 200_000 // startup files of all homes
	maxHomeProblems = 100     // what is said about homes that cannot be looked at
	maxHomeSteps    = 100     // directories and links on the way to one home
	maxHomeAbove    = 10      // directories of Home.Above: one is enough to decide
)

// homesCollector looks at maxFiles startup files at most, maxStartupFiles when 0.
type homesCollector struct{ maxFiles int }

func (homesCollector) Name() string          { return "homes" }
func (homesCollector) Version() int          { return 7 }
func (homesCollector) Access() engine.Access { return engine.AccessFilesystem }
func (homesCollector) Type() reflect.Type    { return reflect.TypeFor[Homes]() }

func (c homesCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	var skipped []string
	homes := &Homes{Accounts: []Home{}, Directories: []HomeDirectory{}, GroupsKnown: true, Mounted: true}
	type observed struct {
		home  Home
		gid   int64 // of the directory
		above []*HomeParent
	}
	seen := map[string]observed{} // accounts often share a home (/, /var/empty), by its clean path
	limit := cmp.Or(c.maxFiles, maxStartupFiles)
	l := &homeLooker{fsys: h.FS, max: limit, left: limit, noted: map[string]bool{}, parents: map[string]*HomeParent{}}
	unmounted := map[string]string{} // by home: maybeUnmounted
	var notMounted []string
	var stopped error // the context ended: stop looking at homes
	nis, err := eachEntry(h.FS, "/etc/passwd", 7, func(f []string, _ string) error {
		uid, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return errMalformed
		}
		if stopped != nil || ctx.Err() != nil {
			stopped = ctx.Err()
			return nil
		}
		gid, err := strconv.ParseInt(strings.TrimLeft(f[3], asciiSpace), 10, 64)
		if err != nil {
			gid = -1
		}
		home := Home{User: f[0], UID: uid, LoginShell: !noLoginShells[f[6]], Path: f[5], Writers: []Writer{}, Above: []HomeParent{}, StartupFiles: []HomeFile{}}
		key, up := home.Path, goesUp(home.Path) && (home.LoginShell || interactive(uid, f[6]))
		if path.IsAbs(key) && !up { // what is said of the home of an account of a service with a ".." is what the text of it says
			key = path.Clean(key)
		}
		prev, ok := seen[key]
		if ok {
			prev.home.User, prev.home.UID, prev.home.LoginShell, prev.home.Path = home.User, home.UID, home.LoginShell, home.Path
			home = prev.home
		} else {
			prev.gid, prev.above = l.observe(&home, up)
			prev.home = home
			seen[key] = prev
		}
		home.Above = othersAbove(prev.above, uid)
		dir := HomeDirectory{User: home.User, UID: uid, LoginShell: home.LoginShell, Interactive: interactive(uid, f[6]), GID: gid, Path: home.Path, Exists: home.Exists, ExistsUnsure: home.ExistsUnsure, OwnerGID: prev.gid, Mode: home.Mode}
		if dir.Interactive && path.IsAbs(key) && len(home.StartupFiles) == 0 { // one with a file is mounted
			why, done := unmounted[key]
			if !done {
				why = maybeUnmounted(h, key)
				unmounted[key] = why
			}
			if dir.Unmounted = why != ""; dir.Unmounted && !slices.Contains(notMounted, why) && len(notMounted) < 10 {
				notMounted = append(notMounted, why)
			}
		}
		homes.Accounts = append(homes.Accounts, home)
		homes.Directories = append(homes.Directories, dir)
		return nil
	}, &skipped)
	if err == nil {
		err = stopped
	}
	if err != nil {
		return engine.Facts{}, err
	}
	facts := engine.Facts{Value: homes, Complete: len(skipped) == 0 && !l.unseen, Skipped: slices.Concat(skipped, l.problems, l.unsure), Notes: directoryNote(h.FS, "passwd", "accounts", "directories")}
	if len(l.problems) > 0 {
		facts.Partial = []string{"accounts"}
	}
	if nis.unseen != "" {
		facts.Partial = []string{"accounts", "directories"}
		facts.Skipped = append(facts.Skipped, nis.unseen)
	}
	if len(l.unsure) > 0 {
		homes.GroupsKnown = false
		facts.Unknown = []string{"groups_known"}
	}
	if len(notMounted) > 0 {
		homes.Mounted = false
		facts.Unknown = append(facts.Unknown, "mounted")
		facts.Skipped = append(facts.Skipped, notMounted...)
	}
	return facts, nil
}

// goesUp reports whether a path has a "..": what that leads to is only known on the way, as what is before it can be a link.
func goesUp(name string) bool {
	return slices.Contains(strings.Split(name, "/"), "..")
}

// maybeUnmounted says why what a mounted root has at dir may not be what the host has there: it is an empty directory, or it is not there
// and the nearest directory above it is empty. "" when neither is so, on a running host and for an image, which has all there is.
// /root is always on the file system of /.
func maybeUnmounted(h *hostfs.Host, dir string) string {
	if h.Live || h.Image || dir == "/root" {
		return ""
	}
	for {
		fi, err := h.FS.Stat(dir)
		if hostfs.IsMissing(err) && dir != "/" {
			dir = path.Dir(dir)
			continue
		}
		if err != nil || !fi.IsDir() {
			return "" // that is noted elsewhere
		}
		if entries, _, err := hostfs.ReadDirN(h.FS, dir, 1); err != nil || len(entries) > 0 {
			return ""
		}
		return dir + " is empty in this mounted root: the file system that belongs there may not be mounted"
	}
}

// homeLooker looks at the homes of a host.
type homeLooker struct {
	fsys     hostfs.FS
	max      int  // how many startup files are looked at
	left     int  // how many of them are left
	over     bool // there are more
	problems []string
	noted    map[string]bool
	unseen   bool                   // a home itself is among them
	groups   *groupTable            // read when a group can write something
	unsure   []string               // why who can write something is not known
	parents  map[string]*HomeParent // see parent
}

// problem notes what could not be observed, once.
func (l *homeLooker) problem(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	switch {
	case l.noted[msg] || len(l.problems) > maxHomeProblems:
		return
	case len(l.problems) == maxHomeProblems:
		msg = "more of the homes could not be looked at"
	}
	l.noted[msg] = true
	l.problems = append(l.problems, msg)
}

// writers are the accounts that the group or the ACL of a file lets write it, and whether there may be more.
func (l *homeLooker) writers(file string, fi hostfs.FileInfo) ([]Writer, bool) {
	acl, err := hostfs.ReadACL(l.fsys, file)
	if err != nil {
		l.unsureOf(err.Error())
		return []Writer{}, true
	}
	if acl == nil && fi.Perm()&0o020 == 0 {
		return []Writer{}, false
	}
	writers, unsure := l.accounts().writersOf(fi, acl)
	if unsure != "" {
		l.unsureOf(unsure)
	}
	return writers, unsure != ""
}

// accounts are the accounts of the host and who is in their groups.
func (l *homeLooker) accounts() *groupTable {
	if l.groups == nil {
		l.groups = readGroupTable(l.fsys)
	}
	return l.groups
}

// unsureOf notes why who can write something is not known; a few reasons say enough.
func (l *homeLooker) unsureOf(why string) {
	if len(l.unsure) < 10 && !slices.Contains(l.unsure, why) {
		l.unsure = append(l.unsure, why)
	}
}

// observe fills in what is at the account's home directory, and returns its group and the directories on the way there in which someone
// besides root can replace what comes next. up is true for one that is not looked at for the ".." in its path.
func (l *homeLooker) observe(home *Home, up bool) (gid int64, above []*HomeParent) {
	fsys := l.fsys
	p := path.Clean(home.Path)
	if home.Path == "" || !path.IsAbs(p) {
		return 0, nil // no home directory to look at
	}
	if up {
		l.problem("%s: a home directory with .. in its path is not looked at", home.Path)
		l.unseen, home.ExistsUnsure = true, true
		return 0, nil
	}
	fi, err := fsys.Stat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if target, ok := hostfs.DanglingLink(fsys, p); ok {
			l.problem("%s: symbolic link to %s, which does not exist", p, target)
			l.unseen = true
		}
		return 0, nil
	case err != nil:
		l.problem("%v", err)
		l.unseen, home.ExistsUnsure = true, !hostfs.IsUnreachable(err)
		return 0, nil
	}
	above = l.above(p)
	home.Exists, home.OwnerUID, home.Mode = true, fi.UID, fmt.Sprintf("%04o", fi.Perm())
	home.Writers, home.WritersUnsure = l.writers(p, fi)
	if !fi.IsDir() || l.over {
		return fi.GID, above
	}
	for _, name := range startupFiles {
		l.look(home, path.Join(p, name), func(hostfs.FileInfo) bool { return true })
	}
	// Whoever can write the directory can add a file to it, so it counts too.
	// .bashrc reads the regular files that "*" gives: none that starts with a dot.
	dir := path.Join(p, startupDir)
	if !l.look(home, dir, hostfs.FileInfo.IsDir) {
		return fi.GID, above
	}
	entries, truncated, err := hostfs.ReadDirN(fsys, dir, maxStartupDir)
	if err != nil {
		l.problem("%v", err)
		return fi.GID, above
	}
	if truncated {
		l.problem("%s: more than %d files", dir, maxStartupDir)
	}
	for _, e := range entries {
		if name := e.Name(); name[0] != '.' {
			l.look(home, path.Join(dir, name), hostfs.FileInfo.IsRegular)
		}
	}
	return fi.GID, above
}

// above goes the way to a home, through its symbolic links, and returns the directories in which someone besides root can replace what
// comes next: that is a new home, whatever the mode of the old one.
func (l *homeLooker) above(p string) (above []*HomeParent) {
	at, parts := "/", strings.Split(strings.Trim(p, "/"), "/")
	for steps := 0; len(parts) > 0; steps++ {
		if steps == maxHomeSteps {
			l.problem("%s: more than %d directories and links on the way", p, maxHomeSteps)
			return above
		}
		next := path.Join(at, parts[0]) // ".." is taken from a path without links
		parts = parts[1:]
		if next == at || at != "/" && next == path.Dir(at) {
			at = next
			continue
		}
		fi, err := l.fsys.Lstat(next)
		if err != nil {
			l.problem("%v", err)
			return above
		}
		if d := l.parent(at); d != nil && !slices.Contains(above, d) {
			above = append(above, d)
		}
		if !fi.IsSymlink() {
			at = next
			continue
		}
		if d := l.linkOwner(at, fi.UID); d != nil {
			above = append(above, d)
		}
		target, err := l.fsys.ReadLink(next)
		if err != nil {
			l.problem("%v", err)
			return above
		}
		if path.IsAbs(target) {
			at = "/"
		}
		parts = append(strings.Split(strings.Trim(target, "/"), "/"), parts...)
	}
	return above
}

// parent returns a directory when someone besides root can replace what is in it, nil otherwise. In one that is sticky (/tmp), only its
// owner can, and the owner of what is replaced: that is the next directory on the way, or a link, which above looks at.
func (l *homeLooker) parent(dir string) *HomeParent {
	d, done := l.parents[dir]
	if done {
		return d
	}
	fi, err := l.fsys.Lstat(dir)
	if err != nil {
		l.problem("%v", err)
		return nil
	}
	d = &HomeParent{Path: dir, Mode: fmt.Sprintf("%04o", fi.Perm()), Writers: []Writer{}}
	if fi.UID != 0 {
		d.Writers = append(d.Writers, l.accounts().writer(fi.UID))
	}
	if fi.Perm()&0o1000 == 0 {
		writers, unsure := l.writers(dir, fi)
		for _, w := range writers {
			if w.UID != fi.UID {
				d.Writers = append(d.Writers, w)
			}
		}
		d.Anyone, d.WritersUnsure = fi.Perm()&0o002 != 0, unsure
	}
	if len(d.Writers) == 0 && !d.Anyone && !d.WritersUnsure {
		d = nil
	}
	l.parents[dir] = d
	return d
}

// linkOwner returns a sticky directory when the account that has a link in it can replace it, as it can write the directory; nil otherwise.
func (l *homeLooker) linkOwner(dir string, uid int64) *HomeParent {
	fi, err := l.fsys.Lstat(dir)
	if err != nil || uid == 0 || fi.Perm()&0o1000 == 0 {
		return nil // parent has said what there is to say
	}
	d := &HomeParent{Path: dir, Mode: fmt.Sprintf("%04o", fi.Perm()), Writers: []Writer{}}
	writers, unsure := l.writers(dir, fi)
	// A UID below 0 is one that is not known, or of the end of a list that was cut short.
	if fi.Perm()&0o002 != 0 || slices.ContainsFunc(writers, func(w Writer) bool { return w.UID == uid || w.UID < 0 }) {
		d.Writers = append(d.Writers, l.accounts().writer(uid))
	} else if d.WritersUnsure = unsure; !unsure {
		return nil
	}
	return d
}

// othersAbove are the directories of above in which others than the account can replace something.
func othersAbove(above []*HomeParent, uid int64) []HomeParent {
	out := []HomeParent{}
	for _, d := range above {
		others := *d
		if slices.ContainsFunc(d.Writers, func(w Writer) bool { return w.UID == uid }) {
			others.Writers = slices.DeleteFunc(slices.Clone(d.Writers), func(w Writer) bool { return w.UID == uid })
		}
		if (len(others.Writers) > 0 || d.Anyone || d.WritersUnsure) && len(out) < maxHomeAbove {
			out = append(out, others)
		}
	}
	return out
}

// look adds the startup file to those of the home, if there is one that counts,
// and reports whether it is there. One that cannot be looked at does not hide the others.
func (l *homeLooker) look(home *Home, file string, counts func(hostfs.FileInfo) bool) bool {
	found := HomeFile{Path: file, Writers: []Writer{}}
	f, err := l.fsys.Stat(file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if _, found.Dangling = hostfs.DanglingLink(l.fsys, file); !found.Dangling {
			return false
		}
	case err == nil && !counts(f):
		return false
	case err == nil:
		found.UID, found.Mode = f.UID, fmt.Sprintf("%04o", f.Perm())
	}
	if pointsToNull(l.fsys, file) {
		return false // a blanked file: nothing runs
	}
	if l.left == 0 {
		l.problem("the homes have more than %d startup files; the rest were not looked at", l.max)
		l.over = true
		return false
	}
	l.left--
	if err != nil && !found.Dangling {
		l.problem("%v", err)
		return false
	}
	if !found.Dangling {
		found.Writers, found.WritersUnsure = l.writers(file, f)
	}
	home.StartupFiles = append(home.StartupFiles, found)
	return !found.Dangling
}

// pointsToNull reports whether file is a symbolic link to /dev/null, the way
// to blank a file that others would otherwise create.
func pointsToNull(fsys hostfs.FS, file string) bool {
	li, err := fsys.Lstat(file)
	if err != nil || !li.IsSymlink() {
		return false
	}
	target, err := fsys.ReadLink(file)
	if err != nil {
		return false
	}
	if !path.IsAbs(target) {
		target = path.Join(path.Dir(file), target)
	}
	return path.Clean(target) == "/dev/null"
}
