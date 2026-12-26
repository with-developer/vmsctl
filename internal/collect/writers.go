package collect

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Writer is an account that a group or an ACL lets write a file.
type Writer struct {
	User string `json:"user"`
	// UID is -1 when /etc/passwd does not have the user (a name that is only in /etc/gshadow is not told), and for the "others" that end a list cut short.
	UID int64 `json:"uid"`
}

// maxWriters bounds the writers of one file. One that is not the owner is enough to decide.
const maxWriters = 10

// groupTable knows who can be in the groups of a host, from /etc/passwd, /etc/group and /etc/gshadow.
type groupTable struct {
	users    map[string]int64   // UID by name: the first line of a name counts
	names    map[int64]string   // name by UID
	primary  map[int64][]string // the accounts of a primary group
	members  map[int64][]string // those that the lines of a group name, in /etc/gshadow too
	private  map[int64]bool     // the primary group of an account that has its name (USERGROUPS_ENAB)
	password map[int64]bool     // newgrp lets in whoever knows the password of the group
	unread   string             // why the lines of these files are not known
	other    string             // where groups come from besides the files, "" for nowhere
	onlySSSD bool               // that is SSSD: it has no group with the GID 0, and no account in one
	known    map[int64][]Writer // by group: what writers found
}

// idleAccounts are stock accounts of Red Hat and Alpine that nothing runs as, with the group (root, users) that they have been in for
// decades.
var idleAccounts = map[string]int64{"sync": 0, "shutdown": 0, "halt": 0, "operator": 0, "games": 100, "guest": 100}

// unknownMember stands for a name of /etc/gshadow that is no account of /etc/passwd: what it says is not repeated.
const unknownMember = "a name of /etc/gshadow that /etc/passwd does not have"

func readGroupTable(fsys hostfs.FS) *groupTable {
	t := &groupTable{
		users: map[string]int64{}, names: map[int64]string{}, primary: map[int64][]string{}, members: map[int64][]string{},
		private: map[int64]bool{}, password: map[int64]bool{}, known: map[int64][]Writer{},
	}
	gids := map[string]int64{}
	logins := map[string]bool{}
	member := func(name string, gid int64) {
		if stock, ok := idleAccounts[name]; !ok || stock != gid || logins[name] {
			t.members[gid] = append(t.members[gid], name)
		}
	}
	nis := false // a "+" line, which can also have IDs
	musl := sync.OnceValue(func() bool { return isMusl(fsys) })
	t.readLines(fsys, "/etc/passwd", func(f []string) bool {
		switch {
		case f[0] != "" && f[0][0] == '#':
			return true
		case f[0] != "" && (f[0][0] == '+' || f[0][0] == '-') && !musl():
			nis = nis || f[0][0] == '+'
			return true
		}
		uid, ok1 := idField(f[2])
		gid, ok2 := idField(f[3])
		if !ok1 || !ok2 {
			return false
		}
		if _, ok := t.users[f[0]]; !ok {
			t.users[f[0]], gids[f[0]], logins[f[0]] = uid, gid, !noLoginShells[f[6]]
		}
		if _, ok := t.names[uid]; !ok {
			t.names[uid] = f[0]
		}
		if stock, ok := idleAccounts[f[0]]; !ok || stock != gid || logins[f[0]] {
			t.primary[gid] = append(t.primary[gid], f[0])
		}
		return true
	})
	named := map[string][]int64{}
	// The groups of a login come from every line with a GID, whatever its name is: initgroups of glibc also reads one behind a "#"
	// and one that is for NIS. compat, which openSUSE has, passes over them.
	passesOver := sync.OnceValue(func() bool { return !musl() && compatGroups(fsys) })
	t.readLines(fsys, "/etc/group", func(f []string) bool {
		special := f[0] != "" && strings.ContainsAny(f[0][:1], "#+-")
		if special && f[0][0] != '#' {
			nis = nis || f[0][0] == '+' && !musl()
			f[2] = cmp.Or(f[2], "0")
		}
		if special && passesOver() {
			return true
		}
		gid, ok := idField(f[2])
		if !ok {
			return special
		}
		for m := range strings.SplitSeq(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				member(m, gid)
			}
		}
		if passwdField(f[1]) == "hash" && !strings.ContainsAny(f[1][:1], "!*") {
			t.password[gid] = true
		}
		if primary, ok := gids[f[0]]; ok && primary == gid {
			t.private[gid] = true
		}
		named[f[0]] = append(named[f[0]], gid)
		return true
	})
	shadow, err := hostfs.ReadGroupShadow(fsys, func(name string) bool { return named[name] != nil }, func(name string) bool {
		_, ok := t.users[name]
		return ok
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.unread = cmp.Or(t.unread, err.Error())
	}
	for _, g := range shadow {
		for _, gid := range named[g.Name] {
			for _, name := range g.Accounts {
				member(name, gid)
			}
			if g.Unnamed {
				member(unknownMember, gid)
			}
			t.password[gid] = t.password[gid] || g.Password
		}
	}
	t.other, t.onlySSSD = otherAccountSource(fsys, nis, "passwd", "group", "initgroups")
	return t
}

// readLines calls fn for each line of /etc/passwd or /etc/group that has something, with its fields. When fn does not understand one,
// who is in the groups is not known.
func (t *groupTable) readLines(fsys hostfs.FS, file string, fn func(fields []string) bool) {
	data, err := fsys.ReadFile(file)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			t.unread = cmp.Or(t.unread, err.Error())
		}
		return
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		line, _, _ = strings.Cut(strings.TrimSuffix(line, "\n"), "\x00") // where the text ends for glibc
		if line = strings.TrimLeft(line, asciiSpace); line == "" {
			continue
		}
		f := strings.Split(line, ":")
		for len(f) < 7 {
			f = append(f, "")
		}
		if !fn(f) {
			t.unread = cmp.Or(t.unread, fmt.Sprintf("%s:%d: malformed entry", file, n))
		}
	}
}

// idField reads a UID or GID as glibc does, with strtoul: after blanks, with a sign, and never above that of 32 bits.
func idField(s string) (int64, bool) {
	s = strings.TrimLeft(s, asciiSpace)
	digits, negative := strings.CutPrefix(s, "-")
	if !negative {
		digits = strings.TrimPrefix(s, "+")
	}
	id, err := strconv.ParseUint(digits, 10, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0, false
	}
	if negative && err == nil {
		id = -id
	}
	return int64(min(id, math.MaxUint32)), true
}

// writersOf lists who can write a file besides root and what the bits of its owner and of others allow: the accounts of the group
// that can, and those that the ACL names. unsure says why there may be more, when that is not known.
func (t *groupTable) writersOf(fi hostfs.FileInfo, acl *hostfs.ACL) (writers []Writer, unsure string) {
	if acl == nil {
		if fi.Perm()&0o020 == 0 {
			return []Writer{}, ""
		}
		w, ok := t.known[fi.GID]
		if !ok {
			w = t.list([]int64{fi.GID}, nil)
			t.known[fi.GID] = w
		}
		return w, t.unsure(fi.GID, w)
	}
	gids := writingGroups(fi, acl)
	writers = t.list(gids, acl.Users)
	for _, gid := range gids {
		unsure = cmp.Or(unsure, t.unsure(gid, writers))
	}
	return writers, unsure
}

// writingGroups are the groups that can write a file.
func writingGroups(fi hostfs.FileInfo, acl *hostfs.ACL) (gids []int64) {
	if acl == nil {
		acl = &hostfs.ACL{OwningGroup: fi.Perm()&0o020 != 0}
	}
	if acl.OwningGroup {
		gids = append(gids, fi.GID)
	}
	for _, gid := range slices.Sorted(maps.Keys(acl.Groups)) {
		if acl.Groups[gid] {
			gids = append(gids, gid)
		}
	}
	return gids
}

// OtherWriters implements engine.WriterFinder. It is about files of the system: the group root is not taken for private where a
// directory can put accounts in it, as a group is for the files of a user (see unsure). Any other group counts as a writer, also
// without members: a service can have it (SupplementaryGroups=), and so can a program with the set-group-ID bit.
func (homesCollector) OtherWriters(fsys hostfs.FS) func(string, hostfs.FileInfo) ([]string, string) {
	var mu sync.Mutex
	var t *groupTable
	return func(file string, fi hostfs.FileInfo) ([]string, string) {
		acl, err := hostfs.ReadACL(fsys, file)
		if err != nil {
			return nil, err.Error()
		}
		mu.Lock()
		defer mu.Unlock()
		if t == nil {
			t = readGroupTable(fsys)
		}
		writers, unsure := t.writersOf(fi, acl)
		var others []string
		for _, w := range writers {
			if w.UID != fi.UID {
				others = append(others, w.User)
			}
		}
		for _, gid := range writingGroups(fi, acl) {
			switch {
			case gid != 0 && len(others) == 0:
				others = append(others, fmt.Sprintf("the group with the GID %d", gid))
			case t.elsewhere(gid):
				unsure = cmp.Or(unsure, t.unsureElsewhere(gid))
			}
		}
		if len(others) > 0 {
			return others, ""
		}
		return nil, unsure
	}
}

// writer is the account with a UID.
func (t *groupTable) writer(uid int64) Writer {
	return Writer{User: cmp.Or(t.names[uid], fmt.Sprintf("uid %d", uid)), UID: uid}
}

// list has the users that can write and the accounts of the groups, once for each UID, without root and the users that an entry of
// the ACL keeps from writing.
func (t *groupTable) list(gids []int64, users map[int64]bool) []Writer {
	out := []Writer{}
	seen := map[Writer]bool{}
	add := func(name string, uid int64) bool {
		key := Writer{UID: uid}
		if uid < 0 {
			key.User = name
		}
		if uid == 0 || seen[key] {
			return true
		}
		seen[key] = true
		if len(out) == maxWriters {
			out = append(out, Writer{User: "others", UID: -1})
			return false
		}
		out = append(out, Writer{User: name, UID: uid})
		return true
	}
	for _, uid := range slices.Sorted(maps.Keys(users)) {
		if users[uid] && !add(t.writer(uid).User, uid) {
			return out
		}
	}
	for _, gid := range gids {
		for _, names := range [][]string{t.members[gid], t.primary[gid]} {
			for _, name := range names {
				uid, ok := t.users[name]
				if !ok {
					uid = -1
				}
				if write, named := users[uid]; named && !write {
					continue
				}
				if !add(name, uid) {
					return out
				}
			}
		}
	}
	return out
}

// unsure says why a group may have others than those that were found: a file could not be read, the group has a password, or a
// directory (SSSD, LDAP, NIS) can put accounts in it. That does not matter with two of them, as one is not the owner. A private group is taken for private,
// as the rules say: otherwise every file made with the umask 0002 on a host with a directory would be in doubt.
func (t *groupTable) unsure(gid int64, found []Writer) string {
	switch {
	case len(found) > 1:
		return ""
	case t.unread != "":
		return t.unread
	case t.password[gid]:
		return fmt.Sprintf("who can enter the group with the GID %d is not known: it has a password (newgrp)", gid)
	case t.private[gid] || t.other == "":
		return ""
	}
	return t.unsureElsewhere(gid)
}

func (t *groupTable) unsureElsewhere(gid int64) string {
	return fmt.Sprintf("who is in the group with the GID %d is not known: %s", gid, t.other)
}

// elsewhere reports whether something else than the files can put accounts in a group. SSSD has none for the group root.
func (t *groupTable) elsewhere(gid int64) bool { return t.other != "" && (gid != 0 || !t.onlySSSD) }

// localSource reports whether a service of /etc/nsswitch.conf has no accounts besides those of /etc/passwd and /etc/group. Those that
// systemd makes itself (DynamicUser) are in no group of others.
func localSource(fsys hostfs.FS, service string) bool {
	switch service {
	case "files", "compat":
		return true
	case "sss":
		return !sssdConfigured(fsys)
	case "systemd":
		return !userdbConfigured(fsys)
	}
	return false
}

// readNsswitch reads the nsswitch.conf of the host.
func readNsswitch(fsys hostfs.FS) (name string, data []byte, err error) {
	name = "/etc/nsswitch.conf"
	data, err = fsys.ReadFile(name)
	if hostfs.IsMissing(err) {
		name = "/usr/etc/nsswitch.conf" // openSUSE
		data, err = fsys.ReadFile(name)
	}
	return name, data, err
}

// isMusl reports whether the programs of the host use musl, which reads neither nsswitch.conf nor lines for NIS: "+" and "-" are part of a
// name there. A package has the loader of musl on hosts with glibc (Debian) and that of glibc on Alpine (gcompat), so what /bin/sh
// asks for decides where the loader of musl is there.
func isMusl(fsys hostfs.FS) bool {
	if loaders, _, err := hostfs.Glob(fsys, "/lib/ld-musl-*.so.1"); err != nil || len(loaders) == 0 {
		return false
	}
	shell, err := fsys.ReadFile("/bin/sh")
	if err != nil || bytes.Contains(shell, []byte("/lib/ld-musl-")) {
		return true
	}
	return !bytes.Contains(shell, []byte("/ld-linux")) && !bytes.Contains(shell, []byte("/ld64.so."))
}

// nsswitchLines goes over the lines of nsswitch.conf: a database (passwd) and its services, without the actions ([NOTFOUND=return]).
func nsswitchLines(data []byte) iter.Seq2[string, []string] {
	brackets := strings.NewReplacer("[", " [", "]", "] ")
	return func(yield func(string, []string) bool) {
		for line := range strings.Lines(string(data)) {
			line, _, _ = strings.Cut(line, "#")
			database, rest, _ := strings.Cut(line, ":")
			var services []string
			action := false // inside an action
			for _, s := range fieldsASCII(brackets.Replace(rest)) {
				if action = action || s[0] == '['; action {
					action = !strings.HasSuffix(s, "]")
					continue
				}
				services = append(services, s)
			}
			if !yield(trimASCII(database), services) {
				return
			}
		}
	}
}

// directoryServices are the services of nsswitch.conf that ask a directory.
var directoryServices = []string{"sss", "ldap", "winbind", "nis", "nisplus", "hesiod"}

// otherDirectories are those of a cloud (Google's OS Login) and of single products: One Identity, Centrify, PowerBroker, Ubuntu's authd,
// Himmelblau, Kanidm, and the local copy of a directory that nsscache makes.
var otherDirectories = []string{"oslogin", "vas4", "centrifydc", "lsass", "authd", "himmelblau", "kanidm", "cache"}

// directoryNote is the note for fields that have what the local files say of a database (passwd, group, shadow), when nsswitch.conf also
// names a directory for it, which is not asked. Red Hat names sss in the stock file, so SSSD counts only where its configuration is seen.
func directoryNote(fsys hostfs.FS, database string, fields ...string) []engine.Note {
	name, data, err := readNsswitch(fsys)
	if err != nil || isMusl(fsys) {
		return nil
	}
	what := map[string]string{"passwd": "accounts", "group": "groups", "shadow": "passwords"}[database]
	var named []string
	for db, services := range nsswitchLines(data) {
		if db != database && (database != "group" || db != "initgroups") { // initgroups has the groups of a login
			continue
		}
		for _, s := range services {
			if (slices.Contains(directoryServices, s) || slices.Contains(otherDirectories, s)) && !slices.Contains(named, s) && (s != "sss" || sssdSeen(fsys)) {
				named = append(named, s)
			}
		}
	}
	if len(named) == 0 {
		return nil
	}
	return []engine.Note{{Fields: fields, Key: name, Text: fmt.Sprintf("%s names %s for %s too: only the %s of the local files were looked at", name, strings.Join(named, " and "), what, what)}}
}

// sssdSeen reports whether there is a configuration of SSSD; false also when that is not known (its directory is for root only).
func sssdSeen(fsys hostfs.FS) bool {
	if _, err := fsys.Lstat("/etc/sssd/sssd.conf"); err == nil {
		return true
	}
	entries, _, err := hostfs.ReadDirN(fsys, "/etc/sssd/conf.d", 1000)
	return err == nil && slices.ContainsFunc(entries, func(e hostfs.FileInfo) bool { return strings.HasSuffix(e.Name(), ".conf") })
}

// otherAccountSource names where /etc/nsswitch.conf has what is in these databases (passwd, group, ...) from besides the files, "" for
// nowhere. nis is whether they have a "+" line, which compat reads as "and those of NIS", as do old versions of glibc without a line for the database.
// onlySSSD is true when SSSD is all there is.
func otherAccountSource(fsys hostfs.FS, nis bool, databases ...string) (other string, onlySSSD bool) {
	name, data, err := readNsswitch(fsys)
	if err != nil && !hostfs.IsMissing(err) {
		return err.Error(), false
	}
	named := map[string]bool{}
	for database, services := range nsswitchLines(data) {
		if !slices.Contains(databases, database) {
			continue
		}
		named[database] = true
		for _, s := range services {
			switch {
			case s == "compat" && nis:
				return name + " names compat, which adds the accounts of NIS at a \"+\" line", false
			case localSource(fsys, s):
			default:
				other = name + " names " + s + " for accounts too"
				if s != "sss" {
					return other, false
				}
			}
		}
	}
	for _, database := range databases {
		if nis && !named[database] && (database == "passwd" || database == "group") {
			return "/etc/nsswitch.conf has no line for " + database + ", and old versions of glibc then add the accounts of NIS at a \"+\" line", false
		}
	}
	return other, other != ""
}

// compatGroups reports whether nsswitch.conf has the groups of /etc/group read by compat alone, also those of a login (initgroups).
func compatGroups(fsys hostfs.FS) bool {
	_, data, err := readNsswitch(fsys)
	if err != nil {
		return false
	}
	compat := false
	for database, services := range nsswitchLines(data) {
		if database != "group" && database != "initgroups" {
			continue
		}
		if slices.Contains(services, "files") || !slices.Contains(services, "compat") {
			return false
		}
		compat = compat || database == "group"
	}
	return compat
}

// sssdConfigured reports whether SSSD has a domain to ask. Red Hat has sss in the stock nsswitch.conf, also where it is not set up:
// then it has the accounts of the files, or does not run.
func sssdConfigured(fsys hostfs.FS) bool {
	if _, err := fsys.Lstat("/etc/sssd/sssd.conf"); !hostfs.IsMissing(err) {
		return true
	}
	return hasFiles(fsys, "/etc/sssd/conf.d", ".conf")
}

// userdbConfigured reports whether systemd has accounts or memberships of its own (userdbd, homed).
func userdbConfigured(fsys hostfs.FS) bool {
	for _, dir := range []string{"/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/lib/userdb"} {
		if hasFiles(fsys, dir, ".user", ".group", ".membership") {
			return true
		}
	}
	return hasFiles(fsys, "/var/lib/systemd/home", ".identity")
}

// hasFiles reports whether a directory has files with one of the endings, or cannot be read.
func hasFiles(fsys hostfs.FS, dir string, endings ...string) bool {
	entries, truncated, err := hostfs.ReadDirN(fsys, dir, 1000)
	if err != nil {
		return !hostfs.IsMissing(err)
	}
	return truncated || slices.ContainsFunc(entries, func(e hostfs.FileInfo) bool {
		return slices.ContainsFunc(endings, func(ending string) bool { return strings.HasSuffix(e.Name(), ending) })
	})
}
