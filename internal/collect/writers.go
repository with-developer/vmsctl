package collect

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Writer is an account that a group or an ACL lets write a file.
type Writer struct {
	User string `json:"user"`
	// UID is -1 when /etc/passwd does not have the user, and for the "others" that end a list cut short.
	UID int64 `json:"uid"`
}

// maxWriters bounds the writers of one file. One that is not the owner is enough to decide.
const maxWriters = 10

// groupTable knows who is in the groups of a host, from /etc/passwd and /etc/group.
type groupTable struct {
	users   map[string]int64   // UID by name: the first line of a name counts
	names   map[int64]string   // name by UID
	primary map[int64][]string // the accounts of a primary group
	members map[int64][]string // those that the lines of a group name
	private map[int64]bool     // the primary group of an account that has its name (USERGROUPS_ENAB)
	unread  string             // why the lines of /etc/group are not known
	other   string             // where groups come from besides the files, "" for nowhere
	known   map[int64][]Writer // by group: what writers found
}

// idleAccounts are stock accounts of Red Hat and Alpine that nothing runs as, with the group (root, users) that they have been in for
// decades.
var idleAccounts = map[string]int64{"sync": 0, "shutdown": 0, "halt": 0, "operator": 0, "games": 100, "guest": 100}

func readGroupTable(fsys hostfs.FS) *groupTable {
	t := &groupTable{
		users: map[string]int64{}, names: map[int64]string{}, primary: map[int64][]string{}, members: map[int64][]string{},
		private: map[int64]bool{}, known: map[int64][]Writer{},
	}
	var ignored []string // lines that glibc passes over too, unless they are the "+" of NIS
	gids := map[string]int64{}
	logins := map[string]bool{}
	idle := func(name string, gid int64) bool {
		stock, ok := idleAccounts[name]
		return ok && stock == gid && !logins[name]
	}
	nis := false // a "+" line, which can also have IDs
	if err := eachRecord(fsys, "/etc/passwd", 7, func(f []string, _ string) error {
		if f[0][0] == '+' || f[0][0] == '-' {
			nis = true
			return nil
		}
		uid, err1 := strconv.ParseInt(f[2], 10, 64)
		gid, err2 := strconv.ParseInt(f[3], 10, 64)
		if err1 != nil || err2 != nil {
			return errMalformed
		}
		if _, ok := t.users[f[0]]; !ok {
			t.users[f[0]], gids[f[0]], logins[f[0]] = uid, gid, !noLoginShells[f[6]]
		}
		if _, ok := t.names[uid]; !ok {
			t.names[uid] = f[0]
		}
		if !idle(f[0], gid) {
			t.primary[gid] = append(t.primary[gid], f[0])
		}
		return nil
	}, &ignored); err != nil {
		t.unread = err.Error()
	}
	err := eachRecord(fsys, "/etc/group", 4, func(f []string, _ string) error {
		if f[0][0] == '+' || f[0][0] == '-' {
			nis = true
			return nil
		}
		gid, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return errMalformed
		}
		for m := range strings.SplitSeq(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" && !idle(m, gid) {
				t.members[gid] = append(t.members[gid], m)
			}
		}
		if primary, ok := gids[f[0]]; ok && primary == gid {
			t.private[gid] = true
		}
		return nil
	}, &ignored)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.unread = cmp.Or(t.unread, err.Error())
	}
	t.other = otherAccountSource(fsys, nis || len(ignored) > 0)
	return t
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
	var gids []int64
	if acl.OwningGroup {
		gids = append(gids, fi.GID)
	}
	for _, gid := range slices.Sorted(maps.Keys(acl.Groups)) {
		if acl.Groups[gid] {
			gids = append(gids, gid)
		}
	}
	writers = t.list(gids, acl.Users)
	for _, gid := range gids {
		unsure = cmp.Or(unsure, t.unsure(gid, writers))
	}
	return writers, unsure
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
		if users[uid] && !add(cmp.Or(t.names[uid], fmt.Sprintf("uid %d", uid)), uid) {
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

// unsure says why a group may have others than those that were found: the file could not be read, or a directory (SSSD, LDAP, NIS) can
// put accounts in it. That does not matter with two of them, as one is not the owner. A private group is taken for private,
// as the rules say: otherwise every file made with the umask 0002 on a host with a directory would be in doubt.
func (t *groupTable) unsure(gid int64, found []Writer) string {
	switch {
	case len(found) > 1:
		return ""
	case t.unread != "":
		return t.unread
	case t.private[gid] || t.other == "":
		return ""
	}
	return fmt.Sprintf("who is in the group with the GID %d is not known: %s", gid, t.other)
}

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

// otherAccountSource names where /etc/nsswitch.conf has accounts or their groups from besides the files, "" for nowhere. nis is
// whether they may have a "+" line, which compat reads as "and those of NIS".
func otherAccountSource(fsys hostfs.FS, nis bool) string {
	name := "/etc/nsswitch.conf"
	data, err := fsys.ReadFile(name)
	if hostfs.IsMissing(err) {
		name = "/usr/etc/nsswitch.conf" // openSUSE
		data, err = fsys.ReadFile(name)
	}
	switch {
	case hostfs.IsMissing(err):
		return ""
	case err != nil:
		return err.Error()
	}
	for line := range strings.Lines(string(data)) {
		line, _, _ = strings.Cut(line, "#")
		database, services, _ := strings.Cut(line, ":")
		switch trimASCII(database) {
		case "passwd", "group", "initgroups":
		default:
			continue
		}
		services = strings.NewReplacer("[", " [", "]", "] ").Replace(services)
		action := false // inside [NOTFOUND=return]
		for _, s := range fieldsASCII(services) {
			action = action || s[0] == '['
			switch {
			case action:
				action = !strings.HasSuffix(s, "]")
			case s == "compat" && nis:
				return name + " names compat, which adds the accounts of NIS at a \"+\" line"
			case localSource(fsys, s):
			default:
				return name + " names " + s + " for accounts too"
			}
		}
	}
	return ""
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
