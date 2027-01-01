// Package collect holds vmsctl's fact collectors (ADR 0006 §2). Every
// collector reads the host only through internal/hostfs.
package collect

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// All returns every collector, for engine.New.
func All() []engine.Collector {
	return []engine.Collector{accountsCollector{}, shadowCollector{}, loginDefsCollector{}, useraddCollector{}, libuserCollector{}, faillockCollector{}, pamFilesCollector{}, umaskFilesCollector{}, sysctlCollector{}, bootCollector{}, modulesCollector{}, cryptoPolicyCollector{}, desktopCollector{}, systemdConfCollector{}, limitsCollector{}, sudoCollector{}, sshdCollector{}, otherSSHCollector{}, aideCollector{}, sssdCollector{}, openscCollector{}, snmpCollector{}, firewallCollector{}, macCollector{}, auditCollector{}, auditdCollector{}, updatesCollector{}, postfixCollector{}, bindCollector{}, nfsCollector{}, ftpCollector{}, sambaCollector{}, bannerCollector{}, rsyslogCollector{}, rsyslogRoutingCollector{}, chronyCollector{}, dnfCollector{}, networkManagerCollector{}, resolverCollector{}, mailAliasesCollector{}, recoveryModesCollector{}, pamCollector{}, shellEnvCollector{}, packagesCollector{}, servicesCollector{}, socketsCollector{}, filesystemCollector{}, systemFilesCollector{}, mountsCollector{}, homesCollector{}, userFilesCollector{}, rhostsCollector{}}
}

// Accounts are the `accounts` facts: /etc/passwd and /etc/group.
type Accounts struct {
	Users []User `json:"users"`
	// Groups have the members that a line for NIS ("+wheel:x:10:bob") puts in the group of its GID too. Only when no group has the GID
	// is the line there itself.
	Groups []Group `json:"groups"`
	// DuplicateUIDs are the UIDs shared by more than one account, so a check
	// does not compare every account with every other (it would run out of
	// its evaluation budget on a host with thousands of accounts).
	DuplicateUIDs []SharedUID `json:"duplicate_uids"`
	// EmptyGroups are the groups with no members that are no account's
	// primary group (computed here for the same reason as DuplicateUIDs).
	EmptyGroups []Group `json:"empty_groups"`
	// PasswordFields are the password fields of the lines of /etc/passwd: those of Users, and those of the lines for NIS
	// ("+user:...") that have a hash. A line for NIS is no user: the accounts that it takes in from a directory are not looked at,
	// and users, duplicate_uids, groups and empty_groups are then not all there is.
	PasswordFields []PasswordField `json:"password_fields"`
}

// PasswordField is the password field of one /etc/passwd line.
type PasswordField struct {
	Name     string `json:"name"`
	Password string `json:"password"` // as that of a user
	Source   string `json:"source"`
}

// SharedUID is a UID that more than one account has.
type SharedUID struct {
	UID   int64    `json:"uid"`
	Users []string `json:"users"` // in /etc/passwd order
	// Sources are the /etc/passwd lines of Users, in the same order.
	Sources []string `json:"sources"`
}

// User is one /etc/passwd entry.
type User struct {
	Name  string `json:"name"`
	UID   int64  `json:"uid"`
	GID   int64  `json:"gid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
	// LoginShell is false for nologin, false and similar shells. An empty
	// shell field means /bin/sh, so it is a login shell.
	LoginShell bool `json:"login_shell"`
	// Password describes the password field of /etc/passwd itself:
	// "shadowed" ("x"), "empty", "locked" ("*" or "!") or "hash" (a hash
	// stored in the world-readable /etc/passwd). The value is never exposed.
	Password string `json:"password"`
	Source   string `json:"source"`
	// SharingUID are the names of the accounts with this UID, that of this one too, when it is not the only one.
	SharingUID []string `json:"sharing_uid"`
	// Interactive is true for an account that a person may use, as the STIG for RHEL 9 tells them: one with a login shell, and one with a
	// UID of 1000 or more unless its shell is nologin (/bin/false counts).
	Interactive bool `json:"interactive"`
	// NoPrimaryGroup is true when no line of /etc/group has the GID of the account. A line for NIS is none. When /etc/group has a line that
	// cannot be read, it is false, and the facts are not complete.
	NoPrimaryGroup bool `json:"no_primary_group"`
}

// Group is one /etc/group entry.
type Group struct {
	Name    string   `json:"name"`
	GID     int64    `json:"gid"`
	Members []string `json:"members"`
	Source  string   `json:"source"`
	// SharingGID are the names of the groups with this GID, that of this one too, when it is not the only one. A line for NIS is no group.
	SharingGID []string `json:"sharing_gid"`
}

// noLoginShells cannot be used to log in interactively.
var noLoginShells = map[string]bool{
	"/sbin/nologin": true, "/usr/sbin/nologin": true, "/bin/false": true, "/usr/bin/false": true,
	"/sbin/shutdown": true, "/sbin/halt": true, "/bin/sync": true, "/usr/bin/sync": true,
}

// firstPersonUID is the lowest UID that useradd gives to an account that is not one of the system (UID_MIN of login.defs as installed). The
// STIG for RHEL 9 has the number in its commands, whatever login.defs says.
const (
	firstPersonUID = 1000
	overflowUID    = 65534 // nobody
)

// interactive is User.Interactive.
func interactive(uid int64, shell string) bool {
	return !noLoginShells[shell] || uid >= firstPersonUID && !strings.Contains(shell, "nologin")
}

type accountsCollector struct{}

func (accountsCollector) Name() string          { return "accounts" }
func (accountsCollector) Version() int          { return 4 }
func (accountsCollector) Access() engine.Access { return engine.AccessFilesystem }
func (accountsCollector) Type() reflect.Type    { return reflect.TypeFor[Accounts]() }

func (accountsCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	var skipped []string
	a := &Accounts{Users: []User{}, Groups: []Group{}, DuplicateUIDs: []SharedUID{}, EmptyGroups: []Group{}, PasswordFields: []PasswordField{}}
	passwd, err := eachEntry(h.FS, "/etc/passwd", 7, func(f []string, src string) error {
		uid, err1 := strconv.ParseInt(f[2], 10, 64)
		gid, err2 := strconv.ParseInt(f[3], 10, 64)
		if err1 != nil || err2 != nil {
			return errMalformed
		}
		a.Users = append(a.Users, User{
			Name: f[0], UID: uid, GID: gid, Home: f[5], Shell: f[6],
			LoginShell: !noLoginShells[f[6]], Password: passwdField(f[1]), Source: src, SharingUID: []string{},
			Interactive: interactive(uid, f[6]),
		})
		a.PasswordFields = append(a.PasswordFields, PasswordField{Name: f[0], Password: passwdField(f[1]), Source: src})
		return nil
	}, &skipped)
	if err != nil {
		return engine.Facts{}, err
	}
	for _, l := range passwd.lines {
		// Any user can read it, whether the account is taken in or not. An empty field takes the password of the directory.
		if passwdField(l.fields[1]) == "hash" {
			a.PasswordFields = append(a.PasswordFields, PasswordField{Name: l.fields[0], Password: "hash", Source: l.source})
		}
	}
	readable := len(skipped)
	group, err := eachEntry(h.FS, "/etc/group", 4, func(f []string, src string) error {
		gid, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return errMalformed
		}
		a.Groups = append(a.Groups, Group{Name: f[0], GID: gid, Members: groupMembers(f[3]), Source: src, SharingGID: []string{}})
		return nil
	}, &skipped)
	if err != nil {
		return engine.Facts{}, err
	}
	a.DuplicateUIDs = sharedUIDs(a.Users)
	shareGIDs(a.Groups)
	if len(skipped) == readable {
		findPrimaryGroups(a.Users, a.Groups)
	}
	a.Groups = withNISMembers(a.Groups, group.lines)
	a.EmptyGroups = emptyGroups(a.Users, a.Groups)
	out := engine.Facts{Value: a, Complete: len(skipped) == 0, Skipped: skipped, Notes: slices.Concat(
		directoryNote(h.FS, "group", "groups", "empty_groups"), directoryNote(h.FS, "passwd", "users", "duplicate_uids", "empty_groups"))}
	if passwd.unseen != "" {
		out.Partial = append(out.Partial, "users", "duplicate_uids", "empty_groups")
	}
	if group.unseen != "" {
		out.Partial = append(out.Partial, "groups")
		if passwd.unseen == "" {
			out.Partial = append(out.Partial, "empty_groups")
		}
	}
	for _, l := range []nisLines{passwd, group} {
		if note := l.note(); note != "" {
			out.Skipped = append(out.Skipped, note)
		}
	}
	return out, nil
}

// withNISMembers adds the members of the lines for NIS to the groups. Without compat, a login puts them in the group of the GID, that of
// root when the line has none (see readGroupTable). The line is no group, unless no other has its GID.
func withNISMembers(groups []Group, lines []nisLine) []Group {
	type member struct {
		gid  int64
		name string
	}
	at := map[int64]int{} // the first group of a GID
	known := map[member]bool{}
	if len(lines) > 0 {
		for i, g := range groups {
			if _, ok := at[g.GID]; !ok {
				at[g.GID] = i
			}
			for _, m := range g.Members {
				known[member{g.GID, m}] = true
			}
		}
	}
	for _, l := range lines {
		gid, err := strconv.ParseInt(cmp.Or(l.fields[2], "0"), 10, 64)
		if err != nil {
			continue
		}
		for _, m := range groupMembers(l.fields[3]) {
			if known[member{gid, m}] {
				continue
			}
			known[member{gid, m}] = true
			i, ok := at[gid]
			if !ok {
				i = len(groups)
				at[gid] = i
				groups = append(groups, Group{Name: l.fields[0], GID: gid, Members: []string{}, Source: l.source, SharingGID: []string{}})
			}
			groups[i].Members = append(groups[i].Members, m)
		}
	}
	return groups
}

// groupMembers are the names in the last field of an /etc/group line.
func groupMembers(field string) []string {
	members := []string{}
	for _, m := range strings.Split(field, ",") {
		if m = strings.TrimSpace(m); m != "" {
			members = append(members, m)
		}
	}
	return members
}

// emptyGroups lists the groups without members that no account has as its
// primary group, in /etc/group order.
func emptyGroups(users []User, groups []Group) []Group {
	primary := map[int64]bool{}
	for _, u := range users {
		primary[u.GID] = true
	}
	out := []Group{}
	for _, g := range groups {
		if len(g.Members) == 0 && !primary[g.GID] {
			out = append(out, g)
		}
	}
	return out
}

// sharedUIDs groups the accounts that share a UID, in order of UID, and tells each of them.
func sharedUIDs(users []User) []SharedUID {
	byUID := map[int64][]*User{}
	for i := range users {
		byUID[users[i].UID] = append(byUID[users[i].UID], &users[i])
	}
	out := []SharedUID{}
	for _, uid := range slices.Sorted(maps.Keys(byUID)) {
		group := byUID[uid]
		if len(group) < 2 {
			continue
		}
		s := SharedUID{UID: uid}
		for _, u := range group {
			s.Users = append(s.Users, u.Name)
			s.Sources = append(s.Sources, u.Source)
		}
		for _, u := range group {
			u.SharingUID = s.Users // one list for all: an image can have any number of them
		}
		out = append(out, s)
	}
	return out
}

// shareGIDs tells each of the groups that share a GID the names of all of them.
func shareGIDs(groups []Group) {
	names := map[int64][]string{}
	for _, g := range groups {
		names[g.GID] = append(names[g.GID], g.Name)
	}
	for i := range groups {
		if shared := names[groups[i].GID]; len(shared) > 1 {
			groups[i].SharingGID = shared // one list for all, as for the UIDs
		}
	}
}

// findPrimaryGroups looks for the primary group of each account.
func findPrimaryGroups(users []User, groups []Group) {
	known := map[int64]bool{}
	for _, g := range groups {
		known[g.GID] = g.GID <= math.MaxUint32 // the C library takes no larger one
	}
	for i := range users {
		users[i].NoPrimaryGroup = !known[users[i].GID]
	}
}

// passwdField classifies the password field of /etc/passwd. A hash behind
// a lock marker ("!$6$...") is still a hash anyone can read; short markers
// such as "*", "!!", "NP" or "LK" are not hashes, nor is a note behind a lock
// marker ("!DISABLED-20261225").
func passwdField(s string) string {
	switch s {
	case "x":
		return "shadowed"
	case "":
		return "empty"
	}
	rest := strings.TrimLeft(s, "!*")
	if marked := rest != s; (strings.HasPrefix(rest, "$") && len(rest) > 3 || len(rest) >= 13) && (!marked || hostfs.MayHoldHash(rest)) {
		return "hash"
	}
	return "locked"
}

var errMalformed = errors.New("malformed entry")

// eachRecord calls fn for every colon-separated record of path, padded with
// empty fields to n, as glibc accepts records without their trailing fields.
// Lines starting with "#" after blanks are comments. Records with fewer
// than three fields are recorded in skipped (never echoed: they may contain
// secrets) so the facts are marked incomplete. The lines for NIS of
// /etc/passwd and /etc/group are passed over (eachEntry).
func eachRecord(fsys hostfs.FS, path string, n int, fn func(fields []string, source string) error, skipped *[]string) error {
	_, err := eachEntry(fsys, path, n, fn, skipped)
	return err
}

// nisLines are the lines of /etc/passwd or /etc/group whose name starts with "+" or "-", which glibc has for NIS: with compat in
// /etc/nsswitch.conf, "+" takes in all accounts of a directory, "+user" and "+@netgroup" some, and "-" leaves some out. What else such
// a line has takes the place of what the directory says, but for the UID and the GID. The name is no account, with or without
// compat: glibc finds it neither by its name nor by its UID.
type nisLines struct {
	lines []nisLine
	adds  string // the first line that takes accounts in, "" for none
	// unseen says that the host has accounts that the file does not show, and where they come from; "" for none. They need not come
	// in by the line: it says that there are some, and nsswitch.conf where from.
	unseen string
}

type nisLine struct {
	fields []string
	source string
}

// note says for the result what became of the lines, "" when none takes accounts in.
func (l nisLines) note() string {
	if l.adds != "" && l.unseen == "" {
		return l.adds + ": a line for NIS, which /etc/nsswitch.conf does not use: it takes in nothing"
	}
	return l.unseen
}

func unseenDirectory(line, source string) string {
	return line + ": a line for NIS, and what a directory has was not looked at (" + source + ")"
}

// eachEntry is eachRecord that also returns the lines for NIS. There are none where the programs use musl: it takes "+" for an
// account like any other, with the UID 0 when the line has none.
func eachEntry(fsys hostfs.FS, path string, n int, fn func(fields []string, source string) error, skipped *[]string) (nisLines, error) {
	var nis nisLines
	database := strings.TrimPrefix(path, "/etc/")
	forNIS := sync.OnceValue(func() bool {
		return (database == "passwd" || database == "group") && !isMusl(fsys)
	})
	data, err := fsys.ReadFile(path)
	if err != nil {
		return nis, err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimLeft(sc.Text(), " \t")
		if trimASCII(text) == "" || strings.HasPrefix(text, "#") {
			continue
		}
		src := fmt.Sprintf("%s:%d", path, line)
		f := strings.Split(text, ":")
		if strings.ContainsAny(text[:1], "+-") && forNIS() {
			for len(f) < n {
				f = append(f, "")
			}
			nis.lines = append(nis.lines, nisLine{f, src})
			if text[0] == '+' && nis.adds == "" {
				nis.adds = src
			}
			continue
		}
		if len(f) < 3 || f[0] == "" {
			*skipped = append(*skipped, src+": malformed entry")
			continue
		}
		for len(f) < n {
			f = append(f, "")
		}
		if err := fn(f, src); err != nil {
			*skipped = append(*skipped, src+": "+err.Error())
		}
	}
	if nis.adds != "" {
		if other, _ := otherAccountSource(fsys, true, database); other != "" {
			nis.unseen = unseenDirectory(nis.adds, other)
		}
	}
	return nis, sc.Err()
}

// Shadow are the `shadow` facts: the non-secret part of /etc/shadow.
type Shadow struct {
	// Present is false when /etc/shadow does not exist.
	Present bool `json:"present"`
	// Entries are the accounts of /etc/shadow, and those of /etc/passwd whose password field there is empty. A line for NIS
	// ("+user:...") is none; when one takes in accounts of a directory, whose passwords are not looked at, these are not all.
	Entries []ShadowEntry `json:"entries"`
	// Root is the entry of root, which no directory changes: one, with the state "absent" when /etc/shadow has none for it, or
	// none without /etc/shadow.
	Root []ShadowEntry `json:"root"`
}

// ShadowEntry is one /etc/shadow line without its hash.
type ShadowEntry struct {
	Name string `json:"name"`
	// State is "set", "locked" or "empty" (no password), or "absent" in shadow.root.
	State string `json:"state"`
	// Algorithm is the hash algorithm (yescrypt, sha512, sha256, bcrypt,
	// md5, des, ...), or "" without a hash.
	Algorithm string `json:"algorithm"`
	// EmptyInPasswd is true when the password field of the account in
	// /etc/passwd is empty: the account then has no password, whatever State
	// is. An account that is only in /etc/passwd is listed for it too.
	EmptyInPasswd bool `json:"empty_in_passwd"`
	// SetInPasswd is true when the password field of the account in /etc/passwd
	// has a hash that no lock marker precedes: that password logs in, whatever
	// State is.
	SetInPasswd bool `json:"set_in_passwd"`
	// System is true for an account of the system: all lines of /etc/passwd with its name have a UID below 1000 or that of nobody (65534).
	// It is false for one that /etc/passwd does not have.
	System bool `json:"system"`
	// Aging fields in days; -1 when empty.
	LastChange int64 `json:"last_change"`
	// LastChangeInFuture is true when LastChange is after today (UTC, on the
	// clock of the machine that scans): the password does not age until then.
	LastChangeInFuture bool   `json:"last_change_in_future"`
	MinDays            int64  `json:"min_days"`
	MaxDays            int64  `json:"max_days"`
	WarnDays           int64  `json:"warn_days"`
	InactiveDays       int64  `json:"inactive_days"`
	Expire             int64  `json:"expire"`
	Source             string `json:"source"`
}

// shadowCollector reads /etc/shadow; now is the clock, time.Now when nil.
type shadowCollector struct{ now func() time.Time }

func (shadowCollector) Name() string          { return "shadow" }
func (shadowCollector) Version() int          { return 4 }
func (shadowCollector) Access() engine.Access { return engine.AccessFilesystem }
func (shadowCollector) Type() reflect.Type    { return reflect.TypeFor[Shadow]() }

func (c shadowCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	entries, err := hostfs.ReadShadow(h.FS)
	if errors.Is(err, fs.ErrNotExist) {
		return engine.Facts{Value: &Shadow{Entries: []ShadowEntry{}, Root: []ShadowEntry{}}, Complete: true}, nil
	}
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return engine.Facts{}, fmt.Errorf("%w (run vmsctl as root)", err)
		}
		return engine.Facts{}, err
	}
	unshadowed, system, unseen, err := passwdAccounts(h.FS)
	if err != nil {
		return engine.Facts{}, err
	}
	if c.now == nil {
		c.now = time.Now
	}
	today := c.now().Unix() / (24 * 60 * 60)
	s := &Shadow{Present: true, Entries: make([]ShadowEntry, 0, len(entries))}
	inShadow := map[string]bool{}
	forNIS := sync.OnceValue(func() bool { return !isMusl(h.FS) })
	for _, e := range entries {
		if strings.ContainsAny(e.Name[:1], "+-") && forNIS() {
			if e.Name[0] == '+' && unseen == "" {
				// Without a line of its own in /etc/nsswitch.conf, shadow is as passwd.
				if other, _ := otherAccountSource(h.FS, true, "passwd", "shadow"); other != "" {
					unseen = unseenDirectory(fmt.Sprintf("/etc/shadow:%d", e.Line), other)
				}
			}
			continue
		}
		inShadow[e.Name] = true
		s.Entries = append(s.Entries, ShadowEntry{
			Name: e.Name, State: e.State, Algorithm: e.Algorithm,
			EmptyInPasswd: unshadowed[e.Name].field == "empty", SetInPasswd: unshadowed[e.Name].field == "hash", System: system[e.Name],
			LastChange: e.LastChange, LastChangeInFuture: e.LastChange > today,
			MinDays: e.MinDays, MaxDays: e.MaxDays, WarnDays: e.WarnDays,
			InactiveDays: e.InactiveDays, Expire: e.Expire,
			Source: fmt.Sprintf("/etc/shadow:%d", e.Line),
		})
	}
	for _, name := range slices.Sorted(maps.Keys(unshadowed)) {
		if !inShadow[name] && unshadowed[name].field == "empty" {
			s.Entries = append(s.Entries, ShadowEntry{
				Name: name, State: "empty", EmptyInPasswd: true, System: system[name],
				LastChange: -1, MinDays: -1, MaxDays: -1, WarnDays: -1, InactiveDays: -1, Expire: -1,
				Source: unshadowed[name].source,
			})
		}
	}
	s.Root = []ShadowEntry{{Name: "root", State: "absent", System: system["root"], LastChange: -1, MinDays: -1, MaxDays: -1, WarnDays: -1, InactiveDays: -1, Expire: -1, Source: "/etc/shadow"}}
	if i := slices.IndexFunc(s.Entries, func(e ShadowEntry) bool { return e.Name == "root" }); i >= 0 {
		s.Root = s.Entries[i : i+1 : i+1]
	}
	out := engine.Facts{Value: s, Complete: true, Notes: slices.Concat(directoryNote(h.FS, "passwd", "entries"), directoryNote(h.FS, "shadow", "entries"))}
	if unseen != "" {
		out.Partial, out.Skipped = []string{"entries"}, []string{unseen}
	}
	return out, nil
}

// unshadowed is what the password field of an account in /etc/passwd says when it
// decides whether a password logs in: "empty", or "hash" for one without a lock marker.
type unshadowed struct{ field, source string }

// passwdAccounts returns the accounts whose password is not in /etc/shadow, and which accounts are of the system (ShadowEntry.System).
// pam_unix and su look there only when the field in /etc/passwd is "x", so
// what these accounts have there does not count. The first line of a name
// counts, as in glibc. Lines that glibc does not read as an account (fewer than
// three fields) do not, nor do the "+" and "-" lines of NIS. unseen is that of the lines (nisLines).
func passwdAccounts(fsys hostfs.FS) (accounts map[string]unshadowed, system map[string]bool, unseen string, err error) {
	found := map[string]unshadowed{}
	system = map[string]bool{}
	seen := map[string]bool{}
	var ignored []string
	nis, err := eachEntry(fsys, "/etc/passwd", 7, func(f []string, src string) error {
		name := f[0]
		uid, err1 := strconv.ParseUint(f[2], 10, 32)
		before, again := system[name]
		system[name] = (before || !again) && err1 == nil && (uid < firstPersonUID || uid == overflowUID)
		if seen[name] {
			return nil
		}
		field := passwdField(f[1])
		if _, ok := found[name]; !ok && (field == "empty" || field == "hash" && !strings.ContainsAny(f[1][:1], "!*")) {
			found[name] = unshadowed{field, src}
		}
		// glibc passes over a line without a UID and a GID: a later one can count.
		_, err2 := strconv.ParseUint(f[3], 10, 32)
		seen[name] = err1 == nil && err2 == nil
		return nil
	}, &ignored)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, "", err
	}
	return found, system, nis.unseen, nil
}
