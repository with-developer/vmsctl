package collect

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// containerStorage finds the storage of container engines during a walk, wherever they were told to keep it: files of images,
// containers and volumes, which are not the host's.
//
// It goes by what an engine makes (see kind), not by what a configuration file names: that can be any directory, also /home,
// which holds other things too. And it leaves out only what no one can use to hide a file:
//
//   - The storage of root is not walked, from the directory on that no one but root can enter. Everything on the way to it
//     has to belong to root, and no one else may write it. In a part that others can enter, only files without an account are
//     left out: those that a user puts there have one.
//   - The storage of a user (rootless Podman and Docker) is walked, as the user can put anything there. Files of the user, and of the
//     IDs that the user has in /etc/subuid, are left out where no one but the user can reach them. One of root, or of
//     another account, is not something that the user can make there, so it is listed.
type containerStorage struct {
	fsys   hostfs.FS
	skip   func(string) bool // paths that are not to be touched, such as a network mount
	table  *groupTable       // see accounts
	uids   *subordinates     // /etc/subuid, see uidOwner
	gids   *subordinates     // /etc/subgid, see gidOwner
	soles  map[int64]int64   // see sole
	kinds  map[string]storageKind
	noting func(string)

	at    string // the storage that the walk is in, "" for none
	owner int64  // of at
	trust bool   // root alone decides what at is, or a user has it and no one else can reach it
}

// inStorage says what an entry of the walk is.
type inStorage int

const (
	ofHost      inStorage = iota
	notWalked             // a directory of root's storage
	unnamed               // in root's storage, where others can go: an owner without an account is one of a container
	unreachable           // of a user's storage and of that user, where no one else can go
)

// idRange is a range of subordinate IDs, and the UID of the account that has it.
type idRange struct{ owner, first, count int64 }

// minSubordinate is the least ID that counts as a subordinate one. Those of shadow-utils start far above it; one below can be
// that of an account, which /etc/passwd may no longer have.
const minSubordinate = 1 << 16

type storageKind int

const (
	dockerStorage     storageKind = 1 << iota
	containersStorage             // of Podman, CRI-O and Buildah
)

// The directories of images, containers and volumes in the root directory of Docker, and in that of containers/storage.
var (
	dockerDirs = map[string]bool{
		"overlay2": true, "overlay": true, "fuse-overlayfs": true, "vfs": true, "btrfs": true, "zfs": true, "aufs": true, "devicemapper": true,
		"rootfs": true, "containers": true, "volumes": true, "buildkit": true, "plugins": true, "containerd": true,
	}
	containersDirs = map[string]bool{
		"overlay": true, "vfs": true, "btrfs": true, "zfs": true, "volumes": true,
		"overlay-containers": true, "vfs-containers": true, "btrfs-containers": true, "zfs-containers": true,
	}
)

func newContainerStorage(fsys hostfs.FS, skip func(string) bool, noting func(string)) *containerStorage {
	return &containerStorage{fsys: fsys, skip: skip, soles: map[int64]int64{}, kinds: map[string]storageKind{}, noting: noting}
}

// accounts are the accounts of the host and who is in their groups, read when the walk comes to something that needs them.
func (s *containerStorage) accounts() *groupTable {
	if s.table == nil {
		s.table = readGroupTable(s.fsys)
	}
	return s.table
}

// sole returns the UID of the account that is the only one in a group, -1 when there is another, or can be: root for the group root,
// and the account that a private group is named for.
func (s *containerStorage) sole(gid int64) int64 {
	uid, done := s.soles[gid]
	if !done {
		t := s.accounts()
		uid = -1
		switch others := t.list([]int64{gid}, nil); { // besides root
		case t.unsure(gid, others) != "":
		case gid == 0 && len(others) == 0 && !t.elsewhere(gid):
			uid = 0
		case gid != 0 && len(others) == 1 && t.private[gid]:
			uid = others[0].UID
		}
		s.soles[gid] = uid
	}
	return uid
}

// uidOwner and gidOwner return the UID of the account that has an ID as one of its subordinate IDs, -1 for none.
func (s *containerStorage) uidOwner(uid int64) int64 { return s.owns(&s.uids, "/etc/subuid", uid) }
func (s *containerStorage) gidOwner(gid int64) int64 { return s.owns(&s.gids, "/etc/subgid", gid) }

func (s *containerStorage) owns(ids **subordinates, file string, id int64) int64 {
	if id < minSubordinate {
		return -1
	}
	if *ids == nil {
		*ids = readSubordinates(s.fsys, file, s.accounts())
	}
	return (*ids).owner(id)
}

// subordinates are the ranges of /etc/subuid or /etc/subgid whose account exists.
type subordinates struct {
	ranges []idRange
	known  map[int64]int64 // the owners that were looked up
}

func readSubordinates(fsys hostfs.FS, file string, accounts *groupTable) *subordinates {
	s := &subordinates{known: map[int64]int64{}}
	var ignored []string // what is not read is not left out
	_ = eachRecord(fsys, file, 3, func(f []string, _ string) error {
		owner, ok := accounts.users[f[0]]
		if !ok { // the UID is allowed too
			if uid, err := strconv.ParseInt(f[0], 10, 64); err == nil {
				owner = uid
				_, ok = accounts.names[uid]
			}
		}
		first, err1 := strconv.ParseInt(f[1], 10, 32)
		count, err2 := strconv.ParseInt(f[2], 10, 32)
		if ok && err1 == nil && err2 == nil && len(s.ranges) < 10_000 {
			s.ranges = append(s.ranges, idRange{owner, first, count})
		}
		return nil
	}, &ignored)
	return s
}

// owner returns the UID of the account that has an ID in one of its ranges: such an ID belongs to it. It is -1 for none.
func (s *subordinates) owner(id int64) int64 {
	owner, ok := s.known[id]
	if !ok {
		owner = -1
		for _, r := range s.ranges {
			if id >= r.first && id < r.first+r.count {
				owner = r.owner
				break
			}
		}
		s.known[id] = owner
	}
	return owner
}

// visit takes the next entry of the walk.
func (s *containerStorage) visit(fi hostfs.FileInfo) inStorage {
	if s.at != "" && !strings.HasPrefix(fi.Path, s.at+"/") {
		s.at = ""
	}
	if s.at == "" {
		if !fi.IsDir() || !s.isStorage(fi.Path) {
			return ofHost
		}
		s.at, s.owner = fi.Path, fi.UID
		if s.owner == 0 {
			s.trust = s.ofRoot(fi.Path)
			if s.trust && !s.closed(fi.Path, 0) {
				s.noting(fi.Path + " (container storage: walked where others can enter, without files that have no account)")
			}
		} else if s.trust = s.closed(fi.Path, s.owner); s.trust {
			s.noting(fi.Path + " (container storage of a user: walked, without the files of that user)")
		}
	}
	switch {
	case !s.trust:
		return ofHost
	case s.owner != 0 && (fi.UID == s.owner || s.uidOwner(fi.UID) == s.owner) && !s.foreignGroup(fi):
		return unreachable
	case s.owner != 0:
		return ofHost
	// What is open can have a directory that is not: containerd has one for each container.
	case fi.IsDir() && (fi.Path == s.at || fi.UID == 0 && s.shut(fi)) && s.ofRoot(fi.Path) && s.closed(fi.Path, 0):
		s.noting(fi.Path + " (container storage)")
		return notWalked
	}
	return unnamed
}

// leavesOut reports whether the walk is where files can be left out: the same directory at another path has to be walked then.
func (s *containerStorage) leavesOut() bool { return s.at != "" && s.trust }

// foreignGroup reports whether a file is a program that gives a group which the owner of the storage may not be in: that the owner is
// the only one who can run it does not make it harmless.
func (s *containerStorage) foreignGroup(fi hostfs.FileInfo) bool {
	return fi.IsRegular() && fi.Perm()&0o2000 != 0 && s.sole(fi.GID) != s.owner && s.gidOwner(fi.GID) != s.owner
}

// isStorage reports whether a directory is one that a container engine makes for images, containers or volumes.
func (s *containerStorage) isStorage(p string) bool {
	dir, name := path.Split(p)
	switch {
	case strings.HasPrefix(name, "io.containerd."), p == "/var/lib/kubelet/pods":
		return true
	case dockerDirs[name] || containersDirs[name]:
		kind := s.kind(path.Clean(dir))
		return kind&dockerStorage != 0 && dockerDirs[name] || kind&containersStorage != 0 && containersDirs[name]
	}
	return false
}

// kind tells the root directory of an engine by the files that it keeps in it.
func (s *containerStorage) kind(dir string) storageKind {
	kind, done := s.kinds[dir]
	if !done {
		has := func(name string, dirs bool) bool {
			for at := path.Join(dir, name); at != dir; at = path.Dir(at) {
				if s.skip(at) {
					return false
				}
			}
			fi, err := s.fsys.Lstat(path.Join(dir, name))
			return err == nil && (dirs && fi.IsDir() || !dirs && fi.IsRegular())
		}
		// Not every version has all of them.
		if has("containers", true) && (has("engine-id", false) || has("volumes/metadata.db", false)) && (has("image", true) || has("buildkit", true)) {
			kind |= dockerStorage
		}
		if has("storage.lock", false) && (has("overlay-layers", true) || has("vfs-layers", true) || has("btrfs-layers", true) || has("zfs-layers", true)) {
			kind |= containersStorage
		}
		s.kinds[dir] = kind
	}
	return kind
}

// containerRoots are where engines have the root directories of running containers besides their storage.
var containerRoots = []string{"/run/containerd", "/run/containers", "/run/docker", "/var/lib/buildkit"}

// hasRoot reports whether a mount is the root directory of a container: one in the storage of an engine of root.
func (s *containerStorage) hasRoot(p string) bool {
	if s == nil {
		return false
	}
	for at := path.Dir(p); at != "/"; at = path.Dir(at) {
		if s.skip(at) { // below a mount that may hang
			return false
		}
	}
	for at := path.Dir(p); at != "/"; at = path.Dir(at) {
		if (slices.Contains(containerRoots, at) || s.isStorage(at)) && s.ofRoot(at) {
			return true
		}
	}
	return false
}

// ofRoot reports whether root alone decides what is at a directory: it and everything on the way there belong to root, and no one
// else can write them.
func (s *containerStorage) ofRoot(p string) bool {
	for at := p; ; at = path.Dir(at) {
		fi, err := s.fsys.Lstat(at)
		if err != nil || !fi.IsDir() || fi.UID != 0 || fi.Perm()&0o002 != 0 || fi.Perm()&0o020 != 0 && !s.groupOf(fi, 0) {
			return false
		}
		if at == "/" {
			return true
		}
	}
}

// closed reports whether no one but root and the owner can enter a directory, for its own mode or that of one above it.
func (s *containerStorage) closed(p string, owner int64) bool {
	for at := p; at != "/"; at = path.Dir(at) {
		if fi, err := s.fsys.Lstat(at); err == nil && fi.IsDir() && (fi.UID == 0 || fi.UID == owner) && s.shut(fi) {
			return true
		}
	}
	return false
}

// opened reports whether others than root can enter a directory where an engine keeps its storage by default: then it is walked, as storage
// anywhere else is. For the group root that takes an account in it, a password or an ACL. That there may be an account, as LDAP or NIS can have
// one or a line of /etc/group is not understood, does not count here: Docker gives its directory to that group on every host, and it would list
// what is in all of its images.
func (s *containerStorage) opened(p string) bool {
	for at := path.Dir(p); at != "/"; at = path.Dir(at) {
		if s.skip(at) {
			return false // the walk does not come there
		}
	}
	for at := p; at != "/"; at = path.Dir(at) {
		fi, err := s.fsys.Lstat(at)
		if err != nil || !fi.IsDir() {
			return false
		}
		if fi.UID != 0 || fi.Perm()&0o001 != 0 {
			continue
		}
		if s.shut(fi) {
			return false
		}
		t := s.accounts()
		if acl, err := hostfs.ReadACL(s.fsys, at); fi.GID == 0 && len(t.list([]int64{0}, nil)) == 0 && !t.password[0] && acl == nil && err == nil {
			return false
		}
	}
	return true
}

// shut reports whether a directory lets no one but its owner and root enter it.
func (s *containerStorage) shut(fi hostfs.FileInfo) bool {
	return fi.Perm()&0o001 == 0 && (fi.Perm()&0o010 == 0 || s.groupOf(fi, fi.UID))
}

// groupOf reports whether what the mode of a directory gives to its group is for no other account than root and the owner. Docker gives
// its directories to the group root, or with user namespaces to one of the group IDs of dockremap, an account that is only for that.
// The directories of a user have the user's private group, which has the user's name (see useradd). With an ACL, the bits are of
// everyone that it names.
func (s *containerStorage) groupOf(fi hostfs.FileInfo, owner int64) bool {
	want := owner
	if fi.GID == 0 {
		want = 0
	}
	if s.sole(fi.GID) != want {
		docker, ok := s.accounts().users["dockremap"]
		if !ok || docker == 0 || s.gidOwner(fi.GID) != docker {
			return false
		}
	}
	acl, err := hostfs.ReadACL(s.fsys, fi.Path)
	return acl == nil && err == nil
}
