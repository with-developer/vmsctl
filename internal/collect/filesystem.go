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
	"strconv"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Filesystem are the `filesystem` facts: files of concern found by walking
// the target's local filesystems. Mounts of other kinds (pseudo filesystems
// such as /proc, network shares, container storage) are not walked and are
// listed in Excluded; a list is partial when the walk could not see
// everything, so what it holds can fail a check but never make one pass.
type Filesystem struct {
	// SetID are regular files with the set-user-ID or set-group-ID bit.
	SetID []FileEntry `json:"setid"`
	// WorldWritable are regular files and directories every user can write.
	WorldWritable []FileEntry `json:"world_writable"`
	// Unowned are entries whose owner or group has no name in /etc/passwd
	// or /etc/group. The IDs that /etc/subuid and /etc/subgid give to an account
	// (user namespaces) are that account's, and what a unit with DynamicUser=yes
	// has where only root can enter, or in /run while it runs, is systemd's.
	Unowned []FileEntry `json:"unowned"`
	// DevFiles are regular files under /dev (outside /dev/shm and
	// /dev/mqueue), where only device nodes and directories belong.
	DevFiles []FileEntry `json:"dev_files"`
	// OddNames are files and directories whose name is only dots and spaces
	// (other than "." and ".."), such as "..." or ". ": a way to hide a
	// directory in a listing.
	OddNames []FileEntry `json:"odd_names"`
	// LogFiles are the files and directories under /var/log, or where it leads
	// when it is a symbolic link, that root does not own.
	LogFiles []FileEntry `json:"log_files"`
	// Logs are log_files with the rotated copies under the name of their log: a file with .1, .2.gz, -20261226 or .old behind its name, as
	// logrotate names it, has the path without that, whether the log itself is there or not. There is one entry for each path, type,
	// owner, group and mode, in the order of the paths, so a rotation does not change the list and nothing in it is left out.
	Logs []FileEntry `json:"logs"`
	// Shosts are everything named shosts.equiv or .shosts, of any kind, which sshd can take for a login without a password or key. It is partial with a file system that was
	// not walked and may have one: one of the network, or one that is mounted when somebody enters it.
	Shosts []FileEntry `json:"shosts"`
	// Excluded lists the mount points and the container storage that were not
	// walked, as "path (type)". Container storage that others than root can
	// enter, or that is of a user (rootless Podman), is walked, and Excluded
	// says which of its files are not listed.
	Excluded []string `json:"excluded"`
	// Entries is the number of entries the walk visited.
	Entries int64 `json:"entries"`
}

// FileEntry is one file found by the walk.
type FileEntry struct {
	Path string `json:"path"`
	Type string `json:"type"` // file, dir, symlink, socket, fifo, char, block
	// Mode is the permission and special bits in octal, e.g. "4755", "1777".
	Mode  string `json:"mode"`
	UID   int64  `json:"uid"`
	GID   int64  `json:"gid"`
	Owner string `json:"owner"` // "" when the uid has no name
	Group string `json:"group"` // "" when the gid has no name
	// Log is true for /var/log and what is below it, or where it leads.
	Log bool `json:"log"`
}

// Walk bounds. The walk may take minutes on a large server, so the
// collector asks for more time than the default collector timeout.
const (
	walkTimeout    = 5 * time.Minute
	walkMaxEntries = 5_000_000
	walkMaxDepth   = 64
)

// maxStorages bounds what is said about container storage: containerd has a directory for each container.
const maxStorages = 100

// walkMaxListed bounds each list (a variable for tests).
var walkMaxListed = 10_000

// walkedTypes are the filesystem types whose mounts are walked: local disks
// and memory. Everything else (proc, sysfs, devpts, cgroup, nfs, cifs,
// fuse.*, squashfs, overlay mounts of container engines, ...) is excluded.
var walkedTypes = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "f2fs": true,
	"jfs": true, "reiserfs": true, "bcachefs": true, "vfat": true, "exfat": true, "ntfs": true, "ntfs3": true,
	"tmpfs": true, "ramfs": true, "fuseblk": true, "erofs": true, "ufs": true, "hfsplus": true,
}

// excludedPaths are not walked: kernel interfaces, /dev (walked on its own), and the storage of container engines in its default
// place, which holds container images rather than the host's files, unless others can enter it (containerStorage.opened).
var excludedPaths = map[string]string{
	"/proc": "proc", "/sys": "sysfs", "/dev": "walked separately",
	"/var/lib/docker": defaultStorage, "/var/lib/containers": defaultStorage, "/var/lib/containerd": defaultStorage,
}

const defaultStorage = "container storage"

type filesystemCollector struct{}

func (filesystemCollector) Name() string           { return "filesystem" }
func (filesystemCollector) Version() int           { return 8 }
func (filesystemCollector) Access() engine.Access  { return engine.AccessFilesystem }
func (filesystemCollector) Type() reflect.Type     { return reflect.TypeFor[Filesystem]() }
func (filesystemCollector) Timeout() time.Duration { return walkTimeout }

func (filesystemCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	fsf := &Filesystem{SetID: []FileEntry{}, WorldWritable: []FileEntry{}, Unowned: []FileEntry{}, DevFiles: []FileEntry{}, OddNames: []FileEntry{}, LogFiles: []FileEntry{}, Logs: []FileEntry{}, Shosts: []FileEntry{}, Excluded: []string{}}
	w := &walker{facts: fsf, partial: map[string]bool{}, fsys: h.FS}
	w.users, w.groups = w.names(h.FS)

	excluded := map[string]string{}
	for p, why := range excludedPaths {
		// An image can hold files anywhere; only /dev is walked on its own.
		if !h.Image || p == "/dev" {
			excluded[p] = why
		}
	}
	if h.Mounts == nil {
		w.skipped = append(w.skipped, "the mount table is unknown, so only well-known paths are excluded from the walk")
	}
	// A later mount on the same point hides the earlier ones: its type counts.
	top := map[string]string{}
	for _, m := range h.Mounts {
		top[m.Path] = m.Type
	}
	for p, typ := range top {
		if p != "/" && !walkedTypes[typ] {
			excluded[p] = typ
		}
	}
	skip := func(p string) bool { _, ok := excluded[p]; return ok }
	if !h.Image {
		w.storage = newContainerStorage(h.FS, skip, w.exclude)
		for p, why := range excludedPaths {
			if why == defaultStorage && excluded[p] == why && w.storage.opened(p) {
				delete(excluded, p)
			}
		}
	}
	var listed []string
	for _, p := range slices.Sorted(maps.Keys(excluded)) {
		// A mount below an excluded path is not reached anyway.
		if !slices.ContainsFunc(listed, func(e string) bool { return strings.HasPrefix(p, e+"/") }) {
			listed = append(listed, p)
			fsf.Excluded = append(fsf.Excluded, fmt.Sprintf("%s (%s)", p, excluded[p]))
		} else if !strings.HasPrefix(p, "/dev/") {
			continue
		}
		if mayHaveShosts(p, excluded[p]) && (excluded[p] != "overlay" || !w.storage.hasRoot(p)) {
			w.markPartial([]string{fmt.Sprintf("%s (%s) is not looked at", p, excluded[p])}, "shosts")
		}
	}
	w.log = hostfs.RealPath(h.FS, "/var/log", skip)

	// budget is what a walk may still use: stop in time to return what was seen.
	budget := func() time.Duration {
		if deadline, ok := ctx.Deadline(); ok {
			return max(time.Until(deadline)-5*time.Second, time.Second)
		}
		return walkTimeout
	}
	res, err := hostfs.Walk(ctx, h.FS, "/", hostfs.WalkOptions{
		MaxEntries: walkMaxEntries, MaxDepth: walkMaxDepth, Timeout: budget(), Skip: skip,
		Shows: w.shows,
	}, w.visit)
	if err != nil && ctx.Err() == nil {
		return engine.Facts{}, err
	}
	fsf.Entries = int64(res.Entries)
	fsf.Logs = logsOf(fsf.LogFiles)
	if !res.Complete {
		w.markPartial(res.Problems, "setid", "world_writable", "unowned", "odd_names", "log_files", "shosts")
	}
	if w.partial["log_files"] {
		w.partial["logs"] = true
	}
	for _, p := range res.NotEntered {
		fsf.Excluded = append(fsf.Excluded, p+" (automount)")
		w.markPartial([]string{p + " (automount) is not looked at"}, "shosts")
	}

	// /dev on its own: regular files and odd names matter there.
	devSkip := func(p string) bool { return p == "/dev/shm" || p == "/dev/mqueue" || skip(p) }
	devRes, err := hostfs.Walk(ctx, h.FS, "/dev", hostfs.WalkOptions{MaxEntries: 200_000, MaxDepth: 8, Timeout: budget(), Skip: devSkip},
		func(fi hostfs.FileInfo) error {
			if fi.IsRegular() {
				w.add(&fsf.DevFiles, "dev_files", fi)
			}
			if isOddName(path.Base(fi.Path)) { // "..." is a place to hide files in /dev too
				w.add(&w.facts.OddNames, "odd_names", fi)
			}
			w.shosts(fi)
			return nil
		})
	switch {
	case err != nil && ctx.Err() == nil && !isNotExist(err):
		return engine.Facts{}, err
	case err != nil && !isNotExist(err), err == nil && !devRes.Complete:
		// Out of time or interrupted: /dev was not fully seen.
		w.markPartial(devRes.Problems, "dev_files", "odd_names", "shosts")
	}
	// Everybody can write there, so what it holds is no concern of the other lists.
	shmRes, err := hostfs.Walk(ctx, h.FS, "/dev/shm", hostfs.WalkOptions{MaxEntries: 200_000, MaxDepth: 8, Timeout: budget(), Skip: skip}, func(fi hostfs.FileInfo) error {
		w.shosts(fi)
		return nil
	})
	if err != nil && !isNotExist(err) || err == nil && !shmRes.Complete {
		w.markPartial(append(shmRes.Problems, "/dev/shm could not be looked at completely"), "shosts")
	}

	f := engine.Facts{Value: fsf, Complete: true, Skipped: w.skipped, Partial: slices.Sorted(maps.Keys(w.partial))}
	if w.users == nil || w.groups == nil {
		f.Unknown = []string{"unowned"}
	}
	return f, nil
}

// rotatedName is what logrotate puts behind the name of a log: a number, or a date (and an hour, when it runs every hour) with dateext, and
// then the ending of the compression. ".old" is that of Xorg and of other programs that keep one copy themselves.
var rotatedName = regexp.MustCompile(`^(.+)(?:\.[0-9]{1,3}|-(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])(?:[01][0-9]|2[0-3])?|\.old)(?:\.(?:gz|bz2|xz|zst))?$`)

// logsOf returns the entries of Filesystem.Logs. Only its name says that a file is a rotated copy, so what is not one can be under a shorter
// name too, but always with its owner, group and mode. The log itself is not asked for: with nocreate, as exim4 of Debian has it, there is none from
// the rotation to the next line, and a log that is made again can have another mode than the copy (MariaDB).
func logsOf(files []FileEntry) []FileEntry {
	logs := slices.Clone(files)
	for i := range logs {
		dir, name := path.Split(logs[i].Path)
		if m := rotatedName.FindStringSubmatch(name); m != nil && logs[i].Type == "file" {
			logs[i].Path = dir + m[1]
		}
	}
	slices.SortFunc(logs, func(a, b FileEntry) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Type, b.Type), cmp.Compare(a.Mode, b.Mode), cmp.Compare(a.UID, b.UID), cmp.Compare(a.GID, b.GID))
	})
	return slices.Compact(logs)
}

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// walker records what the walk finds.
type walker struct {
	facts         *Filesystem
	users, groups map[int64]string // nil when the file could not be read
	partial       map[string]bool
	skipped       []string
	fsys          hostfs.FS
	log           string            // where /var/log is, "" for nowhere
	storage       *containerStorage // nil for an image
	storages      int
}

// exclude notes container storage that was not walked.
func (w *walker) exclude(what string) {
	switch w.storages++; {
	case w.storages <= maxStorages:
		w.facts.Excluded = append(w.facts.Excluded, what)
	case w.storages == maxStorages+1:
		w.facts.Excluded = append(w.facts.Excluded, "more container storage")
	}
}

// names reads the user and group names; a table is nil when its file cannot
// be read, so unowned files cannot be told.
func (w *walker) names(fsys hostfs.FS) (users, groups map[int64]string) {
	read := func(file string) map[int64]string {
		m := map[int64]string{}
		add := func(f []string, _ string) error {
			id, err := strconv.ParseInt(f[2], 10, 64)
			if err != nil {
				return errMalformed
			}
			if _, dup := m[id]; !dup {
				m[id] = f[0]
			}
			return nil
		}
		nis, err := eachEntry(fsys, file, 3, add, &w.skipped)
		for _, l := range nis.lines {
			// The line of an account that a directory has: "+dave:x:5555:5555:::" says what its ID is, most likely.
			if nis.unseen != "" && l.fields[0][0] == '+' {
				_ = add(l.fields, l.source)
			}
		}
		if err != nil {
			w.skipped = append(w.skipped, err.Error())
			return nil
		}
		return m
	}
	return read("/etc/passwd"), read("/etc/group")
}

func (w *walker) visit(fi hostfs.FileInfo) error {
	where := ofHost
	if w.storage != nil {
		if where = w.storage.visit(fi); where == notWalked {
			return fs.SkipDir
		}
	}
	perm := fi.Perm()
	if fi.IsRegular() && perm&0o6000 != 0 && where != unreachable {
		w.add(&w.facts.SetID, "setid", fi)
	}
	if (fi.IsRegular() || fi.IsDir()) && perm&0o002 != 0 && where != unreachable {
		w.add(&w.facts.WorldWritable, "world_writable", fi)
	}
	if isOddName(path.Base(fi.Path)) {
		w.add(&w.facts.OddNames, "odd_names", fi)
	}
	w.shosts(fi)
	if fi.UID != 0 && w.isLog(fi.Path) && (fi.IsRegular() || fi.IsDir()) {
		w.add(&w.facts.LogFiles, "log_files", fi)
	}
	if w.users != nil && w.groups != nil && where != unnamed {
		_, uok := w.users[fi.UID]
		_, gok := w.groups[fi.GID]
		if w.storage != nil {
			uok = uok || w.storage.uidOwner(fi.UID) >= 0
			gok = gok || w.storage.gidOwner(fi.GID) >= 0
		}
		if (!uok || !gok) && !ofDynamicUser(w.fsys, fi, gok) {
			w.add(&w.facts.Unowned, "unowned", fi)
		}
	}
	return nil
}

// shosts lists the files with the names that sshd reads beside those of rlogin and rsh.
func (w *walker) shosts(fi hostfs.FileInfo) {
	if name := path.Base(fi.Path); name == "shosts.equiv" || name == ".shosts" {
		w.add(&w.facts.Shosts, "shosts", fi)
	}
}

// ownMounts are the places where programs mount what they show of themselves, of other files or of an image, for the kinds that can be anywhere: with FUSE a
// user mounts what they like in their home directory, and says what kind it is.
var ownMounts = map[string]*regexp.Regexp{
	"fuse.portal":     regexp.MustCompile(`^/run/user/\d+/doc$`),
	"fuse.gvfsd-fuse": regexp.MustCompile(`^/run/user/\d+/gvfs$`),
	"fuse.lxcfs":      regexp.MustCompile(`^/var/lib/lxcfs$`),
	"squashfs":        regexp.MustCompile(`^(/snap|/var/lib/snapd/snap)/[^/]+/[^/]+$`),
	// Of VMware's tools on a desktop.
	"fuse.vmware-vmblock": regexp.MustCompile(`^/run/vmblock-fuse$`),
}

// mayHaveShosts reports whether a mount that is not walked can have the files of Filesystem.Shosts: any but those of the kernel and of ownMounts. The root directory of a container, which is an
// overlay too, is told by containerStorage.hasRoot.
func mayHaveShosts(p, kind string) bool {
	if own := ownMounts[kind]; own != nil && own.MatchString(p) {
		return false
	}
	_, known := excludedPaths[p]
	return !known && !kernelTypes[kind] && kind != "nsfs" && kind != "fusectl"
}

// What a path shows of a directory that a bind mount has at others too: see hostfs.WalkOptions.
const (
	showsFiles = 1 << iota // nothing is left out, as it is of container storage: a volume may be mounted for others
	showsLogs              // it is that of the logs, or on the way there
)

func (w *walker) shows(fi hostfs.FileInfo) (what uint8) {
	if w.storage == nil || !w.storage.leavesOut() {
		what |= showsFiles
	}
	if w.isLog(fi.Path) || strings.HasPrefix(w.log, fi.Path+"/") {
		what |= showsLogs
	}
	return what
}

// isLog reports whether a path is that of the logs or below it.
func (w *walker) isLog(p string) bool {
	return w.log != "" && w.log != "/" && (p == w.log || strings.HasPrefix(p, w.log+"/"))
}

// isOddName reports whether a name is only dots and spaces, and not "." or "..".
func isOddName(name string) bool {
	if name == "." || name == ".." || name == "" {
		return false
	}
	return strings.Trim(name, ". ") == ""
}

// add appends fi to a list, up to walkMaxListed entries; beyond that the
// list is partial.
func (w *walker) add(list *[]FileEntry, field string, fi hostfs.FileInfo) {
	if len(*list) >= walkMaxListed {
		if !w.partial[field] {
			w.markPartial([]string{fmt.Sprintf("more than %d %s entries; the rest are not listed", walkMaxListed, field)}, field)
		}
		return
	}
	*list = append(*list, FileEntry{
		Path: fi.Path, Type: fileType(fi.Mode), Mode: fmt.Sprintf("%04o", fi.Perm()),
		UID: fi.UID, GID: fi.GID, Owner: w.users[fi.UID], Group: w.groups[fi.GID],
		Log: w.isLog(fi.Path),
	})
}

func (w *walker) markPartial(problems []string, fields ...string) {
	for _, f := range fields {
		w.partial[f] = true
	}
	for _, p := range problems {
		if !slices.Contains(w.skipped, p) {
			w.skipped = append(w.skipped, p)
		}
	}
}

func fileType(m fs.FileMode) string {
	switch {
	case m.IsRegular():
		return "file"
	case m.IsDir():
		return "dir"
	case m&fs.ModeSymlink != 0:
		return "symlink"
	case m&fs.ModeSocket != 0:
		return "socket"
	case m&fs.ModeNamedPipe != 0:
		return "fifo"
	case m&fs.ModeCharDevice != 0:
		return "char"
	case m&fs.ModeDevice != 0:
		return "block"
	}
	return "other"
}

// dynamicUIDMin and dynamicUIDMax bound the UIDs that systemd gives to units with DynamicUser=yes while they run (DYNAMIC_UID_MIN and _MAX).
const dynamicUIDMin, dynamicUIDMax = 61184, 65519

// privateDirs are where systemd keeps the directories of such units: in one that only root can enter, so that whoever gets the
// UID next cannot reach them.
var privateDirs = map[string]bool{"/lib/private": true, "/cache/private": true, "/log/private": true, "/run/private": true}

// ofDynamicUser reports whether an entry is one of a unit with DynamicUser=yes: in such a directory, or in /run while the unit runs
// and has the UID, as systemd names it then. It is not in /etc/passwd, and need not be. named is whether its group has a name.
func ofDynamicUser(fsys hostfs.FS, fi hostfs.FileInfo, named bool) bool {
	dynamic := func(id int64) bool { return id >= dynamicUIDMin && id <= dynamicUIDMax }
	if !dynamic(fi.UID) || !dynamic(fi.GID) && !named {
		return false
	}
	for at := path.Dir(fi.Path); at != "/"; at = path.Dir(at) {
		dir, name := path.Split(at)
		dir = path.Clean(dir)
		private := privateDirs[path.Join("/", path.Base(dir), name)] || strings.HasPrefix(name, "systemd-private-") && (dir == "/tmp" || dir == "/var/tmp")
		if !private {
			continue
		}
		if up, err := fsys.Lstat(at); err == nil && up.IsDir() && up.UID == 0 && up.Perm()&0o077 == 0 {
			return true
		}
	}
	if !strings.HasPrefix(fi.Path, "/run/") {
		return false
	}
	fi, err := fsys.Lstat("/run/systemd/dynamic-uid/" + strconv.FormatInt(fi.UID, 10))
	return err == nil && fi.IsRegular() && fi.UID == 0
}
