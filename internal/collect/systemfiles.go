package collect

import (
	"context"
	"fmt"
	"path"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// SystemFiles are the `system_files` facts: the commands and libraries of the system that others than root own or can write, and the owners of
// cron's configuration. The kinds of files are:
//
//   - commands: everything in /bin, /sbin, /usr/bin, /usr/sbin, /usr/libexec, /usr/local/bin and /usr/local/sbin, the directories too. A symbolic link
//     counts as what it leads to, wherever that is, with all that is in it when it is a directory;
//   - library_directories: the directories in /lib, /lib64, /usr/lib and /usr/lib64, themselves too. Those that a symbolic link leads to are looked at for
//     writable alone;
//   - library_files: the regular files there with .so in their name.
//
// A list holds at most 500 files of each kind, and is partial when there are more, or when not everything could be looked at.
type SystemFiles struct {
	// Writable are those that their group or everybody can write.
	Writable []SystemFile `json:"writable"`
	// OtherOwner are those that root does not own.
	OtherOwner []SystemFile `json:"other_owner"`
	// OtherGroup are those whose group is not root.
	OtherGroup []SystemFile `json:"other_group"`
	// Cron are the files and directories of /etc whose name begins with cron, all of them, but not what is in the directories (kind cron). A symbolic link is there
	// twice: itself, and with the owner and group of what it leads to.
	Cron []SystemFile `json:"cron"`
}

// SystemFile is one of these files.
type SystemFile struct {
	Kind string `json:"kind"`
	Path string `json:"path"` // where it was found, for what a symbolic link leads to
	Type string `json:"type"` // file, dir, symlink, socket, fifo, char, block
	// Mode is the permission and special bits in octal, e.g. "0775".
	Mode  string `json:"mode"`
	UID   int64  `json:"uid"`
	GID   int64  `json:"gid"`
	Owner string `json:"owner"` // "" when the uid has no name
	Group string `json:"group"` // "" when the gid has no name
}

// The kinds of files.
const (
	systemCommands = "commands"
	systemLibDirs  = "library_directories"
	systemLibFiles = "library_files"
	systemCron     = "cron"
)

var (
	commandDirs = []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/local/bin", "/usr/local/sbin"}
	libraryDirs = []string{"/lib", "/lib64", "/usr/lib", "/usr/lib64"}
)

// alwaysThere are the directories that every system has with something in them: one that is missing or empty is most likely a file system that is not mounted.
var alwaysThere = map[string]bool{"/usr/bin": true, "/usr/sbin": true, "/usr/lib": true}

// maxSystemFiles bounds the files of a kind in each list (a variable for tests).
var maxSystemFiles = 500

type systemFilesCollector struct{}

func (systemFilesCollector) Name() string           { return "system_files" }
func (systemFilesCollector) Version() int           { return 1 }
func (systemFilesCollector) Access() engine.Access  { return engine.AccessFilesystem }
func (systemFilesCollector) Type() reflect.Type     { return reflect.TypeFor[SystemFiles]() }
func (systemFilesCollector) Timeout() time.Duration { return systemFilesTimeout }

const systemFilesTimeout = 2 * time.Minute

func (systemFilesCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	s := &SystemFiles{Writable: []SystemFile{}, OtherOwner: []SystemFile{}, OtherGroup: []SystemFile{}, Cron: []SystemFile{}}
	w := &systemWalker{ctx: ctx, h: h, facts: s, partial: map[string]bool{}, listed: map[[3]string]bool{}, count: map[[2]string]int{}, mounts: map[string]string{}}
	for _, m := range h.Mounts {
		w.mounts[m.Path] = m.Type
	}
	// A name is only for the evidence: the IDs decide.
	names := walker{}
	w.users, w.groups = names.names(h.FS)
	unknown := []string{}
	if w.groups == nil { // which group is one of the system is not known
		unknown, w.skipped = append(unknown, "other_group"), append(w.skipped, names.skipped...)
	}
	w.walk(commandDirs, w.command)
	w.walk(libraryDirs, w.library)
	w.cron()
	if err := ctx.Err(); err != nil {
		w.missed("the collector's time ran out")
	}
	return engine.Facts{Value: s, Complete: true, Unknown: unknown, Partial: slices.Sorted(mapsKeys(w.partial)), Skipped: w.skipped}, nil
}

// systemWalker walks the directories of the system.
type systemWalker struct {
	ctx           context.Context //nolint:containedctx // it lives for one Collect
	h             *hostfs.Host
	facts         *SystemFiles
	users, groups map[int64]string
	partial       map[string]bool
	skipped       []string
	mounts        map[string]string  // the types, by where they are; the last one on a point hides the others
	listed        map[[3]string]bool // the list, the kind and the path: a directory can be below another that a link leads to
	count         map[[2]string]int  // of the files in a list, by kind
}

// missed notes that the lists may not have everything.
func (w *systemWalker) missed(why string) {
	w.partial["writable"], w.partial["other_owner"], w.partial["other_group"] = true, true, true
	if !slices.Contains(w.skipped, why) && len(w.skipped) < 50 {
		w.skipped = append(w.skipped, why)
	}
}

// kernelTypes are the types of the file systems that the kernel makes up: no program or library is there.
var kernelTypes = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "mqueue": true, "hugetlbfs": true, "cgroup": true, "cgroup2": true, "securityfs": true,
	"debugfs": true, "tracefs": true, "configfs": true, "pstore": true, "bpf": true, "efivarfs": true, "binfmt_misc": true, "selinuxfs": true, "rpc_pipefs": true,
}

// notWalked returns whether a path is a mount that is not looked at: those of the network and of FUSE, which can hang, and those of the kernel.
func (w *systemWalker) notWalked(p string) (network, kernel bool) {
	kind, ok := w.mounts[p]
	if !ok || p == "/" || walkedTypes[kind] || kind == "overlay" || kind == "squashfs" {
		return false, false
	}
	return !kernelTypes[kind], kernelTypes[kind]
}

// inKernel says whether a path without symbolic links is in a file system of the kernel. Others can be mounted below one, as /dev/shm is.
func (w *systemWalker) inKernel(p string) bool {
	for ; p != "/"; p = path.Dir(p) {
		if _, ok := w.mounts[p]; ok {
			_, kernel := w.notWalked(p)
			return kernel
		}
	}
	return false
}

// walk looks at everything in the directories, and at what symbolic links in them lead to. seen is called for each file and directory: at is where it was
// found (the path of the link, for what a link leads to), and linked is whether a link leads there from outside of the directories.
func (w *systemWalker) walk(dirs []string, seen func(fi hostfs.FileInfo, linked bool)) {
	mount := ""
	onNetwork := func(p string) bool {
		network, _ := w.notWalked(p)
		if network {
			mount = p
		}
		return network
	}
	skip := func(p string) bool {
		_, kernel := w.notWalked(p)
		return kernel || onNetwork(p)
	}
	var roots []string // the directories, without symbolic links
	type place struct {
		path   string
		linked bool
	}
	var todo []place
	for _, dir := range dirs {
		mount = ""
		at := hostfs.RealPath(w.h.FS, dir, onNetwork)
		if at == "" {
			switch _, err := w.stat(dir, mount); {
			case err != nil && !hostfs.IsMissing(err):
				w.missed(err.Error())
			case alwaysThere[dir], !w.h.Live && !w.h.Image && path.Dir(dir) != "/":
				// Every directory of the list is in the package filesystem of Enterprise Linux.
				w.missed(dir + " does not exist: the file system that it is on may not be mounted")
			}
			continue
		}
		if !slices.Contains(roots, at) {
			roots = append(roots, at)
			todo = append(todo, place{at, false})
		}
	}
	seenIn := slices.Clone(roots) // and the directories that links lead to
	within := func(p string) bool {
		return slices.ContainsFunc(seenIn, func(r string) bool { return p == r || strings.HasPrefix(p, r+"/") })
	}
	entries := 0
	for len(todo) > 0 {
		at := todo[0]
		todo = todo[1:]
		var links []hostfs.FileInfo
		mount = ""
		res, err := hostfs.Walk(w.ctx, w.h.FS, at.path, hostfs.WalkOptions{MaxEntries: max(1, walkMaxEntries-entries), MaxDepth: walkMaxDepth, Timeout: w.budget(), Skip: skip}, func(fi hostfs.FileInfo) error {
			if fi.IsSymlink() {
				links = append(links, fi)
			} else {
				seen(fi, at.linked)
			}
			return nil
		})
		entries += res.Entries
		switch {
		case err != nil && w.ctx.Err() != nil:
			w.missed("the walk was interrupted")
			return
		case err != nil:
			w.missed(err.Error())
			continue
		case !res.Complete:
			for _, p := range res.Problems {
				w.missed(p)
			}
		case alwaysThere[at.path] && res.Entries == 1:
			w.missed(at.path + " is empty: the file system that belongs there may not be mounted")
		}
		if mount != "" {
			w.missed(mount + " is a mount that is not looked at")
		}
		for _, p := range res.NotEntered {
			w.missed(p + " is an automount that is not looked at")
		}
		for _, link := range links {
			target, err := w.h.FS.ReadLink(link.Path)
			if err == nil && !strings.Contains(target, "/") && target != "." && target != ".." && target != "" {
				continue // what is beside it is in the walk
			}
			mount = ""
			to := hostfs.RealPath(w.h.FS, link.Path, onNetwork)
			fi, err := w.stat(link.Path, mount) // an error for a link of another user on the way, which can lead elsewhere tomorrow
			switch {
			case err != nil && hostfs.IsMissing(err): // it leads nowhere: there is no command or directory
			case err != nil:
				w.missed(err.Error())
			case to == "/dev/null" || to != "" && within(to): // a command that is masked, or one that the walk has
			case fi.IsDir() && (to == "" || w.inKernel(to)):
				w.missed(link.Path + " leads to a directory that is not looked at")
			case fi.IsDir():
				seenIn = append(seenIn, to)
				todo = append(todo, place{to, true})
			default:
				fi.Path = link.Path
				seen(fi, true)
			}
		}
	}
}

// stat is Stat for a path that may lead to a mount that is not looked at.
func (w *systemWalker) stat(p, mount string) (hostfs.FileInfo, error) {
	if mount != "" {
		return hostfs.FileInfo{}, fmt.Errorf("%s leads to %s, a mount that is not looked at", p, mount)
	}
	return w.h.FS.Stat(p)
}

// budget is how long a walk may still take, to return in time what was seen.
func (w *systemWalker) budget() time.Duration {
	if deadline, ok := w.ctx.Deadline(); ok {
		return max(time.Until(deadline)-5*time.Second, time.Second)
	}
	return systemFilesTimeout
}

func (w *systemWalker) command(fi hostfs.FileInfo, _ bool) { w.judge(systemCommands, fi, false) }

func (w *systemWalker) library(fi hostfs.FileInfo, linked bool) {
	switch {
	case fi.IsDir():
		w.judge(systemLibDirs, fi, linked)
	case fi.IsRegular() && !linked && strings.Contains(path.Base(fi.Path), ".so"):
		w.judge(systemLibFiles, fi, false)
	}
}

// judge puts a file in the lists that it belongs to.
func (w *systemWalker) judge(kind string, fi hostfs.FileInfo, writableOnly bool) {
	add := func(field string, list *[]SystemFile) {
		file, of := [3]string{field, kind, fi.Path}, [2]string{field, kind}
		switch {
		case w.listed[file]:
		case w.count[of] < maxSystemFiles:
			*list = append(*list, w.entry(kind, fi))
			w.listed[file] = true
			w.count[of]++
		case w.count[of] == maxSystemFiles:
			w.count[of]++
			w.partial[field] = true
			w.skipped = append(w.skipped, fmt.Sprintf("%s has more than %d %s; the rest are not listed", field, maxSystemFiles, strings.ReplaceAll(kind, "_", " ")))
		}
	}
	if fi.Perm()&0o022 != 0 {
		add("writable", &w.facts.Writable)
	}
	if fi.UID != 0 && !writableOnly {
		add("other_owner", &w.facts.OtherOwner)
	}
	if fi.GID != 0 && !writableOnly {
		add("other_group", &w.facts.OtherGroup)
	}
}

func (w *systemWalker) entry(kind string, fi hostfs.FileInfo) SystemFile {
	return SystemFile{Kind: kind, Path: fi.Path, Type: fileType(fi.Mode), Mode: fmt.Sprintf("%04o", fi.Perm()), UID: fi.UID, GID: fi.GID, Owner: w.users[fi.UID], Group: w.groups[fi.GID]}
}

// cron lists what /etc/cron* matches in a shell.
func (w *systemWalker) cron() {
	found, problems, err := hostfs.Glob(w.h.FS, "/etc/cron*")
	if err != nil {
		problems = append(problems, err.Error())
	}
	for _, p := range found {
		fi, err := w.h.FS.Lstat(p)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if len(w.facts.Cron) >= maxSystemFiles {
			problems = append(problems, fmt.Sprintf("/etc has more than %d files of cron; the rest are not listed", maxSystemFiles))
			break
		}
		w.facts.Cron = append(w.facts.Cron, w.entry(systemCron, fi))
		if !fi.IsSymlink() {
			continue
		}
		switch to, err := w.h.FS.Stat(p); {
		case err == nil:
			w.facts.Cron = append(w.facts.Cron, w.entry(systemCron, to))
		case !hostfs.IsMissing(err):
			problems = append(problems, err.Error())
		}
	}
	if len(problems) > 0 {
		w.partial["cron"], w.skipped = true, append(w.skipped, problems...)
	}
}
