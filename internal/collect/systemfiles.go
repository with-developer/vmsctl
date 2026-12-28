package collect

import (
	"context"
	"errors"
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
// the configuration of cron and of the SSH server.
type SystemFiles struct {
	// Commands are everything in /bin, /sbin, /usr/bin, /usr/sbin, /usr/libexec, /usr/local/bin and /usr/local/sbin, the directories too. A symbolic link
	// counts as what it leads to, wherever that is, with all that is in it when it is a directory.
	Commands SystemFileLists `json:"commands"`
	// Libraries are the directories in /lib, /lib64, /usr/lib and /usr/lib64, themselves too, and the regular files there with .so in their name. Directories that a
	// symbolic link leads to are looked at for writable alone.
	Libraries SystemFileLists `json:"libraries"`
	// HasCron is true when /etc has something whose name begins with cron.
	HasCron bool `json:"has_cron"`
	// Cron are the files and directories of /etc whose name begins with cron, all of them, but not what is in the directories. A symbolic link is there
	// twice: itself, and with the owner and group of what it leads to.
	Cron []SystemFile `json:"cron"`
	// HasSSHDConfig is true when there is an /etc/ssh/sshd_config or an /etc/ssh/sshd_config.d.
	HasSSHDConfig bool `json:"has_sshd_config"`
	// SSHDConfig are these two and everything below the directory, all of them. A symbolic link is there twice, as in Cron.
	SSHDConfig []SystemFile `json:"sshd_config"`
}

// SystemFileLists are those of the files that are not as they should be. A list holds at most 500 files (and as many directories), and is partial when there are more, or when not
// everything could be looked at.
type SystemFileLists struct {
	// Writable are those that their group or everybody can write.
	Writable []SystemFile `json:"writable"`
	// OtherOwner are those that root does not own.
	OtherOwner []SystemFile `json:"other_owner"`
	// OtherGroup are those whose group is not root.
	OtherGroup []SystemFile `json:"other_group"`
}

// SystemFile is one of these files.
type SystemFile struct {
	Path string `json:"path"` // where it was found, for what a symbolic link leads to
	Type string `json:"type"` // file, dir, symlink, socket, fifo, char, block
	// Mode is the permission and special bits in octal, e.g. "0775".
	Mode  string `json:"mode"`
	UID   int64  `json:"uid"`
	GID   int64  `json:"gid"`
	Owner string `json:"owner"` // "" when the uid has no name
	Group string `json:"group"` // "" when the gid has no name
}

var (
	commandDirs = []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/local/bin", "/usr/local/sbin"}
	libraryDirs = []string{"/lib", "/lib64", "/usr/lib", "/usr/lib64"}
)

// alwaysThere are the directories that every system has with something in them: one that is missing or empty is most likely a file system that is not mounted.
var alwaysThere = map[string]bool{"/usr/bin": true, "/usr/sbin": true, "/usr/lib": true}

// maxSystemFiles bounds the files in each list, and the directories.
const maxSystemFiles = 500

type systemFilesCollector struct{}

func (systemFilesCollector) Name() string           { return "system_files" }
func (systemFilesCollector) Version() int           { return 2 }
func (systemFilesCollector) Access() engine.Access  { return engine.AccessFilesystem }
func (systemFilesCollector) Type() reflect.Type     { return reflect.TypeFor[SystemFiles]() }
func (systemFilesCollector) Timeout() time.Duration { return systemFilesTimeout }

const systemFilesTimeout = 2 * time.Minute

func (systemFilesCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	lists := func() SystemFileLists {
		return SystemFileLists{Writable: []SystemFile{}, OtherOwner: []SystemFile{}, OtherGroup: []SystemFile{}}
	}
	s := &SystemFiles{Commands: lists(), Libraries: lists(), Cron: []SystemFile{}, SSHDConfig: []SystemFile{}}
	w := &systemWalker{ctx: ctx, h: h, partial: map[string]bool{}, listed: map[[2]string]bool{}, count: map[string]int{}, mounts: map[string]string{}}
	for _, m := range h.Mounts {
		w.mounts[m.Path] = m.Type
	}
	// A name is only for the evidence: the IDs decide.
	names := walker{}
	w.users, w.groups = names.names(h.FS)
	unknown := []string{}
	if w.groups == nil { // which group is one of the system is not known
		unknown, w.skipped = append(unknown, "commands.other_group", "libraries.other_group"), append(w.skipped, names.skipped...)
	}
	w.set, w.lists = "commands", &s.Commands
	w.walk(commandDirs, w.command)
	w.set, w.lists = "libraries", &s.Libraries
	w.walk(libraryDirs, w.library)
	w.cron(s)
	if w.unknownCron {
		unknown = append(unknown, "has_cron")
	}
	if w.sshdConfig(s); !s.HasSSHDConfig && w.partial["sshd_config"] {
		unknown = append(unknown, "has_sshd_config")
	}
	return engine.Facts{Value: s, Complete: true, Unknown: unknown, Partial: slices.Sorted(mapsKeys(w.partial)), Skipped: w.skipped}, nil
}

// systemWalker walks the directories of the system.
type systemWalker struct {
	ctx           context.Context //nolint:containedctx // it lives for one Collect
	h             *hostfs.Host
	users, groups map[int64]string
	set           string           // commands or libraries, what is walked now
	lists         *SystemFileLists // of the set
	partial       map[string]bool
	unknownCron   bool // whether there is something of cron
	skipped       []string
	mounts        map[string]string  // the types, by where they are; the last one on a point hides the others
	listed        map[[2]string]bool // the list and the path: a directory can be below another that a link leads to
	count         map[string]int     // of the files in a list, and of the directories
}

// missed notes that the lists of the set may not have everything.
func (w *systemWalker) missed(why string) {
	w.partial[w.set+".other_owner"], w.partial[w.set+".other_group"] = true, true
	w.missedLinked(why)
}

// missedLinked notes that something may be missing that a symbolic link leads to: of the libraries, only the mode is looked at there.
func (w *systemWalker) missedLinked(why string) {
	if w.set != "libraries" {
		w.partial[w.set+".other_owner"], w.partial[w.set+".other_group"] = true, true
	}
	w.partial[w.set+".writable"] = true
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
		if _, err := w.stat(dir, mount); err != nil { // a link of another user on the way, which can lead elsewhere tomorrow
			w.missed(err.Error())
		}
		if !slices.Contains(roots, at) {
			roots = append(roots, at)
			todo = append(todo, place{at, false})
		}
	}
	walked := map[string]bool{} // the roots, and the directories that links lead to
	for _, root := range roots {
		walked[root] = true
	}
	within := func(p string) bool {
		for {
			if walked[p] {
				return true
			}
			// What is below a file system of the kernel is not in the walk, as /dev/shm below /dev.
			if _, kernel := w.notWalked(p); kernel || p == "/" {
				return false
			}
			p = path.Dir(p)
		}
	}
	entries := 0
	for len(todo) > 0 {
		at := todo[0]
		todo = todo[1:]
		missed := w.missed
		if at.linked {
			missed = w.missedLinked
		}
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
			missed("the walk was interrupted")
			return
		case err != nil:
			missed(err.Error())
			continue
		case !res.Complete:
			for _, p := range res.Problems {
				missed(p)
			}
		case alwaysThere[at.path] && res.Entries == 1:
			missed(at.path + " is empty: the file system that belongs there may not be mounted")
		}
		if mount != "" {
			missed(mount + " is a mount that is not looked at")
		}
		for _, p := range res.NotEntered {
			missed(p + " is an automount that is not looked at")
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
				if dir := w.notMounted(link.Path); dir != "" {
					w.missedLinked(link.Path + " leads into " + dir + ", which is empty: the file system that belongs there may not be mounted")
				}
			case err != nil:
				w.missedLinked(err.Error())
			case to == "/dev/null" || to != "" && within(to): // a command that is masked, or one that the walk has
			case fi.IsDir() && (to == "" || w.inKernel(to)):
				w.missedLinked(link.Path + " leads to a directory that is not looked at")
			case fi.IsDir():
				walked[to] = true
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

func (w *systemWalker) command(fi hostfs.FileInfo, _ bool) { w.judge(fi, false) }

func (w *systemWalker) library(fi hostfs.FileInfo, linked bool) {
	if fi.IsDir() || fi.IsRegular() && !linked && strings.Contains(path.Base(fi.Path), ".so") {
		w.judge(fi, linked)
	}
}

// judge puts a file in the lists that it belongs to.
func (w *systemWalker) judge(fi hostfs.FileInfo, writableOnly bool) {
	add := func(name string, list *[]SystemFile) {
		field, of := w.set+"."+name, "files"
		if fi.IsDir() {
			of = "directories"
		}
		file, counted := [2]string{field, fi.Path}, field+" "+of
		switch {
		case w.listed[file]:
		case w.count[counted] < maxSystemFiles:
			*list = append(*list, w.entry(fi))
			w.listed[file] = true
			w.count[counted]++
		case w.count[counted] == maxSystemFiles:
			w.count[counted]++
			w.partial[field] = true
			w.skipped = append(w.skipped, fmt.Sprintf("%s has more than %d %s; the rest are not listed", field, maxSystemFiles, of))
		}
	}
	if fi.Perm()&0o022 != 0 {
		add("writable", &w.lists.Writable)
	}
	if fi.UID != 0 && !writableOnly {
		add("other_owner", &w.lists.OtherOwner)
	}
	if fi.GID != 0 && !writableOnly {
		add("other_group", &w.lists.OtherGroup)
	}
}

func (w *systemWalker) entry(fi hostfs.FileInfo) SystemFile {
	return SystemFile{Path: fi.Path, Type: fileType(fi.Mode), Mode: fmt.Sprintf("%04o", fi.Perm()), UID: fi.UID, GID: fi.GID, Owner: w.users[fi.UID], Group: w.groups[fi.GID]}
}

// notMounted returns the empty directory that a link of a mounted root leads into, "" when what it leads to is not there for another reason. A disk of its own may belong there. /usr
// is one file system but for /usr/local, whose directories are looked at above, and what is in /dev, /proc, /sys and /run is made at boot.
func (w *systemWalker) notMounted(link string) string {
	if w.h.Live || w.h.Image {
		return ""
	}
	dir, missing := hostfs.MissingBelow(w.h.FS, link)
	for _, other := range []string{"/usr/", "/dev/", "/proc/", "/sys/", "/run/"} {
		if strings.HasPrefix(missing, other) {
			return ""
		}
	}
	if entries, err := w.h.FS.ReadDir(dir); missing == "" || err == nil && len(entries) > 0 {
		return ""
	}
	return dir
}

// cron lists what /etc/cron* matches in a shell.
func (w *systemWalker) cron(s *SystemFiles) {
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
		if len(s.Cron) >= maxSystemFiles {
			problems = append(problems, fmt.Sprintf("/etc has more than %d files of cron; the rest are not listed", maxSystemFiles))
			break
		}
		s.Cron = append(s.Cron, w.entry(fi))
		if !fi.IsSymlink() {
			continue
		}
		switch to, err := w.h.FS.Stat(p); {
		case err == nil:
			s.Cron = append(s.Cron, w.entry(to))
		case !hostfs.IsMissing(err):
			problems = append(problems, err.Error())
		}
	}
	s.HasCron = len(s.Cron) > 0
	if len(problems) > 0 {
		w.partial["cron"], w.skipped = true, append(w.skipped, problems...)
		w.unknownCron = !s.HasCron
	}
}

// sshdConfig lists the configuration of the SSH server, as "find /etc/ssh/sshd_config /etc/ssh/sshd_config.d" does, and what symbolic links there lead to.
func (w *systemWalker) sshdConfig(s *SystemFiles) {
	missed := func(why string) {
		w.partial["sshd_config"] = true
		w.skipped = append(w.skipped, why)
	}
	add := func(fi hostfs.FileInfo) error {
		if len(s.SSHDConfig) >= maxSystemFiles {
			missed(fmt.Sprintf("/etc/ssh/sshd_config.d has more than %d files; the rest are not listed", maxSystemFiles))
			return errEnough
		}
		s.SSHDConfig = append(s.SSHDConfig, w.entry(fi))
		if fi.IsSymlink() {
			switch to, err := w.h.FS.Stat(fi.Path); {
			case err == nil:
				s.SSHDConfig = append(s.SSHDConfig, w.entry(to))
			case !hostfs.IsMissing(err):
				missed(err.Error())
			}
		}
		return nil
	}
	for _, at := range []string{sshdConfig, sshdConfig + ".d"} {
		fi, err := w.h.FS.Lstat(at)
		if hostfs.IsMissing(err) {
			continue
		}
		if err != nil {
			missed(err.Error())
			continue
		}
		if !fi.IsDir() {
			if fi.IsSymlink() {
				// find does not go into a directory that a link leads to; sshd reads the files there.
				if to, err := w.h.FS.Stat(at); err == nil && to.IsDir() {
					missed(at + " is a symbolic link to a directory, whose files are not looked at")
				}
			}
			if add(fi) != nil {
				break
			}
			continue
		}
		res, err := hostfs.Walk(w.ctx, w.h.FS, at, hostfs.WalkOptions{MaxEntries: 10 * maxSystemFiles, MaxDepth: walkMaxDepth, Timeout: w.budget()}, add)
		if errors.Is(err, errEnough) {
			break
		}
		if err != nil {
			missed(err.Error())
		} else if !res.Complete {
			missed(strings.Join(res.Problems, "; "))
		}
	}
	s.HasSSHDConfig = len(s.SSHDConfig) > 0
}

// errEnough stops a walk.
var errEnough = errors.New("enough")
