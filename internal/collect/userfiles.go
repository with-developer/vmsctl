package collect

import (
	"context"
	"fmt"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// UserFiles are the `user_files` facts: the files whose name starts with a dot in the home directories, as the STIG for RHEL 9 looks for
// them: directly in /home and /root and in the directories there, and in the homes of the accounts that a person may use
// (accounts.interactive), wherever they are. The files of ~/.bashrc.d, which the .bashrc of Enterprise Linux 9 reads, are among them. A
// symbolic link is looked at only when it has the name of a startup file of a shell.
type UserFiles struct {
	// Loose are the regular files with a permission that is not in 0740, 1000 at most.
	Loose []UserFile `json:"loose"`
	// Umask are the commands that set a umask with less than 077, in the homes other than /root. Partial when there may be another, such
	// as one with a variable, or a startup file that cannot be read.
	Umask []UserStatement `json:"umask"`
	// Path are the statements that add something other than a directory below the home of the user to PATH, in the same files. The
	// directories of the system count too. Partial as Umask.
	Path []UserStatement `json:"path"`
}

// UserFile is a file in a home directory.
type UserFile struct {
	Path string `json:"path"`
	UID  int64  `json:"uid"`
	Mode string `json:"mode"` // octal, e.g. "0644"
}

// UserStatement is a line of a startup file.
type UserStatement struct {
	// Problem is what is wrong with it, such as "sets the umask 022".
	Problem string `json:"problem"`
	Source  string `json:"source"`
}

const (
	maxUserDirs     = 200_000   // directories that are looked into
	maxUserDirFiles = 100_000   // entries of one directory
	maxUserFiles    = 1000      // of one list of the facts
	maxUserText     = 1 << 20   // bytes of the files of one home whose text is read
	maxOtherText    = 256 << 10 // bytes of a file that is not a startup file
	maxUserNotes    = 20        // what is said of the files that could not be looked at

	userFilesTimeout = time.Minute
)

// shellStartup are the startup files of the shells and of a graphical session, which a shell runs too: those of startupFiles that are
// scripts, and what is read by all of them. What is in any other file counts only when one of these reads it, or when it is plain.
var shellStartup = []string{
	".bash_aliases", ".profile", ".bash_profile", ".bash_login", ".bashrc", ".bash_logout",
	".cshrc", ".tcshrc", ".login", ".logout", ".kshrc", ".mkshrc", ".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout",
	".xinitrc", ".xsession", ".xprofile", ".xsessionrc",
}

// cshFiles are those of them that csh and tcsh read.
var cshFiles = []string{".cshrc", ".tcshrc", ".login", ".logout"}

// shellHistories are what a user has typed, not what a session starts with. ~/.bash_history is one that vmsctl never reads.
var shellHistories = []string{".history", ".histfile", ".zhistory"}

type userFilesCollector struct{}

func (userFilesCollector) Name() string           { return "user_files" }
func (userFilesCollector) Version() int           { return 1 }
func (userFilesCollector) Access() engine.Access  { return engine.AccessFilesystem }
func (userFilesCollector) Timeout() time.Duration { return userFilesTimeout }
func (userFilesCollector) Type() reflect.Type     { return reflect.TypeFor[UserFiles]() }

// userLooker looks at the homes.
type userLooker struct {
	ctx   context.Context
	fsys  hostfs.FS
	facts *UserFiles
	out   engine.Facts
	seen  map[string][]string // the directories that were looked at, with those in them
	users map[string]string   // the home of each account, which ~name is
}

// isUserStartup reports whether a shell reads a file when it starts, or ~/.bashrc does.
func isUserStartup(name string) bool {
	return slices.Contains(shellStartup, path.Base(name)) || path.Base(path.Dir(name)) == startupDir
}

func (userFilesCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	u := &userLooker{ctx: ctx, fsys: h.FS, facts: &UserFiles{Loose: []UserFile{}, Umask: []UserStatement{}, Path: []UserStatement{}}, seen: map[string][]string{}, users: map[string]string{}}
	u.out = engine.Facts{Value: u.facts, Complete: true, Notes: directoryNote(h.FS, "passwd", "loose", "umask", "path")}
	var homes, skipped []string
	nis, err := eachEntry(h.FS, "/etc/passwd", 7, func(f []string, _ string) error {
		uid, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return errMalformed
		}
		home := path.Clean(f[5])
		if _, ok := u.users[f[0]]; !ok && !goesUp(f[5]) { // the C library takes the first line
			u.users[f[0]] = home
		}
		switch {
		case !interactive(uid, f[6]):
		case goesUp(f[5]):
			u.missed(f[5]+": a home directory with .. in its path is not looked at", "loose", "umask", "path")
		case path.IsAbs(home):
			homes = append(homes, home)
		}
		return nil
	}, &skipped)
	if err != nil {
		return engine.Facts{}, err
	}
	if nis.unseen != "" {
		skipped = append(skipped, nis.unseen)
	}
	for _, s := range skipped {
		u.missed(s, "loose", "umask", "path")
	}
	for _, dir := range homes { // before the directories in /root, whose text is not read
		if why := maybeUnmounted(h, dir); why != "" {
			u.missed(why, "loose", "umask", "path")
		}
		u.home(dir, dir != "/root")
	}
	for _, top := range []string{"/home", "/root"} {
		for _, dir := range u.home(top, top != "/root") {
			u.home(dir, top != "/root")
		}
	}
	return u.out, ctx.Err()
}

// missed notes something that could not be looked at, for the lists that may miss something for it.
func (u *userLooker) missed(problem string, fields ...string) {
	for _, f := range fields {
		if !slices.Contains(u.out.Partial, f) {
			u.out.Partial = append(u.out.Partial, f)
		}
	}
	switch n := len(u.out.Skipped); {
	case n > maxUserNotes || slices.Contains(u.out.Skipped, problem):
	case n == maxUserNotes:
		u.out.Skipped = append(u.out.Skipped, "more files of the home directories could not be looked at")
	default:
		u.out.Skipped = append(u.out.Skipped, problem)
	}
}

// home looks at the files in a directory, and at their text when read is true, and returns the directories in it.
func (u *userLooker) home(dir string, read bool) (dirs []string) {
	if dirs, ok := u.seen[dir]; ok || u.ctx.Err() != nil {
		return dirs
	}
	all := []string{"loose", "umask", "path"}
	if !read {
		all = all[:1]
	}
	if len(u.seen) >= maxUserDirs {
		u.missed(fmt.Sprintf("there are more than %d home directories", maxUserDirs), all...)
		return nil
	}
	u.seen[dir] = nil
	if fi, err := u.fsys.Stat(dir); hostfs.IsMissing(err) || err == nil && !fi.IsDir() {
		return nil // homes.exists is about that
	}
	entries, truncated, err := hostfs.ReadDirN(u.fsys, dir, maxUserDirFiles)
	if err != nil {
		u.missed(err.Error(), all...)
		return nil
	}
	if truncated {
		u.missed(fmt.Sprintf("%s: more than %d files", dir, maxUserDirFiles), all...)
	}
	var files []hostfs.FileInfo // whose text is read
	for _, fi := range entries {
		name := fi.Name()
		if fi.IsDir() {
			dirs = append(dirs, fi.Path)
		}
		switch startup := slices.Contains(shellStartup, name); {
		case name[0] != '.':
		case name == startupDir && (fi.IsDir() || fi.IsSymlink()):
			files = append(files, u.bashrcDir(fi.Path, all)...)
		case fi.IsRegular():
			u.mode(fi)
			if !slices.Contains(shellHistories, name) {
				files = append(files, fi)
			}
		case fi.IsSymlink() && startup:
			if fi, ok := u.link(fi.Path, all); ok {
				u.mode(fi)
				files = append(files, fi)
			}
		}
	}
	if read {
		u.texts(dir, files)
	}
	u.seen[dir] = dirs
	return dirs
}

// link looks at a file that a shell reads and that may be a symbolic link; ok is false when the shell finds no file there.
func (u *userLooker) link(name string, fields []string) (fi hostfs.FileInfo, ok bool) {
	// With a ".." the kernel can end somewhere else than the text says: Stat does not follow a link of the user.
	if target, err := u.fsys.ReadLink(name); err == nil && !strings.Contains(target, "..") && pointsToNull(u.fsys, name) {
		return fi, false
	}
	fi, err := u.fsys.Stat(name)
	if err != nil {
		if !hostfs.IsUnreachable(err) {
			u.missed(err.Error(), fields...)
		}
		return fi, false
	}
	fi.Path = name
	return fi, fi.IsRegular()
}

// bashrcDir returns the files of a ~/.bashrc.d, which may be a link: .bashrc follows it.
func (u *userLooker) bashrcDir(dir string, fields []string) (files []hostfs.FileInfo) {
	if fi, err := u.fsys.Stat(dir); hostfs.IsUnreachable(err) || err == nil && !fi.IsDir() {
		return nil
	}
	entries, truncated, err := hostfs.ReadDirN(u.fsys, dir, maxStartupDir)
	if err != nil {
		u.missed(err.Error(), fields...)
	}
	if truncated {
		u.missed(fmt.Sprintf("%s: more than %d files", dir, maxStartupDir), fields...)
	}
	for _, fi := range entries {
		ok := fi.IsRegular()
		if fi.IsSymlink() {
			fi, ok = u.link(fi.Path, fields)
		}
		if ok && fi.Name()[0] != '.' {
			u.mode(fi)
			files = append(files, fi)
		}
	}
	return files
}

// mode notes a file with more than 0740.
func (u *userLooker) mode(fi hostfs.FileInfo) {
	if fi.Perm()&^0o740 != 0 && len(u.facts.Loose) < maxUserFiles {
		u.facts.Loose = append(u.facts.Loose, UserFile{Path: fi.Path, UID: fi.UID, Mode: fmt.Sprintf("%04o", fi.Perm())})
	}
}

// startupShell is the shell that a startup file is for, by its name: "sh" for one that several read.
func startupShell(name string) string {
	switch base := path.Base(name); {
	case slices.Contains(cshFiles, base):
		return "csh"
	case strings.HasPrefix(base, ".z"):
		return "zsh"
	case strings.HasPrefix(base, ".bash"), path.Base(path.Dir(name)) == startupDir:
		return "bash"
	}
	return "sh"
}

// texts reads the files of one home for what they do to the umask and PATH: first the startup files and what these read in the same home,
// by the rules of the shell that does. What cannot be told counts there. Then come the others, in which only what is plain counts.
func (u *userLooker) texts(home string, files []hostfs.FileInfo) {
	type job struct{ name, shell string }
	known := map[string]hostfs.FileInfo{}
	for _, fi := range files {
		known[fi.Path] = fi
	}
	left := int64(maxUserText)
	read := func(fi hostfs.FileInfo, shell string, counts bool) (sources []string) {
		problem := ""
		if left -= fi.Size; left < 0 {
			left += fi.Size
			problem = fmt.Sprintf("%s: the startup files of a home have more than %d MB", fi.Path, maxUserText>>20)
		}
		if fi.Size > maxOtherText && !isUserStartup(fi.Path) {
			problem = fi.Path + ": larger than vmsctl reads"
		}
		var data []byte
		if problem == "" {
			var err error
			if data, err = u.fsys.ReadFile(fi.Path); err != nil {
				problem = err.Error()
			}
		}
		if problem != "" {
			if counts {
				u.missed(problem, "umask", "path")
			}
			return nil
		}
		var script *userScript
		if shell == "csh" {
			script = readCshScript(fi.Path, home, u.users, data)
		} else {
			script = readUserScript(u.ctx, u.fsys, fi.Path, home, shell, u.users, data)
		}
		for _, s := range script.statements {
			u.statement(fi.Path, s, counts)
		}
		return script.sources
	}
	var queue []job
	done := map[job]bool{}
	reached := map[string]bool{}
	reach := func(name, shell string) {
		j := job{name, shell}
		if done[j] {
			return
		}
		if len(done) >= maxUserFiles {
			u.missed(home+": the startup files read more files than vmsctl does", "umask", "path")
			return
		}
		done[j], reached[name] = true, true
		queue = append(queue, j)
	}
	for _, fi := range files {
		if isUserStartup(fi.Path) {
			reach(fi.Path, startupShell(fi.Path))
		}
	}
	for ; len(queue) > 0 && u.ctx.Err() == nil; queue = queue[1:] {
		j := queue[0]
		fi, ok := known[j.name]
		if !ok { // another file of the home, or a link
			if fi, ok = u.link(j.name, []string{"umask", "path"}); !ok {
				continue
			}
		}
		for _, name := range read(fi, j.shell, true) {
			reach(name, j.shell)
		}
	}
	for _, fi := range files {
		if u.ctx.Err() == nil && !reached[fi.Path] {
			read(fi, startupShell(fi.Path), false)
		}
	}
}

// statement notes one that is not fine.
func (u *userLooker) statement(file string, s userStatement, counts bool) {
	source := file
	if s.line > 0 {
		source = fmt.Sprintf("%s:%d", file, s.line)
	}
	if s.certainty == unread {
		if counts {
			u.missed(source+": vmsctl cannot tell what this sets "+map[string]string{"umask": "the umask", "path": "PATH"}[s.what]+" to", s.what)
		}
		return
	}
	list := &u.facts.Umask
	if s.what == "path" {
		list = &u.facts.Path
	}
	if one := (UserStatement{Problem: s.why, Source: source}); len(*list) < maxUserFiles && !slices.Contains(*list, one) {
		*list = append(*list, one)
	}
}
