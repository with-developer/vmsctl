package hostfs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"
)

func walkFixture() *MemFS {
	return NewMemFS().
		AddFile("/etc/a.conf", "", 0o644, 0, 0).
		AddFile("/etc/b.conf", "", 0o644, 0, 0).
		AddFile("/etc/notes.txt", "", 0o644, 0, 0).
		AddFile("/home/u/.rhosts", "", 0o600, 1000, 1000).
		AddFile("/home/v/.rhosts", "", 0o600, 1001, 1001).
		AddDir("/home/w", 0o700, 1002, 1002).
		AddSymlink("/home/link", "/etc").
		AddFile("/proc/1/status", "", 0o444, 0, 0)
}

func TestGlob(t *testing.T) {
	fsys := walkFixture().SetError("/home/w", fs.ErrPermission)
	tests := []struct {
		pattern      string
		want         []string
		wantProblems int
	}{
		{pattern: "/etc/*.conf", want: []string{"/etc/a.conf", "/etc/b.conf"}},
		{pattern: "/etc/a.conf", want: []string{"/etc/a.conf"}},
		{pattern: "/etc/missing.conf", want: nil},
		{pattern: "/nowhere/*", want: nil},
		// The unreadable /home/w is reported, never silently skipped.
		{pattern: "/home/*/.rhosts", want: []string{"/home/u/.rhosts", "/home/v/.rhosts"}, wantProblems: 1},
		// "*" skips dot files, as in glob(3); a symlinked directory is followed.
		{pattern: "/home/u/*", want: nil},
		{pattern: "/home/u/.*", want: []string{"/home/u/.rhosts"}},
		{pattern: "/home/link/a.*", want: []string{"/home/link/a.conf"}},
		{pattern: "/", want: []string{"/"}},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			got, problems, err := Glob(fsys, tt.pattern)
			if err != nil {
				t.Fatal(err)
			}
			if !equal(got, tt.want) {
				t.Errorf("matches = %v, want %v", got, tt.want)
			}
			if len(problems) != tt.wantProblems {
				t.Errorf("problems = %v, want %d", problems, tt.wantProblems)
			}
		})
	}
	for _, bad := range []string{"etc/*", "/etc/[", "/etc/../x", "/etc/[a/b]"} {
		if _, _, err := Glob(fsys, bad); err == nil {
			t.Errorf("Glob(%q) succeeded, want an error", bad)
		}
	}
}

// TestGlobHidden: wildcards match a leading dot only when the pattern element
// starts with one, as in glob(3), unless GlobHidden is used.
func TestGlobHidden(t *testing.T) {
	fsys := NewMemFS().
		AddFile("/etc/ssh/sshd_config.d/50-cloud.conf", "", 0o644, 0, 0).
		AddFile("/etc/ssh/sshd_config.d/.hidden.conf", "", 0o666, 0, 0).
		AddSymlink("/etc/ssh/sshd_config.d/.#50-cloud.conf", "user@host.1234").
		AddFile("/etc/.d/x.conf", "", 0o644, 0, 0).
		AddFile("/etc/d/x.conf", "", 0o644, 0, 0)
	tests := []struct {
		pattern     string
		want, wantH []string
	}{
		{"/etc/ssh/sshd_config.d/*.conf",
			[]string{"/etc/ssh/sshd_config.d/50-cloud.conf"},
			[]string{"/etc/ssh/sshd_config.d/.#50-cloud.conf", "/etc/ssh/sshd_config.d/.hidden.conf", "/etc/ssh/sshd_config.d/50-cloud.conf"}},
		{"/etc/ssh/sshd_config.d/*",
			[]string{"/etc/ssh/sshd_config.d/50-cloud.conf"},
			[]string{"/etc/ssh/sshd_config.d/.#50-cloud.conf", "/etc/ssh/sshd_config.d/.hidden.conf", "/etc/ssh/sshd_config.d/50-cloud.conf"}},
		// "?" and a bracket expression do not match a leading dot either.
		{"/etc/ssh/sshd_config.d/?hidden.conf", nil, []string{"/etc/ssh/sshd_config.d/.hidden.conf"}},
		{"/etc/ssh/sshd_config.d/[.]hidden.conf", nil, []string{"/etc/ssh/sshd_config.d/.hidden.conf"}},
		{"/etc/ssh/sshd_config.d/[^a]hidden.conf", nil, []string{"/etc/ssh/sshd_config.d/.hidden.conf"}},
		// An element that starts with a dot, literal or escaped, matches it.
		{"/etc/ssh/sshd_config.d/.*",
			[]string{"/etc/ssh/sshd_config.d/.#50-cloud.conf", "/etc/ssh/sshd_config.d/.hidden.conf"},
			[]string{"/etc/ssh/sshd_config.d/.#50-cloud.conf", "/etc/ssh/sshd_config.d/.hidden.conf"}},
		{`/etc/ssh/sshd_config.d/\.h*`,
			[]string{"/etc/ssh/sshd_config.d/.hidden.conf"},
			[]string{"/etc/ssh/sshd_config.d/.hidden.conf"}},
		// The rule holds for every element, not only the last.
		{"/etc/*/x.conf", []string{"/etc/d/x.conf"}, []string{"/etc/.d/x.conf", "/etc/d/x.conf"}},
		{"/etc/.*/x.conf", []string{"/etc/.d/x.conf"}, []string{"/etc/.d/x.conf"}},
		// A literal path is not a pattern: it is found whatever its name.
		{"/etc/ssh/sshd_config.d/.hidden.conf", []string{"/etc/ssh/sshd_config.d/.hidden.conf"}, []string{"/etc/ssh/sshd_config.d/.hidden.conf"}},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			for _, g := range []struct {
				name string
				fn   func(FS, string) ([]string, []string, error)
				want []string
			}{{"Glob", Glob, tt.want}, {"GlobHidden", GlobHidden, tt.wantH}} {
				got, problems, err := g.fn(fsys, tt.pattern)
				if err != nil || len(problems) > 0 {
					t.Fatalf("%s: %v, %v", g.name, problems, err)
				}
				if !equal(got, g.want) {
					t.Errorf("%s = %v, want %v", g.name, got, g.want)
				}
			}
		})
	}
}

func collect(fsys FS, opts WalkOptions) ([]string, WalkResult, error) {
	var seen []string
	res, err := Walk(context.Background(), fsys, "/", opts, func(fi FileInfo) error {
		seen = append(seen, fi.Path)
		return nil
	})
	return seen, res, err
}

func TestWalk(t *testing.T) {

	t.Run("visits everything in order without following links", func(t *testing.T) {
		seen, res, err := collect(walkFixture(), WalkOptions{})
		want := []string{"/", "/etc", "/etc/a.conf", "/etc/b.conf", "/etc/notes.txt",
			"/home", "/home/link", "/home/u", "/home/u/.rhosts", "/home/v", "/home/v/.rhosts", "/home/w",
			"/proc", "/proc/1", "/proc/1/status"}
		if err != nil || !res.Complete || !equal(seen, want) {
			t.Errorf("seen %v (complete %v, err %v), want %v", seen, res.Complete, err, want)
		}
		if res.Entries != len(want) {
			t.Errorf("Entries = %d, want %d", res.Entries, len(want))
		}
	})

	t.Run("pruned directories keep the walk complete", func(t *testing.T) {
		seen, res, _ := collect(walkFixture(), WalkOptions{Prune: func(fi FileInfo) bool { return fi.Path == "/proc" }})
		if !res.Complete || strings.Contains(strings.Join(seen, " "), "/proc/1") {
			t.Errorf("seen %v, complete %v", seen, res.Complete)
		}
	})

	t.Run("an unreadable directory makes the walk incomplete", func(t *testing.T) {
		seen, res, err := collect(walkFixture().SetError("/home/w", fs.ErrPermission), WalkOptions{})
		if err != nil || res.Complete || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "/home/w") {
			t.Errorf("result %+v, err %v", res, err)
		}
		if seen[len(seen)-1] != "/proc/1/status" {
			t.Errorf("walk stopped early: %v", seen)
		}
	})

	t.Run("limits make the walk incomplete", func(t *testing.T) {
		_, res, _ := collect(walkFixture(), WalkOptions{MaxEntries: 3})
		if res.Complete || res.Entries != 3 {
			t.Errorf("MaxEntries: %+v", res)
		}
		seen, res, _ := collect(walkFixture(), WalkOptions{MaxDepth: 1})
		if res.Complete || strings.Contains(strings.Join(seen, " "), "/etc/a.conf") {
			t.Errorf("MaxDepth: seen %v, %+v", seen, res)
		}
	})

	t.Run("fn errors and cancellation stop the walk", func(t *testing.T) {
		stop := errors.New("stop")
		_, err := Walk(context.Background(), walkFixture(), "/", WalkOptions{}, func(FileInfo) error { return stop })
		if !errors.Is(err, stop) {
			t.Errorf("err = %v, want stop", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res, err := Walk(ctx, walkFixture(), "/", WalkOptions{}, func(FileInfo) error { return nil })
		if !errors.Is(err, context.Canceled) || res.Complete {
			t.Errorf("canceled walk: %+v, %v", res, err)
		}
	})

	t.Run("missing root", func(t *testing.T) {
		res, err := Walk(context.Background(), walkFixture(), "/nope", WalkOptions{}, func(FileInfo) error { return nil })
		checkErr(t, err, fs.ErrNotExist)
		if res.Complete {
			t.Error("a walk that could not start is not complete")
		}
	})

	t.Run("a symlinked root is followed", func(t *testing.T) {
		m := NewMemFS().AddFile("/usr/bin/su", "", 0o4755, 0, 0).AddSymlink("/bin", "usr/bin")
		var seen []string
		res, err := Walk(context.Background(), m, "/bin", WalkOptions{}, func(fi FileInfo) error {
			seen = append(seen, fi.Path)
			return nil
		})
		if err != nil || !res.Complete || !equal(seen, []string{"/bin", "/bin/su"}) {
			t.Errorf("seen %v, %+v, %v", seen, res, err)
		}
	})

	t.Run("SkipDir skips; other errors stop and leave it incomplete", func(t *testing.T) {
		var seen []string
		res, err := Walk(context.Background(), walkFixture(), "/", WalkOptions{}, func(fi FileInfo) error {
			seen = append(seen, fi.Path)
			if fi.Path == "/home" {
				return fs.SkipDir
			}
			return nil
		})
		if err != nil || !res.Complete || strings.Contains(strings.Join(seen, " "), "/home/u") {
			t.Errorf("SkipDir: seen %v, %+v, %v", seen, res, err)
		}
		res, err = Walk(context.Background(), walkFixture(), "/", WalkOptions{}, func(fi FileInfo) error {
			if fi.Path == "/etc" {
				return fs.SkipAll
			}
			return nil
		})
		if !errors.Is(err, fs.SkipAll) || res.Complete {
			t.Errorf("SkipAll: %+v, %v; want an incomplete result", res, err)
		}
	})

	t.Run("a directory that vanishes makes the walk incomplete", func(t *testing.T) {
		_, res, _ := collect(vanishingFS{walkFixture(), "/home/v"}, WalkOptions{})
		if res.Complete {
			t.Errorf("%+v", res)
		}
	})

	t.Run("automount points are not entered", func(t *testing.T) {
		_, res, err := collect(automountFS{walkFixture(), "/home"}, WalkOptions{})
		if err != nil || !res.Complete || !equal(res.NotEntered, []string{"/home"}) {
			t.Errorf("%+v, %v", res, err)
		}
	})

	t.Run("a huge directory is listed only up to the budget", func(t *testing.T) {
		m := NewMemFS()
		for i := range 500 {
			m.AddFile(fmt.Sprintf("/big/f%03d", i), "", 0o644, 0, 0)
		}
		seen, res, _ := collect(m, WalkOptions{MaxEntries: 20})
		if res.Complete || len(seen) > 20 {
			t.Errorf("visited %d entries, complete %v", len(seen), res.Complete)
		}
	})

	t.Run("the deadline is checked on every entry", func(t *testing.T) {
		_, res, _ := collect(slowFS{walkFixture()}, WalkOptions{Timeout: 30 * time.Millisecond})
		if res.Complete {
			t.Errorf("a walk past its deadline must be incomplete: %+v", res)
		}
	})
}

// vanishingFS reports one directory as gone when it is listed.
type vanishingFS struct {
	FS
	gone string
}

func (v vanishingFS) ReadDir(name string) ([]FileInfo, error) {
	if name == v.gone {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	return v.FS.ReadDir(name)
}

// automountFS reports one directory as an automount point.
type automountFS struct {
	FS
	mount string
}

func (a automountFS) ReadDir(name string) ([]FileInfo, error) {
	if name == a.mount {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: ErrAutomount}
	}
	return a.FS.ReadDir(name)
}

// slowFS makes every listing take 10ms.
type slowFS struct{ FS }

func (s slowFS) ReadDir(name string) ([]FileInfo, error) {
	time.Sleep(10 * time.Millisecond)
	return s.FS.ReadDir(name)
}

// A symbolic link to a missing target is not an empty directory: whoever can
// create the target controls what the pattern matches.
func TestGlobDanglingLink(t *testing.T) {
	fsys := walkFixture().
		AddSymlink("/etc/cron.daily", "/tmp/gone").
		AddSymlink("/home/x", "/tmp/gone")
	tests := []struct {
		pattern string
		problem string
	}{
		{"/etc/cron.daily/*", "/etc/cron.daily: symbolic link to /tmp/gone, which does not exist"},
		{"/etc/cron.daily/job", "/etc/cron.daily: symbolic link to /tmp/gone, which does not exist"},
		{"/home/*/.rhosts", "/home/x: symbolic link to /tmp/gone, which does not exist"},
		{"/etc/missing/*", ""},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			_, problems, err := Glob(fsys, tt.pattern)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(problems, "; "); got != tt.problem {
				t.Errorf("problems = %q, want %q", got, tt.problem)
			}
		})
	}
	if target, ok := DanglingLink(fsys, "/home/x"); !ok || target != "/tmp/gone" {
		t.Errorf("DanglingLink(/home/x) = %q, %v", target, ok)
	}
	for _, p := range []string{"/home/link", "/etc", "/nowhere"} {
		if _, ok := DanglingLink(fsys, p); ok {
			t.Errorf("DanglingLink(%s) = true", p)
		}
	}
}

func TestHostname(t *testing.T) {
	tests := []struct{ file, want string }{
		{"# set by cloud-init\n\nweb-01\n", "web-01"},
		{"  db  \n", "db"},
		{"# only a comment\n", ""},
	}
	for _, tt := range tests {
		h := NewTestHost(NewMemFS().AddFile("/etc/hostname", tt.file, 0o644, 0, 0), nil, false)
		if got := h.Hostname(); got != tt.want {
			t.Errorf("Hostname() with %q = %q, want %q", tt.file, got, tt.want)
		}
	}
	if got := NewTestHost(NewMemFS(), nil, false).Hostname(); got != "" {
		t.Errorf("Hostname() without /etc/hostname = %q", got)
	}
}

func TestWalkSkipAndDirLimit(t *testing.T) {
	fsys := walkFixture()
	var seen []string
	res, err := Walk(context.Background(), fsys, "/", WalkOptions{Skip: func(p string) bool { return p == "/home" }},
		func(fi FileInfo) error { seen = append(seen, fi.Path); return nil })
	if err != nil || !res.Complete {
		t.Fatalf("res %+v, err %v", res, err)
	}
	for _, p := range seen {
		if strings.HasPrefix(p, "/home") {
			t.Errorf("skipped path visited: %s", p)
		}
	}
	res, _ = Walk(context.Background(), fsys, "/", WalkOptions{MaxDirEntries: 2}, func(FileInfo) error { return nil })
	if res.Complete || !strings.Contains(strings.Join(res.Problems, ";"), "/etc: too many entries") {
		t.Errorf("res %+v, want /etc cut short", res)
	}
}

// inodeFS gives some directories the same identity, like a bind mount.
type inodeFS struct {
	FS
	ino map[string]uint64
}

func (f inodeFS) ReadDir(name string) ([]FileInfo, error) {
	entries, err := f.FS.ReadDir(name)
	for i := range entries {
		entries[i].Dev, entries[i].Ino = 1, f.ino[entries[i].Path]
	}
	return entries, err
}

func TestWalkBindMountOnce(t *testing.T) {
	fsys := inodeFS{FS: NewMemFS().AddFile("/data/f", "", 0o644, 0, 0).AddFile("/mnt/data/f", "", 0o644, 0, 0),
		ino: map[string]uint64{"/data": 7, "/mnt/data": 7}}
	var seen []string
	res, err := Walk(context.Background(), fsys, "/", WalkOptions{}, func(fi FileInfo) error { seen = append(seen, fi.Path); return nil })
	if err != nil || !res.Complete {
		t.Fatalf("res %+v, err %v", res, err)
	}
	if got := strings.Join(seen, " "); got != "/ /data /data/f /mnt /mnt/data" {
		t.Errorf("visited %s", got)
	}
}

// A directory that fn did not see all of is visited again where it does, and only there.
func TestWalkBindMountShows(t *testing.T) {
	fsys := inodeFS{FS: NewMemFS().AddFile("/a/f", "", 0o644, 0, 0).AddFile("/b/f", "", 0o644, 0, 0).AddFile("/c/f", "", 0o644, 0, 0).AddFile("/d/f", "", 0o644, 0, 0).
		AddFile("/e/f", "", 0o644, 0, 0).AddFile("/f/f", "", 0o644, 0, 0),
		ino: map[string]uint64{"/a": 7, "/b": 7, "/c": 7, "/d": 7, "/e": 7, "/f": 7}}
	var seen []string
	opts := WalkOptions{Shows: func(fi FileInfo) uint8 { return map[string]uint8{"/": 1, "/c": 1, "/d": 1, "/e": 2, "/f": 3}[fi.Path] }}
	res, err := Walk(context.Background(), fsys, "/", opts, func(fi FileInfo) error { seen = append(seen, fi.Path); return nil })
	if err != nil || !res.Complete {
		t.Fatalf("res %+v, err %v", res, err)
	}
	if got := strings.Join(seen, " "); got != "/ /a /a/f /b /c /c/f /d /e /e/f /f" {
		t.Errorf("visited %s", got)
	}
}

// A directory is listed up to the limit, on every kind of host.
func TestReadDirN(t *testing.T) {
	mem := NewMemFS()
	var entries []ImageEntry
	for _, name := range []string{"/d/a", "/d/b", "/d/c"} {
		mem.AddFile(name, "", 0o644, 0, 0)
		entries = append(entries, file(name, "", 0o644))
	}
	for kind, fsys := range map[string]FS{"memory": mem, "image": build(t, entries...)} {
		for n, want := range map[int]int{0: 0, 2: 2, 3: 3, 4: 3} {
			es, truncated, err := ReadDirN(fsys, "/d", n)
			if err != nil || len(es) != want || truncated != (n < 3) {
				t.Errorf("%s, at most %d: %d entries, truncated %v, %v", kind, n, len(es), truncated, err)
			}
		}
		if _, _, err := ReadDirN(fsys, "/gone", 1); err == nil {
			t.Errorf("%s: a missing directory was listed", kind)
		}
	}
}

// A ".." goes up from where the names before it lead, which a user can choose.
func TestLinksToNull(t *testing.T) {
	m := NewMemFS().AddDir("/home/ann/1/2/3/4", 0o755, 1000, 1000).AddSymlink("/home/ann/d", "1/2/3/4").AddSymlink("/home/ann/null", "/dev/null").
		AddDir("/data/a/b", 0o755, 0, 0).AddSymlink("/srv/l", "/data/a/b").AddFile("/home/ann/file", "", 0o600, 1000, 1000).
		SetOwner("/home/ann/d", 1000, 1000).SetOwner("/home/ann/null", 1000, 1000).AddSymlink("/data/null", "/dev/null").AddSymlink("/data/e/dev", "/dev").AddSymlink("/data/round", "round")
	for _, tt := range []struct {
		link, target string
		want         bool
	}{
		{"/home/ann/x", "/dev/null", true}, {"/home/ann/x", "../../dev/null", true}, {"/home/ann/x", ".././../dev//null", true}, {"/home/ann/x", "../../../../dev/null", true},
		{"/home/ann/x", "//dev/./null", true}, {"/home/ann/x", "/../dev/null", true}, {"/x", "dev/null", true},
		{"/home/ann/x", "d/../../../dev/null", false}, {"/home/ann/x", "/home/ann/d/../../../dev/null", false}, {"/home/ann/x", "../ann/../../dev/null", true}, {"/home/ann/x", "gone/../../../dev/null", false}, {"/home/ann/x", "file/../../../dev/null", false},
		{"/home/ann/x", "/data/null", true}, {"/home/ann/x", "/data/e/dev/null", true}, {"/home/ann/x", "/data/round", false}, {"/home/ann/x", "x", false},
		{"/home/ann/x", "../dev/null", false}, {"/home/ann/x", "dev/null", false}, {"/home/ann/x", "/dev/null/x", false}, {"/home/ann/x", "/dev/zero", false}, {"/home/ann/x", "null", false},
		{"/srv/l/x", "../../../dev/null", true}, {"/srv/l/x", "../../dev/null", false}, // /data/dev/null
	} {
		m.AddSymlink(tt.link, tt.target)
		if got := LinksToNull(m, tt.link); got != tt.want {
			t.Errorf("%s -> %s: %v", tt.link, tt.target, got)
		}
	}
	m.AddSymlink("/home/ann/x", "/dev/../dev/null").AddFile("/dev/null", "", 0o666, 0, 0) // and with a /dev that is there
	if !LinksToNull(m, "/home/ann/x") {
		t.Error("/dev/../dev/null")
	}
	for _, name := range []string{"/home/ann/file", "/home/ann/none", "/home/ann"} {
		if LinksToNull(m, name) {
			t.Errorf("%s is no link", name)
		}
	}
}

// LinkTarget says only what the text does.
func TestLinkTarget(t *testing.T) {
	for target, want := range map[string]string{"/a/b": "/a/b", "b": "/srv/x/b", "../b/": "/srv/b", "./../../b": "/b", "/../b": "/b", "b/..": "", "/a/../b": "", "../a/../b": "", "..b/c": "/srv/x/..b/c"} {
		if got, ok := LinkTarget("/srv/x", target); got != want || ok != (want != "") {
			t.Errorf("%s: %q, %v", target, got, ok)
		}
	}
}
