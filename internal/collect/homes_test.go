package collect

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

func TestHomes(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"+
			"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"+
			"alice:x:1000:1000::/home/alice:/bin/bash\n"+
			"bob:x:1001:1001::/home/bob:/bin/bash\n"+
			"carol:x:1002:1002::/home/carol:/bin/bash\n", 0o644, 0, 0).
		AddDir("/root", 0o700, 0, 0).
		AddFile("/root/.bashrc", "", 0o644, 0, 0).
		AddDir("/home/alice", 0o750, 1000, 1000).
		AddFile("/home/alice/.profile", "", 0o664, 1000, 1000).
		AddSymlink("/home/alice/.bashrc", "/tmp/missing").
		AddDir("/home/bob", 0o777, 0, 0).
		AddFile("/home/bob/.zshrc", "", 0o644, 1001, 1001)
	f, err := homesCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	if !f.Complete {
		t.Errorf("incomplete: %v", f.Skipped)
	}
	var got []string
	for _, h := range f.Value.(*Homes).Accounts {
		var files []string
		for _, sf := range h.StartupFiles {
			files = append(files, fmt.Sprintf("%s %d %s %v", sf.Path, sf.UID, sf.Mode, sf.Dangling))
		}
		got = append(got, fmt.Sprintf("%s login=%v %s exists=%v owner=%d mode=%s [%s]", h.User, h.LoginShell, h.Path, h.Exists, h.OwnerUID, h.Mode, strings.Join(files, "; ")))
	}
	want := []string{
		"root login=true /root exists=true owner=0 mode=0700 [/root/.bashrc 0 0644 false]",
		"daemon login=false /usr/sbin exists=false owner=0 mode= []",
		"alice login=true /home/alice exists=true owner=1000 mode=0750 [/home/alice/.profile 1000 0664 false; /home/alice/.bashrc 0  true]",
		"bob login=true /home/bob exists=true owner=0 mode=0777 [/home/bob/.zshrc 1001 0644 false]",
		"carol login=true /home/carol exists=false owner=0 mode= []",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("homes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// What cannot be observed makes the facts incomplete.
	f, err = homesCollector{}.Collect(context.Background(), hostfs.NewTestHost(m.SetError("/home/alice", fs.ErrPermission), nil, false))
	if err != nil || accountsWhole(f) {
		t.Errorf("partial %v, err %v", f.Partial, err)
	}
}

// accountsWhole reports whether homes.accounts has all there is.
func accountsWhole(f engine.Facts) bool {
	return f.Complete && !slices.Contains(f.Partial, "accounts")
}

// A startup file linked to /dev/null is blanked, not world-writable; shared
// homes are looked at once; more startup files are covered.
func TestHomesNullLinksSharedHomesAndMoreFiles(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/bash\n"+
			"sys1:x:2:2::/var/empty:/usr/sbin/nologin\nsys2:x:3:3::/var/empty:/usr/sbin/nologin\n", 0o644, 0, 0).
		AddFile("/dev/null", "", 0o666, 0, 0).
		AddDir("/home/alice", 0o750, 1000, 1000).
		AddSymlink("/home/alice/.bash_logout", "/dev/null").
		AddSymlink("/home/alice/.bashrc", "../alice/../../dev/null").
		AddFile("/home/alice/.tcshrc", "", 0o666, 1000, 1000).
		AddDir("/var/empty", 0o755, 0, 0).
		AddFile("/var/empty/.profile", "", 0o644, 0, 0)
	f, err := homesCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil || !f.Complete {
		t.Fatalf("complete %v, err %v, skipped %v", f.Complete, err, f.Skipped)
	}
	accounts := f.Value.(*Homes).Accounts
	if n := len(accounts[0].StartupFiles); n != 1 || accounts[0].StartupFiles[0].Path != "/home/alice/.tcshrc" || accounts[0].StartupFiles[0].Mode != "0666" {
		t.Errorf("alice's startup files = %+v, want only .tcshrc", accounts[0].StartupFiles)
	}
	if len(accounts[1].StartupFiles) != 1 || len(accounts[2].StartupFiles) != 1 || accounts[2].Mode != "0755" {
		t.Errorf("shared home: %+v and %+v", accounts[1], accounts[2])
	}
}

// A user can write a link that reads like one to /dev/null and leads through another link to a file of the user's: the kernel takes ".."
// from where the name before it leads.
func TestLinksThroughLinksAreNotNull(t *testing.T) {
	t.Parallel()
	const link = "d/../../../dev/null" // ~/1/dev/null, as d leads to ~/1/2/3/4
	for name, tt := range map[string]struct {
		target   string
		uid      int64
		from, to string // a link on the way to the home
		want     engine.Status
	}{
		"to /dev/null":                              {"/dev/null", 1000, "", "", "PASS"},
		"relative":                                  {"../../dev/null", 1000, "", "", "PASS"},
		"through a directory":                       {"1/2/../../../../dev/null", 1000, "", "", "PASS"},
		"through a link":                            {link, 1000, "", "", "ERROR"}, // vmsctl does not follow a link of a user
		"through a link, absolute":                  {"/home/ann/" + link, 1000, "", "", "ERROR"},
		"through a link of root":                    {link, 0, "", "", "FAIL"},
		"relative, in a home behind a link":         {"../../dev/null", 1000, "/home", "/data/x/home", "ERROR"}, // /data/x/dev/null
		"relative, in a home behind a link, enough": {"../../../../dev/null", 1000, "/home", "/data/x/home", "PASS"},
	} {
		home := cmp.Or(tt.to, "/home") + "/ann"
		for check, file := range map[string]string{"files.rhosts-homes": ".rhosts", "homes.startup-files": ".bashrc"} {
			m := hostfs.NewMemFS().AddFile("/etc/passwd", "ann:x:1000:1000::/home/ann:/bin/bash\n", 0o644, 0, 0).AddFile("/dev/null", "", 0o666, 0, 0).
				AddDir(home, 0o755, 1000, 1000).AddDir(home+"/1/2/3/4", 0o755, 1000, 1000).AddFile(home+"/1/dev/null", "+ +\n", 0o666, 1000, 1000).
				AddSymlink(home+"/d", "1/2/3/4").SetOwner(home+"/d", tt.uid, tt.uid).AddSymlink(home+"/"+file, tt.target).SetOwner(home+"/"+file, tt.uid, tt.uid)
			if tt.from != "" {
				m.AddSymlink(tt.from, tt.to)
			}
			if got := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))[check]; got.Status != tt.want {
				t.Errorf("%s: %s is %s (%s), want %s", name, check, got.Status, got.Reason, tt.want)
			}
		}
	}
}

// One startup file that cannot be looked at is reported, and the files after it are still seen.
func TestHomesOneUnreadableFileDoesNotHideTheRest(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/bash\n", 0o644, 0, 0).
		AddDir("/home/alice", 0o750, 1000, 1000).
		AddSymlink("/home/alice/.profile", "/home/alice/.profile"). // a loop: stat fails
		AddSymlink("/home/alice/.bashrc", "/home/alice/.bashrc").
		AddFile("/home/alice/.zshrc", "", 0o666, 1000, 1000)
	f, err := homesCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil || accountsWhole(f) {
		t.Fatalf("partial %v, err %v", f.Partial, err)
	}
	if len(f.Skipped) != 2 {
		t.Errorf("skipped = %v, want both files", f.Skipped)
	}
	files := f.Value.(*Homes).Accounts[0].StartupFiles
	if len(files) != 1 || files[0].Path != "/home/alice/.zshrc" || files[0].Mode != "0666" {
		t.Errorf("startup files = %+v", files)
	}
}

// A canceled context ends the collector with an error, not a pile of skipped lines.
func TestHomesCancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := hostfs.NewMemFS().AddFile("/etc/passwd", "a:x:1:1::/home/a:/bin/sh\nb:x:2:2::/home/b:/bin/sh\n", 0o644, 0, 0)
	if _, err := (homesCollector{}).Collect(ctx, hostfs.NewTestHost(m, nil, false)); err == nil {
		t.Error("a canceled context gave facts")
	}
}

// startupOf is what the collector finds for alice, whose home is /home/alice, as "path uid mode", and what it could not see.
func startupOf(t *testing.T, m *hostfs.MemFS) (files, skipped []string) {
	t.Helper()
	m.AddFile("/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/bash\n", 0o644, 0, 0).AddDir("/home/alice", 0o700, 1000, 1000).AddFile("/home/alice/notes", "", 0o600, 1000, 1000)
	f, err := homesCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil || accountsWhole(f) != (len(f.Skipped) == 0) {
		t.Fatalf("err %v, complete %v, skipped %v", err, f.Complete, f.Skipped)
	}
	for _, sf := range f.Value.(*Homes).Accounts[0].StartupFiles {
		s := fmt.Sprintf("%s %d %s", strings.TrimPrefix(sf.Path, "/home/alice/"), sf.UID, sf.Mode)
		if sf.Dangling {
			s = strings.TrimPrefix(sf.Path, "/home/alice/") + " dangling"
		}
		files = append(files, s)
	}
	return files, f.Skipped
}

// The stock .bashrc of Ubuntu reads .bash_aliases.
func TestHomesBashAliases(t *testing.T) {
	t.Parallel()
	bashrc := loadTree(t, "ubuntu-26.04")["/root/.bashrc"]
	if !strings.Contains(bashrc, ". ~/.bash_aliases") {
		t.Fatal("the .bashrc of Ubuntu no longer reads .bash_aliases")
	}
	files, _ := startupOf(t, hostfs.NewMemFS().
		AddFile("/home/alice/.bashrc", bashrc, 0o644, 1000, 1000).
		AddFile("/home/alice/.bash_aliases", "id\n", 0o644, 1001, 1001))
	if got, want := strings.Join(files, "; "), ".bash_aliases 1001 0644; .bashrc 1000 0644"; got != want {
		t.Errorf("startup files = %s, want %s", got, want)
	}
}

// The stock .bashrc of EL 9 reads the regular files that ~/.bashrc.d/* gives, and whoever can write the directory can add one.
func TestHomesBashrcD(t *testing.T) {
	t.Parallel()
	const dir = "/home/alice/.bashrc.d"
	for _, tt := range []struct {
		name  string
		setup func(m *hostfs.MemFS)
		want  string
		why   string // what could not be seen
	}{
		{"none", func(*hostfs.MemFS) {}, "", ""},
		{"the files, without those that the shell does not read", func(m *hostfs.MemFS) {
			m.AddDir(dir, 0o755, 1000, 1000).AddFile(dir+"/a", "", 0o644, 1000, 1000).AddFile(dir+"/b~", "", 0o664, 1001, 1001).
				AddFile(dir+"/.hidden", "", 0o666, 1001, 1001).AddDir(dir+"/sub", 0o777, 1001, 1001).AddFile(dir+"/sub/x", "", 0o666, 1001, 1001)
		}, ".bashrc.d 1000 0755; .bashrc.d/a 1000 0644; .bashrc.d/b~ 1001 0664", ""},
		{"an empty directory that anyone can write", func(m *hostfs.MemFS) { m.AddDir(dir, 0o777, 1000, 1000) }, ".bashrc.d 1000 0777", ""},
		{"a link to a directory elsewhere", func(m *hostfs.MemFS) {
			m.AddSymlink(dir, "/srv/dots").AddDir("/srv/dots", 0o755, 1001, 1001).AddFile("/srv/dots/x", "", 0o644, 1001, 1001)
		}, ".bashrc.d 1001 0755; .bashrc.d/x 1001 0644", ""},
		{"links in it", func(m *hostfs.MemFS) {
			m.AddDir(dir, 0o755, 1000, 1000).AddSymlink(dir+"/gone", "/tmp/gone").AddSymlink(dir+"/off", "/dev/null").
				AddFile("/dev/null", "", 0o666, 0, 0).AddSymlink(dir+"/x", "/srv/x").AddFile("/srv/x", "", 0o666, 1001, 1001)
		}, ".bashrc.d 1000 0755; .bashrc.d/gone dangling; .bashrc.d/x 1001 0666", ""},
		{"a link to a missing directory", func(m *hostfs.MemFS) { m.AddSymlink(dir, "/tmp/gone") }, ".bashrc.d dangling", ""},
		{"a file, which .bashrc does not read", func(m *hostfs.MemFS) { m.AddFile(dir, "", 0o666, 1001, 1001) }, "", ""},
		{"a directory that cannot be read", func(m *hostfs.MemFS) {
			m.AddDir(dir, 0o700, 1000, 1000).SetError(dir, fs.ErrPermission)
		}, ".bashrc.d 1000 0700", "permission denied"},
		{"too many files", func(m *hostfs.MemFS) {
			m.AddDir(dir, 0o755, 1000, 1000)
			for i := range maxStartupDir + 1 {
				m.AddFile(fmt.Sprintf("%s/%05d", dir, i), "", 0o644, 1000, 1000)
			}
		}, ".bashrc.d 1000 0755; ", "more than 1000 files"},
	} {
		m := hostfs.NewMemFS()
		tt.setup(m)
		files, skipped := startupOf(t, m)
		got := strings.Join(files, "; ")
		if tt.name == "too many files" {
			if len(files) != maxStartupDir+1 {
				t.Errorf("%s: %d files", tt.name, len(files))
			}
			got = got[:len(tt.want)]
		}
		if got != tt.want {
			t.Errorf("%s: %s, want %s", tt.name, got, tt.want)
		}
		if why := strings.Join(skipped, "; "); (why == "") != (tt.why == "") || !strings.Contains(why, tt.why) {
			t.Errorf("%s: skipped %q, want %q", tt.name, why, tt.why)
		}
	}
}

// countingFS counts what is asked of a host.
type countingFS struct {
	hostfs.FS
	stats int
}

func (c *countingFS) Stat(name string) (hostfs.FileInfo, error) {
	c.stats++
	return c.FS.Stat(name)
}

// Accounts of an image can name one home in any number of ways. It is looked at once, or a bounded number of times through links.
func TestHomesAreBounded(t *testing.T) {
	t.Parallel()
	const accounts, perDir, limit = 2000, 50, 500
	collect := func(home func(i int) string, setup func(*hostfs.MemFS)) (engine.Facts, int, int) {
		m := hostfs.NewMemFS().AddDir("/h", 0o755, 0, 0).AddDir("/h/.bashrc.d", 0o755, 0, 0)
		for i := range perDir {
			m.AddFile(fmt.Sprintf("/h/.bashrc.d/%d", i), "", 0o644, 0, 0)
		}
		if setup != nil {
			setup(m)
		}
		var passwd strings.Builder
		for i := range accounts {
			fmt.Fprintf(&passwd, "u%d:x:%d:%d::%s:/bin/sh\n", i, i, i, home(i))
		}
		m.AddFile("/etc/passwd", passwd.String(), 0o644, 0, 0)
		fsys := &countingFS{FS: m}
		f, err := homesCollector{maxFiles: limit}.Collect(context.Background(), hostfs.NewTestHost(fsys, nil, false))
		if err != nil || len(f.Value.(*Homes).Accounts) != accounts {
			t.Fatalf("err %v", err)
		}
		distinct := map[*HomeFile]bool{}
		files := 0
		for _, a := range f.Value.(*Homes).Accounts {
			if !a.Exists {
				t.Fatalf("%s is not there", a.Path)
			}
			if len(a.StartupFiles) > 0 && !distinct[&a.StartupFiles[0]] {
				distinct[&a.StartupFiles[0]] = true
				files += len(a.StartupFiles)
			}
		}
		return f, files, fsys.stats
	}

	f, files, stats := collect(func(i int) string { return "/h" + strings.Repeat("/", i) }, nil)
	if !accountsWhole(f) || files != perDir+1 || stats > 200 {
		t.Errorf("one home of many names: complete %v (%v), %d files, %d stats", f.Complete, f.Skipped, files, stats)
	}

	f, files, stats = collect(func(i int) string { return fmt.Sprintf("/l/%d", i) }, func(m *hostfs.MemFS) {
		for i := range accounts {
			m.AddSymlink(fmt.Sprintf("/l/%d", i), "/h")
		}
	})
	if accountsWhole(f) || len(f.Skipped) != 1 || !strings.Contains(f.Skipped[0], "more than 500 startup files") || files != limit || stats > 10*accounts {
		t.Errorf("links to one home: complete %v (%v), %d files, %d stats", f.Complete, f.Skipped, files, stats)
	}

	// As many as allowed are not too many.
	f, files, _ = collect(func(i int) string { return fmt.Sprintf("/e/%d", i) }, func(m *hostfs.MemFS) {
		for i := range accounts {
			m.AddDir(fmt.Sprintf("/e/%d", i), 0o755, 0, 0)
		}
		for i := range limit {
			m.AddFile(fmt.Sprintf("/e/%d/.profile", i), "", 0o644, 0, 0)
		}
	})
	if !accountsWhole(f) || files != limit {
		t.Errorf("as many startup files as allowed: complete %v (%v), %d files", f.Complete, f.Skipped, files)
	}

	// Startup files that cannot be looked at count too, and what is said about them ends.
	f, _, _ = collect(func(i int) string { return fmt.Sprintf("/b/%d", i) }, func(m *hostfs.MemFS) {
		for i := range accounts {
			dir := fmt.Sprintf("/b/%d", i)
			m.AddDir(dir, 0o755, 0, 0).AddSymlink(dir+"/.bashrc", dir+"/.bashrc")
		}
	})
	if accountsWhole(f) || len(f.Skipped) != maxHomeProblems+1 || !strings.HasPrefix(f.Skipped[maxHomeProblems], "more of the homes") {
		t.Errorf("links to themselves: complete %v, %d problems", f.Complete, len(f.Skipped))
	}
}

// A home that could not be looked at is not one that is missing: homes.exists says why, unless another home is really not there.
func TestHomesNotLookedAt(t *testing.T) {
	t.Parallel()
	const bob = "bob:x:1001:1001::/home/bob:/bin/bash\n"
	link := func(m *hostfs.MemFS) {
		m.AddSymlink("/home/bob", "/data/bob").SetOwner("/home/bob", 1001, 1001).AddDir("/data/bob", 0o700, 1001, 1001)
	}
	_, notDir := os.Stat("homes_test.go/x")
	for _, tt := range []struct {
		name, passwd string
		setup        func(*hostfs.MemFS)
		want         engine.Status
		says, not    string
	}{
		{"there", bob, func(m *hostfs.MemFS) { m.AddDir("/home/bob", 0o700, 1001, 1001) }, "PASS", "", ""},
		{"behind a link of the user", bob, link, "ERROR", "/home/bob: owned by uid 1001: symbolic link not owned by root", ""},
		{"behind a link of the user on the way", "bob:x:1001:1001::/home/bob/work:/bin/bash\n", link, "ERROR", "symbolic link not owned by root", ""},
		{"two accounts with that home", bob + "bob2:x:1002:1002::/home/bob/:/bin/bash\n", link, "ERROR", "symbolic link not owned by root", ""},
		{"another home is missing", bob + "eve:x:1003:1003::/home/eve:/bin/bash\n", link, "FAIL", "eve: /home/eve does not exist", "bob"},
		{"not allowed", bob, func(m *hostfs.MemFS) { m.AddDir("/home/bob", 0o700, 1001, 1001).SetError("/home", fs.ErrPermission) }, "ERROR", "permission denied", ""},
		{"missing", bob, func(*hostfs.MemFS) {}, "FAIL", "bob: /home/bob does not exist", ""},
		{"behind a link of root to nothing", bob, func(m *hostfs.MemFS) { m.AddSymlink("/home/bob", "/data/bob") }, "FAIL", "bob: /home/bob does not exist", ""},
		{"below a file", "bob:x:1001:1001::/srv/file/bob:/bin/bash\n", func(m *hostfs.MemFS) {
			m.AddDir("/srv/file", 0o755, 0, 0).SetError("/srv/file", notDir)
		}, "FAIL", "bob: /srv/file/bob does not exist", ""},
		{"behind links of root in a circle", bob, func(m *hostfs.MemFS) { m.AddSymlink("/home/bob", "bob2").AddSymlink("/home/bob2", "bob") }, "FAIL", "bob: /home/bob does not exist", ""},
		{"none set", "bob:x:1001:1001:::/bin/bash\n", link, "FAIL", "bob: no home directory set does not exist", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := fixtureFS(t, "ubuntu-24.04").AddDir("/root", 0o700, 0, 0).AddFile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"+tt.passwd, 0o644, 0, 0)
			tt.setup(m)
			c := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))["homes.exists"]
			if says := fmt.Sprint(c.Reason, c.Evidence); c.Status != tt.want || !strings.Contains(says, tt.says) || tt.not != "" && strings.Contains(says, tt.not) {
				t.Errorf("%s (%s), want %s with %q and without %q", c.Status, says, tt.want, tt.says, tt.not)
			}
		})
	}
}

// TestHomeControls has what the STIG for RHEL 9 asks of home directories, from the files to the result.
func TestHomeControls(t *testing.T) {
	t.Parallel()
	checks := []string{"homes.group", "homes.closed-to-others", "homes.dot-files-mode", "homes.startup-umask", "homes.startup-path"}
	well := func() *hostfs.MemFS {
		return hostfs.NewMemFS().AddFile("/etc/os-release", "ID=rocky\nVERSION_ID=\"9.6\"\n", 0o644, 0, 0).AddFile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/bash\n", 0o644, 0, 0).
			AddDir("/root", 0o550, 0, 0).AddFile("/root/.bashrc", "", 0o600, 0, 0).AddDir("/home/ann", 0o700, 1000, 1000).AddFile("/home/ann/.bashrc", "", 0o600, 1000, 1000)
	}
	without := func(home string) *hostfs.MemFS {
		return hostfs.NewMemFS().AddFile("/etc/os-release", "ID=rocky\nVERSION_ID=\"9.6\"\n", 0o644, 0, 0).AddFile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/bash\n", 0o644, 0, 0).
			AddDir("/root", 0o550, 0, 0).AddFile("/root/.bashrc", "", 0o600, 0, 0).AddDir(home, 0o755, 0, 0)
	}
	const pass, fail, unsure = "PASS PASS PASS PASS PASS", "FAIL FAIL PASS PASS PASS", "ERROR ERROR ERROR ERROR ERROR"
	for _, tt := range []struct {
		name string
		m    *hostfs.MemFS
		live bool
		want string
	}{
		{"all is well", well(), true, pass},
		{"all is well in a mounted root", well(), false, pass},
		{"another group, open to others", well().AddDir("/home/ann", 0o755, 1000, 0), true, fail},
		{"loose files", well().AddFile("/home/ann/.bashrc", "umask 022\nPATH=/opt/x\n", 0o644, 1000, 1000), true, "PASS PASS FAIL FAIL FAIL"},
		{"no home", without("/home"), true, pass},
		{"no home in a mounted root", without("/home"), false, unsure},
		{"an empty home in a mounted root", without("/home/ann"), false, unsure},
		{"no home, and another there, in a mounted root", without("/home/bob"), false, pass},
	} {
		got := scanProfile(t, hostfs.NewTestHost(tt.m, nil, tt.live), "stig-rhel9")
		var statuses []string
		for _, c := range checks {
			statuses = append(statuses, string(got[c].Status))
		}
		if s := strings.Join(statuses, " "); s != tt.want {
			t.Errorf("%s: %s, want %s; %s", tt.name, s, tt.want, got["homes.group"].Reason)
		}
	}
	// A startup file that is not looked at says nothing about the home itself, and leaves the check of startup files undecided.
	for name, tt := range map[string]struct {
		m                 *hostfs.MemFS
		directory, inside engine.Status // homes.exists, homes.group and homes.closed-to-others; homes.startup-files and homes.owner-perms
	}{
		"nothing special":                {well(), "PASS", "PASS"},
		"a link of the user":             {well().AddFile("/home/ann/dot/bashrc", "", 0o666, 1000, 1000).AddSymlink("/home/ann/.bashrc", "dot/bashrc").SetOwner("/home/ann/.bashrc", 1000, 1000), "PASS", "ERROR"},
		"a link of the user, for ~/.ssh": {well().AddFile("/home/ann/d/rc", "", 0o600, 1000, 1000).AddSymlink("/home/ann/.ssh", "d").SetOwner("/home/ann/.ssh", 1000, 1000), "PASS", "ERROR"},
		"a startup directory not listed": {well().AddDir("/home/ann/.bashrc.d", 0o700, 1000, 1000).SetError("/home/ann/.bashrc.d", fs.ErrPermission), "PASS", "ERROR"},
		"a .. in the path": {well().AddFile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nann:x:1000:1000::/srv/l/../ann:/bin/bash\n", 0o644, 0, 0).
			AddDir("/srv/ann", 0o700, 1000, 1000).AddDir("/data/x", 0o755, 0, 0).AddDir("/data/ann", 0o777, 0, 0).AddSymlink("/srv/l", "/data/x"), "ERROR", "ERROR"},
		"a .. in the path of a service":    {well().AddFile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/bash\nsvc:x:14:14::/var/lib/x/../y:/sbin/nologin\n", 0o644, 0, 0), "PASS", "PASS"},
		"a home behind a link of the user": {without("/home/bob").AddDir("/data/ann", 0o700, 1000, 1000).AddSymlink("/home/ann", "/data/ann").SetOwner("/home/ann", 1000, 1000), "ERROR", "ERROR"},
	} {
		got := scanProfile(t, hostfs.NewTestHost(tt.m, nil, true), "stig-rhel9")
		for _, c := range []string{"homes.exists", "homes.group", "homes.closed-to-others"} {
			if got[c].Status != tt.directory {
				t.Errorf("%s: %s is %s (%s), want %s", name, c, got[c].Status, got[c].Reason, tt.directory)
			}
		}
		got = scanChecks(t, builtinEngine(t), hostfs.NewTestHost(tt.m, nil, true))
		for _, c := range []string{"homes.startup-files", "homes.owner-perms"} {
			if got[c].Status != tt.inside {
				t.Errorf("%s: %s is %s (%s), want %s", name, c, got[c].Status, got[c].Reason, tt.inside)
			}
		}
	}
	image := hostfs.NewTestHost(without("/home"), nil, false)
	image.Image = true
	if got := scanProfile(t, image, "stig-rhel9")["homes.group"]; got.Status != "PASS" {
		t.Errorf("an image: %s (%s)", got.Status, got.Reason)
	}
}
