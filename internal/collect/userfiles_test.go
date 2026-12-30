package collect

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The accounts that useradd, chpasswd and chage of Rocky Linux 9 made: ann as the STIG asks, bob with a hash of yescrypt, cid with the ages of
// login.defs as installed, svc with -r, dee with a hash of MD5 and `usermod -L`, eve after `chage -m -1 -M -1`, app without a login shell,
// gus without a password; `groupadd -o -g 1000 twin` and `useradd -D -f 35`.
func rockyAccounts(t *testing.T) *hostfs.MemFS {
	t.Helper()
	return fixtureFS(t, "accounts/rocky-9").AddFile("/etc/nsswitch.conf", "passwd: sss files systemd\ngroup: sss files systemd\nshadow: files\n", 0o644, 0, 0).
		AddDir("/home/ann", 0o700, 1000, 1000)
}

func TestRockyAccounts(t *testing.T) {
	t.Parallel()
	m := rockyAccounts(t)
	var got []string
	for _, e := range shadowOf(t, m, time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)) {
		if !e.System || e.Name == "root" || e.Name == "svc" {
			got = append(got, fmt.Sprintf("%s %s %s %d %d %v", e.Name, e.State, e.Algorithm, e.MinDays, e.MaxDays, e.System))
		}
	}
	slices.Sort(got)
	want := []string{
		"ann set sha512 1 180 false", "app locked  1 180 false", "bob set yescrypt 1 180 false", "cid set sha512 0 99999 false", "dee locked md5 1 180 false",
		"eve set sha512 -1 -1 false", "fay set sha512 7 60 false", "gus locked  0 99999 false", "root locked  0 99999 true", "svc locked  -1 -1 true",
	}
	if !slices.Equal(got, want) {
		t.Errorf("shadow:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	f, err := collect(t, accountsCollector{}, m)
	if err != nil || !f.Complete {
		t.Fatal(err, f.Skipped)
	}
	a := f.Value.(*Accounts)
	var people, shared []string
	for _, u := range a.Users {
		if u.Interactive {
			people = append(people, u.Name)
		}
		if u.NoPrimaryGroup {
			t.Errorf("%s has no primary group", u.Name)
		}
	}
	for _, g := range a.Groups {
		if len(g.SharingGID) > 0 {
			shared = append(shared, g.Name+"="+strings.Join(g.SharingGID, ","))
		}
	}
	if got, want := strings.Join(people, " "), "root ann bob cid svc dee eve fay gus"; got != want {
		t.Errorf("interactive: %s, want %s", got, want)
	}
	if got, want := strings.Join(shared, " "), "ann=ann,twin twin=ann,twin"; got != want {
		t.Errorf("shared: %s, want %s", got, want)
	}

	f, err = collect(t, useraddCollector{}, m)
	if err != nil || !f.Complete {
		t.Fatal(err, f.Skipped)
	}
	if got := fmt.Sprintf("%+v", f.Value.(*Useradd).Inactive); got != "[{Days:35 Valid:true Explicit:true Source:/etc/default/useradd:4}]" {
		t.Error(got)
	}
}

// Which accounts pwck of shadow-utils 4.9 says "no group" about (u1, uc, ud), and what makes the answer unknown.
func TestPrimaryGroup(t *testing.T) {
	t.Parallel()
	passwd := "root:x:0:0::/root:/bin/bash\nu1:x:1001:7777::/home/u1:/bin/bash\nu2:x:1002:0100::/home/u2:/bin/bash\nu7:x:1007:8001::/home/u7:/bin/bash\nu8:x:1008:8002::/:/bin/bash\n" +
		"uc:x:1012:8006::/:/bin/bash\nud:x:1013:8008::/:/bin/bash\nbig:x:1014:4294967396::/:/bin/bash\n"
	group := "root:x:0:\nusers:x:100:\ng1:x:8001\ng2::8002:\n+g6:x:8006:bob\n#g8:x:8008:\nbig:x:4294967396:\n"
	missing := func(group string) (names []string, complete bool) {
		m := hostfs.NewMemFS().AddFile("/etc/nsswitch.conf", "passwd: files\ngroup: files\n", 0o644, 0, 0).AddFile("/etc/passwd", passwd, 0o644, 0, 0).AddFile("/etc/group", group, 0o644, 0, 0)
		f, err := collect(t, accountsCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range f.Value.(*Accounts).Users {
			if u.NoPrimaryGroup {
				names = append(names, u.Name)
			}
		}
		return names, f.Complete
	}
	if got, complete := missing(group); !complete || strings.Join(got, " ") != "u1 uc ud big" {
		t.Errorf("%v, complete %v", got, complete)
	}
	if got, complete := missing(group + "g7:x:7777x:\n"); complete || len(got) != 0 { // the line that cannot be read could be the one
		t.Errorf("%v, complete %v", got, complete)
	}
}

func TestInteractive(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		uid   int64
		shell string
		want  bool
	}{
		{0, "/bin/bash", true}, {26, "/bin/bash", true}, {26, "/sbin/nologin", false}, {5, "/bin/sync", false}, {1000, "/bin/bash", true}, {1000, "", true}, {1000, "/sbin/nologin", false},
		{1000, "/usr/sbin/nologin", false}, {1000, "/bin/false", true}, {1000, "/bin/sync", true}, {999, "/bin/false", false}, {65534, "/sbin/nologin", false}, {4294967294, "/bin/sh", true},
	} {
		if got := interactive(tt.uid, tt.shell); got != tt.want {
			t.Errorf("%d %q: %v", tt.uid, tt.shell, got)
		}
	}
}

// An account that /etc/passwd does not have, or has with two UIDs of which one is a person's, is not taken for one of the system.
func TestShadowSystemAccounts(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/passwd", "root:x:0:0::/root:/bin/bash\na:x:999:9::/:/sbin/nologin\nb:x:1000:9::/:/sbin/nologin\nnobody:x:65534:9::/:/sbin/nologin\ntwo:x:5:5::/:/bin/sh\ntwo:x:1005:5::/:/bin/sh\n"+
		"odd:x: 5:5::/:/bin/sh\nold::6:6::/:/bin/sh\nnew::1006:6::/:/bin/sh\n", 0o644, 0, 0).
		AddFile("/etc/shadow", "root:*:1:0:9:7:::\na:!!:1:0:9:7:::\nb:!!:1:0:9:7:::\nnobody:*:1:0:9:7:::\ntwo:!!:1:0:9:7:::\nodd:!!:1:0:9:7:::\ngone:!!:1:0:9:7:::\n", 0o600, 0, 0)
	entries := shadowOf(t, m, time.Now())
	for name, want := range map[string]bool{"root": true, "a": true, "b": false, "nobody": true, "two": false, "odd": false, "gone": false, "old": true, "new": false} {
		if e, ok := entries[name]; !ok || e.System != want {
			t.Errorf("%s: %v (listed %v), want %v", name, e.System, ok, want)
		}
	}
}

// What useradd -D of shadow-utils 4.9 (Rocky Linux 9) prints for INACTIVE; "!" is a value that it says it ignores.
func TestUseraddInactive(t *testing.T) {
	t.Parallel()
	for content, want := range map[string]string{
		"INACTIVE=35": "35", "INACTIVE=35\n": "35", " INACTIVE=35\n": "-1", "inactive=35\n": "-1", "INACTIVE= 35\n": "35", "INACTIVE=\t35\n": "35", "INACTIVE=35 \n": "!-1", "INACTIVE=35 # x\n": "!-1",
		"INACTIVE=0x23\n": "35", "INACTIVE=043\n": "35", "INACTIVE=+35\n": "35", "INACTIVE=\n": "!-1", "INACTIVE=\"35\"\n": "!-1", "INACTIVE=0\n": "0", "INACTIVE=-1\n": "-1", "INACTIVE=-2\n": "!-1",
		"INACTIVE=-1\nINACTIVE=35\n": "-1 35", "INACTIVE=35\nINACTIVE=-1\n": "35 -1", "INACTIVE=35\nINACTIVE=x\n": "35 !-1", "INACTIVE=35\r\n": "!-1", "INACTIVE=99999999999999999999\n": "!-1",
		"INACTIVE =35\n": "-1", "#INACTIVE=35\n": "-1", "INACTIVE\n": "-1", "INACTIVE=35=3\n": "!-1", "INACTIVE=4294967331\n": "4294967331",
		"#" + strings.Repeat("x", 1022) + "INACTIVE=20\n": "20", "INACTIVE=35\x00zz\nA\x00INACTIVE=99\n": "35", "": "-1",
	} {
		f, err := collect(t, useraddCollector{}, hostfs.NewMemFS().AddFile(useraddFile, content, 0o644, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, d := range f.Value.(*Useradd).Inactive {
			got = append(got, map[bool]string{false: "!"}[d.Valid]+fmt.Sprint(d.Days))
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%.40q: %v, want %s", content, got, want)
		}
	}
	f, err := collect(t, useraddCollector{}, hostfs.NewMemFS())
	if err != nil {
		t.Fatal(err)
	}
	if u := f.Value.(*Useradd); u.Present || len(u.Inactive) != 1 || u.Inactive[0].Explicit || u.Inactive[0].Days != -1 {
		t.Errorf("without the file: %+v", u)
	}
	if _, err := collect(t, useraddCollector{}, hostfs.NewMemFS().AddFile(useraddFile, "", 0o644, 0, 0).SetError(useraddFile, fs.ErrPermission)); err == nil {
		t.Error("no error for a file that cannot be read")
	}
}

func userFilesOf(t *testing.T, m *hostfs.MemFS) (text string, out engine.Facts) {
	t.Helper()
	f, err := collect(t, userFilesCollector{}, m)
	if err != nil {
		t.Fatal(err)
	}
	facts := f.Value.(*UserFiles)
	var lines []string
	for _, l := range facts.Loose {
		lines = append(lines, l.Path+" "+l.Mode)
	}
	for _, s := range slices.Concat(facts.Umask, facts.Path) {
		lines = append(lines, s.Source+" "+s.Problem)
	}
	for _, s := range f.Skipped {
		lines = append(lines, "? "+s)
	}
	slices.Sort(lines)
	slices.Sort(f.Partial)
	return strings.Join(lines, "\n") + "\n", f
}

func TestUserFiles(t *testing.T) {
	t.Parallel()
	// As installed: the files of /etc/skel have the mode 0644, and nothing about the umask or PATH is wrong.
	got, f := userFilesOf(t, rockyAccounts(t))
	want := "/home/ann/.bash_logout 0644\n/home/ann/.bash_profile 0644\n/home/ann/.bashrc 0644\n" +
		"/root/.bash_logout 0644\n/root/.bash_profile 0644\n/root/.bashrc 0644\n/root/.cshrc 0644\n/root/.tcshrc 0644\n"
	if got != want || len(f.Partial) > 0 || !f.Complete {
		t.Errorf("%s\nwant\n%s", got, want)
	}

	m := hostfs.NewMemFS().
		AddFile("/etc/passwd", "root:x:0:0::/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/bash\nfar:x:1001:1001::/srv/far:/bin/bash\napp:x:1002:1002::/srv/app:/sbin/nologin\n"+
			"pg:x:26:26::/var/lib/pg:/bin/bash\nnone:x:1003:1003::/home/none:/bin/bash\n", 0o644, 0, 0).
		AddFile("/root/.bashrc", "umask 022\nPATH=/opt/x:$PATH\n", 0o740, 0, 0).
		AddFile("/root/project/.gitignore", "", 0o644, 0, 0). // as find -maxdepth 2
		AddFile("/root/project/deep/.x", "", 0o644, 0, 0).
		AddFile("/home/.hidden", "", 0o701, 0, 0).
		AddFile("/home/ann/.bashrc", ". ~/.env\n. ~/.missing\numask 077\n", 0o600, 1000, 1000).
		AddFile("/home/ann/.env", "PATH=$PATH:$TOOLS\n", 0o600, 1000, 1000).
		AddFile("/home/ann/.other", "PATH=$PATH:$TOOLS\numask 002\n", 0o600, 1000, 1000).
		AddFile("/home/ann/.bashrc.d/a.sh", "PATH=$PATH:/opt/a\n", 0o644, 1000, 1000).
		AddFile("/home/ann/.setgid", "", 0o2700, 1000, 1000).
		AddFile("/home/ann/visible", "umask 0\n", 0o666, 1000, 1000).
		AddFile("/home/ann/.config/app/.x", "umask 0\n", 0o666, 1000, 1000).
		AddFile("/home/gone/.profile", "umask 027\n", 0o740, 1009, 1009). // of an account that is no more
		AddFile("/srv/far/.profile", "PATH=$PATH:/srv/far/bin:/home/far\n", 0o777, 1001, 1001).
		AddFile("/srv/app/.profile", "umask 0\n", 0o777, 1002, 1002).
		AddFile("/var/lib/pg/.bash_profile", "umask 0022\n", 0o700, 26, 26).
		AddFile("/home/ann/.bash_history", "umask 0\n", 0o600, 1000, 1000)
	got, f = userFilesOf(t, m)
	lines := []string{
		"/home/.hidden 0701", "/home/ann/.bashrc.d/a.sh 0644", "/home/ann/.bashrc.d/a.sh:1 adds /opt/a to PATH", "/home/ann/.other:2 sets the umask 002", "/home/ann/.setgid 2700",
		"/home/gone/.profile:1 sets the umask 027", "/root/project/.gitignore 0644", "/srv/far/.profile 0777", "/srv/far/.profile:1 adds /home/far to PATH",
		"/var/lib/pg/.bash_profile:1 sets the umask 0022", "? /home/ann/.env:1: vmsctl cannot tell what this sets PATH to",
	}
	slices.Sort(lines)
	if want := strings.Join(lines, "\n") + "\n"; got != want || strings.Join(f.Partial, " ") != "path" {
		t.Errorf("%s\nwant\n%s\npartial %v", got, want, f.Partial)
	}
}

func TestUserFilesNotLookedAt(t *testing.T) {
	t.Parallel()
	base := func() *hostfs.MemFS {
		return hostfs.NewMemFS().AddFile("/etc/passwd", "root:x:0:0::/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/bash\n", 0o644, 0, 0).
			AddFile("/home/ann/.profile", "umask 077\n", 0o600, 1000, 1000).AddDir("/root", 0o550, 0, 0)
	}
	const all = "loose path umask"
	for name, tt := range map[string]struct {
		m       *hostfs.MemFS
		partial string
	}{
		"all is well":            {base(), ""},
		"no home":                {base().AddFile("/etc/passwd", "root:x:0:0::/root:/bin/bash\nann:x:1000:1000::/srv/none:/bin/bash\n", 0o644, 0, 0), ""},
		"a home not listed":      {base().SetError("/home/ann", fs.ErrPermission), all},
		"/root not listed":       {base().SetError("/root", fs.ErrPermission), "loose"},
		"a file not read":        {base().SetError("/home/ann/.profile", fs.ErrPermission), "path umask"},
		"a link of the user":     {base().AddFile("/home/ann/dot/bashrc", "", 0o600, 1000, 1000).AddSymlink("/home/ann/.bashrc", "dot/bashrc").SetOwner("/home/ann/.bashrc", 1000, 1000), all},
		"a link to nothing":      {base().AddSymlink("/home/ann/.bashrc", "dot/bashrc"), ""},
		"a link to /dev/null":    {base().AddSymlink("/home/ann/.bashrc", "/dev/null"), ""},
		"a link of another file": {base().AddSymlink("/home/ann/.gitconfig", "dot/gitconfig").SetOwner("/home/ann/.gitconfig", 1000, 1000), ""},
		"a startup directory that is a link of the user": {base().AddFile("/home/ann/rc/a", "umask 0\n", 0o666, 1000, 1000).AddSymlink("/home/ann/.bashrc.d", "rc").SetOwner("/home/ann/.bashrc.d", 1000, 1000), all},
		"a startup directory that is a link to nothing":  {base().AddSymlink("/home/ann/.bashrc.d", "rc").SetOwner("/home/ann/.bashrc.d", 0, 0), ""},
		"a link that only looks like one to /dev/null": {base().AddFile("/home/ann/dev/null", "umask 0\n", 0o600, 1000, 1000).AddDir("/home/ann/a/b/c", 0o700, 1000, 1000).AddSymlink("/home/ann/l", "a/b/c").SetOwner("/home/ann/l", 1000, 1000).
			AddSymlink("/home/ann/.bashrc", "/home/ann/l/../../../dev/null").SetOwner("/home/ann/.bashrc", 1000, 1000), all},
		"a startup file that reads a link of the user": {base().AddFile("/home/ann/dot/aliases", "umask 0\n", 0o600, 1000, 1000).AddSymlink("/home/ann/.aliases", "dot/aliases").SetOwner("/home/ann/.aliases", 1000, 1000).
			AddFile("/home/ann/.bashrc", ". ~/.aliases\n", 0o600, 1000, 1000), "path umask"},
		"too much text":      {base().AddFile("/home/ann/.bashrc", strings.Repeat("#", maxUserText+1), 0o600, 1000, 1000), "path umask"},
		"a large other file": {base().AddFile("/home/ann/.data", strings.Repeat("#", maxOtherText+1), 0o600, 1000, 1000), ""},
		"a large sourced file": {base().AddFile("/home/ann/.data", strings.Repeat("#", maxOtherText+1), 0o600, 1000, 1000).
			AddFile("/home/ann/.bashrc", "source $HOME/.data\n", 0o600, 1000, 1000), "path umask"},
		"a home with .. in its path": {base().AddFile("/etc/passwd", "root:x:0:0::/root:/bin/bash\nann:x:1000:1000::/srv/l/../ann:/bin/bash\n", 0o644, 0, 0), all},
		"a line for NIS": {base().AddFile("/etc/passwd", "root:x:0:0::/root:/bin/bash\n+::::::\n", 0o644, 0, 0).
			AddFile("/etc/nsswitch.conf", "passwd: compat\n", 0o644, 0, 0), all},
		"a malformed account": {base().AddFile("/etc/passwd", "root:x:0:0::/root:/bin/bash\nann:x:a:1000::/home/ann:/bin/bash\n", 0o644, 0, 0), all},
	} {
		got, f := userFilesOf(t, tt.m)
		if strings.Join(f.Partial, " ") != tt.partial || (len(f.Skipped) > 0) != (tt.partial != "") {
			t.Errorf("%s: partial %v, want %q; %s", name, f.Partial, tt.partial, got)
		}
	}
	// A link that can be followed is judged by what it leads to.
	m := base().AddFile("/srv/shared/bashrc", "umask 022\n", 0o644, 0, 0).AddSymlink("/home/ann/.bashrc", "/srv/shared/bashrc")
	if got, _ := userFilesOf(t, m); got != "/home/ann/.bashrc 0644\n/home/ann/.bashrc:1 sets the umask 022\n" {
		t.Error(got)
	}
	m = base().AddFile("/srv/rc/a", "umask 022\n", 0o644, 0, 0).AddSymlink("/home/ann/.bashrc.d", "/srv/rc").
		AddFile("/srv/aliases", "umask 002\nPATH=/opt/token:$PATH\n", 0o600, 0, 0).AddSymlink("/home/ann/.aliases", "/srv/aliases").AddFile("/home/ann/.bashrc", ". ~/.aliases\n", 0o600, 1000, 1000)
	if got, _ := userFilesOf(t, m); got != "/home/ann/.aliases:1 sets the umask 002\n/home/ann/.aliases:2 adds a directory outside of the home directory to PATH\n/home/ann/.bashrc.d/a 0644\n/home/ann/.bashrc.d/a:1 sets the umask 022\n" {
		t.Error(got)
	}
	// The home of an account below /root is read, though the other directories there are not.
	m = base().AddFile("/etc/passwd", "root:x:0:0::/root:/bin/bash\nann:x:1000:1000::/root/ann:/bin/bash\n", 0o644, 0, 0).AddFile("/root/ann/.bashrc", "umask 022\n", 0o600, 1000, 1000).AddFile("/root/x/.bashrc", "umask 022\n", 0o600, 0, 0)
	if got, _ := userFilesOf(t, m); got != "/root/ann/.bashrc:1 sets the umask 022\n" {
		t.Error(got)
	}
	if _, err := collect(t, userFilesCollector{}, hostfs.NewMemFS()); err == nil {
		t.Error("no error without /etc/passwd")
	}
}

// Nothing of what a user has in a startup file comes out but numbers, modes and the paths of directories.
func TestUserFilesTellNoSecret(t *testing.T) {
	t.Parallel()
	lines := []string{
		"export TOKEN=PLANTED", "PATH=$PATH:$(curl -H 'Authorization: PLANTED' https://x.example)", "PATH=/opt/x?token=PLANTED:$PATH", "PATH=PLANTED:$PATH", "PATH=\"/opt/PLANTED dir:$PATH\"",
		"umask PLANTED", "umask $(PLANTED)", "umask u=PLANTED", "umask '022 PLANTED'", "eval 'umask 022 PLANTED'", "PATH=$PATH:~PLANTED/bin", "TOKEN=PLANTED PATH=/opt/x:$PATH cmd --password PLANTED",
		"alias x='PATH=/opt/x cmd -pPLANTED'", "PATH=$HOME/../PLANTED", "PATH=/opt/$PLANTED/x", "PATH=${PATH:+PLANTED}", ". ~/.PLANTED",
	}
	for _, file := range []string{".bashrc", ".cshrc", ".zshrc"} {
		m := hostfs.NewMemFS().AddFile("/etc/passwd", "ann:x:1000:1000::/home/ann:/bin/bash\n", 0o644, 0, 0)
		text := strings.Join(lines, "\n") + "\nsetenv PATH /opt/x=PLANTED:$PATH\nset path = (PLANTED $path)\nset path = ($path $PLANTED)\numask 0PLANTED\nPATH='PLANTED\n"
		got, _ := userFilesOf(t, m.AddFile("/home/ann/"+file, text, 0o644, 1000, 1000))
		if strings.Contains(got, "PLANTED") || !strings.Contains(got, "umask") || !strings.Contains(got, "PATH") {
			t.Errorf("%s: %s", file, got)
		}
	}
}

func FuzzUserStartupFile(f *testing.F) {
	addShellSeeds(f)
	fuzzCollector(f, userFilesCollector{}, "/home/ann/.bashrc", "accounts/rocky-9")
}

func FuzzUserCshFile(f *testing.F) {
	f.Add([]byte("set path = ($path ~/bin)\nif ($uid > 99) umask 022\nsetenv PATH \"$PATH\":/opt/x\n"))
	fuzzCollector(f, userFilesCollector{}, "/home/ann/.cshrc", "accounts/rocky-9")
}

func FuzzUseraddDefaults(f *testing.F) {
	fuzzCollector(f, useraddCollector{}, useraddFile, "accounts/rocky-9")
}

// What a startup file reads in the same home counts as if it were in it, by the rules of the shell that reads it.
func TestUserFilesThatStartupFilesRead(t *testing.T) {
	t.Parallel()
	const cargo = "#!/bin/sh\ncase \":${PATH}:\" in\n    *:\"$HOME/.cargo/bin\":*)\n        ;;\n    *)\n        export PATH=\"$HOME/.cargo/bin:$PATH\"\n        ;;\nesac\n"
	for _, tt := range []struct{ startup, text, file, content, want string }{
		{".bashrc", ". ~/.config/rc", ".config/rc", "umask 000\nPATH=/tmp/x:$PATH", "/home/ann/.config/rc:1 sets the umask 000\n/home/ann/.config/rc:2 adds a directory outside of the home directory to PATH\n"},
		{".bashrc", "source /home/ann/env.sh", "env.sh", "umask 022", "/home/ann/env.sh:1 sets the umask 022\n"},
		{".bashrc", ". /home/ann/.env", ".env", "umask $M", "? /home/ann/.env:1: vmsctl cannot tell what this sets the umask to\n"},
		{".bashrc", ". \"$HOME/.cargo/env\"", ".cargo/env", cargo, ""},
		{".bashrc", "cd; . ./my/env", "my/env", "umask 022", "/home/ann/my/env:1 sets the umask 022\n"},
		{".bashrc", "cd; source env.sh", "env.sh", "umask 022", "/home/ann/env.sh:1 sets the umask 022\n"},
		{".bashrc", "source .aliases", ".aliases", "umask $M", "? /home/ann/.aliases:1: vmsctl cannot tell what this sets the umask to\n"},
		{".bashrc", ". ~ann/env", "env", "umask 022", "/home/ann/env:1 sets the umask 022\n"},
		{".bashrc", ". -- ~/env", "env", "umask 022", "/home/ann/env:1 sets the umask 022\n"},
		{".bashrc", ". ~bob/env", "env", "umask 022", ""}, {".bashrc", ". ~nobody/env", "env", "umask 022", ""},
		{".bashrc", ". \"$rc\"", "$rc", "umask 022", ""},
		{".cshrc", "if ( `umask` == 0 ) then\numask 022\nendif", "x", "", "/home/ann/.cshrc:2 sets the umask 022\n"},
		{".cshrc", "if ( `umask` == 0 ) umask 077", "x", "", ""},
		{".cshrc", "set m = `umask`; umask $m", "x", "", "? /home/ann/.cshrc:1: vmsctl cannot tell what this sets the umask to\n"},
		{".cshrc", "source env", "env", "umask 022", "/home/ann/env:1 sets the umask 022\n"},
		{".bashrc", ":", ".history", "umask 022\nPATH=/opt/x", ""},
		{".bashrc", ":", ".zhistory", "umask 022", ""},
		{".bashrc", ":", ".histfile", "umask 022", ""},
		{".bashrc", ". ~/.history", ".history", "umask 022", "/home/ann/.history:1 sets the umask 022\n"},
		{".bashrc", ". ~/.a", ".a", ". ~/.a\n. ~/.b", ""},
		{".bashrc", ". ~/rc/x", "elsewhere", "umask 0", ""},
		{".bashrc", ". /home/annex/rc", "rc", "umask 0", ""},
		{".zshrc", ". ~/.paths", ".paths", "path=(/opt/x $path)", "/home/ann/.paths:1 adds a directory outside of the home directory to PATH\n"},
		{".bashrc", ". ~/.paths", ".paths", "path=(/opt/x $path)", ""},
		{".login", "source ~/.paths", ".paths", "set path=(/opt/x $path)", "/home/ann/.paths:1 adds a directory outside of the home directory to PATH\n"},
		{".bashrc.d/a.sh", "PATH=\"~/bin:$PATH\"", "x", "", ""},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/passwd", "ann:x:1000:1000::/home/ann:/bin/bash\n", 0o644, 0, 0).
			AddFile("/home/ann/"+tt.startup, tt.text+"\n", 0o600, 1000, 1000).AddFile("/home/ann/"+tt.file, tt.content+"\n", 0o600, 1000, 1000)
		if got, _ := userFilesOf(t, m); strings.TrimSpace(got) != strings.TrimSpace(tt.want) {
			t.Errorf("%s in %s: %q, want %q", tt.text, tt.startup, got, tt.want)
		}
	}
	// Nothing is in the home of an account that has / as its home.
	m := hostfs.NewMemFS().AddFile("/etc/passwd", "ann:x:1000:1000::/:/bin/bash\n", 0o644, 0, 0).AddFile("/.profile", "PATH=/tmp:$PATH\n", 0o600, 0, 0)
	if got, _ := userFilesOf(t, m); got != "/.profile:1 adds /tmp to PATH\n" {
		t.Error(got)
	}
}
