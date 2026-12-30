package collect

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// What an entry trusts, as iruserok of glibc 2.41 answered for a host that the file does not name.
func TestRhostsEntries(t *testing.T) {
	t.Parallel()
	for line, want := range map[string]bool{
		"+":                   true, // the same user, from every host
		"+ +":                 true,
		"+\t+\r":              true,
		"+ alice":             true,
		"+ +@admins":          true,
		"+ # all":             true, // there are no comments after an entry
		"web1 +":              true,
		"+@hosts +":           true,
		"  + +":               true, // glibc stops reading there, other programs do not
		"":                    false,
		"# + +":               false,
		"  # +":               false,
		"web1":                false,
		"web1 alice":          false,
		"web1 alice + +":      false, // only two words are read
		"+@hosts":             false,
		"+@hosts +@admins":    false,
		"+ -alice":            false,
		"-web1 +":             false,
		"-":                   false,
		"web+1 +alice":        false,
		"PLANTED PLANTEDUSER": false,
	} {
		if got := trustsAnyone(line); got != want {
			t.Errorf("%q: %v, want %v", line, got, want)
		}
	}
}

func rhostsText(files []RhostsFile) string {
	var out []string
	for _, f := range files {
		out = append(out, strings.Join(append([]string{f.Path, f.Mode}, f.Anyone...), " "))
	}
	return strings.Join(out, ", ")
}

func TestRhosts(t *testing.T) {
	t.Parallel()
	const passwd = "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/srv/bob/:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\nempty:x:5:5:::\n"
	for name, tc := range map[string]struct {
		build         func(m *hostfs.MemFS)
		system, homes string
		partial       []string
	}{
		"nothing":          {func(*hostfs.MemFS) {}, "", "", nil},
		"hosts.equiv":      {func(m *hostfs.MemFS) { m.AddFile("/etc/hosts.equiv", "web1\n+ +\n", 0o600, 0, 0) }, "/etc/hosts.equiv 0600 /etc/hosts.equiv:2", "", nil},
		"root":             {func(m *hostfs.MemFS) { m.AddFile("/root/.rhosts", "web1 alice\n", 0o644, 0, 0) }, "/root/.rhosts 0644", "", nil},
		"a home in /home":  {func(m *hostfs.MemFS) { m.AddFile("/home/alice/.rhosts", "+\n", 0o600, 1000, 1000) }, "", "/home/alice/.rhosts 0600 /home/alice/.rhosts:1", nil},
		"a home of nobody": {func(m *hostfs.MemFS) { m.AddFile("/home/old/.rhosts", "", 0o600, 5, 5) }, "", "/home/old/.rhosts 0600", nil},
		"a home elsewhere": {func(m *hostfs.MemFS) { m.AddFile("/srv/bob/.rhosts", "web1 +\n", 0o600, 1001, 1001) }, "", "/srv/bob/.rhosts 0600 /srv/bob/.rhosts:1", nil},
		"root's home": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/passwd", "root:x:0:0::/var/root:/bin/sh\n", 0o644, 0, 0).AddFile("/var/root/.rhosts", "+\n", 0o600, 0, 0)
		}, "/var/root/.rhosts 0600 /var/root/.rhosts:1", "", nil},
		"blanked": {func(m *hostfs.MemFS) {
			m.AddSymlink("/root/.rhosts", "/dev/null").AddSymlink("/home/alice/.rhosts", "../../dev/null")
		}, "", "", nil},
		"a directory":         {func(m *hostfs.MemFS) { m.AddDir("/root/.rhosts", 0o700, 0, 0) }, "/root/.rhosts 0700", "", nil},
		"a link to nothing":   {func(m *hostfs.MemFS) { m.AddSymlink("/etc/hosts.equiv", "/etc/none") }, "", "", []string{"system"}},
		"a home that dangles": {func(m *hostfs.MemFS) { m.AddSymlink("/srv/bob", "/mnt/bob") }, "", "", []string{"homes"}},
		"content unreadable": {func(m *hostfs.MemFS) {
			m.AddFile("/home/alice/.rhosts", "+\n", 0o600, 1000, 1000).SetError("/home/alice/.rhosts", fs.ErrPermission)
		}, "", "/home/alice/.rhosts 0600", []string{"homes"}},
		"/home unreadable":  {func(m *hostfs.MemFS) { m.AddDir("/home", 0o700, 0, 0).SetError("/home", fs.ErrPermission) }, "", "", []string{"homes"}},
		"/root unreadable":  {func(m *hostfs.MemFS) { m.AddDir("/root", 0o700, 0, 0).SetError("/root", fs.ErrPermission) }, "", "", []string{"system"}},
		"passwd unreadable": {func(m *hostfs.MemFS) { m.SetError("/etc/passwd", fs.ErrPermission) }, "", "", []string{"homes", "system"}},
		"passwd broken":     {func(m *hostfs.MemFS) { m.AddFile("/etc/passwd", passwd+"PLANTED\n", 0o644, 0, 0) }, "", "", []string{"homes"}},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/passwd", passwd, 0o644, 0, 0)
		tc.build(m)
		got, err := collect(t, rhostsCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		r := got.Value.(*Rhosts)
		slices.Sort(got.Partial)
		if rhostsText(r.System) != tc.system || rhostsText(r.Homes) != tc.homes || !slices.Equal(got.Partial, tc.partial) || (len(tc.partial) > 0) != (len(got.Skipped) > 0) {
			t.Errorf("%s: system %q, homes %q, partial %v, %v", name, rhostsText(r.System), rhostsText(r.Homes), got.Partial, got.Skipped)
		}
	}
	// Without /etc/passwd there are no accounts, and /home is all there is.
	if got, err := collect(t, rhostsCollector{}, hostfs.NewMemFS()); err != nil || len(got.Partial) > 0 {
		t.Errorf("no passwd: %+v, %v", got, err)
	}
}

func FuzzRhosts(f *testing.F) {
	f.Add([]byte("web1\n+ alice\n"))
	fuzzCollector(f, rhostsCollector{}, "/etc/hosts.equiv", "debian-12")
}
