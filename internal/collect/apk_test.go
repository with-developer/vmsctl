package collect

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

const apkInstalled = "/lib/apk/db/installed"

func collectPackages(t *testing.T, m hostfs.FS) (*Packages, engine.Facts, error) {
	t.Helper()
	f, err := packagesCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		return nil, f, err
	}
	return f.Value.(*Packages), f, nil
}

// The fixtures are the databases of alpine:3.22 (apk-tools 2), with
// busybox-extras, openssh-server and dpkg added, and of alpine:3.23 (apk-tools 3).
// The dpkg package brings an empty status file, which must not hide apk's.
func TestPackagesApk(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		tree  string
		count int
		want  map[string]string
	}{
		{"alpine-3.22", 27, map[string]string{"busybox-extras": "1.37.0-r24", "openssh-server": "10.0_p1-r12", "dpkg": "1.22.15-r0", "musl": "1.2.5-r13"}},
		{"alpine-3.23", 16, map[string]string{"alpine-baselayout": "3.7.2-r0"}},
	} {
		p, err := packagesFacts(t, hostfs.NewTestHost(fixtureFS(t, tt.tree), nil, false))
		if err != nil {
			t.Fatal(err)
		}
		if p.Manager != "apk" || len(p.Installed) != tt.count {
			t.Errorf("%s: manager %q, %d packages, want %d", tt.tree, p.Manager, len(p.Installed), tt.count)
		}
		for name, version := range tt.want {
			if v := p.Installed[name]; len(v) != 1 || v[0].Version != version || v[0].Arch != "aarch64" || v[0].State != "installed" ||
				!strings.HasPrefix(v[0].Source, apkInstalled+":") {
				t.Errorf("%s: %s = %+v, want version %s", tt.tree, name, v, version)
			}
		}
	}
}

// A database that is cut within a package, or has something else in it, is an
// error, never a shorter list.
func TestPackagesApkDamaged(t *testing.T) {
	t.Parallel()
	whole := loadTree(t, "alpine-3.23")[apkInstalled]
	for name, tt := range map[string]struct{ data, want string }{
		"empty":                   {"", "lists no packages"},
		"only empty lines":        {"\n\n\n", "lists no packages"},
		"cut in a field":          {whole[:len(whole)/2], "cut short"},
		"cut before the last end": {strings.TrimSuffix(whole, "\n"), "cut short"},
		"cut in a field name":     {whole + "C", "not a field"},
		"not a database":          {"PK\x03\x04\n", "not a field"},
		"zeros":                   {strings.Repeat("\x00", 4096), "not a field"},
		"no name":                 {"V:1-r0\nA:noarch\n\n", "line 1: a package without a name"},
		"no version":              {"P:a\n\n", "line 1: a package without a name or a version"},
		"a lost end":              {"P:a\nV:1-r0\nP:b\nV:1-r0\n\n", "line 3: a second P: field"},
		"a line too long":         {"P:a\nV:1-r0\nD:" + strings.Repeat("x", 2<<20) + "\n\n", "line 3"},
		"too many packages":       {strings.Repeat("P:a\nV:1\n\n", maxApkPackages+1), "more than 200000 packages"},
	} {
		if p, _, err := collectPackages(t, hostfs.NewMemFS().AddFile(apkInstalled, tt.data, 0o644, 0, 0)); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %+v, err %v; want an error mentioning %q", name, p, err, tt.want)
		}
	}
	if _, _, err := collectPackages(t, hostfs.NewMemFS().AddFile(apkInstalled, whole, 0o600, 0, 0).SetError(apkInstalled, os.ErrPermission)); err == nil {
		t.Error("an unreadable database gave facts")
	}
}

func TestPackagesApkBroken(t *testing.T) {
	t.Parallel()
	p, _, err := collectPackages(t, hostfs.NewMemFS().AddFile(apkInstalled,
		"P:a\nV:1-r0\nf:s\n\nP:b\nV:1-r0\nf:S\n\n", 0o644, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if a, b := p.Installed["a"][0].State, p.Installed["b"][0].State; a != "broken" || b != "installed" {
		t.Errorf("states %q and %q, want broken (its script failed) and installed (S only says which digest it has)", a, b)
	}
}

// A database larger than a plain read allows is still read.
func TestPackagesApkBig(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	for i := 0; b.Len() < hostfs.MaxReadSize+1<<20; i++ {
		fmt.Fprintf(&b, "P:pkg%d\nV:1-r0\nA:x86_64\n%s\n", i, strings.Repeat("R:"+strings.Repeat("x", 200)+"\n", 10))
	}
	p, f, err := collectPackages(t, hostfs.NewMemFS().AddFile(apkInstalled, b.String(), 0o644, 0, 0))
	if err != nil || !f.Complete || len(p.Installed) < 8000 {
		t.Fatalf("complete %v, err %v", f.Complete, err)
	}
}

// Which database is read when there are several (Packages.Manager), and when
// the list of one could be hiding packages of another.
func TestPackagesSeveralDatabases(t *testing.T) {
	t.Parallel()
	const (
		apk  = "P:musl\nV:1.2.5-r10\nA:x86_64\n\n"
		apk2 = "P:musl\nV:1.2.5-r9\nA:x86_64\n\n"
		dpkg = "Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2\n"
	)
	rpmData, _ := rpmFixture(t)
	rpm := string(rpmData)
	const rpmdb = "/var/lib/rpm/rpmdb.sqlite"
	for name, tt := range map[string]struct {
		files   map[string]string
		links   map[string]string
		manager string // "" wants an error
		note    string // what the facts are incomplete for, "" when complete
	}{
		"apk alone":                          {files: map[string]string{apkInstalled: apk}, manager: "apk"},
		"apk in /usr/lib":                    {files: map[string]string{"/usr/lib/apk/db/installed": apk}, manager: "apk"},
		"apk with /usr merged":               {files: map[string]string{"/usr/lib/apk/db/installed": apk}, links: map[string]string{"/lib": "usr/lib"}, manager: "apk"},
		"two different apk databases":        {files: map[string]string{apkInstalled: apk, "/usr/lib/apk/db/installed": apk2}, manager: "apk", note: "/usr/lib/apk/db/installed"},
		"apk and an empty volume":            {files: map[string]string{apkInstalled: apk, "/lib/apk/db-uvol/installed": ""}, manager: "apk"},
		"apk and a volume":                   {files: map[string]string{apkInstalled: apk, "/lib/apk/db-uvol/installed": apk2}, manager: "apk", note: "/lib/apk/db-uvol/installed"},
		"an empty apk and one in /usr/lib":   {files: map[string]string{apkInstalled: "", "/usr/lib/apk/db/installed": apk}, manager: "apk"},
		"apk and an empty dpkg":              {files: map[string]string{apkInstalled: apk, dpkgStatus: ""}, manager: "apk"},
		"apk and dpkg":                       {files: map[string]string{apkInstalled: apk, dpkgStatus: dpkg}, manager: "apk", note: dpkgStatus},
		"apk and rpm":                        {files: map[string]string{apkInstalled: apk, rpmdb: rpm}, manager: "apk", note: rpmdb},
		"apk and a damaged rpm":              {files: map[string]string{apkInstalled: apk, rpmdb: "x"}, manager: "apk", note: rpmdb},
		"an empty apk and dpkg":              {files: map[string]string{apkInstalled: "", dpkgStatus: dpkg}, manager: "dpkg"},
		"a damaged apk and dpkg":             {files: map[string]string{apkInstalled: "P:a\n", dpkgStatus: dpkg}},
		"rpm and an empty dpkg (EPEL)":       {files: map[string]string{rpmdb: rpm, dpkgStatus: ""}, manager: "rpm"},
		"rpm and a dpkg that lists packages": {files: map[string]string{rpmdb: rpm, dpkgStatus: dpkg}, manager: "dpkg", note: rpmdb},
	} {
		m := hostfs.NewMemFS()
		for p, data := range tt.files {
			m.AddFile(p, data, 0o644, 0, 0)
		}
		for p, target := range tt.links {
			m.AddSymlink(p, target)
		}
		p, f, err := collectPackages(t, m)
		switch {
		case tt.manager == "":
			if err == nil {
				t.Errorf("%s: %s facts, want an error", name, p.Manager)
			}
		case err != nil:
			t.Errorf("%s: %v", name, err)
		case p.Manager != tt.manager || len(p.Installed) == 0 || f.Complete != (tt.note == ""):
			t.Errorf("%s: manager %q, %d packages, complete %v (%v)", name, p.Manager, len(p.Installed), f.Complete, f.Skipped)
		case tt.note != "" && (len(f.Skipped) != 1 || !strings.Contains(f.Skipped[0], tt.note)):
			t.Errorf("%s: skipped %q, want one note about %s", name, f.Skipped, tt.note)
		}
	}
}

// changingFS is a live system on which apk replaces its database after the
// first read of it.
type changingFS struct {
	hostfs.FS
	reads int
	next  string
}

func (c *changingFS) ReadFile(name string) ([]byte, error) {
	data, err := c.FS.ReadFile(name)
	if err == nil && strings.HasSuffix(name, "/apk/db/installed") {
		if c.reads++; c.reads > 1 {
			return []byte(c.next), nil
		}
	}
	return data, err
}

// One file that changes between its two paths is not two databases.
func TestPackagesApkReplacedWhileRead(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/usr/lib/apk/db/installed", "P:a\nV:1-r0\n\n", 0o644, 0, 0).AddSymlink("/lib", "usr/lib")
	db, f, err := readApk(context.Background(), &changingFS{FS: m, next: "P:a\nV:1-r0\n\nP:b\nV:1-r0\n\n"})
	if err != nil || db != apkInstalled || !f.Complete || len(f.Value.(*Packages).Installed) != 2 {
		t.Errorf("%s: %+v, err %v; want the two packages of the new file, complete", db, f, err)
	}
}

// The databases are among the files that the image loader keeps while there is
// room, also when they are large.
func TestApkDatabasesAreReadOften(t *testing.T) {
	t.Parallel()
	for _, name := range apkDatabases {
		if !hostfs.ImageReadOften(name, 20<<20) {
			t.Errorf("%s is not among them", name)
		}
	}
}
