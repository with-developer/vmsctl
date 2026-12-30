package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// scanOne scans fsys with a profile made of the single check c.
func scanOne(t *testing.T, c *Check, svc *fakeCollector, fsys hostfs.FS) CheckResult {
	t.Helper()
	res := scanChecks(t, svc, fsys, time.Minute, c)
	if len(res.Checks) != 1 {
		t.Fatalf("got %d check results", len(res.Checks))
	}
	return res.Checks[0]
}

// scanChecks scans fsys with a profile of one control per check.
func scanChecks(t *testing.T, svc *fakeCollector, fsys hostfs.FS, timeout time.Duration, checks ...*Check) *Result {
	t.Helper()
	content := &Content{Checks: map[string]*Check{}, Profiles: map[string]*Profile{"p": {ID: "p", Revision: 1, Title: "P"}}}
	for i, c := range checks {
		c.Version = max(c.Version, 1)
		c.Title = cmp.Or(c.Title, "T")
		c.Severity = cmp.Or(c.Severity, SeverityLow)
		content.Checks[c.ID] = c
		content.Profiles["p"].Controls = append(content.Profiles["p"].Controls,
			Control{ID: fmt.Sprintf("C-%02d", i+1), Title: "C", Severity: SeverityLow, Checks: []string{c.ID}})
	}
	e, err := New(content, svc)
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.Scan(context.Background(), hostfs.NewTestHost(fsys, nil, false), Options{Profile: "p", CollectorTimeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	validateSchema(t, res)
	return res
}

func byID(res *Result) map[string]CheckResult {
	m := map[string]CheckResult{}
	for _, c := range res.Checks {
		m[c.ID] = c
	}
	return m
}

// text joins a result's reason and evidence texts.
func text(cr CheckResult) string {
	s := cr.Reason
	for _, ev := range cr.Evidence {
		s += " | " + ev.Key + ": " + ev.Text
	}
	return s
}

func badModeHost() *hostfs.MemFS {
	return demoHost().AddFile("/etc/app.conf", "", 0o666, 0, 0)
}

func appConfCheck() *Check {
	return &Check{ID: "x.app-conf", File: &FileSpec{Paths: []string{"/etc/app.conf"}, Owner: []string{"root"}, Mode: "0644", Missing: "error"}}
}

// A file check honors applies like every other kind.
func TestFileCheckApplies(t *testing.T) {
	t.Parallel()
	absent := demoSvc()
	absent.facts.Present = false
	tests := []struct {
		name    string
		applies string
		svc     *fakeCollector
		want    Status
		reason  string
	}{
		{"applies", "svc.present", demoSvc(), StatusFail, ""},
		{"does not apply", "svc.present", absent, StatusNotApplicable, "applies is false"},
		{"cannot tell", "svc.present", &fakeCollector{name: "svc", access: AccessFilesystem, err: errors.New("cannot read svc")}, StatusError, "cannot read svc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := appConfCheck()
			c.Applies = tt.applies
			got := scanOne(t, c, tt.svc, badModeHost())
			if got.Status != tt.want || !strings.Contains(got.Reason, tt.reason) {
				t.Errorf("status %s (%q), want %s mentioning %q", got.Status, got.Reason, tt.want, tt.reason)
			}
		})
	}
}

// A symbolic link to a missing target is not a missing file: it can fail,
// but never pass or be not applicable.
func TestFileCheckDanglingSymlink(t *testing.T) {
	t.Parallel()
	tests := []struct {
		missing string
		link    bool
		want    Status
		text    string
	}{
		{"pass", false, StatusPass, "does not exist"},
		{"pass", true, StatusError, "symbolic link to /tmp/x, which does not exist"},
		{"not_applicable", true, StatusError, "symbolic link to /tmp/x"},
		{"fail", true, StatusFail, "symbolic link to /tmp/x"},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("missing %s, link %v", tt.missing, tt.link), func(t *testing.T) {
			m := demoHost()
			if tt.link {
				m.AddSymlink("/etc/ld.so.preload", "/tmp/x")
			}
			c := &Check{ID: "x.preload", File: &FileSpec{Paths: []string{"/etc/ld.so.preload"}, Owner: []string{"root"}, Mode: "0644", Missing: tt.missing}}
			got := scanOne(t, c, demoSvc(), m)
			text := got.Reason
			for _, ev := range got.Evidence {
				text += " " + ev.Text
			}
			if got.Status != tt.want || !strings.Contains(text, tt.text) {
				t.Errorf("status %s (%q), want %s mentioning %q", got.Status, text, tt.want, tt.text)
			}
		})
	}
}

// A link to /dev/null masks a file (systemd units, blanked configuration):
// it is absent in effect, and /dev/null's mode (0666) is not the file's. The
// link is recognized without /dev existing, as in a mounted image.
func TestFileCheckMasked(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, path, target, missing string
		want                        Status
	}{
		{"masked unit", "/etc/systemd/system/getty.service", "/dev/null", "pass", StatusPass},
		{"relative link", "/etc/systemd/system/getty.service", "../../../dev/null", "pass", StatusPass},
		{"required file masked", "/etc/systemd/system/getty.service", "/dev/null", "fail", StatusFail},
		{"a link through a link", "/etc/systemd/system/getty.service", "d/../../../dev/null", "pass", StatusFail}, // /srv/dev/null
		{"link to a writable file", "/etc/systemd/system/getty.service", "/srv/getty.service", "pass", StatusFail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := demoHost().AddSymlink(tt.path, tt.target).AddFile("/srv/getty.service", "", 0o666, 0, 0).
				AddSymlink("/etc/systemd/system/d", "/srv/a/b/c").AddDir("/srv/a/b/c", 0o755, 0, 0).AddFile("/srv/dev/null", "", 0o666, 0, 0)
			c := &Check{ID: "x.units", File: &FileSpec{Paths: []string{"/etc/systemd/system/*.service"}, Owner: []string{"root"}, Mode: "0755", Missing: tt.missing, NoMatch: "pass"}}
			got := scanOne(t, c, demoSvc(), m)
			if got.Status != tt.want {
				t.Errorf("status %s (%q), want %s", got.Status, text(got), tt.want)
			}
			if strings.HasSuffix(tt.target, "/dev/null") && tt.name != "a link through a link" && !strings.Contains(text(got), "masked") {
				t.Errorf("evidence %q does not say the file is masked", text(got))
			}
		})
	}
	// A device that is not reached through a link to /dev/null is a file
	// like any other.
	m := demoHost().AddSpecial("/etc/systemd/system/odd.service", fs.ModeDevice|fs.ModeCharDevice, 0o666, 0, 0)
	c := &Check{ID: "x.units", File: &FileSpec{Paths: []string{"/etc/systemd/system/*.service"}, Owner: []string{"root"}, Mode: "0755", Missing: "pass", NoMatch: "pass"}}
	if got := scanOne(t, c, demoSvc(), m); got.Status != StatusFail {
		t.Errorf("device: %s (%q), want FAIL", got.Status, text(got))
	}
}

// dead_links_to: a link to a missing file in one of the directories is a missing file, as long as only root can create
// that file. In any other place, and when someone else can write a directory on the way, it stays an error.
func TestFileCheckDeadLinks(t *testing.T) {
	t.Parallel()
	const link, units = "/etc/systemd/system/app.service", "/usr/lib/systemd/system"
	tests := []struct {
		name, target string
		host         func(*hostfs.MemFS)
		want         Status
	}{
		{"into the directory", units + "/app.service", nil, StatusPass},
		{"relative", "../../../usr/lib/systemd/system/app.service", nil, StatusPass},
		{"through a link of root", "/lib/systemd/system/app.service", func(m *hostfs.MemFS) { m.AddSymlink("/lib", "usr/lib") }, StatusPass},
		{"through a second dead link", units + "/alias.service", func(m *hostfs.MemFS) { m.AddSymlink(units+"/alias.service", "app.service") }, StatusPass},
		{"another directory of root", "/usr/lib/app.service", nil, StatusError},
		{"below the directory", units + "/gone/app.service", nil, StatusError},
		{"the directory of a user", units + "/app.service", func(m *hostfs.MemFS) { m.AddDir(units, 0o755, 1000, 0) }, StatusError},
		{"a directory that a group can write", units + "/app.service", func(m *hostfs.MemFS) { m.AddDir(units, 0o775, 0, 50) }, StatusError},
		{"a parent that everyone can write", units + "/app.service", func(m *hostfs.MemFS) { m.AddDir("/usr/lib", 0o1777, 0, 0) }, StatusError},
		{"the directory is itself a link elsewhere", units + "/app.service",
			func(m *hostfs.MemFS) { m.AddDir("/srv/units", 0o755, 0, 0).AddSymlink(units, "/srv/units") }, StatusError},
		{"through a link of a user", "/srv/lib/systemd/system/app.service",
			func(m *hostfs.MemFS) { m.AddSymlink("/srv/lib", "/usr/lib").SetOwner("/srv/lib", 1000, 0) }, StatusError},
		{"through a link in a user's directory", "/home/user/app.service", func(m *hostfs.MemFS) {
			m.AddDir("/home/user", 0o755, 1000, 0).AddSymlink("/home/user/app.service", units+"/app.service")
		}, StatusError},
		{"a loop", link, nil, StatusError},
		{"up from a missing directory", "/gone/../usr/lib/systemd/system/app.service", nil, StatusError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := demoHost().AddDir(units, 0o755, 0, 0)
			if tt.host != nil {
				tt.host(m)
			}
			m.AddSymlink(link, tt.target)
			spec := FileSpec{Paths: []string{"/etc/systemd/system/*.service", link}, Owner: []string{"root"}, Mode: "0755", Missing: "pass", NoMatch: "pass", DeadLinksTo: []string{units}}
			got := scanOne(t, &Check{ID: "x.units", File: &spec}, demoSvc(), m)
			if got.Status != tt.want {
				t.Errorf("%s (%q), want %s", got.Status, text(got), tt.want)
			}
			if tt.want == StatusPass && !strings.Contains(text(got), "which does not exist") {
				t.Errorf("the evidence %q does not say that the target is missing", text(got))
			}
			// Without the key, the link is an error wherever it leads.
			spec.DeadLinksTo = nil
			if got := scanOne(t, &Check{ID: "x.units", File: &spec}, demoSvc(), m); got.Status != StatusError {
				t.Errorf("without dead_links_to: %s (%q), want ERROR", got.Status, text(got))
			}
		})
	}
}

// Only the link itself may be dead: a directory on the way that is a link to a missing target may get any content.
func TestFileCheckDeadLinkOnTheWay(t *testing.T) {
	t.Parallel()
	m := demoHost().AddDir("/usr/lib/systemd/system", 0o755, 0, 0).AddSymlink("/etc/systemd/system/app.service.d", "/usr/lib/systemd/system/app.service.d")
	spec := FileSpec{Paths: []string{"/etc/systemd/system/app.service.d/x.conf"}, Mode: "0755", Missing: "pass", DeadLinksTo: []string{"/usr/lib/systemd/system"}}
	if got := scanOne(t, &Check{ID: "x.units", File: &spec}, demoSvc(), m); got.Status != StatusError {
		t.Errorf("%s (%q), want ERROR", got.Status, text(got))
	}
}

// The limit in the evidence has only the special bits that the file has: "0775 exceeds 3755" would read as nonsense.
func TestFileCheckShownLimit(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		perm       uint32
		mode, want string
	}{
		{0o775, "3755", "mode 0775 exceeds 0755"},
		{0o2775, "3755", "mode 2775 exceeds 2755"},
		{0o4755, "3755", "mode 4755 exceeds 0755"},
		{0o666, "0640", "mode 0666 exceeds 0640"},
	} {
		m := demoHost().AddFile("/etc/x", "", tt.perm, 0, 0)
		got := scanOne(t, &Check{ID: "x.mode", File: &FileSpec{Paths: []string{"/etc/x"}, Mode: tt.mode, Missing: "error"}}, demoSvc(), m)
		if got.Status != StatusFail || !strings.HasSuffix(text(got), tt.want) {
			t.Errorf("%s (%q), want FAIL with %q", got.Status, text(got), tt.want)
		}
	}
}

func TestFileDeadLinksToIsValidated(t *testing.T) {
	t.Parallel()
	for dir, valid := range map[string]bool{"/usr/lib/systemd/system": true, "usr/lib": false, "/usr/lib/": false, "/usr/*/systemd": false, "": false} {
		p := &problems{file: "x"}
		validateFile(p, &FileSpec{Paths: []string{"/etc/x"}, Mode: "0644", Missing: "pass", DeadLinksTo: []string{dir}})
		if (len(p.errs) == 0) != valid {
			t.Errorf("dead_links_to %q: %v", dir, p.errs)
		}
	}
}

// blockingFS hangs on one path, like a stat on a dead NFS mount.
type blockingFS struct {
	hostfs.FS
	path    string
	release chan struct{}
}

func (b *blockingFS) Stat(name string) (hostfs.FileInfo, error) {
	if name == b.path {
		<-b.release
	}
	return b.FS.Stat(name)
}

// File I/O happens in a collector, so a hung path costs one collector
// timeout and an ERROR for the checks that name it, not the whole scan.
func TestFileCheckIOIsBounded(t *testing.T) {
	// Not parallel: it depends on time.
	m := badModeHost().AddFile("/etc/other.conf", "", 0o666, 0, 0)
	fsys := &blockingFS{FS: m, path: "/etc/app.conf", release: make(chan struct{})}
	t.Cleanup(func() { close(fsys.release) })
	other := &Check{ID: "x.other-conf", File: &FileSpec{Paths: []string{"/etc/other.conf"}, Mode: "0644", Missing: "error"}}
	start := time.Now()
	got := byID(scanChecks(t, demoSvc(), fsys, 100*time.Millisecond, appConfCheck(), other))
	if c := got["x.app-conf"]; c.Status != StatusError || !strings.Contains(c.Reason, "/etc/app.conf: not observed before the collector timeout") {
		t.Errorf("hung path: %s (%q), want ERROR", c.Status, c.Reason)
	}
	if c := got["x.other-conf"]; c.Status != StatusFail {
		t.Errorf("other path: %s (%q), want FAIL", c.Status, text(c))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("scan took %s", d)
	}
}

// A symbolic link to a missing target on the way to a path, or to a glob's
// directory, is not a missing file: creating the target creates the file.
func TestFileCheckDanglingDirectory(t *testing.T) {
	t.Parallel()
	m := demoHost().
		AddSymlink("/etc/sudoers.d", "/tmp/attacker").
		AddSymlink("/etc/cron.daily", "/tmp/attacker")
	tests := []struct {
		name string
		spec FileSpec
		want Status
		text string
	}{
		{"path, missing pass", FileSpec{Paths: []string{"/etc/sudoers.d/evil"}, Mode: "0440", Missing: "pass"}, StatusError,
			"/etc/sudoers.d/evil: /etc/sudoers.d is a symbolic link to /tmp/attacker, which does not exist"},
		{"path, not applicable", FileSpec{Paths: []string{"/etc/sudoers.d/evil"}, Mode: "0440", Missing: "not_applicable"}, StatusError, "/etc/sudoers.d is a symbolic link"},
		{"path, missing fail", FileSpec{Paths: []string{"/etc/sudoers.d/evil"}, Mode: "0440", Missing: "fail"}, StatusFail, "/etc/sudoers.d is a symbolic link"},
		{"glob, no match pass", FileSpec{Paths: []string{"/etc/cron.daily/*"}, Mode: "0755", Missing: "error", NoMatch: "pass"}, StatusError,
			"/etc/cron.daily: symbolic link to /tmp/attacker, which does not exist"},
		{"real missing directory", FileSpec{Paths: []string{"/etc/nothing.d/x"}, Mode: "0440", Missing: "pass"}, StatusPass, "does not exist"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := tt.spec
			got := scanOne(t, &Check{ID: "x.path", File: &spec}, demoSvc(), m)
			if got.Status != tt.want || !strings.Contains(text(got), tt.text) {
				t.Errorf("%s (%q), want %s mentioning %q", got.Status, text(got), tt.want, tt.text)
			}
		})
	}
}

// One check's bad pattern is rejected when rules load, and the files of
// other checks stay observable.
func TestFilePatternsAreValidated(t *testing.T) {
	t.Parallel()
	p := &problems{file: "x"}
	validateFile(p, &FileSpec{Paths: []string{"/etc/[a/b]"}, Mode: "0644", Missing: "error", NoMatch: "pass"})
	if p.err() == nil {
		t.Error("an invalid glob element was accepted")
	}
}

// skip_names must be file name patterns, and only for globs.
func TestFileSkipNamesAreValidated(t *testing.T) {
	t.Parallel()
	for _, f := range []FileSpec{
		{Paths: []string{"/etc/x.d/*"}, Mode: "0644", Missing: "error", NoMatch: "pass", SkipNames: []string{"[a"}},
		{Paths: []string{"/etc/x.d/*"}, Mode: "0644", Missing: "error", NoMatch: "pass", SkipNames: []string{"a/*"}},
		{Paths: []string{"/etc/x.d/*"}, Mode: "0644", Missing: "error", NoMatch: "pass", SkipNames: []string{""}},
		{Paths: []string{"/etc/x"}, Mode: "0644", Missing: "error", SkipNames: []string{"*~"}},
	} {
		p := &problems{file: "x"}
		validateFile(p, &f)
		if p.err() == nil {
			t.Errorf("%+v was accepted", f)
		}
	}
	p := &problems{file: "x"}
	validateFile(p, &FileSpec{Paths: []string{"/etc/x.d/*"}, Mode: "0644", Missing: "error", NoMatch: "pass", SkipNames: []string{"*.*", "*~"}})
	if err := p.err(); err != nil {
		t.Error(err)
	}
}

// skip_names leaves out the matches of a glob that the reading program skips;
// when nothing else matches, no_match decides. A literal path is never skipped.
func TestFileSkipNames(t *testing.T) {
	t.Parallel()
	check := func(paths ...string) *Check {
		return &Check{ID: "x.dropins", File: &FileSpec{Paths: paths, Owner: []string{"root"}, Mode: "0640",
			Missing: "fail", NoMatch: "not_applicable", SkipNames: []string{"*.*", "*~"}}}
	}
	skipped := func() *hostfs.MemFS {
		return demoHost().
			AddFile("/etc/x.d/a.conf", "", 0o666, 0, 0).
			AddFile("/etc/x.d/a~", "", 0o666, 1000, 0).
			AddSymlink("/etc/x.d/b.swp", "/nowhere")
	}
	tests := []struct {
		name  string
		fsys  hostfs.FS
		paths []string
		want  Status
	}{
		{"only skipped names", skipped(), []string{"/etc/x.d/*"}, StatusNotApplicable},
		{"a name that is read", skipped().AddFile("/etc/x.d/admins", "", 0o440, 0, 0), []string{"/etc/x.d/*"}, StatusPass},
		{"a literal path", skipped(), []string{"/etc/x.d/a.conf", "/etc/x.d/*"}, StatusFail},
	}
	for _, tt := range tests {
		if got := scanOne(t, check(tt.paths...), demoSvc(), tt.fsys); got.Status != tt.want {
			t.Errorf("%s: %s (%q), want %s", tt.name, got.Status, text(got), tt.want)
		}
	}
	// Without skip_names, a glob's wildcards match hidden names, as they always did.
	hidden := demoHost().AddFile("/etc/x.d/.admins", "", 0o666, 0, 0)
	c := check("/etc/x.d/*")
	c.File.SkipNames = nil
	if got := scanOne(t, c, demoSvc(), hidden); got.Status != StatusFail {
		t.Errorf("hidden file without skip_names: %s (%q), want FAIL", got.Status, text(got))
	}
}

// Owner and group names resolve from the host's files, whatever their
// size; without the files they cannot be resolved, which is not a FAIL.
func TestFileCheckNames(t *testing.T) {
	t.Parallel()
	var members []string
	for i := range 9000 {
		members = append(members, fmt.Sprintf("user%05d", i))
	}
	long := demoHost().
		AddFile("/etc/passwd", "root:x:0:0::/root:/bin/bash\nsyslog:x:104:110::/:/usr/sbin/nologin\n", 0o644, 0, 0).
		AddFile("/etc/group", "root:x:0:\nadm:x:4:syslog\nstaff:x:50:"+strings.Join(members, ",")+"\n", 0o644, 0, 0).
		AddFile("/var/log/syslog", "", 0o640, 104, 4)
	noGroup := hostfs.NewMemFS().
		AddFile("/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n", 0o644, 0, 0).
		AddFile("/etc/passwd", "root:x:0:0::/root:/bin/bash\n", 0o644, 0, 0).
		AddFile("/var/log/syslog", "", 0o640, 0, 4)
	check := func() *Check {
		return &Check{ID: "x.syslog", File: &FileSpec{Paths: []string{"/var/log/syslog"}, Owner: []string{"root", "syslog"}, Group: []string{"adm"}, Missing: "error"}}
	}
	if got := scanOne(t, check(), demoSvc(), long); got.Status != StatusPass {
		t.Errorf("long group line: %s (%q)", got.Status, text(got))
	}
	res := scanChecks(t, demoSvc(), noGroup, time.Minute, check())
	if got := res.Checks[0]; got.Status != StatusError || !strings.Contains(got.Reason, `cannot resolve "adm"`) {
		t.Errorf("no /etc/group: %s (%q), want ERROR", got.Status, text(got))
	}
	for _, run := range res.Collectors {
		if run.Name == "files" && (run.Complete || !strings.Contains(strings.Join(run.Skipped, ";"), "/etc/group")) {
			t.Errorf("files collector run %+v does not report the missing /etc/group", run)
		}
	}
}

// What the file collector could not see is reported in a stable order.
func TestFileCollectorSkippedIsDeterministic(t *testing.T) {
	t.Parallel()
	var first string
	for range 20 {
		m := demoHost()
		var checks []*Check
		for _, d := range []string{"a", "b", "c", "d"} {
			m.AddDir("/srv/"+d, 0o755, 0, 0).SetError("/srv/"+d, fs.ErrPermission)
			checks = append(checks, &Check{ID: "x." + d, File: &FileSpec{Paths: []string{"/srv/" + d + "/*"}, Mode: "0644", Missing: "error", NoMatch: "pass"}})
		}
		for _, run := range scanChecks(t, demoSvc(), m, time.Minute, checks...).Collectors {
			if run.Name != "files" {
				continue
			}
			got := strings.Join(run.Skipped, "|")
			if first == "" {
				first = got
			} else if got != first {
				t.Fatalf("skipped order changed:\n%s\n%s", first, got)
			}
		}
	}
}

// Many unobservable files give a short, deduplicated reason.
func TestFileCheckReasonIsBounded(t *testing.T) {
	t.Parallel()
	m := demoHost()
	for i := range 300 {
		p := fmt.Sprintf("/etc/cron.d/job%03d", i)
		m.AddSymlink(p, "/etc/hostname").SetOwner(p, 1000, 1000)
	}
	c := &Check{ID: "x.cron", File: &FileSpec{Paths: []string{"/etc/cron.d/*"}, Owner: []string{"root"}, Mode: "0644", Missing: "error", NoMatch: "pass"}}
	got := scanOne(t, c, demoSvc(), m)
	if got.Status != StatusError || len(got.Reason) > maxReasonLen || !strings.Contains(got.Reason, "and 295 more") {
		t.Errorf("status %s, reason (%d bytes) %q", got.Status, len(got.Reason), got.Reason)
	}
}

func TestExpectEvidence(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, expect string
		want         Status
		evidence     []string
	}{
		{"absent map key", `has(svc.config.foo) && svc.config.foo.value == "x"`, StatusFail,
			[]string{"svc.config.foo: not set"}},
		{"a setting keeps its source", `svc.config.permitrootlogin.value == "yes"`, StatusFail,
			[]string{`svc.config.permitrootlogin = "no" (explicit)`}},
		{"map membership", `"PASS_MAX_DAYS" in svc.config && svc.present`, StatusPass,
			[]string{"svc.config has PASS_MAX_DAYS, permitrootlogin", "svc.present = true"}},
		{"optional keys, shown when they are there", `svc.config[?"foo"].?value.orValue("no") == "no" && svc.config.?permitrootlogin.?value.orValue("") == "yes"`, StatusFail,
			[]string{`svc.config["permitrootlogin"] = "no" (explicit)`}},
		{"an optional key next to one that has to be there", `svc.config[?"foo"].?value.orValue("no") == "no" && svc.config["foo"].value == "yes"`, StatusError, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scanOne(t, &Check{ID: "x.expect", Expect: tt.expect}, demoSvc(), demoHost())
			var texts []string
			for _, ev := range got.Evidence {
				texts = append(texts, ev.Text)
				if tt.name == "a setting keeps its source" && ev.Source != "/etc/svc.conf:3" {
					t.Errorf("source %q, want /etc/svc.conf:3", ev.Source)
				}
			}
			if tt.want == StatusError && got.Reason != `svc.config["foo"] is not set and its default is not known` {
				t.Errorf("reason %q", got.Reason)
			}
			if got.Status != tt.want || strings.Join(texts, "|") != strings.Join(tt.evidence, "|") {
				t.Errorf("status %s, evidence %q; want %s, %q", got.Status, texts, tt.want, tt.evidence)
			}
		})
	}
}

// A map key that a string parameter names shows as its value in the evidence.
func TestExpectEvidenceParamKey(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		key      string
		want     Status
		evidence string
	}{
		{"permitrootlogin", StatusFail, `svc.config["permitrootlogin"] = "no" (explicit)`},
		{"foo", StatusFail, `svc.config["foo"]: not set`},
		{"PASS_MAX_DAYS", StatusPass, `svc.config["PASS_MAX_DAYS"] = "75" (explicit)`},
		{"", StatusFail, ""}, // a parameter that is not set names no key
	} {
		c := &Check{
			ID:     "x.param-key",
			Params: map[string]ParamSpec{"key": {Type: "string", Default: tt.key}},
			Expect: `params.key in svc.config && svc.config[params.key].value != "no"`,
		}
		got := scanOne(t, c, demoSvc(), demoHost())
		var texts []string
		for _, ev := range got.Evidence {
			texts = append(texts, ev.Text)
		}
		if got.Status != tt.want || strings.Join(texts, "|") != tt.evidence {
			t.Errorf("key %s: status %s, evidence %q; want %s, %q", tt.key, got.Status, texts, tt.want, tt.evidence)
		}
	}
}

// An expression that reads a setting's source or explicit flag shows the
// whole setting, value included, in the evidence.
func TestExpectEvidenceWholeSetting(t *testing.T) {
	t.Parallel()
	c := &Check{
		ID:     "x.setting-fields",
		Expect: `svc.config.permitrootlogin.explicit && svc.config.permitrootlogin.source.startsWith("/etc/ssh/") && svc.config.permitrootlogin.value == "no"`,
	}
	got := scanOne(t, c, demoSvc(), demoHost())
	var texts []string
	for _, ev := range got.Evidence {
		texts = append(texts, ev.Text)
	}
	if want := []string{`svc.config.permitrootlogin = "no" (explicit)`}; got.Status != StatusFail || !slices.Equal(texts, want) {
		t.Errorf("status %s, evidence %q; want FAIL, %q", got.Status, texts, want)
	}
}

// A "why" field is evidence only when it says something.
func TestExpectEvidenceSkipsEmptyWhy(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		why  string
		want []string
	}{
		{"", []string{"svc.present = true"}},
		{"nothing counts a failed login", []string{"svc.present = true", `svc.why = "nothing counts a failed login"`}},
	} {
		svc := demoSvc()
		svc.facts.Why = tt.why
		got := scanOne(t, &Check{ID: "x.why", Expect: `svc.present && svc.why == ""`}, svc, demoHost())
		var texts []string
		for _, ev := range got.Evidence {
			texts = append(texts, ev.Text)
		}
		if !slices.Equal(texts, tt.want) {
			t.Errorf("why %q: evidence %q, want %q", tt.why, texts, tt.want)
		}
	}
}

// A failing expect check with a failure sentence shows it before the values of
// the paths it read; a passing one shows only those values.
func TestExpectFailureSentence(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		expect string
		want   Status
		first  string
	}{
		{"!svc.present", StatusFail, "Nothing is set."},
		{"svc.present", StatusPass, "svc.present = true"},
	} {
		got := scanOne(t, &Check{ID: "x.failure", Expect: tt.expect, Failure: "Nothing is set."}, demoSvc(), demoHost())
		if got.Status != tt.want || len(got.Evidence) == 0 || got.Evidence[0].Text != tt.first {
			t.Errorf("%s: status %s, evidence %+v; want %s first %q", tt.expect, got.Status, got.Evidence, tt.want, tt.first)
		}
	}
}

func TestTruncateKeepsUTF8(t *testing.T) {
	t.Parallel()
	s := strings.Repeat("가", 10) // 3 bytes each
	if got := truncate(s, 7); got != "가가…" {
		t.Errorf("truncate = %q", got)
	}
	if got := truncate("short", 10); got != "short" {
		t.Errorf("truncate = %q", got)
	}
}

func TestReservedCollectorNames(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"files", "host"} {
		if _, err := New(&Content{Checks: map[string]*Check{}, Profiles: map[string]*Profile{}}, &fakeCollector{name: name}); err == nil {
			t.Errorf("collector %q accepted", name)
		}
	}
}

// A file that two patterns reach through a linked directory is judged and shown once, by the path that comes first. A link to a file
// is a name of its own.
func TestFileCheckSameFileOnce(t *testing.T) {
	t.Parallel()
	m := demoHost().AddFile("/usr/lib/units/a.service", "", 0o666, 0, 0).AddSymlink("/lib", "usr/lib").AddSymlink("/usr/lib/units/b.service", "a.service").
		AddFile("/opt/units/a.service", "", 0o666, 0, 0)
	spec := &FileSpec{Paths: []string{"/usr/lib/units/*.service", "/lib/units/*.service", "/lib/units/a.service", "/opt/units/a.service"}, Mode: "0644", Missing: "pass", NoMatch: "pass"}
	got := scanOne(t, &Check{ID: "x.units", File: spec}, demoSvc(), m)
	var keys []string
	for _, e := range got.Evidence {
		keys = append(keys, e.Key)
	}
	if want := []string{"/opt/units/a.service", "/usr/lib/units/a.service", "/usr/lib/units/b.service"}; got.Status != StatusFail || !slices.Equal(keys, want) {
		t.Errorf("%s with %q, want FAIL with %q", got.Status, keys, want)
	}
}

func TestRootGroupWriteIsValidated(t *testing.T) {
	t.Parallel()
	for mode, ok := range map[string]bool{"0755": true, "0775": false, "": false} {
		p := &problems{}
		validateFile(p, &FileSpec{Paths: []string{"/etc/x"}, Owner: []string{"root"}, Mode: mode, Missing: "pass", RootGroupWrite: true})
		if (len(p.errs) == 0) != ok {
			t.Errorf("mode %q: %v", mode, p.errs)
		}
	}
	// Without a collector that knows who can write a file, the check cannot be decided: the engine refuses it.
	c := &Check{ID: "x.units", Version: 1, Title: "T", Severity: SeverityLow, File: &FileSpec{Paths: []string{"/etc/x"}, Mode: "0755", Missing: "pass", RootGroupWrite: true}}
	if _, err := New(&Content{Checks: map[string]*Check{c.ID: c}}, demoSvc()); err == nil || !strings.Contains(err.Error(), "root_group_write") {
		t.Errorf("err = %v", err)
	}
}

// pathPerms is a check that takes all it says from its parameters.
func pathPerms() *Check {
	str := func(def string) ParamSpec { return ParamSpec{Type: "string", Default: def} }
	return &Check{
		ID: "x.path-perms", Version: 1, Title: "T", Severity: SeverityLow, Applies: `params.paths != ""`,
		Params: map[string]ParamSpec{"paths": str(""), "owner": str(""), "group": str(""), "mode": str(""), "missing": str("error")},
		File:   &FileSpec{Paths: []string{"params.paths"}, Owner: []string{"params.owner"}, Group: []string{"params.group"}, Mode: "params.mode", Missing: "params.missing"},
	}
}

// What a file check gets from parameters is held to what a check that says it itself is, and to less: names of files, not patterns, and
// none of the kernel's interfaces. A profile that asks for anything else does not load, and a scan that gets there says ERROR.
func TestFileCheckParamsAreValidated(t *testing.T) {
	t.Parallel()
	for name, params := range map[string]map[string]any{
		"a pattern":               {"paths": "/etc/*", "owner": "root"},
		"a pattern in brackets":   {"paths": "/etc/ssh/ssh_host_[er]*", "owner": "root"},
		"a relative path":         {"paths": "etc/passwd", "owner": "root"},
		"up a directory":          {"paths": "/etc/../proc/1/environ", "owner": "root"},
		"under /proc":             {"paths": "/etc/group,/proc/1/environ", "owner": "root"},
		"/dev itself":             {"paths": "/dev", "owner": "root"},
		"under /sys":              {"paths": "/sys/kernel/debug", "owner": "root"},
		"too many":                {"paths": "/a,/b,/c,/d,/e,/f,/g,/h,/i,/j,/k", "owner": "root"},
		"no path":                 {"paths": " , ", "owner": "root"},
		"nothing asked":           {"paths": "/etc/group"},
		"an owner that is empty":  {"paths": "/etc/group", "owner": " ", "mode": "0644"},
		"an empty element":        {"paths": "/etc/group", "owner": "root,"},
		"a mode that is not one":  {"paths": "/etc/group", "mode": "rw"},
		"an unknown missing":      {"paths": "/etc/group", "mode": "0644", "missing": "ignore"},
		"a reference as the path": {"paths": "params.owner", "owner": "root"},
	} {
		c := pathPerms()
		pr := &Profile{ID: "p", Revision: 1, Title: "P", Controls: []Control{{ID: "C-1", Title: "C", Severity: SeverityLow, Checks: []string{c.ID}, Params: map[string]map[string]any{c.ID: params}}}}
		if err := validateProfile("p.yaml", pr, map[string]*Check{c.ID: c}); err == nil {
			t.Errorf("%s: the profile was accepted", name)
		}
		for k, v := range params {
			c.Params[k] = ParamSpec{Type: "string", Default: v}
		}
		got := scanOne(t, c, demoSvc(), demoHost())
		if got.Status != StatusError || !strings.Contains(got.Reason, "parameters:") {
			t.Errorf("%s: %s (%q), want ERROR for the parameters", name, got.Status, text(got))
		}
	}
	for name, change := range map[string]func(*Check){
		"a parameter that does not exist": func(c *Check) { c.File.Mode = "params.modes" },
		"a number":                        func(c *Check) { c.Params["mode"] = ParamSpec{Type: "int", Default: 644, Stricter: "lower"} },
	} {
		c := pathPerms()
		change(c)
		if err := validateCheck("x/path-perms.yaml", c); err == nil || !strings.Contains(err.Error(), "which is not a string parameter") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// One check with the parameters of two controls is two results, each about its own file.
func TestFileCheckParamsOfTwoControls(t *testing.T) {
	t.Parallel()
	c := pathPerms()
	control := func(id string, params map[string]any) Control {
		return Control{ID: id, Title: "C", Severity: SeverityLow, Checks: []string{c.ID}, Params: map[string]map[string]any{c.ID: params}}
	}
	content := &Content{Checks: map[string]*Check{c.ID: c}, Profiles: map[string]*Profile{"p": {ID: "p", Revision: 1, Title: "P", Controls: []Control{
		control("mode", map[string]any{"paths": "/etc/app.conf", "mode": "0644"}),
		control("owner", map[string]any{"paths": "/etc/app.conf", "owner": "root"}),
		control("none", map[string]any{"paths": "/etc/none", "owner": "root", "missing": "not_applicable"}),
	}}}}
	e, err := New(content, demoSvc())
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.Scan(t.Context(), hostfs.NewTestHost(badModeHost(), nil, false), Options{Profile: "p"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Status{"mode": StatusFail, "owner": StatusPass, "none": StatusNotApplicable}
	for _, ctl := range res.Controls {
		if ctl.Status != want[ctl.ID] {
			t.Errorf("%s: %s, want %s", ctl.ID, ctl.Status, want[ctl.ID])
		}
	}
}

// Links in the paths of parameters: root's lead to what is judged, another user's are not followed, and one to /dev/null is no file.
func TestFileCheckParamsAndLinks(t *testing.T) {
	t.Parallel()
	const p = "/var/log/messages"
	for _, tt := range []struct {
		name string
		host func(*hostfs.MemFS)
		want Status
	}{
		{"to a file of a user", func(m *hostfs.MemFS) { m.AddSymlink(p, "/srv/m").AddFile("/srv/m", "", 0o600, 1000, 0) }, StatusFail},
		{"to a file of root", func(m *hostfs.MemFS) { m.AddSymlink(p, "/srv/m").AddFile("/srv/m", "", 0o600, 0, 0) }, StatusPass},
		{"to /dev/null", func(m *hostfs.MemFS) { m.AddSymlink(p, "/dev/null") }, StatusNotApplicable},
		{"to nothing", func(m *hostfs.MemFS) { m.AddSymlink(p, "/srv/m") }, StatusError},
		{"a user's, to a file of root", func(m *hostfs.MemFS) {
			m.AddSymlink(p, "/srv/m").SetOwner(p, 1000, 0).AddFile("/srv/m", "", 0o600, 0, 0)
		}, StatusError},
		{"a directory on the way is a dead link", func(m *hostfs.MemFS) { m.AddSymlink("/var/log", "/srv/log") }, StatusError},
	} {
		c, m := pathPerms(), demoHost()
		for k, v := range map[string]string{"paths": p, "owner": "root", "mode": "0640", "missing": "not_applicable"} {
			c.Params[k] = ParamSpec{Type: "string", Default: v}
		}
		tt.host(m)
		if got := scanOne(t, c, demoSvc(), m); got.Status != tt.want {
			t.Errorf("%s: %s (%q), want %s", tt.name, got.Status, text(got), tt.want)
		}
	}
}

// In a mounted root an empty directory can be where a file system goes that nobody mounted: neither its owner and mode nor a file that is
// missing from it says anything about the host. A running host and a container image have what they show.
func TestFileCheckEmptyIsUnmounted(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, path string
		host       func(*hostfs.MemFS)
		want       Status // in a mounted root, where the check asks
		elsewhere  Status
	}{
		{"an empty directory", "/var/log", func(m *hostfs.MemFS) { m.AddDir("/var/log", 0o755, 0, 0) }, StatusError, StatusPass},
		{"an empty directory that everyone can write", "/var/log", func(m *hostfs.MemFS) { m.AddDir("/var/log", 0o777, 0, 0) }, StatusError, StatusFail},
		{"a directory with something in it", "/var/log", func(m *hostfs.MemFS) { m.AddFile("/var/log/x", "", 0o600, 0, 0) }, StatusPass, StatusPass},
		{"a link to an empty directory", "/var/log", func(m *hostfs.MemFS) { m.AddSymlink("/var/log", "/srv/log").AddDir("/srv/log", 0o755, 0, 0) }, StatusError, StatusPass},
		{"a file below an empty directory", "/boot/grub2/grub.cfg", func(m *hostfs.MemFS) { m.AddDir("/boot", 0o755, 0, 0) }, StatusError, StatusNotApplicable},
		{"a file missing where others are", "/boot/grub2/grub.cfg", func(m *hostfs.MemFS) { m.AddFile("/boot/vmlinuz", "", 0o600, 0, 0) }, StatusNotApplicable, StatusNotApplicable},
		{"the directory cannot be listed", "/var/log", func(m *hostfs.MemFS) {
			m.AddFile("/var/log/x", "", 0o600, 0, 0).SetError("/var/log", fs.ErrPermission)
		}, StatusError, StatusPass},
	} {
		for target, want := range map[string]Status{"mounted root": tt.want, "without the key": tt.elsewhere, "running": tt.elsewhere, "image": tt.elsewhere} {
			c := &Check{ID: "x.path", Version: 1, Title: "T", Severity: SeverityLow,
				File: &FileSpec{Paths: []string{tt.path}, Owner: []string{"root"}, Mode: "0755", Missing: "not_applicable", EmptyIsUnmounted: target != "without the key"}}
			e, err := New(&Content{Checks: map[string]*Check{c.ID: c}, Profiles: map[string]*Profile{"p": {ID: "p", Revision: 1, Title: "P",
				Controls: []Control{{ID: "C", Title: "C", Severity: SeverityLow, Checks: []string{c.ID}}}}}}, demoSvc())
			if err != nil {
				t.Fatal(err)
			}
			m := demoHost()
			tt.host(m)
			h := hostfs.NewTestHost(m, nil, target == "running")
			h.Image = target == "image"
			res, err := e.Scan(t.Context(), h, Options{Profile: "p"})
			if err != nil {
				t.Fatal(err)
			}
			if got := res.Checks[0]; got.Status != want {
				t.Errorf("%s, %s: %s (%q), want %s", tt.name, target, got.Status, text(got), want)
			}
		}
	}
}
