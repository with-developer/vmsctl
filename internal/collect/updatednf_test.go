package collect

import (
	"io/fs"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The values are what dnf-automatic 4.14 and yum-cron 3.4.3 read from the same lines.
func TestAutomaticBooleans(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ line, dnf, yum string }{
		{"apply_updates = yes", "yes", "yes"},
		{"apply_updates=TRUE", "yes", "yes"},
		{"apply_updates = 1", "yes", "yes"},
		{"apply_updates = on", "yes", "not a boolean"},
		{"apply_updates = \"yes\"", "yes", "not a boolean"},
		{"apply_updates = no", "no", "no"},
		{"apply_updates = off", "no", "not a boolean"},
		{"apply_updates = ys", "not a boolean", "not a boolean"},
		{"apply_updates = yes # all", "not a boolean", "not a boolean"},
		{"apply_updates = yes ; all", "not a boolean", "yes"},
		{"apply_updates = yes\n  no", "not a boolean", "not a boolean"},
		{"apply_updates = no\napply_updates = yes", "yes", "yes"},
		{"apply_updates = yes\n[email]\napply_updates = no", "yes", "yes"},
		{"Apply_Updates : yes", "error", "yes"},
		{"#apply_updates = yes", "", ""},
	} {
		m := hostfs.NewMemFS().AddFile(dnfAutomatic, "[commands]\n"+tt.line+"\n", 0o644, 0, 0).
			AddFile(yumCron, "[commands]\n"+tt.line+"\n", 0o644, 0, 0).AddFile(yumCronJob, "x", 0o755, 0, 0).
			AddFile("/etc/os-release", "ID=almalinux\nVERSION_ID=9\n", 0o644, 0, 0)
		u, complete, skipped := updatesOf(t, m)
		if !complete || len(skipped) != 0 {
			t.Errorf("%q: %v", tt.line, skipped)
		}
		for name, c := range map[string]struct {
			got  Automatic
			want string
		}{"dnf": {u.Dnf, tt.dnf}, "yum": {u.Yum, tt.yum}} {
			if got := c.got.Settings["apply_updates"].Value; c.want != "error" && (got != c.want || c.got.Problem != "") || c.want == "error" && c.got.Problem == "" {
				t.Errorf("%s, %q: %q (%q), want %q", name, tt.line, got, c.got.Problem, c.want)
			}
		}
	}
}

func rpmHost(t *testing.T, release string) *hostfs.MemFS {
	t.Helper()
	return fixtureFS(t, "updates/alma-9").AddFile("/etc/os-release", release, 0o644, 0, 0)
}

func TestDnfAutomaticProblem(t *testing.T) {
	t.Parallel()
	const alma, stream = "ID=almalinux\nVERSION_ID=\"9.6\"\n", "ID=centos\nVERSION_ID=\"9\"\n"
	const amazon, repo = "ID=amzn\nVERSION_ID=\"2023\"\n", "/etc/yum.repos.d/amazonlinux.repo"
	const commands = "[commands]\napply_updates = yes\n"
	for _, tt := range []struct {
		name, release string
		files         map[string]string
		want          string
	}{
		{"as installed", alma, nil, ""},
		{"only security updates", alma, map[string]string{dnfAutomatic: commands + "upgrade_type = security\n"}, ""},
		{"only security updates on CentOS", stream, map[string]string{dnfAutomatic: commands + "upgrade_type = security\n"}, "CentOS"},
		{"every update on CentOS", stream, nil, ""},
		{"a line that is no setting", alma, map[string]string{dnfAutomatic: commands + "junk\n"}, dnfAutomatic + " cannot be parsed"},
		{"a value that goes on after a comment", alma, map[string]string{dnfAutomatic: "[base]\nexcludepkgs = a\n# note\n  b\n"}, dnfAutomatic + " cannot be parsed"},
		{"a setting before a section", alma, map[string]string{dnfAutomatic: "apply_updates = yes\n"}, "cannot be parsed"},
		{"a dnf.conf with an error", alma, map[string]string{dnfConf: "junk\n"}, dnfConf + " cannot be parsed"},
		{"no dnf.conf", alma, map[string]string{dnfConf: ""}, ""},
		{"Amazon Linux at one release", amazon, map[string]string{repo: "[x]\nmirrorlist=https://x/$releasever/y\n"}, "releasever"},
		{"Amazon Linux at the latest", amazon, map[string]string{repo: "[x]\nmirrorlist=https://x/$releasever/y\n", "/etc/dnf/vars/releasever": "latest\n"}, ""},
		{"another dnf.conf", alma, map[string]string{dnfAutomatic: commands + "base_config_file = /etc/x\n"}, "?"},
		{"the same dnf.conf", alma, map[string]string{dnfAutomatic: commands + "base_config_file = /etc/dnf/dnf.conf\n"}, ""},
		{"Amazon Linux with other repositories", amazon, map[string]string{repo: "[x]\nbaseurl=https://x/y\n"}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := rpmHost(t, tt.release)
			for name, body := range tt.files {
				m.AddFile(name, body, 0o644, 0, 0)
			}
			checkProblem(t, m, "dnf_automatic.problem", tt.want, func(u *Updates) string { return u.Dnf.Problem })
		})
	}
	// What cannot be read is not "no problem".
	for _, name := range []string{dnfAutomatic, dnfConf, "/etc/os-release", repo, "/etc/dnf/vars/releasever"} {
		m := rpmHost(t, amazon).AddFile(repo, "[x]\nmirrorlist=https://x/$releasever/y\n", 0o644, 0, 0).AddFile("/etc/dnf/vars/releasever", "latest\n", 0o644, 0, 0)
		m.SetError(name, fs.ErrPermission)
		checkProblem(t, m, "dnf_automatic.problem", "?", func(u *Updates) string { return u.Dnf.Problem })
	}
}

func TestYumCronProblem(t *testing.T) {
	t.Parallel()
	problem := func(u *Updates) string { return u.Yum.Problem }
	host := func() *hostfs.MemFS {
		return fixtureFS(t, "updates/centos-7").AddFile("/etc/os-release", "ID=centos\nVERSION_ID=\"7\"\n", 0o644, 0, 0).AddFile(yumCronJob, "x", 0o755, 0, 0)
	}
	checkProblem(t, host(), "yum_cron.problem", "", problem)
	checkProblem(t, host().AddFile(yumCronJob, "x", 0o644, 0, 0), "yum_cron.problem", "is not executable", problem)
	checkProblem(t, fixtureFS(t, "updates/centos-7"), "yum_cron.problem", "does not exist", problem)
	checkProblem(t, host().AddFile(yumCron, "[commands]\nupdate_cmd = security\n", 0o644, 0, 0), "yum_cron.problem", "CentOS", problem)
	checkProblem(t, host().AddFile(yumConf, "[main]\nexclude=*\njunk\n", 0o644, 0, 0), "yum_cron.problem", "?", problem)
}

// The excludes of dnf.conf and of [base] add up in dnf-automatic; those of [base] replace the others in yum-cron.
func TestExcludes(t *testing.T) {
	t.Parallel()
	db, _ := rpmFixture(t)
	for _, tt := range []struct {
		name       string
		main, base string
		dnf, yum   string // "" when something is left, "*" when everything is excluded, "?" when that is not known
	}{
		{"nothing", "", "", "", ""},
		{"everything", "exclude=*", "", "*", "*"},
		{"some packages", "exclude=kernel*, glibc", "", "", ""},
		{"every package, in two patterns", "exclude=[l-z]*,\n  [!l-z]*", "", "*", "*"},
		{"every package, by architecture", "exclude=*.x86_64 *.aarch64 *.noarch gpg-pubkey*", "", "*", "*"},
		{"one architecture", "exclude=*.i686", "", "", ""},
		{"a class of characters", "exclude=[[:alnum:]]*", "", "?", "?"},
		{"in the section of the tool", "", "exclude=*", "*", "*"},
		{"in both", "exclude=[l-z]*", "exclude=[!l-z]*", "*", ""},
		{"cleared", "exclude=*", "exclude=", "", ""},
		{"cleared before, in the order of dnf", "", "excludepkgs=\nexclude=*\nexcludepkgs=", "*", "*"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/os-release", "ID=almalinux\nVERSION_ID=9\n", 0o644, 0, 0).
			AddFile(dnfConf, "[main]\n"+tt.main+"\n", 0o644, 0, 0).AddFile(yumConf, "[main]\n"+tt.main+"\n", 0o644, 0, 0).
			AddFile(dnfAutomatic, "[base]\n"+tt.base+"\n", 0o644, 0, 0).AddFile(yumCron, "[base]\n"+tt.base+"\n", 0o644, 0, 0).
			AddFile(yumCronJob, "x", 0o755, 0, 0).AddFile("/var/lib/rpm/rpmdb.sqlite", string(db), 0o644, 0, 0)
		for name, c := range map[string]struct {
			field string
			want  string
			of    func(*Updates) string
		}{
			"dnf": {"dnf_automatic.problem", tt.dnf, func(u *Updates) string { return u.Dnf.Problem }},
			"yum": {"yum_cron.problem", tt.yum, func(u *Updates) string { return u.Yum.Problem }},
		} {
			t.Run(tt.name+", "+name, func(t *testing.T) {
				if c.want == "*" {
					c.want = "every installed package is excluded"
				}
				checkProblem(t, m, c.field, c.want, c.of)
			})
		}
	}
}
