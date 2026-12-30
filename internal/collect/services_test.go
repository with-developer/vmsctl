package collect

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

func servicesFacts(t *testing.T, fsys hostfs.FS) (*Services, bool, []string) {
	t.Helper()
	f := servicesCollect(t, hostfs.NewTestHost(fsys, nil, false))
	return f.Value.(*Services), f.Complete, f.Skipped
}

func servicesCollect(t *testing.T, h *hostfs.Host) engine.Facts {
	t.Helper()
	f, err := servicesCollector{}.Collect(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestServicesDebian(t *testing.T) {
	t.Parallel()
	s, complete, skipped := servicesFacts(t, fixtureFS(t, "debian-12"))
	if !complete || !s.Systemd {
		t.Fatalf("complete %v (%v), systemd %v", complete, skipped, s.Systemd)
	}
	ssh := s.Units["ssh.service"]
	if !ssh.Enabled || ssh.File != "/lib/systemd/system/ssh.service" || ssh.Source != "/etc/systemd/system/multi-user.target.wants/ssh.service" || ssh.Exec != "/usr/sbin/sshd" {
		t.Errorf("ssh.service = %+v", ssh)
	}
	if len(s.Active) != 0 {
		t.Errorf("active = %v under --root", s.Active)
	}
	if a := s.Units["sshd.service"]; a.AliasOf != "ssh.service" {
		t.Errorf("sshd.service = %+v, want an alias of ssh.service", a)
	}
	if u := s.Units["ssh.socket"]; u.Enabled || u.File == "" {
		t.Errorf("ssh.socket = %+v, want a file that is not enabled", u)
	}
	if u := s.Units["rpcbind.socket"]; !u.Enabled {
		t.Errorf("rpcbind.socket = %+v", u)
	}
	// tftpd-hpa has only an init script, started from rc2.d.
	if sv := s.SysV["tftpd-hpa"]; !sv.Enabled || sv.Source != "/etc/rc2.d/S01tftpd-hpa" {
		t.Errorf("sysv tftpd-hpa = %+v", sv)
	}
	if _, ok := s.Units["tftpd-hpa.service"]; ok {
		t.Error("tftpd-hpa has no unit file on Debian 12")
	}
	var names []string
	for _, svc := range s.Inetd {
		names = append(names, svc.Name+"/"+svc.Protocol)
	}
	if got := strings.Join(names, " "); got != "telnet/tcp shell/tcp login/tcp exec/tcp finger/tcp" {
		t.Errorf("inetd = %s", got)
	}
	if tel := s.Inetd[0]; tel.Server != "/usr/sbin/tcpd" || tel.Args != "/usr/sbin/telnetd" || tel.User != "root" || !strings.HasPrefix(tel.Source, "/etc/inetd.conf:") {
		t.Errorf("telnet = %+v", tel)
	}
	if len(s.Xinetd) != 0 {
		t.Errorf("xinetd = %+v", s.Xinetd)
	}
}

func TestServicesRocky9(t *testing.T) {
	t.Parallel()
	s, complete, _ := servicesFacts(t, fixtureFS(t, "rocky-9"))
	if !complete || !s.Systemd {
		t.Fatalf("complete %v, systemd %v", complete, s.Systemd)
	}
	for _, name := range []string{"telnet.socket", "tftp.socket", "vsftpd.service", "snmpd.service", "nfs-server.service"} {
		if u := s.Units[name]; !u.Enabled || u.File == "" {
			t.Errorf("%s = %+v, want enabled with a file", name, u)
		}
	}
	if u := s.Units["telnet@.service"]; u.Enabled || u.File == "" {
		t.Errorf("telnet@.service = %+v, want a template that is not enabled", u)
	}
	if u := s.Units["getty@tty1.service"]; !u.Enabled {
		t.Errorf("getty@tty1.service = %+v", u)
	}
	if len(s.SysV) != 0 || len(s.Inetd) != 0 {
		t.Errorf("sysv %v, inetd %v", s.SysV, s.Inetd)
	}
}

func TestServicesXinetd(t *testing.T) {
	t.Parallel()
	m := fixtureFS(t, "rocky-8")
	s, complete, _ := servicesFacts(t, m)
	if !complete || s.Systemd {
		t.Fatalf("complete %v, systemd %v", complete, s.Systemd)
	}
	byID := map[string]XinetdService{}
	for _, x := range s.Xinetd {
		byID[x.Settings["id"]] = x
	}
	if len(byID) != 11 {
		t.Fatalf("%d services: %+v", len(byID), s.Xinetd)
	}
	if e := byID["echo-stream"]; e.Disabled || e.Name != "echo" || e.Settings["socket_type"] != "stream" || !strings.HasPrefix(e.Source, "/etc/xinetd.d/echo-stream:") {
		t.Errorf("echo-stream = %+v, want enabled", e)
	}
	if d := byID["daytime-stream"]; !d.Disabled {
		t.Errorf("daytime-stream = %+v, want disabled", d)
	}

	// The defaults section can disable services, or enable only some.
	conf := "defaults\n{\n\tdisabled = echo-stream\n}\nincludedir /etc/xinetd.d\n"
	s, _, _ = servicesFacts(t, fixtureFS(t, "rocky-8").AddFile("/etc/xinetd.conf", conf, 0o644, 0, 0))
	for _, x := range s.Xinetd {
		if x.Settings["id"] == "echo-stream" && !x.Disabled {
			t.Error("echo-stream is enabled although defaults disables it")
		}
	}
	conf = "defaults\n{\n\tenabled = time-stream\n}\nservice telnet\n{\n\tserver = /usr/sbin/in.telnetd\n\tonly_from = 10.0.0.0/8\n\tonly_from += 192.168.0.0/16\n}\n"
	s, _, _ = servicesFacts(t, hostfs.NewMemFS().AddFile("/etc/xinetd.conf", conf, 0o644, 0, 0))
	if len(s.Xinetd) != 1 || !s.Xinetd[0].Disabled || s.Xinetd[0].Settings["only_from"] != "10.0.0.0/8 192.168.0.0/16" {
		t.Errorf("xinetd = %+v", s.Xinetd)
	}
}

func TestServicesMasked(t *testing.T) {
	t.Parallel()
	m := fixtureFS(t, "rocky-9").
		AddSymlink("/etc/systemd/system/telnet.socket", "/dev/null").
		AddFile("/etc/systemd/system/tftp.socket", "", 0o644, 0, 0)
	s, _, _ := servicesFacts(t, m)
	for _, name := range []string{"telnet.socket", "tftp.socket"} {
		if u := s.Units[name]; !u.Masked || !u.Enabled {
			t.Errorf("%s = %+v, want masked (and still linked)", name, u)
		}
	}
}

// CentOS 7 links dracut's units with targets relative to the link's
// directory (captured from centos:7).
func TestServicesRelativeLink(t *testing.T) {
	t.Parallel()
	m := fixtureFS(t, "rocky-9").
		AddFile("/usr/lib/dracut/modules.d/98systemd/dracut-cmdline.service", "[Unit]\nDescription=dracut cmdline hook\n\n[Service]\nType=oneshot\nExecStart=-/bin/dracut-cmdline\n", 0o644, 0, 0).
		AddSymlink("/usr/lib/systemd/system/dracut-cmdline.service", "../../dracut/modules.d/98systemd/dracut-cmdline.service").
		AddSymlink("/usr/lib/systemd/system/dbus-org.freedesktop.hostname1.service", "systemd-hostnamed.service")
	s, complete, skipped := servicesFacts(t, m)
	if !complete {
		t.Fatalf("incomplete: %v", skipped)
	}
	if u := s.Units["dracut-cmdline.service"]; u.File != "/usr/lib/dracut/modules.d/98systemd/dracut-cmdline.service" || u.Exec != "/bin/dracut-cmdline" {
		t.Errorf("dracut-cmdline.service = %+v", u)
	}
	if u := s.Units["dbus-org.freedesktop.hostname1.service"]; u.AliasOf != "systemd-hostnamed.service" || u.File != "" {
		t.Errorf("alias = %+v", u)
	}
}

// What cannot be read makes the facts incomplete, never silently empty.
func TestServicesUnreadable(t *testing.T) {
	t.Parallel()
	m := fixtureFS(t, "rocky-9").SetError("/etc/systemd/system/multi-user.target.wants", fs.ErrPermission)
	_, complete, skipped := servicesFacts(t, m)
	if complete || len(skipped) == 0 {
		t.Errorf("complete %v, skipped %v", complete, skipped)
	}
}

// On a live target, systemd says which units are active.
func TestServicesActive(t *testing.T) {
	t.Parallel()
	out, err := os.ReadFile("testdata/rocky-9-systemctl-list-units.txt")
	if err != nil {
		t.Fatal(err)
	}
	running := listen(fixtureFS(t, "rocky-9")).AddDir("/run/systemd/system", 0o755, 0, 0)
	f := servicesCollect(t, hostfs.NewTestHost(running, hostfs.RecordedRunner{"systemctl list-units": {Stdout: string(out)}}, true))
	s := f.Value.(*Services)
	if s.Active["telnet.socket"] != "listening" || s.Active["dbus-broker.service"] != "running" || s.Active["ldconfig.service"] != "exited" {
		t.Errorf("active = %v", s.Active)
	}
	for _, name := range []string{"getty@tty1.service", "home.mount", "dev-hugepages.mount"} {
		if _, ok := s.Active[name]; ok {
			t.Errorf("%s is listed as active", name)
		}
	}
	if len(f.Unknown) != 0 {
		t.Errorf("unknown = %v", f.Unknown)
	}

	// Without systemd running, no unit is active: that is known.
	f = servicesCollect(t, hostfs.NewTestHost(fixtureFS(t, "rocky-9"), nil, true))
	if s := f.Value.(*Services); len(s.Active) != 0 || len(f.Unknown) != 0 {
		t.Errorf("no systemd: active %v, unknown %v", s.Active, f.Unknown)
	}

	// systemd runs but cannot be asked: the active units are unknown.
	for name, rec := range map[string]hostfs.Recorded{
		"fails":   {Err: errors.New("timed out")},
		"exits":   {ExitCode: 1, Stderr: "Failed to connect to bus"},
		"garbled": {Stdout: "something else\n"},
	} {
		f = servicesCollect(t, hostfs.NewTestHost(running, hostfs.RecordedRunner{"systemctl list-units": rec}, true))
		if !slices.Equal(f.Unknown, []string{"active", "inactive"}) || !f.Complete {
			t.Errorf("%s: unknown %v, complete %v", name, f.Unknown, f.Complete)
		}
	}
}

// The units that start at boot and that systemd does not have active: stopped, failed or in a loop. The file is what systemctl printed
// on Ubuntu 24.04 while a slow oneshot unit kept the units after it waiting: those have a job "start" and are not stopped.
func TestServicesInactive(t *testing.T) {
	t.Parallel()
	booting, err := os.ReadFile("testdata/ubuntu-24.04-systemctl-list-units-booting.txt")
	if err != nil {
		t.Fatal(err)
	}
	m := hostfs.NewMemFS().AddDir("/run/systemd/system", 0o755, 0, 0)
	const wants = "/etc/systemd/system/multi-user.target.wants/"
	for _, name := range []string{"chrony.service", "apt-daily.timer", "auditd.service", "ufw.service", "ntpsec.service", "openntpd.service", "off.service"} {
		m.AddFile("/usr/lib/systemd/system/"+name, "[Unit]\nDescription=x\n", 0o644, 0, 0)
		if name != "off.service" {
			m.AddSymlink(wants+name, "/usr/lib/systemd/system/"+name)
		}
	}
	m.AddFile("/usr/lib/systemd/system/masked.service", "[Unit]\n", 0o644, 0, 0).AddSymlink("/etc/systemd/system/masked.service", "/dev/null").
		AddSymlink(wants+"masked.service", "/usr/lib/systemd/system/masked.service")
	inactive := func(units string, live bool) map[string]string {
		t.Helper()
		f := servicesCollect(t, hostfs.NewTestHost(listen(m), hostfs.RecordedRunner{"systemctl list-units": {Stdout: units}}, live))
		if len(f.Unknown) != 0 {
			t.Errorf("unknown %v", f.Unknown)
		}
		return f.Value.(*Services).Inactive
	}
	// systemd does not list ntpsec: it knows only the units that something uses.
	got := inactive(string(booting)+"openntpd.service loaded activating auto-restart OpenNTPd Network Time Protocol\n", true)
	if want := map[string]string{"auditd.service": "failed", "ntpsec.service": "dead", "openntpd.service": "auto-restart"}; !maps.Equal(got, want) {
		t.Errorf("inactive %v, want %v", got, want)
	}
	// The same without jobs: they were stopped. A description that begins like a job is none for a unit that is active.
	got = inactive("chrony.service loaded inactive dead chrony, an NTP client/server\napt-daily.timer loaded inactive dead stop Daily apt download activities\n"+
		"auditd.service loaded active running start x\nufw.service loaded active exited x\nntpsec.service loaded active running x\nopenntpd.service loaded activating start x\n", true)
	if want := map[string]string{"chrony.service": "dead", "apt-daily.timer": "dead"}; !maps.Equal(got, want) {
		t.Errorf("inactive %v, want %v", got, want)
	}
	if got := inactive("", false); len(got) != 0 {
		t.Errorf("a mounted root: %v", got)
	}
}

// What the checks say of a service or timer that starts at boot and does not run now, with the facts of the collectors.
func TestStoppedServices(t *testing.T) {
	t.Parallel()
	const pass, fail, unsure = engine.StatusPass, engine.StatusFail, engine.StatusError
	unit := func(m *hostfs.MemFS, name string) {
		condition := map[string]string{"systemd-timesyncd.service": "ConditionVirtualization=!container\n", "chronyd.service": "ConditionCapability=CAP_SYS_TIME\n"}[name]
		m.AddFile("/usr/lib/systemd/system/"+name, "[Unit]\n"+condition+"[Service]\nExecStart=/usr/sbin/x\n", 0o644, 0, 0).
			AddSymlink("/etc/systemd/system/multi-user.target.wants/"+name, "/usr/lib/systemd/system/"+name)
	}
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		units     []string
		systemctl string // "" when systemd does not run, "?" when it does not answer
		container string // the file that says so
		want      engine.Status
	}{
		"runs":                               {[]string{"chrony.service"}, "chrony.service loaded active running x\n", "", pass},
		"stopped":                            {[]string{"chrony.service"}, "chrony.service loaded inactive dead x\n", "", fail},
		"failed":                             {[]string{"openntpd.service"}, "● openntpd.service loaded failed failed x\n", "", fail},
		"in a loop":                          {[]string{"ntpd-rs.service"}, "ntpd-rs.service loaded activating auto-restart x\n", "", fail},
		"waits for the network":              {[]string{"ntpd-rs.service"}, "init.scope loaded active running       x\nntpd-rs.service loaded inactive dead    start x\n", "", pass},
		"stopped, its description is no job": {[]string{"chrony.service"}, "init.scope loaded active running x\nchrony.service loaded inactive dead    start x\n", "", fail},
		"the same while another one waits":   {[]string{"chrony.service"}, "slow.service loaded inactive dead    start x\nchrony.service loaded inactive dead          start x\ninit.scope loaded active running       x\n", "", fail},
		"one of two runs":                    {[]string{"ntpsec.service", "chrony.service"}, "ntpsec.service loaded inactive dead x\nchrony.service loaded active running x\n", "", pass},
		"runs, not enabled":                  {nil, "chronyd.service loaded active running x\n", "", pass},
		"a loop, not enabled":                {nil, "chronyd.service loaded activating auto-restart x\n", "", fail},
		"a condition is not met in LXC":      {[]string{"systemd-timesyncd.service"}, "systemd-timesyncd.service loaded inactive dead x\n", "/run/systemd/container", pass},
		"a condition is not met in Docker":   {[]string{"systemd-timesyncd.service"}, "systemd-timesyncd.service loaded inactive dead x\n", "/.dockerenv", pass},
		"the condition is met":               {[]string{"systemd-timesyncd.service"}, "systemd-timesyncd.service loaded inactive dead x\n", "", fail},
		"without the capability in LXC":      {[]string{"chronyd.service"}, "chronyd.service loaded inactive dead x\n", "/run/systemd/container", pass},
		"stopped in LXC":                     {[]string{"openntpd.service"}, "openntpd.service loaded inactive dead x\n", "/run/systemd/container", fail},
		"may not set the clock in LXC":       {[]string{"openntpd.service"}, "openntpd.service loaded failed failed x\n", "/run/systemd/container", pass},
		"nothing in LXC":                     {nil, "init.scope loaded active running x\n", "/run/systemd/container", fail},
		"systemd does not run":               {[]string{"chrony.service"}, "", "", pass},
		"systemctl does not answer":          {[]string{"chrony.service"}, "?", "", unsure},
	} {
		t.Run(name, func(t *testing.T) {
			m := listen(hostfs.NewMemFS()).AddFile("/etc/os-release", "ID=debian\nVERSION_ID=12\n", 0o644, 0, 0).AddDir("/usr/lib/systemd/system", 0o755, 0, 0)
			for _, u := range tc.units {
				unit(m, u)
			}
			if tc.systemctl != "" {
				m.AddDir("/run/systemd/system", 0o755, 0, 0)
			}
			if tc.container != "" {
				m.AddFile(tc.container, "", 0o644, 0, 0).AddFile("/proc/1/status", "Name:\tsystemd\nCapBnd:\t00000000a80425fb\n", 0o444, 0, 0)
			}
			runner := hostfs.RecordedRunner{"systemctl list-units": {Stdout: tc.systemctl}}
			if tc.systemctl == "?" {
				runner["systemctl list-units"] = hostfs.Recorded{ExitCode: 1}
			}
			if got := scanChecks(t, e, hostfs.NewTestHost(m, runner, true))["services.time-sync"]; got.Status != tc.want {
				t.Errorf("%s (%s) %v, want %s", got.Status, got.Reason, got.Evidence, tc.want)
			}
			atBoot := fail
			if len(tc.units) > 0 {
				atBoot = pass
			}
			if got := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))["services.time-sync"]; got.Status != atBoot {
				t.Errorf("--root: %s (%s), want %s", got.Status, got.Reason, atBoot)
			}
		})
	}
}

// Conditions that systemd did not meet, or did, in a container and in WSL. systemd.unit(5): all have to be met, and one of the triggering ones.
func TestSkippedInContainer(t *testing.T) {
	t.Parallel()
	chrony := loadTree(t, "ubuntu-26.04")["/usr/lib/systemd/system/chrony.service"] // ConditionVirtualization=|!container and |wsl
	const docker, wsl2, host = "6.10.14-linuxkit\n", "5.15.167.4-microsoft-standard-WSL2\n", "6.14.0-1012-azure\n"
	for name, tc := range map[string]struct {
		unit, kernel string
		marker       string
		container    bool
		state        string
	}{
		"chrony of Ubuntu 26.04 in Docker": {chrony, docker, "/.dockerenv", true, "condition"},
		"chrony of Ubuntu 26.04 in LXC":    {chrony, host, "/run/systemd/container", true, "condition"},
		"stopped in WSL, where it runs":    {chrony, wsl2, "", true, "dead"},
		"in WSL 1":                         {"[Unit]\nConditionVirtualization=!container\n", "4.4.0-19041-Microsoft\n", "", true, "condition"},
		"in WSL 2":                         {"[Unit]\nConditionVirtualization=!container\n", wsl2, "", true, "condition"},
		"stopped on a host":                {chrony, host, "", false, "dead"},
		"one trigger is met":               {"[Unit]\nConditionVirtualization=|!container\nConditionVirtualization=| container\n", docker, "/.dockerenv", true, "dead"},
		"one trigger is not known":         {"[Unit]\nConditionVirtualization=|!container\nConditionPathExists=|/x\n", docker, "/.dockerenv", true, "dead"},
		"a trigger and an unmet condition": {"[Unit]\nConditionVirtualization=|container\nConditionVirtualization=!container\n", docker, "/.dockerenv", true, "condition"},
		"conditions that are taken back":   {"[Unit]\nConditionVirtualization=|!container\nConditionVirtualization=\n", docker, "/.dockerenv", true, "dead"},
		"a condition that is not known":    {"[Unit]\nConditionPathExists=/x\n", docker, "/.dockerenv", true, "dead"},
	} {
		m := hostfs.NewMemFS().AddDir("/run/systemd/system", 0o755, 0, 0).AddFile("/proc/sys/kernel/osrelease", tc.kernel, 0o444, 0, 0).
			AddFile("/usr/lib/systemd/system/chrony.service", tc.unit, 0o644, 0, 0).
			AddSymlink("/etc/systemd/system/multi-user.target.wants/chrony.service", "/usr/lib/systemd/system/chrony.service")
		if tc.marker != "" {
			m.AddFile(tc.marker, "", 0o644, 0, 0)
		}
		f, err := servicesCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, hostfs.RecordedRunner{"systemctl list-units": {Stdout: "chrony.service loaded inactive dead x\n"}}, true))
		if err != nil {
			t.Fatal(err)
		}
		if s := f.Value.(*Services); s.InContainer != tc.container || s.Inactive["chrony.service"] != tc.state {
			t.Errorf("%s: container %v, %q; want %v, %q", name, s.InContainer, s.Inactive["chrony.service"], tc.container, tc.state)
		}
	}
}

func TestServicesInetdDir(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/inetd.d/telnet", "telnet stream tcp nowait root /usr/sbin/tcpd /usr/sbin/in.telnetd\n", 0o644, 0, 0)
	s, _, _ := servicesFacts(t, m)
	if len(s.Inetd) != 1 || s.Inetd[0].Name != "telnet" || s.Inetd[0].Source != "/etc/inetd.d/telnet:1" {
		t.Errorf("inetd = %+v", s.Inetd)
	}
}

func startedNames(s *Services) string {
	var out []string
	for _, st := range s.Started {
		out = append(out, st.Kind+":"+st.Service+":"+st.Program)
	}
	return strings.Join(out, " ")
}

// Started gathers every way a service starts, with its program, so a check
// can find a service under any name.
func TestServicesStarted(t *testing.T) {
	t.Parallel()
	s, _, _ := servicesFacts(t, fixtureFS(t, "debian-12"))
	got := startedNames(s)
	for _, want := range []string{
		"unit:ssh:/usr/sbin/sshd",
		"sysv:tftpd-hpa:",
		"inetd:telnet:/usr/sbin/telnetd",
		"inetd:shell:/usr/sbin/in.rshd",
		"inetd:finger:/usr/sbin/in.fingerd",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("started lacks %s:\n%s", want, got)
		}
	}
	// ssh has a unit, so its init script does not count on its own.
	if strings.Contains(got, "sysv:ssh:") {
		t.Errorf("an init script shadowed by a unit is listed:\n%s", got)
	}

	out, err := os.ReadFile("testdata/rocky-9-systemctl-list-units.txt")
	if err != nil {
		t.Fatal(err)
	}
	running := listen(fixtureFS(t, "rocky-9")).AddDir("/run/systemd/system", 0o755, 0, 0)
	f := servicesCollect(t, hostfs.NewTestHost(running, hostfs.RecordedRunner{"systemctl list-units": {Stdout: string(out)}}, true))
	got = startedNames(f.Value.(*Services))
	for _, want := range []string{"unit:telnet:/usr/sbin/in.telnetd", "active:telnet:/usr/sbin/in.telnetd", "unit:tftp:/usr/sbin/in.tftpd"} {
		if !strings.Contains(got, want) {
			t.Errorf("started lacks %s:\n%s", want, got)
		}
	}
	if len(f.Partial) != 0 {
		t.Errorf("partial %v", f.Partial)
	}

	// Without the active units, the list is partial.
	f = servicesCollect(t, hostfs.NewTestHost(running, hostfs.RecordedRunner{"systemctl list-units": {ExitCode: 1}}, true))
	if strings.Join(f.Partial, " ") != "started" {
		t.Errorf("partial %v", f.Partial)
	}
}

// systemd splits ExecStart on any white space, joins continued lines, and an
// empty assignment resets the earlier ones.
func TestExecStartForms(t *testing.T) {
	t.Parallel()
	for name, unit := range map[string]string{
		"tab":          "[Service]\nExecStart=/usr/sbin/in.telnetd\t-h\n",
		"continuation": "[Service]\nExecStart=\\\n  /usr/sbin/in.telnetd -h\n",
		"reset":        "[Service]\nExecStart=/bin/false\nExecStart=\nExecStart=/usr/sbin/in.telnetd -h\n",
		"prefix":       "[Service]\nExecStart=-@/usr/sbin/in.telnetd telnetd\n",
	} {
		m := hostfs.NewMemFS().AddFile("/usr/lib/systemd/system/x.service", unit, 0o644, 0, 0)
		if s, _, _ := servicesFacts(t, m); s.Units["x.service"].Exec != "/usr/sbin/in.telnetd" {
			t.Errorf("%s: %+v", name, s.Units["x.service"])
		}
	}
}

// A drop-in can make any unit start telnet, and an enabled instance of a
// template is a unit of its own.
func TestServicesDropin(t *testing.T) {
	t.Parallel()
	const dir = "/etc/systemd/system/"
	m := hostfs.NewMemFS().
		AddFile("/usr/lib/systemd/system/metrics.service", "[Service]\nExecStart=/usr/bin/metrics\n", 0o644, 0, 0).
		AddSymlink(dir+"multi-user.target.wants/metrics.service", "/usr/lib/systemd/system/metrics.service").
		AddFile(dir+"metrics.service.d/x.conf", "[Service]\nExecStart=\nExecStart=/usr/sbin/in.telnetd -debug 23\n", 0o644, 0, 0).
		AddFile("/usr/lib/systemd/system/r@.service", "[Service]\nExecStart=/usr/bin/metrics\n", 0o644, 0, 0).
		AddFile(dir+"r@one.service.d/x.conf", "[Service]\nExecStart=\nExecStart=/usr/sbin/in.rshd\n", 0o644, 0, 0).
		AddSymlink(dir+"r@one.service", "/usr/lib/systemd/system/r@.service").
		AddSymlink(dir+"multi-user.target.wants/r@one.service", dir+"r@one.service")
	s, complete, skipped := servicesFacts(t, m)
	if got := startedNames(s); !complete || got != "unit:metrics:/usr/sbin/in.telnetd unit:r:/usr/sbin/in.rshd" {
		t.Errorf("started = %s (%v)", got, skipped)
	}
	if u := s.Units["r@one.service"]; u.AliasOf != "" || !u.Enabled {
		t.Errorf("r@one.service = %+v, want no alias", u)
	}
}

// The link that enables an instance names it; the template is the one that the
// search path finds first, wherever the link goes.
func TestServicesInstanceTemplate(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/usr/lib/systemd/system/t@.service", "[Service]\nExecStart=/usr/bin/ok\n", 0o644, 0, 0).
		AddFile("/etc/systemd/system/t@.service", "[Service]\nExecStart=/usr/sbin/in.telnetd\n", 0o644, 0, 0).
		AddSymlink("/etc/systemd/system/multi-user.target.wants/t@1.service", "/usr/lib/systemd/system/t@.service")
	s, _, _ := servicesFacts(t, m)
	if u := s.Units["t@1.service"]; startedNames(s) != "unit:t:/usr/sbin/in.telnetd" || u.File != "/etc/systemd/system/t@.service" || u.AliasOf != "" {
		t.Errorf("started = %s, unit %+v", startedNames(s), u)
	}
}

// An inetd entry may be continued on the next line or end in a comment.
func TestServicesInetdContinuation(t *testing.T) {
	t.Parallel()
	conf := "telnet stream tcp nowait root \\\n  /usr/sbin/tcpd in.telnetd # old\n# shell stream tcp nowait root /usr/sbin/in.rshd in.rshd\nlogin stream tcp nowait root /usr/sbin/in.rlogind in.rlogind\n"
	s, _, _ := servicesFacts(t, hostfs.NewMemFS().AddFile(inetdConf, conf, 0o644, 0, 0))
	if len(s.Inetd) != 2 || s.Inetd[0].Name != "telnet" || s.Inetd[0].Server != "/usr/sbin/tcpd" || s.Inetd[0].Args != "in.telnetd" || s.Inetd[0].Source != inetdConf+":1" || s.Inetd[1].Name != "login" {
		t.Errorf("inetd = %+v", s.Inetd)
	}
}

// A .wants link to a unit file of another name is read as the link says.
func TestServicesWantsLinks(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/usr/lib/systemd/system/telnet-real.service", "[Service]\nExecStart=/usr/sbin/in.telnetd\n", 0o644, 0, 0).
		AddDir("/etc/systemd/system/multi-user.target.wants", 0o755, 0, 0).
		AddSymlink("/etc/systemd/system/multi-user.target.wants/telnet.service", "/usr/lib/systemd/system/telnet-real.service")
	s, _, _ := servicesFacts(t, m)
	if u := s.Units["telnet.service"]; !u.Enabled || u.AliasOf != "telnet-real.service" {
		t.Errorf("telnet.service = %+v, want an enabled alias of telnet-real.service", u)
	}
}

// A link in a unit directory to a file outside of them is a unit with the name of the link, whatever the file is called and whatever else
// has that name (systemd 249 and 252, by systemd --test). systemd 219 takes the names of the link and of the file for one unit.
func TestServicesLinkedUnits(t *testing.T) {
	t.Parallel()
	unit := func(program string) string { return "[Service]\nExecStart=" + program + "\n" }
	fsys := func(osRelease string) *hostfs.MemFS {
		return hostfs.NewMemFS().
			AddFile("/etc/os-release", osRelease, 0o644, 0, 0).
			AddFile("/opt/appb/real.service", unit("/opt/appb/bin"), 0o644, 0, 0).
			AddFile("/opt/app/prod-1.2.service", unit("/opt/app/bin"), 0o644, 0, 0).
			AddFile("/etc/systemd/system/real.service", unit("/usr/bin/other"), 0o644, 0, 0).
			AddFile("/usr/lib/systemd/system/inner.service", unit("/usr/bin/inner"), 0o644, 0, 0).
			AddSymlink("/etc/systemd/system/appb.service", "/opt/appb/real.service").
			AddSymlink("/etc/systemd/system/linked.service", "../../../opt/app/prod-1.2.service").
			AddSymlink("/etc/systemd/system/alias.service", "/usr/lib/systemd/system/inner.service").
			AddDir("/etc/systemd/system/multi-user.target.wants", 0o755, 0, 0).
			AddSymlink("/etc/systemd/system/multi-user.target.wants/appb.service", "/etc/systemd/system/appb.service").
			AddSymlink("/etc/systemd/system/multi-user.target.wants/linked.service", "/etc/systemd/system/linked.service")
	}
	s, _, skipped := servicesFacts(t, fsys("ID=debian\nVERSION_ID=\"12\"\n"))
	for name, want := range map[string]Unit{
		"appb.service":   {Enabled: true, File: "/opt/appb/real.service", Exec: "/opt/appb/bin", Source: "/etc/systemd/system/multi-user.target.wants/appb.service"},
		"linked.service": {Enabled: true, File: "/opt/app/prod-1.2.service", Exec: "/opt/app/bin", Source: "/etc/systemd/system/multi-user.target.wants/linked.service"},
		"real.service":   {File: "/etc/systemd/system/real.service", Exec: "/usr/bin/other", Source: "/etc/systemd/system/real.service"},
		"alias.service":  {AliasOf: "inner.service", Source: "/etc/systemd/system/alias.service"},
	} {
		if s.Units[name] != want {
			t.Errorf("%s = %+v, want %+v (skipped %v)", name, s.Units[name], want, skipped)
		}
	}
	s, _, _ = servicesFacts(t, fsys("ID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"7\"\n"))
	for name, want := range map[string]string{"appb.service": "real.service", "linked.service": "prod-1.2.service", "alias.service": "inner.service"} {
		if got := s.Units[name].AliasOf; got != want {
			t.Errorf("CentOS 7: %s is an alias of %q, want %q", name, got, want)
		}
	}
}

// Of a link in a .wants directory systemd uses the name only, and starts nothing when no unit directory has it, wherever the link leads
// (249 on Ubuntu 22.04, 252, 257 and 259, by systemd --test). systemd 219 and 239 take the file that it leads to.
func TestServicesOnlyInWants(t *testing.T) {
	t.Parallel()
	const units, wants, app = "/usr/lib/systemd/system/", "/etc/systemd/system/multi-user.target.wants/", "[Service]\nExecStart=/opt/app/bin\n"
	fsys := func(release string) *hostfs.MemFS {
		m := hostfs.NewMemFS().AddDir(wants[:len(wants)-1], 0o755, 0, 0).
			AddFile("/opt/app/app-1.2.service", app, 0o644, 0, 0).AddFile("/opt/app/same.service", app, 0o644, 0, 0).
			AddFile(units+"real.service", app, 0o644, 0, 0).AddFile(units+"t@.service", app, 0o644, 0, 0).
			AddSymlink("/etc/systemd/system/alias.service", units+"real.service")
		if release != "" {
			osRelease(m, release)
		}
		for name, target := range map[string]string{
			"app.service": "/opt/app/app-1.2.service", "same.service": "/opt/app/same.service", "other.service": units + "real.service",
			"real.service": units + "real.service", "alias.service": units + "real.service", "t@1.service": units + "t@.service",
			"gone.service": units + "gone.service", "home-x.mount": "/opt/app/home-x.mount",
		} {
			m.AddSymlink(wants+name, target)
		}
		return m
	}
	enabled := func(m *hostfs.MemFS) string {
		s, _, _ := servicesFacts(t, m)
		var on []string
		for _, name := range slices.Sorted(maps.Keys(s.Units)) {
			if s.Units[name].Enabled {
				on = append(on, name)
			}
		}
		return strings.Join(on, " ")
	}
	const known = "alias.service home-x.mount real.service t@1.service"
	const all = "alias.service app.service home-x.mount other.service real.service same.service t@1.service"
	for release, want := range map[string]string{"ubuntu 22.04": known, "debian 12": known, "rocky 10.1": known, "amzn 2023": known, "centos 7": all, "rocky 8.10": all, "": all} {
		if got := enabled(fsys(release)); got != want {
			t.Errorf("%q: enabled %s, want %s", release, got, want)
		}
	}
	// A link to a unit directory of another file system, which is not mounted.
	m := fsys("debian 12").AddSymlink(wants+"local.service", "/usr/local/lib/systemd/system/local.service")
	if got := enabled(m); !strings.Contains(got, "local.service") {
		t.Errorf("a file system that is not mounted: %s", got)
	}
	// A dependency that is masked.
	m = fsys("debian 12").AddSymlink(wants+"off.service", "/dev/null").AddFile("/etc/init.d/off", "#!/bin/sh\n/usr/bin/off\n", 0o755, 0, 0)
	if s, _, _ := servicesFacts(t, m); !s.Units["off.service"].Masked {
		t.Errorf("a masked dependency: %+v", s.Units["off.service"])
	}
	// An init script of that name is what systemd starts.
	m = fsys("debian 12").AddFile("/etc/init.d/app", "#!/bin/sh\n### BEGIN INIT INFO\n# Provides: app\n### END INIT INFO\n/usr/bin/app\n", 0o755, 0, 0)
	if got := enabled(m); !strings.Contains(got, " app.service") {
		t.Errorf("an init script: %s", got)
	}
}

// A line longer than the scanner's default limit is read, and one too long to read is reported.
func TestServicesLongLines(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 100<<10)
	conf := "# " + long + "\ntelnet stream tcp nowait root /usr/sbin/in.telnetd in.telnetd\n"
	if s, complete, skipped := servicesFacts(t, hostfs.NewMemFS().AddFile(inetdConf, conf, 0o644, 0, 0)); len(s.Inetd) != 1 || !complete {
		t.Errorf("inetd = %+v, skipped %v", s.Inetd, skipped)
	}
	huge := "# " + strings.Repeat("x", 2<<20) + "\ntelnet stream tcp nowait root /usr/sbin/in.telnetd in.telnetd\n"
	if _, complete, _ := servicesFacts(t, hostfs.NewMemFS().AddFile(inetdConf, huge, 0o644, 0, 0)); complete {
		t.Error("an unreadable rest of inetd.conf left the facts complete")
	}
	huge = "# " + strings.Repeat("x", 2<<20) + "\nservice telnet { disable = no }\n"
	if _, complete, _ := servicesFacts(t, hostfs.NewMemFS().AddFile("/etc/xinetd.conf", huge, 0o644, 0, 0)); complete {
		t.Error("an unreadable rest of xinetd.conf left the facts complete")
	}
}

// include and includedir lines of an included file are followed.
func TestServicesXinetdNestedIncludes(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/xinetd.conf", "includedir /etc/xinetd.d\ninclude /etc/xinetd.extra\n", 0o644, 0, 0).
		AddDir("/etc/xinetd.d", 0o755, 0, 0).
		AddFile("/etc/xinetd.d/more", "includedir /etc/xinetd.more\n", 0o644, 0, 0).
		AddFile("/etc/xinetd.extra", "service shell\n{\n server = /usr/sbin/in.rshd\n disable = no\n}\n", 0o644, 0, 0).
		AddDir("/etc/xinetd.more", 0o755, 0, 0).
		AddFile("/etc/xinetd.more/telnet", "service telnet\n{\n disable = no\n}\n", 0o644, 0, 0)
	s, complete, skipped := servicesFacts(t, m)
	got := map[string]bool{}
	for _, x := range s.Xinetd {
		got[x.Name] = x.Disabled
	}
	if len(got) != 2 || got["shell"] || got["telnet"] || !complete {
		t.Errorf("xinetd = %+v, skipped %v", s.Xinetd, skipped)
	}
}
