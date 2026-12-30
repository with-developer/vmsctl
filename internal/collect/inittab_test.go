package collect

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// startedByInit are the programs that the lines of an inittab start.
func startedByInit(s *Services) string {
	var out []string
	for _, st := range s.Started {
		if st.Kind == "inittab" {
			out = append(out, st.Program+"@"+strings.TrimPrefix(st.Source, inittabFile+":"))
		}
	}
	return strings.Join(out, " ")
}

// What BusyBox starts was compared with its init in Alpine 3.22 (1.37), what
// sysvinit starts with that of Debian 13 (3.14).
func TestInittab(t *testing.T) {
	t.Parallel()
	const (
		telnetd = "/usr/sbin/telnetd"
		getty   = "tty1::respawn:/sbin/getty 38400 tty1\n"
	)
	busybox := func(m *hostfs.MemFS) { m.AddSymlink("/sbin/init", "/bin/busybox") }
	sysvinit := func(m *hostfs.MemFS) { m.AddFile("/sbin/init", "", 0o755, 0, 0) }
	for name, tc := range map[string]struct {
		init    func(*hostfs.MemFS)
		inittab string
		want    string // "?" after it when a program is not known
	}{
		"respawn":                 {busybox, getty + "::respawn:" + telnetd + " -F\n", telnetd + "@2"},
		"once":                    {busybox, "::once:" + telnetd + "\n", telnetd + "@1"},
		"with its console":        {busybox, "ttyS0::askfirst:-" + telnetd + "\n", telnetd + "@1"},
		"without its path":        {busybox, "::respawn:telnetd -F\n", telnetd + "@1"},
		"through a shell":         {busybox, "::respawn:/bin/sh -c 'exec " + telnetd + " -F'\n", telnetd + "@1"},
		"with a redirection":      {busybox, "::respawn:" + telnetd + " -F >/dev/null 2>&1\n", telnetd + "@1"},
		"through another program": {busybox, "::respawn:/usr/bin/nice -n 5 " + telnetd + "\n", "/usr/bin/nice@1 " + telnetd + "@1"},
		"as an applet":            {busybox, "::respawn:/bin/busybox telnetd -F\n", "/bin/busybox@1 " + telnetd + "@1"},
		"through a script":        {busybox, "::sysinit:/etc/rc.boot\n", "/etc/rc.boot@1 " + telnetd + "@1"},
		"another server":          {busybox, "::respawn:/usr/sbin/vsftpd /etc/vsftpd.conf\n::once:exec /usr/sbin/inetd &\n", "/usr/sbin/vsftpd@1 /usr/sbin/inetd@2"},
		"off": {busybox, "#::respawn:" + telnetd + "\n # ::respawn:" + telnetd + "\n::off:" + telnetd + "\n::ctrlaltdel:" + telnetd + "\n::shutdown:" + telnetd + "\n" +
			"::restart:" + telnetd + "\n::RESPAWN:" + telnetd + "\n:::" + telnetd + "\n::respawn " + telnetd + "\n\n", ""},
		"only in arguments":      {busybox, "::once:/bin/echo telnetd\n::once:/usr/bin/pkill telnetd\n::respawn:/usr/bin/web # " + telnetd + "\n", "/usr/bin/web@3"},
		"BusyBox and a runlevel": {busybox, "id:2:initdefault:\nt:5:respawn:" + telnetd + "\n", telnetd + "@2"},
		"no program":             {busybox, "::respawn:\n::respawn: \n::respawn:-\n::respawn:#x\n", ""},

		"sysvinit":                      {sysvinit, "id:2:initdefault:\nt:2345:respawn:+" + telnetd + "\n", telnetd + "@2"},
		"sysvinit, without a shell":     {sysvinit, "id:2:initdefault:\nt:2:respawn:@" + telnetd + "\n", telnetd + "@2"},
		"sysvinit, all runlevels":       {sysvinit, "id:2:initdefault:\nt::respawn:" + telnetd + "\n", telnetd + "@2"},
		"sysvinit, another runlevel":    {sysvinit, "id:2:initdefault:\nt:345:respawn:" + telnetd + "\ns:S:wait:" + telnetd + "\n", ""},
		"sysvinit, the highest":         {sysvinit, "id:23:initdefault:\nt:3:respawn:" + telnetd + "\nu:2:respawn:/usr/bin/web\n", telnetd + "@2"},
		"sysvinit, the first":           {sysvinit, "id:2:initdefault:\nie:3:initdefault:\nt:3:respawn:" + telnetd + "\n", ""},
		"sysvinit, at boot":             {sysvinit, "id:2:initdefault:\nt:5:bootwait:" + telnetd + "\n", telnetd + "@2"},
		"sysvinit, upper case":          {sysvinit, "id:2:initdefault:\nt:2:RESPAWN:" + telnetd + "\n", telnetd + "@2"},
		"sysvinit asks for a runlevel":  {sysvinit, "t:5:respawn:" + telnetd + "\n", telnetd + "@1"},
		"sysvinit, off":                 {sysvinit, "id:2:initdefault:\nt:2:off:" + telnetd + "\nt:a:ondemand:" + telnetd + "\np::powerfail:" + telnetd + "\nk::kbrequest:" + telnetd + "\n", ""},
		"an init that is not known":     {func(*hostfs.MemFS) {}, "::respawn:" + telnetd + "\n", telnetd + "@1"},
		"systemd does not read it":      {func(m *hostfs.MemFS) { m.AddSymlink("/sbin/init", "/lib/systemd/systemd") }, "::respawn:" + telnetd + "\n", ""},
		"openrc-init does not read it":  {func(m *hostfs.MemFS) { m.AddSymlink("/sbin/init", "openrc-init") }, "::respawn:" + telnetd + "\n", ""},
		"a variable of the shell":       {busybox, "::respawn:X=" + telnetd + "; $X\n", telnetd + "@1"},
		"a program that is not known":   {busybox, "::respawn:/bin/sh -c 'exec $SERVER'\n", "?"},
		"a program from a command":      {busybox, "::respawn:$(cat /etc/server)\n", "?"},
		"arguments that are not known":  {busybox, "::respawn:/usr/bin/web $(cat /etc/args)\n", "/usr/bin/web@1"},
		"the variables that init gives": {busybox, "::respawn:/bin/sh -c 'exec $SHELL -c " + telnetd + "'\n", telnetd + "@1"},
		"behind cd":                     {busybox, "::respawn:/bin/sh -c 'cd / && exec /usr/sbin/vsftpd'\n::once:X=1 /usr/bin/web; (" + telnetd + ")\n", "/usr/sbin/vsftpd@1 /usr/bin/web@2 " + telnetd + "@2"},
		"no such program":               {busybox, "::respawn:cd /; nothing\n", ""},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/inittab", tc.inittab, 0o644, 0, 0).AddFile(telnetd, "", 0o755, 0, 0).
			AddFile("/etc/rc.boot", "#!/bin/sh\nmount -a\n[ -x "+telnetd+" ] && "+telnetd+"\n", 0o755, 0, 0)
		for _, p := range []string{"/usr/bin/web", "/usr/sbin/vsftpd", "/usr/sbin/inetd", "/bin/sh"} {
			m.AddFile(p, "", 0o755, 0, 0)
		}
		tc.init(m)
		f := servicesCollect(t, hostfs.NewTestHost(m, nil, false))
		got := startedByInit(f.Value.(*Services))
		for _, p := range f.Partial {
			got += strings.Replace(p, "started", "?", 1)
		}
		if got != tc.want || !f.Complete || (len(f.Skipped) > 0) != strings.HasSuffix(tc.want, "?") {
			t.Errorf("%s: %q, want %q; skipped %v", name, got, tc.want, f.Skipped)
		}
	}
}

// The inittabs of distributions start no server.
func TestInittabOfDistributions(t *testing.T) {
	t.Parallel()
	for _, tree := range []string{"initscripts/alpine-3.22", "initscripts/debian-13"} {
		m := hostfs.NewMemFS()
		for name, text := range loadTree(t, tree) {
			m.AddFile(name, text, 0o755, 0, 0)
		}
		if strings.Contains(tree, "alpine") {
			m.AddSymlink("/sbin/init", "/bin/busybox")
		}
		s, complete, skipped := servicesFacts(t, m)
		if len(s.Started) > 0 || !complete || len(skipped) > 0 {
			t.Errorf("%s: started %+v, skipped %v", tree, s.Started, skipped)
		}
	}
}

// sysvinit reads one line of each file of /etc/inittab.d too.
func TestInittabDirectory(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/sbin/init", "", 0o755, 0, 0).AddFile("/etc/inittab", "id:2:initdefault:\n", 0o644, 0, 0).
		AddFile("/etc/inittab.d/a.tab", "# x\n\na:2:respawn:/usr/sbin/telnetd\nb:2:respawn:/usr/sbin/snmpd\n", 0o644, 0, 0).
		AddFile("/etc/inittab.d/b.tab", "b:5:respawn:/usr/sbin/snmpd\n", 0o644, 0, 0).AddFile("/etc/inittab.d/c", "c:2:respawn:/usr/sbin/snmpd\n", 0o644, 0, 0)
	s, _, _ := servicesFacts(t, m)
	if got := startedByInit(s); got != "/usr/sbin/telnetd@/etc/inittab.d/a.tab:3" {
		t.Errorf("sysvinit: %s", got)
	}
	s, _, _ = servicesFacts(t, m.AddSymlink("/sbin/init", "/bin/busybox"))
	if got := startedByInit(s); got != "" {
		t.Errorf("BusyBox: %s", got)
	}
}

func TestInittabVerdicts(t *testing.T) {
	t.Parallel()
	for line, want := range map[string]engine.Status{
		"::respawn:/sbin/getty 38400 tty1":             engine.StatusPass,
		"#::respawn:/usr/sbin/telnetd -F":              engine.StatusPass,
		"::respawn:/usr/sbin/telnetd -F":               engine.StatusFail,
		"::respawn:/bin/sh -c 'exec $(cat /etc/what)'": engine.StatusError,
	} {
		m := alpine(t).AddFile("/etc/inittab", "::sysinit:/sbin/openrc sysinit\n"+line+"\n", 0o644, 0, 0)
		if got := scanProfile(t, hostfs.NewTestHost(m, nil, false), "essentials")["services.no-telnet"]; got.Status != want {
			t.Errorf("%s: %s (%s), want %s", line, got.Status, got.Reason, want)
		}
	}
	m := alpine(t).SetError("/etc/inittab", fsErrPermission)
	if got := scanProfile(t, hostfs.NewTestHost(m, nil, false), "essentials")["services.no-telnet"]; got.Status != engine.StatusError {
		t.Errorf("an inittab that cannot be read: %s", got.Status)
	}
}

// The options of the servers in the inittab count as those of a unit.
func TestInittabOptions(t *testing.T) {
	t.Parallel()
	for line, want := range map[string]struct{ value, reason string }{
		"/usr/sbin/sshd -D":                                       {"no", ""},
		"/usr/sbin/sshd -D -o PermitRootLogin=yes":                {"yes", ""},
		"/usr/sbin/sshd -D # -o PermitRootLogin=yes":              {"no", ""},
		"/usr/sbin/sshd -t":                                       {"no", ""},
		"/bin/sh -c 'exec /usr/sbin/sshd -oPermitRootLogin=yes'":  {"", "init starts sshd through another program (/etc/inittab:1)"},
		"/usr/sbin/sshd -oPermitRootLogin=yes 2>/dev/null":        {"", "init starts sshd through another program (/etc/inittab:1)"},
		"/usr/bin/env X=1 /usr/sbin/sshd -oPermitRootLogin=yes":   {"", "init starts sshd through another program (/etc/inittab:1)"},
		"cd /; /usr/sbin/sshd -D -oPermitRootLogin=yes":           {"", "init starts sshd through another program (/etc/inittab:1)"},
		"[ -x /usr/sbin/sshd ] && exec /usr/sbin/sshd -D":         {"", "init starts sshd through another program (/etc/inittab:1)"},
		"X=1 /usr/sbin/sshd -D":                                   {"", "init starts sshd through another program (/etc/inittab:1)"},
		"(/usr/sbin/sshd -D)":                                     {"", "init starts sshd through another program (/etc/inittab:1)"},
		"/usr/sbin/sshd;":                                         {"", "init starts sshd through another program (/etc/inittab:1)"},
		"/usr/sbin/sshd -D -f /etc/ssh/b.conf\nx:1:off:/bin/true": {"yes", ""},
	} {
		m := alpine(t).AddFile("/etc/inittab", "::respawn:"+line+"\n", 0o644, 0, 0).AddFile(sshdConfig, "PermitRootLogin no\n", 0o600, 0, 0).
			AddFile("/etc/ssh/b.conf", "PermitRootLogin yes\n", 0o600, 0, 0)
		f, err := sshdCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, nil, false))
		if err != nil {
			t.Fatal(err)
		}
		reason := strings.Join(f.Skipped, "\n")
		if got := f.Value.(*SSHD).Config["permitrootlogin"].Value; got != want.value || !strings.Contains(reason, want.reason) || (want.reason == "") != (reason == "") {
			t.Errorf("%s: %q, want %q; %s", line, got, want.value, reason)
		}
	}
	m := alpine(t).AddFile("/etc/inittab", "::respawn:/usr/sbin/snmpd -f -c "+otherSNMP+"\n::respawn:/usr/sbin/dropbear -F\n::once:cd /; /usr/sbin/tinysshd -v; telnetd\n", 0o644, 0, 0).
		AddFile(otherSNMP, "rocommunity public\n", 0o600, 0, 0)
	h := hostfs.NewTestHost(m, nil, false)
	if s, f := snmpFacts(t, h); len(s.Communities) != 1 || len(f.Skipped) > 0 {
		t.Errorf("snmpd: %+v, skipped %v", s.Communities, f.Skipped)
	}
	f, err := otherSSHCollector{}.Collect(t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Value.(*OtherSSH).Servers; len(got) != 2 || got[0] != (SSHServer{Server: "dropbear", Name: "dropbear", Source: "/etc/inittab:2"}) || got[1].Server != "tinysshd" {
		t.Errorf("SSH servers %+v, skipped %v", got, f.Skipped)
	}
}

func TestInittabNoSecrets(t *testing.T) {
	t.Parallel()
	const secret = "PLANTED"
	for _, line := range []string{
		"/usr/sbin/snmpd --rocommunity=" + secret, "/usr/bin/web --token " + secret, "TOKEN=" + secret + " /usr/bin/web $(x)", secret + "$(x)", "/usr/bin/" + secret + "=$X", "exec $" + secret,
		"/usr/bin/env TOKEN=" + secret + " /usr/sbin/sshd -o " + secret, "/usr/sbin/sshd -o '" + secret + "'", "/usr/bin/web;" + secret,
	} {
		m := alpine(t).AddFile("/etc/inittab", "::respawn:"+line+"\n", 0o600, 0, 0).AddFile(sshdConfig, "", 0o600, 0, 0)
		h := hostfs.NewTestHost(m, nil, false)
		_, snmp := snmpFacts(t, h)
		sshd, err := sshdCollector{}.Collect(t.Context(), h)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []any{servicesCollect(t, h), snmp, sshd} {
			if out, err := json.Marshal(f); err != nil || strings.Contains(string(out), secret) {
				t.Errorf("%q: the facts hold it (%v): %s", line, err, out)
			}
		}
	}
}

// An inittab of an image that nobody trusts cannot make the reader work for long.
func TestInittabIsBounded(t *testing.T) {
	// Not parallel: it measures time.
	m := hostfs.NewMemFS().AddFile("/x", strings.Repeat("a b\n", maxScript/4), 0o755, 0, 0).
		AddFile("/etc/inittab", strings.Repeat("::once:sh /x\n", 100000), 0o644, 0, 0)
	start := time.Now()
	f := servicesCollect(t, hostfs.NewTestHost(m, nil, false))
	if took := time.Since(start); took > 30*time.Second || len(f.Skipped) != 1 {
		t.Errorf("%v, skipped %v", took, f.Skipped)
	}
}

func FuzzInittab(f *testing.F) {
	for _, tree := range []string{"initscripts/alpine-3.22", "initscripts/debian-13"} {
		f.Add(loadTree(f, tree)["/etc/inittab"])
	}
	f.Add("a:b:respawn:-+@x \"$(y\n:::\n::once:exec\n::wait: #")
	f.Fuzz(func(t *testing.T, inittab string) {
		m := hostfs.NewMemFS().AddFile("/etc/inittab", inittab, 0o644, 0, 0)
		r := &serviceReader{fsys: m, unitFiles: newUnitFiles(t.Context(), m, false)}
		for _, init := range []string{"/bin/busybox", "/sbin/init"} {
			r.initLines = r.inittab(init)
			for _, st := range r.ofInittab() {
				if !programPath.MatchString(st.Program) {
					panic("not a program: " + st.Program)
				}
			}
		}
	})
}
