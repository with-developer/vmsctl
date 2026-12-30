package collect

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The units are those of the packages of Debian 12 and 13 and Ubuntu 24.04.
const (
	dropbearUnit = "[Service]\nEnvironment=DROPBEAR_PORT=22 DROPBEAR_RECEIVE_WINDOW=65536\nEnvironmentFile=-/etc/default/dropbear\n" +
		"ExecStart=/usr/sbin/dropbear -EF -p \"$DROPBEAR_PORT\" -W \"$DROPBEAR_RECEIVE_WINDOW\" $DROPBEAR_EXTRA_ARGS\n"
	tinysshUnit = "[Service]\nExecStartPre=-/usr/sbin/tinysshd-makekey -q /etc/tinyssh/sshkeydir\n" +
		"ExecStart=/usr/sbin/tinysshd ${TINYSSHDOPTS} -- /etc/tinyssh/sshkeydir\nStandardInput=socket\n"
	// Port 22 on every address, and on the loopback address only.
	procNetHeader  = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	listens22      = procNetHeader + "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n"
	listens22Local = procNetHeader + "   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n"
)

func TestOtherSSHServers(t *testing.T) {
	t.Parallel()
	const manual, none, unsure = engine.StatusManual, engine.StatusNotApplicable, engine.StatusError
	dropbear := func(m *hostfs.MemFS) {
		m.AddFile("/usr/sbin/dropbear", "x", 0o755, 0, 0).AddFile("/lib/systemd/system/dropbear.service", dropbearUnit, 0o644, 0, 0)
	}
	start := func(m *hostfs.MemFS, unit string) {
		m.AddSymlink(unitDir+"multi-user.target.wants/"+unit, "/lib/systemd/system/"+unit)
	}
	openSSH := func(m *hostfs.MemFS) {
		m.AddFile("/usr/sbin/sshd", "", 0o755, 0, 0).AddFile("/etc/ssh/sshd_config", "PermitRootLogin no\n", 0o644, 0, 0)
	}
	listen := func(m *hostfs.MemFS, table string) {
		m.AddFile("/proc/net/tcp", table, 0o444, 0, 0).AddFile("/proc/net/udp", procNetHeader, 0o444, 0, 0).
			AddSymlink("/proc/self/ns/net", "net:[1]").AddSymlink("/proc/1/ns/net", "net:[1]")
	}
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		host   func(*hostfs.MemFS)
		live   bool
		want   engine.Status
		server string // in the evidence, or in the reason of an error
	}{
		"no SSH server":       {func(*hostfs.MemFS) {}, false, none, ""},
		"no SSH server, live": {func(m *hostfs.MemFS) { listen(m, procNetHeader) }, true, none, ""},
		"only OpenSSH":        {openSSH, false, none, ""},
		"dropbear, installed": {dropbear, false, none, ""},
		"dropbear, enabled":   {func(m *hostfs.MemFS) { dropbear(m); start(m, "dropbear.service") }, false, manual, "dropbear: dropbear.service at /etc/systemd/system/multi-user.target.wants/dropbear.service"},
		"dropbear, masked": {func(m *hostfs.MemFS) {
			dropbear(m)
			start(m, "dropbear.service")
			m.AddSymlink(unitDir+"dropbear.service", "/dev/null")
		}, false, none, ""},
		"dropbear and OpenSSH": {func(m *hostfs.MemFS) { openSSH(m); dropbear(m); start(m, "dropbear.service") }, false, manual, "dropbear: "},
		"dropbear's init script": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/init.d/dropbear", "", 0o755, 0, 0).AddSymlink("/etc/rc2.d/S01dropbear", "../init.d/dropbear")
		}, false, manual, "dropbear: dropbear at /etc/rc2.d/S01dropbear"},
		"dropbear by OpenRC": {func(m *hostfs.MemFS) {
			openrcScriptFile(m, "dropbear")
			runlevel(m, "default", "dropbear")
		}, false, manual, "dropbear: dropbear at /etc/runlevels/default/dropbear"},
		"dropbear by OpenRC, under another name": {func(m *hostfs.MemFS) {
			dropbear(m)
			m.AddFile("/etc/init.d/remote", "#!/sbin/openrc-run\ncommand=/usr/sbin/dropbear\n", 0o755, 0, 0)
			runlevel(m, "default", "remote")
		}, false, manual, "dropbear: remote at /etc/runlevels/default/remote"},
		"dropbear by the text of an OpenRC script": {func(m *hostfs.MemFS) {
			dropbear(m)
			m.AddFile("/etc/init.d/remote", "#!/sbin/openrc-run\nstart() {\n\tebegin\n\t/usr/bin/env A=1 /usr/sbin/dropbear -p 22\n}\n", 0o755, 0, 0)
			runlevel(m, "default", "remote")
		}, false, manual, "dropbear: remote at "},
		"dropbear, installed with OpenRC": {func(m *hostfs.MemFS) { openrcScriptFile(m, "dropbear") }, false, none, ""},
		"an OpenRC script that cannot be read": {func(m *hostfs.MemFS) {
			openrcScriptFile(m, "remote")
			m.SetError("/etc/init.d/remote", fs.ErrPermission)
			runlevel(m, "default", "remote")
		}, false, unsure, "remote"},
		"dropbear by inetd": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/inetd.conf", "ssh stream tcp nowait root /usr/sbin/tcpd /usr/sbin/dropbear -i\n", 0o644, 0, 0)
		}, false, manual, "dropbear: ssh at /etc/inetd.conf:1"},
		"dropbear by its program": {func(m *hostfs.MemFS) {
			dropbear(m)
			enable(m, "remote.service", "[Service]\nExecStart=/usr/sbin/dropbear -F\n")
		}, false, manual, "dropbear: remote.service"},
		"dropbear by a link": {func(m *hostfs.MemFS) {
			dropbear(m)
			m.AddSymlink("/opt/ssh", "/usr/sbin/dropbear")
			enable(m, "remote.service", "[Service]\nExecStart=/opt/ssh -F\n")
		}, false, manual, "dropbear: remote.service"},
		"dropbear by a shell": {func(m *hostfs.MemFS) {
			dropbear(m)
			enable(m, "remote.service", "[Service]\nExecStart=/bin/sh -c 'exec /usr/sbin/dropbear -F'\n")
		}, false, manual, "dropbear: remote.service"},
		"dropbear's keys only": {func(m *hostfs.MemFS) {
			enable(m, "dropbear-keygen.service", "[Service]\nExecStart=/usr/bin/dropbearkey -t rsa -f /etc/dropbear/key\n")
		}, false, none, ""},
		"tinysshd's socket": {func(m *hostfs.MemFS) {
			m.AddFile("/lib/systemd/system/tinysshd.socket", "[Socket]\nListenStream=22\nAccept=yes\n", 0o644, 0, 0).
				AddFile("/lib/systemd/system/tinysshd@.service", tinysshUnit, 0o644, 0, 0)
			start(m, "tinysshd.socket")
		}, false, manual, "tinysshd: tinysshd.socket"},
		"port 22":               {func(m *hostfs.MemFS) { listen(m, listens22) }, true, manual, "an unknown server: port 22 at /proc/net/tcp"},
		"port 22, with OpenSSH": {func(m *hostfs.MemFS) { openSSH(m); listen(m, listens22) }, true, none, ""},
		"port 22, sshd_config of a removed package": {func(m *hostfs.MemFS) { m.AddFile("/etc/ssh/sshd_config", "", 0o644, 0, 0); listen(m, listens22) }, true, manual, "port 22"},
		"port 22, loopback":                         {func(m *hostfs.MemFS) { listen(m, listens22Local) }, true, none, ""},
		"port 22, not live":                         {func(m *hostfs.MemFS) { listen(m, listens22) }, false, none, ""},
		"port 22 and dropbear":                      {func(m *hostfs.MemFS) { listen(m, listens22); dropbear(m); start(m, "dropbear.service") }, true, manual, "dropbear: "},
		"sockets that are hidden":                   {func(m *hostfs.MemFS) { m.SetError("/proc/net/tcp", fs.ErrPermission) }, true, unsure, "/proc/net/tcp"},
		"a unit that is hidden": {func(m *hostfs.MemFS) {
			enable(m, "remote.service", "")
			m.SetError(unitDir+"multi-user.target.wants", fs.ErrPermission)
		}, false, unsure, "multi-user.target.wants"},
		"a unit that cannot be read": {func(m *hostfs.MemFS) {
			openSSH(m)
			enable(m, "remote.service", "[Service]\nExecStart=/usr/sbin/dropbear -F\n")
			m.SetError(unitDir+"remote.service", fs.ErrPermission)
		}, false, unsure, "remote.service"},
		"OpenSSH cannot be read": {func(m *hostfs.MemFS) {
			openSSH(m)
			m.SetError("/etc/ssh/sshd_config", fs.ErrPermission)
			dropbear(m)
			start(m, "dropbear.service")
		}, false, manual, "dropbear: "},
		"dropbear, removed": {func(m *hostfs.MemFS) { // what dpkg leaves
			m.AddFile("/usr/sbin/dropbear", "x", 0o755, 0, 0).AddFile("/etc/init.d/dropbear", "", 0o644, 0, 0).AddSymlink("/etc/rc2.d/S01dropbear", "../init.d/dropbear").
				AddFile("/lib/systemd/system/apt-daily.timer", "", 0o644, 0, 0)
			start(m, "dropbear.service")
		}, false, none, ""},
		"dropbear, removed, without systemd": {func(m *hostfs.MemFS) {
			m.AddFile("/etc/init.d/dropbear", "", 0o644, 0, 0).AddSymlink("/etc/rc2.d/S01dropbear", "../init.d/dropbear")
		}, false, none, ""},
		"dropbearmulti": {func(m *hostfs.MemFS) {
			enable(m, "remote.service", "[Service]\nExecStart=/usr/local/bin/dropbearmulti dropbear -F -p 2222\n")
		}, false, manual, "dropbear: remote.service"},
		"dropbearmulti, the client": {func(m *hostfs.MemFS) {
			enable(m, "tunnel.service", "[Service]\nExecStart=/usr/local/bin/dropbearmulti dbclient -N host\n")
		}, false, none, ""},
		"tinysshd's socket, the service masked": {func(m *hostfs.MemFS) {
			m.AddFile("/lib/systemd/system/tinysshd.socket", "[Socket]\nListenStream=22\nAccept=yes\n", 0o644, 0, 0).
				AddFile("/lib/systemd/system/tinysshd@.service", tinysshUnit, 0o644, 0, 0).AddSymlink(unitDir+"tinysshd@.service", "/dev/null")
			start(m, "tinysshd.socket")
		}, false, none, ""},
	} {
		t.Run(name, func(t *testing.T) {
			m := hostfs.NewMemFS()
			tc.host(m)
			got := scanChecks(t, e, hostfs.NewTestHost(m, hostfs.RecordedRunner{}, tc.live))
			c := got["ssh.review-other-server"]
			text := c.Reason
			if len(c.Evidence) > 0 && c.Status == manual {
				text = c.Evidence[0].Text
			}
			if c.Status != tc.want || !strings.Contains(text, tc.server) {
				t.Errorf("%s (%s) %+v, want %s with %q", c.Status, c.Reason, c.Evidence, tc.want, tc.server)
			}
			if len(c.Evidence) > 1 {
				t.Errorf("evidence %+v, want one server", c.Evidence)
			}
		})
	}
}

// Active units count, each once: a connection to a socket does not add a
// server, whose name would have the address of the client.
func TestOtherSSHServersActive(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddDir("/run/systemd/system", 0o755, 0, 0).
		AddFile("/lib/systemd/system/tinysshd.socket", "[Socket]\nListenStream=22\nAccept=yes\n", 0o644, 0, 0).
		AddFile("/lib/systemd/system/tinysshd@.service", tinysshUnit, 0o644, 0, 0).
		AddFile(unitDir+"dropbear@.service", "[Service]\nExecStart=/usr/sbin/dropbear -F -p %i\n", 0o644, 0, 0).
		AddSymlink(unitDir+"multi-user.target.wants/dropbear@22.service", unitDir+"dropbear@.service")
	units := "tinysshd.socket loaded active listening TinySSH server socket\n" +
		"tinysshd@0-192.0.2.1:22-192.0.2.9:51820.service loaded active running Tiny SSH server\n" +
		"dropbear@22.service loaded active running x\ndropbear@2222.service loaded active running x\n"
	f, err := otherSSHCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, hostfs.RecordedRunner{"systemctl list-units": {Stdout: units}}, true))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range f.Value.(*OtherSSH).Servers {
		names = append(names, s.Name)
	}
	if got, want := strings.Join(names, " "), "dropbear@22.service dropbear@2222.service tinysshd.socket"; got != want || len(f.Unknown) > 0 {
		t.Errorf("%s, want %s; unknown %v", got, want, f.Unknown)
	}
}
