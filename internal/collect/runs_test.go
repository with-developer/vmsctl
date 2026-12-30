package collect

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
	"github.com/with-developer/vmsctl/profiles"
	builtin "github.com/with-developer/vmsctl/rules"
)

const demoUnit = "/etc/systemd/system/multi-user.target.wants/demo.service"

// unitThatRuns is a target that starts demo.service with these lines in [Service].
func unitThatRuns(service string) *hostfs.MemFS {
	return hostfs.NewMemFS().
		AddFile("/lib/systemd/system/demo.service", "[Service]\n"+service+"\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
		AddSymlink(demoUnit, "/lib/systemd/system/demo.service")
}

// A server that a unit starts through a shell, a script or another program is found, a command that cannot be told makes the
// list partial, and what only names a server is not one.
func TestServersOfAUnit(t *testing.T) {
	t.Parallel()
	const telnetd = "/usr/sbin/in.telnetd"
	for name, tt := range map[string]struct {
		service string
		want    string // the programs of demo.service, "?" when the list is partial
	}{
		"the program itself":     {"ExecStart=/usr/sbin/in.telnetd -debug 23", telnetd},
		"sh -c":                  {"ExecStart=/bin/sh -c 'exec /usr/sbin/in.telnetd -debug 23'", telnetd},
		"sh -c in double quotes": {`ExecStart=/bin/sh -c "exec /usr/sbin/in.telnetd -debug 23"`, telnetd},
		"by its name":            {"ExecStart=/bin/sh -c 'exec in.telnetd -debug 23'", telnetd},
		"bash with options":      {"ExecStart=/usr/bin/bash --norc -eo pipefail -xc 'in.telnetd -debug 23'", telnetd},
		"the last of a list":     {"ExecStart=/bin/sh -c 'mkdir -p /run/x && cd /run/x; in.telnetd -debug 23 &'", telnetd},
		"after a test":           {"ExecStart=/bin/sh -c 'if [ -e /etc/nologin ]; then sleep 1; else in.telnetd; fi'", telnetd},
		"with a variable set":    {"ExecStart=/bin/sh -c 'FOO=1 BAR=2 in.telnetd'", telnetd},
		"a subshell":             {"ExecStart=/bin/sh -c '(sleep 1; in.telnetd)'", telnetd},
		"a shell in a shell":     {`ExecStart=/bin/sh -c "exec bash -c 'exec /usr/sbin/in.telnetd'"`, telnetd},
		"eval":                   {`ExecStart=/bin/sh -c 'eval "in.telnetd -debug 23"'`, telnetd},
		"a case":                 {"ExecStart=/bin/sh -c 'case a in b) true;; *) in.telnetd;; esac'", telnetd},
		"after a redirection":    {"ExecStart=/bin/sh -c '>/dev/null 2>&1 in.telnetd'", telnetd},
		"in quotes":              {`ExecStart=/bin/sh -c 'exec "/usr/sbin/in.telnetd" -debug 23'`, telnetd},

		"a variable of the shell":       {"ExecStart=/bin/sh -c 'D=/usr/sbin/in.telnetd; exec $$D -debug 23'", telnetd},
		"a variable of the unit":        {"Environment=D=/usr/sbin/in.telnetd\nExecStart=/bin/sh -c 'exec $D -debug 23'", telnetd},
		"one that systemd fills in":     {"Environment=D=/usr/sbin/in.telnetd\nExecStart=/bin/sh -c 'exec ${D} -debug 23'", telnetd},
		"one with the arguments":        {`Environment="D=/usr/sbin/in.telnetd -debug 23"` + "\nExecStart=/bin/sh -c 'exec $D'", telnetd},
		"one of an environment file":    {"EnvironmentFile=/etc/default/demo\nExecStart=/bin/sh -c 'exec $DAEMON'", telnetd},
		"one of a file the shell reads": {"ExecStart=/bin/sh -c '. /etc/default/demo; exec $$DAEMON'", telnetd},
		"a default":                     {"ExecStart=/bin/sh -c 'exec $${X:-/usr/sbin/in.telnetd}'", telnetd},
		"its directory is not known":    {"ExecStart=/bin/sh -c 'exec $$(dirname $$0)/in.telnetd'", telnetd},
		"the arguments of the shell":    {`ExecStart=/bin/sh -c 'exec "$$@"' sh /usr/sbin/in.telnetd -debug 23`, telnetd},
		"one of them":                   {"ExecStart=/bin/sh -c 'exec $$1' sh /usr/sbin/in.telnetd", telnetd},
		"command -v":                    {"ExecStart=/bin/sh -c 'exec $$(command -v in.telnetd) -debug 23'", telnetd},

		"env":                    {"ExecStart=/usr/bin/env -i -u HOME LANG=C in.telnetd -debug 23", telnetd},
		"env -S":                 {"ExecStart=/usr/bin/env -S 'LANG=C in.telnetd -debug 23'", telnetd},
		"nice and nohup":         {"ExecStart=/usr/bin/nohup nice -n 5 in.telnetd", telnetd},
		"timeout":                {"ExecStart=/usr/bin/timeout -k 5 1h in.telnetd", telnetd},
		"setpriv":                {"ExecStart=/usr/bin/setpriv --reuid 1000 --clear-groups in.telnetd", telnetd},
		"su":                     {"ExecStart=/bin/su -s /bin/sh -c 'exec in.telnetd' nobody", telnetd},
		"runuser":                {"ExecStart=/sbin/runuser -u nobody -- in.telnetd", telnetd},
		"ip netns":               {"ExecStart=/sbin/ip netns exec blue in.telnetd", telnetd},
		"flock":                  {"ExecStart=/usr/bin/flock -n /run/lock/x -c 'in.telnetd'", telnetd},
		"busybox":                {"ExecStart=/bin/busybox telnetd -F", "/usr/bin/telnetd"},
		"another program":        {"ExecStart=/usr/bin/socat TCP-LISTEN:23,fork EXEC:/usr/sbin/in.telnetd", telnetd},
		"start-stop-daemon":      {"ExecStart=/sbin/start-stop-daemon --start --exec /usr/sbin/in.telnetd", telnetd},
		"the prefix for a shell": {"ExecStart=|exec in.telnetd -debug 23", telnetd},

		"a script":                         {"ExecStart=/opt/start-telnet", telnetd},
		"a script of a shell":              {"ExecStart=/bin/sh -x /opt/start-telnet.txt", telnetd},
		"a script of its directory":        {"WorkingDirectory=/opt\nExecStart=/bin/sh start-telnet.txt", telnetd},
		"after cd":                         {"ExecStart=/bin/sh -c 'cd /opt && exec sh ./start-telnet.txt'", telnetd},
		"of a directory that is not known": {"WorkingDirectory=~\nExecStart=/bin/sh start-telnet.txt", "/bin/sh ?"},
		"an init script":                   {"ExecStart=/etc/init.d/old-telnet start", telnetd},
		"the second command":               {"Type=oneshot\nExecStart=/bin/true\nExecStart=/usr/sbin/in.telnetd", "/bin/true " + telnetd},
		"before the program":               {"ExecStartPre=/bin/sh -c 'in.telnetd &'\nExecStart=/usr/bin/web", "/usr/bin/web " + telnetd},
		"after the program":                {"ExecStart=/usr/bin/web\nExecStartPost=-/usr/sbin/in.telnetd", "/usr/bin/web " + telnetd},
		"two servers":                      {"ExecStart=/bin/sh -c 'in.telnetd & exec /usr/sbin/snmpd -f'", telnetd + " /usr/sbin/snmpd"},
		"one known, another is not":        {"ExecStart=/bin/sh -c '$$(cat /etc/cmd) & exec in.telnetd'", telnetd + " ?"},

		"an argument of a script":        {"ExecStart=/bin/sh /opt/wrapper.sh /usr/sbin/in.telnetd -debug 23", telnetd},
		"by its name to a script":        {"ExecStart=/opt/wrapper.sh in.telnetd", telnetd},
		"in a file that the shell reads": {"ExecStart=/bin/sh -c '. /opt/start-telnet.txt'", telnetd},
		"a script by its name":           {"ExecStart=/bin/sh -c 'exec start-remote'", telnetd},
		"env with the name of a script":  {"ExecStart=/usr/bin/env start-remote", telnetd},
		"busybox in a script":            {"ExecStart=/opt/busybox.sh", "/usr/bin/telnetd"},
		"a shell in a script":            {"ExecStart=/opt/nested.sh", telnetd},
		"after a here-document":          {"ExecStart=/opt/document.sh", telnetd},
		"a link with another name":       {"ExecStart=/usr/local/sbin/remote -debug 23", telnetd},
		"set and the arguments":          {`ExecStart=/bin/sh -c 'set -- in.telnetd -debug 23; exec "$$@"'`, telnetd},
		"shift":                          {`ExecStart=/bin/sh -c 'shift; exec "$$@"' sh web in.telnetd`, telnetd},
		"one of two values":              {"ExecStart=/bin/sh -c 'D=in.telnetd; [ -x /usr/bin/web ] && D=/usr/bin/web; exec $$D'", telnetd},
		"one of the values of an if":     {"ExecStart=/bin/sh -c 'if [ -e /x ]; then D=in.telnetd; else D=web; fi; exec $$D'", telnetd},
		"a value that grows":             {`ExecStart=/bin/bash -c 'D=in.telnetd; D+=" -debug 23"; exec $$D'`, telnetd},

		"a variable for one command": {`ExecStart=/bin/sh -c "D=in.telnetd sh -c 'exec $$D'"`, telnetd},
		"a variable of env":          {"ExecStart=/usr/bin/env D=in.telnetd sh -c 'exec $$D'", telnetd},
		"a script that runs itself":  {"ExecStart=/opt/self.sh restart", telnetd},

		"a script with many large programs":      {"ExecStart=/opt/calls.sh", "/opt/calls.sh"},
		"a value that is replaced":               {"ExecStart=/bin/sh -c 'D=in.telnetd; D=web; exec $$D'", "/bin/sh"},
		"a value that may be another":            {"ExecStart=/bin/sh -c 'D=web; [ -e /x ] && D=$$(cat /x); exec $$D'", "/bin/sh ?"},
		"a script of a specifier":                {"ExecStart=/bin/sh %h/start.sh", "/bin/sh ?"},
		"two files, one of which sets variables": {"ExecStart=/bin/sh -c '. /opt/web.sh; . /etc/default/demo; exec $$OTHER'", "/bin/sh ?"},
		"a script that is too long":              {"ExecStart=/bin/sh /opt/long.sh", "/bin/sh ?"},
		"start-stop-daemon that stops":           {"ExecStartPre=/sbin/start-stop-daemon --stop --exec /usr/sbin/snmpd\nExecStart=/usr/bin/web", "/usr/bin/web"},
		"a user with the name, in a script":      {"ExecStart=/opt/user.sh", "/opt/user.sh"},

		"a command that is not known": {"ExecStart=/bin/sh -c '$$(cat /etc/cmd) -F'", "/bin/sh ?"},
		"a variable that systemd sets": {
			"ExecStart=/bin/sh -c 'exec $RUNTIME_DIRECTORY'", "/bin/sh ?",
		},
		"a variable of a file that is missing": {"ExecStart=/bin/sh -c '. /etc/default/none; exec $$DAEMON'", "/bin/sh ?"},
		"a variable that the shell reads":      {"ExecStart=/bin/sh -c 'read cmd < /etc/cmd; exec $$cmd'", "/bin/sh ?"},
		"a loop over programs":                 {"ExecStart=/bin/sh -c 'for d in a b; do $$d; done'", "/bin/sh ?"},
		"a quote that never ends":              {`ExecStart=/bin/sh -c 'exec "web'`, "/bin/sh ?"},
		"env with a variable":                  {"ExecStart=/usr/bin/env ${RUNTIME_DIRECTORY}", "/usr/bin/env ?"},
		"a script that is not known":           {"ExecStart=/bin/sh $RUNTIME_DIRECTORY", "/bin/sh ?"},
		"a script that cannot be read":         {"ExecStart=/bin/sh /opt/secret.sh", "/bin/sh ?"},

		"an ordinary program":          {"ExecStart=/usr/bin/web --port 80", "/usr/bin/web"},
		"an ordinary shell":            {"ExecStart=/bin/sh -c 'exec /usr/bin/web --name \"$$(hostname)\" $$OPTS >>/var/log/web 2>&1'", "/bin/sh"},
		"arguments that are not known": {"ExecStart=/bin/sh -c 'exec web $$(cat /etc/args) $$RUNTIME_DIRECTORY'", "/bin/sh"},
		"a variable that is not set":   {"ExecStart=/bin/sh -c '$$PREFIX web'", "/bin/sh"},
		"a test for the program":       {"ExecStart=/bin/sh -c '[ -x /usr/sbin/in.telnetd ] || exit 1'", "/bin/sh"},
		"it stops one":                 {"ExecStart=/bin/sh -c 'pkill in.telnetd; killall -q telnetd; systemctl stop snmpd'", "/bin/sh"},
		"it prints the name":           {"ExecStart=/bin/sh -c 'echo telnetd /usr/sbin/in.telnetd # in.telnetd'", "/bin/sh"},
		"an argument with the name":    {"ExecStart=/usr/bin/web --user telnetd --watch snmpd", "/usr/bin/web"},
		"a user with the name":         {"ExecStart=/sbin/runuser -u telnetd -- /usr/bin/web", "/sbin/runuser"},
		"a file with the name":         {"ExecStart=/usr/bin/web --pid /run/telnetd --conf /etc/pam.d/snmpd --mib /usr/share/snmpd", "/usr/bin/web"},
		"a comment of a script":        {"ExecStart=/opt/web.sh", "/opt/web.sh"},
		"a command to stop":            {"ExecStart=/usr/bin/web\nExecStop=/usr/sbin/in.telnetd\nExecReload=/usr/sbin/in.telnetd", "/usr/bin/web"},
		"a line that systemd refuses":  {"ExecStart=/usr/bin/web\nExecStartPre=/bin/sh -c 'in.telnetd", "/usr/bin/web"},
		"no command":                   {"Type=oneshot", ""},
	} {
		t.Run(name, func(t *testing.T) {
			m := unitThatRuns(tt.service).
				AddFile(telnetd, "\x7fELF telnetd", 0o755, 0, 0).AddFile("/usr/sbin/snmpd", "\x7fELF", 0o755, 0, 0).AddDir("/usr/share/snmpd", 0o755, 0, 0).
				AddFile("/etc/default/demo", "# settings\nDAEMON=/usr/sbin/in.telnetd\n", 0o644, 0, 0).
				AddFile("/opt/start-telnet", "#!/bin/sh\nDAEMON=/usr/sbin/in.telnetd\nexec $DAEMON -debug 23\n", 0o755, 0, 0).
				AddFile("/opt/start-telnet.txt", "exec in.telnetd -debug 23\n", 0o644, 0, 0).
				AddFile("/opt/web.sh", "#!/bin/sh\n# not in.telnetd\nexec web $(cat /etc/args)\n", 0o755, 0, 0).
				AddFile("/opt/wrapper.sh", "#!/bin/sh\nexec \"$@\"\n", 0o755, 0, 0).
				AddFile("/usr/local/bin/start-remote", "#!/bin/sh\nexec in.telnetd -debug 23\n", 0o755, 0, 0).
				AddFile("/opt/busybox.sh", "#!/bin/sh\nexec busybox telnetd -F\n", 0o755, 0, 0).
				AddFile("/opt/nested.sh", "#!/bin/sh\nnice -n 5 sh -c 'exec in.telnetd'\n", 0o755, 0, 0).
				AddFile("/opt/document.sh", "#!/bin/sh\ncat <<EOF\nIt's telnetd\nEOF\nif true; then\n  nohup in.telnetd &\nfi\n", 0o755, 0, 0).
				AddFile("/opt/user.sh", "#!/bin/sh\nexec sudo -u telnetd /usr/bin/web\n", 0o755, 0, 0).
				AddFile("/opt/long.sh", strings.Repeat("# long\n", maxScript/7+1), 0o755, 0, 0).
				AddFile("/opt/self.sh", "#!/bin/sh\n. /opt/self.sh\ncase $1 in\nrestart) $0 stop \"$@\"; $0 reload \"$@\"; $0 start \"$@\" ;;\nreload) $0 restart \"$@\"; $0 stop \"$@\" ;;\nstart) in.telnetd ;;\nesac\n", 0o755, 0, 0).
				AddFile("/usr/bin/large", "\x7fELF"+strings.Repeat("x", 200<<10), 0o755, 0, 0).
				AddFile("/opt/calls.sh", "#!/bin/sh\n"+strings.Repeat("large --help\n", 100), 0o755, 0, 0).
				AddSymlink("/usr/local/sbin/remote", "../../sbin/in.telnetd").
				AddFile("/opt/secret.sh", "", 0o700, 0, 0).SetError("/opt/secret.sh", fs.ErrPermission).
				AddFile("/etc/init.d/old-telnet", "#!/bin/sh\nstart-stop-daemon --start --exec /usr/sbin/in.telnetd\n", 0o755, 0, 0)
			f := servicesCollect(t, hostfs.NewTestHost(m, nil, false))
			var got []string
			for _, s := range f.Value.(*Services).Started {
				if s.Name != "demo.service" || s.Kind != "unit" || s.Source != demoUnit {
					t.Errorf("started %+v", s)
				}
				if s.Program != "" {
					got = append(got, s.Program)
				}
			}
			if slices.Contains(f.Partial, "started") {
				got = append(got, "?")
			}
			if g := strings.Join(got, " "); g != tt.want {
				t.Errorf("%s\ngot  %q\nwant %q (skipped %v)", tt.service, g, tt.want, f.Skipped)
			}
		})
	}
}

// What a command line holds besides the program never leaves the reader.
func TestServersOfAUnitKeepNoSecret(t *testing.T) {
	t.Parallel()
	for _, service := range []string{
		"ExecStart=/bin/sh -c 'TOKEN=PLANTED $$(cat /PLANTED) --password PLANTED'",
		"ExecStart=/bin/sh -c 'PLANTED=1; exec \"PLANTED$$(x)/snmpd\" -c PLANTED'",
		"ExecStart=/bin/sh -c 'web --token=PLANTED:/usr/sbin/snmpd'",
		"Environment=D=PLANTED\nExecStart=/bin/sh -c '$D$$(x)/snmpd'",
	} {
		f := servicesCollect(t, hostfs.NewTestHost(unitThatRuns(service), nil, false))
		s := f.Value.(*Services)
		if text := startedNames(s) + strings.Join(f.Skipped, " "); strings.Contains(text, "PLANTED") {
			t.Errorf("%s: %s", service, text)
		}
		if len(s.Started) == 0 {
			t.Errorf("%s: nothing is started", service)
		}
	}
}

// A socket or a timer starts what its service runs, and a masked unit nothing.
// Whether a cmsd is the one of XRootD or of CDE is told by its path, also behind
// a shell and a link.
func TestServersCalledCmsd(t *testing.T) {
	t.Parallel()
	for exec, want := range map[string]string{
		"/usr/bin/cmsd -l /var/log/cmsd.log":        "/usr/bin/cmsd",
		"/bin/sh -c 'exec /usr/bin/cmsd -n x'":      "/usr/bin/cmsd",
		"/bin/sh -c 'exec /usr/dt/bin/rpc.cmsd'":    "/usr/dt/bin/rpc.cmsd",
		"/usr/local/bin/cmsd":                       "/usr/dt/bin/rpc.cmsd",
		"/bin/sh -c 'exec /usr/local/bin/cmsd'":     "/usr/dt/bin/rpc.cmsd",
		"/usr/bin/socat - EXEC:/usr/local/bin/cmsd": "/usr/dt/bin/rpc.cmsd",
		"/bin/sh -c 'exec /opt/links/cmsd'":         "/usr/dt/bin/rpc.cmsd", // a link to a link
		"/bin/sh -c 'exec /opt/loop/cmsd'":          "/opt/loop/cmsd",
	} {
		m := unitThatRuns("ExecStart="+exec).
			AddFile("/usr/bin/cmsd", "\x7fELF", 0o755, 0, 0).AddFile("/usr/dt/bin/rpc.cmsd", "\x7fELF", 0o755, 0, 0).AddFile("/usr/bin/socat", "\x7fELF", 0o755, 0, 0).
			AddSymlink("/usr/local/bin/cmsd", "../../dt/bin/rpc.cmsd").AddSymlink("/opt/links/cmsd", "/usr/local/bin/cmsd").AddSymlink("/opt/loop/cmsd", "cmsd")
		var got []string
		for _, s := range servicesCollect(t, hostfs.NewTestHost(m, nil, false)).Value.(*Services).Started {
			got = append(got, s.Program)
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%s: got %q, want %q", exec, g, want)
		}
	}
}

func TestServersOfAnActivatedUnit(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/lib/systemd/system/remote.socket", "[Socket]\nListenStream=23\nAccept=yes\n", 0o644, 0, 0).
		AddFile("/lib/systemd/system/remote@.service", "[Service]\nExecStart=-/bin/sh -c 'exec /usr/sbin/in.telnetd'\n", 0o644, 0, 0).
		AddSymlink("/etc/systemd/system/sockets.target.wants/remote.socket", "/lib/systemd/system/remote.socket").
		AddSymlink("/etc/systemd/system/multi-user.target.wants/off.service", "/lib/systemd/system/off.service").
		AddSymlink("/etc/systemd/system/off.service", "/dev/null").
		AddFile("/lib/systemd/system/off.service", "[Service]\nExecStart=/bin/sh -c '$$(x)'\n", 0o644, 0, 0)
	f := servicesCollect(t, hostfs.NewTestHost(m, nil, false))
	if got := startedNames(f.Value.(*Services)); got != "unit:remote:/usr/sbin/in.telnetd" || len(f.Skipped) > 0 {
		t.Errorf("started %s, skipped %v", got, f.Skipped)
	}
}

// An init script counts beside a unit with its name unless systemd starts the target.
func TestInitScriptBesideAUnit(t *testing.T) {
	t.Parallel()
	target := func(init func(*hostfs.MemFS)) *hostfs.MemFS {
		m := hostfs.NewMemFS().
			AddFile("/lib/systemd/system/snmpd.service", "[Service]\nExecStart=/usr/sbin/snmpd -f\n", 0o644, 0, 0).
			AddFile("/etc/init.d/snmpd", "#!/bin/sh\nstart-stop-daemon --start --exec /usr/sbin/snmpd \\\n  --name snmpd\n", 0o755, 0, 0).
			AddSymlink("/etc/rc2.d/S01snmpd", "../init.d/snmpd").
			AddFile("/etc/init.d/remote", "#!/usr/bin/env /lib/init/init-d-script\nDAEMON=/usr/sbin/in.telnetd\n", 0o755, 0, 0).
			AddSymlink("/etc/rc2.d/S02remote", "../init.d/remote").
			AddFile("/etc/init.d/cron", "#!/bin/sh\nDAEMON=/usr/sbin/cron\nstart-stop-daemon --start --exec $DAEMON\n", 0o755, 0, 0).
			AddSymlink("/etc/rc2.d/S03cron", "../init.d/cron")
		init(m)
		return m
	}
	const others = "sysv:cron: sysv:remote:/usr/sbin/in.telnetd"
	for name, tt := range map[string]struct {
		init func(*hostfs.MemFS)
		live bool
		want string
	}{
		"sysvinit": {func(m *hostfs.MemFS) { m.AddFile("/sbin/init", "\x7fELF", 0o755, 0, 0) }, false, others + " sysv:snmpd:/usr/sbin/snmpd"},
		"a link to another init": {func(m *hostfs.MemFS) {
			m.AddSymlink("/sbin/init", "../lib/sysvinit/init").AddFile("/lib/sysvinit/init", "\x7fELF", 0o755, 0, 0)
		}, false, others + " sysv:snmpd:/usr/sbin/snmpd"},
		"systemd": {func(m *hostfs.MemFS) { m.AddSymlink("/sbin/init", "../lib/systemd/systemd") }, false, others},
		"systemd runs, whatever the link": {func(m *hostfs.MemFS) {
			m.AddFile("/sbin/init", "\x7fELF", 0o755, 0, 0).AddDir("/run/systemd/system", 0o755, 0, 0)
		}, true, others},
		"no init, as in a container": {func(*hostfs.MemFS) {}, false, others},
	} {
		h := hostfs.NewTestHost(listen(target(tt.init)), hostfs.RecordedRunner{"systemctl list-units": {}}, tt.live)
		f := servicesCollect(t, h)
		if got := startedNames(f.Value.(*Services)); got != tt.want {
			t.Errorf("%s: started %s, want %s (skipped %v)", name, got, tt.want, f.Skipped)
		}
		if got := f.Value.(*Services).BySystemd; got != (tt.want == others) {
			t.Errorf("%s: by systemd %t", name, got)
		}
	}
}

// The text of a script that cannot be read may start anything.
func TestInitScriptThatCannotBeRead(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/init.d/x", "", 0o700, 0, 0).SetError("/etc/init.d/x", fs.ErrPermission).AddSymlink("/etc/rc2.d/S01x", "../init.d/x")
	f := servicesCollect(t, hostfs.NewTestHost(m, nil, false))
	if !slices.Contains(f.Partial, "started") {
		t.Errorf("partial %v, skipped %v", f.Partial, f.Skipped)
	}
}

// kdumpLike adds a unit like kdump.service of Rocky Linux 9: its script sets many variables, runs many programs, and runs a long
// script with other arguments again and again. last is the last line of the long one.
func kdumpLike(last string) *hostfs.MemFS {
	var control, helper strings.Builder
	control.WriteString("#!/bin/bash\n")
	for i := range 200 {
		fmt.Fprintf(&control, "SETTING_%d=\"the value number %d of the settings\"\n", i, i)
	}
	for i := range 1500 {
		fmt.Fprintf(&control, "tool%d --option \"$SETTING_%d\" /var/lib/demo || true\n", i%50, i%200)
	}
	for i := range 40 {
		fmt.Fprintf(&control, "/usr/sbin/helper --step %d\n", i)
	}
	control.WriteString("/usr/sbin/helper --run in.telnetd\n")
	helper.WriteString("#!/bin/sh\n")
	for i := range 1000 {
		fmt.Fprintf(&helper, "[ -e /etc/demo/%d ] && tool%d --verbose\n", i, i%50)
	}
	helper.WriteString(last + "\n")
	return unitThatRuns("ExecStart=/usr/bin/control start").
		AddFile("/usr/bin/control", control.String(), 0o755, 0, 0).
		AddFile("/usr/sbin/helper", helper.String(), 0o755, 0, 0).
		AddFile("/usr/bin/tool1", "\x7fELF", 0o755, 0, 0)
}

// The scripts of kdump, which a stock server has, are read to their end, and what they run is still found: also what depends on
// the arguments of the last of many calls, or on a variable (#684).
func TestServersOfLongScripts(t *testing.T) {
	t.Parallel()
	for last, want := range map[string]string{
		"exit 0":                                "/usr/bin/control",
		`case $1 in --run) exec "$2" -d;; esac`: "/usr/bin/in.telnetd",
	} {
		f := servicesCollect(t, hostfs.NewTestHost(kdumpLike(last), nil, false))
		if len(f.Partial) > 0 || len(f.Skipped) > 0 {
			t.Errorf("%s: partial %v, skipped %v", last, f.Partial, f.Skipped)
		}
		if got := strings.TrimPrefix(startedNames(f.Value.(*Services)), "unit:demo:"); got != want {
			t.Errorf("%s: got %q, want %q", last, got, want)
		}
	}
	// The same script with the same arguments counts again when a variable is another.
	m := unitThatRuns("ExecStart=/usr/bin/control").
		AddFile("/usr/bin/control", "#!/bin/sh\nexport SERVER=cron\nhelper\nSERVER=in.telnetd\nhelper\n", 0o755, 0, 0).
		AddFile("/usr/bin/helper", "#!/bin/sh\nexec /usr/sbin/$SERVER\n", 0o755, 0, 0)
	if got := servicesCollect(t, hostfs.NewTestHost(m, nil, false)).Value.(*Services).Started[0].Program; got != "/usr/sbin/in.telnetd" {
		t.Errorf("the second value: got %q", got)
	}
}

// The commands of a unit share a limit too. What one of them runs that has nothing left is not known.
func TestWorkOfAUnit(t *testing.T) {
	// Not parallel: it measures time.
	service := strings.Repeat("ExecStartPre=/opt/heavy\n", 40) + "ExecStart=/opt/ssh.sh"
	m := unitThatRuns(service).
		AddFile("/opt/heavy", heavyScript, 0o755, 0, 0).
		AddFile("/opt/long", "#!/bin/sh\n"+strings.Repeat("#", maxScript-100), 0o755, 0, 0).
		AddFile("/opt/ssh.sh", "#!/bin/sh\nexec /usr/sbin/sshd -D\n", 0o755, 0, 0)
	units := newUnitFiles(t.Context(), m, false)
	units.files["demo.service"] = "/lib/systemd/system/demo.service"
	start := time.Now()
	_, _, unknown := units.serversOf("demo.service")
	if took := time.Since(start); took > 60*time.Second { // a second or two without the race detector
		t.Errorf("it took %v", took)
	}
	runs := units.runsOf("demo.service")
	if runs[0].work > maxDaemonWork/8 || len(unknown) == 0 || unknown[0] != "/lib/systemd/system/demo.service:2" {
		t.Errorf("the first command is not heavy: %d left, unknown %v", runs[0].work, unknown)
	}
	if last := runs[len(runs)-1]; len(unknown) != len(runs) || !last.runs("sshd") && !last.unknown() {
		t.Errorf("%d of %d commands are not known; sshd %v, unknown %v", len(unknown), len(runs), last.runs("sshd"), last.unknown())
	}
}

// heavyScript takes all the work that one command line may have, and that of the daemons.
// What it reads is mostly comments, which are quick to read.
var heavyScript = "#!/bin/sh\nf() {\nsmbd\n" + strings.Repeat("#", 100000) + "\n}\n" + strings.Repeat("A=a$A; f $A; f b$A; sh /opt/long $A\n", 200)

// The collector ends soon after its time does, and says that it did not see everything, also with many heavy scripts.
func TestServicesStopInTime(t *testing.T) {
	// Not parallel: it measures time.
	scripts := unitThatRuns("ExecStart=/usr/bin/true").AddFile("/opt/long", "#!/bin/sh\n"+strings.Repeat("#", maxScript-100), 0o755, 0, 0)
	for i := range 40 {
		name := fmt.Sprintf("heavy%d", i)
		scripts.AddFile("/etc/init.d/"+name, heavyScript, 0o755, 0, 0).AddSymlink("/etc/rc2.d/S01"+name, "../init.d/"+name)
	}
	for name, m := range map[string]*hostfs.MemFS{
		"init scripts":       scripts,
		"commands of a unit": unitThatRuns(strings.Repeat("ExecStartPre=/opt/heavy\n", 40)+"ExecStart=/usr/bin/true").AddFile("/opt/heavy", heavyScript, 0o755, 0, 0).AddFile("/opt/long", "#!/bin/sh\n"+strings.Repeat("#", maxScript-100), 0o755, 0, 0),
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		start := time.Now()
		f, err := servicesCollector{}.Collect(ctx, hostfs.NewTestHost(m, nil, false))
		cancel()
		if took := time.Since(start); err != nil || took > 10*time.Second || !slices.Contains(f.Partial, "started") { // 0.2 seconds without the race detector
			t.Errorf("%s: %v, %v, partial %v", name, took, err, f.Partial)
		}
	}
	// Nothing is followed when the time is over, and nothing is known of what the commands run.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	units := newUnitFiles(ctx, unitThatRuns("ExecStart=/opt/heavy").AddFile("/opt/heavy", heavyScript, 0o755, 0, 0), false)
	units.files["demo.service"] = "/lib/systemd/system/demo.service"
	if servers, _, unknown := units.serversOf("demo.service"); len(servers) > 0 || len(unknown) != 1 || !units.runsOf("demo.service")[0].unknown() || units.runsOf("demo.service")[0].work < maxDaemonWork {
		t.Errorf("after the time is over: servers %v, unknown %v, %+v", servers, unknown, units.runsOf("demo.service")[0])
	}
}

// To read a program that turns out to be no script is work too: an image can have one under many names.
func TestWorkOfProgramsThatAreNoScripts(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/big", strings.Repeat("\x7fELF", maxScript/4), 0o755, 0, 0)
	var text strings.Builder
	for i := range 5000 {
		m.AddSymlink(fmt.Sprintf("/l/%d", i), "/big")
		fmt.Fprintf(&text, "/l/%d;", i)
	}
	r := &commandReader{units: newUnitFiles(t.Context(), m, false), dir: "/", vars: map[string]string{}, lost: map[string]bool{}, work: maxCommandWork, env: func(string) (string, varState) { return "", varUnset }}
	if r.shell(text.String(), nil, 0); r.work >= 0 || !r.unknown || len(r.units.noScripts) > maxCommandWork/(maxScript/noScriptBytes)+1 {
		t.Errorf("%d left, %d read", r.work, len(r.units.noScripts))
	}
}

// Every program that a check of the services wants off is one that the reader of command lines looks for, and the
// other way round: a server that only the check knows would pass behind a shell.
func TestUnwantedServersAreThoseOfTheRules(t *testing.T) {
	t.Parallel()
	content, err := engine.Load(builtin.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	var patterns []*regexp.Regexp
	for ref, check := range content.Checks {
		if !strings.HasPrefix(ref, "services.no-") || check.Violations == nil {
			continue
		}
		for _, m := range regexp.MustCompile(`s\.program\.matches\("([^"]+)"\)`).FindAllStringSubmatch(check.Violations.Where, -1) {
			patterns = append(patterns, regexp.MustCompile(strings.ReplaceAll(m[1], `\\`, `\`)))
		}
	}
	if len(patterns) < 8 {
		t.Fatalf("only %d rules match a program", len(patterns))
	}
	names := strings.Fields("telnetd in.telnetd fingerd in.fingerd cfingerd rshd in.rshd rlogind rexecd in.rexecd tftpd in.tftpd atftpd talkd in.talkd ntalkd in.ntalkd " +
		"snmpd rpc.nfsd unfsd ganesha.nfsd automount automountd ypserv ypbind yppasswdd rpc.yppasswdd ypxfrd rpc.ypxfrd rusersd rpc.rusersd rwalld sprayd rstatd rexd cmsd rpc.cmsd ttdbserverd " +
		"sadmind pcnfsd ypupdated rquotad rpc.rquotad nisd rpc.nisd")
	for _, name := range names {
		if !unwantedServer.MatchString(name) {
			t.Errorf("%s is not one of unwantedServer", name)
		}
	}
	for _, p := range patterns {
		if !slices.ContainsFunc(names, func(n string) bool { return p.MatchString(path.Join("/usr/sbin", n)) }) {
			t.Errorf("no name here matches %s: add those of the rule here and to unwantedServer", p)
		}
	}
	for _, name := range names {
		if !slices.ContainsFunc(patterns, func(p *regexp.Regexp) bool { return p.MatchString("/usr/sbin/" + name) }) {
			t.Errorf("no rule wants %s off", name)
		}
	}
}

// A command line of an image that nobody trusts cannot make the reader work for long.
func TestServersOfAreBounded(t *testing.T) {
	// Not parallel: it measures time.
	for name, text := range map[string]string{
		"a variable that doubles":   "X=" + strings.Repeat("a", 1000) + strings.Repeat(`; X="$X$X"`, 1000) + "; exec $X",
		"the arguments, many times": strings.Repeat("$@", 200000),
		"nested commands":           strings.Repeat("$(", 100000) + strings.Repeat(")", 100000),
		"nested shells":             strings.Repeat("sh -c ", 100000),
		"programs that run another": strings.Repeat("env ", 200000),
		"many commands":             strings.Repeat("a;", 400000),
		"many words of the shell":   strings.Repeat("if ", 300000),
		"many scripts":              strings.Repeat("sh /x;", 100000),
		"many files":                strings.Repeat(". /x;", 100000),
	} {
		start := time.Now()
		m := hostfs.NewMemFS().AddFile("/x", strings.Repeat("a b\n", maxScript/4), 0o755, 0, 0)
		r := &commandReader{units: newUnitFiles(t.Context(), m, false), dir: "/", vars: map[string]string{}, lost: map[string]bool{}, work: maxCommandWork, env: func(string) (string, varState) { return "", varUnset }}
		r.shell(text, []string{"sh", text}, 0)
		if took := time.Since(start); took > 30*time.Second { // a fraction of a second without the race detector
			t.Errorf("%s: %v", name, took)
		}
		t.Log(name, time.Since(start), r.unknown)
	}
}

func FuzzServersOf(f *testing.F) {
	for _, s := range []string{
		"exec /usr/sbin/in.telnetd -debug 23", "a=`x \"$(y)\"`; ${a:-b} | c > d 2>&1 &", "case $x in a|b) c;; esac", "\"$@\" '", "$((1+2)) ${", "env -S 'x", "((((", "su -c su -c",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		units := newUnitFiles(t.Context(), hostfs.NewMemFS(), false)
		r := &commandReader{units: units, vars: map[string]string{}, lost: map[string]bool{}, work: maxCommandWork, env: func(string) (string, varState) { return "", varUnset }}
		r.shell(text, []string{"sh", text}, 0)
		r.run(append([]string{"env"}, strings.Fields(text)...), 0)
		for _, p := range r.servers {
			if !programPath.MatchString(p) || !unwantedServer.MatchString(path.Base(p)) {
				panic("not a server: " + p)
			}
		}
	})
}

// To look for the end of what has none is work too, or else a file of 256 KiB takes minutes.
func TestWorkOfUnclosedBrackets(t *testing.T) {
	t.Parallel()
	for _, part := range []string{"a=(", "a+=( ", "(", "((a);", "$[", "$(( ( ))"} {
		text := strings.Repeat(part, 100000/len(part))
		r := &commandReader{units: newUnitFiles(t.Context(), hostfs.NewMemFS(), false), dir: "/", vars: map[string]string{}, lost: map[string]bool{}, work: maxCommandWork, env: func(string) (string, varState) { return "", varUnset }}
		if r.shell(text, nil, 0); r.work >= 0 {
			t.Errorf("%q: %d left of %d", part, r.work, maxCommandWork)
		}
	}
}
