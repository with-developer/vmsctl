package collect

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// elf is how a program begins that is not a script.
const elf = "\x7fELF"

// osRelease adds the file that names a distribution, such as "ubuntu 24.04".
func osRelease(m *hostfs.MemFS, distro string) {
	id, version, _ := strings.Cut(distro, " ")
	m.AddFile("/etc/os-release", "ID="+id+"\nID_LIKE=\"debian rhel\"\nVERSION_ID=\""+version+"\"\n", 0o644, 0, 0)
}

// The table says what the packages of each distribution printed.
func TestSSHDDefaultsAreMeasured(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/sshd/defaults.txt")
	if err != nil {
		t.Fatal(err)
	}
	measured := map[string]bool{}
	for block := range strings.SplitSeq(string(data), "\n[") {
		head, lines, _ := strings.Cut(strings.TrimSpace(block), "\n")
		distro, pkg, ok := strings.Cut(head, "] openssh-server-")
		if !ok {
			continue // the comment at the top
		}
		// OpenSSH before 7.4 does not print all of them.
		old := strings.HasPrefix(pkg, "6.")
		measured[distro] = true
		release := distro
		if distro != "ubuntu 22.04" && distro != "ubuntu 24.04" && distro != "ubuntu 26.04" && distro != "amzn 2023" {
			release += ".8"
		}
		m := hostfs.NewMemFS()
		osRelease(m, release)
		defaults, splits := sshdDefaultsOf(m)
		printed := map[string]string{}
		for line := range strings.Lines(lines) {
			key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
			switch {
			case key == "usepam" && value == "0": // of OpenSSH 6.4
				value = "no"
			case old && key == "authenticationmethods" && value == "": // which has no name for it yet
				value = "any"
			}
			printed[key] = normalizeSSHDValue(value)
			if got := defaults[key].Value; got != printed[key] {
				t.Errorf("%s: %s is %q, and sshd -T of %s printed %q", distro, key, got, pkg, value)
			}
		}
		for key := range defaults {
			if _, ok := printed[key]; !ok && !old {
				t.Errorf("%s: sshd -T of %s printed no %s", distro, pkg, key)
			}
		}
		if _, separate := printed[sshdChallenge]; separate != (splits == splitsOld) || splits == splitsUnknown {
			t.Errorf("%s: splits = %v", distro, splits)
		}
	}
	for distro := range sshdMeasured {
		if !measured[distro] {
			t.Errorf("%s has no output in testdata", distro)
		}
	}
	for _, distro := range []string{"debian 11", "debian ", "centos 9", "rocky 8", "ubuntu 24.10", "ubuntu 24", "ubuntu 24.04.1", "linuxmint 22", "alpine 3.23", "alpine 3"} {
		m := hostfs.NewMemFS()
		osRelease(m, distro)
		if defaults, splits := sshdDefaultsOf(m); defaults != nil || splits != splitsUnknown {
			t.Errorf("%s: %v, and nobody read its defaults", distro, defaults)
		}
	}
}

// The verdicts on a mounted root or an image, whose files say little.
func TestSSHDDefaultVerdicts(t *testing.T) {
	t.Parallel()
	const pass, fail, unsure = engine.StatusPass, engine.StatusFail, engine.StatusError
	const include = "Include /etc/ssh/sshd_config.d/*.conf\n"
	file := func(name, text string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(name, text, 0o644, 0, 0) }
	}
	unit := func(command string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { enable(m, "ssh.service", "[Service]\nExecStart="+command+"\n") }
	}
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		distro, config        string
		change                func(*hostfs.MemFS)
		empty, root, password engine.Status
		source                string // in the evidence of the check for empty passwords
	}{
		"nothing is set":        {"ubuntu 24.04", include, nil, pass, fail, fail, "default (sshd of ubuntu 24.04)"},
		"with its unit":         {"rocky 9.8", include, unit("/usr/sbin/sshd -D $OPTIONS"), pass, fail, fail, "default (sshd of rocky 9)"},
		"Alpine Linux":          {"alpine 3.22.8", "", nil, pass, fail, fail, "default (sshd of alpine 3.22)"},
		"an old release":        {"debian 11", include, nil, unsure, unsure, unsure, ""},
		"a derived one":         {"linuxmint 22.1", include, nil, unsure, unsure, unsure, ""},
		"no os-release":         {"", include, nil, unsure, unsure, unsure, ""},
		"passwords are off":     {"debian 12", "PasswordAuthentication no\nKbdInteractiveAuthentication no # keys\n", nil, pass, fail, pass, ""},
		"PAM still asks":        {"debian 12", "PasswordAuthentication no\n", nil, pass, fail, fail, ""},
		"only keys, Enterprise": {"rhel 7.9", "PasswordAuthentication no\nChallengeResponseAuthentication no\n", nil, pass, fail, pass, ""},
		// Before OpenSSH 8.7 the other keyword, which is on, turns this one on.
		"only the second keyword, Enterprise Linux 7": {"centos 7", "PasswordAuthentication no\nKbdInteractiveAuthentication no\n", nil, pass, fail, fail, ""},
		"only keys by AuthenticationMethods":          {"debian 12", "AuthenticationMethods publickey,hostbased publickey\n", nil, pass, fail, pass, ""},
		"an option that takes it back":                {"debian 12", "AuthenticationMethods publickey\n", unit("/usr/sbin/sshd -D -oAuthenticationMethods=any"), pass, fail, fail, ""},

		"a drop-in":             {"ubuntu 24.04", include, file("/etc/ssh/sshd_config.d/a.conf", "PermitEmptyPasswords yes\n"), fail, fail, fail, "/etc/ssh/sshd_config.d/a.conf:1"},
		"an option":             {"debian 12", "", file("/etc/default/ssh", "SSHD_OPTS=-oPermitEmptyPasswords=yes\n"), pass, fail, fail, ""}, // nothing uses the file
		"an option of its unit": {"debian 12", "", unit("/usr/sbin/sshd -D -oPermitEmptyPasswords=yes"), fail, fail, fail, unitDir + "ssh.service:2"},
		"an option in /etc/default/ssh": {"debian 12", "", func(m *hostfs.MemFS) {
			m.AddFile("/etc/default/ssh", "SSHD_OPTS='-o PermitEmptyPasswords=yes'\n", 0o644, 0, 0)
			enable(m, "ssh.service", "[Service]\nEnvironmentFile=-/etc/default/ssh\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n")
		}, fail, fail, fail, "/etc/default/ssh:1"},
		"a drop-in of the unit": {"rocky 10.1", "", func(m *hostfs.MemFS) {
			unit("/usr/sbin/sshd -D")(m)
			m.AddFile(unitDir+"ssh.service.d/x.conf", "[Service]\nExecStart=\nExecStart=/usr/sbin/sshd -D -oPermitRootLogin=no -oPermitEmptyPasswords=yes\n", 0o644, 0, 0)
		}, fail, pass, fail, unitDir + "ssh.service.d/x.conf:3"},
		"an option that is not known":            {"debian 12", "", unit("/usr/sbin/sshd -D -Z"), unsure, unsure, unsure, ""},
		"an option with a value that is unknown": {"debian 12", "", unit("/usr/sbin/sshd -D -oPermitEmptyPasswords=${X}\nPassEnvironment=X"), unsure, fail, fail, ""},
		"another file": {"debian 12", "PermitEmptyPasswords yes\n", func(m *hostfs.MemFS) {
			unit("/usr/sbin/sshd -D -f " + altConfig)(m)
			m.AddFile(altConfig, "PermitRootLogin no\n", 0o600, 0, 0)
		}, pass, pass, fail, "default (sshd of debian 12)"},

		"a drop-in that cannot be read": {"ubuntu 24.04", include, func(m *hostfs.MemFS) {
			m.AddFile("/etc/ssh/sshd_config.d/a.conf", "", 0o600, 0, 0).SetError("/etc/ssh/sshd_config.d/a.conf", fs.ErrPermission)
		}, unsure, unsure, unsure, ""},
		"a line that sshd refuses": {"ubuntu 24.04", "Banner \"x\n", nil, unsure, unsure, unsure, ""},
		"no configuration file":    {"ubuntu 24.04", "", func(m *hostfs.MemFS) { m.SetError(sshdConfig, fs.ErrNotExist) }, unsure, unsure, unsure, ""},

		"another build":                {"ubuntu 24.04", "", unit("/usr/local/sbin/sshd -D"), unsure, unsure, unsure, ""},
		"another build in /opt":        {"ubuntu 24.04", "", unit("/opt/sbin/sshd -D -f /etc/ssh/sshd_config"), unsure, unsure, unsure, ""},
		"another build under its name": {"ubuntu 24.04", "", unit("/usr/sbin/sshd-hpn -D"), unsure, unsure, unsure, ""},
		"another build that is there":  {"ubuntu 24.04", "", file("/usr/local/sbin/sshd", ""), unsure, unsure, unsure, ""},
		"a link to another build": {"ubuntu 24.04", "", func(m *hostfs.MemFS) {
			m.AddFile("/opt/sshd", "", 0o755, 0, 0).AddSymlink("/usr/sbin/sshd", "/opt/sshd")
		}, unsure, unsure, unsure, ""},
		"a link to another build, a program": {"ubuntu 24.04", "", func(m *hostfs.MemFS) {
			m.AddFile("/opt/sshd", elf, 0o755, 0, 0).AddSymlink("/usr/sbin/sshd", "/opt/sshd")
		}, unsure, unsure, unsure, ""},
		"a script in its place": {"ubuntu 24.04", "", file("/usr/sbin/sshd", "#!/bin/sh\nexec /usr/sbin/sshd.real -oPermitEmptyPasswords=yes \"$@\"\n"), unsure, unsure, unsure, ""},
		"a script that its unit starts": {"ubuntu 24.04", "", func(m *hostfs.MemFS) {
			unit("/usr/sbin/sshd -D")(m)
			file("/usr/sbin/sshd", "#!/bin/sh\nexec /usr/sbin/sshd.real -oPermitEmptyPasswords=yes \"$@\"\n")(m)
		}, unsure, unsure, unsure, ""},
		"only the configuration": {"ubuntu 24.04", "", nil, unsure, unsure, unsure, ""},
		"a second server, another build": {"ubuntu 24.04", "", func(m *hostfs.MemFS) {
			unit("/usr/sbin/sshd -D")(m)
			enable(m, "ssh2.service", "[Service]\nExecStart=/opt/sbin/sshd -D -f /etc/ssh/sshd_config\n")
		}, unsure, unsure, unsure, ""},
	} {
		t.Run(name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile(sshdConfig, tc.config, 0o600, 0, 0)
			if name != "only the configuration" {
				m.AddFile("/usr/sbin/sshd", elf, 0o755, 0, 0)
			}
			if tc.distro != "" {
				osRelease(m, tc.distro)
			}
			if tc.change != nil {
				tc.change(m)
			}
			got := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))
			for ref, want := range map[string]engine.Status{"ssh.permit-empty-passwords": tc.empty, "ssh.permit-root-login": tc.root, "ssh.password-authentication": tc.password} {
				if c := got[ref]; c.Status != want {
					t.Errorf("%s = %s, want %s (%s) %+v", ref, c.Status, want, c.Reason, c.Evidence)
				}
			}
			if c := got["ssh.permit-empty-passwords"]; tc.source != "" && (len(c.Evidence) == 0 || c.Evidence[0].Source != tc.source) {
				t.Errorf("evidence %+v, want the source %q", c.Evidence, tc.source)
			}
			// What the defaults do not tell stays open.
			if c := got["ssh.weak-algorithms"]; c.Status != unsure {
				t.Errorf("ssh.weak-algorithms = %s", c.Status)
			}
		})
	}
}

// What a block for all connections sets is what the server uses, so neither
// the default, nor another global line or an option (sshd -T), counts.
func TestSSHDMatchAllHidesTheGlobalValue(t *testing.T) {
	t.Parallel()
	const pass, fail, unsure = engine.StatusPass, engine.StatusFail, engine.StatusError
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		distro, config, ref string
		want                engine.Status
	}{
		"no block":            {"debian 12", "", "ssh.log-level", pass},
		"a line before it":    {"debian 12", "LogLevel INFO\nMatch all\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"no known default":    {"debian 11", "LogLevel INFO\nMatch all\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"after another one":   {"debian 12", "LogLevel INFO\nMatch User a\n LogLevel INFO\nMatch all\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"the same value":      {"debian 12", "LogLevel INFO\nMatch all\n LogLevel INFO\n", "ssh.log-level", pass},
		"both are bad":        {"debian 12", "LogLevel QUIET\nMatch all\n LogLevel QUIET\n", "ssh.log-level", fail},
		"not for all":         {"debian 12", "LogLevel INFO\nMatch User a\n LogLevel QUIET\n", "ssh.log-level", pass},
		"a block for all":     {"debian 12", "Match all\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"in other letters":    {"debian 12", "match \"ALL\"\n loglevel QUIET\n", "ssh.log-level", unsure},
		"a second one":        {"debian 12", "Match User a\n X11Forwarding no\nMatch all\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"another keyword":     {"debian 12", "Match all\n X11Forwarding no\n", "ssh.log-level", pass},
		"set before it":       {"debian 12", "LogLevel INFO\nMatch all\n X11Forwarding no\n", "ssh.log-level", pass},
		"the second keyword":  {"debian 12", "PasswordAuthentication no\nMatch all\n KbdInteractiveAuthentication no\n", "ssh.password-authentication", unsure},
		"Enterprise Linux 7":  {"centos 7", "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch all\n KbdInteractiveAuthentication no\n", "ssh.password-authentication", unsure},
		"EL 7, the other one": {"centos 7", "PasswordAuthentication no\nMatch all\n ChallengeResponseAuthentication no\n", "ssh.password-authentication", unsure},
		"EL 7, without it":    {"centos 7", "PasswordAuthentication no\nMatch all\n X11Forwarding no\n", "ssh.password-authentication", fail},
		"every user":          {"debian 12", "LogLevel INFO\nMatch User *\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"every user, 2":       {"debian 12", "match user=\"root,**\" Host *\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"every user, 3":       {"debian 12", "LogLevel INFO\nMatch User ?*\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"the first one wins":  {"debian 12", "LogLevel INFO\nMatch User *\n LogLevel INFO\nMatch all\n LogLevel QUIET\n", "ssh.log-level", pass},
		"IPv4, then the rest": {"debian 12", "LogLevel INFO\nMatch Address 0.0.0.0/0\n LogLevel INFO\nMatch all\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"every address":       {"debian 12", "Match LocalAddress * Address 0.0.0.0/0,::/0\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"every one, both bad": {"debian 12", "LogLevel QUIET\nMatch User *\n LogLevel FATAL\n", "ssh.log-level", unsure},
		"every user, no line": {"debian 11", "Match User *\n LogLevel INFO\n", "ssh.log-level", unsure},
		"every version":       {"debian 12", "LogLevel INFO\nMatch Version *\n LogLevel QUIET\n", "ssh.log-level", unsure}, // OpenSSH 10
		"IPv4":                {"debian 12", "LogLevel INFO\nMatch Address 0.0.0.0/0\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"IPv4, a default":     {"debian 12", "Match Address 0.0.0.0/0\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"IPv4, no default":    {"debian 11", "Match Address 0.0.0.0/0\n LogLevel INFO\n", "ssh.log-level", unsure},
		"IPv6":                {"debian 12", "LogLevel INFO\nMatch User * Address ::/0\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"IPv4, the same":      {"debian 12", "LogLevel INFO\nMatch Address 0.0.0.0/0\n LogLevel info\n", "ssh.log-level", pass},
		"IPv4, IPv6 is bad":   {"debian 12", "LogLevel QUIET\nMatch Address 0.0.0.0/0\n LogLevel INFO\n", "ssh.log-level", unsure},
		"IPv4, a setting":     {"debian 12", "PermitRootLogin no\nMatch Address 0.0.0.0/0\n PermitRootLogin yes\n", "ssh.permit-root-login", unsure},
		"IPv4 and another":    {"debian 12", "LogLevel INFO\nMatch Address 0.0.0.0/0\n X11Forwarding no\n LogLevel QUIET\n", "ssh.x11-forwarding", pass},
		"every group":         {"debian 12", "LogLevel INFO\nMatch Group *\n LogLevel QUIET\n", "ssh.log-level", unsure},
		"all but one network": {"debian 12", "PasswordAuthentication yes\nMatch Address *,!10.0.0.0/8\n PasswordAuthentication no\n", "ssh.password-authentication", fail},
		"all of a network":    {"debian 12", "LogLevel INFO\nMatch User * Address 10.0.0.0/8\n LogLevel QUIET\n", "ssh.log-level", pass},
		"some users":          {"debian 12", "LogLevel INFO\nMatch User *-sftp\n LogLevel QUIET\n", "ssh.log-level", pass},
		"EL 7, every user":    {"centos 7", "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User *\n KbdInteractiveAuthentication no\n", "ssh.password-authentication", unsure},
	} {
		t.Run(name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile(sshdConfig, tc.config, 0o600, 0, 0).AddFile("/usr/sbin/sshd", elf, 0o755, 0, 0)
			osRelease(m, tc.distro)
			if c := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))[tc.ref]; c.Status != tc.want {
				t.Errorf("%s = %s, want %s (%s) %+v", tc.ref, c.Status, tc.want, c.Reason, c.Evidence)
			}
		})
	}
}

// A block for the only port that the server listens on is for everyone. The ports and what sshd says for a connection to them were tried on OpenSSH 9.2 and 10.2.
func TestSSHDMatchOnlyPort(t *testing.T) {
	t.Parallel()
	const pass, unsure = engine.StatusPass, engine.StatusError
	const quiet = "\n LogLevel QUIET\n"
	const socket = "[Socket]\nListenStream=0.0.0.0:22\nListenStream=[::]:22\n"
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		config, option, socket string
		want                   engine.Status
	}{
		"the usual port":                      {"Match LocalPort 22" + quiet, "", "", unsure},
		"written in another way":              {"Match localport=\"+022\"" + quiet, "", "", unsure},
		"and every user":                      {"Match User * LocalPort 22" + quiet, "", "", unsure},
		"and some users":                      {"Match User a LocalPort 22" + quiet, "", "", pass},
		"the same value":                      {"Match LocalPort 22\n LogLevel info\n", "", "", pass},
		"another port":                        {"Match LocalPort 2222" + quiet, "", "", pass},
		"Port":                                {"Port 2222\nMatch LocalPort 2222" + quiet, "", "", unsure},
		"Port, the usual one":                 {"Port 2222\nMatch LocalPort 22" + quiet, "", "", pass},
		"two ports":                           {"Port 22\nPort 2222\nMatch LocalPort 22" + quiet, "", "", pass},
		"ListenAddress":                       {"ListenAddress 0.0.0.0\nListenAddress ::\nMatch LocalPort 22" + quiet, "", "", unsure},
		"ListenAddress with the port":         {"Port 22\nListenAddress 0.0.0.0:2222\nListenAddress [::]:2222 rdomain 1\nMatch LocalPort 2222" + quiet, "", "", unsure},
		"ListenAddress with it, another port": {"Port 22\nListenAddress 0.0.0.0:2222\nMatch LocalPort 22" + quiet, "", "", pass},
		"ListenAddress, one with a port":      {"ListenAddress 0.0.0.0:2222\nListenAddress ::1\nMatch LocalPort 2222" + quiet, "", "", pass},
		"-p":                                  {"Port 22\nMatch LocalPort 2222" + quiet, "-p 2222", "", unsure},
		"-p, the port of the file":            {"Port 22\nMatch LocalPort 22" + quiet, "-p 2222", "", pass},
		"-o":                                  {"Match LocalPort 2222" + quiet, "-oPort=2222", "", unsure},
		"a socket":                            {"Match LocalPort 22" + quiet, "", socket, unsure},
		"a socket of another port":            {"Match LocalPort 2222" + quiet, "", socket + "ListenStream=\nListenStream=2222\n", unsure},
		"another port than the socket's":      {"Match LocalPort 22\n LogLevel INFO\nMatch all" + quiet, "", socket + "ListenStream=\nListenStream=2222\n", unsure},
		"the socket's port":                   {"Match LocalPort 2222\n LogLevel INFO\nMatch all" + quiet, "", socket + "ListenStream=\nListenStream=2222\n", unsure},
		"the first block of the port":         {"Match LocalPort 22\n LogLevel INFO\nMatch all" + quiet, "", socket, pass},
		"a socket with one port more":         {"Port 23\nMatch LocalPort 2222" + quiet, "", socket + "ListenStream=2222\n", pass},
	} {
		m := hostfs.NewMemFS().AddFile(sshdConfig, "LogLevel INFO\n"+tc.config, 0o600, 0, 0).AddFile("/usr/sbin/sshd", elf, 0o755, 0, 0)
		osRelease(m, "debian 12")
		enable(m, "ssh.service", "[Service]\nExecStart=/usr/sbin/sshd -D "+tc.option+"\n")
		if tc.socket != "" {
			enable(m, "ssh.socket", tc.socket)
		}
		if c := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))["ssh.log-level"]; c.Status != tc.want {
			t.Errorf("%s: %s, want %s (%s) %+v", name, c.Status, tc.want, c.Reason, c.Evidence)
		}
	}
}

// At boot, sshd-socket-generator of Ubuntu (tried on 24.04 and 26.04) gives ssh.socket the ports of sshd_config, whatever the unit file says. A mounted
// root does not have what it made.
func TestSSHDSocketGenerator(t *testing.T) {
	t.Parallel()
	const pass, unsure = engine.StatusPass, engine.StatusError
	const generators, quiet = "systemd/system-generators/sshd-socket-generator", "\n LogLevel QUIET\n"
	const two, other = "Port 22\nPort 2222\nMatch LocalPort 22" + quiet, "Port 2222\nMatch LocalPort 22" + quiet
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		config, option string
		files          map[string]string
		want           engine.Status
	}{
		"one of two ports":              {two, "", nil, pass},
		"the only port":                 {"Port 2222\nMatch LocalPort 2222" + quiet, "", nil, unsure},
		"the port of the unit file":     {other, "", nil, pass},
		"no port in the file":           {"Match LocalPort 22" + quiet, "", nil, unsure},
		"-p, which the socket does not": {"Match LocalPort 22" + quiet, "-p 2222", nil, unsure},
		"a port of the administrator":   {other, "", map[string]string{"/etc/systemd/system/ssh.socket.d/x.conf": "[Socket]\nListenStream=\nListenStream=22\n"}, unsure},
		"a drop-in without a port":      {two, "", map[string]string{"/etc/systemd/system/ssh.socket.d/x.conf": "[Socket]\nBacklog=9\n"}, pass},
		"the generator is masked":       {other, "", map[string]string{"/etc/" + generators: ""}, unsure},
		"no generator":                  {other, "", map[string]string{"/usr/lib/" + generators: "-"}, unsure},
	} {
		m := hostfs.NewMemFS().AddFile(sshdConfig, "LogLevel INFO\n"+tc.config, 0o600, 0, 0).AddFile("/usr/sbin/sshd", elf, 0o755, 0, 0)
		osRelease(m, "ubuntu 24.04")
		const units = "/usr/lib/systemd/system/"
		m.AddFile(units+"ssh.service", "[Service]\nExecStart=/usr/sbin/sshd -D "+tc.option+"\n", 0o644, 0, 0)
		m.AddFile(units+"ssh.socket", "[Socket]\nListenStream=0.0.0.0:22\nListenStream=[::]:22\n", 0o644, 0, 0).AddSymlink("/etc/systemd/system/sockets.target.wants/ssh.socket", units+"ssh.socket")
		if tc.files["/usr/lib/"+generators] == "" {
			m.AddFile("/usr/lib/"+generators, elf, 0o755, 0, 0)
		}
		for file, text := range tc.files {
			if text != "-" {
				m.AddFile(file, text, 0o644, 0, 0)
			}
		}
		if c := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))["ssh.log-level"]; c.Status != tc.want {
			t.Errorf("%s: %s, want %s (%s) %+v", name, c.Status, tc.want, c.Reason, c.Evidence)
		}
	}
}

// The blocks win over the options of the command line too, which sshd -T does not get.
func TestSSHDMatchAllWinsOverOptions(t *testing.T) {
	t.Parallel()
	const printed = "loglevel QUIET\npermitrootlogin no\n"
	for name, tc := range map[string]struct {
		option string
		live   bool
		want   engine.Status
	}{
		"an option":                   {"-oLogLevel=INFO", false, engine.StatusError},
		"an option on a live host":    {"-oLogLevel=INFO", true, engine.StatusError},
		"another one on a live host":  {"-oPermitRootLogin=no", true, engine.StatusFail}, // sshd -T knows the block
		"another one, a mounted root": {"-oPermitRootLogin=no", false, engine.StatusError},
	} {
		m := hostfs.NewMemFS().AddFile(sshdConfig, "Match all\n LogLevel QUIET\n", 0o600, 0, 0).AddFile("/usr/sbin/sshd", elf, 0o755, 0, 0)
		osRelease(m, "debian 12")
		enable(m, "ssh.service", "[Service]\nExecStart=/usr/sbin/sshd -D "+tc.option+"\n")
		h := hostfs.NewTestHost(m, hostfs.RecordedRunner{"sshd -T": {Stdout: printed}}, tc.live)
		if c := scanChecks(t, builtinEngine(t), h)["ssh.log-level"]; c.Status != tc.want {
			t.Errorf("%s: %s, want %s (%s) %+v", name, c.Status, tc.want, c.Reason, c.Evidence)
		}
	}
}

// sshd -T, which vmsctl runs without a user and an address, does not have the blocks that ask for one, also when they are for everyone.
func TestSSHDMatchEveryoneOnLiveHost(t *testing.T) {
	t.Parallel()
	const keys = "permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n"
	const pass, fail, unsure = engine.StatusPass, engine.StatusFail, engine.StatusError
	for name, tc := range map[string]struct {
		block, printed string
		want           engine.Status
	}{
		"every user":            {"Match User *\n LogLevel QUIET\n", "loglevel INFO\n", unsure},
		"IPv4":                  {"Match Address 0.0.0.0/0\n LogLevel QUIET\n", "loglevel INFO\n", unsure},
		"every user, as before": {"Match User *\n LogLevel info\n", "loglevel INFO\n", pass},
		"some users":            {"Match User a\n LogLevel QUIET\n", "loglevel INFO\n", pass},
	} {
		m := hostfs.NewMemFS().AddFile(sshdConfig, tc.block, 0o600, 0, 0).AddFile("/usr/sbin/sshd", elf, 0o755, 0, 0)
		osRelease(m, "debian 12")
		h := hostfs.NewTestHost(m, hostfs.RecordedRunner{"sshd -T": {Stdout: keys + tc.printed}}, true)
		got := scanChecks(t, builtinEngine(t), h)
		if c := got["ssh.log-level"]; c.Status != tc.want {
			t.Errorf("%s: %s, want %s (%s)", name, c.Status, tc.want, c.Reason)
		}
		if c := got["ssh.permit-root-login"]; c.Status != pass { // the block does not say it
			t.Errorf("%s: ssh.permit-root-login = %s (%s)", name, c.Status, c.Reason)
		}
	}
}

// sshd -T of OpenSSH 7.4 prints the global values, without the block; that of 8.0 and later has it.
func TestSSHDMatchAllOnOldLiveHost(t *testing.T) {
	t.Parallel()
	const keys = "challengeresponseauthentication no\nkbdinteractiveauthentication no\npermitrootlogin no\n"
	for printed, want := range map[string]engine.Status{
		"loglevel INFO\n" + keys:  engine.StatusError,
		"loglevel QUIET\n" + keys: engine.StatusFail,
	} {
		m := hostfs.NewMemFS().AddFile(sshdConfig, "LogLevel INFO\nMatch all\n LogLevel quiet\n", 0o600, 0, 0).AddFile("/usr/sbin/sshd", elf, 0o755, 0, 0)
		osRelease(m, "centos 7")
		h := hostfs.NewTestHost(m, hostfs.RecordedRunner{"sshd -T": {Stdout: printed}}, true)
		if c := scanChecks(t, builtinEngine(t), h)["ssh.log-level"]; c.Status != want {
			t.Errorf("%q: %s, want %s (%s)", printed, c.Status, want, c.Reason)
		}
	}
}

// With Match LocalPort in the files, sshd -T prints nothing without a port
// (OpenSSH 8.0 to 10.2), and with one it applies the blocks for this port.
func TestSSHDMatchLocalPort(t *testing.T) {
	t.Parallel()
	const refusal = "'Match LocalPort' in configuration but 'lport' not in connection test specification.\r\n"
	const printed = "permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\npermitemptypasswords no\n"
	const pass, fail, unsure = engine.StatusPass, engine.StatusFail, engine.StatusError
	refused := hostfs.Recorded{ExitCode: 255, Stderr: refusal}
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		config             string
		empty, root, match engine.Status
	}{
		"another port":          {"PermitRootLogin no\nMatch LocalPort 2222\n X11Forwarding no\n", pass, pass, pass},
		"root in such a block":  {"PermitRootLogin no\nMatch LocalPort 2222\n PermitRootLogin yes\n", pass, pass, fail},
		"with other criteria":   {"PermitRootLogin no\nMatch User a localport 22 Address *\n X11Forwarding no\n", pass, pass, pass},
		"with =":                {"PermitRootLogin no\nMatch LocalPort=2222\n X11Forwarding no\n", pass, pass, pass},
		"two blocks":            {"PermitRootLogin no\nMatch User a\n X11Forwarding no\nMatch LocalPort 2222\n X11Forwarding no\n", pass, pass, pass},
		"the port that we use":  {"PermitRootLogin yes\nMatch LocalPort 1\n PermitRootLogin no\n", unsure, unsure, unsure},
		"written as 01":         {"PermitRootLogin yes\nMatch LocalPort 01\n PermitRootLogin no\n", unsure, unsure, unsure},
		"written as =+1":        {"PermitRootLogin yes\nMatch LocalPort=+1\n PermitRootLogin no\n", unsure, unsure, unsure},
		"written as tcpmux":     {"PermitRootLogin yes\nMatch LocalPort tcpmux\n PermitRootLogin no\n", unsure, unsure, unsure},
		"in quotes, the second": {"PermitRootLogin yes\nMatch LocalPort 22\nMatch User a \"LocalPort\" \"1\"\n PermitRootLogin no\n", unsure, unsure, unsure},
		"a file not read":       {"PermitRootLogin yes\nMatch LocalPort 22\n Include /etc/ssh/secret.conf\n", unsure, unsure, unsure},
	} {
		t.Run(name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile("/usr/sbin/sshd", "", 0o755, 0, 0).AddFile(sshdConfig, tc.config, 0o600, 0, 0).
				AddFile("/etc/ssh/secret.conf", "", 0o600, 0, 0).SetError("/etc/ssh/secret.conf", fs.ErrPermission)
			osRelease(m, "ubuntu 24.04")
			got := scanChecks(t, e, hostfs.NewTestHost(m, hostfs.RecordedRunner{"sshd -T": refused, "sshd -T -C lport=1": {Stdout: printed}}, true))
			for ref, want := range map[string]engine.Status{"ssh.permit-empty-passwords": tc.empty, "ssh.permit-root-login": tc.root, "ssh.match-permit-root-login": tc.match} {
				if c := got[ref]; c.Status != want {
					t.Errorf("%s = %s, want %s (%s)", ref, c.Status, want, c.Reason)
				}
			}
			if c := got["ssh.permit-empty-passwords"]; c.Status == pass && c.Evidence[0].Source != "sshd -T -C lport=1 (default)" {
				t.Errorf("evidence %+v", c.Evidence)
			}
		})
	}

	// sshd -G, for a server that is not started, takes no port: the files and the defaults of the distribution count.
	for distro, want := range map[string]engine.Status{"ubuntu 24.04": pass, "debian 11": unsure} {
		m := hostfs.NewMemFS().AddFile("/usr/sbin/sshd", elf, 0o755, 0, 0).AddFile(sshdConfig, "PermitRootLogin yes\nMatch LocalPort 2222\n", 0o600, 0, 0)
		osRelease(m, distro)
		got := scanChecks(t, e, hostfs.NewTestHost(m, hostfs.RecordedRunner{
			"sshd -T": {ExitCode: 255, Stderr: "Missing privilege separation directory: /run/sshd\r\n"}, "sshd -G": refused,
		}, true))
		if c := got["ssh.permit-empty-passwords"]; c.Status != want || got["ssh.permit-root-login"].Status != fail {
			t.Errorf("%s, not started: %s, want %s (%s)", distro, c.Status, want, c.Reason)
		}
	}
	// Any other failure with the port is one of the collector.
	m := sshdFixture()
	h := hostfs.NewTestHost(m, hostfs.RecordedRunner{"sshd -T": refused, "sshd -T -C lport=1": {ExitCode: 1, Stderr: "Invalid test mode specification lport=1"}}, true)
	if _, err := (sshdCollector{}).Collect(t.Context(), h); err == nil {
		t.Error("sshd -T failed twice, and the collector did not")
	}
}

// OpenSSH before 8.7 has two keywords, and ChallengeResponseAuthentication, which is on by default, turns on the other one. Where the
// defaults are not known, the program says which version it is: those of Rocky Linux 8 and Debian 12 have these names (sshd -T of
// OpenSSH 8.0 says "kbdinteractiveauthentication yes" for the first case).
func TestSSHDOlderNameOnMountedRoot(t *testing.T) {
	t.Parallel()
	const pass, fail, unsure = engine.StatusPass, engine.StatusFail, engine.StatusError
	const el8, newer, none = elf + "OpenSSH_6.6.1*\x00OpenSSH_7.7*\x00OpenSSH_8.0\x00OpenSSH_8.0p1", elf + "OpenSSH_7.7*\x00OpenSSH_9.2p1 Debian-2", elf
	const only = "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
	const both = only + "ChallengeResponseAuthentication no\n"
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		distro, program, config string
		want                    engine.Status
	}{
		"only the second name":            {"rocky 8.10", el8, only, fail},
		"both names":                      {"rocky 8.10", el8, both, pass},
		"only the older name":             {"rocky 8.10", el8, "PasswordAuthentication no\nChallengeResponseAuthentication no\n", pass},
		"the older name is on":            {"rocky 8.10", el8, only + "ChallengeResponseAuthentication yes\n", fail},
		"a drop-in that cannot be read":   {"rocky 8.10", el8, only + "Include /etc/ssh/secret.conf\n", unsure},
		"a new program":                   {"fedora 42", newer, only, pass},
		"a new program, the first counts": {"fedora 42", newer, only + "ChallengeResponseAuthentication yes\n", pass},
		"no version":                      {"linuxmint 22", none, only, unsure},
		"no version, both names":          {"linuxmint 22", none, both, pass},
		"no version, the other one is on": {"linuxmint 22", none, only + "ChallengeResponseAuthentication yes\n", unsure},
		"known defaults need no version":  {"debian 12", none, only, pass},
	} {
		t.Run(name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile(sshdConfig, tc.config, 0o600, 0, 0).AddFile("/usr/sbin/sshd", tc.program, 0o755, 0, 0).
				AddFile("/etc/ssh/secret.conf", "", 0o600, 0, 0).SetError("/etc/ssh/secret.conf", fs.ErrPermission)
			osRelease(m, tc.distro)
			if c := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))["ssh.password-authentication"]; c.Status != tc.want {
				t.Errorf("%s, want %s (%s) %+v", c.Status, tc.want, c.Reason, c.Evidence)
			}
		})
	}
}

// Which of two programs runs is not known when nothing is seen to start one.
func TestSSHDVersionOfTwoPrograms(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile(sshdConfig, "PasswordAuthentication no\nKbdInteractiveAuthentication no\n", 0o600, 0, 0).
		AddFile("/usr/sbin/sshd", elf+"OpenSSH_9.2p1", 0o755, 0, 0).AddFile("/usr/local/sbin/sshd", elf+"OpenSSH_8.0p1", 0o755, 0, 0)
	osRelease(m, "debian 12")
	if c := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))["ssh.password-authentication"]; c.Status != engine.StatusError {
		t.Errorf("%s (%s)", c.Status, c.Reason)
	}
}

type readsFS struct {
	hostfs.FS
	reads int
}

func (r *readsFS) ReadFile(name string) ([]byte, error) {
	r.reads++
	return r.FS.ReadFile(name)
}

// The units of an image can start any number of large programs: each one is read once, and only a few of them.
func TestSSHDVersionIsBounded(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/usr/sbin/sshd", elf+"OpenSSH_8.0p1", 0o755, 0, 0)
	same, many := make([]sshdServer, 300), make([]sshdServer, 300)
	for i := range many {
		many[i].program = fmt.Sprintf("/opt/%d/sshd", i)
		m.AddFile(many[i].program, elf+"OpenSSH_8.0p1", 0o755, 0, 0)
		if i%2 == 0 {
			same[i].program = "/usr/sbin/sshd"
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for name, tc := range map[string]struct {
		ctx     context.Context
		servers []sshdServer
		want    sshdSplits
		reads   int
	}{
		"one program":        {t.Context(), same, splitsOld, 1},
		"as many as allowed": {t.Context(), many[:maxSSHDPrograms], splitsOld, maxSSHDPrograms},
		"one more":           {t.Context(), many[:maxSSHDPrograms+1], splitsUnknown, maxSSHDPrograms},
		"many":               {t.Context(), many, splitsUnknown, maxSSHDPrograms},
		"canceled":           {canceled, same, splitsUnknown, 0},
	} {
		r := &readsFS{FS: m}
		if got := sshdSplitsOf(tc.ctx, r, tc.servers); got != tc.want || r.reads != tc.reads {
			t.Errorf("%s: %v after %d reads, want %v after %d", name, got, r.reads, tc.want, tc.reads)
		}
	}
}

// Times with a unit are read as sshd -T prints them, in seconds.
func TestSSHDTimesOnMountedRoot(t *testing.T) {
	t.Parallel()
	const pass, fail, unsure = engine.StatusPass, engine.StatusFail, engine.StatusError
	e := builtinEngine(t)
	for config, want := range map[string]map[string]engine.Status{
		"LoginGraceTime 1m\nClientAliveInterval 5M\n":     {"ssh.login-grace-time": pass, "ssh.client-alive": pass},
		"LoginGraceTime 60s\nClientAliveInterval 300\n":   {"ssh.login-grace-time": pass, "ssh.client-alive": pass},
		"LoginGraceTime 1h30m\nClientAliveInterval 2h\n":  {"ssh.login-grace-time": fail, "ssh.client-alive": fail},
		"LoginGraceTime 0m\nClientAliveInterval 0\n":      {"ssh.login-grace-time": fail, "ssh.client-alive": fail},
		"LoginGraceTime\nClientAliveInterval 5 m\n":       {"ssh.login-grace-time": unsure, "ssh.client-alive": unsure},
		"LoginGraceTime 0m50\nClientAliveInterval 1m30\n": {"ssh.login-grace-time": unsure, "ssh.client-alive": unsure}, // 50 and 90 seconds, or 3000 and 1860 for OpenSSH 8.0
	} {
		m := hostfs.NewMemFS().AddFile(sshdConfig, config, 0o600, 0, 0).AddFile("/usr/sbin/sshd", elf, 0o755, 0, 0)
		osRelease(m, "debian 12")
		got := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))
		for ref, status := range want {
			if c := got[ref]; c.Status != status {
				t.Errorf("%q: %s = %s, want %s (%s) %+v", config, ref, c.Status, status, c.Reason, c.Evidence)
			}
		}
	}
}
