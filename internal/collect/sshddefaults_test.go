package collect

import (
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// osRelease adds the file that names a distribution, such as "ubuntu 24.04".
func osRelease(m *hostfs.MemFS, distro string) {
	id, version, _ := strings.Cut(distro, " ")
	m.AddFile("/etc/os-release", "ID="+id+"\nID_LIKE=\"debian rhel\"\nVERSION_ID=\""+version+"\"\n", 0o644, 0, 0)
}

// The table says what the packages of each distribution printed.
func TestSSHDDefaultsAreMeasured(t *testing.T) {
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
		"only the configuration": {"ubuntu 24.04", "", nil, unsure, unsure, unsure, ""},
		"a second server, another build": {"ubuntu 24.04", "", func(m *hostfs.MemFS) {
			unit("/usr/sbin/sshd -D")(m)
			enable(m, "ssh2.service", "[Service]\nExecStart=/opt/sbin/sshd -D -f /etc/ssh/sshd_config\n")
		}, unsure, unsure, unsure, ""},
	} {
		t.Run(name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile(sshdConfig, tc.config, 0o600, 0, 0)
			if name != "only the configuration" {
				m.AddFile("/usr/sbin/sshd", "", 0o755, 0, 0)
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
