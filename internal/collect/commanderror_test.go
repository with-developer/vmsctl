package collect

import (
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The messages are those of OpenSSH 8.7 and systemd 252 (Rocky Linux 9), with PLANTED for what they quote.
func TestCommandError(t *testing.T) {
	t.Parallel()
	const (
		file    = "/etc/ssh/sshd_config.d/01-x.conf"
		leftOut = "its message is left out, as it may quote a file: run the command to see it"
	)
	for name, tt := range map[string]struct{ stderr, want string }{
		"a word alone":            {file + " line 1: no argument after keyword \"PLANTED\"\r\n" + file + ": terminating, 1 bad configuration options\r\n", file + " line 1: no argument after a keyword"},
		"an unknown keyword":      {file + ": line 12: Bad configuration option: PLANTED\r\n", file + " line 12: bad configuration option"},
		"a value":                 {file + " line 1: unsupported option \"PLANTED\".\r\n", file + " line 1: unsupported option"},
		"ciphers":                 {file + " line 1: Bad SSH2 cipher spec 'PLANTED'.\r\n", file + " line 1: bad list of algorithms"},
		"a message not known":     {file + " line 7: Bad IPQoS value: PLANTED\r\n", file + " line 7: " + leftOut},
		"a line before the place": {"Unsupported Match attribute PLANTED\r\n" + file + " line 1: Bad Match condition\r\n", file + " line 1: bad Match condition"},
		"no place":                {"bad addr or host: PLANTED:x:3 (Name or service not known)\r\n", "bad address or host"},
		"nothing known":           {"Could not connect to agent \"//PLANTED\": No such file or directory\r\n", leftOut},
		"what looks like a place": {"\"/PLANTED line 3: x\"\r\nPLANTED /PLANTED line 4: x\r\n", leftOut},
		"a blank in the place":    {"/etc/PLANTED PLANTED line 3: x\r\n", leftOut},
		"a file without a line":   {"/etc/ssh/sshd_config: Permission denied\r\n", "/etc/ssh/sshd_config: permission denied"},
		"a path without a line":   {"/PLANTED: Permission denied\r\n", leftOut},
		"after warnings": {"/etc/ssh/sshd_config line 1: Deprecated option UsePrivilegeSeparation\r\n/etc/ssh/sshd_config line 2: Unsupported option GSSAPIAuthentication\r\n" +
			"Unable to load host key: /PLANTED\r\n/etc/ssh/sshd_config: line 3: Bad configuration option: PLANTED\r\n", "/etc/ssh/sshd_config line 3: bad configuration option"},
		"the directory": {"Unable to load host key: /etc/ssh/nokey\r\n/usr/share/empty.sshd must be owned by root and not group or world-writable.\r\n",
			"its directory for privilege separation must belong to root and not be writable by others"},
		"no file":              {"/etc/ssh/sshd_config: No such file or directory\r\n", "/etc/ssh/sshd_config: no such file or directory"},
		"no message":           {"", leftOut},
		"systemd does not run": {"System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down\n", "the system has not been booted with systemd"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := commandError(hostfs.SSHDConfigTest, hostfs.Output{ExitCode: 255, Stderr: []byte(tt.stderr)}).Error()
			if want := "sshd -T exited with 255: " + tt.want; got != want || strings.Contains(got, "PLANTED") {
				t.Errorf("got  %s\nwant %s", got, want)
			}
		})
	}
}
