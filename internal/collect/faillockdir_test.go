package collect

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// tallyHost is a Rocky Linux 9 host with a line in faillock.conf and a directory on its disk, on a disk of its own.
func tallyHost(conf, mounts string) *hostfs.MemFS {
	const table = "1 0 8:1 / / rw - xfs /dev/sda1 rw\n2 1 0:5 / /dev rw - devtmpfs devtmpfs rw\n3 1 0:20 / /run rw - tmpfs tmpfs rw\n"
	return hostfs.NewMemFS().AddFile(faillockConf, conf, 0o644, 0, 0).AddFile("/proc/1/mountinfo", table+mounts, 0o444, 0, 0).AddFile("/proc/self/mountinfo", table+mounts, 0o444, 0, 0).
		AddFile("/etc/fstab", "/dev/sda1 / xfs defaults 0 0\n", 0o644, 0, 0).AddSymlink("/var/run", "../run").AddDir("/run/faillock", 0o755, 0, 0).
		AddDir("/var/log/faillock", 0o755, 0, 0).AddDir("/var/log", 0o755, 0, 0).AddDir("/tmp/f", 0o755, 0, 0).AddDir("/srv/scratch/f", 0o755, 0, 0).AddFile("/srv/file", "", 0o644, 0, 0).
		AddFile("/usr/lib64/security/pam_faillock.so", "\x7fELF\x00/var/run/faillock\x00mkdir\x00", 0o755, 0, 0).
		SetLabel("/run/faillock", "system_u:object_r:faillog_t:s0").SetLabel("/var/log/faillock", "system_u:object_r:faillog_t:s0")
}

// Which line and which directory count was compared with pam_faillock of Rocky Linux 9 (pam 1.5.1).
func TestFaillockDirectory(t *testing.T) {
	t.Parallel()
	const log = "dir = /var/log/faillock\n"
	for name, tt := range map[string]struct {
		m               *hostfs.MemFS
		dir, kept, live string // live is of a running host, where it differs
	}{
		"no line":                 {tallyHost("# dir = /var/run/faillock\ndeny = 3\n", ""), "", "no | /run/faillock: a restart empties it", ""},
		"a directory on the disk": {tallyHost(log, ""), "/var/log/faillock", "yes | /var/log/faillock: a directory on a disk", ""},
		"without blanks":          {tallyHost("dir=/var/log/faillock", ""), "/var/log/faillock", "yes | ", ""},
		"without an equals sign":  {tallyHost("dir /var/log/faillock\n", ""), "/var/log/faillock", "yes | ", ""},
		"the last line counts":    {tallyHost(log+"dir = /run/faillock\n", ""), "/run/faillock", "no | /run/faillock: a restart", ""},
		"a relative one does not": {tallyHost(log+"dir = faillock\n", ""), "/var/log/faillock", "yes | ", ""},
		"a comment behind it":     {tallyHost("dir = /var/log/faillock # x\n", ""), "/var/log/faillock", "yes | ", ""},
		"capital letters":         {tallyHost("DIR = /var/log/faillock\n", ""), "", "no | /run/faillock", ""},
		"the default, written":    {tallyHost("dir = /var//run/./faillock/\n", ""), "/var//run/./faillock/", "no | /run/faillock: a restart", ""},
		"a link to the default":   {tallyHost(log, "").AddSymlink("/var/log/faillock", "/run/faillock"), "/var/log/faillock", "no | /run/faillock: a restart", ""},
		"/tmp":                    {tallyHost("dir = /tmp/f\n", ""), "/tmp/f", "no | /tmp/f: systemd-tmpfiles removes", ""},
		"a file system in memory": {tallyHost("dir = /srv/scratch/f\n", "4 1 0:30 / /srv/scratch rw - tmpfs tmpfs rw\n"), "/srv/scratch/f", "yes | ", "no | /srv/scratch/f: a tmpfs is mounted at /srv/scratch"},
		"one after the next boot": {tallyHost("dir = /srv/scratch/f\n", "").AddFile("/etc/fstab", "tmpfs /srv/scratch tmpfs defaults 0 0\n", 0o644, 0, 0), "/srv/scratch/f", "no | /srv/scratch/f: a boot mounts a tmpfs", ""},
		"a bind of /run":          {tallyHost("dir = /srv/scratch/f\n", "").AddFile("/etc/fstab", "/run /srv/scratch none bind 0 0\n", 0o644, 0, 0), "/srv/scratch/f", "no | /srv/scratch/f: a restart empties it", ""},
		"a bind of itself":        {tallyHost("dir = /srv/scratch/f\n", "").AddFile("/etc/fstab", "/srv/scratch /srv/scratch none bind 0 0\n", 0o644, 0, 0), "/srv/scratch/f", "? /etc/fstab:1: the bind mounts are too many", ""},
		"not there, no module":    {tallyHost("dir = /var/log/tally\n", "").SetError("/usr/lib64/security/pam_faillock.so", fs.ErrPermission), "/var/log/tally", "? ", ""},
		"not there yet":           {tallyHost("dir = /var/log/tally\n", ""), "/var/log/tally", "yes | /var/log/tally: not there yet", ""},
		"a link to nothing":       {tallyHost("dir = /var/log/tally\n", "").AddSymlink("/var/log/tally", "/srv/scratch/y"), "/var/log/tally", "no | /srv/scratch/y: it is a link that leads nowhere", ""},
		"nor what is above it":    {tallyHost("dir = /var/log/a/tally\n", ""), "/var/log/a/tally", "no | /var/log/a/tally: the directory above it is not there", ""},
		"not made by the module":  {tallyHost("dir = /var/log/tally\n", "").AddFile("/usr/lib64/security/pam_faillock.so", "\x7fELF", 0o755, 0, 0), "/var/log/tally", "no | /var/log/tally: it is not there, and this version", ""},
		"a file":                  {tallyHost("dir = /srv/file\n", ""), "/srv/file", "no | /srv/file: not a directory", ""},
	} {
		for _, live := range []bool{false, true} {
			want := tt.kept
			if live && tt.live != "" {
				want = tt.live
			}
			l, f := collectOf[Faillock](t, faillockCollector{}, tt.m, live)
			if got := said(f, "settings", "kept", l.Settings); l.Directory != tt.dir || !strings.HasPrefix(got, want) {
				t.Errorf("%s (live %v): %q, %s, want %q, %s", name, live, l.Directory, got, tt.dir, want)
			}
		}
	}
	l, f := collectOf[Faillock](t, faillockCollector{}, hostfs.NewMemFS().AddFile(faillockConf, log, 0o644, 0, 0).AddDir("/var/log/faillock", 0o755, 0, 0), true)
	for _, key := range []string{"kept", "selinux_type"} {
		if got := said(f, "settings", key, l.Settings); !strings.HasPrefix(got, "? ") {
			t.Errorf("without the mounts: %s", got)
		}
	}
	if _, err := collect(t, faillockCollector{}, tallyHost("", "").SetError(faillockConf, fs.ErrPermission)); err == nil {
		t.Error("no error for a file that cannot be read")
	}
}

func TestFaillockDirectoryLabel(t *testing.T) {
	t.Parallel()
	const conf = "dir = /var/log/faillock\n"
	for name, tt := range map[string]struct {
		m    *hostfs.MemFS
		want string
	}{
		"the type":           {tallyHost(conf, ""), "faillog_t | /var/log/faillock"},
		"that of its parent": {tallyHost(conf, "").SetLabel("/var/log/faillock", "system_u:object_r:var_log_t:s0"), "var_log_t | /var/log/faillock"},
		"the default":        {tallyHost("", ""), "faillog_t | /run/faillock"},
		"behind a link":      {tallyHost("dir = /srv/l\n", "").AddSymlink("/srv/l", "/var/log/faillock"), "faillog_t | /var/log/faillock"},
		"not there":          {tallyHost("dir = /var/log/tally\n", ""), " | /var/log/tally is not there"},
	} {
		l, f := collectOf[Faillock](t, faillockCollector{}, tt.m, true)
		if got := said(f, "settings", "selinux_type", l.Settings); !strings.HasPrefix(got, tt.want) {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
}

func FuzzFaillockConf(f *testing.F) {
	f.Add([]byte("dir = /var/log/faillock\\\ndir=/run/../../x\r\n"))
	fuzzCollector(f, faillockCollector{}, faillockConf, "rocky-9")
}
