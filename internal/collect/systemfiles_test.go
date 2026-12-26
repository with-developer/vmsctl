package collect

import (
	"context"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// systemHost has the directories of Enterprise Linux 9 with what others than root own on Rocky Linux 9 as installed.
func systemHost() *hostfs.MemFS {
	return hostfs.NewMemFS().
		AddFile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n", 0o644, 0, 0).
		AddFile("/etc/group", "root:x:0:\ntty:x:5:\nwheel:x:10:alice\nusers:x:100:\nutmp:x:22:\nalice:x:1000:\n", 0o644, 0, 0).
		AddFile("/dev/null", "", 0o666, 0, 0).
		AddSymlink("/bin", "usr/bin").AddSymlink("/sbin", "usr/sbin").AddSymlink("/lib", "usr/lib").AddSymlink("/lib64", "usr/lib64").
		AddFile("/usr/bin/ls", "x", 0o755, 0, 0).AddFile("/usr/bin/write", "x", 0o2755, 0, 5).AddSymlink("/usr/bin/sh", "ls").
		AddFile("/usr/sbin/sshd", "x", 0o755, 0, 0).AddFile("/usr/libexec/utempter/utempter", "x", 0o2711, 0, 22).
		AddDir("/usr/local/bin", 0o755, 0, 0).AddDir("/usr/local/sbin", 0o755, 0, 0).
		AddFile("/usr/lib/systemd/systemd", "x", 0o755, 0, 0).AddFile("/usr/lib64/libz.so.1.2.11", "x", 0o755, 0, 0).AddSymlink("/usr/lib64/libz.so.1", "libz.so.1.2.11")
}

// listed is a list of the facts, each as kind path mode owner:group.
func listed(files []SystemFile) string {
	var out []string
	for _, f := range files {
		out = append(out, fmt.Sprintf("%s %s %s %s:%s", f.Kind, f.Path, f.Mode, f.Owner, f.Group))
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

func TestSystemFiles(t *testing.T) {
	const stock = "commands /usr/bin/write 2755 root:tty\ncommands /usr/libexec/utempter/utempter 2711 root:utmp"
	for _, tt := range []struct {
		name                   string
		change                 func(m *hostfs.MemFS)
		writable, owner, group string // group "" for that of the stock host
	}{
		{"as installed", func(*hostfs.MemFS) {}, "", "", ""},
		{"a command", func(m *hostfs.MemFS) { m.AddFile("/usr/bin/x", "", 0o775, 1000, 0) }, "commands /usr/bin/x 0775 alice:root", "commands /usr/bin/x 0775 alice:root", ""},
		{"a directory of commands", func(m *hostfs.MemFS) { m.AddDir("/usr/local/bin", 0o1777, 0, 0) }, "commands /usr/local/bin 1777 root:root", "", ""},
		{"a file that no program is", func(m *hostfs.MemFS) { m.AddFile("/usr/libexec/a/b/README", "", 0o646, 0, 0) }, "commands /usr/libexec/a/b/README 0646 root:root", "", ""},
		{"an owner without a name", func(m *hostfs.MemFS) { m.AddFile("/usr/sbin/x", "", 0o755, 4242, 4343) }, "", "commands /usr/sbin/x 0755 :", stock + "\ncommands /usr/sbin/x 0755 :"},
		{"a link to a file elsewhere", func(m *hostfs.MemFS) {
			m.AddFile("/opt/x/tool", "", 0o757, 1000, 0).AddSymlink("/usr/local/bin/tool", "../../../opt/x/tool")
		}, "commands /usr/local/bin/tool 0757 alice:root", "commands /usr/local/bin/tool 0757 alice:root", ""},
		{"a link to a directory elsewhere", func(m *hostfs.MemFS) {
			m.AddFile("/opt/x/lib/a", "", 0o666, 0, 0).AddFile("/opt/x/tool", "", 0o755, 1000, 0).AddSymlink("/usr/local/bin/x", "/opt/x")
		}, "commands /opt/x/lib/a 0666 root:root", "commands /opt/x/tool 0755 alice:root", ""},
		{"a link to a link", func(m *hostfs.MemFS) {
			m.AddFile("/opt/x", "", 0o777, 0, 0).AddSymlink("/etc/alternatives/x", "/opt/x").AddSymlink("/usr/bin/x", "/etc/alternatives/x")
		}, "commands /usr/bin/x 0777 root:root", "", ""},
		{"links that lead nowhere, to /dev/null and in a circle", func(m *hostfs.MemFS) {
			m.AddSymlink("/usr/bin/a", "/none/a").AddSymlink("/usr/bin/b", "/dev/null").AddSymlink("/usr/bin/c", "/usr/bin").AddSymlink("/usr/lib64/d", "..")
		}, "", "", ""},
		{"a library", func(m *hostfs.MemFS) { m.AddFile("/usr/lib64/x/libx.so.1", "", 0o775, 1000, 5) }, "library_files /usr/lib64/x/libx.so.1 0775 alice:tty",
			"library_files /usr/lib64/x/libx.so.1 0775 alice:tty", stock + "\nlibrary_files /usr/lib64/x/libx.so.1 0775 alice:tty"},
		{"a file that is no library", func(m *hostfs.MemFS) { m.AddFile("/usr/lib/x.txt", "", 0o666, 1000, 1000) }, "", "", ""},
		{"a directory of libraries", func(m *hostfs.MemFS) { m.AddDir("/usr/lib/x", 0o777, 1000, 1000) }, "library_directories /usr/lib/x 0777 alice:alice",
			"library_directories /usr/lib/x 0777 alice:alice", stock + "\nlibrary_directories /usr/lib/x 0777 alice:alice"},
		{"/usr/lib64 itself", func(m *hostfs.MemFS) { m.AddDir("/usr/lib64", 0o775, 0, 0) }, "library_directories /usr/lib64 0775 root:root", "", ""},
		// find of the owner and group does not follow links, that of the mode does, for directories alone.
		{"a link to a directory of libraries elsewhere", func(m *hostfs.MemFS) {
			m.AddDir("/opt/l", 0o777, 1000, 1000).AddFile("/opt/l/liby.so", "", 0o777, 1000, 1000).AddSymlink("/usr/lib64/l", "/opt/l")
		}, "library_directories /opt/l 0777 alice:alice", "", ""},
		{"a link to a library elsewhere", func(m *hostfs.MemFS) {
			m.AddFile("/opt/liby.so", "", 0o777, 1000, 1000).AddSymlink("/usr/lib64/liby.so", "/opt/liby.so")
		}, "", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := systemHost()
			tt.change(m)
			if tt.group == "" {
				tt.group = stock
			}
			for _, live := range []bool{true, false} {
				s, f := collectOf[SystemFiles](t, systemFilesCollector{}, m, live)
				if len(f.Partial)+len(f.Unknown)+len(f.Skipped) != 0 {
					t.Errorf("live %v: partial %v, unknown %v: %v", live, f.Partial, f.Unknown, f.Skipped)
				}
				for _, got := range [][3]string{{"writable", listed(s.Writable), tt.writable}, {"other_owner", listed(s.OtherOwner), tt.owner}, {"other_group", listed(s.OtherGroup), tt.group}} {
					if got[1] != got[2] {
						t.Errorf("live %v, %s: got\n%s\nwant\n%s", live, got[0], got[1], got[2])
					}
				}
			}
		})
	}
}

// What could not be looked at is never taken for what is as it should be.
func TestSystemFilesIncomplete(t *testing.T) {
	three := []string{"other_group", "other_owner", "writable"}
	for _, tt := range []struct {
		name   string
		change func(m *hostfs.MemFS) *hostfs.MemFS
		live   bool
		why    string
	}{
		{"a directory that cannot be read", func(m *hostfs.MemFS) *hostfs.MemFS { return m.SetError("/usr/libexec/utempter", fs.ErrPermission) }, true, "/usr/libexec/utempter"},
		{"what a link leads to cannot be read", func(m *hostfs.MemFS) *hostfs.MemFS {
			return m.AddFile("/opt/d/x", "", 0o755, 0, 0).AddSymlink("/usr/bin/x", "/opt/d/x").SetError("/opt/d", fs.ErrPermission)
		}, true, "permission denied"},
		{"a link through one of a user, to a command", func(m *hostfs.MemFS) *hostfs.MemFS {
			return m.AddSymlink("/home/alice/cur", "/usr/bin/ls").SetOwner("/home/alice/cur", 1000, 1000).AddSymlink("/usr/local/bin/tool", "/home/alice/cur")
		}, true, "/usr/local/bin/tool"},
		{"a link through one of a user, to /dev/null", func(m *hostfs.MemFS) *hostfs.MemFS {
			return m.AddSymlink("/home/alice/cur", "/dev/null").SetOwner("/home/alice/cur", 1000, 1000).AddSymlink("/usr/local/bin/tool", "/home/alice/cur")
		}, true, "/usr/local/bin/tool"},
		{"an empty root", func(*hostfs.MemFS) *hostfs.MemFS {
			return hostfs.NewMemFS().AddFile("/etc/group", "root:x:0:\n", 0o644, 0, 0)
		}, true, "/usr/bin does not exist"},
		{"an empty /usr/lib", func(*hostfs.MemFS) *hostfs.MemFS {
			return hostfs.NewMemFS().AddFile("/etc/group", "root:x:0:\n", 0o644, 0, 0).AddFile("/usr/bin/x", "", 0o755, 0, 0).AddFile("/usr/sbin/x", "", 0o755, 0, 0).AddDir("/usr/lib", 0o755, 0, 0)
		}, true, "/usr/lib is empty"},
		{"a mounted root without /usr/local", func(*hostfs.MemFS) *hostfs.MemFS {
			m := hostfs.NewMemFS().AddFile("/etc/group", "root:x:0:\n", 0o644, 0, 0)
			for _, dir := range []string{"/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec"} {
				m.AddFile(dir+"/x", "", 0o755, 0, 0)
			}
			return m
		}, false, "/usr/local/bin does not exist"},
	} {
		s, f := collectOf[SystemFiles](t, systemFilesCollector{}, tt.change(systemHost()), tt.live)
		if !slices.Equal(f.Partial, three) || !strings.Contains(strings.Join(f.Skipped, "\n"), tt.why) {
			t.Errorf("%s: %+v %+v", tt.name, s, f)
		}
	}
	_, f := collectOf[SystemFiles](t, systemFilesCollector{}, systemHost().SetError("/etc/group", fs.ErrPermission), true)
	if !slices.Equal(f.Unknown, []string{"other_group"}) || len(f.Partial) != 0 {
		t.Errorf("groups that cannot be read: %+v", f)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f, err := systemFilesCollector{}.Collect(ctx, hostfs.NewTestHost(systemHost(), nil, true))
	if err == nil && !slices.Equal(f.Partial, three) {
		t.Errorf("out of time: %+v", f)
	}
}

func TestSystemFilesMounts(t *testing.T) {
	for kind, missed := range map[string]bool{"nfs4": true, "fuse.sshfs": true, "xfs": false, "tmpfs": false, "overlay": false, "proc": false} {
		h := hostfs.NewTestHost(systemHost().AddFile("/usr/local/bin/x", "", 0o777, 0, 0), nil, true)
		h.Mounts = []hostfs.Mount{{Path: "/", Type: "xfs"}, {Path: "/usr/local/bin", Type: kind}}
		f, err := systemFilesCollector{}.Collect(context.Background(), h)
		if err != nil {
			t.Fatal(err)
		}
		looked := len(f.Value.(*SystemFiles).Writable) == 1
		if (len(f.Partial) > 0) != missed || looked == missed {
			t.Errorf("%s: %+v %+v", kind, f.Value, f)
		}
	}
}

// Programs in /dev/shm, which is below a file system of the kernel, and in one of the kernel itself.
func TestSystemFilesBelowKernelMounts(t *testing.T) {
	m := systemHost().AddFile("/dev/shm/tool", "", 0o777, 1000, 0).AddFile("/dev/shm/d/x", "", 0o755, 1000, 0).AddFile("/dev/other", "", 0o666, 0, 0).
		AddSymlink("/usr/local/bin/tool", "/dev/shm/tool").AddSymlink("/usr/local/bin/d", "/dev/shm/d").AddSymlink("/usr/local/bin/other", "/dev/other").AddSymlink("/usr/local/bin/null", "/dev/null")
	h := hostfs.NewTestHost(m, nil, true)
	h.Mounts = []hostfs.Mount{{Path: "/", Type: "xfs"}, {Path: "/dev", Type: "devtmpfs"}, {Path: "/dev/shm", Type: "tmpfs"}, {Path: "/sys", Type: "sysfs"}}
	f, err := systemFilesCollector{}.Collect(context.Background(), h)
	s := f.Value.(*SystemFiles)
	if err != nil || len(f.Partial) != 0 || listed(s.Writable) != "commands /usr/local/bin/other 0666 root:root\ncommands /usr/local/bin/tool 0777 alice:root" ||
		listed(s.OtherOwner) != "commands /dev/shm/d/x 0755 alice:root\ncommands /usr/local/bin/tool 0777 alice:root" {
		t.Errorf("%+v %+v %v", s, f, err)
	}
	m.AddDir("/sys/x", 0o755, 0, 0).AddSymlink("/usr/local/bin/sys", "/sys/x")
	if f, err = (systemFilesCollector{}).Collect(context.Background(), h); err != nil || len(f.Partial) != 3 {
		t.Errorf("a link into /sys: %+v %v", f, err)
	}
}

func TestSystemFilesLimit(t *testing.T) {
	m := systemHost().AddFile("/usr/lib64/z.so", "", 0o777, 0, 0)
	for i := range maxSystemFiles + 20 {
		m.AddFile(fmt.Sprintf("/usr/bin/x%d", i), "", 0o777, 0, 0)
	}
	s, f := collectOf[SystemFiles](t, systemFilesCollector{}, m, true)
	if len(s.Writable) != maxSystemFiles+1 || !slices.Equal(f.Partial, []string{"writable"}) || len(f.Skipped) != 1 {
		t.Errorf("%d files, %+v", len(s.Writable), f.Skipped)
	}
}

func TestSystemFilesOfCron(t *testing.T) {
	m := systemHost().AddDir("/etc/cron.d", 0o755, 0, 0).AddFile("/etc/cron.d/x", "", 0o644, 1000, 1000).AddFile("/etc/crontab", "", 0o644, 0, 10).AddFile("/etc/cron.deny", "", 0o600, 0, 0).
		AddFile("/srv/daily", "", 0o644, 1000, 0).AddSymlink("/etc/cron.daily", "/srv/daily").AddSymlink("/etc/cron.weekly", "/none").AddFile("/etc/xcron", "", 0o644, 1000, 0)
	s, f := collectOf[SystemFiles](t, systemFilesCollector{}, m, true)
	want := "cron /etc/cron.d 0755 root:root\ncron /etc/cron.daily 0644 alice:root\ncron /etc/cron.daily 0777 root:root\ncron /etc/cron.deny 0600 root:root\ncron /etc/cron.weekly 0777 root:root\ncron /etc/crontab 0644 root:wheel"
	if got := listed(s.Cron); got != want || len(f.Partial) != 0 {
		t.Errorf("got\n%s\nwant\n%s\n%v", got, want, f.Skipped)
	}
	for _, name := range []string{"/etc", "/srv/d"} {
		m := systemHost().AddDir("/etc/cron.d", 0o755, 0, 0).AddFile("/srv/d/daily", "", 0o644, 0, 0).AddSymlink("/etc/cron.daily", "/srv/d/daily").SetError(name, fs.ErrPermission)
		if _, f := collectOf[SystemFiles](t, systemFilesCollector{}, m, true); !slices.Contains(f.Partial, "cron") {
			t.Errorf("%s: %+v", name, f)
		}
	}
}
