package collect

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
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

// listed is a list of the facts, each as path mode owner:group, with what it is of before that.
func listed(of string, files []SystemFile) string {
	var out []string
	for _, f := range files {
		if of == "library " {
			f.Path = map[bool]string{true: "directory ", false: "file "}[f.Type == "dir"] + f.Path
		}
		out = append(out, fmt.Sprintf("%s%s %s %s:%s", of, f.Path, f.Mode, f.Owner, f.Group))
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// both is a list of the commands and that of the libraries.
func both(commands, libraries []SystemFile) string {
	return strings.TrimSpace(listed("command ", commands) + "\n" + listed("library ", libraries))
}

// The directories of a Rocky Linux 9.8 with systemd, sshd, cron, BIND and Libreswan: every file and what the symbolic links lead to, as path, type, mode, uid, gid and target.
func TestSystemFilesOfRocky9(t *testing.T) {
	t.Parallel()
	f, err := os.Open("testdata/rocky-9-system-files.tsv.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	m := hostfs.NewMemFS().AddFile("/etc/group", "root:x:0:\ntty:x:5:\nutmp:x:22:\nutempter:x:35:\nssh_keys:x:101:\n", 0o644, 0, 0).AddFile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n", 0o644, 0, 0)
	for line := range strings.Lines(string(data)) {
		v := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		mode, err1 := strconv.ParseUint(v[2], 8, 32)
		uid, err2 := strconv.ParseInt(v[3], 10, 64)
		gid, err3 := strconv.ParseInt(v[4], 10, 64)
		if err := errors.Join(err1, err2, err3); err != nil {
			t.Fatal(err)
		}
		switch v[1] {
		case "f":
			m.AddFile(v[0], "", uint32(mode), uid, gid)
		case "d":
			m.AddDir(v[0], uint32(mode), uid, gid)
		case "l":
			m.AddSymlink(v[0], v[5]).SetOwner(v[0], uid, gid)
		}
	}
	for _, live := range []bool{true, false} {
		s, f := collectOf[SystemFiles](t, systemFilesCollector{}, m, live)
		if len(f.Partial)+len(f.Unknown)+len(f.Skipped) != 0 {
			t.Errorf("live %v: partial %v, unknown %v: %v", live, f.Partial, f.Unknown, f.Skipped)
		}
		if got := both(s.Commands.Writable, s.Libraries.Writable) + both(s.Commands.OtherOwner, s.Libraries.OtherOwner) + listed("", s.Libraries.OtherGroup); got != "" {
			t.Errorf("live %v: %s", live, got)
		}
		const groups = "/usr/bin/write 2755 root:tty\n/usr/libexec/openssh/ssh-keysign 2555 root:ssh_keys\n/usr/libexec/utempter 0755 root:utempter\n/usr/libexec/utempter/utempter 2711 root:utmp"
		if got := listed("", s.Commands.OtherGroup); got != groups {
			t.Errorf("live %v: %s", live, got)
		}
		const cron = "/etc/cron.d 0755 root:root\n/etc/cron.daily 0755 root:root\n/etc/cron.deny 0644 root:root\n/etc/cron.hourly 0755 root:root\n/etc/cron.monthly 0755 root:root\n/etc/cron.weekly 0755 root:root\n/etc/crontab 0644 root:root"
		if got := listed("", s.Cron); got != cron || !s.HasCron {
			t.Errorf("live %v: %s", live, got)
		}
	}
}

func TestSystemFiles(t *testing.T) {
	t.Parallel()
	const stock = "command /usr/bin/write 2755 root:tty\ncommand /usr/libexec/utempter/utempter 2711 root:utmp"
	for _, tt := range []struct {
		name                   string
		change                 func(m *hostfs.MemFS)
		writable, owner, group string // group "" for that of the stock host
	}{
		{"as installed", func(*hostfs.MemFS) {}, "", "", ""},
		{"a command", func(m *hostfs.MemFS) { m.AddFile("/usr/bin/x", "", 0o775, 1000, 0) }, "command /usr/bin/x 0775 alice:root", "command /usr/bin/x 0775 alice:root", ""},
		{"a directory of commands", func(m *hostfs.MemFS) { m.AddDir("/usr/local/bin", 0o1777, 0, 0) }, "command /usr/local/bin 1777 root:root", "", ""},
		{"a file that no program is", func(m *hostfs.MemFS) { m.AddFile("/usr/libexec/a/b/README", "", 0o646, 0, 0) }, "command /usr/libexec/a/b/README 0646 root:root", "", ""},
		{"an owner without a name", func(m *hostfs.MemFS) { m.AddFile("/usr/sbin/x", "", 0o755, 4242, 4343) }, "", "command /usr/sbin/x 0755 :", stock + "\ncommand /usr/sbin/x 0755 :"},
		{"a link to a file elsewhere", func(m *hostfs.MemFS) {
			m.AddFile("/opt/x/tool", "", 0o757, 1000, 0).AddSymlink("/usr/local/bin/tool", "../../../opt/x/tool")
		}, "command /usr/local/bin/tool 0757 alice:root", "command /usr/local/bin/tool 0757 alice:root", ""},
		{"a link to a directory elsewhere", func(m *hostfs.MemFS) {
			m.AddFile("/opt/x/lib/a", "", 0o666, 0, 0).AddFile("/opt/x/tool", "", 0o755, 1000, 0).AddSymlink("/usr/local/bin/x", "/opt/x")
		}, "command /opt/x/lib/a 0666 root:root", "command /opt/x/tool 0755 alice:root", ""},
		{"a link to a link", func(m *hostfs.MemFS) {
			m.AddFile("/opt/x", "", 0o777, 0, 0).AddSymlink("/etc/alternatives/x", "/opt/x").AddSymlink("/usr/bin/x", "/etc/alternatives/x")
		}, "command /usr/bin/x 0777 root:root", "", ""},
		{"links that lead nowhere, to /dev/null and in a circle", func(m *hostfs.MemFS) {
			m.AddSymlink("/usr/bin/a", "/none/a").AddSymlink("/usr/bin/b", "/dev/null").AddSymlink("/usr/bin/c", "/usr/bin").AddSymlink("/usr/lib64/d", "..")
		}, "", "", ""},
		{"a library", func(m *hostfs.MemFS) { m.AddFile("/usr/lib64/x/libx.so.1", "", 0o775, 1000, 5) }, "library file /usr/lib64/x/libx.so.1 0775 alice:tty",
			"library file /usr/lib64/x/libx.so.1 0775 alice:tty", stock + "\nlibrary file /usr/lib64/x/libx.so.1 0775 alice:tty"},
		{"a file that is no library", func(m *hostfs.MemFS) { m.AddFile("/usr/lib/x.txt", "", 0o666, 1000, 1000) }, "", "", ""},
		{"a directory of libraries", func(m *hostfs.MemFS) { m.AddDir("/usr/lib/x", 0o777, 1000, 1000) }, "library directory /usr/lib/x 0777 alice:alice",
			"library directory /usr/lib/x 0777 alice:alice", stock + "\nlibrary directory /usr/lib/x 0777 alice:alice"},
		{"/usr/lib64 itself", func(m *hostfs.MemFS) { m.AddDir("/usr/lib64", 0o775, 0, 0) }, "library directory /usr/lib64 0775 root:root", "", ""},
		// find of the owner and group does not follow links, that of the mode does, for directories alone.
		{"a link to a directory of libraries elsewhere", func(m *hostfs.MemFS) {
			m.AddDir("/opt/l", 0o777, 1000, 1000).AddFile("/opt/l/liby.so", "", 0o777, 1000, 1000).AddSymlink("/usr/lib64/l", "/opt/l")
		}, "library directory /opt/l 0777 alice:alice", "", ""},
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
				for _, got := range [][3]string{
					{"writable", both(s.Commands.Writable, s.Libraries.Writable), tt.writable},
					{"other_owner", both(s.Commands.OtherOwner, s.Libraries.OtherOwner), tt.owner},
					{"other_group", both(s.Commands.OtherGroup, s.Libraries.OtherGroup), tt.group},
				} {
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
	t.Parallel()
	var (
		commands  = []string{"commands.other_group", "commands.other_owner", "commands.writable"}
		libraries = []string{"libraries.other_group", "libraries.other_owner", "libraries.writable"}
		links     = []string{"libraries.writable"} // only the mode is looked at behind a link
		all       = slices.Concat(commands, libraries)
	)
	for _, tt := range []struct {
		name   string
		change func(m *hostfs.MemFS) *hostfs.MemFS
		live   bool
		why    string
		want   []string
	}{
		{"a directory that cannot be read", func(m *hostfs.MemFS) *hostfs.MemFS { return m.SetError("/usr/libexec/utempter", fs.ErrPermission) }, true, "/usr/libexec/utempter", commands},
		{"what a link leads to cannot be read", func(m *hostfs.MemFS) *hostfs.MemFS {
			return m.AddFile("/opt/d/x", "", 0o755, 0, 0).AddSymlink("/usr/bin/x", "/opt/d/x").SetError("/opt/d", fs.ErrPermission)
		}, true, "permission denied", commands},
		{"a link through one of a user, to a command", func(m *hostfs.MemFS) *hostfs.MemFS {
			return m.AddSymlink("/home/alice/cur", "/usr/bin/ls").SetOwner("/home/alice/cur", 1000, 1000).AddSymlink("/usr/local/bin/tool", "/home/alice/cur")
		}, true, "/usr/local/bin/tool", commands},
		{"a link through one of a user, to /dev/null", func(m *hostfs.MemFS) *hostfs.MemFS {
			return m.AddSymlink("/home/alice/cur", "/dev/null").SetOwner("/home/alice/cur", 1000, 1000).AddSymlink("/usr/local/bin/tool", "/home/alice/cur")
		}, true, "/usr/local/bin/tool", commands},
		{"a directory of commands through a link of a user", func(m *hostfs.MemFS) *hostfs.MemFS {
			return m.AddFile("/opt/a/t", "", 0o755, 0, 0).AddSymlink("/home/alice/l", "/opt/a").SetOwner("/home/alice/l", 1000, 1000).AddSymlink("/usr/local/bin", "/home/alice/l")
		}, true, "/usr/local/bin", commands},
		{"a directory of libraries through a link of a user", func(m *hostfs.MemFS) *hostfs.MemFS {
			return m.AddFile("/opt/a/t", "", 0o755, 0, 0).AddSymlink("/home/alice/l", "/opt/a").SetOwner("/home/alice/l", 1000, 1000).AddSymlink("/lib64", "/home/alice/l")
		}, true, "/lib64", libraries},
		{"a link to itself beside the libraries", func(m *hostfs.MemFS) *hostfs.MemFS { return m.AddSymlink("/usr/lib/t", "/usr/lib/t") }, true, "/usr/lib/t", links},
		{"a directory that a link beside the libraries leads to", func(m *hostfs.MemFS) *hostfs.MemFS {
			return m.AddFile("/opt/l/d/x.so", "", 0o755, 0, 0).AddSymlink("/usr/lib/t", "/opt/l").SetError("/opt/l/d", fs.ErrPermission)
		}, true, "/opt/l/d", links},
		{"an empty root", func(*hostfs.MemFS) *hostfs.MemFS {
			return hostfs.NewMemFS().AddFile("/etc/group", "root:x:0:\n", 0o644, 0, 0)
		}, true, "/usr/bin does not exist", all},
		{"an empty /usr/lib", func(*hostfs.MemFS) *hostfs.MemFS {
			return hostfs.NewMemFS().AddFile("/etc/group", "root:x:0:\n", 0o644, 0, 0).AddFile("/usr/bin/x", "", 0o755, 0, 0).AddFile("/usr/sbin/x", "", 0o755, 0, 0).AddDir("/usr/lib", 0o755, 0, 0)
		}, true, "/usr/lib is empty", libraries},
		{"a mounted root without /usr/local", func(*hostfs.MemFS) *hostfs.MemFS {
			m := hostfs.NewMemFS().AddFile("/etc/group", "root:x:0:\n", 0o644, 0, 0)
			for _, dir := range []string{"/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec"} {
				m.AddFile(dir+"/x", "", 0o755, 0, 0)
			}
			return m
		}, false, "/usr/local/bin does not exist", commands},
		{"a directory of libraries that cannot be read", func(m *hostfs.MemFS) *hostfs.MemFS { return m.SetError("/usr/lib/systemd", fs.ErrPermission) }, true, "/usr/lib/systemd", libraries},
		// A disk that is mounted at boot, and not in the root that is looked at.
		{"a link into an empty directory of a mounted root", func(m *hostfs.MemFS) *hostfs.MemFS {
			return m.AddDir("/opt/app", 0o755, 0, 0).AddSymlink("/usr/local/bin/tool", "/opt/app/bin/tool")
		}, false, "/usr/local/bin/tool leads into /opt/app, which is empty", commands},
		{"a link to a directory of libraries on such a disk", func(m *hostfs.MemFS) *hostfs.MemFS {
			return m.AddDir("/data", 0o755, 0, 0).AddSymlink("/usr/lib64/app", "/data/lib")
		}, false, "/usr/lib64/app leads into /data, which is empty", links},
	} {
		s, f := collectOf[SystemFiles](t, systemFilesCollector{}, tt.change(systemHost()), tt.live)
		if !slices.Equal(f.Partial, tt.want) || !strings.Contains(strings.Join(f.Skipped, "\n"), tt.why) {
			t.Errorf("%s: %+v %+v", tt.name, s, f)
		}
	}
	_, f := collectOf[SystemFiles](t, systemFilesCollector{}, systemHost().SetError("/etc/group", fs.ErrPermission), true)
	if !slices.Equal(f.Unknown, []string{"commands.other_group", "libraries.other_group"}) || len(f.Partial) != 0 {
		t.Errorf("groups that cannot be read: %+v", f)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f, err := systemFilesCollector{}.Collect(ctx, hostfs.NewTestHost(systemHost(), nil, true))
	if err == nil && !slices.Equal(f.Partial, all) {
		t.Errorf("out of time: %+v", f)
	}
}

// Links that lead nowhere on a mounted root for another reason than a disk that is not there.
func TestSystemFilesLinksToNothing(t *testing.T) {
	t.Parallel()
	m := systemHost().AddFile("/opt/app/x", "", 0o644, 0, 0).AddSymlink("/usr/local/bin/tool", "/opt/app/tool").AddDir("/run", 0o755, 0, 0).AddSymlink("/usr/lib64/run", "/run/app").
		AddDir("/usr/share/doc", 0o755, 0, 0).AddSymlink("/usr/lib64/doc", "../share/doc/app")
	if _, f := collectOf[SystemFiles](t, systemFilesCollector{}, m, false); len(f.Partial) != 0 {
		t.Errorf("%+v", f)
	}
	m.AddDir("/data", 0o755, 0, 0).AddSymlink("/usr/bin/data", "/data/x")
	if _, f := collectOf[SystemFiles](t, systemFilesCollector{}, m, true); len(f.Partial) != 0 {
		t.Errorf("a live host, where the disks are mounted: %+v", f)
	}
}

func TestSystemFilesMounts(t *testing.T) {
	t.Parallel()
	for kind, missed := range map[string]bool{"nfs4": true, "fuse.sshfs": true, "xfs": false, "tmpfs": false, "overlay": false, "proc": false} {
		h := hostfs.NewTestHost(systemHost().AddFile("/usr/local/bin/x", "", 0o777, 0, 0), nil, true)
		h.Mounts = []hostfs.Mount{{Path: "/", Type: "xfs"}, {Path: "/usr/local/bin", Type: kind}}
		f, err := systemFilesCollector{}.Collect(context.Background(), h)
		if err != nil {
			t.Fatal(err)
		}
		looked := len(f.Value.(*SystemFiles).Commands.Writable) == 1
		if (len(f.Partial) > 0) != missed || looked == missed {
			t.Errorf("%s: %+v %+v", kind, f.Value, f)
		}
	}
}

// Programs in /dev/shm, which is below a file system of the kernel, and in one of the kernel itself.
func TestSystemFilesBelowKernelMounts(t *testing.T) {
	t.Parallel()
	m := systemHost().AddFile("/dev/shm/tool", "", 0o777, 1000, 0).AddFile("/dev/shm/d/x", "", 0o755, 1000, 0).AddFile("/dev/other", "", 0o666, 0, 0).
		AddSymlink("/usr/local/bin/tool", "/dev/shm/tool").AddSymlink("/usr/local/bin/d", "/dev/shm/d").AddSymlink("/usr/local/bin/other", "/dev/other").AddSymlink("/usr/local/bin/null", "/dev/null")
	h := hostfs.NewTestHost(m, nil, true)
	h.Mounts = []hostfs.Mount{{Path: "/", Type: "xfs"}, {Path: "/dev", Type: "devtmpfs"}, {Path: "/dev/shm", Type: "tmpfs"}, {Path: "/sys", Type: "sysfs"}}
	f, err := systemFilesCollector{}.Collect(context.Background(), h)
	s := f.Value.(*SystemFiles)
	if err != nil || len(f.Partial) != 0 || listed("", s.Commands.Writable) != "/usr/local/bin/other 0666 root:root\n/usr/local/bin/tool 0777 alice:root" ||
		listed("", s.Commands.OtherOwner) != "/dev/shm/d/x 0755 alice:root\n/usr/local/bin/tool 0777 alice:root" {
		t.Errorf("%+v %+v %v", s, f, err)
	}
	mounted := hostfs.NewTestHost(systemHost().AddDir("/mnt/n", 0o755, 0, 0).AddSymlink("/usr/lib/n", "/mnt/n"), nil, true)
	mounted.Mounts = []hostfs.Mount{{Path: "/", Type: "xfs"}, {Path: "/mnt/n", Type: "nfs4"}}
	if f, err = (systemFilesCollector{}).Collect(context.Background(), mounted); err != nil || !slices.Equal(f.Partial, []string{"libraries.writable"}) {
		t.Errorf("a link beside the libraries to a mount of the network: %+v %v", f, err)
	}
	m.AddDir("/sys/x", 0o755, 0, 0).AddSymlink("/usr/local/bin/sys", "/sys/x")
	if f, err = (systemFilesCollector{}).Collect(context.Background(), h); err != nil || len(f.Partial) != 3 {
		t.Errorf("a link into /sys: %+v %v", f, err)
	}
}

func TestSystemFilesLimit(t *testing.T) {
	t.Parallel()
	m := systemHost().AddFile("/usr/lib64/z.so", "", 0o777, 0, 0)
	for i := range maxSystemFiles + 20 {
		m.AddFile(fmt.Sprintf("/usr/bin/x%d", i), "", 0o777, 0, 0)
	}
	s, f := collectOf[SystemFiles](t, systemFilesCollector{}, m, true)
	if len(s.Commands.Writable) != maxSystemFiles || len(s.Libraries.Writable) != 1 || !slices.Equal(f.Partial, []string{"commands.writable"}) || len(f.Skipped) != 1 {
		t.Errorf("%d files, %+v", len(s.Commands.Writable), f.Skipped)
	}
}

func TestSystemFilesOfCron(t *testing.T) {
	t.Parallel()
	m := systemHost().AddDir("/etc/cron.d", 0o755, 0, 0).AddFile("/etc/cron.d/x", "", 0o644, 1000, 1000).AddFile("/etc/crontab", "", 0o644, 0, 10).AddFile("/etc/cron.deny", "", 0o600, 0, 0).
		AddFile("/srv/daily", "", 0o644, 1000, 0).AddSymlink("/etc/cron.daily", "/srv/daily").AddSymlink("/etc/cron.weekly", "/none").AddFile("/etc/xcron", "", 0o644, 1000, 0)
	s, f := collectOf[SystemFiles](t, systemFilesCollector{}, m, true)
	want := "/etc/cron.d 0755 root:root\n/etc/cron.daily 0644 alice:root\n/etc/cron.daily 0777 root:root\n/etc/cron.deny 0600 root:root\n/etc/cron.weekly 0777 root:root\n/etc/crontab 0644 root:wheel"
	if got := listed("", s.Cron); got != want || len(f.Partial) != 0 || !s.HasCron {
		t.Errorf("got\n%s\nwant\n%s\n%v", got, want, f.Skipped)
	}
	for _, name := range []string{"/etc", "/srv/d"} {
		m := systemHost().AddDir("/etc/cron.d", 0o755, 0, 0).AddFile("/srv/d/daily", "", 0o644, 0, 0).AddSymlink("/etc/cron.daily", "/srv/d/daily").SetError(name, fs.ErrPermission)
		if _, f := collectOf[SystemFiles](t, systemFilesCollector{}, m, true); !slices.Contains(f.Partial, "cron") || slices.Contains(f.Unknown, "has_cron") != (name == "/etc") {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if s, f := collectOf[SystemFiles](t, systemFilesCollector{}, systemHost(), true); s.HasCron || len(f.Partial)+len(f.Unknown) != 0 {
		t.Errorf("without cron: %+v", f)
	}
}

// The configuration of the SSH server is listed whole: directories, files of any name, and links with what they lead to.
func TestSystemFilesOfSSHD(t *testing.T) {
	t.Parallel()
	m := systemHost().AddFile("/etc/ssh/sshd_config", "", 0o600, 0, 0).AddDir("/etc/ssh/sshd_config.d", 0o700, 0, 0).AddFile("/etc/ssh/sshd_config.d/50.conf", "", 0o600, 0, 10).
		AddFile("/etc/ssh/sshd_config.d/old/x", "", 0o600, 1000, 0).AddSymlink("/etc/ssh/sshd_config.d/40.conf", "/srv/40.conf").AddFile("/srv/40.conf", "", 0o644, 1000, 1000).
		AddSymlink("/etc/ssh/sshd_config.d/30.conf", "/none").AddFile("/etc/ssh/ssh_config", "", 0o644, 1000, 1000)
	s, f := collectOf[SystemFiles](t, systemFilesCollector{}, m, true)
	want := "/etc/ssh/sshd_config 0600 root:root\n/etc/ssh/sshd_config.d 0700 root:root\n/etc/ssh/sshd_config.d/30.conf 0777 root:root\n/etc/ssh/sshd_config.d/40.conf 0644 alice:alice\n/etc/ssh/sshd_config.d/40.conf 0777 root:root\n" +
		"/etc/ssh/sshd_config.d/50.conf 0600 root:wheel\n/etc/ssh/sshd_config.d/old 0755 root:root\n/etc/ssh/sshd_config.d/old/x 0600 alice:root"
	if got := listed("", s.SSHDConfig); got != want || len(f.Partial) != 0 || !s.HasSSHDConfig {
		t.Errorf("got\n%s\nwant\n%s\n%v", got, want, f.Skipped)
	}
	stock := func() *hostfs.MemFS {
		return systemHost().AddFile("/etc/ssh/sshd_config", "", 0o600, 0, 0).AddFile("/etc/ssh/sshd_config.d/50.conf", "", 0o600, 0, 0)
	}
	for _, name := range []string{"/etc/ssh", "/etc/ssh/sshd_config.d"} {
		if _, f := collectOf[SystemFiles](t, systemFilesCollector{}, stock().SetError(name, fs.ErrPermission), true); !slices.Contains(f.Partial, "sshd_config") || slices.Contains(f.Unknown, "has_sshd_config") != (name == "/etc/ssh") {
			t.Errorf("%s: %+v", name, f)
		}
	}
	linked := systemHost().AddFile("/etc/ssh/sshd_config", "", 0o600, 0, 0).AddFile("/srv/conf/x.conf", "", 0o600, 1000, 0).AddSymlink("/etc/ssh/sshd_config.d", "/srv/conf")
	if _, f := collectOf[SystemFiles](t, systemFilesCollector{}, linked, true); !slices.Contains(f.Partial, "sshd_config") {
		t.Errorf("a link to a directory: %+v", f)
	}
	many := stock()
	for i := range maxSystemFiles + 1 {
		many.AddFile(fmt.Sprintf("/etc/ssh/sshd_config.d/%d.conf", i), "", 0o600, 0, 0)
	}
	if s, f := collectOf[SystemFiles](t, systemFilesCollector{}, many, true); !slices.Contains(f.Partial, "sshd_config") || len(s.SSHDConfig) > maxSystemFiles {
		t.Errorf("many files: %v", f.Skipped)
	}
	if s, f := collectOf[SystemFiles](t, systemFilesCollector{}, systemHost(), true); s.HasSSHDConfig || len(f.Partial)+len(f.Unknown) != 0 {
		t.Errorf("without sshd: %+v", f)
	}
}

// What could not be looked at makes the controls about it an ERROR, no other, and hides no file that fails.
func TestSystemFilesVerdicts(t *testing.T) {
	t.Parallel()
	osRelease := "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.6\"\n"
	for _, tt := range []struct {
		name   string
		change func(m *hostfs.MemFS)
		want   map[string]engine.Status // of the controls that do not pass
	}{
		{"as installed", func(*hostfs.MemFS) {}, map[string]engine.Status{}},
		{"commands that cannot be read", func(m *hostfs.MemFS) { m.SetError("/usr/libexec/utempter", fs.ErrPermission) },
			map[string]engine.Status{"232010": "ERROR", "232190": "ERROR", "232195": "ERROR"}},
		{"libraries that cannot be read, and one that fails", func(m *hostfs.MemFS) {
			m.SetError("/usr/lib/systemd", fs.ErrPermission).AddFile("/usr/lib64/x.so", "", 0o757, 0, 0)
		}, map[string]engine.Status{"232015": "ERROR", "232020": "FAIL", "232200": "ERROR", "232205": "ERROR", "232210": "ERROR", "232215": "ERROR"}},
		{"a link beside the libraries that leads to itself", func(m *hostfs.MemFS) { m.AddSymlink("/usr/lib/t", "/usr/lib/t") }, map[string]engine.Status{"232015": "ERROR", "232020": "ERROR"}},
		{"a file of cron that cannot be read, and one of a user", func(m *hostfs.MemFS) {
			m.AddFile("/srv/d/x", "", 0o644, 0, 0).AddSymlink("/etc/cron.daily", "/srv/d/x").SetError("/srv/d", fs.ErrPermission).AddFile("/etc/crontab", "", 0o644, 1000, 0)
		}, map[string]engine.Status{"232230": "FAIL", "232235": "ERROR"}},
		{"a group of the system", func(m *hostfs.MemFS) {
			m.AddDir("/usr/lib64/x", 0o755, 0, 5).AddFile("/usr/lib64/x/x.so", "", 0o755, 0, 5)
		}, map[string]engine.Status{"232205": "FAIL"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := systemHost().AddFile("/etc/os-release", osRelease, 0o644, 0, 0).AddFile("/etc/crontab", "", 0o644, 0, 0)
			tt.change(m)
			res, err := builtinEngine(t).Scan(t.Context(), hostfs.NewTestHost(m, nil, false), engine.Options{Profile: "stig-rhel9"})
			if err != nil {
				t.Fatal(err)
			}
			got, seen := map[string]engine.Status{}, 0
			for _, c := range res.Controls {
				id := strings.TrimPrefix(c.ID, "RHEL-09-")
				if !slices.Contains([]string{"232010", "232015", "232020", "232190", "232195", "232200", "232205", "232210", "232215", "232230", "232235"}, id) {
					continue
				}
				if seen++; c.Status != "PASS" {
					got[id] = c.Status
				}
			}
			if seen != 11 || !maps.Equal(got, tt.want) {
				t.Errorf("%d controls, got %v, want %v", seen, got, tt.want)
			}
		})
	}
}

// The work grows with the links to directories, not with their square. It is counted in allocations, as time says little on a busy machine.
func TestSystemFilesOfManyLinks(t *testing.T) {
	// Not parallel: testing.AllocsPerRun counts the allocations of the whole process.
	work := func(links int) float64 {
		m := systemHost()
		for i := range links {
			dir := fmt.Sprintf("/opt/a-directory-with-a-name-that-is-long/%d", i)
			m.AddFile(dir+"/tool", "", 0o775, 0, 0).AddSymlink(fmt.Sprintf("/usr/bin/%d", i), dir)
		}
		return testing.AllocsPerRun(1, func() {
			s, f := collectOf[SystemFiles](t, systemFilesCollector{}, m, true)
			if len(s.Commands.Writable) != min(links, maxSystemFiles) {
				t.Errorf("%d links: %d files, skipped %v", links, len(s.Commands.Writable), f.Skipped)
			}
		})
	}
	if few, many := work(150), work(600); many > 6*few {
		t.Errorf("4 times the links took %.1f times the work", many/few)
	}
}

// A link to a directory does not stand for what the walk of it leaves out: /dev/shm below /dev, of the host or of a chroot.
func TestSystemFilesLinkToTreeWithDev(t *testing.T) {
	t.Parallel()
	for _, root := range []string{"/", "/srv/chroot"} {
		dev := path.Join(root, "dev")
		m := systemHost().AddFile(dev+"/shm/tool", "", 0o777, 1000, 1000).AddFile(path.Join(root, "opt/x"), "", 0o755, 0, 0).
			AddSymlink("/usr/bin/a", root).AddSymlink("/usr/bin/b/tool", dev+"/shm/tool").AddSymlink("/usr/bin/b/x", path.Join(root, "opt/x"))
		h := hostfs.NewTestHost(m, nil, true)
		h.Mounts = []hostfs.Mount{{Path: "/", Type: "ext4"}, {Path: dev, Type: "devtmpfs"}, {Path: dev + "/shm", Type: "tmpfs"}}
		f, err := systemFilesCollector{}.Collect(t.Context(), h)
		if err != nil {
			t.Fatal(err)
		}
		if got := listed("", f.Value.(*SystemFiles).Commands.Writable); got != "/usr/bin/b/tool 0777 alice:alice" || len(f.Partial) != 0 {
			t.Errorf("%s: writable: %s, skipped %v", root, got, f.Skipped)
		}
	}
}
