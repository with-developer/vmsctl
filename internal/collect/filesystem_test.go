package collect

import (
	"context"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

const (
	fsPasswd = "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
	fsGroup  = "root:x:0:\ntty:x:5:\nalice:x:1000:\n"
)

func fsTree() *hostfs.MemFS {
	return hostfs.NewMemFS().
		AddFile("/etc/passwd", fsPasswd, 0o644, 0, 0).
		AddFile("/etc/group", fsGroup, 0o644, 0, 0).
		AddFile("/usr/bin/passwd", "", 0o4755, 0, 0).
		AddFile("/usr/bin/wall", "", 0o2755, 0, 5).
		AddFile("/usr/bin/ls", "", 0o755, 0, 0).
		AddDir("/tmp", 0o1777, 0, 0).
		AddFile("/srv/open.txt", "", 0o666, 1000, 1000).
		AddDir("/srv/drop", 0o777, 0, 0).
		AddFile("/home/gone/notes", "", 0o600, 1500, 1500).
		AddSpecial("/dev/null", fs.ModeDevice|fs.ModeCharDevice, 0o666, 0, 0).
		AddFile("/dev/.backdoor", "", 0o755, 0, 0).
		AddFile("/dev/shm/segment", "", 0o666, 1000, 1000).
		AddFile("/proc/1/status", "", 0o444, 0, 0).
		AddDir("/var/lib/docker", 0o700, 0, 0).
		AddFile("/var/lib/docker/overlay2/x/diff/bin/su", "", 0o4755, 0, 0).
		AddFile("/mnt/nfs/share/tool", "", 0o4755, 0, 0)
}

func collectFS(t *testing.T, h *hostfs.Host) engine.Facts {
	t.Helper()
	f, err := filesystemCollector{}.Collect(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func paths(entries []FileEntry) string {
	var out []string
	for _, e := range entries {
		out = append(out, e.Path+" "+e.Mode+" "+e.Owner+":"+e.Group)
	}
	return strings.Join(out, ", ")
}

func TestFilesystem(t *testing.T) {
	t.Parallel()
	h := hostfs.NewTestHost(fsTree(), nil, false)
	h.Mounts = []hostfs.Mount{{Path: "/", Type: "ext4"}, {Path: "/proc", Type: "proc"}, {Path: "/proc/sys", Type: "proc"}, {Path: "/mnt/nfs", Type: "nfs4"}, {Path: "/tmp", Type: "tmpfs"}}
	f := collectFS(t, h)
	if !f.Complete || strings.Join(f.Partial, " ") != "shosts" || len(f.Unknown) != 0 { // one can be on the file system of the network
		t.Fatalf("complete %v, partial %v, unknown %v, skipped %v", f.Complete, f.Partial, f.Unknown, f.Skipped)
	}
	got := f.Value.(*Filesystem)
	checks := []struct{ name, got, want string }{
		{"setid", paths(got.SetID), "/usr/bin/passwd 4755 root:root, /usr/bin/wall 2755 root:tty"},
		{"world_writable", paths(got.WorldWritable), "/srv/drop 0777 root:root, /srv/open.txt 0666 alice:alice, /tmp 1777 root:root"},
		{"unowned", paths(got.Unowned), "/home/gone/notes 0600 :"},
		{"dev_files", paths(got.DevFiles), "/dev/.backdoor 0755 root:root"},
		{"excluded", strings.Join(got.Excluded, ", "), "/dev (walked separately), /mnt/nfs (nfs4), /proc (proc), /sys (sysfs), /var/lib/containerd (container storage), /var/lib/containers (container storage), /var/lib/docker (container storage)"},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, c.got, c.want)
		}
	}
}

// What the walk could not see makes the lists partial, never silently short.
func TestFilesystemIncomplete(t *testing.T) {
	// Not parallel: it changes walkMaxListed.
	m := fsTree().SetError("/srv", fs.ErrPermission)
	f := collectFS(t, hostfs.NewTestHost(m, nil, false))
	if strings.Join(f.Partial, " ") != "log_files logs odd_names setid shosts unowned world_writable" || f.Complete != true {
		t.Errorf("partial %v, complete %v", f.Partial, f.Complete)
	}
	if !strings.Contains(strings.Join(f.Skipped, "; "), "/srv") {
		t.Errorf("skipped %v", f.Skipped)
	}

	// Lists are bounded.
	defer func(n int) { walkMaxListed = n }(walkMaxListed)
	walkMaxListed = 1
	f = collectFS(t, hostfs.NewTestHost(fsTree(), nil, false))
	if strings.Join(f.Partial, " ") != "setid world_writable" {
		t.Errorf("partial %v with lists of one", f.Partial)
	}
}

// Without /etc/passwd, which files are unowned is unknown, not "none".
func TestFilesystemNoPasswd(t *testing.T) {
	t.Parallel()
	m := fsTree().SetError("/etc/passwd", fs.ErrPermission)
	f := collectFS(t, hostfs.NewTestHost(m, nil, false))
	if len(f.Unknown) != 1 || f.Unknown[0] != "unowned" || len(f.Value.(*Filesystem).Unowned) != 0 {
		t.Errorf("unknown %v, unowned %v", f.Unknown, f.Value.(*Filesystem).Unowned)
	}
}

// The last mount on a point decides whether it is walked.
func TestFilesystemHiddenMounts(t *testing.T) {
	t.Parallel()
	m := fsTree().AddFile("/data/set", "", 0o4755, 0, 0)
	for name, mounts := range map[string][]hostfs.Mount{
		"local over network": {{Path: "/data", Type: "nfs4"}, {Path: "/data", Type: "ext4"}},
		"network over local": {{Path: "/data", Type: "ext4"}, {Path: "/data", Type: "nfs4"}},
	} {
		h := hostfs.NewTestHost(m, nil, false)
		h.Mounts = mounts
		got := collectFS(t, h).Value.(*Filesystem)
		walked := strings.Contains(paths(got.SetID), "/data/set")
		if want := name == "local over network"; walked != want {
			t.Errorf("%s: /data walked %v, want %v", name, walked, want)
		}
	}
}

// A walk of /dev cut short makes dev_files partial, not empty.
func TestFilesystemDevInterrupted(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f, err := filesystemCollector{}.Collect(ctx, hostfs.NewTestHost(fsTree(), nil, false))
	if err != nil || !slices.Contains(f.Partial, "dev_files") {
		t.Errorf("partial %v, err %v; want dev_files partial", f.Partial, err)
	}
}

// Names made only of dots and spaces, and the files of /var/log that root does
// not own, are listed; ordinary hidden names and root's logs are not.
func TestFilesystemOddNamesAndLogFiles(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/passwd", fsPasswd, 0o644, 0, 0).
		AddFile("/etc/group", fsGroup, 0o644, 0, 0).
		AddFile("/home/alice/.bashrc", "", 0o644, 1000, 1000).
		AddDir("/home/alice/...", 0o755, 1000, 1000).
		AddFile("/var/tmp/. ", "", 0o644, 0, 0).
		AddFile("/var/tmp/.. ", "", 0o644, 0, 0).
		AddFile("/var/tmp/.a", "", 0o644, 0, 0).
		AddFile("/var/tmp/ ", "", 0o644, 0, 0).
		AddFile("/var/log/syslog", "", 0o640, 0, 0).
		AddFile("/var/log/app.log", "", 0o640, 1000, 1000).
		AddDir("/var/log/app", 0o750, 1000, 5).
		SetOwner("/var/log", 1000, 1000)
	got := collectFS(t, hostfs.NewTestHost(m, nil, false)).Value.(*Filesystem)
	for _, c := range []struct{ name, got, want string }{
		{"odd_names", paths(got.OddNames), "/home/alice/... 0755 alice:alice, /var/tmp/  0644 root:root, /var/tmp/.  0644 root:root, /var/tmp/..  0644 root:root"},
		{"log_files", paths(got.LogFiles), "/var/log 0755 alice:alice, /var/log/app 0750 alice:tty, /var/log/app.log 0640 alice:alice"},
	} {
		if c.got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, c.got, c.want)
		}
	}
}

func TestIsOddName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"...": true, "....": true, ". ": true, ".. ": true, " ": true, "  ": true,
		".": false, "..": false, "": false, ".bashrc": false, "..a": false, ". a": false, "a ": false, "...a": false,
	} {
		if got := isOddName(name); got != want {
			t.Errorf("isOddName(%q) = %v, want %v", name, got, want)
		}
	}
}

// A directory named "..." in /dev is found as well.
func TestFilesystemOddNameInDev(t *testing.T) {
	t.Parallel()
	m := fsTree().AddDir("/dev/...", 0o755, 0, 0)
	got := collectFS(t, hostfs.NewTestHost(m, nil, false)).Value.(*Filesystem)
	if !strings.Contains(paths(got.OddNames), "/dev/...") {
		t.Errorf("odd names = %s", paths(got.OddNames))
	}
}

// A rotated copy is under the name of its log, by the names that logrotate gives, and whatever a file is called, its owner, group and mode
// are there. log_files has every file as it is.
func TestFilesystemLogs(t *testing.T) {
	t.Parallel()
	const dir = "/var/log/redis/"
	for name, want := range map[string]string{
		"redis.log.1": "redis.log", "redis.log.12.gz": "redis.log", "redis.log-20261226": "redis.log", "redis.log-20261226.gz": "redis.log",
		"redis.log-2026122611.xz": "redis.log", "redis.log.1.zst": "redis.log", "redis.log.old": "redis.log", "instance.1": "instance",
		"redis.log.gz": "", "redis.log.1234": "", "redis.log.bak": "", "redis.log.1.sh": "", "redis.log-20261326": "", "redis.log-20261232": "",
		"redis.log-2026122624": "", "redis.log-12345678": "", "redis.log20261226": "", "redis.log1": "", "redis.log.1\nx": "", ".1": "", "-20261226": "",
	} {
		m := hostfs.NewMemFS().AddFile("/etc/passwd", fsPasswd, 0o644, 0, 0).AddFile("/etc/group", fsGroup, 0o644, 0, 0).AddFile(dir+name, "", 0o640, 1000, 1000)
		got := collectFS(t, hostfs.NewTestHost(m, nil, false)).Value.(*Filesystem)
		if want == "" {
			want = name
		}
		if logs := paths(got.Logs); logs != dir+want+" 0640 alice:alice" {
			t.Errorf("%q: logs %q, want %q", name, logs, want)
		}
		if files := paths(got.LogFiles); files != dir+name+" 0640 alice:alice" {
			t.Errorf("%q: log_files %q", name, files)
		}
	}

	m := hostfs.NewMemFS().AddFile("/etc/passwd", fsPasswd, 0o644, 0, 0).AddFile("/etc/group", fsGroup, 0o644, 0, 0).
		AddFile("/var/log/a", "", 0o600, 1000, 1000).AddFile("/var/log/a.1", "", 0o666, 1000, 1000).AddFile("/var/log/a.2", "", 0o600, 1000, 5).
		AddFile("/var/log/a.3", "", 0o600, 1000, 1000).AddDir("/var/log/a.4", 0o600, 1000, 1000).
		AddFile("/var/log/root", "", 0o600, 0, 0).AddFile("/var/log/root.1", "", 0o600, 1000, 1000).
		AddDir("/var/log/d", 0o755, 1000, 1000).AddFile("/var/log/d.1", "", 0o755, 1000, 1000)
	want := "/var/log/a 0600 alice:tty, /var/log/a 0600 alice:alice, /var/log/a 0666 alice:alice, /var/log/a.4 0600 alice:alice, " +
		"/var/log/d 0755 alice:alice, /var/log/d 0755 alice:alice, /var/log/root 0600 alice:alice"
	if got := paths(collectFS(t, hostfs.NewTestHost(m, nil, false)).Value.(*Filesystem).Logs); got != want {
		t.Errorf("logs\n got %s\nwant %s", got, want)
	}
}

// An attestation of files.review-log-files lasts from one rotation to the next, and no longer when there is something else to look at.
func TestReviewLogFilesAfterRotation(t *testing.T) {
	t.Parallel()
	digest := func(files map[string]uint32) string {
		m := hostfs.NewMemFS().AddFile("/etc/passwd", fsPasswd, 0o644, 0, 0).AddFile("/etc/group", fsGroup, 0o644, 0, 0).AddFile("/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n", 0o644, 0, 0)
		for name, mode := range files {
			m.AddFile("/var/log/"+name, "", mode, 1000, 1000)
		}
		res, err := builtinEngine(t).Scan(t.Context(), hostfs.NewTestHost(m, nil, false), engine.Options{Profile: "kisa-2026"})
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(res.Checks, func(c engine.CheckResult) bool { return c.ID == "files.review-log-files" })
		if i < 0 || res.Checks[i].Status != engine.StatusManual || res.Checks[i].EvidenceDigest == "" {
			t.Fatalf("no digest of files.review-log-files with %v", files)
		}
		return res.Checks[i].EvidenceDigest
	}
	before := digest(map[string]uint32{"app.log": 0o640})
	for _, same := range []map[string]uint32{
		{"app.log": 0o640, "app.log.1": 0o640},
		{"app.log": 0o640, "app.log.1": 0o640, "app.log.2.gz": 0o640},
		{"app.log": 0o640, "app.log-20261219.gz": 0o640, "app.log-20261226": 0o640},
		{"app.log.1": 0o640}, // with nocreate, before the next line
	} {
		if digest(same) != before {
			t.Errorf("%v: another digest", same)
		}
	}
	for _, other := range []map[string]uint32{
		{"app.log": 0o640, "app.log.1": 0o644},
		{"app.log": 0o640, "new.log": 0o640},
		{"app.log": 0o640, "new.log.1": 0o640},
		{"app.log": 0o644, "app.log.1": 0o644},
		{"app.log.1": 0o644},
	} {
		if digest(other) == before {
			t.Errorf("%v: the same digest", other)
		}
	}
}

// The order of the copies does not matter: the mode that a log and a copy have can change places.
func TestLogsOrder(t *testing.T) {
	t.Parallel()
	log := func(name, mode string) FileEntry {
		return FileEntry{Path: "/var/log/" + name, Type: "file", Mode: mode}
	}
	a := logsOf([]FileEntry{log("db", "0660"), log("db-20261225", "0600"), log("db-x", "0600")})
	b := logsOf([]FileEntry{log("db", "0600"), log("db-20261225", "0600"), log("db-20261226", "0660"), log("db-x", "0600")})
	c := logsOf([]FileEntry{log("db-20261225", "0600"), log("db-20261226", "0660"), log("db-x", "0600")})
	if len(a) != 3 || !slices.Equal(a, b) || !slices.Equal(a, c) {
		t.Errorf("%v\n%v\n%v", a, b, c)
	}
}

// The files are found wherever sshd or somebody can have put them, and a file system that is not walked makes the list partial when it can have one.
func TestFilesystemShosts(t *testing.T) {
	t.Parallel()
	m := fsTree().AddFile("/etc/ssh/shosts.equiv", "", 0o644, 0, 0).AddFile("/home/alice/.shosts", "", 0o600, 1000, 1000).AddFile("/dev/shm/x/.shosts", "", 0o600, 1000, 1000).
		AddDir("/srv/.shosts", 0o755, 0, 0).AddSymlink("/opt/shosts.equiv", "/none").AddFile("/dev/shosts.equiv", "", 0o644, 0, 0).
		AddFile("/home/alice/x.shosts", "", 0o644, 0, 0).AddFile("/home/alice/shosts", "", 0o644, 0, 0).AddFile("/home/alice/.shosts.bak", "", 0o644, 0, 0).
		AddFile("/mnt/nfs/.shosts", "", 0o644, 0, 0).AddFile("/var/lib/docker/overlay2/x/merged/.shosts", "", 0o644, 0, 0)
	h := hostfs.NewTestHost(m, nil, true)
	h.Mounts = []hostfs.Mount{{Path: "/", Type: "xfs"}, {Path: "/dev", Type: "devtmpfs"}, {Path: "/dev/shm", Type: "tmpfs"}, {Path: "/mnt/nfs", Type: "nfs4"}}
	f := collectFS(t, h)
	var got []string
	for _, e := range f.Value.(*Filesystem).Shosts {
		got = append(got, e.Path+" "+e.Type)
	}
	slices.Sort(got)
	want := "/dev/shm/x/.shosts file, /dev/shosts.equiv file, /etc/ssh/shosts.equiv file, /home/alice/.shosts file, /opt/shosts.equiv symlink, /srv/.shosts dir"
	if strings.Join(got, ", ") != want || !slices.Contains(f.Partial, "shosts") {
		t.Errorf("got %s (partial %v), want %s", strings.Join(got, ", "), f.Partial, want)
	}
	for _, tt := range []struct {
		path, kind string
		partial    bool
	}{
		{"/home", "xfs", false}, {"/run", "tmpfs", false}, {"/proc", "proc", false}, {"/sys/fs/cgroup", "cgroup2", false}, {"/run/user/1000/gvfs", "fuse.gvfsd-fuse", false}, {"/run/docker/netns/x", "nsfs", false},
		{"/snap/core/1", "squashfs", false}, {"/run/containerd/io.containerd.runtime.v2.task/k8s.io/x/rootfs", "overlay", false},
		{"/data/docker/overlay2/x/merged", "overlay", false}, {"/srv/app/merged", "overlay", true}, {"/mnt/rootfs", "overlay", true}, {"/home/alice/io.containerd.x/rootfs", "overlay", true}, {"/run/vmblock-fuse", "fuse.vmware-vmblock", false},
		{"/home/alice/x", "fuse.vmware-vmblock", true},
		{"/run/user/1000/doc", "fuse.portal", false}, {"/var/lib/lxcfs", "fuse.lxcfs", false}, {"/dev/pts", "devpts", false},
		{"/home/alice", "fuse.portal", true}, {"/home/alice/.shosts", "fuse.gvfsd-fuse", true}, {"/dev/shm/x", "fuse.portal", true}, {"/dev/shm/x", "nfs4", true},
		{"/home", "nfs", true}, {"/home", "cifs", true}, {"/home", "autofs", true}, {"/home", "overlay", true}, {"/srv", "fuse.sshfs", true}, {"/srv", "fuse.mergerfs", true}, {"/mnt/image", "squashfs", true}, {"/mnt/cd", "iso9660", true},
		{"/srv", "a kind of tomorrow", true},
	} {
		m := dockerRoot(fsTree(), "/data/docker", 0).AddFile("/data/docker/engine-id", "", 0o600, 0, 0)
		h := hostfs.NewTestHost(m.AddDir("/home/alice", 0o700, 1000, 1000).AddDir(tt.path, 0o755, 0, 0), nil, true)
		h.Mounts = []hostfs.Mount{{Path: "/", Type: "xfs"}, {Path: tt.path, Type: tt.kind}}
		if f := collectFS(t, h); slices.Contains(f.Partial, "shosts") != tt.partial {
			t.Errorf("%s of kind %s: partial %v, %v", tt.path, tt.kind, f.Partial, f.Skipped)
		}
	}
	for _, name := range []string{"/dev/shm", "/home/alice"} {
		f := collectFS(t, hostfs.NewTestHost(fsTree().AddDir(name, 0o755, 0, 0).SetError(name, fs.ErrPermission), nil, true))
		if !slices.Contains(f.Partial, "shosts") {
			t.Errorf("%s cannot be read: %+v", name, f)
		}
	}
}
